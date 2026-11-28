#!/usr/bin/env bash
#
# check-paquet — éprouve le paquet Debian que `scripts/paquet.sh` construit.
#
# ── POURQUOI CE CONTRÔLE EXISTE ─────────────────────────────────────────────
#
# Un paquet s'installe sur la machine de quelqu'un d'autre, avec les privilèges
# du superutilisateur. **Depuis 0.51.0, celui-ci n'a AUCUN script de mainteneur**
# (C22) : rien de ce paquet ne s'exécute en root chez un inconnu, et ce contrôle
# le tient. Le service tourne sous un utilisateur dynamique (C21).
#
# Et ce paquet-ci porte deux promesses qu'aucun essai Rust ne peut tenir : que le
# `purge` ne déposséde personne de son compte, et que le service ne démarre pas
# avec une posture d'attestation choisie à la place de l'exploitant.
set -euo pipefail

racine=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$racine"

fautes=0
rate() { printf '\nÉCHEC : %s\n' "$*" >&2; fautes=$((fautes + 1)); }
titre() { printf '\n── %s %s\n' "$1" "$(printf '─%.0s' $(seq 1 $((70 - ${#1}))))"; }

# **CE QU'UN SCRIPT IMPRIME N'EST PAS CE QU'IL FAIT.** Les scripts de mainteneur
# CITENT les commandes qu'ils recommandent — `systemctl enable`, `rm -rf` — dans
# des « here-documents ». Chercher ces mots sans distinguer le dire du faire
# condamnerait précisément la bonne conduite : dire au lieu de faire.
denuder() {
    awk '
        /<<'"'"'[A-Z]+'"'"'$/ { fin = $NF; gsub(/[<'"'"']/, "", fin); dedans = 1; next }
        dedans && $0 == fin   { dedans = 0; next }
        !dedans               { print }
    ' "$1"
}

avant=0
commencer() { avant=$fautes; }
conclure() { [ "$fautes" -eq "$avant" ] && echo "OK — $1"; return 0; }

# **UNE MACHINE SANS `dpkg` NE PEUT PAS ÉPROUVER UN `.deb`**, et le prétendre
# serait pire que de s'abstenir.
if ! command -v dpkg-deb > /dev/null 2>&1 || ! command -v dpkg-shlibdeps > /dev/null 2>&1; then
    cat >&2 <<'ABSENT'

IGNORÉ : `dpkg-deb` ou `dpkg-shlibdeps` est absent de cette machine.

Ce contrôle ne peut pas s'exécuter, et n'a donc RIEN éprouvé. Il tourne en
intégration continue, où `dpkg-dev` est présent — c'est là que son verdict
compte.

ABSENT
    exit 0
fi

essai=$(mktemp -d)
trap 'rm -rf "$essai"' EXIT

echo "check-paquet — ce qui s'exécutera en root chez quelqu'un d'autre"

titre "1. le paquet se construit"
commencer
# **PAS DE `--no-build`.** S'en remettre à `target/release` sans le
# rebâtir, c'est éprouver un paquet qui porte un binaire vieux de plusieurs
# heures. `cargo` est incrémental : quand rien n'a changé, cela ne coûte rien.
if ! ./scripts/paquet.sh --output "$essai" > "$essai/construction" 2>&1; then
    rate "la construction échoue :
$(tail -20 "$essai/construction")"
    exit 1
fi
paquet=$(ls "$essai"/asl-server_*.deb)
conclure "$(basename "$paquet")"

titre "2. dpkg le relit, et ses dépendances sont CALCULÉES"
commencer
if ! dpkg-deb --info "$paquet" > "$essai/control" 2>&1; then
    rate "\`dpkg-deb --info\` refuse le paquet"
fi
# Une dépendance ÉCRITE À LA MAIN serait vraie le jour où on l'écrit, et fausse
# à la première mise à jour de la chaîne de compilation.
grep -q '^ Depends: .*libc6' "$essai/control" \
    || rate "les dépendances ne portent pas la libc — elles n'ont pas été calculées"
grep -q '^ Architecture: ' "$essai/control" || rate "pas d'architecture"
conclure "$(sed -n 's/^ Depends: //p' "$essai/control")"

titre "3. où le paquet pose ses fichiers"
commencer
dpkg-deb --contents "$paquet" > "$essai/contenu"
grep -q ' \./usr/local/' "$essai/contenu" \
    && rate "un fichier sous /usr/local, qui appartient à l'administrateur"
grep -q ' \./etc/systemd/system/' "$essai/contenu" \
    && rate "une unité sous /etc/systemd/system, où l'administrateur doit rester seul"
grep -q './usr/lib/systemd/system/asl-server.service' "$essai/contenu" \
    || rate "l'unité n'est pas sous /usr/lib/systemd/system"
grep -q './usr/bin/asl-server' "$essai/contenu" || rate "le binaire n'est pas là"
# **LA RACINE DU PAQUET NE DOIT PAS RESSERRER `/`.** `mktemp -d` crée en 0700 ;
# une racine expédiée dans ce mode rendrait le système inutilisable.
racine_mode=$(awk '$NF == "./" { print $1 }' "$essai/contenu")
[ "$racine_mode" = "drwxr-xr-x" ] \
    || rate "la racine du paquet est en $racine_mode, et non drwxr-xr-x"
conclure "usr/bin, usr/lib/systemd/system, etc/asl-server, usr/share/doc"

titre "4. l'unité du paquet est CELLE du dépôt"
commencer
# **DEUX COPIES D'UN MÊME TEXTE DIVERGENT.** `paquet.sh` installe
# `paquet/asl-server.service` telle quelle ; ce contrôle vérifie qu'aucune
# seconde version ne s'est glissée entre les deux.
install -d "$essai/deballe"
dpkg-deb --extract "$paquet" "$essai/deballe"
if ! cmp -s paquet/asl-server.service \
        "$essai/deballe/usr/lib/systemd/system/asl-server.service"; then
    rate "l'unité empaquetée diffère de paquet/asl-server.service"
fi
conclure "un seul texte, et c'est celui qu'on relit"

titre "5. l'unité tient debout, et n'accorde rien"
commencer
# `systemd-analyze verify` se plaint que `/usr/bin/asl-server` n'est pas là :
# c'est vrai, il n'est pas INSTALLÉ sur cette machine. Toute autre plainte
# compte.
#
# **ET IL PARLE AUSSI DES UNITÉS DE LA MACHINE, PAS SEULEMENT DE LA NÔTRE.**
# `verify` charge le graphe, donc les unités installées, et commente les leurs.
# Sur l'image Ubuntu 26 des runners, trois d'entre elles portent encore un
# `CPUAccounting=` que systemd a retiré — `walinuxagent.service`,
# `xfs_scrub_all.service`, `system-xfs_scrub.slice`. Les retenir, c'est attribuer
# à NOTRE unité un défaut de l'image : le contrôle échouait sur quelque chose que
# ce dépôt ne peut ni causer ni corriger (constaté le 2026-10-08).
#
# On écarte donc ce qui porte un chemin de répertoire d'unités SYSTÈME, et rien
# d'autre : une plainte sur `paquet/asl-server.service` reste fatale, et un
# message sans chemin aussi.
if command -v systemd-analyze > /dev/null 2>&1; then
    systemd-analyze verify paquet/asl-server.service 2>&1 \
        | grep -v 'is not executable' \
        | grep -vE '^/(usr/)?(local/)?(lib|etc|run)/systemd/' > "$essai/unite" || true
    if [ -s "$essai/unite" ]; then
        rate "systemd se plaint de l'unité :
$(cat "$essai/unite")"
    fi
else
    echo "  (systemd-analyze absent — l'unité n'a pas été relue par systemd)"
fi
# **AUCUNE CAPACITÉ, ET AUCUN PRIVILÈGE À REGAGNER.** Le port par défaut est
# au-dessus de 1024 : cet annuaire n'a besoin de rien.
grep -q '^CapabilityBoundingSet=$' paquet/asl-server.service \
    || rate "l'unité n'écarte pas toutes les capacités"
grep -q '^NoNewPrivileges=yes$' paquet/asl-server.service \
    || rate "l'unité ne pose pas NoNewPrivileges"
# **C21 : NON ROOT, SANS COMPTE À CRÉER.** Un utilisateur dynamique ; aucune
# ligne `User=`/`Group=` qui le remplacerait par un compte statique — ou par
# root.
grep -q '^DynamicUser=yes$' paquet/asl-server.service \
    || rate "l'unité ne tourne pas sous un utilisateur dynamique (C21)"
grep -qE '^(User|Group)=' paquet/asl-server.service \
    && rate "l'unité nomme un compte : sous DynamicUser, c'est systemd qui l'alloue (C21)"
# **LA CLÉ PAR CREDENTIAL** : le fichier de l'exploitant reste 0600 root.
grep -qx 'LoadCredential=identity-key:/etc/asl-server/identite.key' paquet/asl-server.service \
    || rate "l'unité ne passe pas la clé d'identité par credential"
grep -q '^RestrictAddressFamilies=AF_INET AF_INET6$' paquet/asl-server.service \
    || rate "l'unité n'enferme pas les familles d'adresses"
conclure "utilisateur dynamique, clé par credential, aucune capacité, deux familles d'adresses"

titre "6. LA POSTURE D'ATTESTATION N'EST PAS CHOISIE PAR LE PAQUET"
commencer
# **C'EST LA PROMESSE QUI COMPTE LE PLUS APRÈS LE PURGE.** `optional` laisse
# n'importe qui créer un compte sur cet annuaire. Un paquet qui la poserait par
# commodité livrerait la posture faible en silence.
# **ON NE REGARDE QUE CE QUI S'EXÉCUTE.** L'unité EXPLIQUE en commentaire
# pourquoi les accolades seraient fausses ; chercher la forme fautive sans
# retirer les commentaires condamnerait l'explication elle-même.
grep -v '^#' paquet/asl-server.service > "$essai/unite-nue"
grep -q 'ASL_ATTESTATION' "$essai/unite-nue" \
    || rate "l'unité ne passe pas la posture par l'environnement"
grep -q '\${ASL_ATTESTATION}' "$essai/unite-nue" \
    && rate "les accolades donneraient un argument VIDE au lieu de le retirer"
grep -q '^Environment=ASL_ATTESTATION' "$essai/unite-nue" \
    && rate "l'unité DÉFINIT la posture — le paquet choisit à la place de l'exploitant"
# Le fragment d'exemple est dans la DOCUMENTATION, d'où rien ne le charge.
grep -q './usr/share/doc/asl-server/attestation.conf.exemple' "$essai/contenu" \
    || rate "le fragment d'exemple n'est pas expédié"

# **LA RÉPLICATION EST OPTIONNELLE, ET NON CHOISIE PAR LE PAQUET** (§8). Comme
# la posture : `$ASL_REPLICATION` non cité, vide par défaut, laisse la racine
# seule ; les clés n'existent pas au moment de l'installation.
grep -q 'ASL_REPLICATION' "$essai/unite-nue" \
    || rate "l'unité ne passe pas la réplication par l'environnement"
grep -q '\${ASL_REPLICATION}' "$essai/unite-nue" \
    && rate "les accolades donneraient un argument VIDE au lieu de le retirer"
grep -q '^Environment=ASL_REPLICATION' "$essai/unite-nue" \
    && rate "l'unité MET la racine en réplication — le paquet choisit à la place de l'exploitant"
grep -q './usr/share/doc/asl-server/replication.conf.exemple' "$essai/contenu" \
    || rate "le fragment de réplication n'est pas expédié"
# **L'AFFECTATION DU DROP-IN EST CITÉE EN ENTIER.** `Environment=` découpe sa
# ligne sur les espaces avant d'y lire des affectations : non citée, la
# variable ne vaudrait que `--peer`, et l'annuaire refuserait de démarrer —
# c'est arrivé sur un banc, quatre fois, avant qu'on comprenne.
grep -q '^Environment="ASL_REPLICATION=--peer .*"$' scripts/paquet.sh \
    || rate "le gabarit du drop-in de réplication ne cite pas l'affectation en entier"
# **L'IDENTITÉ EST UNE LIGNE FIXE, ET LA CHAÎNE D'HIER A DISPARU** (0.34.0,
# décision 58) : sans `--identity-key`, l'annuaire n'a rien à présenter.
grep -q -- '--identity-key %d/identity-key' "$essai/unite-nue" \
    || rate "l'unité ne lit pas la clé d'identité (par credential), sans laquelle rien ne démarre"
# **AUCUN FRAGMENT D'EXEMPLE NE REDONNE `--identity-key`** : l'annuaire refuse
# une redite au démarrage, et le fichier n'est plus lisible par le service.
awk "/<<'EXEMPLE'/{d=1;next} /^EXEMPLE\$/{d=0} d" scripts/paquet.sh | grep -v '^#' \
    | grep -q -- '--identity-key' \
    && rate "un fragment d'exemple redonne --identity-key — l'annuaire le refuserait"
grep -qE -- '\$ASL_TLS|--certificate|--peer-ca' "$essai/unite-nue" \
    && rate "l'unité passe encore un réglage de la forme d'hier"

# **L'ATTESTATION ANDROID EST OPTIONNELLE, ET AUCUNE RACINE N'EST ÉPINGLÉE PAR
# LE PAQUET** (C19). `$ASL_ANDROID` non cité, vide par défaut ; la racine de
# Google est dans la DOCUMENTATION, d'où rien ne la lit.
grep -q 'ASL_ANDROID' "$essai/unite-nue" \
    || rate "l'unité ne passe pas les réglages Android par l'environnement"
grep -q '\${ASL_ANDROID}' "$essai/unite-nue" \
    && rate "les accolades donneraient un argument VIDE au lieu de le retirer"
grep -q '^Environment=ASL_ANDROID' "$essai/unite-nue" \
    && rate "l'unité ÉPINGLE des racines — le paquet choisit à la place de l'exploitant"
grep -q './usr/share/doc/asl-server/android.conf.exemple' "$essai/contenu" \
    || rate "le fragment Android n'est pas expédié"
grep -q './usr/share/doc/asl-server/racines-android/google.pem' "$essai/contenu" \
    || rate "la racine de Google n'est pas expédiée en exemple"
grep -qE './etc/asl-server/racines-android' "$essai/contenu" \
    && rate "une racine posée sous /etc serait épinglée par le paquet"
grep -q '^Environment="ASL_ANDROID=--android-roots .*"$' scripts/paquet.sh \
    || rate "le gabarit du drop-in Android ne cite pas l'affectation en entier"

# **LES NOTIFICATIONS SONT OPTIONNELLES, ET AUCUNE AUTORITÉ N'EST ÉPINGLÉE
# PAR LE PAQUET** (`protocole.md` §2.2). `$ASL_POUSSEE` non cité, vide par
# défaut : sans lui, rien ne part.
grep -q 'ASL_POUSSEE' "$essai/unite-nue" \
    || rate "l'unité ne passe pas --push-roots par l'environnement"
grep -q '\${ASL_POUSSEE}' "$essai/unite-nue" \
    && rate "les accolades donneraient un argument VIDE au lieu de le retirer"
grep -q '^Environment=ASL_POUSSEE' "$essai/unite-nue" \
    && rate "l'unité ÉPINGLE des autorités de poussée — le paquet choisit à la place de l'exploitant"
grep -q './usr/share/doc/asl-server/poussee.conf.exemple' "$essai/contenu" \
    || rate "le fragment des notifications n'est pas expédié"
grep -q '^Environment="ASL_POUSSEE=--push-roots .*"$' scripts/paquet.sh \
    || rate "le gabarit du drop-in des notifications ne cite pas l'affectation en entier"

# **ET LA TABLE DU PARE-FEU NON PLUS N'EST PAS CHARGÉE.** Un paquet qui la
# poserait sous `/etc/nftables.conf` fermerait des ports sur une machine qu'il ne
# connaît pas — à commencer, si elle est mal relue, par celui du `ssh`.
grep -q './usr/share/doc/asl-server/nftables-asl.conf' "$essai/contenu" \
    || rate "la table d'exemple n'est pas expédiée"
grep -qE './etc/(nftables|nftables.d)' "$essai/contenu" \
    && rate "une table posée sous /etc serait CHARGÉE au démarrage"
# Elle doit ouvrir le 22 : une table qui ne le ferait pas est une machine perdue.
grep -q 'tcp dport 22 accept' paquet/nftables-asl.conf \
    || rate "la table n'ouvre pas le port du ssh"
grep -q 'udp dport 6630 accept' paquet/nftables-asl.conf \
    || rate "la table n'ouvre pas le port de l'annuaire"
# La plage de l'écho (décision 105) : sans elle, la sonde de l'annuaire
# butte sur le pare-feu de la racine même.
grep -q 'udp dport 6631-6639 accept' paquet/nftables-asl.conf \
    || rate "la table n'ouvre pas la plage de l'écho"
# **ICMPv6 EST OBLIGATOIRE** : le bloquer casse la découverte de voisins et la
# découverte de MTU, c'est-à-dire IPv6.
grep -q 'nd-neighbor-solicit' paquet/nftables-asl.conf \
    || rate "la table ne laisse pas passer la découverte de voisins"
grep -q 'packet-too-big' paquet/nftables-asl.conf \
    || rate "la table ne laisse pas passer « paquet trop gros » — trou noir de MTU"
grep -q './etc/systemd/system/asl-server.service.d/' "$essai/contenu" \
    && rate "un fragment posé sous /etc serait CHARGÉ"
conclure "la posture reste à décider, et le modèle est dans la documentation"

titre "7. AUCUN script de mainteneur (C22)"
commencer
# **RIEN NE S'EXÉCUTE EN ROOT À L'INSTALLATION.** Le compte est dynamique (plus
# d'`adduser`), la clé arrive par credential (plus de `chown`), et ce que les
# scripts imprimaient est dans la documentation. Un script qui réapparaîtrait
# ici serait du code que personne n'a demandé.
install -d "$essai/CONTROLE"
dpkg-deb --control "$paquet" "$essai/CONTROLE"
for script in preinst postinst prerm postrm config triggers; do
    [ -e "$essai/CONTROLE/$script" ] \
        && rate "le paquet porte un \`$script\` — C22 : aucun, ou un exec vers le binaire"
done
grep -q 'adduser\|useradd' scripts/paquet.sh \
    && rate "paquet.sh crée encore un compte — l'unité est sous DynamicUser (C21)"
conclure "control seul"

titre "8. LE PURGE NE DÉPOSSÈDE PERSONNE"
commencer
# **C'EST LE CONTRÔLE QUI COMPTE LE PLUS.** L'entrepôt porte des comptes, des
# machines et des autorisations ; la clé, un secret. Sans `postrm`, rien ne les
# efface — encore faut-il que le paquet ne les POSSÈDE pas : `dpkg --purge`
# efface ce qui est à lui.
grep -qE ' \./var/' "$essai/contenu" \
    && rate "le paquet pose quelque chose sous /var — un purge l'effacerait"
grep -qE ' \./etc/asl-server/.' "$essai/contenu" \
    && rate "le paquet pose un fichier sous /etc/asl-server — un purge l'effacerait, et ce serait une clé choisie par le paquet"
grep -q '/var/lib/private/asl-server' paquet/retrait.txt \
    || rate "retrait.txt ne dit pas ce qui survit au purge"
conclure "l'entrepôt et la clé n'appartiennent pas au paquet, et retrait.txt le DIT"

titre "9. le paquet n'active ni ne démarre le service"
commencer
# Il lui manque exprès la posture et la clé : l'activer ferait échouer le service
# à chaque démarrage, et apprendrait à l'exploitant que cet échec est normal.
# Sans script, il ne pourrait le faire qu'en posant un lien `.wants/`.
grep -q '\.wants/' "$essai/contenu" \
    && rate "un lien .wants/ — le paquet activerait le service"
# /etc/asl-server : 0755 root:root (la clé n'est plus lue par un groupe).
grep -qE '^drwxr-xr-x root/root .* \./etc/asl-server/$' "$essai/contenu" \
    || rate "/etc/asl-server n'est pas 0755 root:root"
conclure "installé, ni activé ni démarré"

titre "10. ce qu'on déballe s'exécute, et connaît les options de la SOURCE"
commencer
# UN PAQUET QUI S'INSTALLE ET DONT LE BINAIRE NE PART PAS n'a rien installé.
if ! "$essai/deballe/usr/bin/asl-server" --help > "$essai/aide" 2>&1; then
    rate "le binaire empaqueté ne s'exécute pas :
$(cat "$essai/aide")"
fi
# **CE QUI COMPTE N'EST PAS QU'IL SOIT IDENTIQUE À `target/release`** — il l'est
# par construction. Ce qui compte est qu'il corresponde à la SOURCE : un binaire
# vieux de quelques heures s'exécute très bien et ignore les options ajoutées
# depuis. On confronte donc les bras de `match` de l'analyseur à son aide.
#
# **L'AIDE SE LIT UNE FOIS** : un `--help | grep -q` par option est une course au
# `SIGPIPE`, qui rend un faux échec sous charge.
for drapeau in $(grep -oE '"--[a-z]+" =>' crates/asl-server/src/reglages.rs \
        | tr -d '">=' | tr -d ' '); do
    grep -qF -- "$drapeau" "$essai/aide" \
        || rate "le binaire empaqueté ignore $drapeau, que la source connaît"
done
conclure "il part, et son aide dit tout ce que la source lit"

titre "11. la marche à suivre écrite existe vraiment"
commencer
# CE QUE LA DOCUMENTATION NOMME EST CE QUE L'EXPLOITANT RECOPIE.
for fichier in installation.txt retrait.txt; do
    cmp -s "paquet/$fichier" "$essai/deballe/usr/share/doc/asl-server/$fichier" \
        || rate "$fichier n'est pas expédié tel quel dans /usr/share/doc/asl-server"
done
for chemin in /usr/share/doc/asl-server/attestation.conf.exemple \
        /usr/share/doc/asl-server/android.conf.exemple \
        /usr/share/doc/asl-server/poussee.conf.exemple \
        /usr/share/doc/asl-server/replication.conf.exemple \
        /usr/share/doc/asl-server/nftables-asl.conf \
        /usr/share/doc/asl-server/racines-android/google.pem; do
    grep -qF "$chemin" paquet/installation.txt \
        || rate "installation.txt ne nomme pas $chemin"
    [ -f "$essai/deballe$chemin" ] || rate "$chemin est nommé mais n'est pas expédié"
done
# La clé que l'on fait frapper est celle que l'unité passe par credential.
grep -qF 'asl-server --new-identity-key' paquet/installation.txt \
    || rate "installation.txt ne dit pas comment frapper la clé"
grep -qF -- '-m 0600 "$k/identite.key" /etc/asl-server/identite.key' paquet/installation.txt \
    || rate "installation.txt n'installe pas la clé en 0600 sous /etc/asl-server/identite.key, que l'unité lit"
# Ce que les scripts faisaient, et que l'exploitant fait désormais.
grep -qF 'systemctl daemon-reload' paquet/installation.txt \
    || rate "installation.txt ne dit pas de recharger systemd après une mise à jour"
grep -qF 'systemctl disable --now asl-server' paquet/installation.txt \
    || rate "installation.txt ne dit pas d'arrêter le service avant un retrait"
grep -qF 'systemctl disable --now asl-server' paquet/retrait.txt \
    || rate "retrait.txt ne dit pas d'arrêter le service avant un retrait"
conclure "chaque chemin écrit est un chemin qui existe"

if [ "$fautes" -ne 0 ]; then
    printf '\nÉCHEC : %s contrôle(s) du paquet n'"'"'ont pas passé.\n' "$fautes" >&2
    exit 1
fi
printf '\nOK : le paquet pose ce qu'"'"'il dit poser, ne choisit pas la posture,\n'
printf '     et le purge ne dépossède personne.\n'
