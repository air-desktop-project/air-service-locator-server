#!/usr/bin/env bash
#
# Construit le paquet Debian de l'annuaire.
#
# **LA CIBLE DE DÉPLOIEMENT EST UBUNTU**, et c'est elle qui décide du format.
# Debian et Ubuntu partagent `dpkg`, la charte et l'emplacement des unités
# systemd ; ce paquet vaut donc pour les deux, mais c'est la seconde qu'il vise.
#
# ── IL N'ÉCRIT PAS L'UNITÉ, IL L'INSTALLE ───────────────────────────────────
#
# L'unité vit dans `paquet/asl-server.service`, versionnée et relisible. La
# recopier ici donnerait deux textes à maintenir, et c'est celui qu'on oublie
# qui finirait sur la machine.
#
# ── CE QUE CE PAQUET NE FAIT DÉLIBÉRÉMENT PAS ───────────────────────────────
#
# Il n'active ni ne démarre le service, et il lui manque exprès deux choses :
#
#   — `--attestation`, qui n'a pas de défaut (`protocole.md` §2.1) ;
#   — la clé d'identité, qu'un paquet ne frappe pas à la place de
#     l'exploitant (décision 58 : l'annuaire ne présente qu'elle).
#
# Un paquet qui démarrerait un service voué à échouer apprendrait à l'exploitant
# que les échecs de ce service sont normaux.
#
# ── ET IL N'EFFACE JAMAIS L'ANNUAIRE ────────────────────────────────────────
#
# Voir `postrm` : même `dpkg --purge` laisse `/var/lib/asl-server` en place. Il
# porte les comptes, les machines et les autorisations que des humains ont
# accordées — un paquet qui les efface sur une commande de nettoyage est un
# paquet qui dépossède des gens de leur compte.
set -euo pipefail

depot=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$depot"

version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
sortie="."
construire=1
architecture=$(dpkg --print-architecture 2>/dev/null || echo amd64)

while [ $# -gt 0 ]; do
    case "$1" in
        --version) version="${2-}"; shift 2 ;;
        --output) sortie="${2-}"; shift 2 ;;
        --no-build) construire=0; shift ;;
        --help|-h)
            sed -n '3,31p' "$0" | sed 's/^# \{0,1\}//'
            exit 0 ;;
        # Les anciens noms, en français : refusés, en disant le nouveau.
        --sortie|--sans-construire|--aide)
            echo "paquet.sh : $1 a été renommé — les options sont en anglais : --output, --no-build, --help" >&2; exit 2 ;;
        *) echo "paquet.sh : option inconnue : $1" >&2; exit 2 ;;
    esac
done

dit() { printf '  %s\n' "$*"; }
titre() { printf '\n── %s %s\n' "$1" "$(printf '─%.0s' $(seq 1 $((70 - ${#1}))))"; }

titre "contrôles préalables"
# **ON REFUSE PLUTÔT QUE DE BRICOLER.** Un `.deb` se fabrique aussi à la main
# avec `ar` et `tar` ; le résultat serait subtilement différent de ce que `dpkg`
# attend, et le défaut se découvrirait sur la machine de quelqu'un.
for outil in dpkg-deb dpkg-shlibdeps; do
    if ! command -v "$outil" > /dev/null 2>&1; then
        echo "paquet.sh : \`$outil\` est absent — il vient du paquet \`dpkg-dev\`" >&2
        exit 1
    fi
done
dit "dpkg-deb et dpkg-shlibdeps sont là"

if [ "$construire" -eq 1 ]; then
    titre "construction"
    cargo build --release --bin asl-server
    dit "binaire construit en release"
fi

if [ ! -x target/release/asl-server ]; then
    echo "paquet.sh : target/release/asl-server est absent" >&2
    exit 1
fi

arbre=$(mktemp -d)
trap 'rm -rf "$arbre"' EXIT

titre "arborescence"
# `/usr/bin` et non `/usr/local` : ce dernier appartient à l'administrateur
# (§9.1.2 de la charte Debian), et un paquet n'y a rien à faire.
install -D -m 0755 target/release/asl-server "$arbre/usr/bin/asl-server"

# **`/usr/lib` ET NON `/lib`** : sur un système à `/usr` fusionné — toute Debian
# depuis bookworm, toute Ubuntu depuis 21.04 — `/lib` EST un lien vers
# `/usr/lib`, et expédier sous l'alias oblige `dpkg` à le démêler.
#
# **ET NON `/etc/systemd/system`**, qui est réservé à ce que l'administrateur
# écrit lui-même : y poser un fichier de paquet lui retirerait l'endroit d'où il
# peut passer devant.
install -D -m 0644 paquet/asl-server.service \
    "$arbre/usr/lib/systemd/system/asl-server.service"

# Le répertoire des clés. Le PAQUET le crée, mais n'y met rien : une clé
# d'identité frappée par un paquet serait une clé que personne n'a choisie.
install -d -m 0750 "$arbre/etc/asl-server"

install -d -m 0755 "$arbre/usr/share/doc/asl-server"
install -m 0644 LICENSE "$arbre/usr/share/doc/asl-server/copyright"

# **LA TABLE DU PARE-FEU VA DANS LA DOCUMENTATION, ET N'EST PAS CHARGÉE.**
# Un paquet qui poserait un pare-feu déciderait de ce qui entre sur une machine
# qu'il ne connaît pas — et la première chose qu'il fermerait, c'est la porte par
# laquelle on vient le corriger. Elle porte sa propre marche à suivre, filet de
# sécurité compris.
install -m 0644 paquet/nftables-asl.conf \
    "$arbre/usr/share/doc/asl-server/nftables-asl.conf"

# **LE FRAGMENT D'EXEMPLE VA DANS LA DOCUMENTATION, ET NON DANS `/etc`.**
# Posé sous `/etc/systemd/system/asl-server.service.d/`, il serait CHARGÉ — et
# le paquet aurait choisi la posture d'attestation à la place de l'exploitant,
# ce que toute cette affaire s'emploie à éviter.
cat > "$arbre/usr/share/doc/asl-server/attestation.conf.exemple" <<'EXEMPLE'
# À copier sous /etc/systemd/system/asl-server.service.d/attestation.conf,
# APRÈS avoir choisi laquelle des deux postures vous tenez.
#
#   required  — conforme à protocole.md §2.1, et AUCUN appareil ne pourra
#               s'enrôler tant que la vérification n'est pas écrite.
#   optional  — n'importe qui peut créer un compte sur cet annuaire.
#
# Aucune des deux ne peut être choisie à votre place ; c'est pourquoi le
# service ne démarre pas tant que ce fragment n'existe pas.

[Service]
Environment=ASL_ATTESTATION=optional
EXEMPLE
chmod 0644 "$arbre/usr/share/doc/asl-server/attestation.conf.exemple"

# **LE FRAGMENT DE RÉPLICATION VA DANS LA DOCUMENTATION, ET NON DANS `/etc`.**
# Comme celui de l'attestation : posé sous le drop-in, il mettrait la racine en
# réplication à la place de l'exploitant, avec des clés qui n'existent pas
# encore. Vide, `$ASL_REPLICATION` laisse la racine SEULE — le cas nominal d'un
# banc isolé (docs/replication.md §8).
cat > "$arbre/usr/share/doc/asl-server/replication.conf.exemple" <<'EXEMPLE'
# À copier sous /etc/systemd/system/asl-server.service.d/replication.conf,
# APRÈS avoir frappé l'identité de CETTE racine et posé la clé publique de
# l'autre. La procédure complète est dans le README (« Mettre deux bancs en
# réplication ») et dans docs/replication.md §8.
#
#   1. L'identité de cette racine existe déjà : l'unité la lit en
#      /etc/asl-server/identite.key, et le service ne démarre pas sans elle.
#   2. Échangez les .pub entre les deux bancs : celle de l'autre va en
#      /etc/asl-server/pair.pub. C'est elle, et elle seule, qui fait croire
#      l'autre racine — aucune autorité, aucun nom (décision 58).
#   3. Remplissez la ligne ci-dessous — l'affectation ENTIÈRE entre guillemets :
#      `Environment=` découpe sa ligne sur les espaces avant d'y lire des
#      affectations, et sans eux la variable ne vaudrait que `--peer`.
#      Les guillemets sont pour systemd ; c'est le `$ASL_REPLICATION` de
#      l'unité, non cité, qui découpe ensuite la valeur en arguments —, puis
#      `systemctl restart asl-server`.
#
# Vide, cette variable laisse la racine SEULE : ce n'est pas un défaut.

[Service]
Environment="ASL_REPLICATION=--peer [2001:db8::2]:6630 --peer-key /etc/asl-server/pair.pub"
EXEMPLE
chmod 0644 "$arbre/usr/share/doc/asl-server/replication.conf.exemple"

# **LES RACINES D'ATTESTATION ANDROID VONT DANS LA DOCUMENTATION, ET NE SONT
# PAS ÉPINGLÉES** (C19). L'annuaire ne fait confiance qu'aux fichiers que
# `--android-roots` nomme ; expédier celle de Google sous `/usr/share/doc`,
# c'est la mettre à portée de main sans la choisir à la place de l'exploitant.
install -d -m 0755 "$arbre/usr/share/doc/asl-server/racines-android"
install -m 0644 paquet/racines-android/google.pem \
    "$arbre/usr/share/doc/asl-server/racines-android/google.pem"

cat > "$arbre/usr/share/doc/asl-server/android.conf.exemple" <<'EXEMPLE'
# À copier sous /etc/systemd/system/asl-server.service.d/android.conf,
# APRÈS avoir choisi quelles racines d'attestation vous épinglez.
#
# L'attestation de clé d'Android (protocole.md §2.1, C19) se vérifie hors
# ligne, contre des racines qui sont des fichiers — celle de Google pour les
# Android certifiés, expédiée en exemple ici même :
#   /usr/share/doc/asl-server/racines-android/google.pem
# (vérifiez son empreinte, écrite en tête du fichier). Copiez-la, ou une
# autre, sous /etc/asl-server/, et nommez-la ci-dessous ; `--android-roots`
# se répète pour en épingler plusieurs.
#
# Les trois réglages se donnent ensemble, ou pas du tout :
#   --android-roots  <PEM>         la ou les racines épinglées
#   --android-app    <paquet>      org.airdesktop.servicelocator
#   --android-signer <SHA-256 hex> l'empreinte d'un certificat qui signe une de
#                                  nos builds (apksigner verify --print-certs) —
#                                  celle de la build de DÉBOGAGE ci-dessous ; la
#                                  build de release en a une AUTRE.
#
# **`--android-signer` SE RÉPÈTE, ET N'IMPORTE LAQUELLE SUFFIT** (décision 109,
# 0.46.0). Il en faut au moins une. Le jour où l'app est publiée sur le Play
# Store, il en faut DEUX : le magasin **resigne l'APK avec la clé de Google**
# (« Play App Signing »), et l'attestation d'une app installée depuis le magasin
# porte l'empreinte de Google, pas la nôtre. La seconde se lit dans la Google
# Play Console, *Test and release → Setup → App signing*, comme empreinte
# SHA-256 du **certificat de signature de l'app** — et non du certificat de la
# clé de téléversement. Chacune reste épinglée : rien n'est deviné, et une
# troisième est refusée. Un `--android-signer <empreinte>` de plus s'ajoute
# alors à la fin de la ligne ci-dessous, sur la MÊME ligne : `Environment=` ne
# connaît pas la continuation.
#
# L'affectation ENTIÈRE entre guillemets, comme pour la réplication :
# `Environment=` découpe sa ligne sur les espaces avant d'y lire des
# affectations. C'est le `$ASL_ANDROID` de l'unité, non cité, qui découpe
# ensuite la valeur en arguments —, puis `systemctl restart asl-server`.
#
# Vide, cette variable laisse la racine refuser les attestations Android, en
# le disant au journal : ce n'est pas un défaut.

[Service]
Environment="ASL_ANDROID=--android-roots /etc/asl-server/racines-android/google.pem --android-app org.airdesktop.servicelocator --android-signer 5ea316f1b50f2ce54b8225aba85ff5cc8238a710b8fae44b4f3a195aadeb5f68"
EXEMPLE
chmod 0644 "$arbre/usr/share/doc/asl-server/android.conf.exemple"

# **LES RACINES DE POUSSÉE NE SONT PAS ÉPINGLÉES NON PLUS** (`protocole.md`
# §2.2, C19) : le drop-in nomme un fichier que l'exploitant choisit. Rien n'est
# téléchargé ni expédié — le paquet de certificats de la distribution est déjà
# sur la machine, et c'est lui que le modèle nomme.
cat > "$arbre/usr/share/doc/asl-server/poussee.conf.exemple" <<'EXEMPLE'
# À copier sous /etc/systemd/system/asl-server.service.d/poussee.conf, pour
# que les autorisations accordées réveillent les appareils du bénéficiaire
# (protocole.md §2.2, « Les notifications »).
#
# `--push-roots <PEM>` nomme les autorités contre lesquelles l'annuaire vérifie
# le certificat d'un serveur de poussée UnifiedPush — ntfy.sh, ou celui que
# l'utilisateur héberge. Pour joindre les serveurs publics, le paquet de
# certificats de la distribution suffit (paquet `ca-certificates`) :
#   /etc/ssl/certs/ca-certificates.crt
# Rien n'est téléchargé ; un serveur privé sous votre propre autorité se
# joint en nommant un fichier qui la porte.
#
# C'est le seul appel sortant d'une racine en dehors de son pair : un POST
# VIDE, TLS 1.3 seulement, cinq secondes, une tentative, et jamais vers une
# adresse qui n'est pas unicast globale. Le pare-feu doit laisser sortir TCP
# vers le port 443.
#
# **DÉPLOYEZ LES DEUX RACINES AVANT QU'UN APPAREIL DÉPOSE UN POINT** : une
# racine d'avant 0.19.0 refuse l'opération `point-de-poussee` (genre 20), et
# fermerait la voie de réplication en le disant.
#
# L'affectation ENTIÈRE entre guillemets, comme pour la réplication, puis
# `systemctl restart asl-server`.
#
# Vide, cette variable laisse la racine sans notification, en le disant au
# démarrage ; `GET /v1/nouvelles` reste servi.

[Service]
Environment="ASL_POUSSEE=--push-roots /etc/ssl/certs/ca-certificates.crt"
EXEMPLE
chmod 0644 "$arbre/usr/share/doc/asl-server/poussee.conf.exemple"
dit "binaire, unité, /etc/asl-server, racines et tables d'exemple, documentation"

titre "dépendances, calculées et non devinées"
# **`dpkg-shlibdeps` LIT LE BINAIRE.** Écrire `libc6 (>= 2.34)` à la main serait
# vrai le jour où on l'écrit, et faux à la première mise à jour de la chaîne de
# compilation — exactement la dérive que ce dépôt passe son temps à traquer.
install -d -m 0755 "$arbre/debian"
printf 'Source: asl-server\n\nPackage: asl-server\nArchitecture: any\n' \
    > "$arbre/debian/control"
if ! depends=$(cd "$arbre" && dpkg-shlibdeps -O --ignore-missing-info \
    usr/bin/asl-server 2>"$arbre/debian/plainte" \
    | sed 's/^shlibs:[A-Za-z]*=//'); then
    echo "paquet.sh : \`dpkg-shlibdeps\` a refusé :" >&2
    sed 's/^/    /' "$arbre/debian/plainte" >&2
    exit 1
fi
rm -rf "$arbre/debian"
if [ -z "$depends" ]; then
    echo "paquet.sh : aucune dépendance calculée — c'est invraisemblable" >&2
    exit 1
fi
dit "$depends"

titre "métadonnées et scripts de mainteneur"
install -d -m 0755 "$arbre/DEBIAN"
taille=$(du -sk --exclude=DEBIAN "$arbre" | cut -f1)
cat > "$arbre/DEBIAN/control" <<CONTROL
Package: asl-server
Version: $version
Section: net
Priority: optional
Architecture: $architecture
Depends: $depends
Installed-Size: $taille
Maintainer: Thierry Delhaise <thierry.delhaise@gmail.com>
Homepage: https://github.com/air-desktop-project/air-service-locator-server
Description: annuaire federe de services reseau, ecrit en Rust
 Un daemon prend le port que le systeme lui donne, l'ANNONCE, et ses clients le
 CHERCHENT : aucun n'a besoin d'un port fixe. HTTP/3 sur QUIC, IPv6 d'abord, et
 la connexion EST le bail.
 .
 Le paquet n'active ni ne demarre le service : il lui manque la posture
 d'attestation, qui n'a pas de defaut, et la cle d'identite, qu'un paquet ne
 frappe pas a la place de l'exploitant. Voir /usr/share/doc/asl-server/.
CONTROL

cat > "$arbre/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e

case "$1" in
    configure)
        # LE COMPTE EST SYSTÈME, SANS INTERPRÉTEUR ET SANS MOT DE PASSE : rien
        # ne doit pouvoir s'y connecter, il n'existe que pour porter le service.
        if ! getent passwd asl-server > /dev/null 2>&1; then
            adduser --system --group --no-create-home \
                --home /var/lib/asl-server --shell /usr/sbin/nologin \
                --quiet asl-server || true
        fi
        # **LA CLÉ PRIVÉE SE LIT PAR LE GROUPE, ET PAR PERSONNE D'AUTRE.**
        # Le répertoire appartient à root : le service la LIT, il n'a aucune
        # raison de pouvoir la remplacer.
        chown root:asl-server /etc/asl-server
        chmod 0750 /etc/asl-server
        ;;
esac

#DEBHELPER#

if [ -d /run/systemd/system ]; then
    systemctl daemon-reload > /dev/null 2>&1 || true
fi

# ON N'ACTIVE RIEN, ET ON DIT POURQUOI.
if [ "$1" = "configure" ] && [ -z "${2-}" ]; then
    cat <<'SUITE'

asl-server est installé, mais NI ACTIVÉ NI DÉMARRÉ : il lui manque deux choses
qu'un paquet ne peut pas décider.

  1. la posture d'attestation — `required` refuse tous les enrôlements tant que
     la vérification n'est pas écrite ; `optional` laisse n'importe qui créer un
     compte. Choisissez, puis :

         systemctl edit asl-server
         # [Service]
         # Environment=ASL_ATTESTATION=optional

     Le modèle : /usr/share/doc/asl-server/attestation.conf.exemple

     Pour vérifier l'attestation de clé des Android (facultatif, C19) : les
     racines à épingler, le paquet et l'empreinte de signature de l'app —
     modèle et racine de Google en exemple :

         /usr/share/doc/asl-server/android.conf.exemple
         /usr/share/doc/asl-server/racines-android/google.pem

     Pour que les autorisations réveillent les appareils (facultatif) : les
     autorités des serveurs de poussée — le paquet de la distribution suffit :

         /usr/share/doc/asl-server/poussee.conf.exemple

  2. la clé d'identité de cet annuaire — il ne présente que le certificat
     qu'elle signe (décision 58) ; le geste imprime le n-… qu'on en déduit :

         asl-server --new-identity-key /etc/asl-server/identite.key
         chown root:asl-server /etc/asl-server/identite.key*
         chmod 0640 /etc/asl-server/identite.key

  3. le pare-feu, APRÈS l'avoir relu — il porte son propre filet de sécurité :

         /usr/share/doc/asl-server/nftables-asl.conf

  4. puis :

         systemctl enable --now asl-server

SUITE
fi

exit 0
POSTINST

cat > "$arbre/DEBIAN/prerm" <<'PRERM'
#!/bin/sh
set -e

# ON ARRÊTE AVANT DE RETIRER LES FICHIERS. Sans cela, le service tournerait sur
# un binaire effacé jusqu'au prochain redémarrage — et son journal parlerait
# d'une version qui n'est plus là.
if [ "$1" = "remove" ] && [ -d /run/systemd/system ]; then
    systemctl stop asl-server > /dev/null 2>&1 || true
fi

#DEBHELPER#

exit 0
PRERM

cat > "$arbre/DEBIAN/postrm" <<'POSTRM'
#!/bin/sh
set -e

if [ -d /run/systemd/system ]; then
    systemctl daemon-reload > /dev/null 2>&1 || true
fi

#DEBHELPER#

# ── L'ANNUAIRE SURVIT AU PURGE, ET C'EST DÉLIBÉRÉ ───────────────────────────
#
# `dpkg --purge` efface la configuration d'un paquet. Ici, /var/lib/asl-server
# ne porte AUCUNE configuration — il porte des comptes, des machines, et les
# autorisations que des humains se sont accordées. Les effacer déposséderait des
# gens de leur compte sur une commande dont ce n'est pas l'objet.
#
# La clé privée non plus : elle a été posée par l'exploitant, et l'effacer sur
# un `purge` détruirait un secret que personne n'a demandé à détruire.
if [ "$1" = "purge" ]; then
    if [ -d /var/lib/asl-server ] || [ -d /etc/asl-server ]; then
        cat <<'RESTE'

asl-server : /var/lib/asl-server ET /etc/asl-server ONT ÉTÉ LAISSÉS EN PLACE.

Le premier porte les comptes, les machines et les autorisations ; le second,
votre clé privée. Un `purge` n'est pas une raison de déposséder des gens de leur
compte ni de détruire un secret. Pour les effacer vous-même, en sachant ce que
vous effacez :

    rm -rf /var/lib/asl-server /etc/asl-server
    deluser --system asl-server

RESTE
    fi
fi

exit 0
POSTRM

chmod 0755 "$arbre/DEBIAN/postinst" "$arbre/DEBIAN/prerm" "$arbre/DEBIAN/postrm"
dit "control, postinst, prerm, postrm"

titre "assemblage"
# **LA RACINE DU PAQUET EST `/`**, et son mode s'appliquerait à `/`.
# `mktemp -d` crée en 0700, ce qui est juste pour un répertoire jetable et
# catastrophique pour la racine d'un système.
chmod 0755 "$arbre"
mkdir -p "$sortie"
nom="$sortie/asl-server_${version}_${architecture}.deb"
# `--root-owner-group` : sans lui, les fichiers du paquet appartiendraient au
# compte qui l'a construit, dont le numéro ne veut rien dire ailleurs.
dpkg-deb --root-owner-group --build "$arbre" "$nom" > /dev/null
dit "$nom"

printf '\nOK : %s (%s)\n' "$nom" "$(du -h "$nom" | cut -f1)"
