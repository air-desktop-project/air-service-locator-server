# air-service-locator-server

Le service d'**air-service-locator** : un annuaire de daemons réseau, écrit en
Rust.

> ## État : une arborescence, et rien d'autre
>
> **Ce dépôt ne sert rien.** Il compile, il est formaté, il est linté, et il
> porte deux gates de CI — mais ses huit crates sont des coquilles qui ne
> contiennent que leur intention.
>
> C'est délibéré. L'arborescence a été posée AVANT les spécifications, et
> `docs/` consigne ce qui n'est pas décidé plutôt que d'inventer ce qui l'aurait
> été. Le binaire `asl-server` le dit lui-même quand on le lance, plutôt que de
> démarrer une boucle vide qui aurait l'air de servir.

## Ce que les spécifications ont arrêté

Elles sont écrites, dans [`docs/`](docs/). Les quatre décisions qui gouvernent
tout le reste :

- **IPv6 d'abord, IPv4 en repli.** Ce n'est pas une préférence : une machine
  avec une IPv6 publique n'est derrière aucun NAT et tient l'exigence de
  joignabilité sans rien faire. Le NAT est le cas dégradé d'IPv4.
- **HTTP/3 sur QUIC, connexion tenue.** Le daemon garde une connexion ouverte ;
  la connexion *est* le bail. Un arrêt propre devient instantané, et l'annuaire
  peut parler au daemon.
- **L'accès est une arête entre deux comptes**, jamais un jeton porteur. Rien ne
  se lit anonymement.
- **Des clés, et rien d'autre.** Aucun mot de passe, aucun secret partagé : une
  machine détient une paire Ed25519 générée sur place dont la partie privée ne
  sort jamais, un téléphone détient une clé dans son matériel sécurisé.
- **Aucune donnée personnelle hébergée.** Ni courriel, ni numéro, ni nom. La
  seule exception est un **alias public**, facultatif, qui sert à être retrouvé
  et ne rend qu'un identifiant.
- **La pile QUIC et HTTP/3 est celle d'`air-mail-server`**, réutilisée et jamais
  réécrite — elle est transplantable parce qu'elle a été écrite comme un codec
  sans entrée-sortie. Elle migrera dans `air`.
- **Une seule toolchain, celle d'Air** : Rust **1.100.1**, une stable épinglée
  exactement (ADR-207 d'Air). Ce dépôt n'emploie aucune fonction instable ; deux
  outils seulement — `check-sans-c.sh` et le fuzz — passent une option `-Z`, par
  `RUSTC_BOOTSTRAP=1` posé sur leur seule commande. N'importe quelle stable
  suffirait au code — et c'est justement pour cela que la contrainte se violerait
  par inadvertance.
- **L'annuaire n'affirme jamais ce qu'il n'a pas mesuré.** Le mot « en ligne »
  n'apparaît nulle part : `annoncé`, `joignable` (avec sa date), `parti`.

Et il y a **plusieurs annuaires**. Deux racines, sur deux adresses IPv6 dont les
clés sont inscrites dans le code, servent de **registre et d'entremetteur** : un
annuaire neuf s'y fait recenser, ce qui ne lui donne accès à rien. **La confiance
est ensuite bilatérale**, acceptée par les deux administrateurs concernés, et
chacun choisit ce qu'il réplique chez lui en suivant la chaîne de possession
([`docs/annuaires.md`](docs/annuaires.md)).

## Le problème

Un daemon qui écoute sur un port choisi au démarrage — parce qu'il en a demandé
un libre au système, ou parce qu'il en change — est un daemon que ses clients ne
savent plus joindre. Le réflexe est de figer un numéro de port ; il se paie en
collisions, en pare-feu à rouvrir, et en un service qui ne peut pas tourner deux
fois sur la même machine.

`air-service-locator` déplace la question. Le daemon obtient le port qu'il veut,
puis **l'annonce** ; ses clients **le demandent** avant de se connecter.

## Les acteurs

| Qui | Ce qu'il fait |
|---|---|
| **L'utilisateur** | Se crée un compte depuis l'application iOS ou Android. Obtient un identifiant public. |
| **La machine** | Déclarée par l'utilisateur, connue par un identifiant public. |
| **Le daemon** | Tourne sur la machine. Annonce son port au démarrage, rafraîchit tant qu'il vit. |
| **Le client** | Demande à l'annuaire où joindre le daemon. |
| **L'annuaire** | Ce dépôt. Tient l'état, et répond « en ligne » ou « hors ligne ». |

## Les quatre dépôts

| Dépôt | Ce qu'il porte |
|---|---|
| `air-service-locator-server` | Ce dépôt — le service, en Rust. **Et les spécifications.** |
| `air-service-locator-client` | La bibliothèque que les daemons lient, ses liaisons et l'utilitaire `asl`. |
| `air-service-locator-ios` | L'application iOS (Swift). |
| `air-service-locator-android` | L'application Android (Kotlin). |

**Le modèle et le protocole sont spécifiés ICI**, dans `docs/`, et les trois
autres dépôts y renvoient par lien. Quatre copies vieilliraient, et trois d'entre
elles en silence.

Les deux applications ne s'installent que sur des appareils capables de
confirmer localement l'identité de leur porteur — Face ID, Touch ID, ou leur
équivalent Android. **Cette confirmation a lieu sur l'appareil et n'en sort
pas** : ce que le serveur constate est une signature matérielle, jamais une
identité. La nuance est écrite là où elle s'applique,
`crates/asl-auth/src/lib.rs`.

## Le découpage

Trois étages, et la frontière entre le deuxième et le troisième est la seule qui
compte. Le raisonnement complet est en tête de [`Cargo.toml`](Cargo.toml).

| Étage | Crates | Ce qu'elles n'ont pas le droit de faire |
|---|---|---|
| 1. Grammaires | `asl-id`, `asl-proto`, `asl-api`, `asl-echo` | Ouvrir une socket, lire un fichier, regarder l'heure. |
| 2. Décisions | `asl-annuaire`, `asl-auth` | Attendre. Elles reçoivent l'heure, elles ne la demandent pas. |
| 3. Exécution | `asl-store`, `asl-loop-tokio` | Décider quoi que ce soit. |
| Binaire | `asl-server` | Avoir une logique à lui. |

`asl-client` **a quitté ce dépôt** pour `air-service-locator-client` : c'est un
produit à part, avec ses liaisons Python, Ruby, C++, Kotlin et Swift, son
utilitaire en ligne de commande, et ses contraintes d'ABI. Il tire d'ici
`asl-id` et `asl-proto`, et rien d'autre — la frontière de dépôt rend littérale
la règle qui n'était qu'un conseil.

## Les barrières

Neuf, plus la couverture et le fuzz. Elles n'étaient que quatre tant que le
graphe était vide : les autres n'avaient rien à mesurer, et un rapport vert qui
n'a rien examiné est un mensonge poli.

```sh
scripts/check-tout.sh     # tout : étages, pile, sans-C, clippy, essais, fuzz, couverture, format
scripts/check-dco.sh      # après avoir committé : DCO et paternité
scripts/check-version.sh  # après avoir committé : la version a changé, et toutes les crates la partagent
```

**Chaque PR change la version** (`CLAUDE.md`), et `check-version` la tient : une
PR dont `[workspace.package] version` est celle de `main` ne se merge pas.
`asl-server --version` dit la version et le commit du binaire ;
`GET /v1/version` la rend à qui interroge l'annuaire, avec sa **posture**
d'attestation (`required`, `optional` ou `invitation`) — de quoi savoir, avant
d'ouvrir un compte, s'il faut un code d'invitation.

L'ordre n'est pas arbitraire, et le formatage est en dernier : une faute de forme
ne doit pas cacher une faute de fond.

## Lancer un annuaire

```sh
cargo run -p asl-server -- --new-identity-key local/banc.key   # écrit .key (0600), .key.pub et
                                                               # .key.crt, imprime le n-…
cargo run -p asl-server -- \
    --store        local/annuaire.redb \
    --identity-key local/banc.key \
    --attestation  optional     # ou `required` : il n'y a pas de défaut
```

**L'annuaire ne présente QUE son certificat d'identité** (0.34.0, fin de la
transition, décision 58) : un certificat d'un maillon que sa clé signe
elle-même, frappé au démarrage. Un client le croit si la clé est celle qu'il
attend — ni autorité, ni nom, ni date (C20 : ASL fonctionne sans DNS).
`--certificate`, `--key` et tous les `--…-ca` ont été **retirés** : passés
encore, ils sont refusés, avec ce qu'il faut faire à la place.

**Deux racines qui se répliquent** (`docs/replication.md`) tiennent chacune sa
clé d'identité et la clé publique de l'autre — et c'est tout ce qui fait
croire l'autre :

```sh
cargo run -p asl-server -- … \
    --identity-key local/nitrogen.key \
    --peer         '[2001:db8::2]:6630' \
    --peer-key     local/argon.key.pub                # le .pub de l'AUTRE
```

**L'attestation de clé des Android** (`docs/protocole.md` §2.1, C19) se
vérifie hors ligne, contre des racines que VOUS épinglez — des fichiers PEM,
jamais un service appelé :

```sh
cargo run -p asl-server -- … \
    --android-roots  paquet/racines-android/google.pem \   # répétable
    --android-app    org.airdesktop.servicelocator \
    --android-signer 5ea316f1b50f2ce54b8225aba85ff5cc8238a710b8fae44b4f3a195aadeb5f68
```

Les trois vont ensemble, comme `--apple-app` et `--apple-environment` pour App
Attest. L'empreinte est celle du certificat qui signe la build de l'app
(`apksigner verify --print-certs`) — celle ci-dessus est la build de
**débogage** du Fairphone 5 ; la build de release en a une autre. Sans ces
réglages, un appareil qui présente une attestation Android est refusé, et le
journal d'exploitation dit pourquoi. `paquet/racines-android/google.pem` est la
racine de Google, telle que la capture réelle l'a rendue ; aucune n'est
épinglée par défaut.

**`--android-signer` se répète, et n'importe laquelle passe** (0.46.0, décision
109) : le Play Store **resigne l'APK avec la clé de Google** (« Play App
Signing »), donc une app installée depuis le magasin présente l'empreinte de
Google, et nos propres builds la nôtre. Épinglez les deux — la seconde se lit
dans la Google Play Console, *Test and release → Setup → App signing*, comme
empreinte SHA-256 du **certificat de signature de l'app** (et non de la clé de
téléversement). Il en faut toujours **au moins une**, et **ce n'est pas un
affaiblissement** : chacune est épinglée une par une, aucune n'est devinée, et
une troisième est refusée. Le démarrage les liste toutes
(`docs/attestation/capture-keystore.md`).

**Les notifications** (`docs/protocole.md` §2.2, **servies depuis 0.19.0**) :
une autorisation accordée sur CETTE racine réveille les appareils vivants du
bénéficiaire d'un `POST` **vide** vers le point UnifiedPush que chacun a
déposé, et écrit `{"quoi":"autorisation"}` sur les flux `GET /v1/nouvelles`
qu'ils tiennent ici. Aucun serveur d'Apple ni de Google n'est appelé :

```sh
cargo run -p asl-server -- … \
    --push-roots /etc/ssl/certs/ca-certificates.crt   # les autorités des serveurs de poussée
```

`--push-roots` se lit comme `--android-roots` : un fichier PEM
que VOUS désignez, rien de téléchargé, rien d'épinglé par défaut. **Pour
joindre ntfy.sh et les distributeurs publics, le paquet de certificats de la
distribution suffit** (`ca-certificates` sur Ubuntu) ; un distributeur
auto-hébergé sous votre propre autorité se joint en nommant un fichier qui la
porte. **Sans ce réglage, rien ne part** — ni résolution, ni connexion —, le
démarrage le dit, et `GET /v1/nouvelles` reste servi. C'est le seul appel
sortant d'une racine en dehors de son pair, et il est borné : le nom est
résolu à chaque envoi et **toutes** ses adresses doivent être unicast globales
(une seule adresse privée, de bouclage, de lien local… refuse l'envoi), la
connexion va à l'adresse vérifiée, TLS 1.3 seulement, cinq secondes, une
tentative, aucune redirection suivie ; un réveil par minute et par appareil,
soixante envois par minute et par hôte, huit en vol. Le journal
d'exploitation dit les points morts (`404`/`410`) et chaque refus des règles
d'adresse.

**Un annuaire LOCAL** (`docs/protocole.md` §3 ter, **servi depuis 0.28.0**) :
le même binaire, chez vous, inscrit auprès des racines (`--register`, puis
l'acceptation d'un administrateur des racines) et à qui vous avez confié un ou
plusieurs de vos domaines. Il fédère vers chaque racine :

```sh
cargo run -p asl-server -- --store … --attestation optional \
    --identity-key /etc/asl-server/identite.key \
    --federation '[2001:41d0:20a:900::1dd4]:6630' \
    --federation '[2001:41d0:20a:900::1d32]:6630' \
    --locator '[2001:db8:1234::10]:6630' --locator '192.0.2.10:6630'
```

**Ni certificat, ni autorité, ni nom DNS** (0.29.0, C20 : ASL fonctionne sans
DNS). `--identity-key` est la clé que les racines ont acceptée à
l'inscription : l'annuaire présente le certificat qu'elle signe elle-même,
frappé au démarrage. `--federation` se donne une fois par racine, par un
**locateur** — une adresse de la liste embarquée des racines, dont on attend
la clé ; `--federation <locateur>=<n-…>` dit l'identité d'un locateur hors de
la liste. Un locateur peut être un nom : il ne dit que **où** aller, jamais
**qui** l'on y croit.

**Où l'on joint la maison** (0.30.0, décision 57) : `--locator`, répétable,
quatre au plus, publié aux racines à chaque ouverture de la voie — le `421`
et `GET /v1/annuaires` les rendent à la place de l'adresse déclarée à
l'inscription. Aucun `--locator` retire ce qui était publié.

**Derrière une box, `--locator auto`** (0.35.0, décision 64) : l'annuaire
publie l'adresse IPv6 globale et stable de sa machine — ni temporaire, ni
dépréciée, ni lien local, ni ULA ; celle de l'interface de la route par
défaut, ou de `--locator auto:<interface>` —, au port où il écoute. Il la
relit toutes les dix secondes (`/proc/net/if_inet6`, Linux) : un préfixe que
l'opérateur renouvelle se dit au journal (`localisateur : A → B`) et part aux
racines aussitôt, sans redémarrer. Sans adresse candidate, rien n'est publié
et les racines gardent la dernière (`docs/annuaires.md` §2 quater). Les racines, elles,
servent `GET /v1/racines` : leur identité et leurs locateurs (décision 56).

**Une paire se règle des deux côtés** (0.36.0, décision 70) : chaque membre
d'un annuaire à deux membres nomme l'autre par `--peer <hôte:port>` et
`--peer-key <sa clé publique>`. Un membre qui l'oublie — ou dont le
`--peer-key` n'est la clé d'aucun autre membre accepté — l'apprend des
racines et le dit : `PAIRE MAL RÉGLÉE (sans-peer)` (ou `peer-inconnu`) au
journal, dès qu'il l'apprend puis toutes les dix minutes, et
`"paire":"sans-peer"` dans `GET /v1/version`. Il continue de servir.

`asl-server --identity-certificate <clé>` imprime le certificat d'identité
d'une clé (`openssl x509 -noout -text` pour l'inspecter).

**C'est lui qui ouvre** : aucun port entrant n'est nécessaire pour cette voie.
Il reçoit des racines les machines de ses domaines, authentifie leurs daemons,
et rend aux racines l'état de leurs services — toutes les dix secondes, et dès
qu'un daemon arrive ou s'en va. Les racines le tiennent **en mémoire
seulement**, le servent à qui peut `localiser`, et l'oublient trente secondes
après le dernier rapport. Une machine d'un domaine confié qui s'annonce à une
racine reçoit `421`, avec l'annuaire et son adresse déclarée. Un port entrant
(UDP 6630 vers l'adresse publique) n'est utile que pour les daemons hors de la
maison.

`--peer` et `--peer-key` vont ensemble ; sans eux, la racine tourne seule.
Chacune ouvre une connexion sortante vers l'autre et y **tire
sans fin** ce que l'autre a écrit ; une écriture faite chez l'une est chez
l'autre en moins d'une seconde, voie ouverte. `GET /v1/replication`, **sur la
voie machine**, rend l'état : `{"pair":"n-…","voie":"ouverte","compteur":…,
"ecrit":…,"applique":…}`, ou `{"voie":"seule","compteur":…,"ecrit":…}` sans
pair.

**Les trois nombres, et celui qui conclut.** `compteur` est l'horloge de cette
racine — elle se hisse aussi sur ce qu'elle REÇOIT, donc elle ne dit pas ce
qu'on a écrit ; `ecrit` est la dernière estampille qu'elle a écrite
ELLE-MÊME ; `applique` est jusqu'où elle a appliqué le pair. **Ce qui se
conclut : `applique` de l'une égale `ecrit` de l'autre ⇒ tout ce que l'autre a
écrit est ici** ; en dessous, il manque exactement la différence. Comparer
`applique` au `compteur` du pair ne dit rien : c'est l'erreur que ce dépôt a
faite une fois, sur le banc, le 2026-09-21. **Rien à reprendre au déploiement
de 0.17.0** — `ecrit` est une clé de plus dans une table qui existe déjà, le
format de l'entrepôt reste le troisième, et une base d'avant retrouve sa
valeur à l'ouverture, depuis son journal. La voie ne se coupe pas ; un banc
d'avant lit sans peine ce que le nouveau écrit, et un client qui ne lit pas
`ecrit` ne remarque rien.

### Mettre deux bancs en réplication

Les bancs — `nitrogen` et `argon` — tournent en 0.4.x avec des bases sans
estampille. La réplication les reprend sans rien perdre ; voici l'ordre exact.

1. **Chaque banc a son identité** — l'unité la passe au service par
   credential depuis `/etc/asl-server/identite.key` (`LoadCredential=`,
   depuis 0.51.0), et le service ne démarre pas sans elle. La clé reste
   `0600 root:root` : systemd la lit en root et la remet au seul service.

   ```sh
   k=$(mktemp -d)        # en utilisateur ORDINAIRE : asl-server refuse root (C8)
   asl-server --new-identity-key "$k/identite.key"
   sudo install -o root -g root -m 0600 "$k/identite.key" /etc/asl-server/identite.key
   sudo install -o root -g root -m 0644 "$k/identite.key.pub" "$k/identite.key.crt" /etc/asl-server/
   rm -rf "$k"
   ```

   **`asl-server` refuse de tourner en root**, même pour frapper une clé : on
   la frappe en utilisateur ordinaire, dans un répertoire temporaire à lui
   (`mktemp -d`, 0700), et root l'installe. (L'ancienne forme, `sudo
   asl-server --new-identity-key …`, échoue sur ce refus.)

   Le binaire imprime la clé publique (`identite.key.pub`) et l'identifiant
   `n-…` qu'elle donne. **C'est ce `.pub` qu'on porte chez l'autre banc.**

2. **Échangez les `.pub`** : `nitrogen/identite.key.pub` va chez `argon` en
   `/etc/asl-server/pair.pub`, et réciproquement. Comparez les `n-…` imprimés à
   l'œil — deux bancs qui parlent de la même clé impriment le même.

   **Ce `.pub` est tout ce qui fait croire l'autre** : la poignée de main
   attend sa clé, et rien d'autre (décision 58). Aucune autorité à poser.

3. **Le drop-in**, sur chaque banc, avec l'adresse de l'AUTRE :

   ```sh
   systemctl edit asl-server
   # [Service]
   # Environment="ASL_REPLICATION=--peer [2001:db8::2]:6630 --peer-key /etc/asl-server/pair.pub"
   # — et JAMAIS --identity-key ici : l'unité la passe déjà, et l'annuaire
   #   refuse une redite au démarrage (0.51.0), en nommant le fragment.
   ```

   Le modèle est expédié sous
   `/usr/share/doc/asl-server/replication.conf.exemple`. **L'affectation est
   citée, en entier** : `Environment=` découpe sa ligne sur les espaces avant
   d'y lire des affectations, et sans les guillemets `ASL_REPLICATION` ne vaut
   que `--peer` — l'annuaire refuse de démarrer, « attend une valeur ».
   Les guillemets sont pour systemd, pas pour la valeur : c'est ensuite le
   `$ASL_REPLICATION` de l'unité, lui non cité, qui la découpe en arguments,
   et les `--peer…` arrivent séparés.

   **Entre deux bancs d'un même /64 chez un hébergeur, IPv6 peut ne pas
   passer** — la voie reste « coupée, la poignée de main n'a pas abouti à
   temps » alors que chacun se joint de l'extérieur. Le voisin est `FAILED`
   (`ip -6 neigh`) : l'hébergeur ne relaie pas la découverte de voisin entre
   ses hôtes. Une route `/128` vers l'autre banc par la passerelle du réseau
   règle le cas (`ip -6 route add <l'autre>/128 via <passerelle>`), à rendre
   persistante — un fragment netplan à part, sans toucher à celui de
   l'hébergeur. C'est un réglage de l'hôte, pas de l'annuaire.

4. **Redémarrez, l'un puis l'autre** — l'ordre est sans importance, chacun
   rappelle l'autre jusqu'à ce qu'il réponde. Au **premier** démarrage avec une
   clé, chaque banc **ré-estampille** ce qu'il avait écrit sans identité (sous
   `n-` seize zéros) sous son identité réelle, une fois, dans une transaction,
   et le journal le dit avec le nombre :

   ```
   asl-server : 3 214 enregistrements et opérations estampillés sans identité (n-AAAA…) sont passés sous n-… — une fois, dans une transaction.
   asl-server : voie vers argon… ouverte, prouvée dans les deux sens — état : ouverte
   asl-server : … amorcé par instantané — … cadres, … octets, … parts
   ```

5. **Vérifiez.** `asl` n'a pas encore de verbe pour l'état de la voie ; on
   interroge `GET /v1/replication` en brut, depuis une machine enrôlée (elle est
   **sur la voie machine**, pas publique — elle ne se rend pas à un inconnu). Un
   compte créé chez l'un doit se lire chez l'autre en une seconde, et
   `"applique"` doit rejoindre `"compteur"`. Le chantier `asl replication` est
   noté côté client.

**La reprise et les doublons de comptes.** Les deux bancs ont créé des comptes
CHACUN de leur côté (sur `nitrogen` et `argon` séparément), avec des
identifiants tirés indépendamment : ce sont donc, presque sûrement, des comptes
DIFFÉRENTS pour les mêmes personnes. La réplication ne les fusionne pas — un
identifiant à 128 bits ne collisionne pas —, elle les additionne : après la
première synchronisation, **chaque personne qui s'était inscrite sur les deux
bancs a deux comptes**, chacun avec ses machines. Ce qui est départagé, c'est
l'unicité : un **alias** réclamé des deux côtés va au compte dont la réclamation
est la plus ancienne (`docs/replication.md` §3.2), et le perdant garde sa
réclamation en file. Aucune donnée n'est perdue ; l'exploitant verra des
comptes en double, et c'est à prévoir, pas à corriger dans le code.

`asl-server --help` dit le reste. **La grammaire est en anglais** — options,
valeurs, texte de l'aide — parce que c'est la langue universelle des outils en
ligne de commande ; les messages d'exécution, eux, restent en français. Trois
choses qui surprendraient sinon :

- **Il refuse de démarrer en root** (C8). Il écoute au-dessus de 1024 et n'a
  besoin d'aucun privilège ; il refuse plutôt que d'en abandonner, parce qu'un
  abandon est un endroit où l'on se trompe.
- **Le port par défaut est 6630/udp**, libre au registre de l'IANA en TCP comme
  en UDP — le raisonnement complet est au-dessus de `asl_proto::PORT_PAR_DEFAUT`.
- **L'écoute est en double pile**, explicitement : `IPV6_V6ONLY` est mis à zéro
  plutôt que laissé au sysctl du noyau. « IPv6 d'abord, IPv4 en repli » est une
  décision de produit, et la faire dépendre de `net.ipv6.bindv6only` reviendrait
  à ne pas l'avoir prise.

Il s'éteint sur `SIGTERM` ou `SIGINT`, en deux temps (§5.2 de RFC 9114) : il dit
d'abord « n'ouvre plus rien » sans rien condamner de ce qui est en vol, puis
ferme.

## Installer un annuaire

La cible de déploiement est **Ubuntu**, et c'est elle qui décide du format.

```sh
scripts/paquet.sh                    # asl-server_<version>_<architecture>.deb
sudo dpkg -i asl-server_0.35.2_amd64.deb
```

**Le paquet existe en `amd64` et en `arm64`** — un PC ou un Raspberry Pi
(`docs/annuaires.md` §7, question 13). `scripts/paquet.sh` construit celui de
la machine où il tourne ; la CI construit les deux, chacun sur sa propre
architecture, les éprouve avec `scripts/check-paquet.sh`, et les publie en
artefacts `asl-server-amd64-deb` et `asl-server-arm64-deb`. Une machine sans
Rust — un Raspberry Pi — reçoit donc le paquet sans rien construire :

```sh
# le dernier run vert de main (ou celui d'une PR : --branch <branche>)
run=$(gh run list -R air-desktop-project/air-service-locator-server \
      --workflow ci --branch main --status success --limit 1 \
      --json databaseId --jq '.[0].databaseId')
gh run download "$run" -R air-desktop-project/air-service-locator-server \
    -n asl-server-arm64-deb -D deb-arm64
scp deb-arm64/asl-server_*_arm64.deb le-pi:
ssh le-pi sudo dpkg -i asl-server_*_arm64.deb
```

Un artefact de GitHub expire au bout de 90 jours : passé ce délai, relancez le
run, ou construisez sur une machine de la même architecture.

**`asl-server` a vocation à tourner sur Linux, macOS et Windows.** Aujourd'hui :
Linux est la cible déployée, et **macOS se construit et tourne** — le binaire
écoute en double pile et le client `asl` le joint en IPv4 et en IPv6. Le système
ne se voit qu'à deux endroits, `crates/asl-server/src/entropie.rs` (le CSPRNG du
noyau : `getrandom` sur Linux, `getentropy` sur les BSD) et
`crates/asl-server/src/socket.rs` (les drapeaux de la socket, `sin6_len`), sous
`cfg(target_os)`. **C'est le job `macOS` de la CI, et non ces `cfg`, qui fait
que cela reste vrai** — il construit le workspace et lance les essais du
binaire hors harnais QUIC, dont `ams-quic-client` ne finit pas ses flux sur
macOS (le vrai client, lui, passe). **Windows reste à faire** : l'entropie
(`BCryptGenRandom`) et la socket y sont à écrire, et rien ne l'atteste encore.
Les étages 1 et 2 ne touchent ni fichier, ni socket, ni horloge : ils sont
portables par construction.

**Deux choses apprises en faisant tourner l'annuaire sur un Mac**, qui ne
sont pas des défauts du binaire mais que l'exploitant doit savoir — chacune a
coûté une heure à comprendre, et la seconde vaut pour tout système :

- **Le pare-feu de macOS ne laisse entrer l'UDP que vers un binaire SIGNÉ.**
  Un `asl-server` sorti de `cargo build` n'est pas signé ; le pare-feu
  l'inscrit bien dans sa liste (« Allow incoming connections ») et jette
  quand même tout ce qui arrive du réseau — la boucle locale passe, ce qui
  rend la panne trompeuse. Une signature ad hoc suffit :
  `codesign -s - target/release/asl-server`, puis autoriser le binaire
  (`socketfilterfw --add`, `--unblockapp`), **et le relancer** : le pare-feu
  juge le processus, pas le fichier.
- **Un hôte à deux adresses sur le même réseau répond par celle de sa route
  par défaut.** L'annuaire se lie à toutes les adresses (`[::]`), et le noyau
  choisit la source de chaque réponse d'après la route vers le client — pas
  d'après l'adresse à laquelle le client a écrit. Un Mac en Wi-Fi ET en
  Ethernet sur le même LAN, joint par son adresse Wi-Fi, répond par
  l'Ethernet ; le client QUIC voit une réponse venue d'une autre adresse et
  la jette, **à raison** — c'est ce que la validation de chemin existe pour
  faire. Rien ne se journalise, ni d'un côté ni de l'autre. Joignez un tel
  annuaire par l'adresse de sa route par défaut, ou liez-le à une adresse
  précise. `asl diagnose` sur la boucle locale ne révèle pas ce cas.

**Le paquet n'active ni ne démarre le service**, et il lui manque exprès deux
choses qu'un paquet ne peut pas décider :

1. **La posture d'attestation**, qui n'a pas de défaut (`protocole.md` §2.1).
   `required` refuse TOUS les enrôlements tant qu'aucune plate-forme n'est
   configurée ; `optional` laisse n'importe qui créer un compte. Elle se pose par
   `systemctl edit asl-server`, et le modèle est expédié sous
   `/usr/share/doc/asl-server/attestation.conf.exemple`.
2. **La clé d'identité**, en `/etc/asl-server/identite.key` — l'annuaire ne
   présente que le certificat qu'elle signe (décision 58).
   `/usr/share/doc/asl-server/installation.txt` dit comment la frapper.

Et une troisième, **facultative** : les racines d'attestation Android. Le paquet
expédie celle de Google sous `/usr/share/doc/asl-server/racines-android/google.pem`
et **n'en épingle aucune** (C19) — copiez-la sous `/etc/asl-server/`, vérifiez
son empreinte (en tête du fichier), et posez les trois réglages dans un drop-in
sur le modèle de `/usr/share/doc/asl-server/android.conf.exemple` :

```sh
systemctl edit asl-server
# [Service]
# Environment="ASL_ANDROID=--android-roots /etc/asl-server/racines-android/google.pem --android-app org.airdesktop.servicelocator --android-signer <SHA-256 de la signature de la build>"
```

`--android-signer` **se répète** : le jour où l'app est publiée, un second
`--android-signer <empreinte de la Play Console>` s'ajoute à la fin de la même
ligne — le Play Store resigne l'APK, et les deux empreintes sont la nôtre.

L'affectation est **citée en entier**, comme celle de la réplication, et pour
la même raison. Vide, `$ASL_ANDROID` laisse la racine refuser les attestations
Android en le disant au journal.

**La posture `invitation`** (`docs/protocole.md` §2.2, **servie depuis
0.14.0**). Pour une racine qui ne veut aucun fabricant dans sa boucle :
personne n'ouvre de compte sans un code que l'exploitant a émis.

```sh
systemctl edit asl-server
# [Service]
# Environment="ASL_ATTESTATION=invitation --operator-key /etc/asl-server/exploitant.pub"
```

**`--attestation` ne se répète pas ici**, et c'est le piège de ce drop-in :
l'unité écrit déjà `--attestation $ASL_ATTESTATION` (`paquet/asl-server.service`),
donc la variable porte **la valeur, puis les réglages qui la suivent** — pas le
drapeau. L'écrire deux fois donnerait `--attestation --attestation invitation`,
et le service refuserait de démarrer en le disant. L'affectation est **citée en
entier**, comme les autres ; `$ASL_ATTESTATION` n'a pas d'accolades à dessein,
si bien que systemd découpe sa valeur en mots et que `--operator-key` et son
chemin arrivent comme deux arguments.

- **`--operator-key <fichier>`**, la clé publique Ed25519 dont la signature
  ouvre `POST /v1/invitations`. **Obligatoire sous cette posture** : sans elle
  le service refuse de démarrer, parce qu'une racine qui exige une invitation
  sans pouvoir en émettre est une racine où personne n'entre. Sous les autres
  postures, la ressource n'existe pas et répond `404`.
- **`--invitation-ttl <durée>`**, vingt-quatre heures par défaut, une semaine
  au plus. Un code d'invitation s'envoie à quelqu'un qui n'est pas devant
  vous ; les dix minutes d'un code d'enrôlement de machine en feraient un
  rendez-vous.
- La partie privée de la clé d'exploitation **ne se pose pas sur le banc** :
  elle vit là où l'exploitant émet ses invitations. Le banc n'en connaît que
  le `.pub`, comme pour `--peer-key`.
- **À poser sur les DEUX bancs**, la même : un code émis chez l'un se présente
  chez l'autre (l'alias tire au hasard), et les invitations se répliquent.
- **Rien à reprendre au déploiement de 0.14.0.** La table des invitations
  s'ajoute vide à l'ouverture, aucun enregistrement existant ne change de
  taille ni de sens, et le format de l'entrepôt reste le troisième : la voie
  ne se coupe pas, le journal d'opérations n'est pas vidé. Déployer les deux
  bancs à la suite suffit. **N'en passez aucun en `invitation` tant que les
  deux ne servent pas 0.14.0** : un banc d'avant ne saurait pas lire les
  opérations `invitation` (18) et `invitation-consommee` (19), et fermerait
  la voie en le disant — il ne saute rien.
**Les notifications** (`docs/protocole.md` §2.2, **servies depuis 0.19.0**),
facultatives, sur le modèle de `/usr/share/doc/asl-server/poussee.conf.exemple` :

```sh
systemctl edit asl-server
# [Service]
# Environment="ASL_POUSSEE=--push-roots /etc/ssl/certs/ca-certificates.crt"
```

- **DÉPLOYEZ LES DEUX RACINES EN 0.19.0 AVANT QU'UN APPAREIL DÉPOSE UN
  POINT.** Le point se réplique par l'opération `point-de-poussee` (genre 20),
  et une racine d'avant ne la connaît pas : elle fermerait la voie en le
  disant, et ne sauterait rien. L'ordre sûr est celui des invitations —
  les deux bancs à la suite, puis seulement l'app Android qui dépose.
- **Rien à reprendre au déploiement.** Les points ont leur propre table,
  `points-de-poussee`, qui naît vide à l'ouverture ; aucun enregistrement
  existant ne change de taille ni de sens, le format de l'entrepôt reste le
  troisième, la voie ne se coupe pas et le journal d'opérations n'est pas
  vidé.
- **`apns` et `fcm` sont refusés** (`400`) à `PUT /v1/appareils/{a}/poussee` :
  aucune app ne les déposait. Les jetons déjà rangés restent lisibles et ne
  servent à rien.
- **Le pare-feu doit laisser sortir TCP vers le port 443** — la table
  expédiée (`nftables-asl.conf`) ne filtre pas la sortie.
- Le point est **répliqué** pour que la racine où l'autorisation s'ÉCRIT le
  trouve ; c'est elle, et elle seule, qui envoie (décision 9). Ce qu'une
  racine apprend en envoyant — un point mort, un hôte trop sollicité — reste
  en mémoire, chez elle.

### Déployer la 0.37.0 — les `s-…` deviennent dérivés

**Ce qui change** (`docs/replication.md` décisions 66 et 72, §11 point 5) : le
`s-…` d'un service n'est plus tiré au hasard, il est calculé depuis la machine
et le nom — `SHA-256("asl/service/1" ‖ m ‖ nom)`, seize octets. **Chaque `s-…`
existant change une fois**, au premier démarrage de la 0.37.0 : l'entrepôt
migre seul, dans une transaction, et passe au format 4.

**Avant chaque machine : une sauvegarde, service arrêté.**

```sh
sudo systemctl stop asl-server
sudo cp -a /var/lib/asl-server/annuaire.redb \
    /var/lib/asl-server/annuaire.redb.avant-0.37.0-$(date +%Y%m%d-%H%M%S)
sudo dpkg -i asl-server_0.37.0_amd64.deb
sudo systemctl start asl-server
```

**L'ordre : les deux racines, l'une après l'autre ; puis les deux membres de
chaque paire, l'un après l'autre.**

- **Les racines à la suite, et aucun droit « Un service » accordé entre les
  deux.** Une racine migrée accorde un droit sur le `s-…` dérivé ; une racine
  encore en 0.36.0 tient le même service sous l'aléa d'hier, ne le trouve
  pas, et **refuse ce droit pour de bon** — sa propre migration ne le
  rattrape pas. Tout le reste passe dans les deux sens (services, droits d'une
  racine d'avant vers une racine migrée, instantanés) ; aucun service ne se
  dédouble ni ne se perd. Au 2026-09-29, aucune des deux copies de production
  éprouvées (speedy, argon) ne tenait de droit sur un service.
- **Les racines d'abord**, parce qu'elles disent ensuite quels membres ne sont
  pas encore à jour (ci-dessous). L'ordre n'est pas une condition de
  justesse : un membre migré face à des racines en 0.36.0 fonctionne aussi.
- **Les deux membres d'une paire à la suite.** Entre les deux, chaque membre
  rapporte aux racines son `s-…` pour le même service — le dérivé d'un côté,
  l'aléa de l'autre —, et la racine rend celui du rapport retenu, comme en
  0.36.0. Dès que le second est à jour, il n'y en a plus qu'un, identique
  partout.
- **La version minimale du pair est la 0.36.0**, que la production porte déjà.

**Ce qu'on voit au journal** (`journalctl -u asl-server`) :

- au démarrage de chaque machine, une fois :
  `asl-server : migration A1 : N service(s) ré-identifié(s) sur M — chaque
  s-… est désormais dérivé de (machine, nom) ; D droit(s) les suivent, A
  service(s) du pair en attente re-dérivé(s). …` — même quand N vaut zéro, ce
  qui dit que la migration a eu lieu ;
- chez une racine ou un membre migré dont le pair ne l'est pas encore, pour
  chaque service que ce pair lui envoie : `service s-… venu de n-… rangé sous
  s-…, son identifiant dérivé : ce pair n'est pas encore en 0.37.0 (décision
  72) — mettez-le à jour` ;
- chez une racine, tant qu'un membre n'est pas à jour : `fédération : n-…
  rapporte N service(s), dont V vivant(s) — accepté ; K sous un identifiant
  qui n'est pas le dérivé : ce membre n'est pas encore en 0.37.0 (décision
  72)`. La ligne revient sans ce complément quand le membre est migré.

**Les daemons n'ont rien à faire** : ils se reconnectent et se ré-annoncent
d'eux-mêmes, retrouvent leur service sous son `s-…` dérivé — `asl announce`
l'affiche —, et ne sont jamais rapportés `parti` pour autant. Les applications
relisent les listes ; un droit « Un service » suit son service.

**Le retour arrière n'est pas un simple `dpkg -i` de la 0.36.0** : une 0.36.0
refuse d'ouvrir un entrepôt migré (`l'entrepôt est au format 4, que ce binaire
ne connaît pas (il connaît 3)`), plutôt que d'y frapper de nouveau des aléas
que rien ne migrerait plus. **Gardez la sauvegarde** ; revenir, c'est arrêter
le service, remettre la sauvegarde en place, installer la 0.36.0 et
redémarrer. Ce qui a été écrit sur cette machine depuis la mise à jour est
perdu pour elle — et revient de son pair par la réplication, s'il l'a reçu.

### Déployer la 0.38.0 — l'`asl-directory` d'un annuaire local

**Ce qui change** (`docs/annuaires.md` §2 quinquies ; décisions 73 à 87) : les
racines servent, **sur la voie machine**, `GET /v1/ou/{n-…}/asl-directory` —
l'annuaire local que ce `n-…` titulaire nomme, synthétisé de son inscription
et des voies de ses membres, **rien n'est écrit**. `GET /v1/annuaires` gagne,
par membre accepté, `"voie":"ouverte"` ou `"tombee"`. Toute annonce du nom
`asl-directory` est refusée, `403`. **Aucune migration, aucun format qui
change** : un `dpkg -i` et un redémarrage, dans n'importe quel ordre ; la
0.37.0 et la 0.38.0 se répliquent et fédèrent l'une avec l'autre.

- **Les racines** servent la route et le champ dès qu'elles tournent. Le
  membre n'a rien à dire de plus : sa voie d'aujourd'hui suffit à le faire
  vivre (décision 74). Après un redémarrage d'une racine, `voie` est absent
  et la route rend `404` jusqu'au premier tour de chaque membre — dix secondes
  au plus.
- **Les membres** n'ont besoin de la 0.38.0 que pour refuser eux-mêmes une
  annonce d'`asl-directory` ; une 0.37.0 la prendrait pour un service
  ordinaire, et le rapporterait aux racines.

**Ce qu'on voit au journal** : `annonce refusée : m-… annonce
« asl-directory », un nom réservé — les racines le synthétisent pour chaque
annuaire local (décision 73)`, à chaque tentative.

**Vérifier en production** : pour speedy, le `service` rendu est
`s-294B4BA9XHXFZ5DQ8Q7T35M7PY` (`n-7MSV5RPCXBZH25PQM4ZPE5X87P`, dérivé sous
`"asl/annuaire/1"`). **`asl` ne sait pas encore le demander** : `asl where`
exige un `m-…` et lit une réponse d'annonce — c'est la PR client. D'ici là,
l'état se lit dans `GET /v1/annuaires` (l'écran « Mon annuaire local » quand
les applications liront `voie`).

### Déployer la 0.39.0 — des machines dans le domaine racine

**Ce qui change** (`docs/replication.md` décision 88 ; `docs/modele.md` §2.11) :
les administrateurs des racines tiennent sur le domaine racine R
(`d-7X3ZTW7HP1ZCHZK3D91JR9J35W`) les quatre droits, et **y rangent leurs
machines** — nitrogen (`m-0Z971MJ6TZRWXE8C5CE8VBD2AY`) et argon
(`m-5N5A5Z42DJRZSB6G3HF9PH99AD`), au compte de Thierry. `GET /v1/domaines`
rend pour R `"droits":["administrer","rattacher","voir","localiser"]` et
`"sorte":"racine"` ; les applications (qui proposent au rangement tout domaine
dont `droits` contient `rattacher`) le proposeront d'elles-mêmes. La voie
machine lit `GET /v1/domaines`, `GET /v1/domaines/{d}` et
`GET /v1/machines/{m}/services`. **Aucune migration, aucun format qui
change** : un `dpkg -i` et un redémarrage ; la 0.38.1 et la 0.39.0 se
répliquent l'une avec l'autre.

**L'ordre : les deux racines à la suite, et rien de rangé dans R entre les
deux.** Un rattachement vers R est une opération `machine-domaine` ordinaire,
que la 0.38.1 range sans regarder le domaine visé — **mais qu'elle lit « sans
domaine »** : pour elle, personne ne peut ranger dans R. Tant qu'une racine
est en 0.38.1, une machine rangée dans R depuis l'autre y paraît détachée
(et une application qui lui parle la verrait hors de tout domaine) ; ranger
dans R depuis elle rend `404`, comme aujourd'hui. **Rien ne se perd** :
l'enregistrement est gardé tel quel, et se lit dans R dès qu'elle passe en
0.39.0, sans rien réécrire (vérifié sur la 0.38.1 : l'opération appliquée
est rangée, portée par l'instantané, et la machine lue sans domaine).

```sh
# nitrogen, puis argon, l'un après l'autre
sudo dpkg -i asl-server_0.39.0_amd64.deb
sudo systemctl restart asl-server
asl-server --version            # 0.39.0
```

- **Les annuaires locaux** n'ont rien à faire : R n'est jamais confié à un
  annuaire local (`PUT /v1/domaines/{R}/hebergeur` : `404`), et les lectures de
  domaine qu'un annuaire local reçoit partent aux racines (`421`), comme avant.
- **Les applications d'aujourd'hui** proposeront R au rangement ; elles ne
  lisent pas encore `sorte`, et pourraient proposer de « changer »
  l'hébergeur de R — la racine répond `404`, rien ne change.

**Vérifier en production**, depuis l'application de Thierry, les deux racines
à jour : ranger nitrogen et argon dans R, puis relire le détail de R — les
deux y figurent, sur l'une et l'autre racine.

**Le retour arrière est un `dpkg -i` de la 0.38.1** : aucun format n'a
changé. Les machines rangées dans R y paraîtront détachées tant que la 0.38.1
tourne, et y reviendront à la 0.39.0.

### Déployer la 0.39.2 — l'état fédéré l'emporte sur une ligne rangée

**Ce qui change** (`docs/replication.md` décision 99 ; `docs/annuaires.md`
§5.4) : pour une machine rangée dans un domaine confié à un annuaire local,
les racines prennent l'état vivant et les adresses de ce que l'annuaire local
rapporte, **même quand elles tiennent la ligne du service** — un service né
aux racines avant que son domaine soit confié. Jusqu'ici, un tel service était
rendu `parti` (et `GET /v1/ou` : `404`) alors que l'annuaire local le voyait
vivant. **Aucune migration, aucun format qui change, rien de répliqué en
plus** : un `dpkg -i` et un redémarrage, dans n'importe quel ordre ; chaque
racine se corrige seule, et les annuaires locaux n'ont rien à faire.

```sh
# nitrogen, puis argon
sudo dpkg -i asl-server_0.39.2_amd64.deb
sudo systemctl restart asl-server
asl-server --version            # 0.39.2
```

**Vérifier en production** : un service qu'on savait né aux racines, sur une
machine d'un domaine confié à speedy/helium, se voit vivant dans l'application
et se résout par `asl where` — dix secondes après le redémarrage au plus, le
temps d'un tour du fédérateur. **Le retour arrière est un `dpkg -i` de la
0.39.0.**

### Déployer la 0.40.0 — droits sur les services fédérés, et droits de domaine

**Ce qui change** (`docs/replication.md` décisions 100 à 104) :

- **Les racines rangent le nom de chaque service fédéré** au premier rapport
  d'un membre (machine, nom, `s-…` dérivé ; jamais l'adresse), et
  répliquent la ligne comme toute opération `service`. Un droit « Un
  service » se pose désormais sur un service d'un domaine confié à
  speedy/helium. La ligne se garde pour toujours.
- **`localiser` sur un domaine localise toutes les machines qui y sont
  rangées**, celles des autres comptes comprises — R compris : nitrogen et
  argon, et toute machine qu'un autre administrateur y range.
- **`voir` sur un domaine ouvre `GET /v1/machines/{m}/services`** pour ses
  machines, sans adresse (`"annonce":{}`) ; `localiser`, en entier.

**Aucune migration, aucun format qui change** : les lignes nouvelles sont des
opérations `service` que la 0.39.2 sait déjà appliquer (sa machine est
connue des deux racines), et la 0.39.2 prend déjà l'état d'un service fédéré
dans le rapport même quand elle en tient la ligne (décision 99) — c'est
pourquoi elle est passée d'abord. **L'ordre : les deux racines à la suite**,
nitrogen puis argon. Dans l'intervalle, la racine encore en 0.39.2 reçoit les
lignes et les sert correctement, mais n'applique pas encore les nouvelles
règles de domaine : une même question peut recevoir deux réponses selon la
racine jointe, quelques minutes. Les annuaires locaux n'ont rien à faire.

```sh
# nitrogen, puis argon, à la suite
sudo dpkg -i asl-server_0.40.0_amd64.deb
sudo systemctl restart asl-server
asl-server --version            # 0.40.0
journalctl -u asl-server --since -2min | grep 'nom rangé sous'
```

**Ce qu'on voit au journal**, une fois par service fédéré et par racine :
`fédération : n-… rapporte « depot » de m-… — nom rangé sous s-… (décision
100)`. Les services déjà rangés (nés aux racines) n'en écrivent pas.

**Le retour arrière est un `dpkg -i` de la 0.39.2** : les lignes rangées
restent, et la 0.39.2 les lit comme des services nés aux racines — ce
qu'elle sait faire depuis la décision 99.

### Déployer la 0.44.0 — la passerelle de l'écho, et `echo_via`

**Ce qui change** (`docs/protocole.md` §3 quater, décisions 97 et 105) :
l'annonce `asl-echo` peut porter `"passerelle":{"port":…,"via":"upnp"}` — le
port que la box a accordé —, sondé en tête à l'adresse observée ; l'état d'écho
d'une machine dit `echo_via` (`upnp` | `nat` | `direct`) avec `verifie`.

**L'ordre : les deux racines D'ABORD, puis la paire — et c'est impératif.**
Un annuaire local en 0.44.0 rapporte la passerelle d'un écho dans son entrée
d'état, sous un drapeau qu'une racine d'avant ne connaît pas : elle refuserait
le rapport entier. Racines à jour, les membres peuvent suivre.

```sh
# nitrogen, puis argon ; ENSUITE speedy et helium
sudo dpkg -i asl-server_0.44.0_amd64.deb
sudo systemctl restart asl-server
asl-server --version            # 0.44.0
```

**Le pare-feu de chaque machine qui fait tourner `asl echo`** (décision 105) :
l'écho tire son port dans la plage **UDP 6631–6639**, à ouvrir une fois pour
toutes — sur les racines et les annuaires locaux aussi, s'ils sont des machines
enrôlées qui font tourner l'écho :

```sh
# nitrogen, argon — la table `inet asl`, politique drop : la ligne est dans
# `/usr/share/doc/asl-server/nftables-asl.conf` depuis 0.44.0 ; à chaud :
sudo nft add rule inet asl entree udp dport 6631-6639 accept
# et dans /etc/nftables.conf, si c'est la copie qu'on y a installée :
sudo install -m 0644 /usr/share/doc/asl-server/nftables-asl.conf /etc/nftables.conf

# helium, speedy — ufw
sudo ufw allow proto udp from any to any port 6631:6639 comment 'asl-echo'
```

UPnP n'ouvre que la box ; ce pare-feu-là reste à l'exploitant. Le retour
arrière est un `dpkg -i` de la 0.43.0, **membres d'abord**.

### Déployer la 0.43.0 — la sonde par l'écho, et l'état d'écho

**Ce qui change** (`docs/protocole.md` §3 quater, décisions 90 et 92) :

- une annonce `asl-echo` doit porter **un seul point, en UDP** — sinon `400` ;
- l'annuaire qui tient le bail d'un écho le **sonde par l'écho** — une sonde
  signée de sa clé d'identité, depuis une socket UDP éphémère, trois envois
  d'une seconde, vers l'adresse et le port observés —, à l'annonce et tous
  les quarts d'heure ; le point UDP devient `joignable` quand la clé de la
  machine a signé ;
- les racines sondent aussi, **du dehors**, l'écho qu'un annuaire local
  rapporte, si l'adresse qu'il a vue est globale ;
- `GET /v1/machines` et `GET /v1/domaines/{d}` portent `echo`, `echo_a`,
  `echo_par`, `echo_depuis` pour toute machine qui annonce un écho.

**Ce qu'il faut savoir des clients** : `asl` ≤ 0.22.3 ne lit pas l'objet
d'annonce d'un écho mesuré (`asl where m-… asl-echo`, la ligne de l'écho dans
`asl domain`), et rien d'autre ; les applications lisent tout. Le client qui
épingle ce commit lit tout.

**L'ordre : les deux racines, puis la paire.** Les racines d'abord, pour
qu'elles disent l'état des échos que les membres rapporteront ; une racine
encore en 0.42.0 sert les rapports tels quels, sans état. Rien n'est rangé, rien
n'est répliqué : le retour arrière est un `dpkg -i` de la 0.42.0.

```sh
# nitrogen, puis argon, puis speedy et helium
sudo dpkg -i asl-server_0.43.0_amd64.deb
sudo systemctl restart asl-server
asl-server --version            # 0.43.0
```

### Déployer la 0.42.0 — le jeton d'écho

**Ce qui change** (`docs/protocole.md` §3 quater, décision 91) : les racines
servent `POST /v1/echo/jetons` sur la voie machine — un jeton de soixante
secondes, signé par leur **clé d'identité** (`--identity-key`), à qui peut
localiser l'`asl-echo` de la machine visée. Rien d'autre ne bouge : aucune
table, aucune opération répliquée, aucun format existant. Les annuaires
locaux renvoient cette route aux racines (`421`) sans rien à faire.

**Rien à régler** : la clé qui signe est celle que le binaire exige déjà
(`--identity-key`, 0.29.0), et nitrogen et argon la portent. L'ordre est
libre ; les deux à la suite — une racine encore en 0.41.0 rend `404` à cette
route, le temps de la passer à son tour.

```sh
# nitrogen, puis argon
sudo dpkg -i asl-server_0.42.0_amd64.deb
sudo systemctl restart asl-server
asl-server --version            # 0.42.0
journalctl -u asl-server --since -2min | grep "jeton d'écho"
```

**Ce qu'on voit au journal** : une ligne par jeton délivré, `jeton d'écho
délivré : m-… pour m-…, jusqu'à <ms>` ; et `jeton d'écho refusé : m-… en
demande plus d'un par seconde` au-delà du débit. **Le retour arrière** est un
`dpkg -i` de la 0.41.0 : la route redevient inconnue (`404`), rien n'est rangé.

### Frapper la clé d'exploitation, et émettre (depuis 0.15.0)

Les deux gestes sont dans le même binaire, et **aucun ne tourne sur un banc** :
`asl-server` est un exécutable autonome, qu'on copie sur la machine de
l'exploitant. C'est là que vit la moitié privée de sa clé, et nulle part
ailleurs.

```sh
# Une fois, chez l'exploitant — jamais sur une racine.
asl-server --new-operator-key ~/.config/asl/exploitant.key
# → la privée en 0600, la publique à côté ; portez le `.pub` sur les DEUX bancs.

# À chaque arrivant, contre un annuaire QUI TOURNE.
asl-server --invite \
  --directory '[2001:41d0:20a:900::1d32]:6630' \
  --operator-secret ~/.config/asl/exploitant.key
# → 4K9M2-P7R1T
```

- **`--invite` n'arrête rien et n'ouvre aucun entrepôt** — c'est ce qui le
  sépare de `--forget`. Il ouvre une connexion, tire un défi, signe
  `genre ‖ défi ‖ liaison`, et poste soixante-cinq octets. Émettre pendant que
  l'annuaire sert est le geste ordinaire de cette posture.
- **Le code sort SEUL sur la sortie standard**, son échéance sur la sortie
  d'erreur : `asl-server --invite … | pbcopy` ne copie que le code. Il vaut
  **un** compte, vit ce que dit `--invitation-ttl`, et **ne sera pas
  réaffiché** — l'annuaire n'en garde que l'empreinte (C14). Il ne s'écrit
  dans aucun fichier et n'apparaît dans aucun journal.
- Les trois refus se distinguent, parce qu'ils appellent trois gestes
  différents : « cette racine n'émet pas d'invitations » (`404` — mauvaise
  posture, ou pas de `--operator-key`), « la racine a refusé la signature »
  (`401` — ce n'est pas la bonne clé privée), « trop d'échecs depuis cette
  adresse » (`429` — attendez une minute).
- **Qui l'on croit au bout** : un locateur de la liste embarquée des racines
  est cru par la clé que la liste lui associe ; hors de la liste,
  `--directory <locateur>=<n-…>` dit l'identité attendue. `--ca` a été
  retiré en 0.34.0 (décision 58) : il est refusé.
- **Nommer un administrateur des racines** (depuis 0.24.0, `docs/modele.md`
  §2.12) est le même geste, un compte de plus : `asl-server --add-admin
  <u-…> --directory … --operator-secret …`, et `--remove-admin
  <u-…>` pour le retirer. Il faut `--operator-key` sur la racine, quelle
  que soit sa posture. Le premier nommé encore administrateur est le
  propriétaire du domaine racine ; aucun compte n'est écrit dans le code.

- **L'usage unique tient par racine, et à la seconde près entre les deux.**
  Un même code présenté des deux côtés de la fenêtre de réplication ouvre
  DEUX comptes, et l'annuaire ne les départage pas : il les laisse vivre et
  dit au journal que le code a servi deux fois, avec les deux `u-…`. C'est
  écrit dans la spécification (décision 26) — effacer automatiquement l'un
  des deux serait une arme. Tranchez hors ligne si vous le voulez
  (`--forget`).
- **La limite de débit est en mémoire**, cinq échecs par minute et par
  adresse, et **ne se réplique pas** : chaque banc compte les siens. Elle ne
  survit pas à un redémarrage, et c'est voulu — ce n'est pas un état du
  produit, c'est une garde du moment.

**Les comptes qui s'effacent** (`docs/modele.md` §2.1, depuis 0.11.0). Un
compte se ferme depuis un appareil, de la même main qui l'a ouvert
(`DELETE /v1/compte`) ; l'annuaire, lui, n'efface de lui-même que **les
orphelins** — un compte dont TOUS les appareils sont révoqués, trente jours
après la révocation du dernier, cause `orphelin`, une ligne au journal. Jamais
sur le silence : un téléphone dans un tiroir est un appareil vivant (C6).

- **`--orphans <jours>`**, trente par défaut, `0` pour jamais. **L'unité ne
  change pas** : le défaut suffit, et le paquet ne le pose pas. Si vous le
  réglez, **posez la même valeur sur les deux bancs** — la règle de conflit
  tranche pour l'effacement, donc c'est le délai le plus court qui gagnerait.
  Le passage a lieu au démarrage, puis toutes les heures.
- **`asl-server --forget <u-…> --store /var/lib/asl-server/annuaire.redb
  --identity-key /etc/asl-server/identite.key`** efface UN compte hors ligne,
  cause `exploitant` : c'est l'exception pour une clé qu'on SAIT perdue — un
  simulateur remis à zéro, une app qui a écrit sa clé au mauvais endroit —,
  que la règle des orphelins n'attrape pas. Ce n'est pas un outil de
  modération. Il s'exécute **service arrêté** (`systemctl stop asl-server` ;
  il refuse en le disant si le daemon tient l'entrepôt) et **sous le même
  utilisateur dynamique que le service**, par `systemd-run` — il refuse root,
  et l'entrepôt est à cet utilisateur (« Les gestes d'administration »,
  plus bas). Il écrit l'opération au journal d'opérations : **sur UN banc
  suffit**, la réplication porte l'autre. Sans `--identity-key`, l'opération
  est estampillée sous seize zéros et le daemon la fera passer sous son
  identité au démarrage suivant — donnez la clé, c'est plus net.

**Un appareil qui rejoint s'atteste lui-même** (`docs/protocole.md` §2.2,
depuis 0.13.0). Le premier appareil d'un compte entre attesté à sa création ;
le second n'avait aucun moyen de l'être — `POST /v1/appareils` ne porte que la
clé, et l'ancien appareil ne peut pas apporter une chaîne liée au canal du
nouveau. Le nouvel appareil tire donc un défi sur sa connexion nue AVANT de
générer sa clé, la montre à l'ancien (qui l'apporte), puis prouve sa clé ET
présente sa chaîne d'un même défi par **`POST /v1/attestation`**, sur la
connexion tenue depuis le début. Sous `--attestation optional`, l'appareil
apporté entre `aucune` et sa chaîne le fait passer à `android`/`apple` (refusée,
`204` quand même) ; sous `required`, il entre **`attendue`** — visible,
révocable, `401` à toute preuve nue — jusqu'à ce que sa chaîne tienne (sinon
`403`). **Rien à faire au déploiement** : `attendue` est une cinquième valeur
d'attestation, un octet dans un champ qui existait déjà — un entrepôt d'avant
se relit tel quel, et seule une version ANCIENNE relisant une base neuve
buterait sur l'octet, comme pour tout retour arrière. `attendue` ne s'expire
pas.

**La reprise au format des dates** (0.11.0) : à sa première ouverture par ce
binaire, un entrepôt de 0.5.0 à 0.10.1 est repris dans une transaction — les
appareils déjà révoqués reçoivent la date de la reprise pour « révoqué le »,
c'est de là que la règle des orphelins comptera pour eux —, et **le journal
d'opérations repart vide** : l'autre banc s'amorce par instantané, comme à la
reprise de 0.5.0. Le journal le dit. Le temps que les deux bancs soient à la
même version, la voie est coupée — une opération du nouveau format ne se lit
pas avec l'ancien, et c'est dit plutôt que sauté ; elle se rouvre d'elle-même
au second déploiement.

Tant que la première manque, le service échoue en disant `--attestation attend
une valeur` — un message qui nomme exactement ce qu'il reste à décider. Un paquet
qui démarrerait un service voué à échouer apprendrait à l'exploitant que les
échecs de ce service sont normaux.

**Le pare-feu est expédié comme un EXEMPLE**, sous
`/usr/share/doc/asl-server/nftables-asl.conf`, et le paquet ne le charge pas : il
déciderait de ce qui entre sur une machine qu'il ne connaît pas, et la première
chose qu'il fermerait est la porte par laquelle on vient le corriger. La table
porte sa propre marche à suivre, **filet de sécurité compris** — un retour en
arrière armé avant le chargement, qu'on n'annule qu'une fois une NOUVELLE session
`ssh` passée. L'ancienne survit par `ct state established` et ne prouve rien.

**`dpkg --purge` n'efface ni l'annuaire ni la clé.** L'entrepôt
(`/var/lib/private/asl-server`, lié depuis `/var/lib/asl-server`) porte les
comptes, les machines et les autorisations que des humains se sont accordées ;
`/etc/asl-server` porte un secret. Ni l'un ni l'autre n'appartient au paquet, et
`/usr/share/doc/asl-server/retrait.txt` dit comment les effacer soi-même.

### Sans script de mainteneur (0.51.0) — ce qui revient à l'exploitant

Depuis 0.51.0, **le paquet n'a aucun script de mainteneur** (C22) et **le
service tourne sous `DynamicUser=yes`** (C21) : plus de compte `asl-server` à
créer, la clé par credential, `/etc/asl-server` en `0755 root:root`. Deux
gestes que les scripts faisaient reviennent donc à l'exploitant, et
`installation.txt` les redit :

```sh
# après une MISE À JOUR du paquet — aucun déclencheur dpkg ne relit
# /usr/lib/systemd/system sur Ubuntu 26.04
sudo systemctl daemon-reload && sudo systemctl restart asl-server

# AVANT un RETRAIT — sans prerm, rien n'arrête l'ancien binaire
sudo systemctl disable --now asl-server && sudo apt remove asl-server
```

### Les gestes d'administration, sous l'utilisateur dynamique

`--forget`, `--register`, `--registration-status`, `--invite`, … se lançaient en
`sudo -u asl-server …` ; sans compte statique, c'est `systemd-run` qui donne au
geste **le même utilisateur dynamique, le même entrepôt et la même clé** que le
service. Un geste qui ouvre l'entrepôt (`--forget`) se fait **service arrêté** :
l'entrepôt n'admet qu'un écrivain.

```sh
sudo systemctl stop asl-server
sudo systemd-run --wait --pipe --collect \
    -p DynamicUser=yes -p User=asl-server \
    -p StateDirectory=asl-server -p StateDirectoryMode=0700 -p UMask=0077 \
    -p LoadCredential=identity-key:/etc/asl-server/identite.key \
    /usr/bin/asl-server --store /var/lib/asl-server/annuaire.redb \
        --identity-key '${CREDENTIALS_DIRECTORY}/identity-key' \
        --forget u-…
sudo systemctl start asl-server
```

`User=asl-server` donne à l'utilisateur dynamique le nom du service, donc son
uid et son entrepôt ; `StateDirectoryMode=` et `UMask=` sont ceux de l'unité ;
les apostrophes laissent `${CREDENTIALS_DIRECTORY}` à systemd, qui le remplace
au lancement. **Vérifié sur carbon le 2026-11-28** (systemd 259) : service en
marche, le geste est refusé en le disant (« l'entrepôt est tenu par un autre
processus ») ; service arrêté, il ouvre l'entrepôt et répond.

Sur un entrepôt **neuf**, systemd 258 et suivants montent l'état d'un service
`DynamicUser` avec une correspondance d'uid : sur le disque, les fichiers
apparaissent en `65534` (`nobody`), et le service y lit et écrit sous son uid
du jour. Ce n'est pas un défaut. Un entrepôt **migré** (ci-dessous) est, lui,
rendu à l'uid dynamique.

### Passer à DynamicUser — migrer une machine d'avant 0.51.0

Une machine installée avant 0.51.0 porte le compte **statique** `asl-server`
(créé par l'ancien `postinst`), une clé en `0640 root:asl-server`, et parfois un
fragment qui redonne `--identity-key`. Avec `DynamicUser=yes` et le même nom,
systemd **réutiliserait le compte statique** : il faut donc le retirer.
Service ARRÊTÉ, dans cet ordre :

```sh
sudo systemctl stop asl-server
# 1. le fragment : retirer « --identity-key /etc/asl-server/identite.key » de
#    ASL_REPLICATION (ou de tout autre) — l'annuaire refuserait la redite
sudo systemctl edit asl-server            # ou l'éditeur sur le fichier du drop-in
grep -r -- --identity-key /etc/systemd/system/asl-server.service.d/   # → rien
# 2. la clé, à root seul — systemd la passe désormais par credential
sudo chown root:root /etc/asl-server /etc/asl-server/identite.key
sudo chmod 0755 /etc/asl-server && sudo chmod 0600 /etc/asl-server/identite.key
# 3. le compte statique — deluser retire aussi son groupe, vide
sudo deluser --system asl-server
getent passwd asl-server; getent group asl-server   # → rien
# 4. le nouveau paquet, puis systemd relit l'unité
sudo apt install ./asl-server_<version>_<architecture>.deb
sudo systemctl daemon-reload
sudo systemctl start asl-server
```

Au démarrage, **systemd déplace `/var/lib/asl-server` vers
`/var/lib/private/asl-server`**, laisse un lien à sa place, et rend le tout —
sauvegardes `annuaire.redb.avant-*` comprises, qui appartenaient à root — à
l'uid dynamique du jour. L'entrepôt est le même ; rien n'est repris. Vérifiez :

```sh
systemctl show -p User,DynamicUser asl-server     # DynamicUser=yes
ps -o user=,uid= -C asl-server                     # asl-server, un uid ≥ 61184
ls -la /var/lib/asl-server /var/lib/private/asl-server
journalctl -u asl-server -n 20
```

**Retour en arrière** : réinstaller l'ancien paquet recrée le compte statique
(son `postinst`), et `/var/lib/private/asl-server` se recopie à
`/var/lib/asl-server` à la main, service arrêté, avec `chown -R
asl-server:asl-server`. La migration n'a été jouée que sur carbon (une machine
de développement), jamais sur speedy, helium ni les racines : 0.45.2 sous le
compte statique, clé en `0640 root:asl-server`, un fragment qui redonnait
`--identity-key`, une sauvegarde `annuaire.redb.avant-*` à root ; après la
procédure, la même identité `n-…`, le même entrepôt, tout à l'uid dynamique.
Un fragment oublié à l'étape 1 fait refuser le démarrage, en le nommant.

`scripts/check-paquet.sh` est la barrière qui juge tout cela — y compris que le
paquet ne choisisse pas la posture, et que le `purge` ne dépossède personne.

## Licence

MPL-2.0 — voir [LICENSE](LICENSE).
