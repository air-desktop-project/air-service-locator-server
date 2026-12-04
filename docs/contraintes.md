# Contraintes

Les règles que ce dépôt tient, numérotées pour que `Cargo.toml` et les scripts
puissent les citer. Une contrainte sans contrôle est un vœu : chacune dit donc
**ce qui la fait respecter**, y compris quand la réponse est « rien, pas
encore ».

| | Contrainte | Contrôle |
|---|---|---|
| C1 | Étages 1 et 2 sans entrée-sortie | `check-etages.sh` |
| C2 | 100 % de couverture aux étages 1 et 2 | `check-couverture.sh` |
| C3 | Tout décodeur est fuzzé | `check-fuzz.sh` |
| C4 | `asl-client` n'embarque pas une ligne de C | `check-sans-c.sh`, sur le graphe **construit** ; borne à 120 unités |
| C5 | Aucune abstraction d'exécution | Revue |
| C6 | L'annuaire n'affirme jamais ce qu'il n'a pas mesuré | Revue, et les noms de l'API |
| C7 | Aucune donnée biométrique ne traverse le réseau | Revue |
| C8 | Refus de démarrer en root | `asl-loop-tokio::privileges`, et quatre essais |
| C9 | Réponses en temps constant sur les chemins d'autorisation | `asl-auth` : le type, et un essai |
| C10 | Rien ne se lit sans autorisation nominative | `asl-auth` : la forme de la fonction, un essai et une cible de fuzz |
| C11 | Un annuaire n'accepte d'un pair que ce dont ce pair est l'autorité | Essai — **à écrire** |
| C12 | La surface publique d'`asl-client` traverse une ABI C, et elle est stable | `check-abi.sh` (dépôt client) |
| C13 | Aucune donnée personnelle hébergée, hors les alias publics choisis (compte, domaine, machine) ; l'état vivant des services fédérés en mémoire seulement | Revue, et **le schéma d'`asl-registre`** — une colonne qui n'existe pas ne se remplit pas |
| C14 | Aucune authentification par secret partagé — des clés, et rien d'autre | `asl-cle`, `asl-session` (défi + liaison), une cible de fuzz, et un essai de bout en bout |
| C15 | La pile QUIC et HTTP/3 est celle d'`air-mail-server`, jamais réécrite | `check-pile.sh` : aucune pile tierce, et la greffe épinglée sur UN commit |
| C16 | Une seule toolchain, celle d'Air, datée | `check-toolchain.sh` |
| C17 | Tout enregistrement porte son origine, et rompre une relation efface ce qui en vient — **sauf le journal** | `asl-registre` : le type ; `asl-store` : trois essais |
| C18 | Le journal expire à 90 jours, et n'ouvre aucun canal temporel | `asl-store` : l'expiration par intervalle et trois essais ; la temporisation reste **à écrire** |
| C19 | Aucun tiers n'est appelé, et l'attestation est un choix de l'exploitant | Revue ; les racines d'attestation sont des fichiers (`--android-roots`) |
| C20 | ASL fonctionne sans DNS | Revue ; les essais joignent par adresse et clé |
| C21 | Un service système se justifie par écrit, et tourne non root : `DynamicUser=yes` (ou un compte dédié justifié) et les seules capacités nécessaires ; root est une exception écrite | `check-paquet-guardian.sh` (client) : `DynamicUser`, capacité ambiante = ensemble borné ; `check-paquet.sh` (serveur) : `DynamicUser=yes`, aucun `User=`, la clé par credential, aucune capacité |
| C22 | Rien ne s'exécute en script shell chez l'exploitant : des binaires ; un script de mainteneur imposé par dpkg est une ligne `exec` vers le binaire | `check-paquet-guardian.sh` (client) : le `prerm` à la lettre, les `Exec*=` des unités ; `check-paquet.sh` (client et serveur) : aucun script |

---

## C1 — Tout protocole est un CODEC, et les étages 1 et 2 ne font aucune entrée-sortie

**Un protocole de ce produit est une fonction des octets vers des messages, et
retour.** Pas un objet qui possède une socket, pas une boucle qui attend. Cette
formulation est plus forte que « pas d'entrée-sortie » : elle dit *ce qu'est* un
protocole ici, et pas seulement ce qu'il n'a pas le droit de faire.

Ce qu'elle achète est direct : **un codec s'éprouve entièrement depuis un
essai**, tampon par tampon, y compris sur les cas qu'un réseau ne produit
qu'une fois par an — un message coupé au milieu d'un entier, un champ répété, une
longueur qui déborde. Un protocole qui possède sa socket ne s'éprouve qu'en
simulant un réseau, ce qui mesure la simulation.

**C'est aussi ce qui rend la pile QUIC d'`air-mail-server` réutilisable ici**
(C15) : elle a été écrite sous cette règle, donc elle ne traîne aucune boucle
derrière elle.

Le découpage du workspace le suppose (cf. l'en-tête de `Cargo.toml`). Deux
choses le paient ici, et ce ne sont pas des considérations d'élégance :

- **L'expiration d'un bail est une question d'horloge.** Si l'horloge est un
  appel système au fond d'une boucle, éprouver une expiration coûte d'attendre
  quatre-vingt-dix secondes réelles. En paramètre de l'étage 2, un essai la
  pilote en trois lignes — et peut éprouver le rafraîchissement à la
  quatre-vingt-neuvième seconde, ce qu'aucune suite d'essais ne ferait autrement.
- **La sonde de joignabilité DÉCIDE à l'étage 2 et AGIT à l'étage 3.** « Faut-il
  sonder ce candidat, et que conclure du résultat ? » est une décision pure.
  « Ouvrir une connexion TCP et voir » est une entrée-sortie. Les mêler rendrait
  la première inéprouvable sans réseau.

**`check-etages.sh` existe.** Il refuse `std::fs`, `std::net`, `std::io`,
`std::process`, `std::thread`, `SystemTime`, `Instant` et `tokio` dans les
sources des étages 1 et 2, et refuse aussi ces crates dans leurs manifestes.

**Et il ferme le trou dont ce genre de liste souffre toujours** : il lit les
membres du workspace et EXIGE que chacun soit classé dans un étage. On ne peut
donc pas ajouter une crate sans la classer — c'est ainsi qu'une entrée-sortie
serait entrée sans que personne ne la voie.

Ce qu'il ne peut pas voir : une entrée-sortie atteinte à travers une dépendance
dont le nom ne dit rien. La revue reste nécessaire.

## C2 — 100 % de couverture aux étages 1 et 2

Une machine à états se pilote pas à pas depuis un essai ; une boucle asynchrone
ne se pilote pas, on l'attend. L'étage 3 est donc hors mesure — non par
indulgence, mais parce qu'y atteindre 100 % exigerait de simuler des pannes du
noyau, ce qui mesure la simulation.

**`check-couverture.sh` existe**, et il est entré avec `asl-id` — la première
crate à porter du code. Il aurait été trop tard de l'attendre davantage : c'est
en écrivant une crate qu'on écrit les essais qui la couvrent, pas six mois après.

**Il ne se laisse pas berner par le vide.** Une crate sans code a zéro région
couverte sur zéro : arithmétiquement parfaite, et vide de sens. Le script COMPTE
ces crates à part et les nomme, au lieu de les laisser gonfler un pourcentage.

**Les cinq crates des étages 1 et 2 portent désormais du code**, et aucune n'est
donc dans ce cas. Le compteur reste : il redeviendra utile à la sixième.

**Ce qu'il ne mesure pas** : la couverture dit qu'une ligne a été exécutée,
jamais qu'elle a été éprouvée. Un essai qui appelle sans rien vérifier rend
100 % et ne prouve rien. C'est la limite de tout gate de couverture, et elle vaut
d'être écrite pour qu'on ne prenne pas ce vert pour une garantie de correction.

## C3 — Tout décodeur est fuzzé

Les octets d'`asl-proto` viennent d'un inconnu, ceux d'`asl-api` aussi. Les
lints `deny` du workspace — `cast_possible_truncation`, `arithmetic_side_effects`
— voient une conversion douteuse, **jamais une borne oubliée**. Seul le fuzz
attrape la seconde.

Cas particulier qui mérite d'être nommé : un **numéro de port** hors de
`1..=65535` se REFUSE, il ne se tronque pas. Un port qui vaudrait `0` après
troncature ferait annoncer un service injoignable sans qu'aucune erreur ne soit
rendue.

**`check-fuzz.sh` existe**, avec quatre cibles : deux sur `asl-id`, deux sur
`asl-proto`.

Sur `asl-id`, elles partent des deux bouts — l'une lit des octets quelconques,
l'autre écrit seize octets quelconques et les relit. Sur `asl-proto`, elles
éprouvent deux choses différentes : les DÉCODEURS de valeurs, et la VALIDATION
d'un assemblage. Un port bien lu ne dit rien sur une annonce qui en porterait
deux fois le même.

**Les propriétés se vérifient sur le RÉSULTAT, jamais sur l'entrée.** Vérifier
l'entrée reviendrait à réécrire la validation dans le harnais et à comparer une
fonction à elle-même — ce qui passe toujours, y compris quand les deux sont
fausses de la même manière. Et un refus est éprouvé lui aussi : la raison rendue
doit s'appliquer vraiment.

**Ce que le gate N'EST PAS** : une campagne. Quelques secondes par cible depuis
un corpus neuf attrapent la panique qu'un changement vient d'introduire sur un
chemin déjà connu, et rien de plus. S'en réclamer davantage serait affirmer une
garantie qu'il n'a pas.

**Ce que la crate `fuzz/` coûte, et qui est nommé** : elle vit hors du workspace,
donc `cargo build --workspace` ne la touche pas. `check-compile.sh` et
`check-format.sh` couvrent les DEUX portées pour cette raison — ailleurs, deux
tranches ont perdu une campagne sur une signature de trait non répercutée.

## C4 — `asl-client` n'embarque que ce qu'il faut, et pas une ligne de C

Cette crate est liée par du code **qui n'est pas le nôtre** — et, avec les
liaisons Python, Ruby, C++, Kotlin et Swift, chargée dans des processus dont
nous ne savons rien.

- Elle ne dépend **jamais** d'`asl-store` ni d'`asl-annuaire`. S'annoncer ne
  doit pas coûter d'embarquer la base de données de l'annuaire.
- **Aucune ligne de C.** Ce n'est pas la même règle que pour le serveur : ici
  elle est structurelle. Une bibliothèque chargée dans un interpréteur Python ou
  Ruby qui lierait sa propre libcrypto entrerait en conflit avec celle du
  processus hôte, et ce genre de panne se diagnostique en jours. La pile QUIC
  d'`air-mail-server` est pure Rust, et c'est ce qui rend ce choix tenable.
- **`check-sans-c.sh` existe**, et il a commencé à examiner quelque chose le jour
  où `ed25519-dalek` est entré. Trois contrôles : aucune crate `*-sys`, ni `cc`,
  `bindgen` ou `pkg-config`, et **aucun objet compilé dans la sortie d'un script
  de construction** — le seul des trois qui regarde ce que la compilation a
  réellement fait.

  `libc` y est admise, et la raison est écrite : elle ne contient pas une ligne
  de C, ce sont des DÉCLARATIONS de l'ABI de la libc du système. Elle n'embarque
  aucune implémentation, donc elle n'entre en conflit avec rien.

- **La borne chiffrée est fixée : 120 unités construites**, et le graphe en
  compte **107** au 2026-09-09, dont 97 tierces.

  Le relevé se lit ainsi : **30 avant la greffe QUIC, 99 après, 107 une fois la
  boucle UDP posée** — `tokio` et ses dépendances. Il reste treize unités avant
  la borne, et **c'est l'entrepôt qui les demandera**. La conversation aura donc
  lieu au bon moment, ce qui est exactement ce qu'un nombre sert à provoquer.

  Elle porte sur ce qui est **construit**, jamais sur ce qui est résolu — voir
  ci-dessous pourquoi la distinction n'est pas une subtilité. Elle laisse une
  marge d'un cinquième : de quoi accueillir l'entrepôt et la boucle, et pas de
  quoi accueillir une bibliothèque de plus « puisqu'il reste de la place ».

  **Le nombre est là pour être discuté quand on le franchira, pas pour être
  relevé quand il gêne.** Sans lui, la règle se relâche d'une dépendance à la
  fois, et chaque pas paraît raisonnable.

  Le saut de 24 à 99 est celui de la greffe QUIC (`docs/transport.md`), et il
  était prévu par C15. Il ne se reproduira pas : il n'y a qu'une pile réseau.

- **`check-sans-c.sh` lit le graphe CONSTRUIT, pas le graphe résolu.** La
  distinction a failli lui coûter sa crédibilité le jour de la greffe : `rustls`
  déclare `ring` en dépendance optionnelle, nous ne l'activons pas, mais `ring`
  reste dans `Cargo.lock` et **il amène `cc` avec lui**. Le script aurait annoncé
  « VIOLATION cc » sur une crate que le compilateur ne touche jamais, et
  « VIOLATION windows-sys » sur une plateforme qui n'est pas la nôtre.

  `cargo build --unit-graph` rend exactement ce que cargo compilera. C'est une
  option `-Z`, donc instable : la stable que C16 épingle l'accepte sous
  `RUSTC_BOOTSTRAP=1`, que le script pose sur cette seule commande.

## C5 — Aucune abstraction d'exécution

`asl-loop-tokio` porte le nom de son moteur. Le jour où ce service tournera sur
le stack Air, il aura une **deuxième boucle** — écrite contre `air-async`, dans
une autre crate — qui pilotera **la même** machine à états. Rien à adapter entre
les deux, et la logique du service n'est écrite qu'une fois.

Une couche d'abstraction devrait être maintenue pour les deux, et finirait par
ne convenir à aucun.

## C6 — L'annuaire n'affirme jamais ce qu'il n'a pas mesuré

**La contrainte propre à ce produit, et celle dont une violation coûterait le
plus cher.**

Un annuaire qui dirait « en ligne » d'un daemon dont il a seulement reçu une
annonce affirmerait la joignabilité sans l'avoir constatée. Pour une machine
derrière un NAT, c'est faux — et c'est le cas courant. Un administrateur qui
voit « en ligne » et dont personne ne peut se connecter cherchera le défaut
partout sauf là où il est.

En pratique :

- **Le mot « en ligne » n'apparaît nulle part** — ni dans l'API, ni dans les
  applications, ni dans les journaux. Les états sont `annoncé`, `joignable`,
  `expiré` (`modele.md` §4.2).
- **`joignable` porte toujours sa date et son candidat.** Sans date, il décrit
  le passé au présent.
- **Un point d'écoute UDP n'est jamais `joignable`**, parce qu'il ne se sonde
  pas. Il est `non_sondé`, et les applications le montrent différemment plutôt
  que de laisser croire à un échec.
  **Une exception, et une seule** (décidée le 2026-09-29, Thierry ; décisions
  89 et 92, `protocole.md` §3 quater) : le point UDP de l'`asl-echo`, qui
  répond par une signature de la clé de la machine. Il devient `joignable`
  quand, et seulement quand, cette signature a été vérifiée — c'est une
  mesure, et C6 la permet. **Codé en 0.43.0** : `asl_annuaire::Session` ne sonde
  un point UDP que s'il est celui d'une annonce `asl-echo` ; `asl-proto`, qui
  ne connaît pas le nom du service, accepte depuis une mesure sur tout point
  UDP — `asl` ≤ 0.22.3 refuse donc l'objet d'annonce d'un écho mesuré, et
  lui seul (`protocole.md` §3 quater).
- **Un appareil qui se tait n'est pas mort.** La règle des orphelins
  (`modele.md` §2.1, 2026-09-18) n'efface un compte que quand tous ses
  appareils sont **révoqués** — un fait constaté —, jamais parce qu'aucun ne
  s'est présenté depuis longtemps. Un téléphone dans un tiroir est un appareil
  vivant, et un annuaire qui l'effacerait sur son silence affirmerait la mort
  d'une clé qu'il n'a pas mesurée. Le prix est dit là-bas : un compte dont la
  clé a été perdue sans révocation reste, et seul un humain qui le sait peut
  l'effacer.

Aucun contrôle automatique ne peut vérifier cela. C'est une règle de revue, et
c'est pourquoi elle est écrite ici plutôt que supposée.

## C7 — Aucune donnée biométrique ne traverse le réseau

Ni empreinte, ni gabarit facial. iOS et Android ne les exposent pas, et le
protocole ne doit pas faire semblant de les transporter.

Ce que le serveur vérifie est **une signature** produite par une clé qui vit
dans le matériel sécurisé du téléphone et que le système refuse de débloquer
sans confirmation biométrique. La confirmation est une **condition d'usage de la
clé**, appliquée par le matériel.

**Le corollaire est la règle utile** : aucun champ du protocole ne doit porter
un booléen d'authentification. Un serveur qui croirait un booléen envoyé par le
client ne vérifierait rien.

## C8 — Refus de démarrer en root

`asl-server` écoute sur un port, parle à un magasin, et **ouvre des connexions
sortantes vers des machines d'utilisateurs** pour les sonder. Rien de cela ne
demande de privilèges. Un port sous 1024 se cède par capacité ou par un proxy,
jamais en gardant `uid 0`.

## C9 — Les chemins d'autorisation répondent en temps constant

> **CE QUI A CHANGÉ AVEC L'ENRÔLEMENT.** `asl-auth` comparait un code présenté au
> code attendu, en temps constant, avec `subtle`. **Il n'y a plus de code
> attendu** : l'annuaire ne range que des empreintes et cherche par elles. La
> comparaison a disparu, et sa dépendance avec elle. La bonne façon de tenir une
> comparaison en temps constant reste de ne pas avoir de comparaison à faire.
>
> Ce que la contrainte exigeait tient toujours, et autrement : un code inconnu et
> un code périmé donnent le même refus, et rien ne les distingue — un code
> consommé est supprimé, pas marqué. Reste l'écart entre une recherche qui trouve
> et une qui ne trouve pas ; il porte sur une empreinte de 256 bits que personne
> ne sait approcher par tâtonnement.


**Un service hors de la portée du demandeur et un service inexistant rendent la
même réponse, après le même délai.**

Sans cela, l'écart de temps de réponse apprend à un demandeur authentifié que la
machine d'un autre existe, alors qu'il n'y a aucun droit dessus — et c'est tout
ce qu'il cherchait. L'annuaire sait où écoutent des services qui, par
construction, ne publient pas leur port : **c'est une cible de reconnaissance**,
et le seul endroit de ce produit où une fuite d'information est aussi utile à un
attaquant que le contenu lui-même.

**LE MORCEAU QUI COMPTE EST DANS LE TYPE** : `Decision::Refuser` **ne porte
aucune raison**. Ce n'est pas un oubli — une raison finirait, un jour de hâte,
dans une réponse, et « vous n'avez pas le droit » distingué de « ce service
n'existe pas » est exactement la fuite qu'on ferme.

**IL Y EN AVAIT UN SECOND, ET IL A DISPARU AVEC CE QU'IL PROTÉGEAIT.** Ce
document décrivait une comparaison de codes d'enrôlement en temps constant, puis
la levée d'une réserve sur `black_box` et l'arrivée de `subtle`. **L'annuaire ne
compare plus aucun code** : il ne range que leur EMPREINTE et cherche par elle
(voir C14). Il n'y a plus de comparaison à écourter, donc plus de canal à fermer,
donc plus de `subtle` — la meilleure façon de tenir une comparaison en temps
constant reste de ne pas en avoir à faire.

Ce que la contrainte exigeait tient toujours : un code inconnu et un code périmé
donnent le même refus, et rien ne les distingue — un code consommé est supprimé,
pas marqué.

## C10 — Rien ne se lit sans autorisation nominative

**Il n'existe aucune requête de résolution qui rende quoi que ce soit hors d'une
connexion authentifiée par une clé de machine.** Pas de mode anonyme, pas de
jeton porteur qu'on se passe, pas de service « public » — l'accès est une arête
entre deux comptes (`modele.md` §2.5), et elle se révoque en la retirant.

La conséquence à tenir dans le code : **toute réponse de résolution se calcule à
partir du compte propriétaire de la machine qui demande**, jamais à partir de ce
que la requête désigne. Un chemin qui rendrait un service parce que son
identifiant a été fourni — plutôt que parce que le demandeur y a droit — serait
la faille entière de ce produit, et elle passerait tous les essais qui ne la
cherchent pas.

Un essai par chemin de lecture, avec un compte tiers non autorisé, est le seul
contrôle qui vaille.

### Des droits accordés à des groupes — amendé le 2026-09-26

**L'arête change de bénéficiaire, pas de nature** (`modele.md` §2.12, §2.13,
`replication.md` décisions 40 et 41). Ce qui ouvre la résolution n'est plus une
arête d'un compte vers un compte, c'est **un droit accordé à un groupe** — et
un groupe est une liste NOMINATIVE de comptes, que ses administrateurs
tiennent et qui se lit. Rien de ce que C10 interdit ne revient :

- **Pas de mode anonyme** : il n'existe aucun groupe « tout le monde », et un
  groupe ne contient que des comptes nommés — jamais une machine, jamais un
  jeton.
- **Pas de jeton porteur** : un droit ne circule pas ; il vit à l'annuaire, sur
  un groupe dont les membres se retirent.
- **Toujours calculé depuis le demandeur** : la résolution part du compte
  propriétaire de la machine qui demande, réunit les droits de TOUS ses
  groupes sur la cible et sur ce qui la contient, et ne part jamais de ce que
  la requête désigne. `decider_resolution` prend un ensemble de droits déjà
  calculé pour le demandeur, comme elle prenait hier ses arêtes.
- **Le domaine racine ne transmet rien** : un droit sur lui ne descend pas dans
  les domaines des utilisateurs. Sans cette règle, administrer les racines
  serait lire tout le monde. Ses administrateurs y rangent leurs machines
  (0.39.0, `replication.md` décision 88) et voient ce qui y est rangé — rien
  au-delà.

**Ce qui s'ajoute aux essais** : un compte tiers qui n'est membre d'aucun
groupe ayant un droit ; un ancien membre retiré d'un groupe, dont la machine
demande encore ; un administrateur des racines qui demande un service d'un
domaine du niveau 1. Les trois reçoivent la même réponse, après le même délai,
que pour un service inexistant (C9).

**IL EXISTE.** `decider_resolution` prend la machine QUI DEMANDE et la cible
**déjà résolue** ; elle ne prend jamais ce que la requête désigne. Sa forme rend
donc la faute difficile à écrire, et un essai la cherche explicitement — un compte
tiers, une cible qui existe, aucune arête.

**Et une cible de fuzz recalcule la règle depuis les spécifications** plutôt que
d'appeler la fonction qu'elle éprouve : un harnais qui réutiliserait la même
logique ne vérifierait que sa propre cohérence, et passerait le jour où les deux
seraient fausses de la même manière.

## C11 — Un annuaire n'accepte d'un pair que ce dont ce pair est l'autorité

**La seule chose qui sépare une fédération d'une pagaille** (`annuaires.md` §2).

Tout objet a exactement un annuaire d'autorité : celui où le compte a été créé.
Une assertion signée par un pair est vérifiée **contre son périmètre**, pas
seulement contre sa signature — une signature valide sur une affirmation hors
périmètre reste un refus.

Un annuaire qui reçoit une telle assertion la **refuse et la journalise**. Il ne
la corrige pas et ne l'ignore pas en silence : c'est soit un défaut, soit une
attaque, et les deux méritent d'être vus.

**Le contrôle qui compte est un essai avec un pair hostile** — un annuaire de
test qui affirme être l'autorité d'un compte qui ne lui appartient pas. Sans cet
essai, la contrainte n'est qu'une intention, et elle tombera le jour où quelqu'un
optimisera le chemin de vérification.

**Pour un annuaire local, l'autorité est celle d'un DOMAINE** (2026-09-26,
`annuaires.md` §2 bis) : il n'est cru que sur les services des machines
rattachées aux domaines qu'il héberge — celles que les racines lui ont
transmises. Une affirmation sur une autre machine, fût-elle signée par une clé
d'annuaire inscrit et accepté, est **refusée, journalisée**, et ferme sa voie
(`protocole.md` §3 ter). L'essai qui compte est le même : un annuaire local de
test qui affirme l'état d'une machine d'un domaine qu'il n'héberge pas.

**Entre les deux racines, l'autorité est la même, et la contrainte se réduit à
une vérification** (`replication.md` §7) : la voie ne transporte que des
enregistrements de provenance `locale`. Ce qu'une racine aura reçu d'un
annuaire rattaché n'est pas à elle et ne passe pas — c'est « pas de
réplication transitive », tenu par le même refus journalisé qu'une assertion
hors périmètre.

## C12 — La surface publique d'`asl-client` traverse une ABI C, et elle est stable

Les liaisons Python, Ruby, C++, Kotlin et Swift passent toutes par là. Cela
impose deux choses qu'une bibliothèque Rust ordinaire n'a pas à respecter :

- **Aucun type Rust ne traverse la frontière.** Ni `String`, ni `Result`, ni
  générique, ni trait. Des entiers, des pointeurs opaques, des tampons et des
  codes d'erreur.
- **La rupture est un événement de version majeure**, pour les cinq liaisons à
  la fois. Une signature retirée casse du code que nous ne voyons pas, dans cinq
  écosystèmes qui ne se mettent pas à jour au même rythme.

**`check-abi.sh` existe**, dans le dépôt client. Il ne compare PAS un en-tête
généré : il lit les symboles réellement exportés par `libasl_client_ffi.so` et
les compare au registre committé `crates/asl-client-ffi/abi.txt`.

Le binaire plutôt que l'en-tête, et c'est plus fort : un en-tête décrit ce que le
code PRÉTEND exporter, `nm` dit ce qu'il exporte. Un `#[no_mangle]` oublié, un
`crate-type` mal formé, une fonction rendue conditionnelle par une feature — rien
de cela ne se voit dans un en-tête.

Un ajout fait échouer le contrôle avec un message doux : la décision d'ajouter est
libre, **c'est l'inscription au registre qui est exigée** — un registre en retard
ne protège plus rien. Un retrait échoue avec un message dur.

**Ce qu'il ne juge PAS : les signatures.** Changer un `int32_t` en `int64_t` sans
renommer la fonction casse les cinq liaisons sans qu'il bronche. Le jour où la
première fonction existera, il faudra soit un en-tête committé en plus, soit la
discipline de renommer ce qu'on change.

## C13 — Aucune donnée personnelle hébergée, hors l'alias public choisi

**Pas de courriel, pas de numéro, pas de nom, pas de mot de passe.** Un compte
est un identifiant, un jeu de clés publiques, et rien d'autre.

Ce n'est pas une posture. Cet annuaire sait déjà où écoutent des services qui ne
publient pas leur port ; y ajouter une identité civile ferait de sa base la cible
la plus intéressante du produit. **Ce qu'on n'héberge pas ne fuit pas, ne se
réquisitionne pas, et ne se perd pas.**

La seule exception est l'**alias public**, et elle est choisie par l'utilisateur,
facultative, et publique par construction (`modele.md` §2.1). Il ne rend qu'un
identifiant — jamais une machine, jamais un service, jamais un état.

**Le contrôle est le schéma du magasin.** Une colonne qui porterait un courriel
« pour la récupération de compte » ou un nom « pour l'affichage » violerait cette
contrainte, et c'est par là qu'elle tombera si elle tombe — jamais par une
décision explicite, toujours par une commodité.

### Ce que les domaines ajoutent, et pourquoi c'est encore compatible — amendé le 2026-09-26

**Deux choses entrent, et chacune est dite** (`modele.md` §2.11,
`annuaires.md` §5.4, `replication.md` décisions 34 et 35).

**L'alias de domaine est une seconde exception choisie**, à côté de l'alias
de compte : facultatif, posé par un administrateur du domaine, public par
construction — et l'application le dit au moment de le poser, « visible de
tous les comptes ». Il est **moins** que l'alias de compte : il n'est pas
unique, il ne se lit qu'authentifié, et il ne rend qu'un `d-…` — jamais le
propriétaire. Comme lui, c'est un texte que quelqu'un choisit ; « Maison
Dupont » y serait un nom, et la phrase de l'application est ce qui le rappelle.

**L'alias de machine est une troisième exception choisie** (0.26.0, décision
47), de la même nature que le nom de machine qu'il complète : facultatif, posé
par le propriétaire de la machine, du texte UTF-8 qu'il choisit — il peut
porter un nom de personne comme un nom de domaine complet. Il est rendu à qui
voit déjà la machine (son propriétaire, les droits `voir` et `localiser`), et
à personne d'autre : **aucun verbe ne le cherche**. L'application doit le dire
au moment de le poser, comme pour l'alias de domaine : il est visible de ceux
qui voient la machine.

**Les racines apprennent l'adresse IP, le port et l'état des services
fédérés** — ce que l'hybride de `annuaires.md` §5.3 leur épargnait. Une adresse
IP est une donnée qui peut désigner un foyer ; c'est le coût du renversement,
et la contrainte le borne ainsi :

- **En mémoire seulement, comme un bail.** Jamais dans l'entrepôt : le schéma
  d'`asl-registre` n'a pas de colonne pour elle, et c'est le contrôle de cette
  contrainte — `asl-registre` sait ÉCRIRE une entrée d'état pour le fil
  (`EntreeDEtat`, 0.28.0), mais l'entrepôt n'a aucune table où la ranger, et
  l'essai de bout en bout vérifie que du service fédéré, **seul le nom** y
  apparaît. Elle tombe quand plus aucun membre ne la confirme : trente
  secondes au plus après son dernier rapport (décision 52).
- **Le NOM, lui, se range** — amendé le 2026-09-29 (Thierry ; décision 100,
  0.40.0) : les racines déclarent une ligne de service ordinaire (machine,
  nom, `s-…` dérivé) au premier rapport, pour qu'un droit « Un service » se
  pose dessus, et la gardent. C'est ce qu'elles rangent déjà de tout service
  qu'on leur annonce : un nom choisi par le propriétaire de la machine, une
  clé à l'alphabet restreint comme `depot`. Jamais l'état vivant, jamais
  l'adresse.
- **Pas répliquée entre racines** : chacune la reçoit de l'annuaire local
  (`replication.md` §1).
- **Servie aux seuls comptes autorisés** (C10), et journalisée comme toute
  résolution — agrégée puis jetée (C18).

C'est exactement ce que les racines savent déjà des daemons qui s'annoncent
chez elles ; la différence est que ceux-ci s'annoncent ailleurs, et qu'on le
leur transmet.

### Un compte effacé laisse un identifiant et une date — et ce n'est pas une donnée personnelle

**Effacer un compte retire tout ce qu'il tenait et laisse le `u-…` marqué
effacé, avec la date et la cause** (`modele.md` §2.1, 2026-09-18). Ce reste
est compatible avec cette contrainte, et il faut dire pourquoi plutôt que le
supposer : C13 interdit ce qui identifie une *personne*. Un identifiant tiré
au hasard, dont la clé qui le prouvait, l'alias qui le nommait et tout ce
qu'il possédait ont été retirés, ne désigne plus personne — il dit qu'un
compte a existé et n'existe plus, ce qui est exactement ce que la réplication
et les caches ont besoin de lire pour ne pas le ressusciter. C'est le même
statut qu'un appareil révoqué : un état gardé pour empêcher une erreur, pas
pour décrire quelqu'un.

**Ce qui tomberait sous cette contrainte, et qu'on ne fait pas** : garder
l'alias « pour que personne ne le reprenne » — l'alias est une réclamation,
et l'effacement la retire ; garder les arêtes marquées « pour que les amis
voient » — elles nommeraient le compte chez d'autres, indéfiniment ; garder
les clés publiques des appareils « au cas où » — il n'y a pas de cas où. Et
**la seule chose que l'effacement ajoute au schéma est ce dont la règle des
orphelins a besoin** : `révoqué le` sur l'appareil, que `modele.md` §2.2
promettait déjà, et `effacé le` sur le compte. Pas `enrôlé le`, dont rien n'a
besoin — « pendant qu'on y est » est la commodité que le paragraphe précédent
nomme.

## C14 — Aucune authentification par secret partagé

**Des clés, et rien d'autre.** Ni mot de passe, ni jeton porteur durable, ni
secret d'API.

| Qui | Ce qu'il détient |
|---|---|
| Un utilisateur | Rien. Il n'a pas d'identifiants à retenir. |
| Un **appareil** | Une clé dans le matériel sécurisé du téléphone, débloquée par la biométrie. |
| Une **machine** | Une paire de clés Ed25519, générée sur place, dont la partie privée ne sort jamais. |
| Un **annuaire pair** | Sa clé de signature (C11). |

Un secret partagé a trois défauts qu'aucune précaution ne rattrape : il existe en
deux exemplaires au moins, il transite au moment où on le pose, et **quiconque
l'intercepte devient son porteur**. Une signature prouve la détention sans
transmettre ce qui est détenu.

**La seule chose qui ressemble à un secret partagé est le code d'enrôlement**
d'une machine, et il est nommé comme tel plutôt que déguisé : à usage unique,
valable dix minutes, et il n'ouvre qu'une opération — lier une clé. Le
justificatif durable est la clé.

**Et l'annuaire ne le garde même pas.** Il range l'EMPREINTE du code (SHA-256,
domaine séparé) et cherche par elle : une base qui fuit ne livre aucune machine
en cours d'enrôlement. « À usage unique » est tenu par une SUPPRESSION, dans la
même transaction que la liaison de la clé — deux enrôlements simultanés avec le
même code lieraient sinon deux clés à la même machine, dont une que son
propriétaire ignore.

**Les preuves de possession sont un second message signé, et un second domaine.**
Là où un pair prouve « je suis CETTE machine, déjà connue de toi », un porteur de
clé prouve « je détiens la clé que je te présente » — création de compte,
enrôlement d'une machine, là où l'identifiant N'EXISTE PAS ENCORE. **Les domaines
sont séparés pour qu'une signature de l'un ne vaille jamais pour l'autre** : sans
cela, il suffirait d'écouter une machine s'authentifier pour enrôler sa clé
ailleurs.

**Ed25519**, pur Rust, aucune dépendance C — c'est `asl-cle`, et
`check-sans-c.sh` le vérifie.

### CE QUE `asl-cle` A DÛ TRANCHER, ET QUI N'ÉTAIT PAS SPÉCIFIÉ

**Où la vérification a lieu.** Dans le protocole applicatif, par un défi–réponse,
et **pas dans TLS**. S'appuyer sur l'authentification cliente de TLS aurait lié
une décision de sécurité à ce que la pile QUIC empruntée sait faire aujourd'hui,
et l'aurait placée dans une crate qu'on n'écrit pas.

**Ce qui est signé.** Un message à champs de longueur FIXE : séparateur de
domaine, genre, identifiant de machine, défi, liaison de canal. **Tous fixes,
donc aucun préfixe de longueur et aucune ambiguïté** — un encodage sans préfixe à
champs variables permettrait de déplacer la frontière entre deux champs, et c'est
ainsi qu'on fait valoir une signature pour un message qu'on n'a pas écrit.

**Comment le rejeu est empêché.** Par le défi, tiré par l'annuaire, accepté une
seule fois.

### LE RELAIS EST FERMÉ, ET IL FAUT DIRE COMMENT

Ce paragraphe disait : « Un défi seul n'arrête pas un RELAIS — un intermédiaire
qui transmet le défi du vrai annuaire à la machine, puis la signature en retour,
s'authentifie comme elle. Seule une valeur propre à la connexion TLS, un
*exporter* (RFC 8446 §7.5), ferme ce chemin. `asl-cle` l'EXIGE en paramètre,
précisément pour qu'on ne puisse pas l'oublier en silence. Mais elle ne peut pas
vérifier que ce qu'on lui donne en est un. Si le transport n'en fournit pas, le
relais reste ouvert — et il faut le savoir. »

**Le transport en fournit un.** `ams_quic_tls::Connection::export` a été écrit
dans `air-mail-server`, sous son propre régime de couverture, et l'annuaire
dérive désormais sa liaison de canal de la poignée de main plutôt que de son
certificat.

Ce que le changement achète :

| | Empreinte du certificat | *Exporter* |
|---|---|---|
| Lie à | une IDENTITÉ | une SESSION |
| Deux connexions au même serveur | même valeur | **deux valeurs** |
| Deux serveurs, même certificat | même valeur | **deux valeurs** |
| Un relais qui monte sa propre poignée de main | passe s'il sert notre certificat | **ne passe pas** |

**Le défi reste, et son « à usage unique » aussi.** Il ne porte plus la
séparation des connexions — l'exporteur s'en charge —, mais il porte toujours la
FRAÎCHEUR : sans lui, une signature valide pour cette connexion vaudrait
indéfiniment sur elle.

Il n'y a plus d'intermédiaire que celui qui détient la clé privée du serveur —
mais celui-là **est** le serveur, et aucune liaison de canal n'y peut rien.

### CE QUE CELA A COÛTÉ, ET QU'IL FAUT SAVOIR

**`asl-client` DÉRIVE LA MÊME VALEUR**, et cette réserve est levée. Elle disait :
« Il vit dans un autre dépôt, épinglé sur une révision antérieure de celui-ci : il
compile toujours, et un daemon bâti dessus ne s'authentifierait plus. »

Son épingle est relevée, et il réexporte `ETIQUETTE_LIAISON` plutôt que de
laisser un porteur écrire la chaîne à la main — qui aurait une chance de se
tromper et zéro chance de s'en apercevoir avant la production. Il sait aussi
composer `POST /v1/enrolement`, ce qui a demandé de descendre la grammaire d'un
code d'enrôlement dans `asl-cle` : un daemon ne peut pas embarquer `asl-auth`,
qui est la couche de décision de l'annuaire.

**L'étiquette de l'exportateur est écrite dans `asl-cle`**
(`ETIQUETTE_LIAISON`), et une seule fois, pour la raison qui met déjà le message
signé là : une convention écrite deux fois finit par différer, et la panne serait
indiscernable d'une clé fausse.

### Ce que cette contrainte ne couvre pas encore

Les signatures ne sont **pas** post-quantiques. L'échange de clés de QUIC l'est —
`air-mail-server` porte un KEX hybride X25519 + ML-KEM-768 — mais signer avec
ML-DSA est une décision à prendre, pas une case à cocher, et elle n'est pas
prise.

## C15 — La pile QUIC et HTTP/3 est celle d'`air-mail-server`, jamais réécrite

`ams-quic`, `ams-quic-crypto`, `ams-quic-tls`, `ams-proto-quic`, `ams-proto-h3`,
`ams-h3`, `ams-quic-client`. Poignée de main, chiffrement des paquets, flux,
contrôle de flux, QPACK, extinction en deux temps — écrits sur tokio, **sans une
ligne de C**, et déjà éprouvés par un autre produit.

**Réimplémenter QUIC est le genre de décision qui paraît raisonnable un
après-midi et coûte deux ans.** Tirer une pile tierce paraît encore plus
raisonnable — et ferait entrer, en une ligne de manifeste, des dépendances C et
un calendrier de publication qui ne sont pas les nôtres.

**`check-pile.sh` existe**, dans les deux dépôts Rust. Il lit le graphe RÉSOLU,
donc les dépendances transitives — celles que personne n'a déclarées et que
personne ne regarde, et c'est par là que ce genre de crate entre.

Ce qu'il ne peut pas voir : une réimplémentation LOCALE. Un module qui écrirait
une poignée de main QUIC dans nos propres crates lui est invisible ; cela relève
de la revue.

**CES CRATES ONT VOCATION À MIGRER DANS `air`.** Elles sont tirées d'
`air-mail-server` aujourd'hui parce que c'est là qu'elles vivent ; le jour où
elles seront dans `air`, c'est la source qui change, pas le code. La dépendance
doit donc être épinglée et **documentée comme provisoire**, exactement comme
celle du dépôt client vers celui-ci.

## C16 — Une seule toolchain, celle d'Air, en version exacte

Rust `1.100.1`, égale à `~/Code/air/rust-toolchain.toml`. C'est une **stable**,
épinglée exactement — jamais un canal (`stable` tout court change toutes les six
semaines). Air, AMS et ASL y sont passés ensemble depuis `nightly-2026-08-15`, en
application d'ADR-207 d'Air.

**Ce dépôt n'emploie aucune fonction instable.** Deux outils seulement passent
une option `-Z` : `check-sans-c.sh` (`--unit-graph`, C4) et le fuzz
(`-Z sanitizer`, C3). Ils l'obtiennent de la même version par
`RUSTC_BOOTSTRAP=1`, posé sur leur seule commande — jamais par un second
compilateur.

C'est justement parce que le code se contenterait de n'importe quelle stable que
la contrainte est facile à violer par inadvertance — quelqu'un remarquera qu'il
pourrait suivre une autre version, et aura raison localement.

Il aurait tort globalement, pour deux raisons :

1. **La pile QUIC migrera dans `air`** (C15), où elle sera compilée par cette
   toolchain-là. Deux pins, ce sont deux LLVM, et les profils de couverture que
   l'un écrit, l'autre ne sait pas les relire. **Air a payé cette panne le
   2026-08-15** avec trois toolchains dans un même dépôt.
2. **Il y aura une version `linux-air`** de tous ces composants, sur la
   bibliothèque standard de `linux-air`, une cible JSON custom et `-Z build-std`,
   qu'Air obtient de cette même version par `RUSTC_BOOTSTRAP=1`. Découvrir ce
   jour-là que le code ne passe pas la toolchain d'Air serait le découvrir trop
   tard.

**`check-toolchain.sh` existe**, dans les deux dépôts. Il vérifie trois choses :
que `rust-toolchain.toml` déclare la version attendue, que la toolchain
RÉELLEMENT ACTIVE est celle-là — un pin que rustup n'honore pas ne pin rien —, et
que le dépôt `air` déclare la même.

**Le troisième contrôle ne tourne pas en CI**, où `air` est absent : le script le
DIT au lieu de rendre un vert muet. La dérive avec Air ne se voit donc qu'en
local, et c'est une limite qu'il faut connaître.

## C17 — Tout enregistrement porte son origine

**Une colonne sur tous les enregistrements, et une seule raison** : rompre une
relation de confiance efface tout ce qui en venait (`annuaires.md` §4.4). Sans
elle, la rupture serait approximative — il faudrait deviner ce qui venait de qui,
et ce qu'on ne saurait pas rattacher resterait.

Deux règles que le code doit tenir, et qu'un essai peut vérifier :

- **Aucun enregistrement n'entre sans origine.** Un chemin d'écriture qui la
  laisserait vide créerait un enregistrement que nulle rupture n'atteint. C'est
  la seule façon dont cette contrainte tombera, et elle tombera par un `INSERT`
  ajouté à la hâte, jamais par une décision.
- **Rompre efface, et l'essai qui compte le vérifie à l'envers** : après une
  rupture, aucun enregistrement ne doit subsister avec cette origine. Un essai
  qui se contenterait de compter ce qui a été supprimé ne verrait pas ce qui a
  été oublié.

> **ELLE ÉTAIT TOMBÉE, ET EXACTEMENT COMME ANNONCÉ CI-DESSUS.** La rupture
> n'atteignait que les comptes et les machines : un SERVICE ou une AUTORISATION
> venus d'un pair survivaient, alors qu'ils portent leur origine depuis le
> premier jour. Ce n'était pas une décision, c'était un `INSERT` ajouté à la hâte
> — le défaut que cette contrainte nomme.
>
> `oublier_ce_qui_vient_de` balaie désormais les six tables qui portent une
> origine — comptes, machines, services, autorisations, appareils, codes
> d'enrôlement — **avec leurs index**, et l'essai les vérifie une à une. Le
> journal, lui, survit : c'est l'exception, et elle est écrite plus bas.

### Le RETRAIT est une rupture partielle, et obéit aux mêmes règles

Un utilisateur peut retirer ses enregistrements d'une exposition
(`modele.md` §2.8). Le pair doit alors les effacer, exactement comme il efface
sur une rupture — le flux de synchronisation porte donc un **retrait** au même
titre qu'un ajout.

**Et la même limite s'applique** : on cesse d'affirmer, on demande l'effacement,
et un pair qui n'obéirait pas ne se distinguerait de rien. C'est pourquoi ce qui
compte n'est pas la mécanique du retrait mais **la retenue à l'exposition** :
n'exposer que ce qu'on a délibérément choisi d'exposer.

### L'exception, et il n'y en a qu'une : le JOURNAL

**Les lignes de journal survivent à une rupture** ([`journal.md`](journal.md)
§5 bis). Ce qui motive une rupture est souvent ce que le journal a enregistré —
un pair qui affirme hors de son autorité, un balayage, un volume anormal.
**Effacer le journal en rompant détruirait la preuve au moment précis où l'on
s'en sert.**

Cette exception doit être écrite dans l'essai de C17, et pas seulement ici. Un
essai qui vérifierait « plus rien de cette origine » sans l'exclure échouerait —
ou pire, ferait écrire le code qui efface les lignes de journal pour le
satisfaire.

**Elle est bornée par C18** : le journal survit à la rupture, mais il expire
quand même à quatre-vingt-dix jours. L'exception dure le temps d'une enquête,
pas le temps d'une archive.

**L'origine ne se déduit pas de l'autorité**, même si C11 fait aujourd'hui
coïncider les deux. Un champ qui repose sur l'invariant d'un autre se trompera le
jour où cet invariant bougera.

### Entre les deux racines, l'origine reste `locale` — et rompre n'efface rien

`Annuaire(n-…)` désigne une RELATION de confiance, qui se rompt et dont la
rupture efface. Entre racines il n'y a pas de relation à rompre : une seule
autorité, en deux exemplaires. Un enregistrement répliqué depuis l'autre racine
porte donc `locale`, et couper la réplication arrête le flux sans rien effacer
— l'effacer fermerait les comptes de gens qui n'ont rien fait. Qui a écrit est
dit par l'estampille (`modele.md` §2.10). **Proposé, à confirmer**
(`replication.md` §7, §10).

### L'anti-rejeu, qui est une exigence distincte et plus faible

Effacer par origine rend inutile la machinerie qu'on croyait devoir écrire —
assertions horodatées, révocations à date d'effet, tri du passé légitime et du
passé forgé. **Il n'y a rien à trier : on rompt, et tout part.**

Il reste un besoin, plus modeste : **empêcher le rejeu à l'intérieur d'une
relation vivante**. Sans marqueur monotone, une assertion signée et capturée peut
être rejouée plus tard et ressusciter un enregistrement retiré. Un numéro de
séquence **par relation**, et un récepteur qui refuse ce qui recule, suffisent.

C'est une exigence du flux de synchronisation, pas du modèle de confiance.

## C18 — Le journal est agrégé puis jeté, et n'ouvre aucun canal temporel

Toutes les requêtes sont journalisées, et les réplications aussi
([`journal.md`](journal.md)). C'est imposé, et c'est utile — statistiques,
détection d'abus, diagnostic, et la PREUVE qu'un pair a tenté d'affirmer hors de
son autorité (C11).

**Mais un journal de qui interroge quoi et quand est un actif à part, et cette
contrainte est ce qui l'empêche de devenir une archive comportementale.**

- **Les entrées brutes expirent à QUATRE-VINGT-DIX JOURS ; les agrégats
  survivent sans limite.** Un compteur « 4 812 résolutions cette semaine » ne
  nomme personne, et c'est pourtant lui qu'on regarde. Un trimestre couvre une
  saison et laisse le temps de découvrir un abus lent ; c'est aussi long pour un
  graphe d'usage horodaté, et c'est le prix assumé.
- **L'expiration s'exécute, et son ARRÊT est une alarme.** Une rétention qui
  repose sur une intention est une rétention infinie. La supervision doit porter
  sur **l'âge de l'entrée la plus ancienne**, jamais sur le fait que le travail
  « a tourné » : un travail qui tourne et n'efface rien passe tous les contrôles
  de la seconde sorte, et l'on découvre trois ans plus tard qu'on détenait trois
  ans.
- **La journalisation reste HORS du chemin de réponse.** Un chemin qui écrirait
  davantage sur un succès que sur un refus rendrait le temps de réponse
  dépendant du résultat, et rouvrirait exactement le canal que **C9** ferme.
  Aucune relecture n'attrape cette régression ; un essai de temporisation
  l'attrape.
- **Le journal n'est pas la porte par laquelle C13 tombe.** Une ligne qui
  emporterait un alias, un nom de machine ou un nom de service vers un système
  de statistiques externe hébergerait ailleurs ce qu'on refuse d'héberger ici.
- **Un compte qui s'efface n'efface pas son journal** (`modele.md` §2.1,
  2026-09-18). Les entrées brutes qui le nomment expirent à quatre-vingt-dix
  jours comme toutes les autres — pas avant, pas à part. Les effacer au moment
  de l'effacement détruirait la preuve au moment précis où l'on peut en avoir
  besoin : un compte qui se ferme juste après un abus est le cas que la
  rétention existe pour couvrir, et la même raison a fait survivre le journal
  à une rupture (C17, `journal.md` §5 bis). Le prix est le même et il est dit :
  pendant un trimestre, le journal sait encore ce que ce `u-…` a demandé — et
  un `u-…` effacé ne désigne plus personne (C13).

**Ce qui n'est PAS retenu par défaut** : l'adresse source du demandeur, et les
candidats servis. Le premier est le champ le plus identifiant du lot ; le second
ferait du journal une carte historique de l'infrastructure de tout le monde,
alors que la base courante n'en garde que l'état présent. **C'est le réglage
qu'on peut relâcher plus tard ; l'inverse ne se rattrape pas.**

**« Aucune ligne de C » DANS LE SERVEUR — TRANCHÉ LE 2026-09-09.** Elle est
posée pour `asl-client` (C4), où elle est structurelle. Côté serveur elle ne
l'était pas, parce qu'elle dépendait du magasin : un SQLite lie du C, un magasin
en Rust pur n'en lie pas. Cette section devait dire lequel des deux avait gagné,
et pourquoi. Le voici.

**`redb` a gagné, et le relevé est ce qui a tranché :**

| Candidat | Unités construites | Suspects |
|---|---|---|
| **`redb`** | **2** | aucun |
| `rusqlite` | 12 | `libsqlite3-sys`, `pkg-config` |
| `fjall` | 42 | `linux-raw-sys` |

`redb` ne tire que `libc`, **déjà dans le graphe et déjà admise ici** : ce sont
des déclarations d'ABI, pas une ligne de C. Le coût net est donc d'UNE unité.

Trois raisons, et la première n'est pas le nombre :

1. **`linux-air` arrive.** Tous les composants Rust auront une version reposant
   sur la bibliothèque standard de `linux-air` (C16). Une dépendance qui lie du
   C devrait y être portée ; du Rust pur suit la toolchain.
2. **La barrière serait restée rouge.** `check-sans-c.sh` porte sur le workspace
   entier. SQLite y ferait entrer `libsqlite3-sys` et `pkg-config` : il faudrait
   soit désarmer le contrôle, soit lui ajouter une exception — c'est-à-dire
   l'affaiblir là où il vient d'être renforcé.
3. **Le graphe.** La borne est à 120 unités ; il en restait treize.

**CE QUE CE CHOIX COÛTE, ET IL FAUT LE DIRE** : pas de SQL ad hoc, et **aucun
outil externe** pour ouvrir le fichier. Un administrateur qui veut regarder passe
par notre code. C'est tenable ici — les données sont peu nombreuses, les accès
sont connus d'avance, et C13 fait qu'il n'y a presque rien à regarder. Ce serait
un mauvais choix pour un produit dont la base se consulte à la main.

**La règle « aucune ligne de C » vaut donc désormais pour le serveur AUSSI**, et
ce n'est plus une intention : c'est ce que `check-sans-c.sh` mesure sur le
workspace entier.

## C19 — Aucun tiers n'est appelé, et l'attestation est un choix de l'exploitant

air-desktop est un projet libre qui ne dépend **ni de Google ni d'Apple pour
fonctionner**. Cette contrainte dit ce que cela impose, et ce qu'elle ne peut
pas promettre.

- **L'annuaire n'appelle aucun service tiers**, jamais — ni pour vérifier une
  attestation, ni pour décider d'un enrôlement, ni pour rendre une réponse. Ce
  qu'il vérifie, il le vérifie hors ligne. Une liste de révocation, si elle
  sert un jour, est un fichier que l'exploitant rafraîchit, pas un appel.
- **L'attestation est une posture par racine** (`--attestation required |
  optional | invitation`), et **aucune n'est une condition du service** : une
  racine en `optional` ou en `invitation` rend tout ce qu'une racine en
  `required` rend. L'attestation qualifie l'entrée d'un appareil (`modele.md`
  §2.2, la valeur `attestation`) ; elle ne conditionne rien d'autre. **Et
  elle qualifie CHAQUE entrée, pas seulement la première** (2026-09-21) : un
  appareil qui rejoint un compte présente sa chaîne comme le premier l'a
  fait, à sa preuve (`POST /v1/attestation`, `protocole.md` §2.2), et une
  racine en `required` ne le tient pour entré qu'à ce moment-là — d'où la
  valeur `attendue`. Une posture qui ne jugerait que le premier appareil
  serait une posture qu'un second appareil contourne.
- **Les racines de confiance sont des fichiers épinglés par l'exploitant**
  (`--android-roots`, et la racine App Attest dans le binaire), comme
  `--peer-key` l'est pour la réplication. Aucune ne demande un compte, une
  console ou une clé « gérée par » un tiers pour être obtenue. C'est ce qui a
  disqualifié Play Integrity (`protocole.md` §2.1, 2026-09-16).
- **Aucune bibliothèque d'un fournisseur de services dans les apps pour
  l'enrôlement** : l'attestation de clé d'Android est une fonction du système
  (`KeyGenParameterSpec.setAttestationChallenge`), App Attest une fonction
  d'iOS ; ni l'une ni l'autre ne passe par un SDK de services.

**Ce que cette contrainte ne peut pas promettre.** Prouver qu'une clé vit dans
du matériel, c'est faire confiance à qui a fabriqué ce matériel : la racine de
Google pour un Android certifié, celle de GrapheneOS pour les siens, celle
d'Apple pour un iPhone. C'est une confiance dans un **fichier**, choisie et
révocable par l'exploitant — pas dans un service. Une racine qui n'en veut
aucune tourne en `invitation`, et n'a alors aucun fabricant dans sa boucle.
**Cette posture est servie depuis le 2026-09-24** (`protocole.md` §2.2) :
l'exploitant émet un code, et c'est lui la caution — il dit qui entre, à la
place d'un fabricant. La contrepartie se dit sans détour : la porte du service
est alors gardée par un secret de cinquante bits, là où les deux autres
postures s'appuient sur une clé dans du matériel. C'est pourquoi elle est la
seule à s'accompagner d'une limite de débit écrite, et pourquoi l'usage unique
d'un code n'y tient qu'à la seconde près entre deux racines (`replication.md`
§3.2). Une racine qui n'appelle personne paie en vigilance ce qu'elle
n'emprunte à aucun tiers.

**Les notifications, depuis le 2026-09-25 : ni APNs ni FCM.** L'annuaire ne
les appelle pas, et les apps ne les emploient pas (`modele.md` §2.6,
`protocole.md` §2.2 « Les notifications »). Sur Android, un point de poussée
**UnifiedPush**, que l'utilisateur choisit — c'est son serveur de poussée, pas
celui du produit, et le service marche sans lui ; sur macOS, la connexion que
l'app tient déjà ; sur iOS, **aucune poussée** : la relecture à l'ouverture,
qui est aussi le repli partout. C'est le prix de C19 le plus visible pour un
utilisateur : un iPhone n'apprend une autorisation qu'en ouvrant l'app. APNs
reste une porte **nommée, non écrite** : si un exploitant la voulait, elle
serait son choix et désactivée par défaut, comme l'attestation.

## C20 — ASL fonctionne sans DNS

**Posée le 2026-09-27 par Thierry** : « ASL doit pouvoir fonctionner SANS DNS.
Ce service REMPLACE le DNS classique : la différence est qu'il est HORS de
contrôle des structures classiques : un utilisateur crée ses domaines SANS
l'avis de qui que ce soit, les enregistre, les maintient, les déploie sur ses
machines, et résout ensuite des noms/alias sans dépendre de qui que ce soit.
Dès lors qu'il dispose d'un compte, il dispose de l'accès aux ressources
propagées par ce service. »

- **Le cœur ne résout aucun nom DNS pour décider de quoi que ce soit.** Joindre
  une racine, la croire, créer un compte, enrôler une machine, s'annoncer,
  résoudre un service, fédérer un annuaire local : tout cela marche avec des
  adresses et des clés, sans résolveur.
- **La confiance repose sur les clés, jamais sur les noms.** Un annuaire se
  prouve par sa clé d'identité `n-…`, dans la poignée de main TLS
  (`annuaires.md` §2 quater, décision 53) comme au-dessus (les défis). Aucune
  autorité de certification, publique ou privée, n'entre dans la décision.
- **Les noms DNS restent permis comme locateurs**, et seulement ainsi : un nom
  est un moyen de joindre, qu'on peut omettre ; son absence ne bloque rien.
- **La périphérie, nommée** : ce qui touche au DNS HORS du cœur et n'engage
  pas le service — les réveils UnifiedPush vers le serveur de poussée que
  l'utilisateur a choisi (souvent `ntfy.sh` ; une notification manquée se
  rattrape à la relecture, `protocole.md` §2.2), le téléchargement des
  applications et des paquets, et tout nom qu'un utilisateur publie pour son
  confort. L'attestation Android n'en dépend pas : ses racines sont des
  fichiers (C19).
- **Ce que cette contrainte ne promet pas** : que les ancres ne changent
  jamais. Les locateurs des racines sont des adresses d'hébergeur ; ce qui ne
  change pas, ce sont leurs clés, et les nouveaux locateurs s'apprennent sur une
  connexion vérifiée par clé (décision 56).

## C21 — Un service système se justifie, et tourne non root

**Posée le 2026-11-28 par Thierry**, avec le gardien des ouvertures
(`guardian.md`, décision 112), qui en est le premier sujet.

- **Un service système est permis, mais chacun est expressément justifié dans
  la documentation** : ce qu'il fait pour toute la machine qu'une unité
  utilisateur ne pourrait pas faire. Aujourd'hui : `asl-server` (l'annuaire
  écoute pour tous et vit sans session ouverte — `paquet/asl-server.service`)
  et `asl-guardian` (il tient le pare-feu de la machine, et seul systemd
  peut céder `CAP_NET_ADMIN` — `guardian.md` §9). `asl echo` reste une unité
  utilisateur.
- **Par défaut, il tourne NON root** : un compte dédié — de préférence
  `DynamicUser=yes`, qui n'en crée aucun et ne demande donc aucun `postinst` —
  et **les seules capacités nécessaires**, en `AmbientCapabilities=`, bornées
  par `CapabilityBoundingSet=` à ces mêmes capacités. `asl-guardian` :
  `DynamicUser=yes`, `CAP_NET_ADMIN` seule. `asl-server` : `DynamicUser=yes`
  depuis 0.51.0 (le compte statique et son `postinst` ont disparu), la clé
  d'identité par credential (`LoadCredential=`), aucune capacité.
- **Root est une exception écrite et justifiée, jamais un automatisme.** La
  seule aujourd'hui : `asl-guardian --install-hook` (et ce qui le défait),
  un geste de l'exploitant, une fois, parce qu'il écrit deux fichiers d'ufw
  qui appartiennent à root (`guardian.md` §9). Aucun service ne tourne en
  root.
- **C8 reste en vigueur** : `asl-server` refuse de démarrer en root, et `asl
  echo` aussi.

**Contrôle** : `check-paquet-guardian.sh` (dépôt client) lit les deux unités du
gardien — `DynamicUser=yes`, ni `User=root` ni `User=0`, `AmbientCapabilities=`
et `CapabilityBoundingSet=` égales à `CAP_NET_ADMIN` ; `check-paquet.sh` (ici)
exige `DynamicUser=yes`, refuse toute ligne `User=`/`Group=`, et vérifie que
la clé arrive par `LoadCredential=`. Une unité nouvelle entre dans l'un de ces
contrôles, ou n'entre pas dans un paquet. La migration d'une machine qui porte
encore le compte statique est dans le README du dépôt (« Passer à
DynamicUser »).

## C22 — Rien ne s'exécute en script shell chez l'exploitant : des binaires

**Posée le 2026-11-28 par Thierry.**

- **Ce qui s'exécute chez l'exploitant est un binaire** de la suite — un
  service, une commande, un geste de dpkg. Aucune unité ne lance `sh -c`,
  aucune commande n'est un script, aucune logique ne vit dans un script de
  mainteneur.
- **Un script de mainteneur que dpkg impose se réduit à une ligne `exec` vers
  le binaire**, sans logique : le `prerm` d'`asl-guardian` est
  `#!/bin/sh` puis `exec /usr/sbin/asl-guardian --remove-hook "$@"`, et c'est
  le binaire qui distingue une mise à jour d'un retrait. Le contrôle de
  paquet vérifie le script à la lettre.
- **Les programmes que nos binaires lancent sont nommés par leur chemin
  absolu**, jamais cherchés dans `PATH`, et refusés si le fichier ou l'un de
  ses répertoires n'appartient pas à root ou s'écrit par un autre que root
  (`guardian.md` §9).

### Ce que cela protège, et ce que cela ne protège pas

**Un binaire n'est pas inviolable par root.** Root peut le remplacer, le
modifier, le lancer sous un débogueur, ou changer la bibliothèque qu'il
charge. Ce que la règle gagne est ailleurs : **pas d'interpréteur entre la
décision et l'acte** (un script se modifie d'un éditeur, se lit d'un `PATH`,
s'étend d'une variable), **une logique écrite une fois, éprouvée et
couverte** dans le dépôt plutôt que recopiée dans un shell qu'aucun essai ne
lance, et **un objet qui se vérifie** — une empreinte, une signature.

Ce qui protège vraiment ce binaire contre qui le modifierait, et que cette
contrainte ne remplace pas :

- **un paquet signé** (dépôt APT signé) et `dpkg --verify`, qui compare les
  fichiers posés aux empreintes du paquet ;
- **fs-verity ou IMA/EVM**, qui font vérifier par le noyau l'intégrité d'un
  fichier à chaque lecture ou exécution ;
- **`/usr` en lecture seule** (monté ainsi, ou image système immuable) ;
- **Secure Boot** et une chaîne de démarrage mesurée, sans quoi le noyau
  lui-même n'est pas digne de confiance.

Aucune de ces protections n'est posée par nos paquets aujourd'hui ; nous ne
promettons rien de plus que ce qui est écrit ici.

**Contrôle** : `check-paquet-guardian.sh` (dépôt client) — le `prerm` est
exactement `paquet/prerm`, deux lignes, la seconde un `exec` vers
`/usr/sbin/asl-guardian`, aucun autre script ; les `Exec*=` des unités ne
lancent que `/usr/sbin/asl-guardian`. `check-paquet.sh` (dépôt client) : le
paquet `asl` n'a aucun script. ~~Écart connu~~ **Résolu en 0.51.0** : le
paquet d'`asl-server` n'a plus aucun script de mainteneur — le compte est
dynamique, la clé arrive par credential, et ce que les scripts imprimaient est
dans `/usr/share/doc/asl-server/installation.txt` et `retrait.txt`.
`check-paquet.sh` (ici) refuse tout script, et vérifie que ces textes nomment
ce qu'ils promettent. Ce qu'ils faisaient revient à l'exploitant, et le README
le dit : `systemctl daemon-reload` après une mise à jour, `systemctl disable
--now asl-server` avant un retrait.
