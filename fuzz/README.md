# Le fuzz d'air-service-locator

**Ce que le fuzz attrape et que rien d'autre n'attrape** : une borne oubliée. Les
lints `deny` du workspace — `cast_possible_truncation`, `arithmetic_side_effects`
— voient une conversion douteuse ; ils ne voient jamais un index qui déborde d'un
cran sur une entrée que personne n'a imaginée. C'est la contrainte C3.

## Les cibles

| Cible | Graines | Ce qu'elle éprouve |
|---|---|---|
| `fuzz_asl_id_analyser` | `identifiant` | La LECTURE : des octets quelconques vers un identifiant, ou vers un refus. Aller-retour, canonicité, casse, rattrapage de Crockford, accord de `analyser_genre`. |
| `fuzz_asl_id_aller_retour` | `identifiant` | L'ÉCRITURE : seize octets quelconques vers un texte, et retour. C'est le sens qui compte en production — un identifiant naît d'un tirage. |
| `fuzz_asl_cle_signature` | `signature` | **Elle n'éprouve pas Ed25519** — `ed25519-dalek` s'en charge. Elle éprouve ce que NOTRE message lie : qu'aucun des quatre champs ne peut changer sans invalider la signature. Une faute de composition n'est attrapée par aucune bibliothèque de crypto. |
| `fuzz_asl_cle_certificat` | `certificat` | **Le certificat qu'un serveur présente, avant qu'aucune identité ne soit prouvée** : le lecteur est écrit à la main (décision 55). Rien ne panique ; un certificat frappé se relit ; une clé altérée d'un octet ne rend jamais la clé frappée. |
| `fuzz_asl_api_routage` | `routage` | Le chemin est **ce qu'un attaquant contrôle le plus complètement**. Aucun pourcent-encodage ne survit, aucun segment `.` ou `..` ne passe, et ce qu'on a compris se réécrit et se relit à l'identique. |
| `fuzz_asl_api_corps` | `corps` | Les corps de l'API mobile, et **le premier TEXTE LIBRE du produit** : un nom de machine accepte désormais l'UTF-8 entier. Tout relâchement d'un analyseur demande qu'on le pousse sur des octets qu'on n'a pas choisis. Aucun nom accepté ne porte de guillemet, de contrôle, ni de caractère qui change l'affichage de ses voisins. Et le **point de poussée** (2026-09-25) : une URL que l'annuaire APPELLERA — tout point accepté est `https://`, vers un nom DNS qui ne finit pas en étiquette numérique, sans identifiants ni fragment, sur le port 443, et se réécrit et se relit à l'identique. Et **le jeton d'écho** (0.42.0) : la demande `{"machine":"m-…"}` et le jeton rendu se réécrivent et se relisent à l'identique. |
| `fuzz_asl_auth_decisions` | `decisions` | **La propriété dont la chute serait la faille entière du produit** : un service ne se rend qu'à qui y a droit. Le harnais RECALCULE la règle depuis les specs et la compare à la décision — appeler la même logique n'aurait vérifié que sa propre cohérence. |
| `fuzz_asl_annuaire_session` | `session` | **La seule qui n'éprouve pas un codec** : une MACHINE À ÉTATS, donc des invariants qui doivent tenir après n'importe quelle suite d'événements. Une session close reste close, l'expiration est monotone, et C6 tient quoi qu'il arrive — **hors de l'`asl-echo`**, dont le point UDP se mesure (0.43.0) ; pour tout autre nom, aucun point UDP n'est jamais dit mesuré. |
| `fuzz_asl_proto_valeurs` | `valeurs` | Les trois décodeurs du protocole : protocole, port, nom de service. Le port est celui où une faute coûte le plus cher — un `65536` tronqué vaudrait `0`. |
| `fuzz_asl_proto_cadrage` | `cadrage` | **La cible qui vaut le plus cher** : des octets ENTIÈREMENT contrôlés par un inconnu vers une annonce, et retour. Aller-retour, idempotence de l'écriture, bornes du tampon de sortie, et le refus des échappements vérifié sur l'entrée. |
| `fuzz_asl_proto_liste` | `liste` | **La seule qui découpe sans comprendre.** `elements` suit les crochets, les accolades et les chaînes, et rend des tranches sans rien décoder — une faute n'y plante pas, elle coupe au mauvais endroit et rend deux moitiés qui se décodent en autre chose. Et c'est un CLIENT qui lit ces octets, dans les cinq liaisons. Elle vérifie que les tranches restent dans le tampon, dans l'ordre et sans se chevaucher, et que l'aller-retour est fidèle. |
| `fuzz_asl_proto_reponse` | `reponse` | Le message de réponse : un `joignable` porte toujours sa date, un bail tolère toujours un keepalive manqué. **Depuis 0.43.0, un point UDP peut être mesuré** — celui de l'`asl-echo`, l'exception de C6 — et ce lecteur, qui ne connaît pas le nom du service, l'accepte ; c'est la session (`fuzz_asl_annuaire_session`) qui tient que seul l'écho en porte un. |
| `fuzz_asl_proto_poussee` | `poussee` | La poussée de verdict. Elle éprouve les MÊMES invariants que la réponse — et c'est le but : la validation est écrite une fois pour les deux, et une cible par message attrape le jour où quelqu'un en recopierait une version affaiblie. |
| `fuzz_asl_registre_aller_retour` | `registre` | **La seule qui protège des octets DÉJÀ ÉCRITS.** Un codec réseau se rattrape à la connexion suivante ; celui-ci écrit sur un disque, et rend un enregistrement faux durablement. Le cas qui compte n'est pas le disque qui ment — c'est une version future relue par une version ancienne, ce qui arrive à chaque retour arrière de déploiement. |
| `fuzz_asl_registre_localisateur` | `localisateur` | **L'ADRESSE QUE LA MAISON DIT AU MONDE** (`--locator auto`, décision 64) : ce que le noyau écrit de ses adresses et de ses routes, et celle qu'on en choisit. La lecture est écrite à la main, champ par champ ; la graine est le relevé de speedy du 2026-09-28, adresses et routes séparées d'un octet nul. L'adresse choisie vient d'une ligne publiable — globale, ni temporaire, ni dépréciée, ni en essai —, sur l'interface nommée s'il y en a une, et aucune publiable de la même interface n'est plus petite ; rien de publiable, rien de choisi. |
| `fuzz_asl_store_application` | `application` | **LA SEULE DE L'ÉTAGE 3, ET C'EST DÉLIBÉRÉ.** L'entrepôt fait des entrées-sorties, sa couverture est hors de portée — mais l'APPLICATION des opérations, elle, se fuzze : un attaquant qui tient l'autre racine choisit ce qu'on applique, et aucune suite de cadres ne doit faire paniquer ni corrompre. L'entrepôt est EN MÉMOIRE (`Entrepot::en_memoire`), donc sans `fsync` : des milliers d'applications par seconde là où un disque en ferait quelques centaines. Elle éprouve que rien ne panique dans les deux modes — le flux avec ses gardes, l'instantané avec la règle de conflit —, et que l'instantané se relit intact après coup, ce qui prend en défaut tout index laissé en désaccord avec sa table. |
| `fuzz_asl_session_reponse` | `session-reponse` | **La seule qui compose au lieu de décoder** : une requête quelconque vers une réponse HTTP, dans un tampon dont la taille n'est pas garantie. Elle a trouvé sa première faute en vingt secondes — le corps mangeait la place du `content-length`, et un `GET` perdait un champ que le `HEAD` de la même ressource gardait (§9.3.2 de RFC 9110). |
| `fuzz_asl_attest_objet` | `attestation` | **LA PLUS EXPOSÉE DU DÉPÔT** : ces octets viennent d'un appareil qui n'a PAS ENCORE DE COMPTE. Toutes les autres grammaires se lisent après qu'une identité a été établie ; celle-ci se lit avant, et c'est ce qu'elle sert à établir. Elle éprouve trois choses qu'un objet bien formé ne montre jamais : que le curseur AVANCE toujours (sans quoi un conteneur boucle indéfiniment), que tout ce qui est rendu est une tranche DE L'ENTRÉE (sans quoi le nonce se calculerait sur autre chose que ce qui a été signé), et que `authData` se reconstitue octet pour octet depuis ses morceaux. |
| `fuzz_asl_apple_verifier` | `apple` | **LA SEULE DONT UN `Ok` PEUT ÊTRE UNE CONTREFAÇON.** Sous la racine du banc, une seule clé a jamais été certifiée ; tout `Ok` doit rendre exactement celle-là, sinon libFuzzer a forgé une attestation pour une clé qu'aucune chaîne n'a signée. Elle part d'un objet ACCEPTÉ — c'est pourquoi la racine est celle du banc et non celle d'Apple, sous laquelle tout serait refusé à la chaîne et rien après ne serait exercé. |
| `fuzz_asl_keystore` | `keystore` | **LA SECONDE DONT UN `Ok` PEUT ÊTRE UNE CONTREFAÇON**, et la seule qui parte d'une capture RÉELLE : la chaîne du Fairphone 5 du 2026-09-16, sous la racine de Google. Sous cette racine, la seule feuille que libFuzzer tienne est celle de la capture ; tout `Ok` doit donc rendre exactement sa clé, sinon une chaîne a été forgée sans la clé de Google. Elle éprouve aussi, sur des octets quelconques, que la case du fil se découpe sans paniquer, que le lecteur de `KeyDescription` ne panique pas et ne rend que des tranches de l'entrée, que tout refus est nommé, et que le verdict est stable. |
| `fuzz_asl_reveil` | `reveil` | **LES SEULS OCTETS QUE L'ANNUAIRE LIT D'UN SERVEUR QU'IL N'A PAS CHOISI** : la ligne de statut d'un serveur de poussée désigné par l'utilisateur, et les adresses qu'un nom quelconque résout. Un code n'est rendu que d'une ligne `HTTP/1.x` entière, ce qui la suit ne change rien, une IPv4 enfouie (`::ffff:0:0/96`, `64:ff9b::/96`) se juge comme elle-même, et rien hors de `2000::/3` n'est admis. |
| `fuzz_asl_racines` | `racines` | **CE QU'ON CROIT D'UN INCONNU, AVANT DE LE CROIRE** : une liste de `GET /v1/racines` et le certificat qu'un pair présente (décisions 53, 54, 56). Une liste acceptée ne ment pas — chaque clé est un point qui se déduit en l'identifiant écrit à côté, recalculé ici ; un certificat n'est une identité que d'un seul maillon, et c'est celle de la clé qu'il porte ; rien d'attendu, rien de cru. |
| `fuzz_asl_echo_sonde_annuaire` | `echo` | **LE PREMIER DÉCODEUR QU'UN INCONNU ATTEINT SUR UNE MACHINE** : n'importe qui peut envoyer 384 octets au port de l'écho (`protocole.md` §3 quater). Une sonde lue se réécrit à l'octet près ; chaque refus s'applique vraiment ; et sous la seule racine crue, une sonde ACCEPTÉE est exactement celle que la racine signerait pour ces champs — Ed25519 est déterministe, le harnais resigne et compare : un `Ok` n'est jamais une contrefaçon. Les graines sont les vecteurs figés, donc acceptées. |
| `fuzz_asl_echo_sonde_jeton` | `echo` | La sonde d'`asl ping` : deux signatures et un jeton lu à l'intérieur, et la décision entière de l'écho (`asl_echo::accepter`, qui trie les deux genres) sur des octets bruts. Une sonde acceptée porte un jeton que la racine émettrait tel quel et une signature que le sondeur des vecteurs ferait tel quel — sinon un jeton intercepté servirait sans la clé qu'il nomme. |
| `fuzz_asl_echo_reponse` | `echo` | Ce que lit `asl ping` — et l'annuaire quand il sonde — d'une socket où n'importe qui peut écrire. Une réponse lue se réécrit à l'octet près, une IPv4 enfouie comprise ; le port nul se refuse à sa place ; une preuve qui vérifie sous la clé de la machine est exactement celle que la machine signerait. |
| `fuzz_asl_echo_jeton` | `echo` | Le jeton de `POST /v1/echo/jetons`, en 193 octets et en 386 chiffres hexadécimaux : les deux lecteurs, et leur accord (majuscules comprises). Un jeton lu se réécrit à l'identique ; un jeton cru sous la seule racine est celui qu'elle émettrait. |
| `fuzz_asl_proto_annonce` | `valeurs` | La VALIDATION d'une annonce. `Annonce::nouvelle` est le seul constructeur : une annonce qui existe est valide, et une seule brèche suffirait pour que les couches au-dessus héritent d'un invariant qu'elles croient tenu. |

**Deux cibles par crate, et ce n'est pas une redondance.**

Pour `asl-id`, elles partent des deux bouts et n'atteignent pas les mêmes
valeurs : la première n'explore que ce que le décodeur accepte, la seconde couvre
l'espace des seize octets, y compris ceux qu'aucune chaîne plausible ne produit.

Pour `asl-proto`, elles éprouvent deux choses différentes : les DÉCODEURS de
valeurs d'un côté, la VALIDATION d'un assemblage de l'autre. Un port bien lu ne
dit rien sur une annonce qui en porterait deux fois le même.

## La forme des propriétés

Elles se vérifient **sur le RÉSULTAT, jamais sur l'entrée**. Vérifier l'entrée
reviendrait à réécrire la validation dans le harnais et à comparer une fonction à
elle-même — ce qui passe toujours, y compris quand les deux sont fausses de la
même manière.

Et un refus est éprouvé lui aussi : la raison rendue doit **s'appliquer
vraiment**. Une erreur juste qui désigne la mauvaise cause est crue, donc pire
qu'une erreur vague.

## Lancer

```sh
# Ce que la CI lance : quelques secondes par cible, depuis les graines.
scripts/check-fuzz.sh --smoke

# Une vraie campagne, sans borne de temps.
cd fuzz && cargo fuzz run fuzz_asl_id_analyser corpus/fuzz_asl_id_analyser seeds/identifiant
```

**Le smoke-test N'EST PAS une campagne.** Quelques secondes par cible depuis un
corpus neuf n'explorent pas ce que des heures explorent : ce job attrape la
panique qu'un changement vient d'introduire sur un chemin déjà connu, et rien de
plus. S'en réclamer davantage serait affirmer une garantie qu'il n'a pas.

## Les graines

Chacune est **nommée pour ce qu'elle éprouve** — `debordement`,
`crockford-rattrape`, `symbole-u-refuse`. Une graine qu'on ne sait pas nommer est
une graine dont personne ne sait ce qu'elle apporte, et `check-fuzz.sh` refuse
les noms de quarante caractères hexadécimaux : ce sont des trouvailles brutes de
libFuzzer, dont la place est `corpus/`.

**Une trouvaille peut devenir une graine, à condition d'être renommée.**
`session/regression-keepalive-tardif` est l'entrée qui a fait tomber
`fuzz_asl_annuaire_session` à sa première campagne : une session expirée y
ressuscitait au premier keepalive. Elle est gardée pour que cela ne repasse
jamais — sous un nom qui dit ce qu'elle prouve, et non sous son SHA-1.

## Le corpus n'est pas versionné

libFuzzer garde **toute** entrée qui apporte un chemin nouveau, y compris des
milliers de variantes du même : sur `air-mail-server`, treize campagnes de vingt
secondes ont laissé 135 000 fichiers.

Le versionner avant d'avoir de quoi le réduire (`cargo fuzz cmin`) coûterait plus
qu'il n'apporterait — et l'historique garde ce qu'on y met. À reconsidérer le
jour où une campagne longue aura trouvé quelque chose qui mérite d'être gardé.

## Cette crate vit hors du workspace

Les trois raisons sont en tête de [`Cargo.toml`](Cargo.toml), et **aucune n'est
celle d'`air-mail-server`** : là-bas c'est un conflit de toolchain, ici la crate
emploie la toolchain du workspace — Rust 1.100.1, celle d'Air —, et ses options
`-Z` lui sont ouvertes par `RUSTC_BOOTSTRAP=1` (voir `scripts/check-fuzz.sh`).

La conséquence, elle, est la même et elle a coûté cher là-bas : `cargo build
--workspace` ne touche pas cette crate. `scripts/check-compile.sh` et
`scripts/check-format.sh` couvrent donc les DEUX portées.
