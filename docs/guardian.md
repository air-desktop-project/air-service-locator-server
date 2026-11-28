# Le gardien des ouvertures — `asl-guardian`

**Décidé (2026-11-28, Thierry ; décision 112) : le service se rend maître des
pare-feu qu'il traverse.** Un composant d'air-service-locator, et tout service
qui le demande, **déclare** ce dont il a besoin — un protocole, des ports, une
**portée** — et un démon unique, `asl-guardian`, le traduit en ouvertures dans
le pare-feu de la machine et dans celui de la box. Aucune adresse n'est jamais
écrite par personne : la portée est recalculée à chaque changement du réseau,
et d'abord à chaque **changement de préfixe** de la box. C'est l'exigence
première du produit (Thierry) : si un changement de préfixe oblige à revoir
une configuration à la main, la solution n'est pas acceptable.

Les noms — binaire, options, fichiers, portées — sont en anglais, comme toute
la grammaire de la suite ; le texte, ici et dans les messages, en français.

---

## 1. Pourquoi : seize jours sans écho, et personne pour le dire

Le 2026-11-12, la box de la maison a changé de préfixe IPv6 :
`2a01:cb19:d27:2f00::/64` est devenu `2a01:cb19:aa5:9600::/64`. Trois
configurations l'écrivaient en dur :

- les règles ufw de speedy, helium, neon et carbon, qui n'ouvraient 6630 et
  6631–6639 qu'à l'ancien préfixe ;
- le `--peer` des deux membres de l'annuaire local `n-7MSV…`, chacun nommant
  l'autre à son adresse d'avant.

Les deux membres restaient « vivants » pour les racines (leur voie vers elles
tenait), les racines renvoyaient donc les échos de la maison vers un annuaire
local que plus personne ne pouvait joindre, et neon, oxygen et carbon sont
restés « partis » seize jours. Le 2026-11-28, tout a été rouvert à la main —
ports asl ouverts à toute source, `--peer` sur les adresses ULA — et c'est
précisément ce geste que le gardien doit rendre inutile.

**La leçon n'est pas « écrire de meilleures règles »** : toute règle qui nomme
une adresse globale de la maison est fausse au prochain préfixe. Elle est que
le pare-feu doit être tenu par quelque chose qui SAIT ce que le service
demande et VOIT le réseau du moment.

---

## 2. Les déclarations : qui, quoi, depuis où, combien de temps

Une **déclaration** est un quadruplet :

| Champ | Ce qu'il dit | Exemple |
|---|---|---|
| **qui** | le composant ou le service qui la fait — un nom pour le journal, et, sur la socket, l'identité du processus (§4) | `asl-echo`, `asl-server`, `air-sshd` |
| **quoi** | un protocole et une plage de ports, 1 024 ports au plus | `udp 6633`, `tcp 2222`, `udp 6631-6639` |
| **depuis où** | une **portée** (§3), jamais une adresse | `anywhere`, `local-network` |
| **combien de temps** | le temps de la connexion qui la porte (§4), ou tant que le fichier existe (§5) | — |

et, facultativement, **`box`** : ouvrir aussi dans la box (§7). Elle n'a de
sens qu'avec `anywhere` ou `directory` — le réseau local n'a pas à traverser
la box.

**Deux canaux, et deux seulement :**

1. **la socket tenue** (§4), pour ce qui naît et meurt avec un processus : le
   port qu'un écho vient de tirer, l'annuaire local qui démarre ;
2. **les fichiers `/etc/asl/openings.d/*.conf`** (§5), pour les ouvertures
   permanentes — y compris celles des **services tiers**, que rien n'oblige à
   parler à asl : le sshd de la maison s'y déclare en une ligne.

---

## 3. Les portées, recalculées en continu

| Portée | Ce qu'elle contient | D'où le gardien le sait |
|---|---|---|
| `anywhere` | toute source, IPv4 et IPv6 | — |
| `local-network` | les /64 globaux et ULA des interfaces du réseau local, `fe80::/10`, les sous-réseaux IPv4 sur le lien, **plus ce qui vient d'en disparaître, le temps d'une grâce** | les adresses des interfaces (`/proc/net/if_inet6`, drapeaux par `asl-adresses`), les routes (`/proc/net/route`, `/proc/net/ipv6_route`) |
| `roots` | les adresses des racines | la liste embarquée et les `--federation` du moment, relus |
| `peer` | les adresses de l'autre membre de l'annuaire local | ce que les racines en publient (`asl where n-… asl-directory`) et l'ULA de secours |
| `directory` | l'annuaire qui tient le bail du déclarant | le bail lui-même : le déclarant le dit sur la socket (§4) |

**Les interfaces du réseau local** sont celles par où l'on sort — une route
par défaut, IPv6 ou IPv4 —, ou celles que l'exploitant nomme
(`--interface`). Un tunnel n'en porte pas : son préfixe n'est pas « le réseau
local ».

**Un préfixe est un /64** : la taille de tout lien IPv6 où SLAAC fonctionne,
et celle qu'une box délègue au réseau de la maison.

**La grâce** (`--grace`, une heure par défaut) : un réseau qui n'est plus vu
reste dans `local-network`, compté depuis la dernière fois qu'on l'a vu. Un
changement de préfixe déprécie les adresses de l'ancien avant de les retirer,
et un voisin peut encore en parler entre-temps ; la grâce laisse ces
conversations finir. Elle ne rouvre jamais un réseau qu'on n'a pas vu.

**Le recalcul** se fait toutes les `--interval` secondes (cinq par défaut),
par une relecture complète de `/proc` — quelques microsecondes. Le premier jet
se faisait réveiller par `ip -o monitor` ; il est retiré (§9, « Les programmes
qu'il lance ») : un programme de moins lancé avec une capacité, pour cinq
secondes au plus de délai, que la grâce couvre largement.

---

## 4. La socket tenue : la connexion est le bail

Comme une annonce (`protocole.md` §1) : **une ouverture demandée sur la socket
vit ce que vit la connexion**. Le processus meurt, la connexion se ferme,
l'ouverture se retire après **dix secondes** de grâce (le temps qu'un
redémarrage reprenne la même). Rien n'est à « nettoyer » après une panne.

- **Chemin** : `/run/asl/guardian.sock`, socket Unix de type flux, mode `0660`,
  groupe `asl-guardian`. Un composant qui n'est pas du groupe ne s'y connecte
  pas, et fait comme aujourd'hui (§8).
- **Grammaire** : une ligne par demande, en ASCII, les mêmes champs que les
  fichiers (§5) :

  ```text
  → open asl-echo udp 6633 anywhere box
  ← ok
  → open asl-echo udp 6633 directory
  ← refused: scope directory needs a lease (lease <n-…>)
  → lease n-0PWT8HZD80QMSPPDZ5CQXXYHQC
  ← ok
  → status
  ← … (§9)
  ```

  Une réponse par ligne, `ok` ou `refused: <raison>` — la raison en anglais,
  puisqu'elle est grammaire ; le journal du gardien la dit en français.
- **L'identité du demandeur** : `SO_PEERCRED` (uid, gid, pid), lue à la
  connexion. C'est elle que la politique juge (§6), jamais un nom déclaré.
- **Le port doit être à lui** : le gardien vérifie, dans `/proc/<pid>/fd` et
  `/proc/net/{udp,udp6,tcp,tcp6}`, que **le processus demandeur détient une
  socket liée au port demandé**. Un processus du groupe ne peut donc pas
  ouvrir le port d'un autre, ni un port qu'il n'écoute pas. La plage
  6631–6639 n'est ouverte qu'à un port à la fois, celui que l'écho a tiré.

---

## 5. Les fichiers : `/etc/asl/openings.d/*.conf`

Une ouverture par ligne, quatre champs, `box` en cinquième facultatif, `#`
pour un commentaire :

```text
# name       protocol  ports       scope           [box]
air-sshd     tcp       2222        local-network
asl-server   udp       6630        anywhere        box
```

- **Le répertoire et chaque fichier appartiennent à root** et ne sont écrits
  ni par le groupe ni par les autres ; sinon le fichier est **ignoré**, et le
  journal dit pourquoi. Le gardien tourne avec `CAP_NET_ADMIN` : un fichier
  qu'un utilisateur pourrait écrire serait pour lui une façon d'ouvrir le
  pare-feu.
- Seuls les `*.conf` sont lus : une copie (`.conf~`, `.dpkg-old`) ne
  s'applique pas par surprise.
- **Une ligne fautive n'empêche pas les autres** ; elle est dite, avec son
  numéro.
- Les fichiers sont relus à chaque tour : en ajouter un n'exige ni
  redémarrage ni signal.
- C'est ici que **les services tiers** se déclarent. Le gardien ne leur
  demande rien d'autre : aucune bibliothèque, aucun protocole.

---

## 6. La politique : `/etc/asl/guardian.conf`

Ce que chaque demandeur **de la socket** a le droit de demander. Les fichiers
de §5, écrits par root, ne passent pas par elle : root a déjà tous les droits.

```text
# who                 protocol  ports       scopes                       box
user asl-server       udp       6630        anywhere,peer,local-network  yes
group asl-echo        udp       6631-6639   anywhere,directory           yes
```

- `user <nom|uid>` ou `group <nom|gid>` ; la première ligne qui couvre la
  demande l'emporte ; **rien ne couvre, rien n'est ouvert** (`refused: policy`).
- Le paquet pose un **exemple**, `guardian.conf.example`, jamais le fichier :
  ce qu'on ouvre est le choix de l'exploitant (C19 l'a dit pour
  l'attestation, la même raison vaut ici).
- La politique est relue à chaque demande. Une ouverture déjà accordée que la
  politique ne couvre plus est retirée au tour suivant, et le demandeur le
  lit sur sa connexion (`revoked: policy`).

---

## 7. Les points d'accroche : posés une fois, puis seul le contenu bouge

**Le gardien ne réécrit jamais les règles de l'exploitant.** Il pose, une
fois et à la demande (`asl-guardian --install-hook`), un renvoi vers des
ensembles qui sont à lui ; ensuite il ne touche plus qu'au contenu de ces
ensembles. Un changement de préfixe, c'est un échange d'ensemble, pas une
règle de plus.

### 7.1 ufw (speedy, helium, neon, carbon)

- **Deux ensembles `ipset`** de type `hash:net,port`, `asl-guardian-6`
  (`family inet6`) et `asl-guardian-4` (`family inet`) : une entrée est un
  réseau source ET un protocole-port de destination
  (`2a01:cb19:aa5:9600::/64,tcp:2222`). Ouvrir 2222 au réseau local n'ouvre
  donc ni 2222 au reste du monde, ni les autres ports au réseau local.
  `anywhere` s'écrit en deux moitiés (`::/1`, `8000::/1`, `0.0.0.0/1`,
  `128.0.0.0/1`) : un `hash:net` refuse la longueur nulle.
- **L'accroche** : une règle par famille, entre deux marques, à la fin de la
  chaîne `ufw…-before-input` de `/etc/ufw/before.rules` et `before6.rules`,
  juste avant le `COMMIT` :

  ```text
  # BEGIN asl-guardian — posé par `asl-guardian --install-hook`, retiré par `asl-guardian --remove`
  -A ufw6-before-input -m set --match-set asl-guardian-6 src,dst -j ACCEPT
  # END asl-guardian
  ```

  **Pourquoi dans ufw et pas dans une table à nous** : sous nftables, un
  paquet traverse toutes les chaînes de base accrochées à `input`, et le
  `drop` de l'une l'emporte sur l'`accept` de l'autre. L'acceptation doit
  vivre dans la chaîne d'ufw.
- **Le remplacement est atomique** : un ensemble de travail rempli, puis
  `swap`, en un seul `ipset restore`. Le pare-feu ne voit jamais un ensemble
  à moitié rempli.
- **Au démarrage, les ensembles doivent exister AVANT ufw** : une règle qui
  nomme un ensemble absent fait échouer `iptables-restore`, et ufw ne charge
  plus rien. `asl-guardian-sets.service` (oneshot, `Before=ufw.service`,
  `WantedBy=ufw.service`) les recrée vides ; le gardien les remplit ensuite.
  `--install-hook` l'active ; `--remove` la désactive.
- **`--install-hook` se défait seul s'il échoue** : si `ufw reload` refuse
  l'accroche, les deux fichiers sont remis comme avant et ufw rechargé. Une
  copie `<fichier>.asl-guardian-before` est faite la première fois.

### 7.2 nftables natif (nitrogen, argon)

Les racines ont une table `inet asl`, chaîne d'entrée `entree`, politique
`drop`. L'accroche y est une règle, posée une fois :

```text
set guardian6 { typeof ip6 saddr . meta l4proto . th dport; flags interval; }
set guardian4 { typeof ip saddr . meta l4proto . th dport; flags interval; }
ip6 saddr . meta l4proto . th dport @guardian6 accept
ip  saddr . meta l4proto . th dport @guardian4 accept
```

Le contenu se remplace en une transaction `nft -f` (`flush set` puis
`add element`, dans le même fichier). La table appartient déjà à
l'exploitant des racines : le gardien n'y ajoute que ses deux ensembles et
ses deux règles, marqués par un commentaire `asl-guardian`. Les racines ont
des adresses fixes chez OVH : `local-network` n'y sert pas, mais `peer`,
`roots` et `anywhere` si.

### 7.3 firewalld

Un `ipset` firewalld de même type, et une règle riche dans la zone de
l'interface, posés une fois par `--install-hook` (`firewall-cmd --permanent`).
Le contenu passe par l'interface D-Bus de firewalld
(`org.fedoraproject.FirewallD1.ipset`), pas par `ipset` directement :
firewalld recharge ses ensembles et effacerait ce qu'on aurait mis à côté.

### 7.4 macOS (oxygen)

Le **pare-feu applicatif** filtre par binaire signé, pas par port : il suffit
qu'`asl` et l'application soient autorisés, une fois
(`socketfilterfw --add … --unblockapp …`), et rien n'y bouge avec le
préfixe. **pf seulement s'il est actif** (`pfctl -s info` : `Status:
Enabled`) : une ancre `org.airdesktop.asl`, deux tables, remplacées par
`pfctl -a org.airdesktop.asl -t … -T replace`. Le gardien macOS est un démon
`SMAppService` de l'application, et ne s'installe que si pf l'exige.

---

## 8. La box : même modèle, une couche de plus

La box est un pare-feu de plus, et le seul que l'exploitant ne peut pas
toujours régler à la main. Une déclaration marquée `box` y est tenue :

- **IPv4** : une redirection du port (UPnP IGD `AddPortMapping`), vers
  l'adresse IPv4 de la machine du moment ;
- **IPv6** : un trou dans le pare-feu de la box (UPnP IGD
  `WANIPv6FirewallControl:AddPinhole`) vers **l'adresse stable du moment** —
  celle que l'écho tient depuis la décision 108 —, renouvelé, et **redemandé
  à chaque changement de préfixe** : c'est là que l'ancien trou devient
  inutile, et que le nouveau doit exister avant que la sonde n'arrive ;
- **PCP** (RFC 6887, `MAP`) quand la box le parle, à la place d'UPnP ;
- les durées, renouvellements et retraits de `protocole.md` §3 quater (« La
  passerelle »), inchangés : un bail d'une heure renouvelé toutes les trente
  minutes, retiré à l'arrêt, et après une panne au démarrage suivant.

**Ce que l'écho fait aujourd'hui y migre** : la passerelle d'`asl echo`
(`asl-upnp`, décisions 96 et 106) passe dans le gardien, qui tient UNE
passerelle pour toute la machine au lieu d'une par écho. L'écho déclare alors
`open asl-echo udp <port> anywhere box` et ne parle plus à la box. **Sans
gardien, l'écho garde sa passerelle** : la migration n'enlève rien à une
machine qui ne l'a pas installé, et l'écho dit au journal laquelle des deux
tient la box.

Le codec reste `asl-upnp`, sans entrée-sortie ni dépendance ; seules les
sockets SSDP (multidiffusion du lien local) et HTTP vers la passerelle sont
ouvertes, par le gardien, **vers la box seulement** — adresses littérales
apprises du lien, jamais un nom.

---

## 9. La sécurité : un service système, NON root (C21, C22)

**Pourquoi un service système** (C21 exige qu'on le dise) : le gardien agit
pour toute la machine, et `ipset` comme nftables demandent `CAP_NET_ADMIN`,
qu'une unité utilisateur ne peut pas recevoir — seul systemd la cède.

- **Pas root : un utilisateur dynamique et une capacité.** `DynamicUser=yes`
  (un uid jetable à chaque démarrage, aucun compte à créer, donc aucun
  `postinst`), `AmbientCapabilities=CAP_NET_ADMIN` et
  `CapabilityBoundingSet=CAP_NET_ADMIN` : ni lui ni rien de ce qu'il lance
  ne peut acquérir une autre capacité. Même chose pour
  `asl-guardian-sets.service`. **Vérifié sur speedy le 2026-11-28** : sous
  l'uid dynamique, `CapEff`, `CapBnd` et `CapAmb` valent `CAP_NET_ADMIN`
  seule, `ipset restore` réussit, et sans la capacité le noyau refuse
  (« Operation not permitted »). Le binaire refuse de tourner sans elle, et
  dit au journal s'il tourne en root alors qu'il n'en a pas besoin.
- **Root reste l'exception, une seule, et justifiée** : `asl-guardian
  --install-hook`, lancé à la main par l'exploitant, une fois. Il écrit deux
  fichiers d'ufw qui appartiennent à root (`/etc/ufw/before*.rules`, `0640`),
  active une unité et recharge ufw — trois gestes que nul autre que root ne
  peut faire, et qui ne se refont plus ensuite. `--remove` et
  `--remove-hook` (le `prerm`) le défont, en root pour la même raison.
- **Système de fichiers en lecture seule** (`ProtectSystem=strict`, implicite
  avec `DynamicUser`) : le service lit `/etc/asl` et `/proc`, n'écrit nulle
  part, et ne lit même pas `/etc/ufw` (il le dit au démarrage).
- **Aucune écoute réseau.** Sa seule entrée est la socket Unix locale (§4).
  Ses sorties : netlink (par `ipset`), et, pour la box, la multidiffusion
  SSDP du lien et l'HTTP vers la passerelle.

### Les programmes qu'il lance : par leur chemin, vérifiés

- **Aucune recherche par `PATH`.** `ipset` (`/usr/sbin/ipset`), `ufw`
  (`/usr/sbin/ufw`) et `systemctl` (`/usr/bin/systemctl`) sont nommés par
  leur chemin absolu. Avant chaque lancement, le fichier, liens résolus, et
  chacun de ses répertoires doivent appartenir à root et ne s'écrire ni par
  le groupe ni par les autres ; sinon il n'est pas lancé, et le journal dit
  lequel. L'environnement est vidé (sauf `LC_ALL=C`).
- **Le jugement de coût, en clair.** Parler netlink directement, en Rust,
  supprimerait ces programmes. Pour les adresses, c'est faisable (une
  socket `rtnetlink`), mais seulement par `libc` et de l'`unsafe` — que le
  dépôt client ne permet que dans `asl-adresses` — ou par une crate tierce
  qui en porte (`netlink-sys`). Pour ipset, aucune crate en Rust pur ne sert
  le protocole nfnetlink d'`ip_set` : il faudrait l'écrire à la main
  (création, vidage, ajout, échange, destruction, attributs imbriqués) et le
  fuzzer (C3) — un chantier à part entière. **Choix** : `ip monitor` est
  retiré (§3) ; `ipset` reste, vérifié ; le codec netlink d'ipset est nommé
  au §13.
- **Il ne touche que ce qui est à lui** : ses deux ensembles, ses deux
  accroches marquées, ses trous dans la box. Il ne lit ni ne réécrit aucune
  autre règle.
- **`asl-guardian --remove` défait tout** : services arrêtés et désactivés,
  accroches retirées, ufw rechargé, ensembles détruits, trous de la box
  retirés. **Le retrait du paquet le fait aussi** (G1, tranché) : le `prerm`
  est une ligne, `exec /usr/sbin/asl-guardian --remove-hook "$@"` (C22), et
  c'est le binaire qui décide — `upgrade` et `failed-upgrade` gardent tout,
  un retrait défait tout. Éprouvé sur speedy : `dpkg -r asl-guardian` rend
  les fichiers d'ufw, `iptables-save` et `ip6tables-save` identiques à
  l'avant.
- **Arrêté ou tombé, il laisse les ensembles comme ils étaient** : un
  redémarrage ne ferme rien. Seul `--remove` vide.
- **Les entrées sont bornées** : 1 024 ports par déclaration, des /64 au plus
  fin pour `local-network`.

---

## 10. L'observabilité : savoir pourquoi une machine est « partie »

- **`asl firewall`** (verbe d'`asl`) : demande `status` au gardien et
  affiche, par déclaration, **demandé** (qui, quoi, portée), **posé** (les
  entrées en service, le moment du dernier échange) et **vérifié de
  l'extérieur** (le dernier verdict de sonde, §10 bis). Sans gardien, il le
  dit, et dit quel pare-feu il voit.
- **Le journal du gardien** dit chaque réseau qui entre ou sort de
  `local-network` (« + 2a01:cb19:aa5:9600::/64 », « ~ … n'est plus vu : gardé
  3600 s », « − … grâce écoulée »), chaque échange d'ensemble, chaque
  déclaration refusée et pourquoi.

### 10 bis. Le recoupement avec les sondes

Le gardien sait ce qu'il a posé ; seules les sondes savent si le trafic
passe. Quand la racine juge un écho **injoignable** alors que le gardien dit
l'ouverture **posée**, c'est qu'un pare-feu inconnu est en chemin — la box,
un pare-feu d'opérateur, un autre logiciel. L'écho le dit au journal et le
rend dans son annonce ; l'application montre « bloqué en chemin » au lieu de
« parti », et `asl firewall` dit lequel des trois (machine, box, au-delà) est
le plus probable.

---

## 11. La résistance au changement de préfixe, pas à pas

Le cas du 2026-11-12, rejoué avec le gardien :

1. La box annonce le nouveau préfixe. Les machines prennent une adresse dans
   `2a01:cb19:aa5:9600::/64` ; celles de l'ancien sont dépréciées.
2. Le gardien de chaque machine relit `/proc` **dans les cinq secondes**,
   voit le nouveau /64, l'ajoute à `local-network` — l'ancien y
   reste, par la grâce —, et échange ses ensembles.
3. Les ouvertures `local-network` (sshd, annuaire local entre membres)
   acceptent les deux préfixes ; celles en `anywhere` (échos, 6630) n'ont pas
   bougé.
4. Les trous IPv6 de la box sont redemandés pour les nouvelles adresses
   stables ; les anciens expirent avec leur bail.
5. Le `--peer` par identité (décision 110) retrouve l'autre membre à sa
   nouvelle adresse par les racines.
6. Une heure plus tard, la grâce de l'ancien /64 s'écoule ; le gardien le
   retire et le dit.

**Aucune étape n'est humaine.** C'est le critère d'acceptation : l'essai de
banc qui change de préfixe (`guardian.md` §13) le vérifie, et il est rejoué à
chaque version du gardien.

---

## 12. Les questions ouvertes

- ~~**G1 — le retrait du paquet sans `--remove`.**~~ **Tranché (Thierry,
  2026-11-28) : un `prerm` limité au retrait**, réduit à
  `exec /usr/sbin/asl-guardian --remove-hook "$@"` (C22) ; le binaire fait
  le travail (§9). Sans lui, un `asl-guardian` retiré laissait l'accroche
  dans ufw sans rien pour créer ses ensembles, et ufw n'aurait plus rien
  chargé au démarrage suivant.
- **G2 — `local-network` en IPv4 derrière un NAT double** : le sous-réseau
  sur le lien suffit pour la maison ; un réseau d'entreprise à plusieurs
  sous-réseaux internes demandera `--network` pour en ajouter.
- **G3 — la box qui ne parle ni UPnP ni PCP** : rien à faire d'ici, et le
  recoupement (§10 bis) doit le dire clairement plutôt que réessayer sans fin.

---

## 13. Ce qui est fait, et ce qui reste

**Fait — brique B, client 0.30.0** (`crates/asl-guardian`, paquet
`asl-guardian`) :

- les fichiers `openings.d` (§5), portées `anywhere` et `local-network`
  servies, `roots`, `peer` et `directory` lues et **dites non servies** —
  rien n'est ouvert pour elles ;
- `local-network` suivi en continu (§3), avec la grâce ;
- ufw par deux ensembles `ipset` et l'accroche (§7.1), `--install-hook`,
  `--create-sets`, `--remove`, `--show` ;
- les deux unités système, posées désactivées, **non root**
  (`DynamicUser=yes`, `CAP_NET_ADMIN` seule — C21) ; le `prerm` réduit à un
  `exec` (C22), vérifié par `check-paquet-guardian.sh` ;
- les programmes lancés par chemin absolu, vérifiés (§9) ; `ip monitor`
  retiré ;
- l'essai réel sur speedy : une adresse de documentation `2001:db8::/32`
  ajoutée puis retirée, suivie et oubliée à la grâce ; un port déclaré
  accepté, son voisin jeté ; puis le paquet installé, le service sous un uid
  dynamique, et `dpkg -r` qui rend le pare-feu identique à l'avant.

**Reste, dans l'ordre :**

1. la socket tenue (§4), `SO_PEERCRED`, la vérification du port, la
   politique (§6) ; puis les déclarations d'`asl echo` et d'`asl-server` ;
2. les portées `directory`, `peer`, `roots` ;
3. la box (§8), et la migration de la passerelle de l'écho ;
4. nftables natif (§7.2) pour les racines ; firewalld (§7.3) ; macOS (§7.4) ;
5. `asl firewall` et le recoupement avec les sondes (§10) ;
6. l'essai de changement de préfixe dans la CI, sur un espace de noms réseau ;
7. le codec netlink d'`ip_set` en Rust, fuzzé, pour ne plus lancer `ipset`
   (§9) — s'il s'écrit sans `unsafe` hors d'`asl-adresses`.
