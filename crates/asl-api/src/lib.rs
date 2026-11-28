//! La grammaire de l'API : **d'une cible HTTP vers une ressource**, et rien de
//! plus.
//!
//! # Ce que cette crate fait, et ce qu'elle ne fait pas
//!
//! Elle ne sert rien. Elle décrit ce qu'une requête DÉSIGNE et ce qu'elle
//! EXIGE ; ce qui la transporte est à l'étage 3, ce qui l'autorise est dans
//! `asl-auth`, et ce que valent les corps est le travail d'une tranche
//! ultérieure.
//!
//! **Écrit ici** : le routage — méthode et cible vers [`Ressource`], avec
//! l'[`Exigence`] que la ressource pose. **Pas écrit** : les CORPS des requêtes
//! et des réponses, en JSON. La frontière est la même que celle qui sépare les
//! valeurs du cadrage dans `asl-proto`.
//!
//! # LE ROUTAGE NE JUGE PAS LE VERBE, ET C'EST UNE PROPRIÉTÉ DE SÉCURITÉ
//!
//! [`resoudre`] rend la ressource **et dit si le verbe est servi**, mais elle
//! n'échoue jamais sur le verbe.
//!
//! Rendre un « méthode non permise » depuis le routage le rendrait AVANT toute
//! vérification d'autorisation — ce qui distinguerait une ressource qui existe
//! d'un chemin qui n'existe pas, exactement la distinction que C9 s'interdit.
//! C'est à la session de rendre ce refus, une fois l'autorisation acquise.
//!
//! # AUCUN POURCENT-ENCODAGE, ET LA RAISON EST CELLE DES ÉCHAPPEMENTS JSON
//!
//! Tout ce qui entre dans un chemin de cette API — identifiants en base32,
//! noms de service, alias — n'emploie **aucun caractère qui demande un
//! encodage**. Un `%75` à la place d'un `u` serait donc soit une deuxième
//! écriture de la même cible, soit une tentative de faire passer un caractère
//! que l'alphabet refuse.
//!
//! **Ce refus ferme d'un coup toute une famille de failles** : la traversée par
//! `%2e%2e`, la double-décodification, et le désaccord entre deux composants qui
//! ne décodent pas au même moment. Une seule écriture par cible, et il n'y a
//! rien à départager.
//!
//! **Et la traversée de chemin est structurellement impossible** : un segment
//! `.` ou `..` n'est ni un identifiant, ni un nom de service — les deux refusent
//! un point en tête ou en queue —, ni un alias. Il n'y a donc aucune règle
//! anti-traversée à écrire ; c'est l'alphabet qui la rend inutile.

#![no_std]

pub mod annuaire;
pub mod corps;
pub mod domaine;
pub mod droit;
pub mod echo;
pub mod groupe;
pub mod point;

use asl_id::{Genre, Identifiant};
use asl_proto::NomService;

/// La longueur maximale d'une cible, en octets.
///
/// **Une borne existe parce que la longueur vient du réseau.** Le plus long
/// chemin de cette API tient dans une centaine d'octets ; 512 laisse de la marge
/// sans laisser de place à un abus.
pub const CIBLE_MAX: usize = 512;

/// La longueur minimale d'un alias.
pub const ALIAS_MIN: usize = 3;

/// La longueur maximale d'un alias.
pub const ALIAS_MAX: usize = 32;

// ── Les méthodes ────────────────────────────────────────────────────────────

/// Le verbe d'une requête.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Methode {
    /// Lire.
    Get,
    /// Créer.
    Post,
    /// Poser ou remplacer.
    Put,
    /// Modifier partiellement.
    Patch,
    /// Retirer.
    Delete,
}

impl Methode {
    /// Modifie-t-elle quelque chose ?
    #[must_use]
    pub const fn modifie(self) -> bool {
        !matches!(self, Self::Get)
    }
}

// ── Ce qu'une ressource exige ───────────────────────────────────────────────

/// Ce qu'il faut prouver pour atteindre une ressource.
///
/// **Ce n'est pas une autorisation, c'est une exigence.** Décider si elle est
/// remplie appartient à `asl-auth` ; nommer laquelle appartient ici, parce que
/// c'est une propriété de la RESSOURCE et non de la requête.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Exigence {
    /// Une machine qui porte la capacité `annonce`.
    ///
    /// **ELLE NE SE CONFOND PAS AVEC [`Exigence::MachineLecture`]**, et les
    /// fondre serait la faute : un daemon qui annonce n'a aucune raison de
    /// pouvoir INTERROGER l'annuaire, et une machine qui interroge n'a aucune
    /// raison de pouvoir y écrire. `modele.md` §2.3 sépare les deux capacités
    /// précisément pour qu'on puisse n'en donner qu'une.
    MachineAnnonce,
    /// Une signature d'un appareil enrôlé du compte.
    ///
    /// C'est le cas de presque toute l'API mobile : il n'y a pas de mot de passe
    /// dans ce produit, et un compte est un jeu d'appareils enrôlés.
    Appareil,
    /// Une machine portant la capacité `lecture`.
    MachineLecture,
    /// **Une machine, quelle que soit sa capacité** : ce qu'elle demande ne
    /// porte sur aucun compte. Deux ressources, `/v1/moi` — qui je suis — et
    /// `/v1/replication` — l'état de la voie entre racines, que l'exploitant
    /// lit depuis une machine enrôlée.
    Machine,
    /// **Un appareil du compte, OU une machine portant `lecture`.**
    ///
    /// C'est la forme d'une LECTURE inter-comptes servie sur les deux voies :
    /// l'application qui regarde ce qu'un ami lui a ouvert, et le programme de
    /// B qui part d'un `u-…` pour arriver à un port (`protocole.md` §3). Les
    /// deux passent par les arêtes du compte qui demande, et rien d'autre.
    AppareilOuMachineLecture,
    /// **Un appareil du compte, OU une machine, quelle que soit sa
    /// capacité** — « tout compte authentifié » (`protocole.md` §2.2,
    /// 2026-09-26).
    ///
    /// C'est la recherche d'un domaine par son alias : elle ne rend qu'un
    /// `d-…` et l'annuaire qui fait autorité, jamais ce qu'il contient, et un
    /// daemon qui annonce peut avoir à la poser autant qu'un programme qui lit.
    /// Elle reste fermée à qui n'a rien prouvé — la seule recherche publique du
    /// produit est l'alias de compte.
    AppareilOuMachine,
    /// **L'autre racine**, qui a prouvé sa clé d'identité — le genre `n` sur
    /// `POST /v1/defi` (`docs/replication.md` §2.2).
    ///
    /// # AUCUNE CLÉ DE MACHINE NI D'APPAREIL NE LA SATISFAIT
    ///
    /// C10 : la voie entre racines transporte TOUT, sans que le lecteur
    /// choisisse. Une exigence que seule une clé d'identité de racine
    /// satisfait est ce qui la ferme à tout le reste — et il n'y a qu'une
    /// clé qui la satisfasse, celle de `--peer-key`.
    Racine,
    /// **Un annuaire local inscrit et accepté**, qui a prouvé sa clé
    /// d'identité — le même genre `n` sur `POST /v1/defi`, mais une clé qui
    /// vient des inscriptions acceptées, jamais de `--peer-key`
    /// (`protocole.md` §3 ter, 0.28.0).
    ///
    /// # ELLE NE SE CONFOND PAS AVEC [`Exigence::Racine`]
    ///
    /// La voie entre racines transporte TOUT ; celle-ci ne porte que les
    /// machines des domaines que cet annuaire héberge, et l'état de leurs
    /// services. Une clé d'annuaire local qui ouvrirait `/v1/pair/…` lirait
    /// l'annuaire entier : les deux exigences restent disjointes.
    AnnuaireLocal,
    /// **Rien.** Sept ressources, plus `/v1/defi` qui produit la preuve, et
    /// chacune pour une raison écrite — voir [`Ressource::exigence`].
    Aucune,
}

// ── Les ressources ──────────────────────────────────────────────────────────

/// Ce qu'une requête désigne.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ressource<'a> {
    /// `/v1/annonce` — un daemon dit sur quel port il écoute.
    ///
    /// # C'EST LA RAISON D'ÊTRE DU PRODUIT, ET ELLE N'A QU'UN VERBE
    ///
    /// `POST` annonce ou réannonce. **Il n'y a pas de verbe pour RETIRER** :
    /// `protocole.md` §1.3 le dit — fermer la connexion suffit, et c'est
    /// instantané. Un `DELETE` ferait deux façons de dire la même chose, et
    /// l'annuaire devrait décider quoi faire d'un retrait qui croise un
    /// keepalive déjà en vol.
    ///
    /// Il n'y a pas non plus de verbe pour RAFRAÎCHIR : la connexion EST le
    /// bail, et le keepalive de QUIC suffit.
    Annonce,
    /// `/v1/annonce?fallback=roots` — **la même annonce, en repli aux
    /// racines** (0.52.0, décision 113) : la machine dit que l'annuaire local
    /// vers lequel une racine l'a renvoyée ne lui répond pas. La racine la
    /// prend alors ici, **si le domaine le permet** (`roots_fallback`) ;
    /// sinon, le `421` comme toujours. Une racine d'avant la 0.52.0 ne lit
    /// pas la requête et rend le `421` : rien ne casse.
    AnnonceEnRepli,
    /// `/v1/poussees` — **le flux par lequel les verdicts arrivent.**
    ///
    /// # POURQUOI UNE RESSOURCE, ALORS QUE LA RÉPONSE NE VIENT JAMAIS
    ///
    /// `protocole.md` §1.4 : l'annuaire répond souvent `en_cours`, parce qu'il
    /// ne fait pas attendre le démarrage d'un daemon le temps d'une sonde. Le
    /// verdict arrive ensuite, « dans la connexion déjà tenue » — et il fallait
    /// bien un flux pour le porter.
    ///
    /// `GET` ouvre ce flux. **Sa réponse ne se termine pas** : le conducteur la
    /// tient ouverte, et y écrit une poussée à chaque verdict. Un client la lit
    /// à mesure, sans jamais attendre de fin.
    ///
    /// # ELLE EXIGE LA CAPACITÉ D'ANNONCE, ET NON CELLE DE LECTURE
    ///
    /// Un verdict porte sur des services QU'ON ANNONCE. Une machine de lecture
    /// seule n'en a aucun, et lui ouvrir ce flux lui donnerait un flux qui ne
    /// dira jamais rien — en tenant une ressource des deux côtés.
    Poussees,
    /// `/v1/nouvelles` — **le flux des nouvelles du compte de l'appareil qui
    /// demande** (`protocole.md` §2.2, 2026-09-25).
    ///
    /// La même forme que [`Ressource::Poussees`] — `GET` ouvre un flux dont la
    /// réponse ne se termine pas, une ligne par événement — et un autre
    /// public : un APPAREIL, sur sa connexion tenue, qui n'apprend que ce qui
    /// arrive à SON compte. **Aucun chemin ne nomme le compte**, pour la raison
    /// écrite sur [`Ressource::AppareilsDuProprietaire`] : un appareil ne sort
    /// pas du sien.
    Nouvelles,
    /// `/v1/vu` — **d'où l'annuaire voit cette connexion**, sans rien annoncer.
    ///
    /// # POURQUOI UNE ROUTE, ALORS QUE L'ANNONCE REND DÉJÀ CETTE ADRESSE
    ///
    /// La réponse à `POST /v1/annonce` porte le candidat réflexif — mais il
    /// faut avoir annoncé pour l'obtenir, c'est-à-dire avoir la capacité
    /// d'annonce et un service à publier. **Une machine de lecture seule, ou un
    /// daemon qui n'a pas encore ouvert son port, ne peuvent donc pas savoir
    /// comment on les voit.**
    ///
    /// C'est ce qu'il faut pour diagnostiquer : un daemon dont personne
    /// n'arrive à joindre le port veut d'abord savoir sous quelle adresse il
    /// sort, et il n'a aucun moyen de l'apprendre autrement.
    ///
    /// # ELLE N'EXIGE RIEN, ET C'EST DÉLIBÉRÉ
    ///
    /// Elle ne parle QUE de la connexion qui demande. Elle ne dit rien d'un
    /// compte, d'une machine ou d'un service — rien qu'un tiers puisse
    /// apprendre en la posant, sinon sa propre adresse, qu'il obtiendrait de
    /// n'importe quel serveur STUN public.
    ///
    /// **Il n'y a pas non plus d'amplification à craindre** : la poignée de main
    /// QUIC a déjà prouvé un aller-retour vers cette adresse, et la réponse est
    /// plus courte que la requête qui la demande.
    ///
    /// Exiger une clé aurait exclu le cas le plus utile — la machine qu'on est
    /// en train d'installer, qui veut savoir si elle atteint l'annuaire et
    /// comment il la voit, avant même d'avoir un code d'enrôlement.
    Vu,
    /// `/v1/version` — la version de l'annuaire et sa posture d'attestation,
    /// `{"version": "0.2.0", "posture": "optional"}`.
    ///
    /// # ELLE N'EXIGE RIEN, ET C'EST LA SIXIÈME
    ///
    /// Ceux qui ont besoin de la lire sont précisément ceux qui n'ont pas
    /// encore de clé : l'application qui va créer un compte, la machine qu'on
    /// installe, l'exploitant qui vérifie qu'un banc sert bien ce qu'il croit.
    /// Et elle ne révèle rien qui ne soit déjà public — ce logiciel est libre,
    /// et sa version dit quel dépôt lire, pas quelle faille chercher.
    ///
    /// Elle rend la VERSION, et rien d'autre : ni commit, ni posture, ni
    /// réglage. Ce qu'un annuaire sait de lui-même au-delà de ce nombre est
    /// l'affaire de son exploitant, qui le lit sur la machine.
    Version,
    /// `/v1/defi` — le défi d'authentification de CETTE connexion.
    ///
    /// # POURQUOI UNE RESSOURCE, ET NON UNE POIGNÉE DE MAIN À PART
    ///
    /// L'authentification est portée par la CONNEXION (`protocole.md` §3), et
    /// elle pourrait donc vivre hors d'HTTP — dans un flux QUIC à nous, par
    /// exemple. La faire passer par l'API ordinaire évite un second cadrage, un
    /// second analyseur, et un second endroit où se tromper.
    ///
    /// `GET` tire un défi ; `POST` rapporte la signature. **Elle n'exige aucune
    /// preuve**, et pour cause : c'est elle qui la produit.
    Defi,
    /// `/v1/comptes` — créer un compte et enrôler son premier appareil.
    Comptes,
    /// `/v1/attestation` — **un appareil qui rejoint prouve sa clé ET
    /// présente sa chaîne, d'un même défi** (`protocole.md` §2.2, « Attester
    /// un appareil qui rejoint », 2026-09-21).
    ///
    /// # ELLE N'EXIGE RIEN, ET C'EST LA SEPTIÈME
    ///
    /// C'est une preuve, comme `POST /v1/defi` : la signature du genre `a`
    /// sur le défi de cette connexion, suivie de la plate-forme et de la
    /// chaîne d'attestation. Exiger un appareil authentifié serait exiger ce
    /// qu'elle produit. Et c'est bien LA connexion du nouvel appareil qui la
    /// porte — celle où le défi a été tiré avant de générer la clé —, pas
    /// celle de l'appareil qui l'a apporté : une chaîne du Keystore est liée
    /// au défi de son canal, et l'ancien appareil n'en sait rien.
    ///
    /// # AU SINGULIER, COMME `/v1/compte`
    ///
    /// *Mon* attestation, celle de la clé qui signe. Pas
    /// `PUT /v1/appareils/{a}/attestation` : une attestation ne se remplace
    /// pas — une clé est attestée à sa génération, une fois —, et rien dans
    /// le chemin ne nomme l'appareil deux fois. Pas `POST /v1/defi` allongé
    /// non plus : ce corps-là fait quatre-vingt-un octets pour trois genres,
    /// et une queue variable pour le seul genre `a` ferait d'un corps fixe un
    /// corps qui l'est parfois.
    Attestation,
    /// `/v1/invitations` — **l'exploitant émet un code d'invitation**
    /// (`protocole.md` §2.2, 2026-09-24).
    ///
    /// # ELLE N'EXIGE RIEN, ET C'EST LE CORPS QUI PROUVE
    ///
    /// Comme [`Ressource::Attestation`] : la preuve voyage dans le corps —
    /// `genre `o` ‖ signature`, soixante-cinq octets — et se vérifie contre la
    /// clé de `--operator-key`. Elle ne passe pas par `POST /v1/defi`, dont le
    /// corps exige un identifiant de dix-sept octets : **il n'existe pas de
    /// `o-…`**, et il n'y a qu'une clé qui tienne ce rôle, celle du réglage.
    /// Lui inventer un identifiant ferait entrer l'exploitant dans le modèle
    /// par une porte dérobée.
    ///
    /// # ET SANS LE RÉGLAGE, ELLE N'EXISTE PAS
    ///
    /// L'étage 3 rend `404` sous toute autre posture que `invitation` — pas
    /// `403` : une racine qui n'invite pas n'expose pas de porte close. C'est
    /// la seule ressource dont l'existence dépend d'un réglage, et le routage
    /// ne peut pas le savoir : il ne connaît que des chemins.
    Invitations,
    /// `/v1/compte` — **effacer MON compte**, celui de la clé qui signe
    /// (`protocole.md` §2.2, « Effacer mon compte », 2026-09-18).
    ///
    /// # AU SINGULIER, ET SANS NOMMER LE COMPTE
    ///
    /// La grammaire de la voie appareil ne nomme jamais le compte : `/v1/alias`
    /// est *mon* alias, `/v1/appareils` *mes* appareils — la connexion désigne
    /// le compte, et rien dans le chemin ne peut la contredire. `/v1/compte`
    /// est *mon* compte, de la même façon. `/v1/comptes/{u}` aurait obligé
    /// l'appelant à se nommer, et l'annuaire à répondre quelque chose quand
    /// `{u}` n'est pas lui. Et `/v1/moi` est pris : c'est une ressource de la
    /// voie MACHINE, et l'exigence est une propriété de la ressource, pas du
    /// verbe — une machine ne décide pas du compte.
    ///
    /// **Un seul verbe, `DELETE`, et pas de corps** : la confirmation est le
    /// geste biométrique qui débloque la clé, pas un booléen que le client
    /// transporte (C7).
    Compte,
    /// `/v1/enrolement` — une MACHINE présente son code et sa clé publique.
    ///
    /// # ELLE MANQUAIT, ET SON ABSENCE ÉTAIT UN TROU DANS LA SPÉCIFICATION
    ///
    /// `protocole.md` §2.2 donnait `POST /v1/machines/{m}/enrolement`, qui ÉMET
    /// un code depuis l'application mobile. Il ne disait nulle part par où la
    /// machine RAPPORTE ce code avec sa clé — et `modele.md` §2.3 décrit
    /// pourtant le geste : « la machine génère sa paire de clés, et présente sa
    /// clé publique avec le code ».
    ///
    /// Les deux verbes sont aux deux bouts du même geste, et **ils n'ont ni le
    /// même public ni la même exigence** : celui-là est parlé par la machine, à
    /// qui l'annuaire ne connaît encore rien. C'est pourquoi il ne peut pas être
    /// un verbe de plus sous `/v1/machines/{m}` — il faudrait nommer la machine
    /// pour l'atteindre, et l'annuaire croirait alors sur parole celui qui la
    /// nomme. **Le code désigne la machine ; personne ne la désigne.**
    Enrolement,
    /// `/v1/utilisateurs/{u}` — **confirmer qu'un identifiant existe**, et rien
    /// d'autre : ni nom, ni machines, ni services.
    Utilisateur {
        /// Le compte visé.
        compte: Identifiant,
    },
    /// `/v1/utilisateurs/{u}/machines` — **les machines de `u` que le demandeur
    /// a le droit de voir** : les siennes si `u` est lui, sinon ce que les
    /// arêtes de `u` vers lui couvrent (`modele.md` §2.5). Une liste vide à qui
    /// n'a rien — jamais un refus qui dirait quelque chose (C9).
    MachinesUtilisateur {
        /// Le compte dont on demande les machines.
        compte: Identifiant,
    },
    /// `/v1/moi` — **qui je suis, et à qui j'appartiens**, sur la voie machine :
    /// `{"machine": "m-…", "proprietaire": "u-…"}`.
    Moi,
    /// `/v1/moi/appareils` — **les appareils du compte qui possède la machine
    /// qui demande**, révoqués compris et marqués, sur la voie machine
    /// (`protocole.md` §3) : la liste que `GET /v1/appareils` rend à un
    /// appareil, et rien à faire dessus.
    ///
    /// # SOUS `/v1/moi`, ET NON SOUS `/v1/utilisateurs/{u}`
    ///
    /// C'est la même règle que [`Ressource::Moi`] : la liste est celle du
    /// PROPRIÉTAIRE de la clé qui demande, jamais d'un compte désigné. Un
    /// chemin qui nommerait le compte laisserait croire qu'on peut en nommer
    /// un autre — et la réponse à cette question est « non », par construction
    /// (`modele.md` §2.2, C13) : un appareil ne sort pas de son compte.
    AppareilsDuProprietaire,
    /// `/v1/appareils` — enrôler un appareil de plus.
    Appareils,
    /// `/v1/appareils/{a}` — révoquer.
    Appareil {
        /// L'appareil visé.
        appareil: Identifiant,
    },
    /// `/v1/appareils/{a}/poussee` — déposer un point de poussée UnifiedPush.
    /// Le chemin est celui du jeton d'avant, qui n'est plus accepté.
    PousseeAppareil {
        /// L'appareil visé.
        appareil: Identifiant,
    },
    /// `/v1/appareils/{a}/description` — dire son système et son modèle.
    ///
    /// **Pour soi seulement**, comme la poussée : c'est l'appareil qui se
    /// décrit, et le décrire depuis un autre serait lui prêter des mots.
    DescriptionAppareil {
        /// L'appareil visé.
        appareil: Identifiant,
    },
    /// `/v1/machines` — déclarer une machine.
    Machines,
    /// `/v1/machines/{m}` — changer son nom ou ses capacités.
    Machine {
        /// La machine visée.
        machine: Identifiant,
    },
    /// `/v1/machines/{m}/enrolement` — émettre un nouveau code.
    EnrolementMachine {
        /// La machine visée.
        machine: Identifiant,
    },
    /// `/v1/machines/{m}/cle` — révoquer la clé.
    CleMachine {
        /// La machine visée.
        machine: Identifiant,
    },
    /// `/v1/machines/{m}/services` — les services et leur état.
    ServicesMachine {
        /// La machine visée.
        machine: Identifiant,
    },
    /// `/v1/autorisations` — accorder, ou lister dans les deux sens.
    Autorisations,
    /// `/v1/autorisations/{g}` — révoquer.
    Autorisation {
        /// L'autorisation visée.
        autorisation: Identifiant,
    },
    /// `/v1/alias` — enregistrer ou retirer le sien.
    Alias,
    /// `/v1/alias/{alias}` — **la seule ressource publique en lecture**.
    AliasResolu {
        /// L'alias demandé.
        alias: Alias<'a>,
    },
    /// `/v1/alias?alias=…` — la même résolution, pour un alias que le chemin
    /// ne sait pas porter : de l'UTF-8, pourcent-encodé (0.26.0). Le chemin
    /// reste la forme d'un alias ASCII, celle des applications d'avant.
    RechercheAlias {
        /// L'alias cherché, encodé, vérifié.
        alias: crate::domaine::AliasCherche<'a>,
    },
    /// `/v1/expositions` — ce qui est exposé de moi, relation par relation.
    Expositions,
    /// `/v1/expositions/{n}` — m'en retirer.
    Exposition {
        /// L'annuaire pair concerné.
        annuaire: Identifiant,
    },
    /// `/v1/ou/{m}/{service}` — où joindre ce service précis.
    Ou {
        /// La machine qui le porte.
        machine: Identifiant,
        /// Son nom.
        service: NomService<'a>,
    },
    /// `/v1/ou/{n}/asl-directory` — **où joindre cet annuaire local** : le
    /// service que les racines synthétisent sous le `n-…` de son titulaire
    /// (`docs/annuaires.md` §2 quinquies ; décisions 73 à 87, 0.38.0).
    ///
    /// **UN `n-…` À LA PLACE DU `m-…`, POUR CE SEUL NOM.** Tout autre nom sous
    /// un `n-…` reste la faute d'identifiant d'hier (`400`) ; un `m-…` suivi
    /// de ce nom reste une résolution de machine — que personne n'annonce,
    /// puisque le nom est réservé ([`asl_proto::NomService::reserve`]).
    ///
    /// **La voie machine seulement** (décision 86) : l'exigence est celle de
    /// [`Ressource::Ou`], une machine qui a prouvé sa clé ; un appareil n'y
    /// passe pas.
    OuAnnuaire {
        /// Le titulaire, qui nomme l'annuaire logique.
        annuaire: Identifiant,
    },
    /// `/v1/ou?service={nom}` — **toutes** les instances de ce nom qu'on a le
    /// droit de voir.
    ///
    /// C'est la forme qu'un client emploie en pratique : le scénario du produit
    /// n'est pas « un service » mais « le même daemon sur cinq machines ».
    OuParNom {
        /// Le nom cherché.
        service: NomService<'a>,
    },
    /// `/v1/pair/preuve` — **la racine tirée prouve sa clé d'identité en
    /// retour** (`docs/replication.md` §2.2, second temps).
    ///
    /// # ELLE EXIGE UNE RACINE, ET C'EST L'ORDRE DES DEUX TEMPS
    ///
    /// Le tireur prouve d'abord (`POST /v1/defi`, genre `n`), puis pose son
    /// défi ici. Sans cette exigence, n'importe qui obtiendrait du serveur une
    /// signature sur des octets de son choix — sous un domaine propre, donc
    /// sans conséquence, mais un oracle qu'on n'ouvre pas pour rien.
    PairPreuve,
    /// `/v1/pair/operations?apres=<compteur>` — **tout ce que cette racine a
    /// écrit après ce compteur, puis la suite, SANS FIN** (`replication.md`
    /// §5.3).
    ///
    /// Le compteur est le curseur du tireur : c'est lui qui sait ce qu'il a
    /// appliqué. `410` quand le journal ne remonte plus jusque-là.
    PairOperations {
        /// Le compteur après lequel on veut tout.
        apres: u64,
    },
    /// `/v1/pair/instantane` — **l'état entier en suite d'opérations, puis le
    /// compteur de coupe** (`replication.md` §5.4). Fini, lui.
    PairInstantane,
    /// `/v1/domaines` — **mes domaines** (`GET`), ou en créer un (`POST`)
    /// (`protocole.md` §2.2, 2026-09-26).
    Domaines,
    /// `/v1/domaines?alias=…` — **chercher un domaine par son alias**.
    ///
    /// Une LISTE, toujours : l'alias de domaine n'est pas unique. Correspondance
    /// exacte après NFC, **sensible à la casse** (0.26.0, décision 45).
    RechercheDomaines {
        /// L'alias cherché, encodé, vérifié.
        alias: crate::domaine::AliasCherche<'a>,
    },
    /// `/v1/domaines/{d}` — le lire, ou le supprimer.
    Domaine {
        /// Le domaine visé.
        domaine: Identifiant,
    },
    /// `/v1/domaines/{d}/alias` — poser ou retirer son alias.
    AliasDomaine {
        /// Le domaine visé.
        domaine: Identifiant,
    },
    /// `/v1/machines/{m}/alias` — poser ou retirer l'alias d'une machine
    /// (0.26.0).
    AliasMachine {
        /// La machine visée.
        machine: Identifiant,
    },
    /// `/v1/machines/{m}/domaine` — ranger MA machine dans un domaine, ou l'en
    /// sortir.
    DomaineMachine {
        /// La machine visée.
        machine: Identifiant,
    },
    /// `/v1/groupes` — **mes groupes** (`protocole.md` §2.2, 2026-09-27) :
    /// ceux dont je suis membre, et ceux des domaines que j'administre.
    Groupes,
    /// `/v1/domaines/{d}/groupes` — créer un groupe dans un domaine.
    GroupesDomaine {
        /// Le domaine visé.
        domaine: Identifiant,
    },
    /// `/v1/groupes/{e}` — le lire, changer son étiquette, le supprimer.
    Groupe {
        /// Le groupe visé.
        groupe: Identifiant,
    },
    /// `/v1/groupes/{e}/membres` — y ajouter un compte.
    MembresGroupe {
        /// Le groupe visé.
        groupe: Identifiant,
    },
    /// `/v1/groupes/{e}/membres/{u}` — en retirer un compte.
    MembreGroupe {
        /// Le groupe visé.
        groupe: Identifiant,
        /// Le compte à retirer.
        compte: Identifiant,
    },
    /// `/v1/administrateurs` — **l'exploitant nomme un administrateur des
    /// racines** (`protocole.md` §2.2, 2026-09-27).
    ///
    /// Comme [`Ressource::Invitations`], elle n'exige rien : la preuve est
    /// dans le corps, `genre o ‖ signature ‖ u-…`, et se vérifie contre la clé
    /// de `--operator-key`. Sans le réglage, l'étage 3 rend `404`.
    Administrateurs,
    /// `/v1/administrateurs/{u}` — **l'exploitant en retire un**, sous la même
    /// clé : corps `genre o ‖ signature`.
    Administrateur {
        /// Le compte à retirer.
        compte: Identifiant,
    },
    /// `/v1/droits` — **les droits que j'ai accordés, et ceux que mes groupes
    /// ont reçus** (`GET`), ou en accorder un (`POST`) (`protocole.md` §2.2,
    /// 2026-09-27).
    Droits,
    /// `/v1/droits/{g}` — le retirer.
    Droit {
        /// Le droit visé.
        droit: Identifiant,
    },
    /// `/v1/annuaires` — **mes annuaires locaux** (`GET`), ou en déclarer un
    /// (`POST`) (`protocole.md` §2.2, 0.27.0).
    Annuaires,
    /// `/v1/annuaires/{n}` — retirer l'inscription de mon annuaire.
    Annuaire {
        /// L'annuaire — son titulaire.
        annuaire: Identifiant,
    },
    /// `/v1/annuaires/{n}/membres` — déclarer son second membre.
    MembresAnnuaire {
        /// L'annuaire — son titulaire.
        annuaire: Identifiant,
    },
    /// `/v1/annuaires/{n}/membres/{n2}` — retirer son second membre.
    MembreAnnuaire {
        /// L'annuaire — son titulaire.
        annuaire: Identifiant,
        /// Le membre retiré.
        membre: Identifiant,
    },
    /// `/v1/annuaires/inscription` — **un annuaire local présente son code
    /// avec sa clé d'identité** : `code ‖ clé ‖ preuve`, la forme d'un
    /// enrôlement. Comme [`Ressource::Enrolement`], elle n'exige rien : le
    /// code est le justificatif, et la preuve lie la clé à cette connexion.
    InscriptionAnnuaire,
    /// `/v1/annuaires/etat` — **un annuaire local relit son inscription** :
    /// `clé ‖ preuve`. Elle n'exige rien non plus : la preuve dit qui demande,
    /// et la réponse ne parle que de lui.
    EtatAnnuaire,
    /// `/v1/inscriptions` — les inscriptions en attente, pour un
    /// administrateur des racines.
    Inscriptions,
    /// `/v1/inscriptions/{n}/decision` — l'accepter ou la refuser.
    DecisionInscription {
        /// Le membre tranché.
        membre: Identifiant,
    },
    /// `/v1/domaines/{d}/hebergeur` — confier mon domaine à mon annuaire
    /// local, ou le rendre aux racines.
    HebergeurDomaine {
        /// Le domaine visé.
        domaine: Identifiant,
    },
    /// `/v1/federation/machines?apres=<rang>` — **les machines rattachées aux
    /// domaines que l'annuaire local qui demande héberge** (`protocole.md`
    /// §3 ter, 0.28.0) : chacune en `asl_registre::MachineFederee`, à la
    /// suite, rangées par identifiant, à partir du rang `apres`. Une part au
    /// plus par réponse ; l'annuaire local redemande depuis le rang suivant
    /// tant que la part est pleine.
    FederationMachines {
        /// Combien de machines, dans l'ordre, sont déjà reçues.
        apres: u64,
    },
    /// `/v1/federation/etat` — **l'état des services de l'annuaire local qui
    /// poste** : des entrées d'état à la suite, sans enveloppe. Chaque entrée
    /// remplace celle du même service venue du même membre.
    FederationEtat,
    /// `/v1/federation/locateurs` — **les locateurs courants du membre qui
    /// pose** (`PUT`, décision 57, 0.30.0) : où le joindre, sans valeur de
    /// confiance. Un préfixe IPv6 qui change chez un particulier ne demande
    /// ainsi rien à personne.
    FederationLocateurs,
    /// `/v1/federation/paire` — **le membre dit son `--peer`, les racines
    /// lui disent les membres acceptés de son annuaire** (`PUT`, 0.36.0,
    /// décision 70). Il en conclut si sa paire est bien réglée ; les racines
    /// en tirent la même conclusion, pour l'écran de l'annuaire.
    FederationPaire,
    /// `/v1/racines` — **l'identité et les locateurs des racines** (décision
    /// 56, 0.30.0), sans exigence : c'est ce qu'un client qui n'a encore rien
    /// doit pouvoir lire, et la connexion qui le porte est déjà vérifiée par
    /// clé — c'est elle, la signature.
    Racines,
    /// `/v1/echo/jetons` — **un jeton pour sonder l'écho d'une machine**
    /// (`protocole.md` §3 quater, décision 91), aux racines.
    ///
    /// # SUR LA VOIE MACHINE, ET SOUS LA DÉCISION DE `GET /v1/ou`
    ///
    /// C'est `asl ping` qui le demande, sur la machine qui sonde : sa clé,
    /// prouvée par la connexion, est celle que le jeton liera. La décision est
    /// celle de `GET /v1/ou/{m}/asl-echo` — qui peut LOCALISER l'écho peut le
    /// sonder —, d'où la même exigence, [`Exigence::MachineLecture`]. Un
    /// annuaire local ne la sert pas : il renvoie aux racines (`421`).
    ///
    /// **Un `POST`, et non un champ de plus dans `GET /v1/ou`** : un jeton se
    /// délivre, se journalise et se limite — c'est un acte, pas une lecture —,
    /// et le décodeur de la réponse d'annonce refuse tout champ inconnu.
    JetonsEcho,
    /// `/v1/replication` — **l'état de la voie entre racines, vu d'ici**
    /// (`replication.md` §8) : le pair, la voie ouverte ou coupée, notre
    /// compteur, et jusqu'où l'on a appliqué ce que le pair a écrit — ou
    /// `seule`, sans pair.
    ///
    /// # SUR LA VOIE MACHINE, ET NON SANS EXIGENCE
    ///
    /// C'est la vérification de déploiement — « un compte créé chez l'une est
    /// lu chez l'autre » demande une réponse au présent —, et l'exploitant la
    /// pose depuis une machine enrôlée, ce qu'il a toujours sous la main.
    /// **Elle ne se rend pas à un inconnu** : dire à qui le demande que la
    /// voie est coupée, c'est lui dire l'heure exacte où une unicité — un
    /// alias — se gagne sur une racine isolée (§3.2). Une machine, quelle que
    /// soit sa capacité, comme [`Ressource::Moi`] : ce qu'elle lit ne porte
    /// sur aucun compte.
    Replication,
}

impl Ressource<'_> {
    /// Les verbes que cette ressource sert.
    #[must_use]
    pub const fn verbes(&self) -> &'static [Methode] {
        match self {
            Self::Annonce | Self::AnnonceEnRepli => &[Methode::Post],
            Self::Defi => &[Methode::Get, Methode::Post],
            Self::Comptes
            | Self::Attestation
            | Self::Enrolement
            | Self::Invitations
            | Self::Administrateurs
            | Self::InscriptionAnnuaire
            | Self::EtatAnnuaire
            | Self::MembresAnnuaire { .. }
            | Self::DecisionInscription { .. }
            | Self::FederationEtat
            | Self::JetonsEcho => &[Methode::Post],
            Self::Utilisateur { .. }
            | Self::MachinesUtilisateur { .. }
            | Self::Moi
            | Self::AppareilsDuProprietaire
            | Self::Vu
            | Self::Version
            | Self::Racines
            | Self::Poussees
            | Self::Nouvelles
            | Self::ServicesMachine { .. }
            | Self::Expositions
            | Self::AliasResolu { .. }
            | Self::RechercheAlias { .. }
            | Self::Ou { .. }
            | Self::OuAnnuaire { .. }
            | Self::OuParNom { .. }
            | Self::PairOperations { .. }
            | Self::PairInstantane
            | Self::RechercheDomaines { .. }
            | Self::Groupes
            | Self::Inscriptions
            | Self::FederationMachines { .. }
            | Self::Replication => &[Methode::Get],
            Self::PairPreuve => &[Methode::Post],
            Self::Appareil { .. }
            | Self::Compte
            | Self::CleMachine { .. }
            | Self::Autorisation { .. }
            | Self::Exposition { .. }
            | Self::MembreGroupe { .. }
            | Self::Droit { .. }
            | Self::Administrateur { .. }
            | Self::Annuaire { .. }
            | Self::MembreAnnuaire { .. } => &[Methode::Delete],
            Self::PousseeAppareil { .. }
            | Self::DescriptionAppareil { .. }
            | Self::FederationLocateurs
            | Self::FederationPaire => &[Methode::Put],
            Self::Domaine { .. } => &[Methode::Get, Methode::Delete],
            Self::AliasDomaine { .. }
            | Self::DomaineMachine { .. }
            | Self::AliasMachine { .. }
            | Self::HebergeurDomaine { .. } => &[Methode::Put, Methode::Delete],
            Self::Machine { .. } => &[Methode::Patch],
            Self::EnrolementMachine { .. }
            | Self::GroupesDomaine { .. }
            | Self::MembresGroupe { .. } => &[Methode::Post],
            Self::Groupe { .. } => &[Methode::Get, Methode::Patch, Methode::Delete],
            Self::Appareils
            | Self::Machines
            | Self::Autorisations
            | Self::Domaines
            | Self::Droits
            | Self::Annuaires => &[Methode::Get, Methode::Post],
            Self::Alias => &[Methode::Put, Methode::Delete],
        }
    }

    /// Sert-elle ce verbe ?
    #[must_use]
    pub fn sert(&self, methode: Methode) -> bool {
        self.verbes().contains(&methode)
    }

    /// Ce qu'il faut prouver pour l'atteindre.
    ///
    /// # LES RESSOURCES SANS EXIGENCE, ET POURQUOI CHACUNE
    ///
    /// - **`/v1/comptes`** : on n'a pas encore de compte. C'est l'attestation de
    ///   la plate-forme qui protège ce chemin, pas une signature de compte.
    /// - **`/v1/attestation`** : c'est une PREUVE, comme `/v1/defi` — la
    ///   signature d'un appareil qui rejoint, avec sa chaîne. Voir
    ///   [`Ressource::Attestation`].
    /// - **`/v1/administrateurs`** (2026-09-27) : comme `/v1/invitations`, la
    ///   preuve de l'exploitant est dans le corps. Voir
    ///   [`Ressource::Administrateurs`].
    /// - **`/v1/enrolement`** : la machine n'a pas encore de clé — c'est
    ///   justement ce qu'elle vient poser. **Le code d'enrôlement EST le
    ///   justificatif**, et il est nommé comme tel (C14) : à usage unique,
    ///   valable quelques minutes, et il n'ouvre que cette opération-là.
    /// - **`/v1/alias/{alias}`** : l'alias est **public par construction**
    ///   (`docs/modele.md` §2.1). C'est son emploi, et son coût — il rend
    ///   l'espace des alias énumérable, contrairement à tout le reste.
    /// - **`/v1/utilisateurs/{u}`** : il ne rend qu'un booléen, à qui détient
    ///   déjà 128 bits qu'il ne peut pas deviner et qu'il tient de son porteur.
    /// - **`/v1/vu`** : elle ne parle que de la connexion qui demande, et ne
    ///   rend rien qu'un serveur STUN public ne rendrait. Voir [`Ressource::Vu`].
    /// - **`/v1/version`** : un nombre public d'un logiciel libre, dont ont
    ///   besoin ceux qui n'ont pas encore de clé — et depuis le 2026-09-24 la
    ///   posture, qu'un refus révélerait de toute façon. Voir
    ///   [`Ressource::Version`].
    /// - **`/v1/racines`** (0.30.0) : l'identité et les locateurs des racines,
    ///   publics comme la liste que chaque logiciel embarque. Voir
    ///   [`Ressource::Racines`].
    #[must_use]
    pub const fn exigence(&self) -> Exigence {
        match self {
            Self::Defi
            | Self::Comptes
            | Self::Attestation
            | Self::Invitations
            | Self::Administrateurs
            | Self::Administrateur { .. }
            | Self::Enrolement
            | Self::InscriptionAnnuaire
            | Self::EtatAnnuaire
            | Self::AliasResolu { .. }
            | Self::RechercheAlias { .. }
            | Self::Vu
            | Self::Version
            | Self::Racines
            | Self::Utilisateur { .. } => Exigence::Aucune,
            Self::Annonce | Self::AnnonceEnRepli | Self::Poussees => Exigence::MachineAnnonce,
            Self::Ou { .. }
            | Self::OuAnnuaire { .. }
            | Self::OuParNom { .. }
            | Self::JetonsEcho => Exigence::MachineLecture,
            Self::Moi | Self::AppareilsDuProprietaire | Self::Replication => Exigence::Machine,
            // **Les lectures de domaine, sur les deux voies** (0.39.0) ; leurs
            // écritures, à un appareil : voir
            // [`Ressource::ecriture_reservee_a_un_appareil`].
            Self::MachinesUtilisateur { .. }
            | Self::Domaines
            | Self::Domaine { .. }
            | Self::ServicesMachine { .. } => Exigence::AppareilOuMachineLecture,
            Self::RechercheDomaines { .. } => Exigence::AppareilOuMachine,
            Self::PairPreuve | Self::PairOperations { .. } | Self::PairInstantane => {
                Exigence::Racine
            }
            Self::FederationMachines { .. }
            | Self::FederationEtat
            | Self::FederationLocateurs
            | Self::FederationPaire => Exigence::AnnuaireLocal,
            _ => Exigence::Appareil,
        }
    }

    /// **Une écriture sur cette ressource exige-t-elle un APPAREIL, en plus de
    /// son exigence ?** Trois ressources se LISENT sur la voie machine depuis
    /// la 0.39.0 — `/v1/domaines`, `/v1/domaines/{d}` et
    /// `/v1/machines/{m}/services`, pour le client en ligne de commande, qui
    /// parle avec la clé de sa machine (`protocole.md` §3). Leur exigence est
    /// donc [`Exigence::AppareilOuMachineLecture`], **quel que soit le verbe**
    /// — l'exigence ne dépend jamais du verbe, sans quoi un `GET` ouvrirait ce
    /// qu'un `POST` ferme. Mais créer ou supprimer un domaine reste à un
    /// appareil, pour la raison de [`Exigence::Appareil`] : c'est ce que dit
    /// ce prédicat, que la session tient AVANT toute lecture (`401`). Il ne
    /// fait que RESSERRER : aucun verbe n'y gagne rien.
    #[must_use]
    pub const fn ecriture_reservee_a_un_appareil(&self, methode: Methode) -> bool {
        methode.modifie()
            && matches!(
                self,
                Self::Domaines | Self::Domaine { .. } | Self::ServicesMachine { .. }
            )
    }
}

/// Ce qu'un routage a compris.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resolu<'a> {
    /// Ce que la requête désigne.
    pub ressource: Ressource<'a>,
    /// Le verbe reçu.
    pub methode: Methode,
    /// La ressource sert-elle ce verbe ?
    ///
    /// **Le routage ne juge pas le verbe** (voir l'en-tête du module) : il le
    /// rapporte, et c'est la session qui en tire un refus après autorisation.
    pub sert: bool,
    /// Ce qu'il faut prouver.
    pub exigence: Exigence,
}

// ── L'alias ─────────────────────────────────────────────────────────────────

/// Un alias public, celui qu'on donne pour être retrouvé.
///
/// # L'ALPHABET, ET LA RÈGLE QUI L'A FAIT CHOISIR
///
/// Lettres ASCII — **dans les deux casses** depuis 0.26.0 : l'alias de compte
/// est sensible à la casse (décision 46) —, chiffres, `-`, `_`, `.`. C'est la
/// forme qui voyage dans le CHEMIN sans encodage ; un alias de compte en UTF-8
/// hors de cet alphabet se résout par `/v1/alias?alias=…`, pourcent-encodé
/// ([`Ressource::RechercheAlias`]). Les deux formes désignent la même chose :
/// c'est `asl-registre` qui range l'alias, en NFC.
///
/// # ET IL NE PEUT PAS RESSEMBLER À UN IDENTIFIANT
///
/// **Un alias dont le deuxième caractère est un tiret est refusé.** Ce n'est pas
/// une coquetterie : dans l'application, un utilisateur tape SOIT un identifiant
/// (`u-…`) SOIT un alias, dans le MÊME champ. Si les deux formes pouvaient se
/// confondre, l'application devrait deviner — et se tromperait un jour sur un
/// alias que quelqu'un aurait choisi exprès.
///
/// Les deux espaces de noms ne se recouvrent donc pas, par construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Alias<'a>(&'a str);

impl<'a> Alias<'a> {
    /// Lit un alias.
    ///
    /// # Erreurs
    ///
    /// [`Erreur::AliasLongueur`], [`Erreur::AliasSymboleInvalide`],
    /// [`Erreur::AliasBordInvalide`], [`Erreur::AliasRessembleAUnIdentifiant`].
    pub fn analyser(texte: &'a str) -> Result<Self, Erreur> {
        let octets = texte.as_bytes();
        if octets.len() < ALIAS_MIN || octets.len() > ALIAS_MAX {
            return Err(Erreur::AliasLongueur {
                obtenue: octets.len(),
            });
        }
        for (position, &octet) in octets.iter().enumerate() {
            let permis = octet.is_ascii_alphanumeric() || matches!(octet, b'-' | b'_' | b'.');
            if !permis {
                return Err(Erreur::AliasSymboleInvalide { position });
            }
        }
        let premier = octets[0];
        let dernier = octets[octets.len().saturating_sub(1)];
        if matches!(premier, b'-' | b'.') || matches!(dernier, b'-' | b'.') {
            return Err(Erreur::AliasBordInvalide);
        }
        if octets.get(1) == Some(&b'-') {
            return Err(Erreur::AliasRessembleAUnIdentifiant);
        }
        Ok(Self(texte))
    }

    /// L'alias.
    #[must_use]
    pub const fn as_str(&self) -> &'a str {
        self.0
    }
}

// ── Les erreurs ─────────────────────────────────────────────────────────────

/// Ce qui peut clocher dans une cible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Erreur {
    /// La cible dépasse [`CIBLE_MAX`] octets.
    CibleTropLongue {
        /// La longueur reçue.
        obtenue: usize,
    },
    /// La cible ne commence pas par `/`.
    CibleSansRacine,
    /// La cible n'est pas de l'UTF-8.
    ///
    /// Elle n'a pas à l'être en principe — ce protocole n'emploie que de
    /// l'ASCII — mais un octet hors ASCII doit être refusé, pas interprété.
    CibleNonAscii {
        /// Où.
        position: usize,
    },
    /// Un segment est vide : `//` ou un `/` final de trop.
    SegmentVide {
        /// Son rang dans le chemin.
        rang: usize,
    },
    /// La cible porte un pourcent-encodage.
    ///
    /// **Refusé, jamais décodé** : voir l'en-tête du module.
    EncodageRefuse {
        /// Où.
        position: usize,
    },
    /// Aucune ressource ne correspond à ce chemin.
    RessourceInconnue,
    /// Un identifiant du chemin est mal formé, ou du mauvais genre.
    IdentifiantInvalide {
        /// Le genre attendu à cet endroit.
        attendu: Genre,
    },
    /// Un nom de service du chemin est mal formé.
    NomInvalide,
    /// L'alias est trop court ou trop long.
    AliasLongueur {
        /// La longueur reçue.
        obtenue: usize,
    },
    /// L'alias porte un octet hors de l'alphabet.
    AliasSymboleInvalide {
        /// Sa position.
        position: usize,
    },
    /// L'alias commence ou finit par `-` ou `.`.
    AliasBordInvalide,
    /// L'alias a la forme d'un identifiant.
    AliasRessembleAUnIdentifiant,
    /// La chaîne de requête est mal formée, ou porte autre chose que ce que
    /// la ressource attend — `service` pour `/v1/ou`, `apres` pour
    /// `/v1/pair/operations`.
    RequeteInvalide,
}

// ── Le routage ──────────────────────────────────────────────────────────────

/// Sépare le chemin de la chaîne de requête.
///
/// **Ce qui suit le `?` est hors du chemin.** L'y laisser entrer ferait d'un
/// paramètre un nom de ressource.
#[must_use]
pub fn separer_requete(cible: &[u8]) -> (&[u8], &[u8]) {
    match cible.iter().position(|octet| *octet == b'?') {
        Some(coupure) => {
            let chemin = cible.get(..coupure).unwrap_or(&[]);
            let requete = cible.get(coupure.saturating_add(1)..).unwrap_or(&[]);
            (chemin, requete)
        }
        None => (cible, &[]),
    }
}

/// Résout une cible.
///
/// # Erreurs
///
/// Voir [`Erreur`].
pub fn resoudre(methode: Methode, cible: &[u8]) -> Result<Resolu<'_>, Erreur> {
    if cible.len() > CIBLE_MAX {
        return Err(Erreur::CibleTropLongue {
            obtenue: cible.len(),
        });
    }

    let (chemin, requete) = separer_requete(cible);

    for (position, &octet) in chemin.iter().enumerate() {
        if octet == b'%' {
            return Err(Erreur::EncodageRefuse { position });
        }
        if !octet.is_ascii_graphic() {
            return Err(Erreur::CibleNonAscii { position });
        }
    }
    if chemin.first() != Some(&b'/') {
        return Err(Erreur::CibleSansRacine);
    }

    let mut segments = [""; 5];
    let mut nombre = 0_usize;
    for (rang, brut) in chemin
        .get(1..)
        .unwrap_or(&[])
        .split(|octet| *octet == b'/')
        .enumerate()
    {
        if brut.is_empty() {
            return Err(Erreur::SegmentVide { rang });
        }
        // **CE CHEMIN NE PEUT PAS ÉCHOUER** : chaque octet a été vérifié ASCII
        // graphique juste au-dessus. Un `?` aurait posé une branche que rien ne
        // peut atteindre, donc du code que personne n'éprouvera jamais et que
        // tout le monde croirait éprouvé.
        //
        // Le repli est le vide, et il est SÛR : un segment vide ne correspond à
        // aucune ressource, et la table rend `RessourceInconnue`.
        let texte = core::str::from_utf8(brut).unwrap_or("");
        match segments.get_mut(rang) {
            Some(place) => *place = texte,
            None => return Err(Erreur::RessourceInconnue),
        }
        nombre = nombre.saturating_add(1);
    }

    let ressource = router(segments.get(..nombre).unwrap_or(&[]), requete)?;
    Ok(Resolu {
        ressource,
        methode,
        sert: ressource.sert(methode),
        exigence: ressource.exigence(),
    })
}

/// Lit l'identifiant d'un segment, en exigeant son genre.
fn identifiant(segment: &str, attendu: Genre) -> Result<Identifiant, Erreur> {
    Identifiant::analyser_genre(attendu, segment)
        .map_err(|_| Erreur::IdentifiantInvalide { attendu })
}

/// `/v1/ou/{cible}/{service}` : une machine et un nom — ou, **pour le seul
/// nom réservé, un `n-…`** (décision 73) : l'`asl-directory` d'un annuaire
/// local. Le `n-…` n'est essayé qu'avec ce nom ; partout ailleurs, la cible
/// est une machine, et la faute d'identifiant reste celle d'hier.
fn ou<'a>(cible: &str, service: &'a str) -> Result<Ressource<'a>, Erreur> {
    if service == asl_proto::NOM_ASL_DIRECTORY
        && let Ok(annuaire) = Identifiant::analyser_genre(Genre::Annuaire, cible)
    {
        return Ok(Ressource::OuAnnuaire { annuaire });
    }
    Ok(Ressource::Ou {
        machine: identifiant(cible, Genre::Machine)?,
        service: NomService::analyser(service).map_err(|_| Erreur::NomInvalide)?,
    })
}

/// Le nom de service que porte la chaîne de requête, pour `/v1/ou`.
///
/// **Un seul paramètre est admis**, et il s'appelle `service`. Accepter des
/// paramètres inconnus reviendrait à les ignorer, donc à laisser un client croire
/// qu'il a demandé quelque chose que personne n'a lu.
fn service_de_la_requete(requete: &[u8]) -> Result<NomService<'_>, Erreur> {
    let valeur = requete
        .strip_prefix(b"service=")
        .ok_or(Erreur::RequeteInvalide)?;
    let texte = core::str::from_utf8(valeur).map_err(|_| Erreur::RequeteInvalide)?;
    NomService::analyser(texte).map_err(|_| Erreur::NomInvalide)
}

/// Le compteur que porte la chaîne de requête, pour `/v1/pair/operations` et
/// `/v1/federation/machines`.
///
/// **Un seul paramètre, `apres`, et une seule écriture par nombre** : des
/// chiffres décimaux, sans signe, sans zéro de tête — `apres=007` serait une
/// seconde écriture de `apres=7`, et ce module refuse plutôt que de
/// normaliser (voir l'en-tête). Vingt chiffres au plus, ce qu'un `u64` tient,
/// et rien n'est calculé qui puisse déborder.
fn compteur_de_la_requete(requete: &[u8]) -> Result<u64, Erreur> {
    let chiffres = requete
        .strip_prefix(b"apres=")
        .ok_or(Erreur::RequeteInvalide)?;
    if chiffres.is_empty() || chiffres.len() > 20 {
        return Err(Erreur::RequeteInvalide);
    }
    if chiffres.len() > 1 && chiffres.first() == Some(&b'0') {
        return Err(Erreur::RequeteInvalide);
    }
    let mut valeur: u64 = 0;
    for octet in chiffres {
        if !octet.is_ascii_digit() {
            return Err(Erreur::RequeteInvalide);
        }
        valeur = valeur
            .checked_mul(10)
            .and_then(|dix| dix.checked_add(u64::from(octet.saturating_sub(b'0'))))
            .ok_or(Erreur::RequeteInvalide)?;
    }
    Ok(valeur)
}

/// La requête d'une annonce en repli aux racines (décision 113) — en
/// anglais, comme tout nom nouveau.
pub const REQUETE_DE_REPLI: &[u8] = b"fallback=roots";

/// La table des chemins.
fn router<'a>(segments: &[&'a str], requete: &'a [u8]) -> Result<Ressource<'a>, Erreur> {
    match segments {
        // **LA SEULE REQUÊTE QUI CHANGE QUELQUE CHOSE** (décision 113) ; toute
        // autre est ignorée, comme hier.
        ["v1", "annonce"] if requete == REQUETE_DE_REPLI => Ok(Ressource::AnnonceEnRepli),
        ["v1", "annonce"] => Ok(Ressource::Annonce),
        ["v1", "defi"] => Ok(Ressource::Defi),
        ["v1", "comptes"] => Ok(Ressource::Comptes),
        ["v1", "attestation"] => Ok(Ressource::Attestation),
        ["v1", "invitations"] => Ok(Ressource::Invitations),
        ["v1", "compte"] => Ok(Ressource::Compte),
        ["v1", "enrolement"] => Ok(Ressource::Enrolement),
        ["v1", "utilisateurs", compte] => Ok(Ressource::Utilisateur {
            compte: identifiant(compte, Genre::Utilisateur)?,
        }),
        ["v1", "utilisateurs", compte, "machines"] => Ok(Ressource::MachinesUtilisateur {
            compte: identifiant(compte, Genre::Utilisateur)?,
        }),
        ["v1", "moi"] => Ok(Ressource::Moi),
        ["v1", "moi", "appareils"] => Ok(Ressource::AppareilsDuProprietaire),
        ["v1", "appareils"] => Ok(Ressource::Appareils),
        ["v1", "appareils", appareil] => Ok(Ressource::Appareil {
            appareil: identifiant(appareil, Genre::Appareil)?,
        }),
        ["v1", "appareils", appareil, "poussee"] => Ok(Ressource::PousseeAppareil {
            appareil: identifiant(appareil, Genre::Appareil)?,
        }),
        ["v1", "appareils", appareil, "description"] => Ok(Ressource::DescriptionAppareil {
            appareil: identifiant(appareil, Genre::Appareil)?,
        }),
        ["v1", "machines"] => Ok(Ressource::Machines),
        ["v1", "machines", machine] => Ok(Ressource::Machine {
            machine: identifiant(machine, Genre::Machine)?,
        }),
        ["v1", "machines", machine, "enrolement"] => Ok(Ressource::EnrolementMachine {
            machine: identifiant(machine, Genre::Machine)?,
        }),
        ["v1", "machines", machine, "cle"] => Ok(Ressource::CleMachine {
            machine: identifiant(machine, Genre::Machine)?,
        }),
        ["v1", "machines", machine, "services"] => Ok(Ressource::ServicesMachine {
            machine: identifiant(machine, Genre::Machine)?,
        }),
        ["v1", "machines", machine, "domaine"] => Ok(Ressource::DomaineMachine {
            machine: identifiant(machine, Genre::Machine)?,
        }),
        ["v1", "machines", machine, "alias"] => Ok(Ressource::AliasMachine {
            machine: identifiant(machine, Genre::Machine)?,
        }),
        // **LA CHAÎNE DE REQUÊTE DÉCIDE DE LA RESSOURCE** : vide, ce sont mes
        // domaines ; `alias=…`, une recherche. Tout autre paramètre est refusé
        // plutôt qu'ignoré — même règle que `/v1/ou`.
        ["v1", "domaines"] => {
            if requete.is_empty() {
                Ok(Ressource::Domaines)
            } else {
                Ok(Ressource::RechercheDomaines {
                    alias: crate::domaine::AliasCherche::depuis_requete(requete)?,
                })
            }
        }
        ["v1", "domaines", domaine] => Ok(Ressource::Domaine {
            domaine: identifiant(domaine, Genre::Domaine)?,
        }),
        ["v1", "domaines", domaine, "alias"] => Ok(Ressource::AliasDomaine {
            domaine: identifiant(domaine, Genre::Domaine)?,
        }),
        ["v1", "domaines", domaine, "groupes"] => Ok(Ressource::GroupesDomaine {
            domaine: identifiant(domaine, Genre::Domaine)?,
        }),
        ["v1", "groupes"] => Ok(Ressource::Groupes),
        ["v1", "groupes", groupe] => Ok(Ressource::Groupe {
            groupe: identifiant(groupe, Genre::Ensemble)?,
        }),
        ["v1", "groupes", groupe, "membres"] => Ok(Ressource::MembresGroupe {
            groupe: identifiant(groupe, Genre::Ensemble)?,
        }),
        ["v1", "groupes", groupe, "membres", compte] => Ok(Ressource::MembreGroupe {
            groupe: identifiant(groupe, Genre::Ensemble)?,
            compte: identifiant(compte, Genre::Utilisateur)?,
        }),
        ["v1", "droits"] => Ok(Ressource::Droits),
        ["v1", "droits", droit] => Ok(Ressource::Droit {
            droit: identifiant(droit, Genre::Autorisation)?,
        }),
        // **LES MOTS AVANT L'IDENTIFIANT** : `inscription` et `etat` ne sont
        // pas des `n-…`, et l'analyse d'un identifiant les refuserait de
        // toute façon — l'ordre des bras le dit sans compter là-dessus.
        ["v1", "annuaires"] => Ok(Ressource::Annuaires),
        ["v1", "annuaires", "inscription"] => Ok(Ressource::InscriptionAnnuaire),
        ["v1", "annuaires", "etat"] => Ok(Ressource::EtatAnnuaire),
        ["v1", "annuaires", annuaire] => Ok(Ressource::Annuaire {
            annuaire: identifiant(annuaire, Genre::Annuaire)?,
        }),
        ["v1", "annuaires", annuaire, "membres"] => Ok(Ressource::MembresAnnuaire {
            annuaire: identifiant(annuaire, Genre::Annuaire)?,
        }),
        ["v1", "annuaires", annuaire, "membres", membre] => Ok(Ressource::MembreAnnuaire {
            annuaire: identifiant(annuaire, Genre::Annuaire)?,
            membre: identifiant(membre, Genre::Annuaire)?,
        }),
        ["v1", "inscriptions"] => Ok(Ressource::Inscriptions),
        ["v1", "inscriptions", membre, "decision"] => Ok(Ressource::DecisionInscription {
            membre: identifiant(membre, Genre::Annuaire)?,
        }),
        ["v1", "domaines", domaine, "hebergeur"] => Ok(Ressource::HebergeurDomaine {
            domaine: identifiant(domaine, Genre::Domaine)?,
        }),
        ["v1", "administrateurs"] => Ok(Ressource::Administrateurs),
        ["v1", "administrateurs", compte] => Ok(Ressource::Administrateur {
            compte: identifiant(compte, Genre::Utilisateur)?,
        }),
        ["v1", "poussees"] => Ok(Ressource::Poussees),
        ["v1", "nouvelles"] => Ok(Ressource::Nouvelles),
        ["v1", "vu"] => Ok(Ressource::Vu),
        ["v1", "version"] => Ok(Ressource::Version),
        ["v1", "replication"] => Ok(Ressource::Replication),
        ["v1", "autorisations"] => Ok(Ressource::Autorisations),
        ["v1", "autorisations", autorisation] => Ok(Ressource::Autorisation {
            autorisation: identifiant(autorisation, Genre::Autorisation)?,
        }),
        // **LA CHAÎNE DE REQUÊTE DÉCIDE**, comme pour `/v1/domaines` : vide,
        // c'est mon alias ; `alias=…`, une résolution.
        ["v1", "alias"] => {
            if requete.is_empty() {
                Ok(Ressource::Alias)
            } else {
                Ok(Ressource::RechercheAlias {
                    alias: crate::domaine::AliasCherche::depuis_requete(requete)?,
                })
            }
        }
        ["v1", "alias", alias] => Ok(Ressource::AliasResolu {
            alias: Alias::analyser(alias)?,
        }),
        ["v1", "expositions"] => Ok(Ressource::Expositions),
        ["v1", "expositions", annuaire] => Ok(Ressource::Exposition {
            annuaire: identifiant(annuaire, Genre::Annuaire)?,
        }),
        ["v1", "ou"] => Ok(Ressource::OuParNom {
            service: service_de_la_requete(requete)?,
        }),
        ["v1", "ou", cible, service] => ou(cible, service),
        ["v1", "pair", "preuve"] => Ok(Ressource::PairPreuve),
        ["v1", "pair", "operations"] => Ok(Ressource::PairOperations {
            apres: compteur_de_la_requete(requete)?,
        }),
        ["v1", "pair", "instantane"] => Ok(Ressource::PairInstantane),
        ["v1", "federation", "machines"] => Ok(Ressource::FederationMachines {
            apres: compteur_de_la_requete(requete)?,
        }),
        ["v1", "federation", "etat"] => Ok(Ressource::FederationEtat),
        ["v1", "federation", "locateurs"] => Ok(Ressource::FederationLocateurs),
        ["v1", "federation", "paire"] => Ok(Ressource::FederationPaire),
        ["v1", "racines"] => Ok(Ressource::Racines),
        ["v1", "echo", "jetons"] => Ok(Ressource::JetonsEcho),
        _ => Err(Erreur::RessourceInconnue),
    }
}
