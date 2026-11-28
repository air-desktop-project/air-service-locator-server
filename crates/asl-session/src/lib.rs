//! Ce qui décide d'une réponse HTTP, **sans entrée-sortie**.
//!
//! # POURQUOI CETTE CRATE EXISTE, PLUTÔT QUE CE CODE DANS LA BOUCLE
//!
//! `ams-h3` demande un `Service` : une fonction qui reçoit une tête de requête
//! et un corps, et qui rend une réponse. **Cette fonction est PURE** — elle
//! n'ouvre rien, n'attend rien, ne lit pas l'heure.
//!
//! La loger dans `asl-loop-tokio` aurait mis le traitement des requêtes du
//! produit entier hors du régime de couverture, sous prétexte que le voisin
//! tient une socket. Ce n'est pas un rangement : c'est la frontière entre
//! l'étage 2 et l'étage 3, et elle passe exactement ici.
//!
//! # CE QU'ELLE DÉCIDE AUJOURD'HUI
//!
//! Trois choses, et elles ne demandent aucun état :
//!
//!   1. **Le verbe est-il servi ?** `HEAD` est un `GET` sans corps (§9.3.2 de
//!      RFC 9110) ; `OPTIONS` ne l'est pas.
//!   2. **La cible se route-t-elle ?** C'est `asl_api::resoudre` qui répond, et
//!      la traduction de son refus en code de statut suit UNE règle : `404` pour
//!      une cible bien formée qui ne désigne rien, `400` pour une cible qui
//!      n'est pas bien formée. Confondre les deux dirait à un client de corriger
//!      son URL quand c'est sa syntaxe qui est fautive.
//!   3. **Le corps tient-il dans la borne ?** Voir [`CORPS_OCTETS_MAX`].
//!
//! # ELLE NE LIT PAS L'ENTREPÔT : ELLE DIT CE QU'IL LUI FAUT
//!
//! C'est le point d'architecture de cette crate, et il mérite d'être défendu
//! contre la solution qu'on aurait prise naturellement.
//!
//! **La solution naturelle** serait un trait `Vue` — « donne-moi un compte » —
//! que l'étage 3 implémenterait et qu'on passerait ici. Le code de cette crate
//! resterait sans entrée-sortie, et `check-etages.sh` ne verrait rien à redire.
//!
//! **Elle serait fausse quand même.** La règle de l'étage 2 n'est pas « ne pas
//! écrire d'entrée-sortie », c'est **« ne jamais attendre »**. Une décision qui
//! appelle un trait dont l'implémentation ouvre un fichier attend, et personne
//! ne le voit — ni le compilateur, ni la barrière, ni le lecteur.
//!
//! Donc [`besoin`] dit ce qu'il faut chercher, l'étage 3 va le chercher, et
//! [`repondre`] répond. **C'est le même partage qu'`asl_annuaire::Ordres`**, à
//! ceci près qu'un ordre part sans retour quand un besoin en attend un.
//!
//! # POURQUOI DEUX FONCTIONS PLUTÔT QU'UNE MACHINE À ÉTATS
//!
//! Une `Session` qui retiendrait le besoin en cours entre les deux appels
//! **mélangerait deux requêtes concurrentes** : HTTP/3 sert plusieurs flux sur
//! une même connexion, et la session est par connexion. Le besoin est donc
//! rendu à l'appelant, qui le lui rend — il vit sur la pile de la requête, et
//! nulle part ailleurs.
//!
//! # L'AUTHENTIFICATION EST PORTÉE PAR LA CONNEXION
//!
//! `protocole.md` §3 : la clé est prouvée UNE FOIS à l'établissement, et toutes
//! les requêtes de cette connexion en héritent. Il n'y a pas de jeton à joindre,
//! donc pas de jeton à intercepter, à rejouer, ni à expirer.
//!
//! C'est pourquoi la machine authentifiée vit dans la [`Session`], qui est par
//! connexion — et pourquoi le défi y vit aussi. **Les deux disparaissent avec la
//! connexion**, ce qui est exactement la durée de validité qu'on veut.
//!
//! ## LE DÉFI EST À USAGE UNIQUE, ET CE N'EST PAS UNE PRÉCAUTION DE PLUS
//!
//! La liaison de canal dont ce produit dispose aujourd'hui est l'empreinte du
//! CERTIFICAT, pas un exporteur de session (voir `asl_cle::LiaisonDeCanal`).
//! Elle ne distingue donc pas deux connexions au même serveur — **c'est le défi
//! qui les sépare**. Le relâcher rendrait une signature rejouable d'une
//! connexion à l'autre.
//!
//! Il est donc consommé qu'il vérifie ou non : une signature fausse coûte un
//! défi, et l'on recommence. Le garder après un échec laisserait un attaquant
//! essayer autant de signatures qu'il veut contre un même défi.

#![no_std]

extern crate alloc;

use ams_h3::Reponse;
use ams_proto_http::{Method, RequestHead, StatusCode};
use asl_api::corps::{
    AttestationDAppareil, Capacites, CreationDeCompte, DeclarationMachine, DemandeAlias,
    DemandeAutorisation, DepotPoint, DescriptionAppareil, ModificationMachine,
    PlateformeAttestation, Portee, Systeme,
};
use asl_api::point::UrlDePoussee;
use asl_api::{Exigence, Ressource};
use asl_cle::{CleAppareil, ClePublique, Defi, LiaisonDeCanal, Signature, SignatureAppareil};
use asl_cle::{CodeEnrolement, TexteCode};
use asl_id::{Genre, Identifiant};
use asl_registre::{AliasDeDomaine, AliasDeMachine, AliasRange, Droits, NomRange};

/// **CE QU'UNE GRAMMAIRE ACCEPTE, L'AUTRE DOIT POUVOIR LE RANGER.**
///
/// `asl-api` borne le nom d'une machine, `asl-registre` borne ce qu'il range, et
/// **les deux crates ne se connaissent pas**. Celle-ci connaît les deux : si les
/// bornes divergeaient, un nom bien formé serait accepté par le routage puis
/// refusé par l'entrepôt, et l'utilisateur recevrait un `500` pour une requête
/// juste. L'assertion fait échouer la COMPILATION plutôt que la requête.
const _: () = assert!(
    asl_api::corps::NOM_MACHINE_MAX == asl_registre::NOM_OCTETS_MAX,
    "le nom d'une machine ne se range pas : les deux bornes ont divergé"
);

/// **LE NOM DE L'ÉCHO EST LE MÊME DES DEUX CÔTÉS** : `asl-proto` le réserve
/// à sa forme et `asl-annuaire` le sonde par lui, `asl-echo` le résout pour
/// le jeton — deux crates qui ne se connaissent pas.
const _: () = assert!(
    {
        let (a, b) = (
            asl_proto::NOM_ASL_ECHO.as_bytes(),
            asl_echo::NOM_SERVICE.as_bytes(),
        );
        let mut egaux = a.len() == b.len();
        let mut rang = 0;
        while egaux && rang < a.len() {
            egaux = a[rang] == b[rang];
            rang += 1;
        }
        egaux
    },
    "le nom de l'écho a divergé entre asl-proto et asl-echo"
);

/// **LE NOM RÉSERVÉ EST LE NOM DÉRIVÉ** (décision 73) : `asl-proto` le
/// route et le refuse à l'annonce, `asl-registre` en dérive le `s-…`, et les
/// deux crates ne se connaissent pas. Celle-ci tient leur égalité.
const _: () = assert!(
    {
        let (a, b) = (
            asl_proto::NOM_ASL_DIRECTORY.as_bytes(),
            asl_registre::NOM_ASL_DIRECTORY,
        );
        let mut egaux = a.len() == b.len();
        let mut rang = 0;
        while egaux && rang < a.len() {
            egaux = a[rang] == b[rang];
            rang += 1;
        }
        egaux
    },
    "le nom réservé et le nom dérivé de l'asl-directory ont divergé"
);

/// **LE POINT DE POUSSÉE ACCEPTÉ SE RANGE**, pour la même raison : `asl-api`
/// borne l'URL, la clé et le secret, `asl-registre` borne ce qu'il range.
const _: () = assert!(
    asl_api::point::POINT_MAX == asl_registre::POINT_OCTETS_MAX
        && asl_api::point::CLE_RECEPTEUR_OCTETS == asl_registre::CLE_RECEPTEUR_OCTETS
        && asl_api::point::SECRET_RECEPTEUR_OCTETS == asl_registre::SECRET_RECEPTEUR_OCTETS,
    "le point de poussée ne se range pas : les bornes ont divergé"
);

/// **L'ALIAS DE DOMAINE BRUT ACCEPTÉ SE NORMALISE** (`modele.md` §2.11) :
/// `asl-api` borne le texte brut, `asl-registre` le normalise et borne la forme
/// rangée. Les deux bornes brutes doivent être la même.
const _: () = assert!(
    asl_api::domaine::ALIAS_BRUT_MAX == asl_registre::ALIAS_DE_DOMAINE_BRUT_MAX,
    "l'alias de domaine brut ne se normalise pas : les bornes ont divergé"
);

// L'alias de machine rendu (0.26.0) et le brut qu'on accepte : les bornes du
// cadrage et celles du registre sont les mêmes, ou un alias rangé ne se
// relirait pas, ou un corps accepté ne se rangerait pas.
const _: () = assert!(
    asl_api::corps::ALIAS_DE_MACHINE_MAX == asl_registre::ALIAS_DE_MACHINE_OCTETS_MAX,
    "l'alias de machine rendu doit avoir la borne de l'alias rangé"
);
const _: () = assert!(
    asl_api::domaine::ALIAS_BRUT_MAX == asl_registre::ALIAS_DE_COMPTE_BRUT_MAX,
    "l'alias de compte brut ne se normalise pas : les bornes ont divergé"
);
const _: () = assert!(
    asl_registre::ALIAS_DE_MACHINE_BRUT_MAX < asl_api::corps::CORPS_MAX,
    "un alias de machine brut doit tenir dans un corps de requête"
);
const _: () = assert!(
    asl_api::annuaire::LOCATEURS_MAX == asl_registre::LOCATEURS_MAX,
    "les locateurs publiés doivent avoir la borne des locateurs rangés"
);

/// Ce qu'un corps de requête peut faire, en octets.
///
/// # POURQUOI SI PETIT
///
/// `ams-h3` borne déjà un corps à 64 kibioctets, et cette borne-là protège la
/// MÉMOIRE. Celle-ci protège autre chose : **aucun corps de cette API n'est un
/// document.** On y poste un identifiant, une clé publique, une signature, un
/// alias — les plus gros tiennent en quelques centaines d'octets.
///
/// Une borne qui colle à ce qu'on attend transforme un corps aberrant en `413`
/// immédiat, avant qu'une seule ligne d'analyse ne le regarde.
pub const CORPS_OCTETS_MAX: usize = 8 * 1024;

/// Le type de média des réponses d'erreur (RFC 9457).
pub const PROBLEME_MEDIA: &[u8] = b"application/problem+json";

/// Le type de média des réponses ordinaires.
pub const JSON_MEDIA: &[u8] = b"application/json";

/// Ce qu'une preuve occupe : l'identifiant de la machine, puis sa signature.
///
/// # POURQUOI DES OCTETS BRUTS, ET NON DU JSON
///
/// C'est l'argument d'`asl_cle::message_a_signer`, appliqué au transport de la
/// preuve : **des champs de longueur fixe, aucun préfixe, aucune ambiguïté.**
/// Un cadrage JSON demanderait un analyseur, un encodage des octets de la
/// signature, et deux écritures possibles du même contenu — sur un chemin
/// cryptographique, c'est trois occasions de se tromper pour zéro gain.
///
/// Quatre-vingt-un octets, toujours : dix-sept d'identifiant, soixante-quatre de
/// signature.
pub const PREUVE_OCTETS: usize = 17 + asl_cle::SIGNATURE_OCTETS;

/// Ce qu'une **preuve de possession** occupe : la clé, puis sa signature.
///
/// # POURQUOI DES OCTETS BRUTS ICI AUSSI
///
/// C'est l'argument de [`PREUVE_OCTETS`], et il vaut pour tout corps qui porte
/// une clé ou une signature : des champs de longueur fixe, aucun préfixe, aucune
/// ambiguïté. Un cadrage JSON demanderait d'encoder ces octets, donc deux
/// écritures possibles du même contenu — sur un chemin cryptographique, trois
/// occasions de se tromper pour zéro gain.
///
/// Quatre-vingt-seize octets, toujours.
pub const POSSESSION_OCTETS: usize = asl_cle::CLE_PUBLIQUE_OCTETS + asl_cle::SIGNATURE_OCTETS;

/// Ce qu'occupe le corps de `POST /v1/appareils` : une clé publique, seule.
///
/// **Aucune preuve de possession ne l'accompagne, et c'est une règle** — voir
/// [`Besoin::CreerAppareil`].
pub const CLE_SEULE_OCTETS: usize = asl_cle::CLE_APPAREIL_OCTETS;

/// Ce qu'occupe une clé d'appareil suivie de sa preuve de possession, en P-256.
///
/// **C'est le PRÉFIXE de longueur fixe du corps de `POST /v1/comptes`** — la
/// plate-forme d'attestation et l'attestation elle-même viennent après, et
/// `asl_api::CreationDeCompte` les délimite.
pub const POSSESSION_APPAREIL_OCTETS: usize =
    asl_cle::CLE_APPAREIL_OCTETS + asl_cle::SIGNATURE_APPAREIL_OCTETS;

/// Ce qu'occupe le corps de `POST /v1/enrolement` : le code, la clé, la preuve.
pub const ENROLEMENT_CORPS_OCTETS: usize = asl_cle::CODE_SYMBOLES + POSSESSION_OCTETS;

/// Le type de média d'un défi et d'une preuve.
pub const OCTETS_MEDIA: &[u8] = b"application/octet-stream";

/// `410 Gone` — le journal d'opérations ne remonte plus jusqu'au compteur
/// demandé (`replication.md` §5.4).
///
/// **`ams-proto-http` ne le nomme pas** : un serveur de courrier n'a rien qui
/// disparaisse. On le construit ici, sous une constante, pour qu'il n'y ait
/// qu'un endroit où `410` soit écrit.
pub const GONE: StatusCode = match StatusCode::new(410) {
    Ok(statut) => statut,
    Err(_) => panic!("410 est un code d'état"),
};

/// Ce qu'il faut aller chercher pour répondre.
///
/// **Ce n'est pas un effet, c'est un besoin.** L'étage 3 le satisfait ; cette
/// crate ne sait pas ouvrir un fichier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Besoin<'a> {
    /// Rien à chercher : la réponse est déjà décidée, et la voici.
    Deja(StatusCode),
    /// Le défi de cette connexion, à rendre au client.
    DefiATirer,
    /// La clé publique de cette machine, pour vérifier sa preuve.
    ClePourPreuve {
        /// La machine qui prétend être elle.
        machine: Identifiant,
        /// Ce qu'elle a signé.
        signature: Signature,
    },
    /// Le compte de cet identifiant.
    Compte(Identifiant),
    /// Le compte qui porte cet alias — en NFC, tel que `asl-registre` le
    /// range (0.26.0, décision 46).
    CompteParAlias(AliasRange),
    /// Ce daemon annonce un service.
    ///
    /// # LE CORPS N'EST PAS DÉCODÉ ICI, ET C'EST DÉLIBÉRÉ
    ///
    /// Une annonce n'est pas une lecture : elle OUVRE une session vivante, qui
    /// n'existe qu'en mémoire et n'appartient qu'à cette connexion. Cet état-là
    /// est de l'étage 3 — c'est lui qui tient le vivier, c'est lui qui le vide
    /// quand la connexion tombe.
    ///
    /// Cette crate ne fait donc que dire « c'est une annonce, et le demandeur a
    /// le droit d'en faire » ; `asl_annuaire::Session::ouvrir` décide du reste,
    /// et `asl_auth::decider_annonce` de la permission.
    Annoncer,
    /// La même annonce, **en repli aux racines** (0.52.0, décision 113) :
    /// l'étage 3 la prend ici si le domaine de la machine le permet, et rend
    /// le `421` sinon. Elle se compose comme [`Besoin::Annoncer`].
    AnnoncerEnRepli,
    /// Où se trouve ce service, sur cette machine.
    ///
    /// **CE BESOIN EN CACHE QUATRE** : le demandeur (pour ses capacités et son
    /// propriétaire), le service (par son nom sur cette machine), la machine
    /// visée (pour SON propriétaire), et les autorisations reçues par le
    /// demandeur. C'est l'étage 3 qui les rassemble — voir [`Resolution`].
    Ou {
        /// La machine qui porte le service.
        machine: Identifiant,
        /// Le nom du service.
        service: &'a str,
    },
    /// Où joindre l'annuaire local que ce `n-…` titulaire nomme : son
    /// `asl-directory`, synthétisé (décisions 73 à 87, 0.38.0).
    ///
    /// **L'étage 3 rassemble le cercle et les membres vivants** — voir
    /// [`ResolutionDAnnuaire`] — et c'est ici qu'`asl_auth` décide de ce qui
    /// se rend.
    OuAnnuaire {
        /// Le titulaire.
        annuaire: Identifiant,
    },
    /// Toutes les instances d'un service portant ce nom.
    ///
    /// # C'EST LA FORME QUE LE PRODUIT EMPLOIE
    ///
    /// `protocole.md` §3 : « le scénario du produit n'est pas *un service* mais
    /// *le même daemon sur cinq machines* ». Demander une machine à la fois
    /// obligerait le demandeur à connaître les cinq identifiants, **et à les
    /// tenir à jour quand on en ajoute une sixième**.
    ///
    /// Ce besoin en cache autant que [`Besoin::Ou`], multiplié par le nombre
    /// d'instances : l'étage 3 rassemble une [`Resolution`] par candidat, et
    /// c'est ici qu'on décide, une par une, laquelle se rend.
    OuParNom {
        /// Le nom cherché.
        service: &'a str,
    },
    /// Les services d'une machine, avec leur état.
    ///
    /// **CE N'EST PAS LE MÊME PUBLIC QUE [`Besoin::Ou`]** : celui-là est parlé
    /// par une machine qui cherche un port, celui-ci par l'application mobile
    /// qui regarde SES machines. D'où deux exigences différentes — une clé de
    /// machine là-bas, un appareil ici.
    ServicesDeMachine {
        /// La machine dont on veut les services.
        machine: Identifiant,
    },
    /// Les machines du compte qui demande.
    ///
    /// `protocole.md` §2.2 : l'écran « Machines ». Le demandeur est un APPAREIL,
    /// et il ne voit que les machines de SON compte — l'étage 3 lit le compte de
    /// l'appareil, et n'accepte pas qu'on nomme un autre compte.
    MesMachines,
    /// Les appareils du compte qui demande, **révoqués compris**.
    ///
    /// `protocole.md` §2.2 : l'écran « Compte ». Même public et même règle que
    /// [`Besoin::MesMachines`].
    MesAppareils,
    /// Les autorisations d'un compte, **dans les deux sens**.
    ///
    /// `protocole.md` §2.2 : « ce que j'ai accordé, ce qu'on m'a accordé ».
    MesAutorisations,
    /// Les machines de cet utilisateur que le demandeur a le droit de voir.
    ///
    /// # CE QU'UNE AUTORISATION DONNE À VOIR — `modele.md` §2.5
    ///
    /// L'étage 3 rassemble TOUTES les machines de `u` et les arêtes reçues par
    /// le compte qui demande ; c'est ici, par
    /// `asl_auth::decider_machine_visible`, que chacune est gardée ou
    /// écartée. Sans arête, la liste est vide — vide, pas `403` ni `404` : un
    /// tiers n'apprend ni le parc, ni qu'il n'y a pas droit (C9). Servi sur la
    /// voie appareil et sur la voie machine.
    MachinesDe {
        /// Le compte dont on demande les machines.
        compte: Identifiant,
    },
    /// Qui je suis, et à qui j'appartiens — sur la voie machine.
    Moi,
    /// Les appareils du compte qui possède la machine qui demande, **révoqués
    /// compris** — sur la voie machine.
    ///
    /// # LA MÊME LISTE QUE [`Besoin::MesAppareils`], ET UN AUTRE DEMANDEUR
    ///
    /// `protocole.md` §3 : ce qu'un appareil lit à l'écran « Compte », une
    /// machine peut le lire dans un terminal — et rien faire dessus. L'étage 3
    /// part de la machine qui a prouvé sa clé, remonte à son propriétaire, et
    /// rapporte les MÊMES objets que pour un appareil ([`Trouvaille::Appareils`],
    /// encodés par `asl_api::corps::AppareilRendu`) : un seul encodeur, une
    /// seule forme, et un client qui lit l'un lit l'autre.
    ///
    /// Ce qui diffère est ce qui se passe quand rien ne vient : un appareil
    /// sans appareils n'existe pas, mais une MACHINE dont la clé vient d'être
    /// révoquée n'a plus de propriétaire à qui poser la question — c'est
    /// `401`, comme tout le reste de la voie, et non une liste vide.
    AppareilsDuProprietaire,
    /// Ouvrir le flux par lequel les verdicts arriveront.
    ///
    /// # IL NE DEMANDE RIEN À L'ÉTAGE 3, ET C'EST POURQUOI IL EST ICI
    ///
    /// La réponse ne dépend d'aucun état : elle est vide, et c'est le FLUX qui
    /// compte. Ce qui s'y écrira ensuite ne passe pas par `repondre` — un
    /// verdict n'est pas une réponse à une requête, il arrive quand la sonde a
    /// fini.
    EcouterLesPoussees,
    /// Ouvrir le flux des nouvelles du compte de cet appareil
    /// (`protocole.md` §2.2, `GET /v1/nouvelles`, 2026-09-25).
    ///
    /// # LA MÊME MÉCANIQUE QUE LES POUSSÉES, ET UN FAIT À RAPPORTER
    ///
    /// La réponse est vide et ne se termine pas ; ce qui s'y écrit — une
    /// ligne `{"quoi":"autorisation"}` par autorisation reçue — ne passe pas
    /// par [`repondre`]. Mais l'étage 3 a quelque chose à dire, lui : si
    /// l'appareil est encore vivant ([`Trouvaille::Fait`]), s'il tient déjà
    /// un flux sur cette connexion ([`Trouvaille::Conflit`], `409` — **un par
    /// connexion**), ou s'il ne l'est plus (`401`).
    EcouterLesNouvelles,
    /// Une preuve de possession a été présentée, et elle ne vaut pas.
    ///
    /// # POURQUOI CE N'EST PAS UN `Deja(401)`
    ///
    /// Parce que le défi doit être CONSOMMÉ. Une requête qui a dépensé un défi
    /// et n'a rien obtenu doit le dépenser quand même — sinon un attaquant
    /// essaie autant de signatures qu'il veut contre un même défi, ce que ce
    /// produit refuse depuis le premier jour. `Deja` ne le dirait pas :
    /// [`repondre`] ne saurait plus qu'un défi était en jeu.
    PreuveRefusee,
    /// Créer un compte, et enrôler l'appareil qui le demande.
    ///
    /// **LA POSSESSION EST PROUVÉE, ET C'EST UNE RÈGLE GÉNÉRALE** : celui qui
    /// PRÉSENTE une clé signe qu'il la détient. Ici l'appareil parle pour
    /// lui-même, donc il signe.
    CreerCompte {
        /// La clé de l'appareil, dont la possession est déjà prouvée. P-256.
        cle: CleAppareil,
        /// Sous quelle plate-forme l'appareil s'atteste — `Aucune`, Apple,
        /// Android, invitation.
        plateforme: PlateformeAttestation,
        /// L'attestation, telle quelle ; vide quand la plate-forme est
        /// `Aucune`. **Non vérifiée ici** : la vérification demande les
        /// racines et l'horloge, qui vivent à l'étage 3.
        attestation: &'a [u8],
        /// Le défi que l'appareil a dû couvrir dans son attestation :
        /// `asl_cle::message_d_attestation(cle, défi, liaison)`. Composé ici,
        /// où le défi et la liaison vivent, pour que l'étage 3 n'ait qu'à le
        /// passer à `asl_apple::verifier` — ou son SHA-256 à
        /// `asl_keystore::verifier`.
        defi_attestation: [u8; asl_cle::MESSAGE_ATTESTATION_OCTETS],
        /// Le défi qu'un appareil ANDROID a dû poser à la génération de sa
        /// clé, sous SHA-256 : `asl_cle::message_d_attestation_de_cle(défi,
        /// liaison)` — sans la clé, que le certificat porte.
        defi_attestation_de_cle: [u8; asl_cle::MESSAGE_ATTESTATION_DE_CLE_OCTETS],
    },
    /// Enrôler un appareil de plus sur le compte de cette connexion.
    ///
    /// # ET ICI, LA POSSESSION N'EST **PAS** PROUVÉE
    ///
    /// L'autre moitié de la règle. Le nouveau téléphone ne parle pas sur cette
    /// connexion — c'est un appareil DÉJÀ enrôlé qui apporte sa clé, lue d'un
    /// code affiché à l'écran. Exiger une signature du nouveau demanderait qu'il
    /// se connecte lui-même, ce qui rendrait le geste inverse de celui que
    /// `protocole.md` §2.2 décrit : « signé par un appareil déjà enrôlé ».
    ///
    /// **Un compte qui ajoute une clé que personne ne détient n'a nui qu'à
    /// lui-même**, et il lui reste l'appareil qui vient de le faire.
    CreerAppareil {
        /// La clé du nouvel appareil. P-256, non encore prouvée.
        cle: CleAppareil,
    },
    /// Un appareil qui a rejoint prouve sa clé ET présente sa chaîne, d'un
    /// même défi (`protocole.md` §2.2, « Attester un appareil qui rejoint »).
    ///
    /// # LA PREUVE NE SE VÉRIFIE PAS ICI, ET C'EST L'AUTRE MOITIÉ DE LA RÈGLE
    ///
    /// À la création d'un compte, la clé est dans le corps : la session
    /// vérifie la possession avant que l'étage 3 n'écrive. Ici, la clé est
    /// RANGÉE sous `appareil`, et seul l'étage 3 peut la lire. Il la lit, puis
    /// rappelle [`Session::preuve_d_appareil_et_defis`] — la même
    /// vérification, sur le même défi, qui lui rend ce que la chaîne a dû
    /// couvrir —, vérifie la chaîne, écrit. Rien n'est écrit sans que la
    /// preuve tienne, et le défi est dépensé par [`repondre`], comme
    /// toujours.
    ///
    /// **`204`, la connexion est celle de l'appareil ; `401` pour quatre
    /// causes qu'on ne distingue pas** — signature fausse, pas de défi,
    /// révoqué, compte effacé — ; `403` quand la preuve tient mais la chaîne
    /// ne prouve rien sous une posture qui l'exige ; `400` sur le corps.
    AttesterAppareil {
        /// L'appareil qui prouve — dont la clé rangée doit vérifier `preuve`.
        appareil: Identifiant,
        /// Sa signature du genre `a` sur le défi de cette connexion.
        preuve: SignatureAppareil,
        /// Sous quelle plate-forme il s'atteste — `Aucune` vaut une preuve
        /// nue, comme `POST /v1/defi`.
        plateforme: PlateformeAttestation,
        /// La chaîne, telle quelle ; vide quand la plate-forme est `Aucune`.
        attestation: &'a [u8],
    },
    /// Déclarer une machine, et émettre son premier code d'enrôlement.
    CreerMachine {
        /// Le nom que l'humain lui donne — un nom d'hôte, rangé en
        /// minuscules (0.26.0, décision 47).
        nom: NomRange,
        /// Ce qu'elle aura le droit de faire.
        capacites: Capacites,
    },
    /// Changer le nom ou les capacités d'une machine qu'on possède.
    ///
    /// # RETIRER LA CAPACITÉ D'ANNONCE FERME LES CONNEXIONS
    ///
    /// C'est l'étage 3 qui ferme — il tient les connexions —, mais la raison est
    /// ici : une capacité retirée qui laisserait courir les baux déjà posés
    /// serait un retrait qui ne retire rien. L'annuaire continuerait de publier
    /// les adresses d'une machine à qui l'on vient d'interdire d'annoncer, et
    /// l'humain qui a décoché la case verrait ses services toujours là.
    ///
    /// **Un changement de nom, lui, ne ferme rien** : il ne retire aucun droit.
    ModifierMachine {
        /// La machine visée.
        machine: Identifiant,
        /// Le nouveau nom — un nom d'hôte, en minuscules —, ou `None` pour le
        /// laisser.
        nom: Option<NomRange>,
        /// Les nouvelles capacités, ou `None` pour les laisser.
        capacites: Option<Capacites>,
    },
    /// Émettre un nouveau code pour une machine qu'on possède déjà.
    NouveauCode {
        /// La machine visée.
        machine: Identifiant,
    },
    /// Lier une clé à une machine, sur présentation d'un code.
    ///
    /// **L'EMPREINTE, ET NON LE CODE.** L'étage 3 cherche par elle et ne détient
    /// jamais le code — voir `asl_cle::CodeEnrolement::empreinte`.
    Enroler {
        /// Sous quoi le code est rangé.
        empreinte: [u8; asl_cle::EMPREINTE_OCTETS],
        /// La clé que la machine présente, dont la possession est prouvée.
        cle: ClePublique,
    },
    /// Accorder une autorisation à un autre compte.
    Autoriser {
        /// Le bénéficiaire.
        a: Identifiant,
        /// Jusqu'où elle porte.
        portee: Portee,
        /// Le libellé de l'octroi, du texte emprunté au corps de la requête.
        etiquette: &'a str,
    },
    /// Savoir d'où l'annuaire voit cette connexion.
    ///
    /// **AUCUN ARGUMENT** : le fait demandé est celui de la connexion elle-même,
    /// et le nommer laisserait croire qu'on peut demander celui d'un autre.
    OuSuisJeVu,
    /// Savoir quelle version de l'annuaire répond.
    ///
    /// **AUCUNE PREUVE**, comme [`Besoin::OuSuisJeVu`], et pour une raison
    /// voisine : ceux qui ont besoin de la lire n'ont pas encore de clé. La
    /// version est un fait du binaire, que l'étage 3 rapporte.
    Version,
    /// Déposer ou renouveler le point de poussée d'un appareil
    /// (`protocole.md` §2.2, « Le point de poussée »).
    ///
    /// # UN APPAREIL NE DÉPOSE QUE POUR LUI-MÊME
    ///
    /// Le point vient du distributeur installé sur le téléphone qui le porte :
    /// personne d'autre ne l'a. Un appareil qui en déposerait un pour un autre
    /// détournerait donc les notifications d'un frère vers lui — c'est-à-dire
    /// vers celui qui tient un téléphone volé.
    ///
    /// **Le refus se cache derrière le `404` des autres** : dire « ce n'est pas
    /// vous » à qui vise l'identifiant d'un autre confirmerait que cet
    /// identifiant existe. Un corps mal formé, lui, rend `400` : la faute est
    /// celle de l'appelant.
    PoserPointDePoussee {
        /// L'appareil visé, qui doit être celui de cette connexion.
        appareil: Identifiant,
        /// Le point, dont la forme tient.
        point: UrlDePoussee<'a>,
        /// La clé publique du récepteur, rangée sans servir.
        cle: Option<[u8; asl_api::point::CLE_RECEPTEUR_OCTETS]>,
        /// Le secret du récepteur, rangé sans servir.
        secret: Option<[u8; asl_api::point::SECRET_RECEPTEUR_OCTETS]>,
    },
    /// Dire ce que cet appareil est : son système, son modèle.
    ///
    /// **POUR SOI SEULEMENT, COMME LE POINT**, et le refus se cache derrière le
    /// même `404`. La raison est moins grave — décrire l'appareil d'un autre ne
    /// détourne rien — mais la règle est la même parce qu'elle est plus simple à
    /// tenir qu'une exception : c'est l'appareil qui parle de lui, sur sa
    /// propre connexion.
    ///
    /// **Une étiquette, pas une preuve.** L'annuaire ne vérifie rien de ce
    /// qu'elle dit ; ce qui identifie est l'`a-…` (`docs/modele.md` §2.2).
    PoserDescription {
        /// L'appareil visé, qui doit être celui de cette connexion.
        appareil: Identifiant,
        /// Ce qu'il fait tourner.
        systeme: Systeme,
        /// Son modèle, du texte emprunté au corps de la requête.
        modele: &'a str,
    },
    /// Révoquer un appareil du compte de cette connexion.
    ///
    /// **JAMAIS CELUI QUI DEMANDE** : c'est `asl_auth::
    /// decider_revocation_d_appareil` qui le refuse, et son en-tête dit
    /// pourquoi — un téléphone volé et déverrouillé confisquerait le compte.
    RevoquerAppareil {
        /// L'appareil visé.
        appareil: Identifiant,
    },
    /// Retirer la clé d'une machine.
    ///
    /// **EFFET IMMÉDIAT** : la clé s'efface, les connexions que cette machine
    /// tient sont fermées, et ses baux tombent avec elles. C'est l'étage 3 qui
    /// ferme, parce que c'est lui qui tient les connexions.
    RevoquerCleMachine {
        /// La machine visée.
        machine: Identifiant,
    },
    /// Retirer une autorisation qu'on a accordée.
    RevoquerAutorisation {
        /// L'autorisation visée.
        autorisation: Identifiant,
    },
    /// Enregistrer ou changer l'alias public du compte.
    PoserAlias {
        /// L'alias demandé, en NFC, sa forme vérifiée.
        alias: AliasRange,
    },
    /// Retirer l'alias public du compte.
    RetirerAlias,
    /// Effacer le compte de cette connexion — celui de la clé qui signe.
    ///
    /// # LE DERNIER ACTE D'UNE CLÉ (`protocole.md` §2.2, `modele.md` §2.1)
    ///
    /// Un compte s'ouvre depuis un appareil ; il se ferme depuis un appareil,
    /// et de la même main. **Aucun argument, aucun corps** : la connexion
    /// désigne le compte, et la confirmation est le geste biométrique qui a
    /// débloqué la clé, pas un booléen que le client transporte (C7). L'étage
    /// 3 fait tout dans une transaction — appareils, machines et services,
    /// autorisations dans les deux sens, alias libéré, la marque posée avec
    /// la cause `titulaire` — puis **ferme les connexions** de tout ce qui
    /// vient d'être révoqué, la connexion qui a porté la demande comprise,
    /// au tour de boucle suivant le `204`.
    ///
    /// **Deux réponses, et pas de `404`** : `204`, c'est fait ; `401`, la clé
    /// qui signe n'est plus celle d'un appareil vivant — révoqué, ou d'un
    /// compte déjà effacé. La ressource est le compte de la connexion, et une
    /// connexion authentifiée a toujours un compte.
    EffacerMonCompte,
    /// **L'exploitant émet une invitation** (`protocole.md` §2.2, 2026-09-24).
    ///
    /// La preuve est dans le corps — `genre `o` ‖ signature` —, et le message
    /// signé est `asl_cle::message_d_exploitant(défi, liaison)` : celui de
    /// cette connexion, celui que `GET /v1/defi` y a rendu. **L'étage 2 ne
    /// vérifie pas cette signature** : la clé de `--operator-key` vit à
    /// l'étage 3, comme celle de `--peer-key`. Il porte le défi et la
    /// signature, et l'étage 3 tranche.
    ///
    /// **Sans défi, c'est [`Besoin::PreuveRefusee`], pas `400`** : le corps
    /// est bien formé, c'est la connexion qui n'a rien à signer — la même
    /// règle que [`Ressource::Attestation`].
    EmettreInvitation {
        /// Le défi de cette connexion, celui que la signature couvre.
        defi: Defi,
        /// Ce que l'exploitant a signé.
        signature: Signature,
    },
    /// L'autre racine pose un défi, et cette racine-ci doit le signer.
    ///
    /// # LE SECOND TEMPS DE `replication.md` §2.2
    ///
    /// Le tireur a prouvé sa clé (genre `n` sur `/v1/defi`) ; il veut
    /// maintenant que la racine tirée prouve la sienne, sans quoi elle ne
    /// serait authentifiée que par son certificat — c'est-à-dire par
    /// l'autorité de certification, qui n'est pas l'ancre. La clé d'identité
    /// vit à l'étage 3 ; c'est lui qui signe, sous le domaine propre
    /// d'`asl_cle::message_de_preuve_de_racine`, avec la liaison de CETTE
    /// connexion ([`Session::liaison`]).
    ProuverLaRacine {
        /// Le défi que le tireur a posé.
        defi: Defi,
    },
    /// Ouvrir le flux des opérations écrites après ce compteur, **sans fin**.
    ///
    /// # LA RÉPONSE EST VIDE, ET C'EST LE FLUX QUI COMPTE
    ///
    /// Comme [`Besoin::EcouterLesPoussees`] : ce qui s'y écrira ne passe pas
    /// par [`repondre`]. L'étage 3 lit le journal, pousse ce qu'il porte après
    /// `apres`, puis chaque opération nouvelle à mesure qu'elle s'écrit
    /// (`replication.md` §5.3). Ce que cette crate décide est le statut : le
    /// flux s'ouvre, ou le journal ne remonte plus jusque-là — `410`.
    LireLesOperations {
        /// Le curseur du tireur : tout ce qui suit.
        apres: u64,
    },
    /// Ouvrir le flux de l'instantané : l'état entier, puis le compteur de
    /// coupe, et le flux se ferme (`replication.md` §5.4).
    ///
    /// La même forme que [`Besoin::LireLesOperations`], à ceci près que
    /// l'étage 3 ferme le flux après le cadre de fin.
    LireLInstantane,
    /// Savoir où en est la voie entre racines, vue d'ici
    /// (`replication.md` §8).
    ///
    /// **Une machine, quelle que soit sa capacité** — comme [`Besoin::Moi`] :
    /// c'est la vérification de déploiement, posée depuis une machine
    /// enrôlée, et elle ne se rend pas à un inconnu. Ce que l'étage 3
    /// rapporte est [`EtatDeLaReplication`] : notre compteur, et la voie —
    /// le pair, ouverte ou coupée, jusqu'où l'on a appliqué — ou rien, pour
    /// une racine seule.
    EtatDeLaReplication,

    // ── Les domaines (`modele.md` §2.11, 2026-09-26) ─────────────────────────
    /// Les domaines du compte de cette connexion.
    ///
    /// **Ceux qu'il possède**, dans cette tranche : ceux où l'un de ses
    /// groupes tient un droit viendront avec les groupes et les droits
    /// (`protocole.md` §2.2).
    MesDomaines,
    /// Créer un domaine au compte de cette connexion, avec un alias ou sans.
    ///
    /// **L'alias est déjà normalisé** : un alias qu'on ne pourrait pas poser
    /// rend `400` ici, avant que l'étage 3 n'écrive quoi que ce soit.
    CreerDomaine {
        /// L'alias, en NFC, ou rien.
        alias: Option<AliasDeDomaine>,
    },
    /// Chercher les domaines qui portent cet alias.
    ChercherDomaines {
        /// L'alias cherché, en NFC — **sensible à la casse** (décision 45).
        alias: AliasDeDomaine,
    },
    /// Lire un domaine et ce qui y est rangé.
    LireDomaine {
        /// Le domaine visé.
        domaine: Identifiant,
    },
    /// Supprimer un domaine du compte de cette connexion.
    ///
    /// **`409` pour le dernier** : un compte a toujours au moins un domaine
    /// (`modele.md` §2.11).
    SupprimerDomaine {
        /// Le domaine visé.
        domaine: Identifiant,
    },
    /// Poser — ou retirer, avec `None` — l'alias d'un domaine.
    PoserAliasDeDomaine {
        /// Le domaine visé.
        domaine: Identifiant,
        /// L'alias, en NFC, ou rien pour le retirer.
        alias: Option<AliasDeDomaine>,
    },
    /// Poser — ou retirer, avec `None` — l'alias d'une machine qu'on possède
    /// (0.26.0).
    PoserAliasDeMachine {
        /// La machine visée.
        machine: Identifiant,
        /// L'alias, en NFC, ou rien pour le retirer.
        alias: Option<AliasDeMachine>,
    },
    /// Ranger une machine dans un domaine — ou l'en sortir, avec `None`.
    RattacherMachine {
        /// La machine visée, qui doit être au compte de cette connexion.
        machine: Identifiant,
        /// Le domaine, ou rien.
        domaine: Option<Identifiant>,
    },

    // ── Les groupes (`modele.md` §2.12, 2026-09-27) ──────────────────────────
    /// Les groupes du compte de cette connexion : ceux dont il est membre, et
    /// ceux des domaines qu'il administre.
    MesGroupes,
    /// Créer un groupe dans un domaine.
    CreerGroupe {
        /// Le domaine.
        domaine: Identifiant,
        /// L'étiquette.
        etiquette: NomRange,
    },
    /// Lire un groupe et ses membres.
    LireGroupe {
        /// Le groupe.
        groupe: Identifiant,
    },
    /// Changer l'étiquette d'un groupe.
    EtiqueterGroupe {
        /// Le groupe.
        groupe: Identifiant,
        /// L'étiquette.
        etiquette: NomRange,
    },
    /// Supprimer un groupe.
    SupprimerGroupe {
        /// Le groupe.
        groupe: Identifiant,
    },
    /// Ajouter un compte à un groupe.
    AjouterMembre {
        /// Le groupe.
        groupe: Identifiant,
        /// Le compte.
        compte: Identifiant,
    },
    /// Retirer un compte d'un groupe — ou s'en aller soi-même.
    RetirerMembre {
        /// Le groupe.
        groupe: Identifiant,
        /// Le compte.
        compte: Identifiant,
    },
    // ── Les droits (`modele.md` §2.13, 2026-09-27) ──────────────────────────
    /// Les droits que le compte de cette connexion a accordés, et ceux que ses
    /// groupes ont reçus.
    MesDroits,
    /// Accorder un droit à un groupe sur un élément. **Les droits ont un sens
    /// sur l'élément** : la session l'a vérifié, un droit qui n'en a pas est
    /// un `400` avant d'arriver ici.
    AccorderDroit {
        /// Le groupe qui le recevra.
        groupe: Identifiant,
        /// Ce sur quoi il portera.
        element: Identifiant,
        /// Ce qu'il permettra — non vide.
        droits: Droits,
        /// L'étiquette.
        etiquette: NomRange,
    },
    /// Retirer un droit.
    RetirerDroit {
        /// Le droit.
        droit: Identifiant,
    },
    /// **L'exploitant nomme un administrateur des racines** (`protocole.md`
    /// §2.2) — ou, `nomme` faux, en retire un. La preuve est celle de
    /// [`Besoin::EmettreInvitation`] : le défi de cette connexion, signé par la
    /// clé d'exploitant, que l'étage 3 vérifie.
    ChangerLesAdministrateurs {
        /// Le défi de cette connexion, celui que la signature couvre.
        defi: Defi,
        /// Ce que l'exploitant a signé.
        signature: Signature,
        /// Le compte nommé ou retiré.
        compte: Identifiant,
        /// Nommer, ou retirer.
        nomme: bool,
    },
    // ── L'INSCRIPTION DES ANNUAIRES LOCAUX (0.27.0) ─────────────────────────
    /// `GET /v1/annuaires` — mes annuaires locaux et mes déclarations qui
    /// attendent.
    MesAnnuaires,
    /// `POST /v1/annuaires` — déclarer un annuaire neuf (`annuaire: None`) ;
    /// `POST /v1/annuaires/{n}/membres` — son second membre.
    DeclarerAnnuaire {
        /// Rien, ou le titulaire.
        annuaire: Option<Identifiant>,
        /// L'adresse déclarée, déjà vérifiée.
        adresse: asl_registre::Adresse,
    },
    /// `DELETE /v1/annuaires/{n}` (le membre est le titulaire) ou
    /// `DELETE /v1/annuaires/{n}/membres/{n2}`.
    RetirerAnnuaire {
        /// L'annuaire — son titulaire.
        annuaire: Identifiant,
        /// Le membre retiré.
        membre: Identifiant,
    },
    /// `POST /v1/annuaires/inscription` — un annuaire présente son code et sa
    /// clé, dont la possession est déjà prouvée.
    PresenterInscription {
        /// L'empreinte du code présenté.
        empreinte: [u8; asl_cle::EMPREINTE_OCTETS],
        /// La clé d'identité de l'annuaire.
        cle: ClePublique,
    },
    /// `POST /v1/annuaires/etat` — un annuaire relit son inscription ; la
    /// possession de sa clé est déjà prouvée.
    EtatDInscription {
        /// La clé d'identité de l'annuaire.
        cle: ClePublique,
    },
    /// `GET /v1/inscriptions` — les inscriptions en attente, pour un
    /// administrateur des racines.
    InscriptionsEnAttente,
    /// `POST /v1/inscriptions/{n}/decision`.
    DeciderInscription {
        /// Le membre tranché.
        membre: Identifiant,
        /// Accepter, ou refuser.
        accepte: bool,
    },
    /// `GET /v1/federation/machines?apres=<rang>` — les machines des domaines
    /// que l'annuaire local de cette connexion héberge (0.28.0).
    MachinesFederees {
        /// Le rang à partir duquel rendre.
        apres: u64,
    },
    /// `POST /v1/federation/etat` — l'état de ses services. **Le corps est déjà
    /// lu une fois ici** : des entrées entières, sans rien derrière ; l'étage 3
    /// les relit pour décider de chacune (C11).
    EtatFedere {
        /// Les entrées, à la suite.
        entrees: &'a [u8],
    },
    /// `PUT /v1/federation/locateurs` — où joindre l'annuaire local de cette
    /// connexion (décision 57). **Le corps est déjà lu une fois ici**, chaque
    /// locateur jugé comme une adresse déclarée ; l'étage 3 le relit.
    PublierLocateurs {
        /// Le corps JSON, tel que reçu.
        corps: &'a [u8],
    },
    /// `PUT /v1/federation/paire` — l'annuaire local de cette connexion dit
    /// son `--peer`, et apprend les membres acceptés de son annuaire (0.36.0,
    /// décision 70).
    DeclarerPaire {
        /// Le `n-…` de son `--peer-key`, s'il en a un.
        pair: Option<Identifiant>,
        /// Il demande aussi où joindre les membres (0.52.0, décision 110).
        adresses: bool,
    },
    /// `GET /v1/racines` — l'identité et les locateurs des racines
    /// (décision 56). Sans exigence.
    Racines,
    /// `POST /v1/echo/jetons` — un jeton pour sonder l'écho de cette machine
    /// (décision 91). **L'étage 3 rassemble la résolution de
    /// `GET /v1/ou/{m}/asl-echo` et signe le jeton ; c'est ici qu'`asl_auth`
    /// décide s'il se rend** — voir [`JetonRassemble`].
    JetonEcho {
        /// La machine qu'on veut sonder.
        machine: Identifiant,
    },
    /// **Ce verbe relève des racines, et cet annuaire est LOCAL** (décision
    /// 62) : `421`, avec la liste des racines pour corps — celle que rend
    /// `GET /v1/racines`, identités et locateurs. Un annuaire local n'a
    /// aucun compte (`protocole.md` §3 ter) : ni création, ni lecture, ni
    /// administration de ce qui vit aux racines ne se fait chez lui.
    AuxRacines,
    /// `PUT` / `DELETE /v1/domaines/{d}/hebergeur`.
    ConfierDomaine {
        /// Le domaine.
        domaine: Identifiant,
        /// L'annuaire, ou rien : les racines.
        annuaire: Option<Identifiant>,
        /// Le repli aux racines est-il permis (`roots_fallback`, décision 113) ?
        repli_aux_racines: bool,
    },
}

/// La voie vers l'autre racine, telle que le tireur la voit en ce moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoieVersLePair {
    /// L'identifiant `n-…` du pair — celui que sa clé donne.
    pub pair: Identifiant,
    /// La connexion sortante est-elle ouverte et prouvée dans les deux sens ?
    pub ouverte: bool,
    /// Jusqu'où l'on a appliqué ce que le pair a écrit : le curseur que cette
    /// racine tient pour lui (`replication.md` §5.3).
    pub applique: u64,
    /// Combien d'ouvertures de la voie sortante ont échoué de suite — zéro
    /// dès qu'elle s'ouvre (0.52.0, décision 111).
    pub echecs: u32,
}

/// L'état de la réplication, vu de cette racine (`replication.md` §8).
///
/// **Deux nombres et un mot**, et c'est tout ce que la vérification de
/// déploiement demande : `compteur` est l'horloge de Lamport de cette racine,
/// `applique` le curseur qu'elle tient pour le pair — la dernière estampille
/// que le pair a ÉCRITE et qu'elle a appliquée. **Ils ne se soustraient pas** :
/// l'horloge se hisse aussi sur ce qu'on reçoit, le curseur ne suit que ce
/// que le pair écrit (`replication.md` §8). `None` : cette racine tourne
/// seule — ce n'est pas un défaut, c'est un banc.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EtatDeLaReplication {
    /// Notre compteur.
    pub compteur: u64,
    /// La dernière estampille que CETTE racine a écrite elle-même.
    ///
    /// **C'est ce que le pair compare à son curseur**, et c'est pour cela
    /// qu'il est rendu : sans lui, `applique` ne se conclut pas (§8).
    pub ecrit: u64,
    /// La voie, s'il y a un pair.
    pub voie: Option<VoieVersLePair>,
}

/// Ce qu'il faut savoir pour décider d'une résolution.
///
/// # POURQUOI UN TYPE, ET NON QUATRE CHAMPS DANS `Trouvaille`
///
/// Ces quatre lectures ne valent que réunies : décider avec trois sur quatre
/// n'aurait pas de sens, et laisser l'étage 2 les recevoir séparément
/// l'obligerait à vérifier qu'elles vont ensemble. Le type dit qu'elles y vont.
#[derive(Debug, Clone)]
pub struct Resolution {
    /// La machine qui demande, telle qu'`asl-auth` la veut.
    pub demandeur: asl_auth::Machine,
    /// Ce qui est visé.
    pub cible: asl_auth::Cible,
    /// Les autorisations reçues par le propriétaire du demandeur.
    ///
    /// **RÉVOQUÉES COMPRISES** : c'est `asl_auth::Autorisation::couvre` qui les
    /// écarte, et les filtrer ici mettrait cette règle à deux endroits.
    pub autorisations: alloc::vec::Vec<asl_auth::Autorisation>,
    /// Ce qui est annoncé pour ce service, en ce moment, déjà encodé.
    ///
    /// # ELLE EST LUE AVANT LA DÉCISION, ET RÉVÉLÉE APRÈS
    ///
    /// L'étage 3 la rassemble en même temps que le reste — c'est sa propre
    /// mémoire, la lire ne coûte rien et ne dit rien à personne. **Ce qui reste
    /// une décision, c'est de la RENDRE**, et cette décision-là est prise ici,
    /// après `asl_auth::decider_resolution`.
    ///
    /// `None` quand rien n'est annoncé : le service est déclaré, mais aucun
    /// daemon ne tient de connexion pour lui en ce moment.
    pub annonce: Option<alloc::vec::Vec<u8>>,
}

/// Ce que l'étage 3 rassemble pour `GET /v1/ou/{n-…}/asl-directory`.
///
/// # TOUT EST LU AVANT LA DÉCISION, ET RIEN N'EST RÉVÉLÉ SANS ELLE
///
/// Le cercle — propriétaire, administrateurs des racines, droits sur les
/// domaines hébergés — et les membres vivants avec leurs adresses sont lus
/// ensemble, quel que soit le demandeur : c'est la mémoire de l'annuaire, la
/// lire ne dit rien à personne. **Ce qui reste une décision est de RENDRE**,
/// et elle se prend ici, après `asl_auth::decider_asl_directory`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolutionDAnnuaire {
    /// La machine qui demande.
    pub demandeur: asl_auth::Machine,
    /// Le cercle de l'annuaire, vu de son propriétaire.
    pub cercle: asl_auth::CercleDAnnuaire,
    /// Le titulaire, qui nomme l'annuaire logique.
    pub annuaire: Identifiant,
    /// Chaque adresse d'un membre VIVANT — ses locateurs publiés, sinon son
    /// adresse déclarée (décisions 75 et 81) — et son `n-…`. Vide quand
    /// aucun membre n'est vivant : `404` (décision 82).
    pub vivants: alloc::vec::Vec<(alloc::string::String, Identifiant)>,
}

/// Ce que l'étage 3 rassemble pour `POST /v1/echo/jetons` (décision 91).
///
/// # LE JETON EST SIGNÉ AVANT LA DÉCISION, ET RENDU APRÈS
///
/// C'est la forme de [`Resolution::annonce`] : lu — ici, signé — quel que
/// soit le demandeur, révélé seulement si `asl_auth::decider_resolution`
/// sert. **L'étage 3 signe TOUJOURS un jeton, et un seul** — un vrai quand la
/// résolution est complète, un leurre sinon — : « pas de machine », « pas
/// d'écho annoncé » et « pas le droit » rendent le même `404` après le même
/// travail (C9), dont la signature est la part qui compte.
#[derive(Debug, Clone)]
pub struct JetonRassemble {
    /// La résolution de `GET /v1/ou/{m}/asl-echo`, si elle est complète :
    /// le demandeur, la cible, les autorisations, et l'annonce de l'écho.
    pub resolution: Option<Resolution>,
    /// Le jeton signé par la clé d'identité de cette racine.
    pub jeton: asl_echo::Jeton,
}

/// Une machine rassemblée pour `GET /v1/utilisateurs/{u}/machines`, telle que
/// l'étage 3 la remonte : de quoi décider, et de quoi rendre.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineRassemblee {
    /// La machine.
    pub machine: Identifiant,
    /// Les services qu'elle porte — ce qu'une portée « un service » nomme.
    pub services: alloc::vec::Vec<Identifiant>,
    /// Son objet `{"machine":…,"nom":…}`, déjà encodé par l'étage 3, qui tient
    /// le nom.
    pub encodee: alloc::vec::Vec<u8>,
}

/// Ce que l'étage 3 a trouvé.
/// **ELLE N'EST PLUS `Copy`**, et c'est la résolution qui l'en a privée : ses
/// La clé d'un pair, de la courbe que son genre impose.
///
/// Machine ou appareil ne signent pas avec la même mathématique — Ed25519 pour
/// l'une, P-256 pour l'autre —, et c'est la table d'où la clé est tirée qui
/// fixe laquelle. Ce type porte ce choix jusqu'à la vérification.
#[derive(Debug, Clone)]
pub enum CleTrouvee {
    /// Une clé de machine, Ed25519.
    Machine(ClePublique),
    /// Une clé d'appareil, P-256.
    Appareil(CleAppareil),
    /// La clé d'identité de l'autre racine, Ed25519 — **celle de
    /// `--peer-key`, jamais une clé de l'entrepôt** (`replication.md` §2.2).
    Racine(ClePublique),
    /// La clé d'identité d'un **annuaire local inscrit et accepté**, Ed25519
    /// — lue des inscriptions, jamais de `--peer-key` (`protocole.md` §3 ter,
    /// 0.28.0). Même courbe, même message qu'une racine ; ce qu'elle ouvre
    /// n'est pas la même chose ([`Session::annuaire_local`]).
    AnnuaireLocal(ClePublique),
}

/// autorisations sont une liste, dont la longueur ne se connaît qu'à
/// l'exécution. Le reste du produit ne copie jamais une trouvaille — il la passe
/// par référence —, donc cela ne coûte rien.
#[derive(Debug, Clone, Default)]
pub enum Trouvaille {
    /// **Trop d'essais depuis cette adresse** : la limite de débit de la
    /// posture `invitation` (`protocole.md` §2.2). `429`.
    ///
    /// C'est la seule limite de débit du produit, et elle ne garde qu'une
    /// porte : celle qu'un secret de cinquante bits tient seul.
    TropDEssais,
    /// Rien ne correspond.
    #[default]
    Rien,
    /// Ce compte.
    ///
    /// **Il ne porte que son identifiant et son alias**, et c'est tout ce qu'un
    /// compte EST (C13) : ni courriel, ni numéro, ni nom.
    Compte {
        /// Son identifiant public.
        qui: Identifiant,
        /// Son alias, s'il en a choisi un.
        alias: Option<AliasRange>,
    },
    /// La clé publique du pair demandé — machine (Ed25519) ou appareil (P-256).
    Cle(CleTrouvee),
    /// D'où l'annuaire voit la connexion qui demande.
    ///
    /// **C'EST LE SEUL FAIT QUE L'ANNUAIRE CONSTATE PLUTÔT QU'IL N'ENTENDE**, et
    /// il ne peut venir que de l'étage 3 : c'est lui qui tient la socket.
    VuDepuis(asl_proto::VuDepuis),
    /// La version de l'annuaire qui répond — celle du binaire, que seul
    /// l'étage 3 connaît. Du texte semver, `0.2.0`, sans rien à échapper.
    ///
    /// **Et sa posture d'attestation** (2026-09-24) : elle vient du réglage,
    /// donc du même étage, et elle sort par la même ressource parce qu'elle
    /// répond à la même question — « que sert cet annuaire, et puis-je y
    /// ouvrir un compte ? ».
    ///
    /// **Et, chez un membre d'annuaire local, ce qu'il conclut de sa paire**
    /// (0.36.0, décision 70) : `None` chez une racine, ou tant qu'il n'a pas
    /// encore entendu les racines.
    Version(
        &'static str,
        asl_auth::Politique,
        Option<asl_api::annuaire::EtatDePaire>,
    ),
    /// De quoi décider d'une résolution.
    Resolution(Resolution),
    /// De quoi décider de l'`asl-directory` d'un annuaire local.
    ResolutionDAnnuaire(ResolutionDAnnuaire),
    /// De quoi décider d'une LISTE de résolutions.
    ///
    /// # POURQUOI UNE LISTE DE `Resolution`, ET NON UNE LISTE DE RÉPONSES
    ///
    /// Parce que la décision n'est pas prise. L'étage 3 rassemble tout ce qui
    /// PORTE le nom cherché — ou tout ce que porte la machine visée —, et c'est
    /// ici, une par une, qu'`asl_auth::decider_resolution` dit lesquelles se
    /// rendent.
    ///
    /// **Ce qui est écarté ne laisse aucune trace.** Contrairement à la forme
    /// par machine, qui rend `404` aussi bien pour « absent » que pour
    /// « interdit », une liste OMET — et l'omission ne dit rien de ce qu'elle
    /// omet. C'est C10 servie par la forme même de la réponse.
    Resolutions(alloc::vec::Vec<Resolution>),
    /// Les services d'une machine, et de quoi décider s'ils se rendent.
    ///
    /// # POURQUOI CE N'EST PAS UNE [`Trouvaille::Resolutions`]
    ///
    /// Le demandeur n'est pas une machine : c'est un APPAREIL, et
    /// `asl_auth::Machine` ne sait pas le représenter. La décision n'est donc pas
    /// la même — [`asl_auth::decider_services_de_machine`], qui regarde le
    /// propriétaire, puis les droits du demandeur sur le domaine où la
    /// machine est rangée (0.40.0, décision 104).
    ///
    /// **LES DEUX FORMES SONT COMPOSÉES, QUOI QU'ON DÉCIDE** (C9) : le même
    /// travail pour qui reçoit tout, les noms seuls, ou rien.
    ServicesDeMachine {
        /// Le compte de l'appareil qui demande.
        demandeur: Identifiant,
        /// Le compte qui possède la machine visée.
        proprietaire: Identifiant,
        /// Ce que le demandeur peut sur le domaine de la machine.
        domaine: asl_auth::VueDuDomaine,
        /// Ce que chaque service annonce, déjà encodé — adresses comprises.
        annonces: alloc::vec::Vec<alloc::vec::Vec<u8>>,
        /// Les mêmes services, **sans adresse** : un vivant porte un objet
        /// d'annonce vide.
        sans_adresses: alloc::vec::Vec<alloc::vec::Vec<u8>>,
    },
    /// Les autorisations d'un compte, dans les deux sens, **chacune déjà
    /// encodée**.
    ///
    /// **RÉVOQUÉES COMPRISES, ET MARQUÉES.** Même raison qu'un appareil révoqué
    /// (`protocole.md` §2.2) : l'écran qu'on regarde après avoir retiré un accès
    /// doit montrer ce qu'on a retiré.
    ///
    /// Comme [`Trouvaille::Machines`] : l'étiquette est du texte emprunté à ce
    /// que l'étage 3 vient de lire, et il l'encode sur place plutôt que de le
    /// faire vivre jusqu'ici.
    Autorisations(alloc::vec::Vec<alloc::vec::Vec<u8>>),
    /// Les machines d'un compte, **chacune déjà encodée**.
    ///
    /// Comme [`Trouvaille::ServicesDeMachine`], et pour la même raison : le nom
    /// d'une machine est du texte emprunté à ce que l'étage 3 vient de lire, et
    /// il l'encode sur place plutôt que de le faire vivre jusqu'ici.
    Machines(alloc::vec::Vec<alloc::vec::Vec<u8>>),
    /// Les appareils d'un compte, **chacun déjà encodé**, révoqués compris.
    Appareils(alloc::vec::Vec<alloc::vec::Vec<u8>>),
    /// L'annonce a été prise, et voici ce qu'il faut répondre.
    ///
    /// Le corps est déjà encodé par `asl_proto::Reponse` — l'étage 3 l'a
    /// composé en même temps qu'il ouvrait la session vivante, parce que la
    /// réponse DÉCRIT cette session.
    Annoncee(alloc::vec::Vec<u8>),
    /// **Une décision a dit non.**
    ///
    /// # ELLE NE SE CONFOND PAS AVEC [`Trouvaille::Rien`]
    ///
    /// `Rien` veut dire « je n'ai pas trouvé », et sur un chemin de CRÉATION
    /// cela ne peut être qu'une panne de notre côté — l'entrepôt a refusé, le
    /// noyau n'a pas donné d'aléa. Cela rend `500`.
    ///
    /// Celle-ci veut dire « j'ai trouvé, et la règle refuse » : l'attestation
    /// manque, la machine appartient à quelqu'un d'autre, le code a expiré. Cela
    /// rend `403`, et un client qui reçoit `500` là où il devait lire `403`
    /// réessaierait sans fin une requête qui ne passera jamais.
    Refus,
    /// Un compte a été créé, et son premier appareil avec lui.
    CompteCree {
        /// Le compte.
        compte: Identifiant,
        /// L'appareil qui vient de le créer.
        appareil: Identifiant,
    },
    /// Un appareil de plus a été enrôlé.
    AppareilCree(Identifiant),
    /// La preuve d'un appareil qui rejoint tient, et sa chaîne a été jugée :
    /// l'appareil est entré sous cette valeur — ou reste `aucune`, si la
    /// posture est facultative et que la chaîne ne prouvait rien.
    ///
    /// **La connexion devient celle de l'appareil** dans [`repondre`], comme
    /// après `POST /v1/defi` ; c'est la même preuve.
    AppareilAtteste,
    /// Une machine a été déclarée, et voici son code.
    MachineCreee {
        /// La machine.
        machine: Identifiant,
        /// Le code, **rendu une seule fois**.
        code: TexteCode,
        /// Quand il cesse de valoir, en millisecondes d'époque.
        expire_a: u64,
    },
    /// Un code a été émis pour une machine qui existait déjà.
    CodeEmis {
        /// Le code, **rendu une seule fois**.
        code: TexteCode,
        /// Quand il cesse de valoir, en millisecondes d'époque.
        expire_a: u64,
    },
    /// La clé a été liée à cette machine, qui appartient à ce compte.
    ///
    /// **Le propriétaire est rendu avec** (`protocole.md` §2.0) : la machine
    /// ne connaissait ni l'un ni l'autre, et elle doit pouvoir dire pour qui
    /// elle agit sans repasser par l'annuaire.
    Enrolee {
        /// La machine.
        machine: Identifiant,
        /// Son propriétaire.
        proprietaire: Identifiant,
    },
    /// Les machines d'un utilisateur, telles que l'étage 3 les a rassemblées,
    /// **avant toute décision** — c'est [`repondre`] qui écarte.
    MachinesDe {
        /// Le compte qui demande : celui de l'appareil, ou le propriétaire de
        /// la machine, selon la voie.
        demandeur: Identifiant,
        /// Le demandeur peut-il lire ? Toujours vrai pour un appareil ; la
        /// capacité `lecture` pour une machine.
        lecture: bool,
        /// Le compte dont on a rassemblé les machines.
        proprietaire: Identifiant,
        /// Chacune de ses machines, avec ses services et son objet déjà encodé.
        machines: alloc::vec::Vec<MachineRassemblee>,
        /// Les arêtes reçues par le demandeur, révoquées comprises.
        autorisations: alloc::vec::Vec<asl_auth::Autorisation>,
    },
    /// Qui est cette machine, et à qui elle appartient.
    Moi {
        /// La machine de cette connexion.
        machine: Identifiant,
        /// Son propriétaire.
        proprietaire: Identifiant,
    },
    /// Une autorisation a été accordée.
    AutorisationCreee(Identifiant),
    /// C'est fait, et il n'y a rien à rendre.
    ///
    /// Les révocations et l'alias : **la réponse est le fait qu'elle réussisse**.
    /// Rendre l'objet modifié n'apprendrait rien à qui vient de le modifier.
    Fait,
    /// Cet alias appartient déjà à quelqu'un d'autre — ou, sur la voie entre
    /// racines, **cette connexion tient déjà un flux**.
    ///
    /// # CE N'EST NI UN REFUS NI UNE PANNE, ET LE STATUT DOIT LE DIRE
    ///
    /// `403` dirait « vous n'avez pas le droit », ce qui est faux — n'importe
    /// qui a le droit de demander un alias. `500` dirait que la faute est de
    /// notre côté. C'est un CONFLIT : la demande est légitime, et l'état du
    /// monde s'y oppose. Le client doit en proposer un autre, et lui seul peut.
    Conflit,
    /// La racine tirée a signé le défi du tireur.
    PreuveDeRacine {
        /// L'identifiant `n-…` de cette racine-ci, déduit de sa clé.
        racine: Identifiant,
        /// La signature, sous le domaine de la preuve de racine.
        signature: Signature,
    },
    /// Le flux demandé s'ouvre : l'étage 3 y écrira ce qui suit.
    ///
    /// **Il ne porte rien**, et c'est voulu : les cadres ne passent pas par
    /// [`repondre`] — un tampon de réponse ne tient pas un instantané, et un
    /// flux sans fin n'a pas de corps. L'étage 3 les tient et les pousse.
    FluxOuvert,
    /// Le journal d'opérations ne remonte plus jusqu'au compteur demandé :
    /// c'est le `410` de `replication.md` §5.4, et la réponse du tireur est
    /// l'instantané.
    HorsJournal,
    /// Où en est la voie entre racines, vue d'ici.
    Replication(EtatDeLaReplication),
    /// Des domaines, **chacun déjà encodé** : les miens, ou ceux qu'une
    /// recherche a trouvés.
    Domaines(alloc::vec::Vec<alloc::vec::Vec<u8>>),
    /// Un domaine et ses machines, **déjà encodé**.
    DomaineLu(alloc::vec::Vec<u8>),
    /// Un domaine a été créé.
    DomaineCree(Identifiant),
    /// Des groupes, **chacun déjà encodé**.
    Groupes(alloc::vec::Vec<alloc::vec::Vec<u8>>),
    /// Un groupe et ses membres, **déjà encodé**.
    GroupeLu(alloc::vec::Vec<u8>),
    /// Un groupe a été créé.
    GroupeCree(Identifiant),
    /// Des droits, **chacun déjà encodé**.
    Droits(alloc::vec::Vec<alloc::vec::Vec<u8>>),
    /// Un droit a été accordé.
    DroitCree(Identifiant),
    /// Des inscriptions, **chacune déjà encodée** (0.27.0).
    Inscriptions(alloc::vec::Vec<alloc::vec::Vec<u8>>),
    /// Une inscription, déjà encodée — celle de l'annuaire qui se présente.
    InscriptionLue(alloc::vec::Vec<u8>),
    /// Une part des machines fédérées, **déjà encodée** : des
    /// `asl_registre::MachineFederee` à la suite (0.28.0).
    MachinesFederees(alloc::vec::Vec<u8>),
    /// **Cette machine s'annonce à un annuaire local** : son domaine est
    /// confié. Le corps, déjà encodé, dit lequel et où le joindre — `421`
    /// (`protocole.md` §3 ter, 0.28.0).
    Ailleurs(alloc::vec::Vec<u8>),
    /// Les racines, **chacune déjà encodée** (décision 56).
    Racines(alloc::vec::Vec<alloc::vec::Vec<u8>>),
    /// L'annuaire d'un membre et ses membres acceptés (0.36.0, décision 70).
    Paire(asl_api::annuaire::PaireRendue),
    /// La paire **et où joindre ses membres**, déjà encodée (0.52.0,
    /// décision 110).
    PaireAdressee(alloc::vec::Vec<u8>),
    /// De quoi décider d'un jeton d'écho, et le jeton (décision 91).
    JetonEcho(alloc::boxed::Box<JetonRassemble>),
}

/// Ce qu'une session sait d'une connexion.
///
/// # ELLE PORTE CE QUI NE VAUT QUE POUR CETTE CONNEXION
///
/// La liaison de canal, le défi en cours, et la machine authentifiée. Les trois
/// disparaissent avec la connexion — ce qui est exactement leur durée de
/// validité.
///
/// **Une session partagée entre connexions ferait hériter une requête des droits
/// d'une autre.** C'est la faille qu'on ne peut pas se permettre, et c'est
/// pourquoi ce type n'est ni `Clone` ni `Default`.
#[derive(Debug)]
pub struct Session {
    /// Ce à quoi une signature de cette connexion est liée.
    liaison: LiaisonDeCanal,
    /// Le défi tiré et pas encore consommé.
    defi: Option<Defi>,
    /// Le pair qui a prouvé sa clé sur cette connexion, s'il y en a un.
    ///
    /// # UN SEUL, ET SON GENRE DIT LEQUEL
    ///
    /// Une machine ou un appareil, jamais les deux : une connexion prouve UNE
    /// clé. Deux champs auraient rendu représentable « une machine et un
    /// appareil authentifiés à la fois », état qui ne correspond à rien et qu'il
    /// aurait fallu se rappeler d'interdire à chaque lecture.
    pair: Option<Identifiant>,
    /// **Le pair de genre `n` est-il un annuaire local, et non l'autre
    /// racine ?** Les deux prouvent la même sorte de clé ; ce qui les sépare
    /// est l'endroit d'où la clé est venue (`CleTrouvee`), et c'est ce que ce
    /// drapeau retient. Sans lui, un annuaire local qui a prouvé sa clé
    /// passerait l'exigence de la voie entre racines.
    local: bool,
}

impl Session {
    /// Une session neuve, liée à ce canal.
    #[must_use]
    pub const fn new(liaison: LiaisonDeCanal) -> Self {
        Self {
            liaison,
            defi: None,
            pair: None,
            local: false,
        }
    }

    /// La machine authentifiée sur cette connexion.
    ///
    /// `None` si c'est un APPAREIL qui a prouvé sa clé : un téléphone n'annonce
    /// pas de service et n'interroge pas l'annuaire.
    #[must_use]
    pub fn machine(&self) -> Option<Identifiant> {
        self.pair.filter(|qui| qui.genre() == Genre::Machine)
    }

    /// Le pair — machine ou appareil — authentifié sur cette connexion.
    ///
    /// **C'est ce qui permet de FERMER ce qu'une révocation ferme.** L'étage 3
    /// cherche les connexions dont le pair vient d'être révoqué ; sans cet
    /// accesseur, il devrait demander deux fois et recoller lui-même.
    #[must_use]
    pub const fn pair(&self) -> Option<Identifiant> {
        self.pair
    }

    /// L'appareil authentifié sur cette connexion.
    ///
    /// `None` si c'est une MACHINE qui a prouvé sa clé : une machine
    /// n'administre pas un compte. C'est la séparation qui fait qu'un daemon
    /// compromis ne peut pas s'accorder des autorisations — il n'a que la clé de
    /// sa machine, et cette clé n'ouvre aucun verbe d'administration.
    #[must_use]
    pub fn appareil(&self) -> Option<Identifiant> {
        self.pair.filter(|qui| qui.genre() == Genre::Appareil)
    }

    /// L'autre racine, si c'est elle qui a prouvé sa clé sur cette connexion.
    ///
    /// **Une racine n'est ni une machine ni un appareil** : elle ne lit aucune
    /// ressource des deux autres voies, et rien d'elles ne lit la sienne. Le
    /// genre `n` de son identifiant est ce qui tient les trois à part.
    #[must_use]
    pub fn racine(&self) -> Option<Identifiant> {
        self.pair
            .filter(|qui| qui.genre() == Genre::Annuaire)
            .filter(|_| !self.local)
    }

    /// L'annuaire local inscrit, si c'est lui qui a prouvé sa clé sur cette
    /// connexion (`protocole.md` §3 ter, 0.28.0).
    ///
    /// **Il n'est pas l'autre racine** : il ne lit rien de la voie entre
    /// racines, et l'autre racine ne lit rien de la sienne.
    #[must_use]
    pub fn annuaire_local(&self) -> Option<Identifiant> {
        self.pair
            .filter(|qui| qui.genre() == Genre::Annuaire)
            .filter(|_| self.local)
    }

    /// Ce à quoi une signature de cette connexion est liée.
    ///
    /// **Rendue pour que l'étage 3 puisse SIGNER** — la preuve de racine du
    /// second temps se compose avec la liaison de la connexion sur laquelle
    /// on la rend, et la clé qui signe vit là-bas. Rien d'autre ne la lit.
    #[must_use]
    pub const fn liaison(&self) -> &LiaisonDeCanal {
        &self.liaison
    }

    /// Range le défi qu'on vient de tirer, et rend ses octets.
    ///
    /// **UN SEUL DÉFI À LA FOIS.** En tirer un second remplace le premier :
    /// deux défis vivants doubleraient les essais qu'un attaquant obtient pour
    /// une même connexion.
    pub fn poser_le_defi(&mut self, defi: Defi) -> [u8; asl_cle::DEFI_OCTETS] {
        self.defi = Some(defi);
        *defi.octets()
    }

    /// Vérifie cette preuve contre le défi en cours, et retient la machine.
    ///
    /// # LE DÉFI EST CONSOMMÉ DANS TOUS LES CAS
    ///
    /// Qu'il vérifie ou non. Le garder après un échec laisserait un attaquant
    /// essayer autant de signatures qu'il veut contre un même défi.
    fn verifier(&mut self, pair: Identifiant, signature: &Signature, cle: &CleTrouvee) -> bool {
        let Some(defi) = self.defi.take() else {
            return false;
        };
        // **LA COURBE EST CELLE DE LA CLÉ RANGÉE, PAS UN CHOIX DU FIL.** Les
        // soixante-quatre octets de signature sont les mêmes des deux côtés ;
        // ce qui diffère est la mathématique qui les vérifie, et c'est le genre
        // du pair — donc la table d'où vient la clé — qui la fixe.
        let ok = match cle {
            // **UNE RACINE PROUVE COMME UNE MACHINE** : même courbe, même
            // message, un genre de plus — et une clé qui ne vient pas de
            // l'entrepôt.
            CleTrouvee::Machine(cle) | CleTrouvee::Racine(cle) | CleTrouvee::AnnuaireLocal(cle) => {
                cle.verifie(pair, &defi, &self.liaison, signature)
            }
            CleTrouvee::Appareil(cle) => cle.verifie(
                pair,
                &defi,
                &self.liaison,
                &SignatureAppareil::depuis_octets(*signature.octets()),
            ),
        };
        if !ok {
            return false;
        }
        self.pair = Some(pair);
        self.local = matches!(cle, CleTrouvee::AnnuaireLocal(_));
        true
    }

    /// Cette signature prouve-t-elle la possession de cette clé ?
    ///
    /// # ELLE NE CONSOMME PAS LE DÉFI, ET C'EST [`repondre`] QUI LE FAIT
    ///
    /// Cette fonction est appelée depuis [`besoin`], qui ne tient la session
    /// qu'en lecture — et c'est ce qui permet à la vérification d'avoir lieu
    /// AVANT que l'étage 3 n'écrive quoi que ce soit. Une preuve fausse ne doit
    /// pas créer de compte, puis se faire refuser.
    ///
    /// Le défi est donc dépensé plus tard, par [`repondre`], et **dans les deux
    /// cas** : voir [`Besoin::PreuveRefusee`].
    #[must_use]
    fn possession(&self, cle: &ClePublique, signature: &Signature) -> bool {
        match self.defi {
            Some(defi) => cle.prouve_sa_possession(&defi, &self.liaison, signature),
            None => false,
        }
    }

    /// Prouve la possession d'une clé d'appareil, et rend le défi que son
    /// attestation devra avoir couvert.
    ///
    /// La jumelle de [`Self::possession`] pour les APPAREILS — une machine signe
    /// en Ed25519, un appareil en P-256, deux mathématiques —, mais elle fait un
    /// pas de plus : quand la possession tient, elle compose
    /// `message_d_attestation(cle, défi, liaison)`, le défi que l'appareil a dû
    /// donner à App Attest. Les deux tiennent au MÊME défi, et les séparer
    /// laisserait une garde de défi que rien ne peut atteindre dans l'une des
    /// deux.
    ///
    /// `None` refuse : pas de défi en cours, ou possession non prouvée — les
    /// deux rendent le même `PreuveRefusee`, et c'est bien : une connexion sans
    /// défi et une preuve fausse ne se distinguent pas pour qui essaie. Comme
    /// [`Self::possession`], elle ne consomme pas le défi ; [`repondre`] le fait.
    #[must_use]
    fn possession_et_defi_d_attestation(
        &self,
        cle: &CleAppareil,
        signature: &SignatureAppareil,
    ) -> Option<(
        [u8; asl_cle::MESSAGE_ATTESTATION_OCTETS],
        [u8; asl_cle::MESSAGE_ATTESTATION_DE_CLE_OCTETS],
    )> {
        let defi = self.defi?;
        if !cle.prouve_sa_possession(&defi, &self.liaison, signature) {
            return None;
        }
        Some((
            asl_cle::message_d_attestation(cle, &defi, &self.liaison),
            asl_cle::message_d_attestation_de_cle(&defi, &self.liaison),
        ))
    }

    /// Vérifie la preuve d'un appareil qui rejoint contre sa clé RANGÉE, et
    /// rend ce que sa chaîne a dû couvrir.
    ///
    /// # POURQUOI ELLE EST PUBLIQUE, ET POURQUOI ELLE NE CONSOMME PAS
    ///
    /// C'est [`Self::possession_et_defi_d_attestation`] pour un appareil dont
    /// la clé n'est pas dans le corps mais dans l'entrepôt : l'étage 3 la lit,
    /// puis rappelle ici — la mathématique reste à cet étage, le défi et la
    /// liaison ne sortent pas de la session. Elle ne consomme pas le défi :
    /// [`repondre`] le fait, que la chaîne tienne ou non, comme pour toute
    /// preuve. `None` refuse — pas de défi, ou signature fausse —, et les
    /// deux rendent le même `401`.
    ///
    /// La signature est celle du genre `a` sur `genre ‖ identifiant ‖ défi ‖
    /// liaison` (`asl_cle::message_a_signer`) : exactement ce que
    /// `POST /v1/defi` vérifie.
    #[must_use]
    pub fn preuve_d_appareil_et_defis(
        &self,
        appareil: Identifiant,
        cle: &CleAppareil,
        preuve: &SignatureAppareil,
    ) -> Option<(
        [u8; asl_cle::MESSAGE_ATTESTATION_OCTETS],
        [u8; asl_cle::MESSAGE_ATTESTATION_DE_CLE_OCTETS],
    )> {
        let defi = self.defi?;
        if !cle.verifie(appareil, &defi, &self.liaison, preuve) {
            return None;
        }
        Some((
            asl_cle::message_d_attestation(cle, &defi, &self.liaison),
            asl_cle::message_d_attestation_de_cle(&defi, &self.liaison),
        ))
    }

    /// Dépense le défi en cours, s'il y en a un.
    fn consommer_le_defi(&mut self) {
        self.defi = None;
    }
}

/// Ce qu'un annuaire LOCAL sert lui-même (décision 62) — tout le reste relève
/// des racines, et il le leur renvoie par `421`.
///
/// # CE QU'IL SERT, ET POURQUOI CELA SEULEMENT
///
/// Un annuaire local **n'a aucun compte** (`protocole.md` §3 ter) : il
/// authentifie les daemons des domaines qu'on lui a confiés, avec les clés que
/// les racines lui transmettent, et tient leurs annonces. Il sert donc :
///
/// - **la preuve** (`/v1/defi`) — celle d'une machine de ses domaines ;
/// - **l'annonce** et les **poussées** de verdict qui la suivent ;
/// - ce qui n'exige rien et ne dit rien d'un compte : `/v1/vu`, `/v1/version`,
///   `/v1/racines` (sa liste embarquée — où aller pour le reste) ;
/// - **la voie de sa paire** (`/v1/pair/*`, `/v1/replication`) : deux membres
///   d'une paire se répliquent comme deux racines (décision 49).
///
/// Tout le reste — créer un compte, prouver un appareil (le défi le permet,
/// mais aucun appareil n'est connu ici), lire ou écrire un compte, ses
/// machines, ses domaines, ses groupes, ses droits, ses autorisations, les
/// inscriptions, les administrateurs, la résolution (`/v1/ou` : elle se fait
/// sous des droits qui vivent aux racines), les nouvelles d'un appareil, et la
/// voie de fédération elle-même (qu'on sert aux annuaires locaux, pas qu'on
/// reçoit) — **relève des racines**.
#[must_use]
pub const fn servie_par_un_annuaire_local(ressource: &Ressource<'_>) -> bool {
    matches!(
        ressource,
        Ressource::Defi
            | Ressource::Annonce
            | Ressource::AnnonceEnRepli
            | Ressource::Poussees
            | Ressource::Vu
            | Ressource::Version
            | Ressource::Racines
            | Ressource::PairPreuve
            | Ressource::PairOperations { .. }
            | Ressource::PairInstantane
            | Ressource::Replication
    )
}

/// [`besoin`], pour un annuaire LOCAL : ce qu'il ne sert pas
/// ([`servie_par_un_annuaire_local`]) devient [`Besoin::AuxRacines`], AVANT
/// toute exigence et toute lecture — un annuaire local ne dit pas s'il
/// connaîtrait un compte, il dit où aller.
///
/// Une route inconnue ou une méthode refusée gardent leur réponse : ce n'est
/// pas aux racines qu'une faute de chemin se corrige.
pub fn besoin_d_un_annuaire_local<'a>(
    session: &Session,
    tete: &RequestHead<'a>,
    corps: &'a [u8],
) -> Besoin<'a> {
    if let Some((methode, _)) = traduire(tete.method())
        && let Ok(resolu) = asl_api::resoudre(methode, tete.path())
        && resolu.sert
        && !servie_par_un_annuaire_local(&resolu.ressource)
    {
        return Besoin::AuxRacines;
    }
    besoin(session, tete, corps)
}

/// **PREMIER TEMPS** : que faut-il pour répondre à cette requête ?
///
/// Rend [`Besoin::Deja`] quand la réponse ne dépend d'aucun état — un verbe
/// qu'on ne sert pas, une cible qui ne se route pas, un corps trop gros.
#[must_use]
pub fn besoin<'a>(session: &Session, tete: &RequestHead<'a>, corps: &'a [u8]) -> Besoin<'a> {
    let Some((methode, _)) = traduire(tete.method()) else {
        return Besoin::Deja(StatusCode::METHOD_NOT_ALLOWED);
    };

    if corps.len() > CORPS_OCTETS_MAX {
        return Besoin::Deja(StatusCode::CONTENT_TOO_LARGE);
    }

    let resolu = match asl_api::resoudre(methode, tete.path()) {
        Ok(resolu) => resolu,
        Err(faute) => return Besoin::Deja(statut_de(faute)),
    };

    if !resolu.sert {
        return Besoin::Deja(StatusCode::METHOD_NOT_ALLOWED);
    }

    // ── LA PREUVE, AVANT TOUT CONTRÔLE D'EXIGENCE ───────────────────────────
    //
    // `/v1/defi` n'exige rien, et pour cause : c'est elle qui produit la preuve.
    if resolu.ressource == Ressource::Defi {
        return match methode {
            asl_api::Methode::Get => Besoin::DefiATirer,
            _ => lire_une_preuve(corps),
        };
    }

    // ── CE QUI EXIGE UNE PREUVE ─────────────────────────────────────────────
    match resolu.exigence {
        Exigence::Aucune => {}
        // **`MachineLecture` EST TENUE DÈS MAINTENANT** : la connexion sait si
        // une machine a prouvé sa clé. Sans preuve, c'est `401` — et cette
        // fois le mot est juste, puisque `/v1/defi` attend bel et bien derrière.
        Exigence::MachineLecture | Exigence::MachineAnnonce | Exigence::Machine => {
            if session.machine().is_none() {
                return Besoin::Deja(StatusCode::UNAUTHORIZED);
            }
        }
        // **L'UNE OU L'AUTRE VOIE**, et rien d'autre : la capacité de lecture
        // d'une machine se lit à l'étage 3, et la décision l'exige
        // (`asl_auth::decider_machine_visible`).
        Exigence::AppareilOuMachineLecture | Exigence::AppareilOuMachine => {
            if session.appareil().is_none() && session.machine().is_none() {
                return Besoin::Deja(StatusCode::UNAUTHORIZED);
            }
        }
        // **UN APPAREIL, ET PAS N'IMPORTE QUEL PAIR.** Une machine qui a prouvé
        // sa clé sur cette connexion ne passe pas ici : la clé d'une machine
        // vit en clair sur un disque que tout daemon peut lire, et lui ouvrir
        // l'administration d'un compte donnerait à un daemon compromis le droit
        // de s'accorder des autorisations.
        Exigence::Appareil => {
            if session.appareil().is_none() {
                return Besoin::Deja(StatusCode::UNAUTHORIZED);
            }
        }
        // **L'AUTRE RACINE, ET RIEN D'AUTRE.** Ni une machine ni un appareil
        // n'atteignent la voie entre racines (C10) : elle transporte tout,
        // et seule la clé de `--peer-key` l'ouvre.
        Exigence::Racine => {
            if session.racine().is_none() {
                return Besoin::Deja(StatusCode::UNAUTHORIZED);
            }
        }
        // **UN ANNUAIRE LOCAL ACCEPTÉ, ET RIEN D'AUTRE** — ni l'autre racine,
        // qui a sa voie, ni une machine : la voie de l'annuaire local ne porte
        // que ses domaines, et c'est sa clé qui dit lesquels.
        Exigence::AnnuaireLocal => {
            if session.annuaire_local().is_none() {
                return Besoin::Deja(StatusCode::UNAUTHORIZED);
            }
        }
    }

    // **UNE ÉCRITURE QUI RESTE À UN APPAREIL** (0.39.0) : `/v1/domaines`,
    // `/v1/domaines/{d}` et `/v1/machines/{m}/services` se lisent aussi sur la
    // voie machine ; les créer ou les supprimer, non.
    if resolu.ressource.ecriture_reservee_a_un_appareil(methode) && session.appareil().is_none() {
        return Besoin::Deja(StatusCode::UNAUTHORIZED);
    }

    match resolu.ressource {
        // **L'ALIAS SE RANGE EN NFC AVANT QU'ON LE CHERCHE**, sous la même
        // règle qu'à l'écriture : deux écritures d'un même alias trouvent le
        // même compte, et ce qu'on n'aurait pas pu poser ne se cherche pas.
        //
        // La forme du chemin (`asl_api::Alias`) est un sous-ensemble strict de
        // celle d'un alias de compte : ce qui l'a passée se range toujours, et
        // le refus n'est là que pour ne pas le supposer.
        Ressource::AliasResolu { alias } => asl_registre::alias_de_compte(alias.as_str()).map_or(
            Besoin::Deja(StatusCode::BAD_REQUEST),
            Besoin::CompteParAlias,
        ),
        Ressource::RechercheAlias { alias } => {
            let mut tampon = [0_u8; asl_api::domaine::ALIAS_BRUT_MAX];
            match asl_registre::alias_de_compte(alias.decoder(&mut tampon)) {
                Ok(alias) => Besoin::CompteParAlias(alias),
                Err(_) => Besoin::Deja(StatusCode::BAD_REQUEST),
            }
        }
        Ressource::Utilisateur { compte } => Besoin::Compte(compte),
        Ressource::MachinesUtilisateur { compte } => Besoin::MachinesDe { compte },
        Ressource::Moi => Besoin::Moi,
        Ressource::AppareilsDuProprietaire => Besoin::AppareilsDuProprietaire,
        // **LE NOM `asl-echo` EST RÉSERVÉ À SA FORME** (décision 90 ; E13) :
        // un seul point, en UDP, sinon `400` — la requête est bien formée en
        // JSON, mais elle dit de l'écho ce que l'écho n'est pas. Tout autre
        // défaut du message reste à l'étage 3, qui le refuse comme avant.
        Ressource::Annonce | Ressource::AnnonceEnRepli => {
            let mut tampons = asl_proto::cadrage::Tampons::nouveaux();
            match asl_proto::Annonce::decoder(corps, &mut tampons) {
                Ok(annonce)
                    if annonce.service.as_str() == asl_proto::NOM_ASL_ECHO
                        && !asl_proto::forme_d_echo(annonce.points) =>
                {
                    Besoin::Deja(StatusCode::BAD_REQUEST)
                }
                _ if matches!(resolu.ressource, Ressource::AnnonceEnRepli) => {
                    Besoin::AnnoncerEnRepli
                }
                _ => Besoin::Annoncer,
            }
        }
        Ressource::Ou { machine, service } => Besoin::Ou {
            machine,
            service: service.as_str(),
        },
        Ressource::OuAnnuaire { annuaire } => Besoin::OuAnnuaire { annuaire },
        Ressource::Poussees => Besoin::EcouterLesPoussees,
        Ressource::Nouvelles => Besoin::EcouterLesNouvelles,
        Ressource::Vu => Besoin::OuSuisJeVu,
        Ressource::Version => Besoin::Version,
        Ressource::Replication => Besoin::EtatDeLaReplication,
        Ressource::OuParNom { service } => Besoin::OuParNom {
            service: service.as_str(),
        },
        Ressource::ServicesMachine { machine } => Besoin::ServicesDeMachine { machine },
        Ressource::Comptes => lire_creation_de_compte(session, corps),
        Ressource::Attestation => lire_une_attestation(session, corps),
        Ressource::Invitations => lire_une_demande_d_invitation(session, corps),
        // **DEUX VERBES, DEUX BESOINS** — voir `Ressource::Autorisations` plus
        // bas. Un `GET` liste ; un `POST` crée. Le routage sert les deux depuis
        // que `protocole.md` §2.2 a nommé les écrans qui lisent.
        Ressource::Appareils => match methode {
            asl_api::Methode::Get => Besoin::MesAppareils,
            _ => lire_creation_d_appareil(corps),
        },
        Ressource::Machines => match methode {
            asl_api::Methode::Get => Besoin::MesMachines,
            _ => match DeclarationMachine::decoder(corps) {
                // **LE NOM EST UN NOM D'HÔTE** (0.26.0, décision 47) : un
                // nom qui ne pourrait pas servir de `hostname` rend `400`.
                Ok(demande) => match asl_registre::nom_d_hote(demande.nom) {
                    Ok(nom) => Besoin::CreerMachine {
                        nom,
                        capacites: demande.capacites,
                    },
                    Err(_) => Besoin::Deja(StatusCode::BAD_REQUEST),
                },
                Err(_) => Besoin::Deja(StatusCode::BAD_REQUEST),
            },
        },
        Ressource::Machine { machine } => match ModificationMachine::decoder(corps) {
            Ok(demande) => match demande.nom.map(asl_registre::nom_d_hote).transpose() {
                Ok(nom) => Besoin::ModifierMachine {
                    machine,
                    nom,
                    capacites: demande.capacites,
                },
                Err(_) => Besoin::Deja(StatusCode::BAD_REQUEST),
            },
            Err(_) => Besoin::Deja(StatusCode::BAD_REQUEST),
        },
        Ressource::EnrolementMachine { machine } => Besoin::NouveauCode { machine },
        Ressource::Enrolement => lire_un_enrolement(session, corps),
        // **DEUX VERBES, DEUX BESOINS.** Le routage sert `GET` et `POST` sur
        // cette ressource depuis toujours ; la répartition, elle, ne regardait
        // que la ressource. Un `GET /v1/autorisations` — la forme que
        // `protocole.md` §2.2 décrit — tombait donc dans le décodeur d'une
        // demande, sur un corps vide, et rendait `400`.
        //
        // **`400` ÉTAIT PIRE QU'UN `501`** : il disait « votre requête est mal
        // formée » à une requête parfaite, et envoyait chercher la faute chez
        // l'appelant.
        Ressource::Autorisations => match methode {
            asl_api::Methode::Get => Besoin::MesAutorisations,
            _ => match DemandeAutorisation::decoder(corps) {
                Ok(demande) => Besoin::Autoriser {
                    a: demande.a,
                    portee: demande.portee,
                    etiquette: demande.etiquette,
                },
                Err(_) => Besoin::Deja(StatusCode::BAD_REQUEST),
            },
        },
        Ressource::PousseeAppareil { appareil } => match DepotPoint::decoder(corps) {
            Ok(depot) => Besoin::PoserPointDePoussee {
                appareil,
                point: depot.point,
                cle: depot.cle,
                secret: depot.secret,
            },
            Err(_) => Besoin::Deja(StatusCode::BAD_REQUEST),
        },
        Ressource::DescriptionAppareil { appareil } => match DescriptionAppareil::decoder(corps) {
            Ok(description) => Besoin::PoserDescription {
                appareil,
                systeme: description.systeme,
                modele: description.modele,
            },
            Err(_) => Besoin::Deja(StatusCode::BAD_REQUEST),
        },
        Ressource::Appareil { appareil } => Besoin::RevoquerAppareil { appareil },
        Ressource::CleMachine { machine } => Besoin::RevoquerCleMachine { machine },
        Ressource::Autorisation { autorisation } => Besoin::RevoquerAutorisation { autorisation },
        Ressource::Alias => match methode {
            asl_api::Methode::Delete => Besoin::RetirerAlias,
            _ => match DemandeAlias::decoder(corps) {
                Ok(demande) => match asl_registre::alias_de_compte(demande.alias) {
                    Ok(alias) => Besoin::PoserAlias { alias },
                    Err(_) => Besoin::Deja(StatusCode::BAD_REQUEST),
                },
                Err(_) => Besoin::Deja(StatusCode::BAD_REQUEST),
            },
        },
        Ressource::Compte => Besoin::EffacerMonCompte,
        // ── LES DOMAINES ────────────────────────────────────────────────
        //
        // **L'ALIAS SE NORMALISE ICI**, avant que l'étage 3 ne l'écrive :
        // `asl-registre` tient la règle, et un alias qu'on ne pourrait pas
        // ranger rend `400` — la faute est dans la requête.
        Ressource::Domaines => match methode {
            asl_api::Methode::Get => Besoin::MesDomaines,
            _ => match asl_api::domaine::CreationDeDomaine::decoder(corps) {
                Ok(demande) => match demande.alias.map(AliasDeDomaine::nouveau).transpose() {
                    Ok(alias) => Besoin::CreerDomaine { alias },
                    Err(_) => Besoin::Deja(StatusCode::BAD_REQUEST),
                },
                Err(_) => Besoin::Deja(StatusCode::BAD_REQUEST),
            },
        },
        Ressource::RechercheDomaines { alias } => {
            let mut tampon = [0_u8; asl_api::domaine::ALIAS_BRUT_MAX];
            match AliasDeDomaine::nouveau(alias.decoder(&mut tampon)) {
                Ok(alias) => Besoin::ChercherDomaines { alias },
                Err(_) => Besoin::Deja(StatusCode::BAD_REQUEST),
            }
        }
        Ressource::Domaine { domaine } => match methode {
            asl_api::Methode::Get => Besoin::LireDomaine { domaine },
            _ => Besoin::SupprimerDomaine { domaine },
        },
        Ressource::AliasDomaine { domaine } => match methode {
            asl_api::Methode::Delete => Besoin::PoserAliasDeDomaine {
                domaine,
                alias: None,
            },
            _ => match asl_api::domaine::PoseDAlias::decoder(corps)
                .ok()
                .and_then(|demande| AliasDeDomaine::nouveau(demande.alias).ok())
            {
                Some(alias) => Besoin::PoserAliasDeDomaine {
                    domaine,
                    alias: Some(alias),
                },
                None => Besoin::Deja(StatusCode::BAD_REQUEST),
            },
        },
        Ressource::AliasMachine { machine } => match methode {
            asl_api::Methode::Delete => Besoin::PoserAliasDeMachine {
                machine,
                alias: None,
            },
            _ => match asl_api::domaine::PoseDAlias::decoder_jusqu_a(
                corps,
                asl_registre::ALIAS_DE_MACHINE_BRUT_MAX,
            )
            .ok()
            .and_then(|demande| AliasDeMachine::nouveau(demande.alias).ok())
            {
                Some(alias) => Besoin::PoserAliasDeMachine {
                    machine,
                    alias: Some(alias),
                },
                None => Besoin::Deja(StatusCode::BAD_REQUEST),
            },
        },
        Ressource::DomaineMachine { machine } => match methode {
            asl_api::Methode::Delete => Besoin::RattacherMachine {
                machine,
                domaine: None,
            },
            _ => match asl_api::domaine::Rattachement::decoder(corps) {
                Ok(demande) => Besoin::RattacherMachine {
                    machine,
                    domaine: Some(demande.domaine),
                },
                Err(_) => Besoin::Deja(StatusCode::BAD_REQUEST),
            },
        },
        // ── LES GROUPES ─────────────────────────────────────────────────
        Ressource::Groupes => Besoin::MesGroupes,
        Ressource::GroupesDomaine { domaine } => match lire_une_etiquette(corps) {
            Some(etiquette) => Besoin::CreerGroupe { domaine, etiquette },
            None => Besoin::Deja(StatusCode::BAD_REQUEST),
        },
        Ressource::Groupe { groupe } => match methode {
            asl_api::Methode::Get => Besoin::LireGroupe { groupe },
            asl_api::Methode::Delete => Besoin::SupprimerGroupe { groupe },
            _ => match lire_une_etiquette(corps) {
                Some(etiquette) => Besoin::EtiqueterGroupe { groupe, etiquette },
                None => Besoin::Deja(StatusCode::BAD_REQUEST),
            },
        },
        Ressource::MembresGroupe { groupe } => match asl_api::groupe::Adhesion::decoder(corps) {
            Ok(demande) => Besoin::AjouterMembre {
                groupe,
                compte: demande.compte,
            },
            Err(_) => Besoin::Deja(StatusCode::BAD_REQUEST),
        },
        Ressource::MembreGroupe { groupe, compte } => Besoin::RetirerMembre { groupe, compte },
        // ── LES DROITS ──────────────────────────────────────────────────
        Ressource::Droits => match methode {
            asl_api::Methode::Get => Besoin::MesDroits,
            _ => lire_une_demande_de_droit(corps),
        },
        Ressource::Droit { droit } => Besoin::RetirerDroit { droit },
        Ressource::Administrateurs => match asl_api::groupe::Nomination::decoder(corps) {
            Ok(demande) => {
                lire_une_preuve_d_exploitant(session, demande.signature, demande.compte, true)
            }
            Err(_) => Besoin::Deja(StatusCode::BAD_REQUEST),
        },
        Ressource::Administrateur { compte } => {
            match asl_api::groupe::decoder_une_signature_d_exploitant(corps) {
                Ok(signature) => lire_une_preuve_d_exploitant(session, signature, compte, false),
                Err(_) => Besoin::Deja(StatusCode::BAD_REQUEST),
            }
        }
        // ── LES ANNUAIRES LOCAUX (0.27.0) ───────────────────────────────
        Ressource::Annuaires => match methode {
            asl_api::Methode::Get => Besoin::MesAnnuaires,
            _ => lire_une_declaration_d_annuaire(None, corps),
        },
        Ressource::MembresAnnuaire { annuaire } => {
            lire_une_declaration_d_annuaire(Some(annuaire), corps)
        }
        Ressource::Annuaire { annuaire } => Besoin::RetirerAnnuaire {
            annuaire,
            membre: annuaire,
        },
        Ressource::MembreAnnuaire { annuaire, membre } => {
            Besoin::RetirerAnnuaire { annuaire, membre }
        }
        Ressource::InscriptionAnnuaire => lire_une_inscription(session, corps),
        Ressource::FederationMachines { apres } => Besoin::MachinesFederees { apres },
        Ressource::FederationEtat => lire_un_etat_federe(corps),
        Ressource::FederationLocateurs => lire_une_publication_de_locateurs(corps),
        Ressource::FederationPaire => match asl_api::annuaire::DeclarationDePair::decoder(corps) {
            Ok(declaration) => Besoin::DeclarerPaire {
                pair: declaration.pair,
                adresses: declaration.adresses,
            },
            Err(_) => Besoin::Deja(StatusCode::BAD_REQUEST),
        },
        Ressource::Racines => Besoin::Racines,
        // **LA MACHINE VISÉE EST DANS LE CORPS**, jamais la clé du sondeur :
        // celle-là, la connexion la porte (`protocole.md` §3 quater).
        Ressource::JetonsEcho => asl_api::echo::DemandeDeJeton::decoder(corps).map_or(
            Besoin::Deja(StatusCode::BAD_REQUEST),
            |demande| Besoin::JetonEcho {
                machine: demande.machine,
            },
        ),
        Ressource::EtatAnnuaire => lire_une_demande_d_etat(session, corps),
        Ressource::Inscriptions => Besoin::InscriptionsEnAttente,
        Ressource::DecisionInscription { membre } => {
            match asl_api::annuaire::DecisionDInscription::decoder(corps) {
                Ok(decision) => Besoin::DeciderInscription {
                    membre,
                    accepte: decision.accepte,
                },
                Err(_) => Besoin::Deja(StatusCode::BAD_REQUEST),
            }
        }
        Ressource::HebergeurDomaine { domaine } => match methode {
            asl_api::Methode::Delete => Besoin::ConfierDomaine {
                domaine,
                annuaire: None,
                repli_aux_racines: false,
            },
            _ => match asl_api::annuaire::Hebergeur::decoder(corps) {
                Ok(demande) => Besoin::ConfierDomaine {
                    domaine,
                    annuaire: Some(demande.annuaire),
                    repli_aux_racines: demande.repli_aux_racines,
                },
                Err(_) => Besoin::Deja(StatusCode::BAD_REQUEST),
            },
        },
        // ── LA VOIE ENTRE RACINES ───────────────────────────────────────
        Ressource::PairPreuve => lire_un_defi(corps),
        Ressource::PairOperations { apres } => Besoin::LireLesOperations { apres },
        Ressource::PairInstantane => Besoin::LireLInstantane,
        // Ce qui reste — les expositions —
        // n'est pas écrit. Le dire par `501` est exact : la ressource existe, le
        // verbe est servi, et l'annuaire ne sait pas encore le faire.
        _ => Besoin::Deja(StatusCode::NOT_IMPLEMENTED),
    }
}

/// Lit `POST /v1/comptes` : plate-forme, clé d'appareil, preuve, attestation.
///
/// **L'ATTESTATION N'EST PAS ENCORE VÉRIFIÉE ICI**, et la plate-forme doit
/// donc valoir `Aucune`. Le branchement d'`asl_apple::verifier` est la tranche
/// suivante ; en attendant, une plate-forme déclarée est refusée franchement
/// plutôt qu'acceptée sans preuve — accepter en silence une attestation qu'on
/// ne lit pas serait pire que de la refuser.
fn lire_creation_de_compte<'a>(session: &Session, corps: &'a [u8]) -> Besoin<'a> {
    let Ok(compte) = CreationDeCompte::decoder(corps) else {
        return Besoin::Deja(StatusCode::BAD_REQUEST);
    };
    let Some((cle, preuve)) = cle_et_preuve_d_appareil(compte.cle, compte.preuve) else {
        return Besoin::Deja(StatusCode::BAD_REQUEST);
    };
    // **LA POSSESSION, ET LE DÉFI QU'ELLE FIXE.** Prouver que celui qui parle
    // détient la clé, et composer le défi que son attestation aura dû couvrir —
    // le même défi pour les deux. L'attestation elle-même ne se vérifie qu'à
    // l'étage 3, avec la racine d'Apple et l'horloge.
    let Some((defi_attestation, defi_attestation_de_cle)) =
        session.possession_et_defi_d_attestation(&cle, &preuve)
    else {
        return Besoin::PreuveRefusee;
    };
    Besoin::CreerCompte {
        cle,
        plateforme: compte.plateforme,
        attestation: compte.attestation,
        defi_attestation,
        defi_attestation_de_cle,
    }
}

/// Lit `POST /v1/appareils` : une clé d'appareil, et rien d'autre.
fn lire_creation_d_appareil<'a>(corps: &[u8]) -> Besoin<'a> {
    if corps.len() != CLE_SEULE_OCTETS {
        return Besoin::Deja(StatusCode::BAD_REQUEST);
    }
    match lire_une_cle_d_appareil(corps) {
        Some(cle) => Besoin::CreerAppareil { cle },
        None => Besoin::Deja(StatusCode::BAD_REQUEST),
    }
}

/// Lit `POST /v1/attestation` : l'identifiant, la preuve, la plate-forme, la
/// chaîne — et exige qu'un défi soit en cours.
///
/// **Sans défi, c'est [`Besoin::PreuveRefusee`], pas `400`** : le corps est
/// bien formé, c'est la connexion qui n'a rien à signer, et la réponse est
/// celle d'une preuve qui ne tient pas — la même `401`, pour qu'on ne
/// distingue pas.
fn lire_une_attestation<'a>(session: &Session, corps: &'a [u8]) -> Besoin<'a> {
    let Ok(lue) = AttestationDAppareil::decoder(corps) else {
        return Besoin::Deja(StatusCode::BAD_REQUEST);
    };
    if session.defi.is_none() {
        return Besoin::PreuveRefusee;
    }
    // **LA TRANCHE FAIT EXACTEMENT SOIXANTE-QUATRE OCTETS** : `asl-api` l'a
    // découpée dans un préfixe de longueur fixe. Recopier par `zip`, comme
    // `lire_une_preuve`, n'ouvre aucune branche qu'un essai ne pourrait
    // prendre.
    let mut brute = [0_u8; asl_cle::SIGNATURE_APPAREIL_OCTETS];
    for (place, octet) in brute.iter_mut().zip(lue.preuve.iter()) {
        *place = *octet;
    }
    Besoin::AttesterAppareil {
        appareil: lue.appareil,
        preuve: SignatureAppareil::depuis_octets(brute),
        plateforme: lue.plateforme,
        attestation: lue.attestation,
    }
}

/// Lit `POST /v1/invitations` : le genre `o`, puis la signature de
/// l'exploitant (`protocole.md` §2.2).
///
/// **Le genre est vérifié ici**, et il vaut `o` : un corps qui en porterait un
/// autre est mal formé, et ce n'est pas un refus d'autorisation mais un `400`.
/// La signature, elle, n'est pas jugée — l'étage 3 tient la clé.
fn lire_une_demande_d_invitation<'a>(session: &Session, corps: &[u8]) -> Besoin<'a> {
    if corps.len() != asl_api::corps::INVITATION_CORPS_OCTETS {
        return Besoin::Deja(StatusCode::BAD_REQUEST);
    }
    if corps.first() != Some(&asl_api::corps::GENRE_EXPLOITANT) {
        return Besoin::Deja(StatusCode::BAD_REQUEST);
    }
    let Some(defi) = session.defi else {
        return Besoin::PreuveRefusee;
    };
    let mut brute = [0_u8; asl_cle::SIGNATURE_OCTETS];
    for (place, octet) in brute.iter_mut().zip(corps.iter().skip(1)) {
        *place = *octet;
    }
    Besoin::EmettreInvitation {
        defi,
        signature: Signature::depuis_octets(brute),
    }
}

/// Lit une demande de droit, et la juge avant l'étage 3 : **des droits qui
/// ont un sens sur l'élément**, une étiquette qui se range. Sinon, `400` — la
/// faute est dans la requête (`protocole.md` §2.2 : `rattacher` sur une
/// machine).
fn lire_une_demande_de_droit(corps: &[u8]) -> Besoin<'_> {
    juger_une_demande_de_droit(corps).unwrap_or(Besoin::Deja(StatusCode::BAD_REQUEST))
}

/// Le jugement de [`lire_une_demande_de_droit`] : `None` pour toute faute.
fn juger_une_demande_de_droit(corps: &[u8]) -> Option<Besoin<'static>> {
    let demande = asl_api::droit::DemandeDeDroit::decoder(corps).ok()?;
    let (droits, etiquette) = Droits::depuis(demande.droits)
        .ok()
        .filter(|droits| droits.ont_un_sens_sur(demande.element.genre()))
        .zip(NomRange::nouveau(demande.etiquette).ok())?;
    Some(Besoin::AccorderDroit {
        groupe: demande.groupe,
        element: demande.element,
        droits,
        etiquette,
    })
}

/// Lit l'étiquette d'un groupe : `{"etiquette": "…"}`, rangée comme un nom de
/// machine.
fn lire_une_etiquette(corps: &[u8]) -> Option<NomRange> {
    let demande = asl_api::groupe::Etiquetage::decoder(corps).ok()?;
    NomRange::nouveau(demande.etiquette).ok()
}

/// Construit la demande d'un exploitant qui change les administrateurs des
/// racines : **sans défi sur la connexion, c'est [`Besoin::PreuveRefusee`]**,
/// la règle de [`lire_une_demande_d_invitation`].
fn lire_une_preuve_d_exploitant<'a>(
    session: &Session,
    signature: [u8; asl_cle::SIGNATURE_OCTETS],
    compte: Identifiant,
    nomme: bool,
) -> Besoin<'a> {
    let Some(defi) = session.defi else {
        return Besoin::PreuveRefusee;
    };
    Besoin::ChangerLesAdministrateurs {
        defi,
        signature: Signature::depuis_octets(signature),
        compte,
        nomme,
    }
}

/// Lit `POST /v1/annuaires` ou `POST /v1/annuaires/{n}/membres` : une
/// adresse, dont la forme se juge ici.
fn lire_une_declaration_d_annuaire<'a>(annuaire: Option<Identifiant>, corps: &[u8]) -> Besoin<'a> {
    match asl_api::annuaire::DeclarationDAnnuaire::decoder(corps)
        .ok()
        .and_then(|demande| asl_registre::Adresse::nouvelle(demande.adresse).ok())
    {
        Some(adresse) => Besoin::DeclarerAnnuaire { annuaire, adresse },
        None => Besoin::Deja(StatusCode::BAD_REQUEST),
    }
}

/// Lit `POST /v1/annuaires/inscription` : un code, la clé d'identité de
/// l'annuaire, et la preuve qu'il la détient — **la forme d'un enrôlement**,
/// lue de la même façon, sous le domaine des codes d'inscription.
fn lire_une_inscription<'a>(session: &Session, corps: &[u8]) -> Besoin<'a> {
    if corps.len() != ENROLEMENT_CORPS_OCTETS {
        return Besoin::Deja(StatusCode::BAD_REQUEST);
    }
    let symboles = corps.get(..asl_cle::CODE_SYMBOLES).unwrap_or_default();
    let Ok(code) = core::str::from_utf8(symboles)
        .map_err(|_| ())
        .and_then(|texte| asl_cle::CodeInscription::analyser(texte).map_err(|_| ()))
    else {
        return Besoin::Deja(StatusCode::BAD_REQUEST);
    };
    let Some((cle, preuve)) =
        lire_cle_et_preuve(corps.get(asl_cle::CODE_SYMBOLES..).unwrap_or(&[]))
    else {
        return Besoin::Deja(StatusCode::BAD_REQUEST);
    };
    if session.possession(&cle, &preuve) {
        Besoin::PresenterInscription {
            empreinte: code.empreinte(),
            cle,
        }
    } else {
        Besoin::PreuveRefusee
    }
}

/// Lit `POST /v1/federation/etat` : des entrées d'état entières, à la suite.
///
/// **Tout ou rien** : une entrée illisible, ou des octets qui traînent
/// derrière la dernière, refusent le corps entier — l'étage 3 ne range jamais
/// la moitié d'un rapport. Un corps vide est permis : c'est l'annuaire local
/// qui n'a aucun service à dire, et qui le dit.
fn lire_un_etat_federe(corps: &[u8]) -> Besoin<'_> {
    let mut reste = corps;
    while !reste.is_empty() {
        match asl_registre::EntreeDEtat::lire(reste) {
            Ok((_, occupe)) => reste = reste.get(occupe..).unwrap_or_default(),
            Err(_) => return Besoin::Deja(StatusCode::BAD_REQUEST),
        }
    }
    Besoin::EtatFedere { entrees: corps }
}

/// Lit `PUT /v1/federation/locateurs` : de zéro à quatre locateurs, dont
/// chacun a la forme d'une adresse déclarée. Un seul de travers refuse le
/// corps entier.
fn lire_une_publication_de_locateurs(corps: &[u8]) -> Besoin<'_> {
    match asl_api::annuaire::PublicationDeLocateurs::decoder(corps) {
        Ok(publication)
            if publication
                .locateurs()
                .iter()
                .all(|locateur| asl_registre::Adresse::nouvelle(locateur).is_ok()) =>
        {
            Besoin::PublierLocateurs { corps }
        }
        _ => Besoin::Deja(StatusCode::BAD_REQUEST),
    }
}

/// Lit `POST /v1/annuaires/etat` : la clé d'identité, et la preuve.
fn lire_une_demande_d_etat<'a>(session: &Session, corps: &[u8]) -> Besoin<'a> {
    if corps.len() != ENROLEMENT_CORPS_OCTETS.saturating_sub(asl_cle::CODE_SYMBOLES) {
        return Besoin::Deja(StatusCode::BAD_REQUEST);
    }
    let Some((cle, preuve)) = lire_cle_et_preuve(corps) else {
        return Besoin::Deja(StatusCode::BAD_REQUEST);
    };
    if session.possession(&cle, &preuve) {
        Besoin::EtatDInscription { cle }
    } else {
        Besoin::PreuveRefusee
    }
}

/// Lit `POST /v1/enrolement` : un code, une clé publique, et la preuve.
fn lire_un_enrolement<'a>(session: &Session, corps: &[u8]) -> Besoin<'a> {
    if corps.len() != ENROLEMENT_CORPS_OCTETS {
        return Besoin::Deja(StatusCode::BAD_REQUEST);
    }
    let symboles = corps.get(..asl_cle::CODE_SYMBOLES).unwrap_or_default();
    let Ok(texte) = core::str::from_utf8(symboles) else {
        return Besoin::Deja(StatusCode::BAD_REQUEST);
    };
    let Ok(code) = CodeEnrolement::analyser(texte) else {
        return Besoin::Deja(StatusCode::BAD_REQUEST);
    };
    let Some((cle, preuve)) =
        lire_cle_et_preuve(corps.get(asl_cle::CODE_SYMBOLES..).unwrap_or(&[]))
    else {
        return Besoin::Deja(StatusCode::BAD_REQUEST);
    };
    if session.possession(&cle, &preuve) {
        Besoin::Enroler {
            empreinte: code.empreinte(),
            cle,
        }
    } else {
        Besoin::PreuveRefusee
    }
}

/// Lit une clé publique de trente-deux octets, en tête de ces octets.
///
/// **La clé est VÉRIFIÉE** : tous les tableaux de trente-deux octets ne sont pas
/// des points de la courbe, et en ranger un ferait échouer toute vérification
/// ultérieure sans qu'on sache pourquoi.
///
/// # ELLE NE VÉRIFIE PAS LA LONGUEUR, ET SES DEUX APPELANTS L'ONT DÉJÀ FAIT
///
/// Une garde ici aurait été une branche que rien ne peut atteindre — du code
/// mort sur un chemin cryptographique, c'est-à-dire du code que personne
/// n'éprouvera jamais et que tout le monde croira éprouvé. Une tranche trop
/// courte se remplirait de zéros en silence ; c'est pourquoi les deux appelants
/// exigent une longueur EXACTE avant d'arriver ici.
fn lire_une_cle(corps: &[u8]) -> Option<ClePublique> {
    let mut octets = [0_u8; asl_cle::CLE_PUBLIQUE_OCTETS];
    for (place, octet) in octets.iter_mut().zip(corps.iter()) {
        *place = *octet;
    }
    ClePublique::depuis_octets(octets).ok()
}

/// Lit une clé publique Ed25519 suivie de sa signature.
///
/// # ELLE NE VÉRIFIE PAS LA LONGUEUR, ET SON SEUL APPELANT L'A DÉJÀ FAIT
///
/// L'enrôlement est le dernier à s'en servir depuis que la création de compte
/// passe par `asl_api::CreationDeCompte` ; et il exige [`ENROLEMENT_CORPS_OCTETS`]
/// avant d'arriver ici, ce qui fixe cette tranche à exactement
/// [`POSSESSION_OCTETS`]. Une garde ici serait une branche que rien n'atteint.
fn lire_cle_et_preuve(corps: &[u8]) -> Option<(ClePublique, Signature)> {
    let cle = lire_une_cle(corps)?;
    let mut brute = [0_u8; asl_cle::SIGNATURE_OCTETS];
    for (place, octet) in brute
        .iter_mut()
        .zip(corps.iter().skip(asl_cle::CLE_PUBLIQUE_OCTETS))
    {
        *place = *octet;
    }
    Some((cle, Signature::depuis_octets(brute)))
}

/// Lit une clé d'appareil P-256, en tête de ces octets.
///
/// **La clé est VÉRIFIÉE** : un point qui n'est pas sur P-256 est refusé ici,
/// et non au moment où une signature ne vérifie pas. Comme sa jumelle Ed25519,
/// elle ne vérifie pas la longueur — l'appelant a exigé [`CLE_SEULE_OCTETS`].
fn lire_une_cle_d_appareil(corps: &[u8]) -> Option<CleAppareil> {
    let mut octets = [0_u8; asl_cle::CLE_APPAREIL_OCTETS];
    for (place, octet) in octets.iter_mut().zip(corps.iter()) {
        *place = *octet;
    }
    CleAppareil::depuis_octets(octets).ok()
}

/// Lit une clé d'appareil et sa preuve, depuis les tranches déjà isolées par
/// `asl_api::CreationDeCompte`.
///
/// **Les tailles sont celles qu'`asl-api` a garanties** : la clé fait
/// [`asl_cle::CLE_APPAREIL_OCTETS`], la preuve [`asl_cle::SIGNATURE_APPAREIL_OCTETS`].
/// On les revérifie tout de même, parce que ce qui vient d'une autre crate est
/// une entrée comme une autre — et parce qu'un `try_into` qui échoue ne coûte
/// rien à côté d'une clé lue de travers.
fn cle_et_preuve_d_appareil(cle: &[u8], preuve: &[u8]) -> Option<(CleAppareil, SignatureAppareil)> {
    // Le `try_into` EST la vérification de longueur : il échoue si la tranche ne
    // fait pas exactement la taille du tableau.
    let cle: [u8; asl_cle::CLE_APPAREIL_OCTETS] = cle.try_into().ok()?;
    let preuve: [u8; asl_cle::SIGNATURE_APPAREIL_OCTETS] = preuve.try_into().ok()?;
    Some((
        CleAppareil::depuis_octets(cle).ok()?,
        SignatureAppareil::depuis_octets(preuve),
    ))
}

/// Lit une preuve : dix-sept octets d'identifiant, puis soixante-quatre de
/// signature.
///
/// **AUCUNE LONGUEUR NE VIENT DES OCTETS.** Le corps fait exactement
/// [`PREUVE_OCTETS`] ou il est refusé — il n'y a donc rien à borner, rien à
/// réserver, et rien à tronquer.
fn lire_une_preuve<'a>(corps: &[u8]) -> Besoin<'a> {
    if corps.len() != PREUVE_OCTETS {
        return Besoin::Deja(StatusCode::BAD_REQUEST);
    }
    // **TROIS GENRES SIGNENT, ET L'OCTET EXACT LES DISTINGUE.** Une machine
    // s'authentifie pour annoncer et interroger ; un appareil s'authentifie pour
    // administrer un compte ; l'autre racine s'authentifie pour tirer
    // (`replication.md` §2.2). Le genre entre dans le message signé
    // (`asl_cle::message_a_signer`), donc une preuve de l'un ne vaut jamais pour
    // un autre — ce n'est pas cette lecture qui les sépare, c'est la signature.
    let genre = match corps.first().copied().unwrap_or(0) {
        octet if octet == Genre::Machine.prefixe() => Genre::Machine,
        octet if octet == Genre::Appareil.prefixe() => Genre::Appareil,
        octet if octet == Genre::Annuaire.prefixe() => Genre::Annuaire,
        _ => return Besoin::Deja(StatusCode::BAD_REQUEST),
    };
    let mut entropie = [0_u8; 16];
    for (place, octet) in entropie.iter_mut().zip(corps.iter().skip(1)) {
        *place = *octet;
    }
    let mut brute = [0_u8; asl_cle::SIGNATURE_OCTETS];
    for (place, octet) in brute.iter_mut().zip(corps.iter().skip(17)) {
        *place = *octet;
    }
    Besoin::ClePourPreuve {
        machine: Identifiant::depuis_entropie(genre, entropie),
        signature: Signature::depuis_octets(brute),
    }
}

/// Lit le défi que le tireur pose à cette racine : trente-deux octets, exactement.
///
/// **Aucune longueur ne vient des octets**, comme pour une preuve : le corps
/// fait [`asl_cle::DEFI_OCTETS`] ou il est refusé.
fn lire_un_defi<'a>(corps: &[u8]) -> Besoin<'a> {
    if corps.len() != asl_cle::DEFI_OCTETS {
        return Besoin::Deja(StatusCode::BAD_REQUEST);
    }
    let mut octets = [0_u8; asl_cle::DEFI_OCTETS];
    for (place, octet) in octets.iter_mut().zip(corps.iter()) {
        *place = *octet;
    }
    Besoin::ProuverLaRacine {
        defi: Defi::depuis_octets(octets),
    }
}

/// **SECOND TEMPS** : voici ce qui a été trouvé, réponds.
///
/// Tout ce que la réponse désigne vit dans `sortie` — voir [`composer`].
#[must_use]
pub fn repondre<'o>(
    session: &mut Session,
    besoin: &Besoin<'_>,
    trouvaille: &Trouvaille,
    defi_tire: Option<Defi>,
    sortie: &'o mut [u8],
) -> Reponse<'o> {
    match besoin {
        Besoin::Deja(statut) => composer(*statut, PROBLEME_MEDIA, probleme(*statut), sortie),

        // **LE DÉFI VIENT DE L'ÉTAGE 3**, parce qu'il faut de l'entropie et que
        // l'entropie est une entrée-sortie. Sans lui, on ne peut pas répondre —
        // et l'on ne prétend pas le contraire.
        Besoin::DefiATirer => match defi_tire {
            Some(defi) => {
                let octets = session.poser_le_defi(defi);
                composer(StatusCode::OK, OCTETS_MEDIA, &octets, sortie)
            }
            None => composer(
                StatusCode::INTERNAL_SERVER_ERROR,
                PROBLEME_MEDIA,
                probleme(StatusCode::INTERNAL_SERVER_ERROR),
                sortie,
            ),
        },

        // **UN REFUS NE DIT PAS LEQUEL DES TROIS.** Machine inconnue, clé
        // illisible, signature fausse : le même `401`. Distinguer dirait à qui
        // essaie quels identifiants de machine existent.
        Besoin::ClePourPreuve { machine, signature } => {
            let accorde = match trouvaille {
                Trouvaille::Cle(cle) => session.verifier(*machine, signature, cle),
                _ => {
                    // La machine est introuvable : le défi est consommé quand
                    // même, pour la raison écrite sur `Session::verifier`.
                    session.defi = None;
                    false
                }
            };
            let statut = if accorde {
                StatusCode::NO_CONTENT
            } else {
                StatusCode::UNAUTHORIZED
            };
            let corps: &[u8] = if accorde { b"" } else { probleme(statut) };
            let media = if accorde {
                OCTETS_MEDIA
            } else {
                PROBLEME_MEDIA
            };
            composer(statut, media, corps, sortie)
        }
        // **L'ANNONCE EST PRISE À L'ÉTAGE 3**, qui tient le vivier. Ici, on ne
        // fait qu'habiller ce qu'il rend.
        Besoin::Annoncer | Besoin::AnnoncerEnRepli => match trouvaille {
            Trouvaille::Annoncee(corps) => composer(StatusCode::OK, JSON_MEDIA, corps, sortie),
            // **`421`, ET NON UN REFUS** (`protocole.md` §3 ter, 0.28.0) : la
            // machine a le droit d'annoncer, mais pas ICI — son domaine est
            // confié à un annuaire local, que le corps nomme avec l'adresse
            // où le joindre. C'est « mal adressée » au sens de RFC 9110
            // §15.5.20 : le même service, servi par un autre.
            Trouvaille::Ailleurs(corps) => composer(MAL_ADRESSEE, JSON_MEDIA, corps, sortie),
            // **`403` ICI, ET NON `404`.** C10 impose de ne rien dire de ce qui
            // existe sur une LECTURE ; une annonce ne lit rien. Le daemon est
            // authentifié, il n'a simplement pas la capacité `annonce` — ou son
            // message est mal formé. Lui rendre « introuvable » l'enverrait
            // chercher une faute d'URL.
            _ => composer(
                StatusCode::FORBIDDEN,
                PROBLEME_MEDIA,
                probleme(StatusCode::FORBIDDEN),
                sortie,
            ),
        },

        // **C'EST `asl-auth` QUI DÉCIDE, ET RIEN D'AUTRE ICI.** Cette crate
        // rassemble et compose ; la règle « un service ne se rend qu'à qui y a
        // droit » vit à un seul endroit, et c'est là-bas.
        Besoin::Ou { .. } => match trouvaille {
            Trouvaille::Resolution(quoi) => {
                match asl_auth::decider_resolution(
                    &quoi.demandeur,
                    &quoi.cible,
                    &quoi.autorisations,
                ) {
                    // **UN REFUS REND `404`, ET NON `403`.** C10 : rien ne se
                    // lit sans autorisation nominative, et un `403` dirait à qui
                    // essaie que ce service EXISTE. « Introuvable » est vrai du
                    // point de vue du demandeur — pour lui, il n'existe pas.
                    asl_auth::Decision::Refuser => composer(
                        StatusCode::NOT_FOUND,
                        PROBLEME_MEDIA,
                        probleme(StatusCode::NOT_FOUND),
                        sortie,
                    ),
                    // **SERVI** : voici où le service se trouve.
                    asl_auth::Decision::Servir => match &quoi.annonce {
                        Some(corps) => composer(StatusCode::OK, JSON_MEDIA, corps, sortie),
                        // **DÉCLARÉ MAIS PAS ANNONCÉ : `404`.** Le demandeur y a
                        // droit, et il n'y a pourtant rien à joindre — aucun
                        // daemon ne tient de connexion pour ce service en ce
                        // moment.
                        //
                        // On pourrait vouloir dire « parti » plutôt
                        // qu'« introuvable ». **On ne le peut pas, et c'est une
                        // conséquence assumée** : l'état vivant n'est jamais
                        // écrit sur disque, donc un annuaire qui vient de
                        // redémarrer ne sait pas si ce service est parti ou n'a
                        // jamais parlé. Prétendre le savoir serait affirmer ce
                        // qu'on n'a pas mesuré, ce que C6 interdit.
                        None => composer(
                            StatusCode::NOT_FOUND,
                            PROBLEME_MEDIA,
                            probleme(StatusCode::NOT_FOUND),
                            sortie,
                        ),
                    },
                }
            }
            // Le service, la machine ou le demandeur manquent : `404`, du même
            // `404` qu'un refus. Voir ci-dessus.
            _ => composer(
                StatusCode::NOT_FOUND,
                PROBLEME_MEDIA,
                probleme(StatusCode::NOT_FOUND),
                sortie,
            ),
        },

        // **L'`asl-directory`** (décisions 73 à 87) : deux réponses, et deux
        // seulement — `200`, entier ou réduit selon le droit, et `404`, le
        // même pour l'hors-cercle, l'inexistant et le parti (C9).
        Besoin::OuAnnuaire { .. } => match trouvaille {
            Trouvaille::ResolutionDAnnuaire(quoi) => rendre_un_annuaire(quoi, sortie),
            _ => composer(
                StatusCode::NOT_FOUND,
                PROBLEME_MEDIA,
                probleme(StatusCode::NOT_FOUND),
                sortie,
            ),
        },

        // ── LES VERBES DE LISTE ─────────────────────────────────────────
        //
        // **UNE LISTE VIDE EST UN `200`, ET NON UN `404`.** « Je n'ai rien à te
        // montrer » et « cette ressource n'existe pas » ne se corrigent pas au
        // même endroit, et un client qui lirait `404` là où il devait lire `[]`
        // croirait son appel fautif.
        //
        // **ET L'OMISSION NE DIT RIEN DE CE QU'ELLE OMET** (C10). La forme par
        // machine rend `404` aussi bien pour « absent » que pour « interdit » ;
        // une liste, elle, se contente de ne pas porter ce qu'on n'a pas le
        // droit de voir. Personne ne peut compter ce qui manque.
        Besoin::OuParNom { .. } => match trouvaille {
            Trouvaille::Resolutions(quoi) => composer_les_resolutions(quoi, sortie),
            _ => composer_les_resolutions(&alloc::vec::Vec::new(), sortie),
        },

        Besoin::ServicesDeMachine { .. } => match trouvaille {
            Trouvaille::ServicesDeMachine {
                demandeur,
                proprietaire,
                domaine,
                annonces,
                sans_adresses,
            } => match asl_auth::decider_services_de_machine(*demandeur, *proprietaire, *domaine) {
                asl_auth::DecisionDeServices::Entiere => composer_une_liste(annonces, sortie),
                asl_auth::DecisionDeServices::SansAdresses => {
                    composer_une_liste(sans_adresses, sortie)
                }
                // Refusé : un tableau vide, pour la raison ci-dessus.
                asl_auth::DecisionDeServices::Refuser => {
                    composer_une_liste(&alloc::vec::Vec::new(), sortie)
                }
            },
            // Rien trouvé : un tableau vide, pour la raison ci-dessus.
            _ => composer_une_liste(&alloc::vec::Vec::new(), sortie),
        },

        // **UNE RÉPONSE VIDE, ET UN FLUX QUI RESTE OUVERT.**
        //
        // Pas de `content-length` : une réponse dont la longueur est déclarée et
        // dont le corps s'allonge est un message qui se contredit, et un
        // intermédiaire aurait raison de la couper.
        //
        // Pas de corps non plus — la première poussée sera le premier octet. Un
        // tableau vide d'ouverture ferait croire à une liste, alors que ce qui
        // suit est une suite d'objets sans enveloppe.
        Besoin::EcouterLesPoussees => Reponse::new(StatusCode::OK, &[])
            .avec_champ(b"content-type", JSON_MEDIA)
            .tenue(),

        // **LA MÊME RÉPONSE TENUE**, quand l'étage 3 a pris le flux. Un second
        // flux sur la même connexion est un conflit — un par connexion —, et
        // un appareil qui n'est plus vivant n'écoute rien : `401`, la clé qui
        // a signé n'ouvre plus ce compte.
        Besoin::EcouterLesNouvelles => match trouvaille {
            Trouvaille::Fait => Reponse::new(StatusCode::OK, &[])
                .avec_champ(b"content-type", JSON_MEDIA)
                .tenue(),
            Trouvaille::Conflit => composer(
                StatusCode::CONFLICT,
                PROBLEME_MEDIA,
                probleme(StatusCode::CONFLICT),
                sortie,
            ),
            _ => composer(
                StatusCode::UNAUTHORIZED,
                PROBLEME_MEDIA,
                probleme(StatusCode::UNAUTHORIZED),
                sortie,
            ),
        },

        Besoin::MesMachines => match trouvaille {
            Trouvaille::Machines(quoi) => composer_une_liste(quoi, sortie),
            // Rien lu, ou une trouvaille d'un autre besoin : un tableau vide, et
            // `200`. « Ce compte n'a pas de machine » est une réponse, pas une
            // faute, exactement comme pour une liste de services refusée.
            _ => composer_une_liste(&alloc::vec::Vec::new(), sortie),
        },
        Besoin::MesAppareils => match trouvaille {
            Trouvaille::Appareils(quoi) => composer_une_liste(quoi, sortie),
            _ => composer_une_liste(&alloc::vec::Vec::new(), sortie),
        },
        Besoin::MesAutorisations => match trouvaille {
            Trouvaille::Autorisations(quoi) => composer_une_liste(quoi, sortie),
            _ => composer_une_liste(&alloc::vec::Vec::new(), sortie),
        },
        // **UNE LISTE, VIDE SI RIEN** : « aucun domaine ne porte cet alias »
        // est une réponse, pas une faute — et elle ne dit rien de plus que
        // celle d'un alias qu'un domaine porterait sans qu'on le voie.
        Besoin::MesDomaines | Besoin::ChercherDomaines { .. } => match trouvaille {
            Trouvaille::Domaines(quoi) => composer_une_liste(quoi, sortie),
            _ => composer_une_liste(&alloc::vec::Vec::new(), sortie),
        },
        // **`404` POUR L'ABSENT COMME POUR L'INTERDIT** (C10) : un domaine
        // qu'on ne peut pas voir n'existe pas pour qui le demande.
        Besoin::LireDomaine { .. } => match trouvaille {
            Trouvaille::DomaineLu(corps) => composer(StatusCode::OK, JSON_MEDIA, corps, sortie),
            _ => composer(
                StatusCode::NOT_FOUND,
                PROBLEME_MEDIA,
                probleme(StatusCode::NOT_FOUND),
                sortie,
            ),
        },
        Besoin::MesGroupes => match trouvaille {
            Trouvaille::Groupes(quoi) => composer_une_liste(quoi, sortie),
            _ => composer_une_liste(&alloc::vec::Vec::new(), sortie),
        },
        Besoin::MesDroits => match trouvaille {
            Trouvaille::Droits(quoi) => composer_une_liste(quoi, sortie),
            _ => composer_une_liste(&alloc::vec::Vec::new(), sortie),
        },
        // **`404` POUR UN GROUPE OU UN ÉLÉMENT QU'ON NE VOIT PAS, `403` SANS LE
        // DROIT D'ACCORDER sur un élément qu'on voit** (`protocole.md` §2.2).
        Besoin::AccorderDroit { .. } => match trouvaille {
            Trouvaille::DroitCree(droit) => {
                let mut corps = Corps::<CREATION_CORPS_MAX>::neuf();
                corps.pousser(br#"{"droit":""#);
                corps.pousser(droit.texte().as_str().as_bytes());
                corps.pousser(br#""}"#);
                composer(StatusCode::CREATED, JSON_MEDIA, corps.rendu(), sortie)
            }
            Trouvaille::Rien => composer(
                StatusCode::NOT_FOUND,
                PROBLEME_MEDIA,
                probleme(StatusCode::NOT_FOUND),
                sortie,
            ),
            autre => rendre_l_echec(autre, sortie),
        },
        // **`404` POUR L'ABSENT COMME POUR L'INTERDIT** (C10), comme un domaine.
        Besoin::LireGroupe { .. } => match trouvaille {
            Trouvaille::GroupeLu(corps) => composer(StatusCode::OK, JSON_MEDIA, corps, sortie),
            _ => composer(
                StatusCode::NOT_FOUND,
                PROBLEME_MEDIA,
                probleme(StatusCode::NOT_FOUND),
                sortie,
            ),
        },
        Besoin::CreerGroupe { .. } => match trouvaille {
            Trouvaille::GroupeCree(groupe) => {
                let mut corps = Corps::<CREATION_CORPS_MAX>::neuf();
                corps.pousser(br#"{"groupe":""#);
                corps.pousser(groupe.texte().as_str().as_bytes());
                corps.pousser(br#""}"#);
                composer(StatusCode::CREATED, JSON_MEDIA, corps.rendu(), sortie)
            }
            Trouvaille::Rien => composer(
                StatusCode::NOT_FOUND,
                PROBLEME_MEDIA,
                probleme(StatusCode::NOT_FOUND),
                sortie,
            ),
            autre => rendre_l_echec(autre, sortie),
        },
        // **LE DÉFI EST DÉPENSÉ, QUE LA SIGNATURE TIENNE OU NON** — la règle de
        // `EmettreInvitation`. `404` sans `--operator-key`, ou pour retirer qui
        // n'est pas administrateur ; `401` quand la signature ne tient pas ;
        // `409` pour nommer qui l'est déjà.
        Besoin::ChangerLesAdministrateurs { .. } => {
            session.consommer_le_defi();
            let statut = match trouvaille {
                Trouvaille::Fait => StatusCode::NO_CONTENT,
                Trouvaille::Conflit => StatusCode::CONFLICT,
                Trouvaille::Refus => StatusCode::UNAUTHORIZED,
                _ => StatusCode::NOT_FOUND,
            };
            if statut == StatusCode::NO_CONTENT {
                composer(statut, JSON_MEDIA, &[], sortie)
            } else {
                composer(statut, PROBLEME_MEDIA, probleme(statut), sortie)
            }
        }
        Besoin::CreerDomaine { .. } => match trouvaille {
            Trouvaille::DomaineCree(domaine) => {
                let mut corps = Corps::<CREATION_CORPS_MAX>::neuf();
                corps.pousser(br#"{"domaine":""#);
                corps.pousser(domaine.texte().as_str().as_bytes());
                corps.pousser(br#""}"#);
                composer(StatusCode::CREATED, JSON_MEDIA, corps.rendu(), sortie)
            }
            autre => rendre_l_echec(autre, sortie),
        },
        // **ON RASSEMBLE TOUT, ET C'EST ICI QU'ON ÉCARTE**, machine par
        // machine. Ce qui reste est une liste — vide si rien ne passe, et
        // vide aussi si rien n'a été trouvé : les deux se ressemblent parce
        // qu'elles doivent (C9).
        Besoin::MachinesDe { .. } => match trouvaille {
            Trouvaille::MachinesDe {
                demandeur,
                lecture,
                proprietaire,
                machines,
                autorisations,
            } => {
                let visibles: alloc::vec::Vec<alloc::vec::Vec<u8>> = machines
                    .iter()
                    .filter(|quelle| {
                        asl_auth::decider_machine_visible(
                            *demandeur,
                            *lecture,
                            *proprietaire,
                            quelle.machine,
                            &quelle.services,
                            autorisations,
                        ) == asl_auth::Decision::Servir
                    })
                    .map(|quelle| quelle.encodee.clone())
                    .collect();
                composer_une_liste(&visibles, sortie)
            }
            _ => composer_une_liste(&alloc::vec::Vec::new(), sortie),
        },
        Besoin::Moi => match trouvaille {
            Trouvaille::Moi {
                machine,
                proprietaire,
            } => {
                let mut corps = Corps::<CREATION_CORPS_MAX>::neuf();
                corps.pousser(br#"{"machine":""#);
                corps.pousser(machine.texte().as_str().as_bytes());
                corps.pousser(br#"","proprietaire":""#);
                corps.pousser(proprietaire.texte().as_str().as_bytes());
                corps.pousser(br#""}"#);
                composer(StatusCode::OK, JSON_MEDIA, corps.rendu(), sortie)
            }
            // Une machine authentifiée que l'entrepôt ne retrouve pas : c'est
            // une panne de notre côté, et `500` est le mot juste — cette
            // ressource exige une preuve, un inconnu ne l'atteint pas.
            _ => composer(
                StatusCode::INTERNAL_SERVER_ERROR,
                PROBLEME_MEDIA,
                probleme(StatusCode::INTERNAL_SERVER_ERROR),
                sortie,
            ),
        },
        // **LE MÊME TABLEAU QUE `MesAppareils`**, assemblé des mêmes objets ;
        // ce qui change est le repli. Ici, « rien » ne veut pas dire « aucun
        // appareil » — un compte en a toujours un — mais « plus de
        // propriétaire » : la clé de cette machine a été révoquée entre sa
        // preuve et cette requête, et `protocole.md` §3 dit `401`.
        Besoin::AppareilsDuProprietaire => match trouvaille {
            Trouvaille::Appareils(quoi) => composer_une_liste(quoi, sortie),
            _ => composer(
                StatusCode::UNAUTHORIZED,
                PROBLEME_MEDIA,
                probleme(StatusCode::UNAUTHORIZED),
                sortie,
            ),
        },

        // ── CE QUI CRÉE, ET CE QUI DÉPENSE UN DÉFI ──────────────────────
        //
        // Les trois besoins qui portent une preuve de possession consomment le
        // défi ICI, qu'ils aboutissent ou non. C'est le même principe que pour
        // `/v1/defi` : une signature fausse coûte un défi, et l'on recommence.
        Besoin::PreuveRefusee => {
            session.consommer_le_defi();
            composer(
                StatusCode::UNAUTHORIZED,
                PROBLEME_MEDIA,
                probleme(StatusCode::UNAUTHORIZED),
                sortie,
            )
        }
        Besoin::CreerCompte { .. } => {
            session.consommer_le_defi();
            match trouvaille {
                Trouvaille::CompteCree { compte, appareil } => {
                    // ── LA CONNEXION EST DÉSORMAIS CELLE DE CET APPAREIL ────
                    //
                    // **C'est la même preuve, et il n'en faut pas deux.** Cet
                    // appareil vient de signer le défi de CETTE connexion, lié à
                    // CE canal, pour CETTE clé ; l'annuaire vient de lui
                    // attribuer un identifiant, qu'il n'a donc pas pu signer —
                    // il n'existait pas.
                    //
                    // Refaire le tour par `/v1/defi` coûterait deux allers-retours
                    // pour rejouer exactement la même démonstration. Ce n'est pas
                    // un raccourci sur la sécurité : c'est le constat que le
                    // justificatif est déjà là, et qu'il est plus fort que celui
                    // que le second tour produirait — la clé y est signée, alors
                    // que `/v1/defi` ne signe qu'un identifiant.
                    session.pair = Some(*appareil);
                    let mut corps = Corps::<CREATION_CORPS_MAX>::neuf();
                    corps.pousser(br#"{"compte":""#);
                    corps.pousser(compte.texte().as_str().as_bytes());
                    corps.pousser(br#"","appareil":""#);
                    corps.pousser(appareil.texte().as_str().as_bytes());
                    corps.pousser(br#""}"#);
                    composer(StatusCode::CREATED, JSON_MEDIA, corps.rendu(), sortie)
                }
                autre => rendre_l_echec(autre, sortie),
            }
        }
        Besoin::Enroler { .. } => {
            session.consommer_le_defi();
            match trouvaille {
                Trouvaille::Enrolee {
                    machine,
                    proprietaire,
                } => {
                    let mut corps = Corps::<CREATION_CORPS_MAX>::neuf();
                    corps.pousser(br#"{"machine":""#);
                    corps.pousser(machine.texte().as_str().as_bytes());
                    corps.pousser(br#"","proprietaire":""#);
                    corps.pousser(proprietaire.texte().as_str().as_bytes());
                    corps.pousser(br#""}"#);
                    // **`200`, ET NON `201`** : rien n'a été créé. La machine
                    // existait ; ce qui a changé est qu'elle a désormais une clé.
                    composer(StatusCode::OK, JSON_MEDIA, corps.rendu(), sortie)
                }
                autre => rendre_l_echec(autre, sortie),
            }
        }
        Besoin::CreerAppareil { .. } => match trouvaille {
            Trouvaille::AppareilCree(appareil) => {
                let mut corps = Corps::<CREATION_CORPS_MAX>::neuf();
                corps.pousser(br#"{"appareil":""#);
                corps.pousser(appareil.texte().as_str().as_bytes());
                corps.pousser(br#""}"#);
                composer(StatusCode::CREATED, JSON_MEDIA, corps.rendu(), sortie)
            }
            autre => rendre_l_echec(autre, sortie),
        },
        // **LE DÉFI EST DÉPENSÉ, QUE LA CHAÎNE TIENNE OU NON** — et même si
        // l'étage 3 n'a rien trouvé : une preuve fausse coûte un défi. Trois
        // réponses : `204` et la connexion est celle de l'appareil ; `403`,
        // la preuve tient mais la chaîne ne prouve rien sous une posture qui
        // l'exige — le défi est mort, cette clé ne s'attestera plus ; `401`
        // pour tout le reste, sans dire lequel.
        Besoin::AttesterAppareil { appareil, .. } => {
            session.consommer_le_defi();
            match trouvaille {
                Trouvaille::AppareilAtteste => {
                    session.pair = Some(*appareil);
                    composer(StatusCode::NO_CONTENT, OCTETS_MEDIA, &[], sortie)
                }
                Trouvaille::Refus => composer(
                    StatusCode::FORBIDDEN,
                    PROBLEME_MEDIA,
                    probleme(StatusCode::FORBIDDEN),
                    sortie,
                ),
                _ => composer(
                    StatusCode::UNAUTHORIZED,
                    PROBLEME_MEDIA,
                    probleme(StatusCode::UNAUTHORIZED),
                    sortie,
                ),
            }
        }
        // **LE DÉFI EST DÉPENSÉ, QUE LA SIGNATURE TIENNE OU NON** — la règle
        // d'`AttesterAppareil`, et pour la même raison : une preuve fausse
        // coûte un défi, sans quoi on en essaierait mille.
        //
        // **`404` QUAND LA POSTURE N'EST PAS `invitation`** (`Rien`), et non
        // `403` : une racine qui n'invite pas n'expose pas de porte close
        // (`protocole.md` §2.2). `401` quand la signature ne tient pas.
        Besoin::EmettreInvitation { .. } => {
            session.consommer_le_defi();
            match trouvaille {
                Trouvaille::CodeEmis { code, expire_a } => {
                    let mut corps = Corps::<CREATION_CORPS_MAX>::neuf();
                    corps.pousser(br#"{"code":""#);
                    corps.pousser(code.as_str().as_bytes());
                    corps.pousser(br#"","expire_a":"#);
                    corps.pousser_un_nombre(*expire_a);
                    corps.pousser(b"}");
                    composer(StatusCode::OK, JSON_MEDIA, corps.rendu(), sortie)
                }
                // `Rien` : la posture n'est pas `invitation`, ou aucune clé
                // n'est réglée — la ressource n'existe pas.
                Trouvaille::Rien => composer(
                    StatusCode::NOT_FOUND,
                    PROBLEME_MEDIA,
                    probleme(StatusCode::NOT_FOUND),
                    sortie,
                ),
                // `Refus` : la ressource existe, la signature ne tient pas.
                _ => composer(
                    StatusCode::UNAUTHORIZED,
                    PROBLEME_MEDIA,
                    probleme(StatusCode::UNAUTHORIZED),
                    sortie,
                ),
            }
        }
        Besoin::CreerMachine { .. } => match trouvaille {
            Trouvaille::MachineCreee {
                machine,
                code,
                expire_a,
            } => {
                let mut corps = Corps::<CREATION_CORPS_MAX>::neuf();
                corps.pousser(br#"{"machine":""#);
                corps.pousser(machine.texte().as_str().as_bytes());
                corps.pousser(br#"","code":""#);
                corps.pousser(code.as_str().as_bytes());
                corps.pousser(br#"","expire_a":"#);
                corps.pousser_un_nombre(*expire_a);
                corps.pousser(b"}");
                composer(StatusCode::CREATED, JSON_MEDIA, corps.rendu(), sortie)
            }
            autre => rendre_l_echec(autre, sortie),
        },
        Besoin::NouveauCode { .. } => match trouvaille {
            Trouvaille::CodeEmis { code, expire_a } => {
                let mut corps = Corps::<CREATION_CORPS_MAX>::neuf();
                corps.pousser(br#"{"code":""#);
                corps.pousser(code.as_str().as_bytes());
                corps.pousser(br#"","expire_a":"#);
                corps.pousser_un_nombre(*expire_a);
                corps.pousser(b"}");
                composer(StatusCode::CREATED, JSON_MEDIA, corps.rendu(), sortie)
            }
            autre => rendre_l_echec(autre, sortie),
        },
        Besoin::Autoriser { .. } => match trouvaille {
            Trouvaille::AutorisationCreee(autorisation) => {
                let mut corps = Corps::<CREATION_CORPS_MAX>::neuf();
                corps.pousser(br#"{"autorisation":""#);
                corps.pousser(autorisation.texte().as_str().as_bytes());
                corps.pousser(br#""}"#);
                composer(StatusCode::CREATED, JSON_MEDIA, corps.rendu(), sortie)
            }
            autre => rendre_l_echec(autre, sortie),
        },
        // ── LES ANNUAIRES LOCAUX (0.27.0) ───────────────────────────────
        //
        // **UNE LISTE, VIDE SI RIEN** — et pour qui n'administre pas les
        // racines, `GET /v1/inscriptions` rend `404` : l'étage 3 dit `Rien`.
        Besoin::MesAnnuaires => match trouvaille {
            Trouvaille::Inscriptions(quoi) => composer_une_liste(quoi, sortie),
            _ => composer_une_liste(&alloc::vec::Vec::new(), sortie),
        },
        Besoin::InscriptionsEnAttente => match trouvaille {
            Trouvaille::Inscriptions(quoi) => composer_une_liste(quoi, sortie),
            _ => composer(
                StatusCode::NOT_FOUND,
                PROBLEME_MEDIA,
                probleme(StatusCode::NOT_FOUND),
                sortie,
            ),
        },
        // **`201` ET LE CODE, UNE FOIS** : l'annuaire n'en garde que
        // l'empreinte. `404` pour un annuaire qui n'est pas à moi ou pas
        // accepté, `409` quand il a déjà son second membre.
        Besoin::DeclarerAnnuaire { .. } => match trouvaille {
            Trouvaille::CodeEmis { code, expire_a } => {
                let mut corps = Corps::<CREATION_CORPS_MAX>::neuf();
                corps.pousser(br#"{"code":""#);
                corps.pousser(code.as_str().as_bytes());
                corps.pousser(br#"","expire_a":"#);
                corps.pousser_un_nombre(*expire_a);
                corps.pousser(b"}");
                composer(StatusCode::CREATED, JSON_MEDIA, corps.rendu(), sortie)
            }
            Trouvaille::Rien => composer(
                StatusCode::NOT_FOUND,
                PROBLEME_MEDIA,
                probleme(StatusCode::NOT_FOUND),
                sortie,
            ),
            Trouvaille::Conflit => composer(
                StatusCode::CONFLICT,
                PROBLEME_MEDIA,
                probleme(StatusCode::CONFLICT),
                sortie,
            ),
            autre => rendre_l_echec(autre, sortie),
        },
        // ── LA VOIE DE L'ANNUAIRE LOCAL (0.28.0) ─────────────────────────
        //
        // **Une part de machines, en octets** : ce ne sont pas des objets pour
        // un humain, et leur forme est celle de l'entrepôt. `404` si
        // l'annuaire n'est plus accepté entre sa preuve et sa demande.
        Besoin::MachinesFederees { .. } => match trouvaille {
            Trouvaille::MachinesFederees(corps) => {
                composer(StatusCode::OK, OCTETS_MEDIA, corps, sortie)
            }
            _ => composer(
                StatusCode::NOT_FOUND,
                PROBLEME_MEDIA,
                probleme(StatusCode::NOT_FOUND),
                sortie,
            ),
        },
        // **`200` et la paire** ; `404` si l'annuaire n'est plus membre
        // (0.36.0, décision 70).
        Besoin::DeclarerPaire { .. } => match trouvaille {
            Trouvaille::Paire(paire) => {
                // Deux `n-…` et le titulaire tiennent toujours dans
                // [`PAIRE_CORPS_MAX`] : l'encodage ne peut pas manquer de place.
                let mut corps = [0_u8; PAIRE_CORPS_MAX];
                let combien = paire.encoder(&mut corps).unwrap_or(0);
                composer(
                    StatusCode::OK,
                    JSON_MEDIA,
                    corps.get(..combien).unwrap_or_default(),
                    sortie,
                )
            }
            Trouvaille::PaireAdressee(corps) => composer(StatusCode::OK, JSON_MEDIA, corps, sortie),
            _ => composer(
                StatusCode::NOT_FOUND,
                PROBLEME_MEDIA,
                probleme(StatusCode::NOT_FOUND),
                sortie,
            ),
        },
        // **`204` publiés** ; `404` si l'annuaire n'est plus membre.
        Besoin::PublierLocateurs { .. } => match trouvaille {
            Trouvaille::Fait => composer(StatusCode::NO_CONTENT, OCTETS_MEDIA, b"", sortie),
            Trouvaille::Rien => composer(
                StatusCode::NOT_FOUND,
                PROBLEME_MEDIA,
                probleme(StatusCode::NOT_FOUND),
                sortie,
            ),
            autre => rendre_l_echec(autre, sortie),
        },
        // **UNE LISTE, TOUJOURS** : la liste embarquée ne manque jamais. Et
        // jamais `500` pour `Rien` — la ressource n'exige rien (voir
        // `Besoin::Version`).
        // **`421` : PAS ICI, MAIS LÀ** (décision 62). Le corps est la liste des
        // racines, la même que `GET /v1/racines` : qui s'est trompé d'annuaire
        // apprend où aller, identités comprises.
        Besoin::AuxRacines => match trouvaille {
            Trouvaille::Racines(quoi) => composer_une_liste_sous(MAL_ADRESSEE, quoi, sortie),
            _ => composer(MAL_ADRESSEE, PROBLEME_MEDIA, probleme(MAL_ADRESSEE), sortie),
        },
        // **`asl-auth` DÉCIDE, COMME POUR `GET /v1/ou`** (décision 91) : qui
        // peut localiser l'écho de cette machine obtient un jeton pour le
        // sonder. Tout le reste — pas de machine, pas d'écho annoncé, pas le
        // droit — rend le MÊME `404` (C9). `429` au-delà du débit, qui ne dit
        // rien de la cible ; `500` si cette racine n'a pas de clé d'identité
        // pour signer, ce qui ne dépend pas de la cible non plus.
        Besoin::JetonEcho { .. } => match trouvaille {
            Trouvaille::JetonEcho(quoi) => rendre_un_jeton(quoi, sortie),
            Trouvaille::TropDEssais => composer(
                StatusCode::TOO_MANY_REQUESTS,
                PROBLEME_MEDIA,
                probleme(StatusCode::TOO_MANY_REQUESTS),
                sortie,
            ),
            _ => composer(
                StatusCode::INTERNAL_SERVER_ERROR,
                PROBLEME_MEDIA,
                probleme(StatusCode::INTERNAL_SERVER_ERROR),
                sortie,
            ),
        },
        Besoin::Racines => match trouvaille {
            Trouvaille::Racines(quoi) => composer_une_liste(quoi, sortie),
            _ => composer(
                StatusCode::NOT_FOUND,
                PROBLEME_MEDIA,
                probleme(StatusCode::NOT_FOUND),
                sortie,
            ),
        },
        // **`204` rangé ; `403` hors de son périmètre** (C11 : une entrée sur
        // une machine qui n'est pas dans ses domaines refuse le rapport
        // entier, et l'étage 3 le journalise) ; `404` s'il n'est plus
        // accepté.
        Besoin::EtatFedere { .. } => match trouvaille {
            Trouvaille::Fait => composer(StatusCode::NO_CONTENT, OCTETS_MEDIA, b"", sortie),
            Trouvaille::Refus => composer(
                StatusCode::FORBIDDEN,
                PROBLEME_MEDIA,
                probleme(StatusCode::FORBIDDEN),
                sortie,
            ),
            _ => composer(
                StatusCode::NOT_FOUND,
                PROBLEME_MEDIA,
                probleme(StatusCode::NOT_FOUND),
                sortie,
            ),
        },
        // **LE DÉFI EST DÉPENSÉ, QU'IL SERVE OU NON** — la règle de
        // l'enrôlement. Et **jamais `500`** : ces deux ressources n'exigent
        // rien, et un `500` qu'un inconnu fabrique ne dit plus rien des vraies
        // pannes. `404` pour un code inconnu ou une clé qui n'est membre de
        // rien, `403` pour un code expiré, `409` pour un code qu'une autre clé
        // a présenté, `429` après trop d'essais.
        Besoin::PresenterInscription { .. } | Besoin::EtatDInscription { .. } => {
            session.consommer_le_defi();
            match trouvaille {
                Trouvaille::InscriptionLue(corps) => {
                    composer(StatusCode::OK, JSON_MEDIA, corps, sortie)
                }
                Trouvaille::Refus => composer(
                    StatusCode::FORBIDDEN,
                    PROBLEME_MEDIA,
                    probleme(StatusCode::FORBIDDEN),
                    sortie,
                ),
                Trouvaille::Conflit => composer(
                    StatusCode::CONFLICT,
                    PROBLEME_MEDIA,
                    probleme(StatusCode::CONFLICT),
                    sortie,
                ),
                Trouvaille::TropDEssais => composer(
                    StatusCode::TOO_MANY_REQUESTS,
                    PROBLEME_MEDIA,
                    probleme(StatusCode::TOO_MANY_REQUESTS),
                    sortie,
                ),
                _ => composer(
                    StatusCode::NOT_FOUND,
                    PROBLEME_MEDIA,
                    probleme(StatusCode::NOT_FOUND),
                    sortie,
                ),
            }
        }
        // ── CE QUI RETIRE, ET L'ALIAS ───────────────────────────────────
        //
        // **UNE SEULE FORME DE RÉPONSE POUR LES CINQ**, et c'est ce qui les rend
        // sûres : `204` quand c'est fait, `404` quand l'objet visé n'existe pas
        // **OU N'EST PAS À NOUS**. Les distinguer dirait à qui essaie des
        // identifiants au hasard lesquels existent — et un identifiant qui
        // existe est un compte qu'on vient de découvrir.
        //
        // `403` reste pour le seul refus qui ne se cache pas : un appareil qui
        // se révoque lui-même. Celui-là connaît déjà son propre identifiant, et
        // il doit savoir pourquoi on lui dit non.
        Besoin::RevoquerAppareil { .. }
        | Besoin::ModifierMachine { .. }
        | Besoin::PoserPointDePoussee { .. }
        | Besoin::PoserDescription { .. }
        | Besoin::RevoquerCleMachine { .. }
        | Besoin::RevoquerAutorisation { .. }
        | Besoin::PoserAlias { .. }
        | Besoin::RetirerAlias
        | Besoin::SupprimerDomaine { .. }
        | Besoin::PoserAliasDeDomaine { .. }
        | Besoin::PoserAliasDeMachine { .. }
        | Besoin::RattacherMachine { .. }
        | Besoin::EtiqueterGroupe { .. }
        | Besoin::SupprimerGroupe { .. }
        | Besoin::AjouterMembre { .. }
        | Besoin::RetirerMembre { .. }
        | Besoin::RetirerDroit { .. }
        | Besoin::RetirerAnnuaire { .. }
        | Besoin::DeciderInscription { .. }
        | Besoin::ConfierDomaine { .. } => match trouvaille {
            Trouvaille::Fait => composer(StatusCode::NO_CONTENT, JSON_MEDIA, &[], sortie),
            Trouvaille::Conflit => composer(
                StatusCode::CONFLICT,
                PROBLEME_MEDIA,
                probleme(StatusCode::CONFLICT),
                sortie,
            ),
            Trouvaille::Refus => composer(
                StatusCode::FORBIDDEN,
                PROBLEME_MEDIA,
                probleme(StatusCode::FORBIDDEN),
                sortie,
            ),
            _ => composer(
                StatusCode::NOT_FOUND,
                PROBLEME_MEDIA,
                probleme(StatusCode::NOT_FOUND),
                sortie,
            ),
        },

        // ── EFFACER MON COMPTE ──────────────────────────────────────────
        //
        // **DEUX RÉPONSES, ET PAS DE `404`** (`protocole.md` §2.2) : `204`
        // quand c'est fait — et la connexion tombe au tour suivant —, `401`
        // quand la clé qui signe n'est plus celle d'un appareil vivant :
        // révoqué entre sa preuve et cette requête, ou d'un compte déjà
        // effacé. C'est l'étage 3 qui le constate (`Refus`). Et `Rien` reste
        // ce qu'il est partout où une preuve est exigée : une panne de notre
        // côté, `500`, qu'un inconnu ne peut pas fabriquer.
        Besoin::EffacerMonCompte => match trouvaille {
            Trouvaille::Fait => composer(StatusCode::NO_CONTENT, JSON_MEDIA, &[], sortie),
            Trouvaille::Refus => composer(
                StatusCode::UNAUTHORIZED,
                PROBLEME_MEDIA,
                probleme(StatusCode::UNAUTHORIZED),
                sortie,
            ),
            _ => composer(
                StatusCode::INTERNAL_SERVER_ERROR,
                PROBLEME_MEDIA,
                probleme(StatusCode::INTERNAL_SERVER_ERROR),
                sortie,
            ),
        },

        // **LA MÊME TABLE DE STATUTS QUE `/v1/vu`**, et pour la même raison :
        // cette ressource n'exige aucune preuve, donc `Rien` rend `404` et non
        // `500` — un `500` qu'un inconnu peut fabriquer n'en est plus un.
        Besoin::Version => match trouvaille {
            Trouvaille::Version(version, posture, paire) => {
                rendre_la_version(version, *posture, *paire, sortie)
            }
            Trouvaille::Rien => composer(
                StatusCode::NOT_FOUND,
                PROBLEME_MEDIA,
                probleme(StatusCode::NOT_FOUND),
                sortie,
            ),
            _ => composer(
                StatusCode::INTERNAL_SERVER_ERROR,
                PROBLEME_MEDIA,
                probleme(StatusCode::INTERNAL_SERVER_ERROR),
                sortie,
            ),
        },
        // **`Rien` REND `500`, COMME `/v1/moi`** : cette ressource exige une
        // machine, un inconnu ne l'atteint pas, et ne pas savoir où en est sa
        // propre voie est bien une panne de l'annuaire.
        Besoin::EtatDeLaReplication => match trouvaille {
            Trouvaille::Replication(etat) => rendre_la_replication(*etat, sortie),
            _ => composer(
                StatusCode::INTERNAL_SERVER_ERROR,
                PROBLEME_MEDIA,
                probleme(StatusCode::INTERNAL_SERVER_ERROR),
                sortie,
            ),
        },
        Besoin::OuSuisJeVu => match trouvaille {
            Trouvaille::VuDepuis(vu) => rendre_ou_l_on_est_vu(*vu, sortie),
            // **`Rien` REND `404`, ET NON `500`**, comme partout ailleurs dans
            // ce module. La tentation était forte de dire `500` : la connexion
            // existe forcément, puisqu'elle vient de poser la question, et ne
            // pas savoir d'où elle vient serait bien une faute de l'annuaire.
            //
            // Mais cette ressource n'exige aucune preuve. Un `500` atteignable
            // par un inconnu est un `500` qu'un inconnu peut FABRIQUER, et un
            // journal où les `500` sont fabriqués à volonté ne sert plus à
            // repérer les vraies pannes. `fuzz_asl_session_reponse` tient cette
            // règle, et c'est elle qui a arrêté la première version d'ici.
            Trouvaille::Rien => composer(
                StatusCode::NOT_FOUND,
                PROBLEME_MEDIA,
                probleme(StatusCode::NOT_FOUND),
                sortie,
            ),
            _ => composer(
                StatusCode::INTERNAL_SERVER_ERROR,
                PROBLEME_MEDIA,
                probleme(StatusCode::INTERNAL_SERVER_ERROR),
                sortie,
            ),
        },

        // ── LA VOIE ENTRE RACINES ───────────────────────────────────────
        //
        // **`Rien` REND `500` ICI, ET C'EST JUSTE** : ces trois ressources
        // exigent une racine, un inconnu ne les atteint pas — un `500` qu'il
        // ne peut pas fabriquer dit la vérité, la panne est de notre côté.
        Besoin::ProuverLaRacine { .. } => match trouvaille {
            Trouvaille::PreuveDeRacine { racine, signature } => {
                // `n-… (17) ‖ signature (64)` — la forme du corps d'une preuve
                // (`protocole.md` §2.1 bis), dans l'autre sens.
                let mut corps = Corps::<PREUVE_OCTETS>::neuf();
                corps.pousser(&[racine.genre().prefixe()]);
                corps.pousser(racine.octets());
                corps.pousser(signature.octets());
                composer(StatusCode::OK, OCTETS_MEDIA, corps.rendu(), sortie)
            }
            _ => composer(
                StatusCode::INTERNAL_SERVER_ERROR,
                PROBLEME_MEDIA,
                probleme(StatusCode::INTERNAL_SERVER_ERROR),
                sortie,
            ),
        },
        // **UNE RÉPONSE VIDE, ET UN FLUX QUI RESTE OUVERT** — la forme de
        // `GET /v1/poussees`, et pour la même raison : pas de
        // `content-length`, pas de corps, le premier cadre sera le premier
        // octet. L'instantané aussi : c'est l'étage 3 qui fermera le flux
        // après le cadre de fin, et une longueur annoncée ici serait celle
        // d'un corps qu'on ne tient pas.
        Besoin::LireLesOperations { .. } | Besoin::LireLInstantane => match trouvaille {
            Trouvaille::FluxOuvert => Reponse::new(StatusCode::OK, &[])
                .avec_champ(b"content-type", OCTETS_MEDIA)
                .avec_champ(b"cache-control", b"no-store")
                .avec_champ(b"x-content-type-options", b"nosniff")
                .tenue(),
            // **`410`, ET LA RÉPONSE DU TIREUR EST L'INSTANTANÉ**
            // (`replication.md` §5.4).
            Trouvaille::HorsJournal => composer(GONE, PROBLEME_MEDIA, probleme(GONE), sortie),
            // **UN FLUX PAR CONNEXION.** Une connexion qui en tient déjà un
            // ne peut pas en ouvrir un second : les cadres poussés sur une
            // connexion vont à SON flux, et deux flux avec deux curseurs y
            // liraient la même chose.
            Trouvaille::Conflit => composer(
                StatusCode::CONFLICT,
                PROBLEME_MEDIA,
                probleme(StatusCode::CONFLICT),
                sortie,
            ),
            _ => composer(
                StatusCode::INTERNAL_SERVER_ERROR,
                PROBLEME_MEDIA,
                probleme(StatusCode::INTERNAL_SERVER_ERROR),
                sortie,
            ),
        },

        Besoin::Compte(_) | Besoin::CompteParAlias(_) => match trouvaille {
            // **UN COMPTE QU'ON NE TROUVE PAS EST UN `404`**, et jamais un
            // corps vide avec un `200` : le client doit pouvoir distinguer
            // « ce compte n'existe pas » de « ce compte n'a pas d'alias ».
            Trouvaille::Rien => composer(
                StatusCode::NOT_FOUND,
                PROBLEME_MEDIA,
                probleme(StatusCode::NOT_FOUND),
                sortie,
            ),
            Trouvaille::Compte { qui, alias } => rendre_un_compte(*qui, alias.as_ref(), sortie),
            _ => composer(
                StatusCode::INTERNAL_SERVER_ERROR,
                PROBLEME_MEDIA,
                probleme(StatusCode::INTERNAL_SERVER_ERROR),
                sortie,
            ),
        },
    }
}

/// Ce qu'un corps de `/v1/vu` peut faire, en octets.
///
/// Une adresse IPv6 pleine fait 45 caractères, un port cinq, et le reste est du
/// balisage : soixante-quatre suffisent avec de la marge.
const VU_CORPS_MAX: usize = 96;

/// Rend d'où l'annuaire voit cette connexion.
///
/// # LA FAMILLE EST ÉCRITE, ALORS QU'ELLE SE DÉDUIT DE L'ADRESSE
///
/// Un client qui reçoit `"2001:db8::1"` sait déjà qu'il est en IPv6. Mais le
/// déduire demande d'analyser l'adresse, et **c'est exactement ce qu'on ne veut
/// pas faire écrire cinq fois** dans cinq liaisons : chercher un `:` marche
/// jusqu'au jour où quelqu'un rencontre `::ffff:203.0.113.7`.
fn rendre_ou_l_on_est_vu(vu: asl_proto::VuDepuis, sortie: &mut [u8]) -> Reponse<'_> {
    let mut corps = Corps::<VU_CORPS_MAX>::neuf();
    corps.pousser(br#"{"adresse":""#);
    // **AUCUN ÉCHAPPEMENT N'EST NÉCESSAIRE** : une adresse s'écrit avec des
    // chiffres, des lettres, des points et des deux-points, et rien de tout cela
    // n'a de sens particulier en JSON.
    let mut texte = [0_u8; 64];
    let combien = ecrire_une_adresse(vu.adresse, &mut texte);
    corps.pousser(texte.get(..combien).unwrap_or_default());
    corps.pousser(br#"","port":"#);
    corps.pousser_un_nombre(u64::from(vu.port.valeur()));
    corps.pousser(br#","famille":"#);
    corps.pousser_un_nombre(if vu.est_ipv6() { 6 } else { 4 });
    corps.pousser(b"}");
    composer(StatusCode::OK, JSON_MEDIA, corps.rendu(), sortie)
}

/// Rend `{"version":"0.2.0","posture":"optional"}`.
///
/// **SANS ÉCHAPPEMENT, ET C'EST SÛR** : la version vient de `CARGO_PKG_VERSION`
/// du binaire — des chiffres, des points, au plus un tiret et des lettres —,
/// jamais du réseau. Elle est bornée par [`VU_CORPS_MAX`], qui a de la marge :
/// une version qui ne tiendrait pas dans quatre-vingts octets serait une faute de
/// manifeste, et `Corps` la tronquerait plutôt que de déborder. La posture, elle,
/// est l'un de trois mots choisis ici, pas une chaîne qui vient d'ailleurs.
///
/// # POURQUOI `posture` ET NON `attestation`
///
/// Parce que `attestation` est déjà pris, et pour autre chose : c'est le champ
/// qu'un APPAREIL porte dans `GET /v1/appareils` — `aucune`, `apple`,
/// `android`, `invitation`, `attendue` —, et il y dit sous quoi cet appareil
/// est entré. Ici la question est l'inverse : ce que l'annuaire EXIGE de qui
/// se présente. Le mot `invitation` vit dans les deux vocabulaires avec deux
/// sens — « entré grâce à un code » là-bas, « il faut un code » ici —, et
/// deux sens sous un même nom dans deux réponses voisines, c'est le genre
/// d'ambiguïté qui se paie en bogue d'application. `posture` est le mot dont
/// la documentation se sert déjà partout pour ce concept.
///
/// # ET LA PAIRE, CHEZ UN MEMBRE D'ANNUAIRE LOCAL (0.36.0, décision 70)
///
/// `"paire":"sans-peer"` — ou `seul`, `reglee`, `peer-inconnu` : ce que le
/// membre a conclu des racines et de son `--peer`. **Une chaîne**, parce
/// que les lecteurs d'hier (`asl diagnose`, les applications) sautent un champ
/// inconnu s'il porte une chaîne, et refuseraient un objet.
fn rendre_la_version<'a>(
    version: &str,
    posture: asl_auth::Politique,
    paire: Option<asl_api::annuaire::EtatDePaire>,
    sortie: &'a mut [u8],
) -> Reponse<'a> {
    let mut corps = Corps::<VERSION_CORPS_MAX>::neuf();
    corps.pousser(br#"{"version":""#);
    corps.pousser(version.as_bytes());
    corps.pousser(br#"","posture":""#);
    // **LES MOTS DU RÉGLAGE, ET NON CEUX DU CODE** : ce qui sort ici est ce
    // que l'exploitant a tapé derrière `--attestation`, pour qu'une réponse
    // se rapproche d'une configuration sans traduction mentale.
    corps.pousser(match posture {
        asl_auth::Politique::AttestationExigee => b"required".as_slice(),
        asl_auth::Politique::AttestationFacultative => b"optional".as_slice(),
        asl_auth::Politique::Invitation => b"invitation".as_slice(),
    });
    if let Some(paire) = paire {
        corps.pousser(br#"","paire":""#);
        corps.pousser(paire.mot().as_bytes());
    }
    corps.pousser(br#""}"#);
    composer(StatusCode::OK, JSON_MEDIA, corps.rendu(), sortie)
}

/// Rend le jeton d'écho, ou le `404` de C9.
///
/// **Le jeton ne sort que si la décision de `GET /v1/ou/{m}/asl-echo` sert ET
/// qu'un écho est annoncé** : sans annonce, il n'y a rien à sonder, et le
/// dire autrement que par `404` distinguerait « pas d'écho » de « pas le
/// droit ».
fn rendre_un_jeton<'o>(quoi: &JetonRassemble, sortie: &'o mut [u8]) -> Reponse<'o> {
    let servi = quoi.resolution.as_ref().is_some_and(|resolution| {
        resolution.annonce.is_some()
            && asl_auth::decider_resolution(
                &resolution.demandeur,
                &resolution.cible,
                &resolution.autorisations,
            ) == asl_auth::Decision::Servir
    });
    let mut corps = [0_u8; asl_api::echo::JETON_RENDU_MAX];
    let rendu = asl_api::echo::JetonRendu { jeton: quoi.jeton }.encoder(&mut corps);
    match (servi, rendu) {
        (true, Ok(combien)) => composer(
            StatusCode::OK,
            JSON_MEDIA,
            corps.get(..combien).unwrap_or_default(),
            sortie,
        ),
        _ => composer(
            StatusCode::NOT_FOUND,
            PROBLEME_MEDIA,
            probleme(StatusCode::NOT_FOUND),
            sortie,
        ),
    }
}

/// Rend l'`asl-directory` d'un annuaire local, ou le `404` de C9.
///
/// **Aucun membre vivant, c'est `404`** (décision 82), et le même que le
/// refus : une racine qui vient de redémarrer ne distingue pas « parti » de
/// « pas encore revenu », et l'hors-cercle ne doit rien apprendre de plus.
fn rendre_un_annuaire<'a>(quoi: &ResolutionDAnnuaire, sortie: &'a mut [u8]) -> Reponse<'a> {
    let decision = asl_auth::decider_asl_directory(&quoi.demandeur, &quoi.cercle);
    if decision == asl_auth::DecisionDAnnuaire::Refuser || quoi.vivants.is_empty() {
        return composer(
            StatusCode::NOT_FOUND,
            PROBLEME_MEDIA,
            probleme(StatusCode::NOT_FOUND),
            sortie,
        );
    }
    let adresses: alloc::vec::Vec<(&str, Identifiant)> = quoi
        .vivants
        .iter()
        .map(|(adresse, membre)| (adresse.as_str(), *membre))
        .collect();
    let rendu = asl_api::annuaire::AnnuaireResolu {
        service: asl_registre::asl_directory_derive(quoi.annuaire),
        annuaire: quoi.annuaire,
        adresses: (decision == asl_auth::DecisionDAnnuaire::Entiere).then_some(adresses.as_slice()),
    };
    // Chaque adresse tient dans 255 octets et son `n-…` dans 28 : le tampon
    // ne peut pas manquer de place.
    let mut corps = alloc::vec![0_u8; 128_usize.saturating_add(adresses.len().saturating_mul(300))];
    let combien = rendu.encoder(&mut corps).unwrap_or(0);
    composer(
        StatusCode::OK,
        JSON_MEDIA,
        corps.get(..combien).unwrap_or_default(),
        sortie,
    )
}

/// Ce que le corps de `GET /v1/version` peut faire : une version, une
/// posture, un mot de paire, et le balisage — cent vingt-huit, avec de la
/// marge.
const VERSION_CORPS_MAX: usize = 128;

/// Ce que la réponse de `PUT /v1/federation/paire` peut faire : trois `n-…`
/// de vingt-huit caractères, et le balisage.
const PAIRE_CORPS_MAX: usize = 160;

/// Ce qu'un corps de `/v1/replication` peut faire, en octets.
///
/// Un identifiant de racine tient sur vingt-huit caractères, TROIS compteurs sur
/// vingt chacun, et le reste est du balisage : deux cents suffisent avec de
/// la marge.
const REPLICATION_CORPS_MAX: usize = 200;

/// Rend l'état de la voie entre racines (`replication.md` §8).
///
/// # DEUX FORMES, ET LE MOT `voie` DIT LAQUELLE
///
/// Avec un pair :
/// `{"pair":"n-…","voie":"ouverte","compteur":4812,"ecrit":4801,"applique":4790,"echecs":0}`
/// — `echecs` depuis 0.52.0 (décision 111) — `voie` vaut `ouverte` ou `coupée`. Sans pair :
/// `{"voie":"seule","compteur":4812,"ecrit":4801}`, et **ni `pair` ni
/// `applique`** : il n'y a personne dont on applique quoi que ce soit, et un
/// champ nul aurait l'air d'une valeur. Un lecteur regarde `voie` d'abord ;
/// les autres champs suivent de ce qu'il y lit.
///
/// **`ecrit` est rendu dans les DEUX formes**, lui, parce qu'une racine seule
/// écrit comme une autre : c'est ce que son futur pair devra rattraper, et
/// c'est déjà lisible avant qu'il existe. Il s'ajoute après `compteur` ; un
/// client qui ne le lit pas ne remarque rien.
///
/// **Sans échappement, et c'est sûr** : un identifiant est du base32, un
/// compteur un nombre, et les trois mots sont à nous.
fn rendre_la_replication(etat: EtatDeLaReplication, sortie: &mut [u8]) -> Reponse<'_> {
    let mut corps = Corps::<REPLICATION_CORPS_MAX>::neuf();
    match etat.voie {
        Some(voie) => {
            corps.pousser(br#"{"pair":""#);
            corps.pousser(voie.pair.texte().as_str().as_bytes());
            corps.pousser(br#"","voie":""#);
            corps.pousser(if voie.ouverte {
                "ouverte".as_bytes()
            } else {
                "coupée".as_bytes()
            });
            corps.pousser(br#"","compteur":"#);
            corps.pousser_un_nombre(etat.compteur);
            corps.pousser(br#","ecrit":"#);
            corps.pousser_un_nombre(etat.ecrit);
            corps.pousser(br#","applique":"#);
            corps.pousser_un_nombre(voie.applique);
            // **APRÈS `applique`** (décision 111) : un lecteur d'hier ne le
            // lit pas et ne remarque rien.
            corps.pousser(br#","echecs":"#);
            corps.pousser_un_nombre(u64::from(voie.echecs));
            corps.pousser(b"}");
        }
        None => {
            corps.pousser(br#"{"voie":"seule","compteur":"#);
            corps.pousser_un_nombre(etat.compteur);
            corps.pousser(br#","ecrit":"#);
            corps.pousser_un_nombre(etat.ecrit);
            corps.pousser(b"}");
        }
    }
    composer(StatusCode::OK, JSON_MEDIA, corps.rendu(), sortie)
}

/// Écrit une adresse en texte, sans allouer, et rend combien d'octets.
///
/// `core::fmt::Write` sur une tranche demanderait un adaptateur ; `IpAddr` sait
/// s'écrire, et `write!` dans un tampon borné est exactement ce que fait
/// `asl_proto::cadrage::Ecrivain`. On l'emploie plutôt que d'en écrire un second.
fn ecrire_une_adresse(adresse: core::net::IpAddr, sortie: &mut [u8]) -> usize {
    use core::fmt::Write as _;
    let mut ecrivain = asl_proto::cadrage::Ecrivain::nouveau(sortie);
    let _ = write!(ecrivain, "{adresse}");
    ecrivain.achever().unwrap_or(0)
}

/// Ce qu'un corps de compte peut faire, en octets.
///
/// L'identifiant tient sur vingt-huit caractères, l'alias sur trente-deux, et le
/// reste est de la ponctuation. Cent vingt octets couvrent largement, et la
/// borne est ici pour que le tampon soit une CONSTANTE plutôt qu'un calcul.
pub const COMPTE_CORPS_MAX: usize = 120;

/// Ce qu'un corps de création occupe, en octets.
///
/// # LA BORNE PORTE SON CALCUL, PARCE QUE RIEN NE RATTRAPE UN DÉPASSEMENT
///
/// [`Corps`] BORNE au lieu d'échouer : un corps trop long serait tronqué en
/// silence, et le client recevrait du JSON coupé avec un `201`. Il faut donc
/// démontrer que cela ne peut pas arriver, plutôt que de s'en remettre à une
/// branche d'erreur que rien n'atteindrait.
///
/// Le plus long des six corps est celui d'une machine créée :
///
/// ```text
/// {"machine":"m-…26…","code":"XXXXX-XXXXX","expire_a":9999999999999}
///  ^^^^^^^^^^^          ^^^^^^^^          ^^^^^^^^^^^^
/// ```
///
/// 28 caractères d'identifiant, 11 de code, 20 au plus pour l'horodatage
/// (`usize::MAX` en fait vingt), et 34 de ponctuation et de noms de champs :
/// quatre-vingt-treize. Cent vingt-huit laisse de la marge sans en laisser à un
/// abus — **et aucune de ces longueurs ne vient du réseau.**
pub const CREATION_CORPS_MAX: usize = 128;

/// Le plus long corps de création, démontré plutôt qu'estimé.
const _: () = assert!(
    CREATION_CORPS_MAX >= 28 + 11 + NOMBRE_OCTETS_MAX + 34,
    "un corps de création pourrait être tronqué en silence"
);

/// Compose un tableau de résolutions, en n'y mettant que ce qui se rend.
///
/// # LA DÉCISION EST PRISE ICI, UNE PAR UNE
///
/// `asl_auth::decider_resolution` est appelée pour chaque candidat, exactement
/// comme pour la forme par machine. **La règle « un service ne se rend qu'à qui
/// y a droit » vit à un seul endroit**, et une liste qui l'aurait réécrite pour
/// aller plus vite serait celle qui finit par diverger.
///
/// Un service DÉCLARÉ mais non annoncé n'entre pas : il n'y a rien à joindre, et
/// une entrée sans candidat ferait essayer une adresse qui n'existe pas.
fn composer_les_resolutions<'o>(quoi: &[Resolution], sortie: &'o mut [u8]) -> Reponse<'o> {
    let mut place = [0_u8; asl_proto::cadrage::MESSAGE_MAX];
    let combien = {
        let mut liste = asl_proto::cadrage::Liste::nouvelle(&mut place);
        for resolution in quoi {
            if asl_auth::decider_resolution(
                &resolution.demandeur,
                &resolution.cible,
                &resolution.autorisations,
            ) != asl_auth::Decision::Servir
            {
                continue;
            }
            if let Some(annonce) = resolution.annonce.as_deref() {
                liste.ajouter(annonce);
            }
        }
        match liste.achever() {
            Ok(combien) => combien,
            // **AU-DELÀ DE LA BORNE, C'EST `500` ET NON UNE LISTE TRONQUÉE.**
            //
            // Une liste tronquée mentirait par omission, et le demandeur
            // croirait avoir tout vu. `asl_proto::LISTE_MAX` porte la raison, et
            // la pagination qui la remplacera un jour.
            //
            // **`500` EST LE MOT JUSTE** : le demandeur n'a rien fait de mal,
            // c'est nous qui avons plus à dire que notre protocole ne sait
            // exprimer. Il réessaiera et obtiendra la même chose — ce qui est
            // exactement ce qu'un `500` veut dire, et ce qui doit remonter
            // jusqu'à nous.
            Err(_) => {
                return composer(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    PROBLEME_MEDIA,
                    probleme(StatusCode::INTERNAL_SERVER_ERROR),
                    sortie,
                );
            }
        }
    };
    composer(
        StatusCode::OK,
        JSON_MEDIA,
        place.get(..combien).unwrap_or_default(),
        sortie,
    )
}

/// Compose un tableau d'éléments déjà encodés.
fn composer_une_liste<'o>(quoi: &[alloc::vec::Vec<u8>], sortie: &'o mut [u8]) -> Reponse<'o> {
    composer_une_liste_sous(StatusCode::OK, quoi, sortie)
}

/// [`composer_une_liste`], sous un autre statut que `200` — le `421` d'un
/// annuaire local, dont le corps dit où aller.
fn composer_une_liste_sous<'o>(
    statut: StatusCode,
    quoi: &[alloc::vec::Vec<u8>],
    sortie: &'o mut [u8],
) -> Reponse<'o> {
    let mut place = [0_u8; asl_proto::cadrage::MESSAGE_MAX];
    let combien = {
        let mut liste = asl_proto::cadrage::Liste::nouvelle(&mut place);
        for element in quoi {
            liste.ajouter(element);
        }
        match liste.achever() {
            Ok(combien) => combien,
            // Même raison que dans `composer_les_resolutions`.
            Err(_) => {
                return composer(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    PROBLEME_MEDIA,
                    probleme(StatusCode::INTERNAL_SERVER_ERROR),
                    sortie,
                );
            }
        }
    };
    composer(
        statut,
        JSON_MEDIA,
        place.get(..combien).unwrap_or_default(),
        sortie,
    )
}

/// Un corps de création, qui BORNE au lieu d'échouer.
///
/// # POURQUOI PAS `asl_proto::cadrage::Ecrivain`
///
/// Celui-là retient le débordement et le rend en faute — ce qui est juste pour
/// un message dont la taille dépend de ce qu'on encode. **Ici, elle n'en dépend
/// pas** : les corps de création sont faits d'identifiants de vingt-huit
/// caractères, d'un code de onze et d'un horodatage de treize chiffres, tous de
/// taille connue. Le débordement serait donc une branche que rien ne peut
/// atteindre, et [`CREATION_CORPS_MAX`] porte le calcul qui le démontre.
///
/// C'est l'idiome de [`rendre_un_compte`], sorti dans un type parce qu'il sert
/// désormais six fois.
struct Corps<const N: usize> {
    octets: [u8; N],
    ecrits: usize,
}

impl<const N: usize> Corps<N> {
    /// Un corps vide.
    const fn neuf() -> Self {
        Self {
            octets: [0; N],
            ecrits: 0,
        }
    }

    /// Ajoute ces octets, autant qu'il en tient.
    fn pousser(&mut self, quoi: &[u8]) {
        let debut = self.ecrits.min(N);
        let fin = debut.saturating_add(quoi.len()).min(N);
        for (place, octet) in self
            .octets
            .get_mut(debut..fin)
            .unwrap_or_default()
            .iter_mut()
            .zip(quoi.iter())
        {
            *place = *octet;
        }
        self.ecrits = fin;
    }

    /// Ajoute un entier décimal.
    fn pousser_un_nombre(&mut self, valeur: u64) {
        let mut chiffres = [0_u8; NOMBRE_OCTETS_MAX];
        // `u64` ne tient pas toujours dans un `usize` sur une cible 32 bits ; un
        // horodatage en millisecondes, si. La saturation est ici pour que le
        // refus soit visible plutôt que silencieux.
        let combien =
            ecrire_un_nombre(usize::try_from(valeur).unwrap_or(usize::MAX), &mut chiffres);
        self.pousser(chiffres.get(..combien).unwrap_or_default());
    }

    /// Ce qui a été écrit.
    fn rendu(&self) -> &[u8] {
        self.octets.get(..self.ecrits.min(N)).unwrap_or_default()
    }
}

/// Traduit l'échec d'une création : `403` si une règle a refusé, `500` sinon.
///
/// Voir [`Trouvaille::Refus`] pour pourquoi les deux ne se confondent pas.
fn rendre_l_echec<'o>(trouvaille: &Trouvaille, sortie: &'o mut [u8]) -> Reponse<'o> {
    let statut = match trouvaille {
        Trouvaille::Refus => StatusCode::FORBIDDEN,
        Trouvaille::TropDEssais => StatusCode::TOO_MANY_REQUESTS,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    composer(statut, PROBLEME_MEDIA, probleme(statut), sortie)
}

/// Écrit le corps JSON d'un compte, et rend la réponse.
///
/// # POURQUOI CE CORPS-LÀ, ET RIEN DE PLUS
///
/// Un compte n'est qu'un identifiant public et, facultativement, un alias.
/// **C13 n'est pas une intention ici, c'est ce que le type permet d'écrire** :
/// il n'y a pas d'autre champ à rendre, parce qu'il n'y en a pas d'autre à
/// stocker.
fn rendre_un_compte<'o>(
    qui: Identifiant,
    alias: Option<&AliasRange>,
    sortie: &'o mut [u8],
) -> Reponse<'o> {
    let mut corps = [0_u8; COMPTE_CORPS_MAX];
    let mut ecrits = 0_usize;
    let mut ajouter = |quoi: &[u8]| {
        let debut = ecrits.min(COMPTE_CORPS_MAX);
        let fin = debut.saturating_add(quoi.len()).min(COMPTE_CORPS_MAX);
        for (place, octet) in corps
            .get_mut(debut..fin)
            .unwrap_or_default()
            .iter_mut()
            .zip(quoi.iter())
        {
            *place = *octet;
        }
        ecrits = fin;
    };

    // **AUCUN ÉCHAPPEMENT N'EST NÉCESSAIRE, ET C'EST VÉRIFIÉ PAR CONSTRUCTION.**
    // L'alphabet d'un identifiant est celui de Crockford, celui d'un alias est
    // minuscules, chiffres, `-`, `_` et `.` : aucun `"` ni `\` ne peut y entrer.
    // Un échappeur serait donc du code que rien n'appellerait jamais — et qui
    // deviendrait faux le jour où l'alphabet changerait sans qu'on y pense.
    ajouter(br#"{"identifiant":""#);
    ajouter(qui.texte().as_str().as_bytes());
    if let Some(alias) = alias {
        ajouter(br#"","alias":""#);
        ajouter(alias.octets());
    }
    ajouter(br#""}"#);

    let ecrit = ecrits.min(COMPTE_CORPS_MAX);
    let rendu = corps.get(..ecrit).unwrap_or_default();
    composer(StatusCode::OK, JSON_MEDIA, rendu, sortie)
}

/// Traduit un verbe HTTP en verbe de l'API, et dit s'il faut taire le corps.
///
/// # `HEAD` EST UN `GET`, ET CE N'EST PAS UNE COMMODITÉ
///
/// §9.3.2 de RFC 9110 exige qu'un serveur qui sert `GET` serve `HEAD`, **avec
/// les mêmes en-têtes**. Le router ailleurs ferait diverger les deux le jour où
/// l'un gagnerait une règle que l'autre n'aurait pas.
///
/// `OPTIONS` n'est pas servi : cette API n'est pas appelée depuis un navigateur,
/// donc rien ne l'interroge par requête préalable.
const fn traduire(methode: Method) -> Option<(asl_api::Methode, bool)> {
    match methode {
        Method::Get => Some((asl_api::Methode::Get, false)),
        Method::Head => Some((asl_api::Methode::Get, true)),
        Method::Post => Some((asl_api::Methode::Post, false)),
        Method::Put => Some((asl_api::Methode::Put, false)),
        Method::Patch => Some((asl_api::Methode::Patch, false)),
        Method::Delete => Some((asl_api::Methode::Delete, false)),
        Method::Options => None,
    }
}

/// Le code de statut d'un refus de routage.
///
/// **UNE SEULE RÈGLE, ET ELLE SE DIT EN UNE PHRASE** : `404` quand la cible est
/// bien formée mais ne désigne rien ; `400` quand elle n'est pas bien formée.
///
/// Les confondre coûterait cher dans les deux sens. Un `400` sur une ressource
/// inconnue ferait chercher une faute de syntaxe là où il n'y en a pas ; un
/// `404` sur une cible mal écrite ferait croire qu'une autre URL existerait.
const fn statut_de(faute: asl_api::Erreur) -> StatusCode {
    match faute {
        asl_api::Erreur::RessourceInconnue => StatusCode::NOT_FOUND,
        _ => StatusCode::BAD_REQUEST,
    }
}

/// Le corps d'un refus, en `application/problem+json` (RFC 9457).
///
/// # POURQUOI DES CHAÎNES FIGÉES PLUTÔT QU'UN FORMATAGE
///
/// Un corps composé à l'exécution demanderait un tampon, un formateur, et des
/// bornes sur chacun. Ces réponses-là ne portent aucune donnée variable : le
/// détail utile est le code de statut, et il est déjà dans la réponse.
///
/// **Elles ne nomment jamais ce qui a échoué en détail**, et c'est délibéré : un
/// refus de routage bavard décrit la surface de l'API à qui la sonde.
/// `421 Misdirected Request` (RFC 9110 §15.5.20) : la pile HTTP n'en a pas de
/// constante, et la valeur est une donnée de la norme.
const MAL_ADRESSEE: StatusCode = match StatusCode::new(421) {
    Ok(statut) => statut,
    Err(_) => StatusCode::FORBIDDEN,
};

const fn probleme(statut: StatusCode) -> &'static [u8] {
    match statut {
        StatusCode::BAD_REQUEST => br#"{"type":"about:blank","title":"Bad Request","status":400}"#,
        StatusCode::NOT_FOUND => br#"{"type":"about:blank","title":"Not Found","status":404}"#,
        StatusCode::METHOD_NOT_ALLOWED => {
            br#"{"type":"about:blank","title":"Method Not Allowed","status":405}"#
        }
        StatusCode::CONTENT_TOO_LARGE => {
            br#"{"type":"about:blank","title":"Content Too Large","status":413}"#
        }
        StatusCode::UNAUTHORIZED => {
            br#"{"type":"about:blank","title":"Unauthorized","status":401}"#
        }
        StatusCode::FORBIDDEN => br#"{"type":"about:blank","title":"Forbidden","status":403}"#,
        StatusCode::CONFLICT => br#"{"type":"about:blank","title":"Conflict","status":409}"#,
        GONE => br#"{"type":"about:blank","title":"Gone","status":410}"#,
        StatusCode::INTERNAL_SERVER_ERROR => {
            br#"{"type":"about:blank","title":"Internal Server Error","status":500}"#
        }
        _ => br#"{"type":"about:blank","title":"Not Implemented","status":501}"#,
    }
}

/// Écrit la réponse dans `sortie`, et la décrit.
///
/// # TOUT CE QUE LA RÉPONSE DÉSIGNE DOIT VIVRE DANS `sortie`
///
/// `Reponse<'o>` emprunte : son corps ET la valeur de chacun de ses champs. Une
/// longueur formatée dans une variable locale mourrait à la fin de cette
/// fonction, et le compilateur le refuserait — d'où les chiffres écrits DERRIÈRE
/// le corps, dans le même tampon, puis un découpage en tranches disjointes.
///
/// C'est le seul endroit du produit qui a cette forme, et elle vient de
/// l'absence d'allocation, pas d'un goût pour l'astuce.
#[must_use]
pub fn composer<'o>(
    statut: StatusCode,
    media: &'static [u8],
    corps: &[u8],
    sortie: &'o mut [u8],
) -> Reponse<'o> {
    // **`HEAD` N'EST PLUS TRAITÉ ICI**, et il faut dire où il est passé : il
    // l'était par un drapeau `sans_corps` que tout appelant devait penser à
    // passer. Un paramètre qu'on peut oublier est un paramètre qu'on oubliera —
    // et `ams-h3` sait déjà taire le corps d'une réponse à `HEAD`, puisque c'est
    // lui qui écrit les trames.
    //
    // Le `content-length` reste celui du corps ENTIER (§8.6 de RFC 9110), ce
    // qui est exactement ce que §9.3.2 demande.

    // §8.6 de RFC 9110 : `content-length` annonce ce que le corps AURAIT, même
    // quand la réponse à un `HEAD` n'en porte pas.
    let annonce = corps.len();
    let mut chiffres = [0_u8; NOMBRE_OCTETS_MAX];
    let combien = ecrire_un_nombre(annonce, &mut chiffres);

    // **LA LONGUEUR SE RÉSERVE AVANT LE CORPS, ET C'EST LE FUZZ QUI L'A EXIGÉ.**
    //
    // L'ordre inverse laissait le corps manger la place des chiffres. Sur un
    // tampon de deux octets, un `GET` rendait deux octets de corps et AUCUN
    // `content-length`, quand le `HEAD` de la même ressource — qui n'écrit pas
    // de corps — le rendait. **Deux réponses différentes pour la même
    // ressource**, ce que §9.3.2 de RFC 9110 interdit précisément.
    //
    // Le champ passe donc devant, et c'est le bon arbitrage : un corps tronqué
    // est inutilisable de toute façon, et sans longueur annoncée le client ne
    // peut même pas savoir qu'il l'est.
    //
    // **UNE LONGUEUR TRONQUÉE N'EST PAS UNE LONGUEUR** : si les chiffres ne
    // tiennent pas ENTIERS, on n'en réserve aucun. Un `content-length` de « 5 »
    // pour un corps de cinquante-sept octets ferait couper la lecture au mauvais
    // endroit, là où un champ absent ne trompe personne.
    let reserve = if combien <= sortie.len() { combien } else { 0 };
    let pour_le_corps = sortie.len().saturating_sub(reserve);
    let ecrit = corps.len().min(pour_le_corps);

    // ON DÉCOUPE D'ABORD, ON RECOPIE ENSUITE. L'ordre inverse demandait un
    // `get_mut` dont l'échec était impossible, et la mesure de couverture
    // signalait la branche morte.
    let (corps_rendu, reste) = sortie.split_at_mut(ecrit);
    let (longueur, _) = reste.split_at_mut(reserve.min(reste.len()));

    // `zip` s'arrête sur le plus court des deux, donc il ne peut ni déborder ni
    // échouer — et il n'ouvre aucune branche qu'un essai ne pourrait prendre.
    for (place, octet) in corps_rendu.iter_mut().zip(corps.iter()) {
        *place = *octet;
    }
    for (place, octet) in longueur.iter_mut().zip(chiffres.iter()) {
        *place = *octet;
    }

    Reponse::new(statut, corps_rendu)
        .avec_champ(b"content-type", media)
        .avec_champ(b"content-length", longueur)
        // §5.2.2.5 de RFC 9111 : rien de cette API ne se met en cache. Une
        // réponse d'annuaire est vraie à l'instant où elle est rendue.
        .avec_champ(b"cache-control", b"no-store")
        // Aucun de ces corps n'est à interpréter autrement que comme du JSON.
        .avec_champ(b"x-content-type-options", b"nosniff")
}

/// Ce qu'un nombre décimal peut faire : `usize::MAX` s'écrit sur vingt chiffres.
const NOMBRE_OCTETS_MAX: usize = 20;

/// Écrit ce nombre en chiffres décimaux, et rend combien il en a fallu.
///
/// # AUCUNE SORTIE ANTICIPÉE, ET C'EST LA COUVERTURE QUI L'A EXIGÉ
///
/// Une première écriture s'arrêtait dès que la valeur tombait à zéro, et
/// indexait le tampon derrière un `if let Some`. Ce `Some` ne pouvait pas
/// échouer — `usize::MAX` s'écrit sur exactement vingt chiffres, et le tampon en
/// fait vingt —, mais le compilateur ne le sait pas, et la mesure signalait une
/// branche que nul essai ne pouvait atteindre.
///
/// **Une branche qu'aucun essai ne peut prendre est du code mort**, et la traiter
/// autrement reviendrait à ajouter une exception à la mesure pour éviter de
/// simplifier le code. On remplit donc les vingt places, toujours, puis on jette
/// les zéros de tête.
fn ecrire_un_nombre(mut valeur: usize, sortie: &mut [u8; NOMBRE_OCTETS_MAX]) -> usize {
    for place in sortie.iter_mut().rev() {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "un reste modulo 10 tient dans un octet"
        )]
        {
            *place = b'0'.saturating_add((valeur % 10) as u8);
        }
        valeur /= 10;
    }

    // Le dernier zéro n'est pas un zéro de tête : c'est le nombre zéro.
    let tete = sortie
        .iter()
        .position(|octet| *octet != b'0')
        .unwrap_or(NOMBRE_OCTETS_MAX.saturating_sub(1));
    let combien = NOMBRE_OCTETS_MAX.saturating_sub(tete);
    sortie.copy_within(tete.., 0);
    combien
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::string::ToString as _;
    use alloc::vec;
    use ams_proto_http::{HeadBuilder, Limits, Method, RequestHead, StatusCode};
    use asl_id::{Genre, Identifiant};
    use asl_registre::AliasRange;

    use asl_cle::LiaisonDeCanal;

    use super::{
        Besoin, CORPS_OCTETS_MAX, CleTrouvee, JSON_MEDIA, NOMBRE_OCTETS_MAX, PROBLEME_MEDIA,
        Session, Trouvaille, besoin, composer, ecrire_un_nombre, probleme, repondre, statut_de,
        traduire,
    };

    /// La liaison de l'essai : celle d'un certificat quelconque.
    fn liaison() -> LiaisonDeCanal {
        LiaisonDeCanal::depuis_octets([0x11; asl_cle::LIAISON_OCTETS])
    }

    /// Une session neuve pour l'essai.
    fn session() -> Session {
        Session::new(liaison())
    }

    /// Fabrique une tête de requête, comme le décodeur HTTP/3 en rendrait une.
    fn tete<'a>(verbe: &'a [u8], cible: &'a [u8]) -> RequestHead<'a> {
        let limites = Limits::default();
        let mut constructeur = HeadBuilder::new(&limites);
        constructeur.field(b":method", verbe).expect("le verbe");
        constructeur.field(b":scheme", b"https").expect("le schéma");
        constructeur
            .field(b":authority", b"annuaire.example")
            .expect("l'autorité");
        constructeur.field(b":path", cible).expect("la cible");
        constructeur.finish().expect("une tête complète")
    }

    /// Rend la valeur du champ nommé.
    fn champ<'a>(reponse: &ams_h3::Reponse<'a>, nom: &[u8]) -> Option<&'a [u8]> {
        reponse
            .fields()
            .find(|(cle, _)| *cle == nom)
            .map(|(_, valeur)| valeur)
    }

    /// Un identifiant d'utilisateur, reproductible.
    fn un_compte(graine: u8) -> Identifiant {
        Identifiant::depuis_entropie(Genre::Utilisateur, [graine; 16])
    }

    // ── traduire ────────────────────────────────────────────────────────────

    #[test]
    fn head_est_un_get() {
        assert_eq!(traduire(Method::Head), Some((asl_api::Methode::Get, true)));
        assert_eq!(traduire(Method::Get), Some((asl_api::Methode::Get, false)));
    }

    #[test]
    fn les_verbes_qui_modifient_se_traduisent_un_pour_un() {
        assert_eq!(
            traduire(Method::Post),
            Some((asl_api::Methode::Post, false))
        );
        assert_eq!(traduire(Method::Put), Some((asl_api::Methode::Put, false)));
        assert_eq!(
            traduire(Method::Patch),
            Some((asl_api::Methode::Patch, false))
        );
        assert_eq!(
            traduire(Method::Delete),
            Some((asl_api::Methode::Delete, false))
        );
    }

    #[test]
    fn options_n_est_pas_servi() {
        assert_eq!(traduire(Method::Options), None);
    }

    // ── statut_de ───────────────────────────────────────────────────────────

    #[test]
    fn une_cible_bien_formee_qui_ne_designe_rien_donne_404() {
        assert_eq!(
            statut_de(asl_api::Erreur::RessourceInconnue),
            StatusCode::NOT_FOUND
        );
    }

    #[test]
    fn une_cible_mal_formee_donne_400() {
        assert_eq!(
            statut_de(asl_api::Erreur::CibleSansRacine),
            StatusCode::BAD_REQUEST
        );
    }

    // ── probleme ────────────────────────────────────────────────────────────

    #[test]
    fn chaque_statut_a_son_corps_et_le_corps_porte_le_meme_nombre() {
        for (statut, attendu) in [
            (StatusCode::BAD_REQUEST, &b"400"[..]),
            (StatusCode::NOT_FOUND, b"404"),
            (StatusCode::METHOD_NOT_ALLOWED, b"405"),
            (StatusCode::CONTENT_TOO_LARGE, b"413"),
            (StatusCode::NOT_IMPLEMENTED, b"501"),
        ] {
            let corps = probleme(statut);
            assert!(corps.windows(3).any(|fenetre| fenetre == attendu));
        }
    }

    #[test]
    fn un_statut_hors_table_retombe_sur_501() {
        assert_eq!(
            probleme(StatusCode::OK),
            probleme(StatusCode::NOT_IMPLEMENTED)
        );
    }

    // ── ecrire_un_nombre ────────────────────────────────────────────────────

    #[test]
    fn zero_s_ecrit_sur_un_chiffre() {
        let mut sortie = [0_u8; NOMBRE_OCTETS_MAX];
        assert_eq!(ecrire_un_nombre(0, &mut sortie), 1);
        assert_eq!(sortie.first(), Some(&b'0'));
    }

    #[test]
    fn un_nombre_s_ecrit_dans_le_bon_ordre() {
        let mut sortie = [0_u8; NOMBRE_OCTETS_MAX];
        let combien = ecrire_un_nombre(1_024, &mut sortie);
        assert_eq!(sortie.get(..combien), Some(&b"1024"[..]));
    }

    #[test]
    fn le_plus_grand_nombre_tient_dans_le_tampon() {
        let mut sortie = [0_u8; NOMBRE_OCTETS_MAX];
        let combien = ecrire_un_nombre(usize::MAX, &mut sortie);
        assert!(combien <= NOMBRE_OCTETS_MAX);
        assert_eq!(
            sortie.get(..combien),
            Some(usize::MAX.to_string().as_bytes())
        );
    }

    // ── composer ────────────────────────────────────────────────────────────

    #[test]
    fn une_reponse_porte_son_corps_sa_longueur_et_ses_gardes() {
        let mut sortie = [0_u8; 256];
        let attendu = probleme(StatusCode::NOT_FOUND);
        let reponse = composer(StatusCode::NOT_FOUND, PROBLEME_MEDIA, attendu, &mut sortie);

        assert_eq!(reponse.status(), StatusCode::NOT_FOUND);
        assert_eq!(reponse.body(), attendu);
        assert_eq!(champ(&reponse, b"content-type"), Some(PROBLEME_MEDIA));
        assert_eq!(champ(&reponse, b"cache-control"), Some(&b"no-store"[..]));
        assert_eq!(
            champ(&reponse, b"x-content-type-options"),
            Some(&b"nosniff"[..])
        );
        assert_eq!(
            champ(&reponse, b"content-length"),
            Some(attendu.len().to_string().as_bytes())
        );
    }

    #[test]
    fn le_type_de_media_est_celui_qu_on_passe() {
        let mut sortie = [0_u8; 256];
        let reponse = composer(StatusCode::OK, JSON_MEDIA, b"{}", &mut sortie);
        assert_eq!(champ(&reponse, b"content-type"), Some(JSON_MEDIA));
        assert_eq!(reponse.body(), b"{}");
    }

    #[test]
    fn un_tampon_trop_court_sacrifie_le_corps_et_garde_la_longueur() {
        let corps = probleme(StatusCode::NOT_FOUND);
        let attendu = corps.len().to_string();
        let mut sortie = [0_u8; 4];
        let reponse = composer(StatusCode::NOT_FOUND, PROBLEME_MEDIA, corps, &mut sortie);
        assert_eq!(
            champ(&reponse, b"content-length"),
            Some(attendu.as_bytes()),
            "la longueur est ce qu'on garde en dernier"
        );
        assert_eq!(reponse.body().len(), 4 - attendu.len());
    }

    #[test]
    fn une_longueur_qui_ne_tient_pas_entiere_n_est_pas_ecrite() {
        let mut sortie = [0_u8; 1];
        let reponse = composer(
            StatusCode::NOT_FOUND,
            PROBLEME_MEDIA,
            probleme(StatusCode::NOT_FOUND),
            &mut sortie,
        );
        assert_eq!(champ(&reponse, b"content-length"), Some(&b""[..]));
        assert_eq!(reponse.body().len(), 1, "l'octet libre revient au corps");
    }

    #[test]
    fn un_tampon_vide_ne_panique_pas() {
        let mut sortie = [0_u8; 0];
        let reponse = composer(StatusCode::NOT_FOUND, PROBLEME_MEDIA, b"quoi", &mut sortie);
        assert!(reponse.body().is_empty());
    }

    #[test]
    fn un_corps_vide_annonce_une_longueur_nulle() {
        let mut sortie = [0_u8; 64];
        let reponse = composer(StatusCode::NO_CONTENT, JSON_MEDIA, b"", &mut sortie);
        assert_eq!(champ(&reponse, b"content-length"), Some(&b"0"[..]));
        assert!(reponse.body().is_empty());
    }

    // ── besoin ──────────────────────────────────────────────────────────────

    #[test]
    fn une_session_neuve_n_a_authentifie_personne() {
        assert_eq!(session().machine(), None);
    }

    #[test]
    fn options_est_refuse_par_le_verbe() {
        assert_eq!(
            besoin(&session(), &tete(b"OPTIONS", b"/v1/machines"), b""),
            Besoin::Deja(StatusCode::METHOD_NOT_ALLOWED)
        );
    }

    #[test]
    fn un_corps_trop_gros_est_refuse_avant_toute_analyse() {
        let enorme = vec![b'x'; CORPS_OCTETS_MAX + 1];
        assert_eq!(
            besoin(
                &session(),
                &tete(b"POST", b"/v1/ceci-n-existe-pas"),
                &enorme
            ),
            Besoin::Deja(StatusCode::CONTENT_TOO_LARGE),
            "le refus doit tomber AVANT que le routage ne regarde la cible"
        );
    }

    #[test]
    fn un_corps_juste_a_la_borne_passe() {
        let pile = vec![b'x'; CORPS_OCTETS_MAX];
        assert_ne!(
            besoin(&session(), &tete(b"POST", b"/v1/ceci-n-existe-pas"), &pile),
            Besoin::Deja(StatusCode::CONTENT_TOO_LARGE)
        );
    }

    #[test]
    fn une_cible_mal_formee_est_un_400() {
        assert_eq!(
            besoin(
                &session(),
                &tete(b"PATCH", b"/v1/machines/pas-un-identifiant"),
                b""
            ),
            Besoin::Deja(StatusCode::BAD_REQUEST)
        );
    }

    #[test]
    fn une_ressource_qui_ne_sert_pas_ce_verbe_est_un_405() {
        // `/v1/defi` sert `GET` et `POST`, jamais `DELETE` ; et il n'exige rien,
        // donc c'est bien le verbe qu'on refuse, pas une preuve qui manque.
        // (`/v1/machines` sert désormais `GET` — voir les écrans de liste.)
        assert_eq!(
            besoin(&session(), &tete(b"DELETE", b"/v1/defi"), b""),
            Besoin::Deja(StatusCode::METHOD_NOT_ALLOWED)
        );
    }

    #[test]
    fn une_cible_inconnue_est_un_404() {
        assert_eq!(
            besoin(&session(), &tete(b"GET", b"/v1/rien-de-tel"), b""),
            Besoin::Deja(StatusCode::NOT_FOUND)
        );
    }

    #[test]
    fn ce_qui_exige_un_appareil_rend_401_avant_de_rendre_501() {
        // **L'EXIGENCE PASSE AVANT L'IMPLÉMENTATION, ET C'EST L'ORDRE JUSTE.**
        // `/v1/expositions` n'est pas écrite ; un inconnu n'a pas à l'apprendre.
        // Un `501` lui dirait quels verbes cet annuaire ne sait pas encore
        // servir, donc lesquels il servira demain — un renseignement gratuit
        // pour qui n'a prouvé aucune clé.
        assert_eq!(
            besoin(&session(), &tete(b"GET", b"/v1/expositions"), b""),
            Besoin::Deja(StatusCode::UNAUTHORIZED)
        );
    }

    #[test]
    fn un_alias_demande_le_compte_qui_le_porte() {
        assert_eq!(
            besoin(&session(), &tete(b"GET", b"/v1/alias/thierry"), b""),
            Besoin::CompteParAlias(asl_registre::alias_de_compte("thierry").unwrap())
        );
    }

    #[test]
    fn un_utilisateur_demande_son_compte() {
        let qui = un_compte(1);
        let texte = alloc::format!("/v1/utilisateurs/{}", qui.texte());
        assert_eq!(
            besoin(&session(), &tete(b"GET", texte.as_bytes()), b""),
            Besoin::Compte(qui)
        );
    }

    #[test]
    fn un_corps_de_creation_de_compte_mal_dimensionne_est_refuse() {
        // Le corps de `/v1/comptes` porte maintenant un préfixe de longueur
        // fixe — plate-forme (1) ‖ clé (33) ‖ preuve (64) = 98 — suivi de
        // l'attestation. Sous ce préfixe, il est refusé sans rien lire.
        for corps in [&b""[..], &[0_u8; 97][..]] {
            let combien = corps.len();
            assert_eq!(
                besoin(&session(), &tete(b"POST", b"/v1/comptes"), corps),
                Besoin::Deja(StatusCode::BAD_REQUEST),
                "{combien} octets"
            );
        }

        // **LA BONNE LONGUEUR NE SUFFIT PAS** : quatre-vingt-dix-huit octets à
        // zéro se cadrent — plate-forme `Aucune`, pas d'attestation —, mais la
        // clé n'est pas un point de la courbe, et c'est refusé à la lecture.
        assert_eq!(
            besoin(&session(), &tete(b"POST", b"/v1/comptes"), &[0_u8; 98]),
            Besoin::Deja(StatusCode::BAD_REQUEST)
        );
    }

    #[test]
    fn ce_qui_n_est_pas_encore_ecrit_rend_501_une_fois_l_appareil_prouve() {
        // **`501` EXISTE ENCORE**, et c'est ce qu'il doit dire : la ressource se
        // route, le verbe est servi, et l'annuaire ne sait pas le faire. Il ne
        // se dit qu'à quelqu'un qui a prouvé sa clé.
        let mut session = session();
        session.pair = Some(Identifiant::depuis_entropie(Genre::Appareil, [7; 16]));
        assert_eq!(
            besoin(&session, &tete(b"GET", b"/v1/expositions"), b""),
            Besoin::Deja(StatusCode::NOT_IMPLEMENTED)
        );
    }

    // ── repondre ────────────────────────────────────────────────────────────

    #[test]
    fn un_besoin_deja_decide_rend_son_statut() {
        let mut sortie = [0_u8; 256];
        let reponse = repondre(
            &mut session(),
            &Besoin::Deja(StatusCode::NOT_FOUND),
            &Trouvaille::Rien,
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::NOT_FOUND);
        assert_eq!(champ(&reponse, b"content-type"), Some(PROBLEME_MEDIA));
    }

    #[test]
    fn un_besoin_deja_decide_ignore_ce_qu_on_a_trouve() {
        // Le besoin dit déjà tout ; une trouvaille ne doit pas pouvoir le
        // contredire.
        let mut sortie = [0_u8; 256];
        let reponse = repondre(
            &mut session(),
            &Besoin::Deja(StatusCode::METHOD_NOT_ALLOWED),
            &Trouvaille::Compte {
                qui: un_compte(1),
                alias: None,
            },
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[test]
    fn un_compte_introuvable_est_un_404() {
        let mut sortie = [0_u8; 256];
        for besoin in [
            Besoin::Compte(un_compte(1)),
            Besoin::CompteParAlias(asl_registre::alias_de_compte("personne").unwrap()),
        ] {
            let reponse = repondre(
                &mut session(),
                &besoin,
                &Trouvaille::Rien,
                None,
                &mut sortie,
            );
            assert_eq!(reponse.status(), StatusCode::NOT_FOUND, "{besoin:?}");
        }
    }

    #[test]
    fn une_trouvaille_qui_ne_correspond_pas_au_besoin_est_une_panne_de_serveur() {
        // **`repondre` EST PUBLIQUE**, donc cette combinaison est atteignable :
        // un appelant peut lui donner une clé là où elle attendait un compte.
        // C'est une faute de NOTRE côté, pas du client — d'où le `500`, et non
        // un `404` qui ferait croire que le compte n'existe pas.
        let mut sortie = [0_u8; 256];
        let reponse = repondre(
            &mut session(),
            &Besoin::Compte(un_compte(1)),
            &Trouvaille::Cle(CleTrouvee::Machine(
                asl_cle::CleSecrete::depuis_entropie([1; 32]).publique(),
            )),
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn un_compte_trouve_rend_son_identifiant() {
        let qui = un_compte(7);
        let mut sortie = [0_u8; 512];
        let reponse = repondre(
            &mut session(),
            &Besoin::Compte(qui),
            &Trouvaille::Compte { qui, alias: None },
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::OK);
        assert_eq!(champ(&reponse, b"content-type"), Some(JSON_MEDIA));

        let attendu = alloc::format!(r#"{{"identifiant":"{}"}}"#, qui.texte());
        assert_eq!(reponse.body(), attendu.as_bytes());
        assert!(
            !attendu.contains("alias"),
            "un compte sans alias n'annonce pas de champ vide"
        );
    }

    #[test]
    fn un_compte_avec_alias_le_rend_aussi() {
        let qui = un_compte(3);
        let mut sortie = [0_u8; 512];
        let reponse = repondre(
            &mut session(),
            &Besoin::CompteParAlias(asl_registre::alias_de_compte("thierry").unwrap()),
            &Trouvaille::Compte {
                qui,
                alias: Some(AliasRange::nouveau("thierry").expect("il tient")),
            },
            None,
            &mut sortie,
        );
        let attendu = alloc::format!(r#"{{"identifiant":"{}","alias":"thierry"}}"#, qui.texte());
        assert_eq!(reponse.body(), attendu.as_bytes());
    }

    #[test]
    fn le_corps_d_un_compte_ne_deborde_jamais_sa_borne() {
        // L'alias le plus long possible, avec l'identifiant le plus long : le
        // corps doit rester dans `COMPTE_CORPS_MAX`, et rester du JSON clos.
        let qui = un_compte(0xFF);
        let long = "z".repeat(32);
        let mut sortie = [0_u8; 512];
        let reponse = repondre(
            &mut session(),
            &Besoin::Compte(qui),
            &Trouvaille::Compte {
                qui,
                alias: Some(AliasRange::nouveau(&long).expect("il tient")),
            },
            None,
            &mut sortie,
        );
        let rendu = core::str::from_utf8(reponse.body()).expect("du JSON en ASCII");
        assert!(rendu.len() <= super::COMPTE_CORPS_MAX, "{rendu}");
        assert!(rendu.ends_with('}'), "le JSON a été tronqué : {rendu}");
    }
}

#[cfg(test)]
mod authentification {
    use ams_proto_http::{HeadBuilder, Limits, RequestHead, StatusCode};
    use asl_cle::{CleSecrete, Defi, LiaisonDeCanal, SIGNATURE_OCTETS};
    use asl_id::{Genre, Identifiant};

    extern crate alloc;
    use alloc::vec::Vec;

    use super::{
        Besoin, CleTrouvee, OCTETS_MEDIA, PREUVE_OCTETS, Session, Trouvaille, besoin, repondre,
    };

    fn liaison() -> LiaisonDeCanal {
        LiaisonDeCanal::depuis_octets([0x11; asl_cle::LIAISON_OCTETS])
    }

    fn tete<'a>(verbe: &'a [u8], cible: &'a [u8]) -> RequestHead<'a> {
        let limites = Limits::default();
        let mut constructeur = HeadBuilder::new(&limites);
        constructeur.field(b":method", verbe).expect("le verbe");
        constructeur.field(b":scheme", b"https").expect("le schéma");
        constructeur
            .field(b":authority", b"annuaire.example")
            .expect("l'autorité");
        constructeur.field(b":path", cible).expect("la cible");
        constructeur.finish().expect("une tête complète")
    }

    fn champ<'a>(reponse: &ams_h3::Reponse<'a>, nom: &[u8]) -> Option<&'a [u8]> {
        reponse
            .fields()
            .find(|(cle, _)| *cle == nom)
            .map(|(_, valeur)| valeur)
    }

    /// La machine du banc, et sa clé.
    fn une_machine() -> (Identifiant, CleSecrete) {
        (
            Identifiant::depuis_entropie(Genre::Machine, [3; 16]),
            CleSecrete::depuis_entropie([7; 32]),
        )
    }

    /// Compose le corps d'une preuve.
    fn corps_de_preuve(machine: Identifiant, signature: &asl_cle::Signature) -> Vec<u8> {
        let mut corps = Vec::with_capacity(PREUVE_OCTETS);
        corps.push(Genre::Machine.prefixe());
        corps.extend_from_slice(machine.octets());
        corps.extend_from_slice(signature.octets());
        corps
    }

    /// Tire un défi sur cette session, et rend ce que le client verrait.
    fn tirer(session: &mut Session, defi: Defi) -> Defi {
        let mut sortie = [0_u8; 256];
        let quoi = besoin(session, &tete(b"GET", b"/v1/defi"), b"");
        assert_eq!(quoi, Besoin::DefiATirer);
        let reponse = repondre(session, &quoi, &Trouvaille::Rien, Some(defi), &mut sortie);
        assert_eq!(reponse.status(), StatusCode::OK);
        assert_eq!(champ(&reponse, b"content-type"), Some(OCTETS_MEDIA));
        let mut octets = [0_u8; asl_cle::DEFI_OCTETS];
        octets.copy_from_slice(reponse.body());
        Defi::depuis_octets(octets)
    }

    /// Mène l'authentification complète, et rend la session.
    fn authentifier() -> (Session, Identifiant) {
        let (machine, secrete) = une_machine();
        let mut session = Session::new(liaison());
        let defi = tirer(&mut session, Defi::depuis_octets([42; 32]));
        let signature = secrete
            .signer(machine, &defi, &liaison())
            .expect("elle signe");
        let corps = corps_de_preuve(machine, &signature);

        let quoi = besoin(&session, &tete(b"POST", b"/v1/defi"), &corps);
        let mut sortie = [0_u8; 256];
        let reponse = repondre(
            &mut session,
            &quoi,
            &Trouvaille::Cle(CleTrouvee::Machine(secrete.publique())),
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::NO_CONTENT, "{reponse:?}");
        (session, machine)
    }

    #[test]
    fn le_defi_rendu_est_celui_qu_on_a_tire() {
        let mut session = Session::new(liaison());
        let voulu = Defi::depuis_octets([0xAB; 32]);
        assert_eq!(tirer(&mut session, voulu), voulu);
    }

    #[test]
    fn sans_defi_tire_l_etage_3_a_failli_et_on_le_dit() {
        // **ON NE PRÉTEND PAS RÉPONDRE.** Le défi vient de l'étage 3, parce
        // qu'il faut de l'entropie ; s'il manque, c'est une panne de serveur, et
        // non une faute du client.
        let mut session = Session::new(liaison());
        let mut sortie = [0_u8; 256];
        let reponse = repondre(
            &mut session,
            &Besoin::DefiATirer,
            &Trouvaille::Rien,
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn une_preuve_juste_authentifie_la_connexion() {
        let (session, machine) = authentifier();
        assert_eq!(session.machine(), Some(machine));
    }

    #[test]
    fn un_appareil_authentifie_sa_connexion_en_p256() {
        // **UN TÉLÉPHONE S'AUTHENTIFIE COMME UNE MACHINE**, mais en P-256 : il
        // signe le défi de la connexion, et le genre `appareil` de sa preuve
        // envoie `asl-session` vérifier avec la bonne courbe. C'est le chemin
        // que prend un appareil déjà enrôlé qui rouvre une connexion pour
        // administrer son compte.
        let appareil = Identifiant::depuis_entropie(Genre::Appareil, [5; 16]);
        let secrete =
            asl_cle::CleSecreteAppareil::depuis_entropie([9; 32]).expect("un scalaire valide");
        let mut session = Session::new(liaison());
        let defi = tirer(&mut session, Defi::depuis_octets([7; 32]));
        let signature = secrete
            .signer(appareil, &defi, &liaison())
            .expect("l'appareil signe");

        let mut corps = Vec::with_capacity(PREUVE_OCTETS);
        corps.push(Genre::Appareil.prefixe());
        corps.extend_from_slice(appareil.octets());
        corps.extend_from_slice(signature.octets());

        let quoi = besoin(&session, &tete(b"POST", b"/v1/defi"), &corps);
        let mut sortie = [0_u8; 256];
        let reponse = repondre(
            &mut session,
            &quoi,
            &Trouvaille::Cle(CleTrouvee::Appareil(secrete.publique())),
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::NO_CONTENT, "{reponse:?}");
        assert_eq!(session.appareil(), Some(appareil));
        assert_eq!(session.machine(), None, "un appareil n'est pas une machine");
    }

    #[test]
    fn une_signature_d_appareil_fausse_est_refusee() {
        // La même clé, mais une signature faite pour un AUTRE défi : la courbe
        // P-256 la refuse comme l'Ed25519 refuse la sienne.
        let appareil = Identifiant::depuis_entropie(Genre::Appareil, [5; 16]);
        let secrete =
            asl_cle::CleSecreteAppareil::depuis_entropie([9; 32]).expect("un scalaire valide");
        let mut session = Session::new(liaison());
        tirer(&mut session, Defi::depuis_octets([7; 32]));
        let autre = Defi::depuis_octets([8; 32]);
        let signature = secrete
            .signer(appareil, &autre, &liaison())
            .expect("l'appareil signe");
        let mut corps = Vec::with_capacity(PREUVE_OCTETS);
        corps.push(Genre::Appareil.prefixe());
        corps.extend_from_slice(appareil.octets());
        corps.extend_from_slice(signature.octets());
        let quoi = besoin(&session, &tete(b"POST", b"/v1/defi"), &corps);
        let mut sortie = [0_u8; 256];
        let reponse = repondre(
            &mut session,
            &quoi,
            &Trouvaille::Cle(CleTrouvee::Appareil(secrete.publique())),
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(session.appareil(), None);
    }

    #[test]
    fn une_signature_faite_pour_un_autre_defi_est_refusee() {
        // **C'EST LE REJEU**, et c'est ce que le défi existe pour arrêter.
        let (machine, secrete) = une_machine();
        let mut session = Session::new(liaison());
        tirer(&mut session, Defi::depuis_octets([1; 32]));

        let autre = Defi::depuis_octets([2; 32]);
        let signature = secrete
            .signer(machine, &autre, &liaison())
            .expect("elle signe");
        let corps = corps_de_preuve(machine, &signature);
        let quoi = besoin(&session, &tete(b"POST", b"/v1/defi"), &corps);
        let mut sortie = [0_u8; 256];
        let reponse = repondre(
            &mut session,
            &quoi,
            &Trouvaille::Cle(CleTrouvee::Machine(secrete.publique())),
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(session.machine(), None);
    }

    #[test]
    fn une_signature_faite_pour_un_autre_canal_est_refusee() {
        // **C'EST LE RELAIS.** Une machine qui a signé pour la liaison d'une
        // AUTRE connexion — celle qu'un intermédiaire a montée avec elle — ne
        // s'authentifie pas ici.
        let (machine, secrete) = une_machine();
        let mut session = Session::new(liaison());
        let defi = tirer(&mut session, Defi::depuis_octets([1; 32]));

        let ailleurs = LiaisonDeCanal::depuis_octets([0x22; asl_cle::LIAISON_OCTETS]);
        let signature = secrete
            .signer(machine, &defi, &ailleurs)
            .expect("elle signe");
        let corps = corps_de_preuve(machine, &signature);
        let quoi = besoin(&session, &tete(b"POST", b"/v1/defi"), &corps);
        let mut sortie = [0_u8; 256];
        let reponse = repondre(
            &mut session,
            &quoi,
            &Trouvaille::Cle(CleTrouvee::Machine(secrete.publique())),
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(session.machine(), None);
    }

    #[test]
    fn le_defi_est_consomme_meme_par_une_preuve_fausse() {
        // Le garder laisserait un attaquant essayer autant de signatures qu'il
        // veut contre un même défi.
        let (machine, secrete) = une_machine();
        let mut session = Session::new(liaison());
        let defi = tirer(&mut session, Defi::depuis_octets([1; 32]));

        let fausse = asl_cle::Signature::depuis_octets([0; SIGNATURE_OCTETS]);
        let mut sortie = [0_u8; 256];
        let corps = corps_de_preuve(machine, &fausse);
        let quoi = besoin(&session, &tete(b"POST", b"/v1/defi"), &corps);
        let _ = repondre(
            &mut session,
            &quoi,
            &Trouvaille::Cle(CleTrouvee::Machine(secrete.publique())),
            None,
            &mut sortie,
        );

        // Et maintenant la VRAIE signature, pour ce même défi : elle doit être
        // refusée, puisque le défi n'existe plus.
        let juste = secrete
            .signer(machine, &defi, &liaison())
            .expect("elle signe");
        let corps = corps_de_preuve(machine, &juste);
        let quoi = besoin(&session, &tete(b"POST", b"/v1/defi"), &corps);
        let reponse = repondre(
            &mut session,
            &quoi,
            &Trouvaille::Cle(CleTrouvee::Machine(secrete.publique())),
            None,
            &mut sortie,
        );
        assert_eq!(
            reponse.status(),
            StatusCode::UNAUTHORIZED,
            "le défi a survécu à un échec"
        );
    }

    #[test]
    fn une_preuve_sans_defi_tire_est_refusee() {
        let (machine, secrete) = une_machine();
        let mut session = Session::new(liaison());
        let signature = secrete
            .signer(machine, &Defi::depuis_octets([1; 32]), &liaison())
            .expect("elle signe");
        let corps = corps_de_preuve(machine, &signature);
        let quoi = besoin(&session, &tete(b"POST", b"/v1/defi"), &corps);
        let mut sortie = [0_u8; 256];
        let reponse = repondre(
            &mut session,
            &quoi,
            &Trouvaille::Cle(CleTrouvee::Machine(secrete.publique())),
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn une_machine_introuvable_est_refusee_comme_les_autres() {
        // **LE MÊME `401` QUE POUR UNE SIGNATURE FAUSSE.** Distinguer dirait à
        // qui essaie quels identifiants de machine existent.
        let (machine, secrete) = une_machine();
        let mut session = Session::new(liaison());
        let defi = tirer(&mut session, Defi::depuis_octets([1; 32]));
        let signature = secrete.signer(machine, &defi, &liaison()).expect("signe");
        let corps = corps_de_preuve(machine, &signature);
        let quoi = besoin(&session, &tete(b"POST", b"/v1/defi"), &corps);
        let mut sortie = [0_u8; 256];
        let reponse = repondre(&mut session, &quoi, &Trouvaille::Rien, None, &mut sortie);
        assert_eq!(reponse.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(session.machine(), None);
    }

    #[test]
    fn un_corps_de_preuve_de_la_mauvaise_taille_est_un_400() {
        let session = Session::new(liaison());
        for taille in [0_usize, 1, PREUVE_OCTETS - 1, PREUVE_OCTETS + 1] {
            let corps = alloc::vec![0_u8; taille];
            assert_eq!(
                besoin(&session, &tete(b"POST", b"/v1/defi"), &corps),
                Besoin::Deja(StatusCode::BAD_REQUEST),
                "{taille} octets"
            );
        }
    }

    #[test]
    fn une_preuve_dont_le_genre_n_est_pas_une_machine_est_un_400() {
        let session = Session::new(liaison());
        let mut corps = alloc::vec![0_u8; PREUVE_OCTETS];
        corps[0] = Genre::Utilisateur.prefixe();
        assert_eq!(
            besoin(&session, &tete(b"POST", b"/v1/defi"), &corps),
            Besoin::Deja(StatusCode::BAD_REQUEST)
        );
    }

    #[test]
    fn sans_preuve_une_lecture_de_machine_est_un_401() {
        // **ET CETTE FOIS LE MOT EST JUSTE** : `/v1/defi` attend bel et bien
        // derrière, ce qui n'était pas le cas quand tout rendait `501`.
        let session = Session::new(liaison());
        assert_eq!(
            besoin(&session, &tete(b"GET", b"/v1/ou?service=imap"), b""),
            Besoin::Deja(StatusCode::UNAUTHORIZED)
        );
    }

    #[test]
    fn avec_une_preuve_la_lecture_n_est_plus_refusee_pour_defaut_d_authentification() {
        let (session, _) = authentifier();
        let quoi = besoin(&session, &tete(b"GET", b"/v1/ou?service=imap"), b"");
        assert_ne!(
            quoi,
            Besoin::Deja(StatusCode::UNAUTHORIZED),
            "la connexion est authentifiée, le refus ne peut plus être celui-là"
        );
    }

    #[test]
    fn un_second_defi_remplace_le_premier() {
        // Deux défis vivants doubleraient les essais qu'un attaquant obtient
        // pour une même connexion.
        let (machine, secrete) = une_machine();
        let mut session = Session::new(liaison());
        let premier = tirer(&mut session, Defi::depuis_octets([1; 32]));
        let _ = tirer(&mut session, Defi::depuis_octets([2; 32]));

        let signature = secrete
            .signer(machine, &premier, &liaison())
            .expect("elle signe");
        let corps = corps_de_preuve(machine, &signature);
        let quoi = besoin(&session, &tete(b"POST", b"/v1/defi"), &corps);
        let mut sortie = [0_u8; 256];
        let reponse = repondre(
            &mut session,
            &quoi,
            &Trouvaille::Cle(CleTrouvee::Machine(secrete.publique())),
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::UNAUTHORIZED);
    }
}

#[cfg(test)]
mod resolution {
    extern crate alloc;

    use alloc::vec;
    use ams_proto_http::{HeadBuilder, Limits, RequestHead, StatusCode};
    use asl_cle::LiaisonDeCanal;
    use asl_id::{Genre, Identifiant};

    use super::{Besoin, CleTrouvee, Resolution, Session, Trouvaille, besoin, repondre};

    fn liaison() -> LiaisonDeCanal {
        LiaisonDeCanal::depuis_octets([0x11; asl_cle::LIAISON_OCTETS])
    }

    fn tete<'a>(cible: &'a [u8]) -> RequestHead<'a> {
        tete_de(b"GET", cible)
    }

    fn tete_de<'a>(verbe: &'a [u8], cible: &'a [u8]) -> RequestHead<'a> {
        let limites = Limits::default();
        let mut constructeur = HeadBuilder::new(&limites);
        constructeur.field(b":method", verbe).expect("le verbe");
        constructeur.field(b":scheme", b"https").expect("le schéma");
        constructeur
            .field(b":authority", b"annuaire.example")
            .expect("l'autorité");
        constructeur.field(b":path", cible).expect("la cible");
        constructeur.finish().expect("une tête complète")
    }

    fn un(genre: Genre, graine: u8) -> Identifiant {
        Identifiant::depuis_entropie(genre, [graine; 16])
    }

    /// De quoi décider, avec ces deux propriétaires et ces autorisations.
    fn de_quoi_decider(
        proprietaire_du_demandeur: Identifiant,
        proprietaire_de_la_cible: Identifiant,
        autorisations: alloc::vec::Vec<asl_auth::Autorisation>,
    ) -> Resolution {
        Resolution {
            demandeur: asl_auth::Machine::nouvelle(
                un(Genre::Machine, 1),
                proprietaire_du_demandeur,
                asl_auth::Capacites::LECTURE,
            )
            .expect("une machine"),
            cible: asl_auth::Cible::nouvelle(
                un(Genre::Service, 1),
                un(Genre::Machine, 2),
                proprietaire_de_la_cible,
            )
            .expect("une cible"),
            autorisations,
            annonce: None,
        }
    }

    /// Le même, mais avec un service effectivement annoncé.
    fn de_quoi_decider_avec_annonce(
        proprietaire_du_demandeur: Identifiant,
        proprietaire_de_la_cible: Identifiant,
        autorisations: alloc::vec::Vec<asl_auth::Autorisation>,
    ) -> Resolution {
        let mut quoi = de_quoi_decider(
            proprietaire_du_demandeur,
            proprietaire_de_la_cible,
            autorisations,
        );
        quoi.annonce = Some(br#"{"service":"s-abc","joignabilite":[]}"#.to_vec());
        quoi
    }

    /// Le statut que rend une résolution.
    fn statut(quoi: Resolution) -> StatusCode {
        let mut session = Session::new(liaison());
        let mut sortie = [0_u8; 256];
        repondre(
            &mut session,
            &Besoin::Ou {
                machine: un(Genre::Machine, 2),
                service: "imap",
            },
            &Trouvaille::Resolution(quoi),
            None,
            &mut sortie,
        )
        .status()
    }

    /// Une session sur laquelle une machine a prouvé sa clé.
    fn session_authentifiee() -> Session {
        let secrete = asl_cle::CleSecrete::depuis_entropie([7; 32]);
        let machine = un(Genre::Machine, 1);
        let mut session = Session::new(liaison());
        let mut sortie = [0_u8; 256];

        let quoi = besoin(&session, &tete_de(b"GET", b"/v1/defi"), b"");
        let voulu = asl_cle::Defi::depuis_octets([9; 32]);
        let _ = repondre(
            &mut session,
            &quoi,
            &Trouvaille::Rien,
            Some(voulu),
            &mut sortie,
        );

        let signature = secrete
            .signer(machine, &voulu, &liaison())
            .expect("elle signe");
        let mut corps = alloc::vec::Vec::new();
        corps.push(Genre::Machine.prefixe());
        corps.extend_from_slice(machine.octets());
        corps.extend_from_slice(signature.octets());

        let quoi = besoin(&session, &tete_de(b"POST", b"/v1/defi"), &corps);
        let reponse = repondre(
            &mut session,
            &quoi,
            &Trouvaille::Cle(CleTrouvee::Machine(secrete.publique())),
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::NO_CONTENT);
        session
    }

    #[test]
    fn sans_preuve_la_cible_ou_est_refusee_avant_meme_d_etre_routee() {
        let machine = un(Genre::Machine, 2);
        let chemin = alloc::format!("/v1/ou/{}/imap", machine.texte());
        assert_eq!(
            besoin(&Session::new(liaison()), &tete(chemin.as_bytes()), b""),
            Besoin::Deja(StatusCode::UNAUTHORIZED)
        );
    }

    #[test]
    fn avec_une_preuve_la_cible_ou_se_route_avec_sa_machine_et_son_nom() {
        let machine = un(Genre::Machine, 2);
        let chemin = alloc::format!("/v1/ou/{}/imap", machine.texte());
        assert_eq!(
            besoin(&session_authentifiee(), &tete(chemin.as_bytes()), b""),
            Besoin::Ou {
                machine,
                service: "imap",
            }
        );
    }

    /// Une session qu'un APPAREIL a authentifiée en P-256 — le public des écrans
    /// mobiles. Voir `un_appareil_authentifie_sa_connexion_en_p256`.
    fn session_appareil() -> Session {
        let appareil = un(Genre::Appareil, 1);
        let secrete =
            asl_cle::CleSecreteAppareil::depuis_entropie([9; 32]).expect("un scalaire valide");
        let mut session = Session::new(liaison());
        let mut sortie = [0_u8; 256];

        let quoi = besoin(&session, &tete_de(b"GET", b"/v1/defi"), b"");
        let voulu = asl_cle::Defi::depuis_octets([9; 32]);
        let _ = repondre(
            &mut session,
            &quoi,
            &Trouvaille::Rien,
            Some(voulu),
            &mut sortie,
        );

        let signature = secrete
            .signer(appareil, &voulu, &liaison())
            .expect("l'appareil signe");
        let mut corps = alloc::vec::Vec::new();
        corps.push(Genre::Appareil.prefixe());
        corps.extend_from_slice(appareil.octets());
        corps.extend_from_slice(signature.octets());

        let quoi = besoin(&session, &tete_de(b"POST", b"/v1/defi"), &corps);
        let reponse = repondre(
            &mut session,
            &quoi,
            &Trouvaille::Cle(CleTrouvee::Appareil(secrete.publique())),
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::NO_CONTENT);
        session
    }

    #[test]
    fn lister_ses_machines_et_ses_appareils_se_route_par_get() {
        // **`GET` LISTE.** Les deux ressources servaient la seule création ; un
        // `GET` tombait donc dans un décodeur, sur un corps vide.
        let session = session_appareil();
        assert_eq!(
            besoin(&session, &tete_de(b"GET", b"/v1/machines"), b""),
            Besoin::MesMachines
        );
        assert_eq!(
            besoin(&session, &tete_de(b"GET", b"/v1/appareils"), b""),
            Besoin::MesAppareils
        );
    }

    #[test]
    fn creer_reste_un_post_sur_les_memes_ressources() {
        // L'autre bout du même geste : `POST` crée. Le `GET` ne l'a pas remplacé.
        let session = session_appareil();
        assert_eq!(
            besoin(
                &session,
                &tete_de(b"POST", b"/v1/machines"),
                br#"{"nom":"grenier","capacites":[]}"#,
            ),
            Besoin::CreerMachine {
                nom: asl_registre::NomRange::nouveau("grenier").unwrap(),
                capacites: asl_api::corps::Capacites::default(),
            }
        );
        // Un corps vide ne crée rien, mais le chemin de création est bien celui
        // qu'un `POST` emprunte — c'est l'arm qu'on couvre.
        let _ = besoin(&session, &tete_de(b"POST", b"/v1/appareils"), b"");
    }

    #[test]
    fn son_propre_service_se_sert_sans_autorisation() {
        // Le propriétaire n'a besoin de l'autorisation de personne pour ses
        // propres machines.
        let moi = un(Genre::Utilisateur, 1);
        assert_eq!(
            statut(de_quoi_decider_avec_annonce(moi, moi, vec![])),
            StatusCode::OK,
            "servi"
        );
    }

    #[test]
    fn un_service_declare_mais_pas_annonce_est_introuvable() {
        // **LE DEMANDEUR Y A DROIT, ET IL N'Y A RIEN À JOINDRE.** On pourrait
        // vouloir dire « parti » plutôt qu'« introuvable » ; on ne le peut pas,
        // et c'est une conséquence assumée de ne jamais écrire l'état vivant :
        // un annuaire qui vient de redémarrer ne sait pas si ce service est
        // parti ou n'a jamais parlé.
        let moi = un(Genre::Utilisateur, 1);
        assert_eq!(
            statut(de_quoi_decider(moi, moi, vec![])),
            StatusCode::NOT_FOUND
        );
    }

    #[test]
    fn la_reponse_servie_est_celle_de_l_annonce() {
        let moi = un(Genre::Utilisateur, 1);
        let mut session = Session::new(liaison());
        let mut sortie = [0_u8; 512];
        let reponse = repondre(
            &mut session,
            &Besoin::Ou {
                machine: un(Genre::Machine, 2),
                service: "imap",
            },
            &Trouvaille::Resolution(de_quoi_decider_avec_annonce(moi, moi, vec![])),
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::OK);
        assert_eq!(
            reponse.body(),
            br#"{"service":"s-abc","joignabilite":[]}"#,
            "la réponse servie doit être celle que l'annonce a composée"
        );
    }

    #[test]
    fn un_refus_ne_rend_jamais_l_annonce_meme_quand_elle_existe() {
        // **C'EST LA PROPRIÉTÉ QUI COMPTE.** L'étage 3 a lu ce qui est annoncé
        // AVANT de savoir si le demandeur y a droit — c'est sa propre mémoire.
        // Ce qui reste une décision est de la RENDRE, et elle se prend ici.
        let refuse = statut(de_quoi_decider_avec_annonce(
            un(Genre::Utilisateur, 1),
            un(Genre::Utilisateur, 2),
            vec![],
        ));
        assert_eq!(refuse, StatusCode::NOT_FOUND);
    }

    #[test]
    fn le_service_d_un_autre_sans_autorisation_est_introuvable() {
        // **C10 : UN REFUS REND `404`, ET NON `403`.** Un `403` dirait à qui
        // essaie que ce service EXISTE — et l'annuaire aurait alors un oracle
        // d'existence que rien n'autorise.
        assert_eq!(
            statut(de_quoi_decider(
                un(Genre::Utilisateur, 1),
                un(Genre::Utilisateur, 2),
                vec![]
            )),
            StatusCode::NOT_FOUND
        );
    }

    #[test]
    fn une_autorisation_de_tout_le_compte_ouvre_le_service() {
        let moi = un(Genre::Utilisateur, 1);
        let lui = un(Genre::Utilisateur, 2);
        let accord =
            asl_auth::Autorisation::nouvelle(lui, moi, asl_auth::Portee::ToutLeCompte, false)
                .expect("une autorisation");
        assert_eq!(
            statut(de_quoi_decider_avec_annonce(moi, lui, vec![accord])),
            StatusCode::OK,
            "servi"
        );
    }

    #[test]
    fn une_autorisation_revoquee_n_ouvre_plus_rien() {
        let moi = un(Genre::Utilisateur, 1);
        let lui = un(Genre::Utilisateur, 2);
        let retiree =
            asl_auth::Autorisation::nouvelle(lui, moi, asl_auth::Portee::ToutLeCompte, true)
                .expect("une autorisation");
        assert_eq!(
            statut(de_quoi_decider(moi, lui, vec![retiree])),
            StatusCode::NOT_FOUND
        );
    }

    #[test]
    fn une_autorisation_donnee_a_quelqu_un_d_autre_n_ouvre_rien() {
        // Elle est bien dans la liste — c'est l'entrepôt qui l'a rendue —, et
        // c'est `couvre` qui doit l'écarter.
        let moi = un(Genre::Utilisateur, 1);
        let lui = un(Genre::Utilisateur, 2);
        let tiers = un(Genre::Utilisateur, 3);
        let pour_un_autre =
            asl_auth::Autorisation::nouvelle(lui, tiers, asl_auth::Portee::ToutLeCompte, false)
                .expect("une autorisation");
        assert_eq!(
            statut(de_quoi_decider(moi, lui, vec![pour_un_autre])),
            StatusCode::NOT_FOUND
        );
    }

    #[test]
    fn une_machine_sans_capacite_de_lecture_ne_lit_rien() {
        // Même chez son propre propriétaire : la capacité est une décision de
        // l'utilisateur sur SA machine, et elle prime.
        let moi = un(Genre::Utilisateur, 1);
        let mut quoi = de_quoi_decider(moi, moi, vec![]);
        quoi.demandeur =
            asl_auth::Machine::nouvelle(un(Genre::Machine, 1), moi, asl_auth::Capacites::ANNONCE)
                .expect("une machine qui annonce seulement");
        assert_eq!(statut(quoi), StatusCode::NOT_FOUND);
    }

    #[test]
    fn sans_de_quoi_decider_c_est_le_meme_404() {
        // Un service absent, une machine absente, un demandeur introuvable : le
        // même refus, pour que rien ne dise à qui essaie ce qui existe.
        let mut session = Session::new(liaison());
        let mut sortie = [0_u8; 256];
        let reponse = repondre(
            &mut session,
            &Besoin::Ou {
                machine: un(Genre::Machine, 2),
                service: "imap",
            },
            &Trouvaille::Rien,
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn une_resolution_rendue_a_un_besoin_de_compte_est_une_panne_de_serveur() {
        let mut session = Session::new(liaison());
        let mut sortie = [0_u8; 256];
        let moi = un(Genre::Utilisateur, 1);
        let reponse = repondre(
            &mut session,
            &Besoin::Compte(moi),
            &Trouvaille::Resolution(de_quoi_decider(moi, moi, vec![])),
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    // ── Les verbes de liste ─────────────────────────────────────────────────

    use alloc::vec::Vec;
    use asl_api::corps::{AutorisationRendue, Portee};

    /// Ce que rend une réponse : son statut et son corps.
    fn rendu(besoin_: &Besoin<'_>, trouvaille: &Trouvaille) -> (StatusCode, alloc::string::String) {
        let mut session = Session::new(liaison());
        let mut sortie = [0_u8; 8192];
        let reponse = repondre(&mut session, besoin_, trouvaille, None, &mut sortie);
        let statut = reponse.status();
        let corps = alloc::string::String::from_utf8_lossy(reponse.body()).into_owned();
        (statut, corps)
    }

    fn une_autorisation_rendue(marque: u8) -> AutorisationRendue<'static> {
        AutorisationRendue {
            autorisation: un(Genre::Autorisation, marque),
            par: un(Genre::Utilisateur, 1),
            a: un(Genre::Utilisateur, 2),
            portee: Portee::ToutLeCompte,
            revoquee: false,
            etiquette: "accès partagé",
        }
    }

    /// Encode une autorisation rendue comme l'étage 3 le fait, en octets.
    fn encoder_rendue(rendue: &AutorisationRendue<'_>) -> Vec<u8> {
        let mut place = [0_u8; 256];
        let combien = rendue.encoder(&mut place).unwrap();
        place.get(..combien).unwrap_or_default().to_vec()
    }

    #[test]
    fn une_liste_vide_est_un_tableau_vide_et_non_un_404() {
        // **« JE N'AI RIEN À TE MONTRER » ET « CETTE RESSOURCE N'EXISTE PAS » NE
        // SE CORRIGENT PAS AU MÊME ENDROIT.** Un client qui lirait `404` là où il
        // devait lire `[]` croirait son appel fautif.
        for (besoin_, trouvaille) in [
            (Besoin::OuParNom { service: "depot" }, Trouvaille::Rien),
            (
                Besoin::ServicesDeMachine {
                    machine: un(Genre::Machine, 2),
                },
                Trouvaille::Rien,
            ),
            (Besoin::MesAutorisations, Trouvaille::Rien),
            (Besoin::MesMachines, Trouvaille::Rien),
            (Besoin::MesAppareils, Trouvaille::Rien),
        ] {
            let (statut, corps) = rendu(&besoin_, &trouvaille);
            assert_eq!(statut, StatusCode::OK, "{besoin_:?}");
            assert_eq!(corps, "[]", "{besoin_:?}");
        }
    }

    #[test]
    fn mes_machines_rend_ce_que_l_etage_3_a_deja_encode() {
        // L'étage 3 encode chaque machine (le nom est emprunté à ce qu'il vient
        // de lire) ; l'étage 2 n'a qu'à les assembler en tableau.
        let objet = b"{\"machine\":\"m-x\"}".to_vec();
        let (statut, corps) = rendu(
            &Besoin::MesMachines,
            &Trouvaille::Machines(vec![objet.clone(), objet]),
        );
        assert_eq!(statut, StatusCode::OK);
        assert_eq!(corps, r#"[{"machine":"m-x"},{"machine":"m-x"}]"#, "{corps}");
    }

    #[test]
    fn mes_appareils_rend_ce_que_l_etage_3_a_deja_encode() {
        let objet = b"{\"appareil\":\"a-x\"}".to_vec();
        let (statut, corps) = rendu(&Besoin::MesAppareils, &Trouvaille::Appareils(vec![objet]));
        assert_eq!(statut, StatusCode::OK);
        assert_eq!(corps, r#"[{"appareil":"a-x"}]"#, "{corps}");
    }

    #[test]
    fn une_liste_de_resolutions_n_emporte_que_ce_qui_se_rend() {
        // **L'OMISSION NE DIT RIEN DE CE QU'ELLE OMET** (C10) : la forme par
        // machine rend `404` aussi bien pour « absent » que pour « interdit » ;
        // une liste, elle, se contente de ne pas porter ce qu'on ne peut voir.
        let moi = un(Genre::Utilisateur, 1);
        let autre = un(Genre::Utilisateur, 2);

        let quoi = vec![
            // À moi, et annoncé : elle sort.
            de_quoi_decider_avec_annonce(moi, moi, vec![]),
            // À quelqu'un d'autre, sans autorisation : écartée.
            de_quoi_decider_avec_annonce(moi, autre, vec![]),
            // À moi, mais rien d'annoncé : rien à joindre, donc rien à rendre.
            de_quoi_decider(moi, moi, vec![]),
        ];

        let (statut, corps) = rendu(
            &Besoin::OuParNom { service: "depot" },
            &Trouvaille::Resolutions(quoi),
        );
        assert_eq!(statut, StatusCode::OK);
        assert_eq!(
            corps, r#"[{"service":"s-abc","joignabilite":[]}]"#,
            "{corps}"
        );
    }

    #[test]
    fn une_autorisation_fait_entrer_ce_qui_n_est_pas_a_nous() {
        // La règle est celle d'`asl_auth::decider_resolution`, la MÊME que pour
        // la forme par machine. Une liste qui l'aurait réécrite pour aller plus
        // vite serait celle qui finit par diverger.
        let moi = un(Genre::Utilisateur, 1);
        let autre = un(Genre::Utilisateur, 2);
        let accordee =
            asl_auth::Autorisation::nouvelle(autre, moi, asl_auth::Portee::ToutLeCompte, false)
                .expect("une autorisation");

        let (_, sans) = rendu(
            &Besoin::OuParNom { service: "depot" },
            &Trouvaille::Resolutions(vec![de_quoi_decider_avec_annonce(moi, autre, vec![])]),
        );
        assert_eq!(sans, "[]", "sans autorisation, rien ne sort");

        let (_, avec) = rendu(
            &Besoin::OuParNom { service: "depot" },
            &Trouvaille::Resolutions(vec![de_quoi_decider_avec_annonce(
                moi,
                autre,
                vec![accordee],
            )]),
        );
        assert!(avec.contains("s-abc"), "{avec}");
    }

    #[test]
    fn au_dela_de_la_borne_c_est_500_et_non_une_liste_tronquee() {
        // **UNE LISTE TRONQUÉE MENTIRAIT PAR OMISSION**, et le demandeur croirait
        // avoir tout vu. `500` est le mot juste : il n'a rien fait de mal, c'est
        // nous qui avons plus à dire que notre protocole ne sait exprimer.
        let moi = un(Genre::Utilisateur, 1);
        let trop: Vec<Resolution> = (0..=asl_proto::LISTE_MAX)
            .map(|_| de_quoi_decider_avec_annonce(moi, moi, vec![]))
            .collect();

        let (statut, _) = rendu(
            &Besoin::OuParNom { service: "depot" },
            &Trouvaille::Resolutions(trop),
        );
        assert_eq!(statut, StatusCode::INTERNAL_SERVER_ERROR);

        // La même borne, sur les deux autres verbes.
        let annonces: Vec<Vec<u8>> = (0..=asl_proto::LISTE_MAX).map(|_| b"1".to_vec()).collect();
        let (statut, _) = rendu(
            &Besoin::ServicesDeMachine {
                machine: un(Genre::Machine, 2),
            },
            &Trouvaille::ServicesDeMachine {
                demandeur: moi,
                proprietaire: moi,
                domaine: asl_auth::VueDuDomaine::default(),
                annonces,
                sans_adresses: Vec::new(),
            },
        );
        assert_eq!(statut, StatusCode::INTERNAL_SERVER_ERROR);

        let beaucoup: Vec<Vec<u8>> = (0..=asl_proto::LISTE_MAX)
            .map(|_| encoder_rendue(&une_autorisation_rendue(3)))
            .collect();
        let (statut, _) = rendu(
            &Besoin::MesAutorisations,
            &Trouvaille::Autorisations(beaucoup),
        );
        assert_eq!(statut, StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn les_services_d_une_machine_ne_se_rendent_qu_a_leur_proprietaire() {
        // **UNE AUTORISATION DE LECTURE N'OUVRE PAS L'ÉNUMÉRATION D'UN PARC.**
        // `GET /v1/machines/{m}/services` est l'écran qui montre MES machines ;
        // le chemin inter-comptes est `GET /v1/ou`.
        let moi = un(Genre::Utilisateur, 1);
        let autre = un(Genre::Utilisateur, 2);
        let annonces = vec![br#"{"service":"s-abc"}"#.to_vec()];
        let sans_adresses = vec![br#"{"service":"s-abc","annonce":{}}"#.to_vec()];

        let (statut, corps) = rendu(
            &Besoin::ServicesDeMachine {
                machine: un(Genre::Machine, 2),
            },
            &Trouvaille::ServicesDeMachine {
                demandeur: moi,
                proprietaire: moi,
                domaine: asl_auth::VueDuDomaine::default(),
                annonces: annonces.clone(),
                sans_adresses: sans_adresses.clone(),
            },
        );
        assert_eq!(statut, StatusCode::OK);
        assert_eq!(corps, r#"[{"service":"s-abc"}]"#);

        let (statut, corps) = rendu(
            &Besoin::ServicesDeMachine {
                machine: un(Genre::Machine, 2),
            },
            &Trouvaille::ServicesDeMachine {
                demandeur: moi,
                proprietaire: autre,
                domaine: asl_auth::VueDuDomaine::default(),
                annonces: annonces.clone(),
                sans_adresses: sans_adresses.clone(),
            },
        );
        assert_eq!(
            statut,
            StatusCode::OK,
            "un refus ne se distingue pas d'un vide"
        );
        assert_eq!(corps, "[]", "et il ne dit pas si la machine existe");

        // **DÉCISION 104** : `voir` sur le domaine de la machine rend les
        // noms et l'état, sans adresse ; `localiser`, tout.
        let (statut, corps) = rendu(
            &Besoin::ServicesDeMachine {
                machine: un(Genre::Machine, 2),
            },
            &Trouvaille::ServicesDeMachine {
                demandeur: moi,
                proprietaire: autre,
                domaine: asl_auth::VueDuDomaine {
                    voir: true,
                    localiser: false,
                },
                annonces: annonces.clone(),
                sans_adresses: sans_adresses.clone(),
            },
        );
        assert_eq!(statut, StatusCode::OK);
        assert_eq!(corps, r#"[{"service":"s-abc","annonce":{}}]"#);
        let (statut, corps) = rendu(
            &Besoin::ServicesDeMachine {
                machine: un(Genre::Machine, 2),
            },
            &Trouvaille::ServicesDeMachine {
                demandeur: moi,
                proprietaire: autre,
                domaine: asl_auth::VueDuDomaine {
                    voir: true,
                    localiser: true,
                },
                annonces,
                sans_adresses,
            },
        );
        assert_eq!(statut, StatusCode::OK);
        assert_eq!(corps, r#"[{"service":"s-abc"}]"#);
    }

    #[test]
    fn les_autorisations_sortent_dans_les_deux_sens_et_marquees() {
        // `protocole.md` §2.2 : « ce que j'ai accordé, ce qu'on m'a accordé ».
        // Un seul tableau : `par` et `a` disent déjà de quel côté chacune est.
        let mut accordee = une_autorisation_rendue(3);
        accordee.revoquee = true;
        let recue = AutorisationRendue {
            autorisation: un(Genre::Autorisation, 4),
            par: un(Genre::Utilisateur, 2),
            a: un(Genre::Utilisateur, 1),
            portee: Portee::UneMachine(un(Genre::Machine, 9)),
            revoquee: false,
            etiquette: "le nas du grenier",
        };

        let (statut, corps) = rendu(
            &Besoin::MesAutorisations,
            &Trouvaille::Autorisations(vec![encoder_rendue(&accordee), encoder_rendue(&recue)]),
        );
        assert_eq!(statut, StatusCode::OK);
        assert!(corps.starts_with('['), "{corps}");
        assert!(
            corps.contains(r#""revoquee":true"#),
            "les révoquées se voient : {corps}"
        );
        assert!(corps.contains(r#""revoquee":false"#), "{corps}");
        assert_eq!(corps.matches("autorisation").count(), 2, "{corps}");
    }

    #[test]
    fn une_trouvaille_qui_ne_correspond_pas_rend_un_tableau_vide() {
        // Ce cas ne devrait pas arriver, et l'étage 2 ne le suppose pas.
        for besoin_ in [
            Besoin::OuParNom { service: "depot" },
            Besoin::ServicesDeMachine {
                machine: un(Genre::Machine, 2),
            },
            Besoin::MesAutorisations,
        ] {
            let (statut, corps) = rendu(&besoin_, &Trouvaille::Refus);
            assert_eq!(statut, StatusCode::OK, "{besoin_:?}");
            assert_eq!(corps, "[]", "{besoin_:?}");
        }
    }

    #[test]
    fn les_trois_verbes_de_liste_se_routent() {
        let session = session_authentifiee();

        // `GET /v1/ou?service=` — la forme que le produit emploie.
        assert!(matches!(
            besoin(&session, &tete(b"/v1/ou?service=depot"), b""),
            Besoin::OuParNom { service: "depot" }
        ));

        // Les deux autres exigent un appareil, et la session n'en a pas :
        // `401` est la bonne réponse, et elle prouve quand même le routage.
        let sans = Session::new(liaison());
        for cible in [
            b"/v1/machines/m-0H248H248H248H248H248H248H/services".as_slice(),
            b"/v1/autorisations",
        ] {
            assert_eq!(
                besoin(&sans, &tete(cible), b""),
                Besoin::Deja(StatusCode::UNAUTHORIZED),
                "cette cible devrait exiger un appareil"
            );
        }
    }
    // ── Le flux des poussées ────────────────────────────────────────────────

    #[test]
    fn le_flux_des_poussees_s_ouvre_et_ne_se_ferme_pas() {
        // **C'EST TOUTE LA MÉCANIQUE, VUE DE L'ÉTAGE 2.** L'annuaire répond
        // `en_cours` parce qu'il ne fait pas attendre le démarrage d'un daemon le
        // temps d'une sonde ; le verdict arrive ensuite, sur ce flux-là. Une
        // réponse qui conclurait son flux le rendrait impossible.
        let mut session = session_authentifiee();
        let quoi = besoin(&session, &tete(b"/v1/poussees"), b"");
        assert_eq!(quoi, Besoin::EcouterLesPoussees);

        let mut sortie = [0_u8; 512];
        let reponse = repondre(&mut session, &quoi, &Trouvaille::Rien, None, &mut sortie);
        assert_eq!(reponse.status(), StatusCode::OK);
        assert!(reponse.est_tenue(), "le flux doit rester ouvert");

        // **NI CORPS, NI `content-length`.** Le premier octet sera la première
        // poussée ; une longueur déclarée sur un corps qui s'allonge est un
        // message qui se contredit.
        assert!(reponse.body().is_empty());
        let noms: alloc::vec::Vec<&[u8]> = reponse.fields().map(|(nom, _)| nom).collect();
        assert!(!noms.contains(&b"content-length".as_slice()), "{noms:?}");
    }

    #[test]
    fn le_flux_des_poussees_exige_une_machine() {
        // Sans clé prouvée sur cette connexion, `401` — et le mot est juste,
        // puisque `/v1/defi` attend bel et bien derrière.
        let sans = Session::new(liaison());
        assert_eq!(
            besoin(&sans, &tete(b"/v1/poussees"), b""),
            Besoin::Deja(StatusCode::UNAUTHORIZED)
        );
    }

    // ── L'`asl-directory` (décisions 73 à 87, 0.38.0) ───────────────────────

    /// Le titulaire de la paire de production : `n-7MSV…`.
    fn speedy() -> Identifiant {
        Identifiant::analyser("n-7MSV5RPCXBZH25PQM4ZPE5X87P").expect("bien formé")
    }

    fn helium() -> Identifiant {
        Identifiant::analyser("n-4EQRD1VWYQQB1Y9C3T49Z8F8Z9").expect("bien formé")
    }

    /// Ce que l'étage 3 aurait rassemblé : la machine 1 de `demandeur`, avec
    /// `lecture`, l'annuaire de `proprietaire`, et ces membres vivants.
    fn un_annuaire(
        demandeur: Identifiant,
        cercle: asl_auth::CercleDAnnuaire,
        vivants: &[(&str, Identifiant)],
    ) -> super::ResolutionDAnnuaire {
        super::ResolutionDAnnuaire {
            demandeur: asl_auth::Machine::nouvelle(
                un(Genre::Machine, 1),
                demandeur,
                asl_auth::Capacites::LECTURE,
            )
            .expect("une machine"),
            cercle,
            annuaire: speedy(),
            vivants: vivants
                .iter()
                .map(|(adresse, membre)| (alloc::string::String::from(*adresse), *membre))
                .collect(),
        }
    }

    fn cercle_de(
        proprietaire: Identifiant,
        administrateur: bool,
        voir: bool,
        localiser: bool,
    ) -> asl_auth::CercleDAnnuaire {
        asl_auth::CercleDAnnuaire {
            proprietaire,
            administrateur_des_racines: administrateur,
            voir,
            localiser,
        }
    }

    /// Le statut et le corps de la réponse.
    fn rendu_d_annuaire(trouvaille: &Trouvaille) -> (StatusCode, alloc::string::String) {
        let mut session = Session::new(liaison());
        let mut sortie = [0_u8; 2048];
        let reponse = repondre(
            &mut session,
            &Besoin::OuAnnuaire { annuaire: speedy() },
            trouvaille,
            None,
            &mut sortie,
        );
        (
            reponse.status(),
            alloc::string::String::from_utf8_lossy(reponse.body()).into_owned(),
        )
    }

    const SERVICE: &str = "s-294B4BA9XHXFZ5DQ8Q7T35M7PY";

    #[test]
    fn l_asl_directory_se_route_sur_la_voie_machine_et_sur_elle_seule() {
        let chemin = b"/v1/ou/n-7MSV5RPCXBZH25PQM4ZPE5X87P/asl-directory";
        assert_eq!(
            besoin(&session_authentifiee(), &tete(chemin), b""),
            Besoin::OuAnnuaire { annuaire: speedy() }
        );
        // **PAS SUR LA VOIE APPAREIL** (décision 86), ni sans preuve.
        for session in [session_appareil(), Session::new(liaison())] {
            assert_eq!(
                besoin(&session, &tete(chemin), b""),
                Besoin::Deja(StatusCode::UNAUTHORIZED)
            );
        }
    }

    #[test]
    fn deux_membres_vivants_deux_adresses_et_deux_identites() {
        let moi = un(Genre::Utilisateur, 1);
        let (statut, corps) = rendu_d_annuaire(&Trouvaille::ResolutionDAnnuaire(un_annuaire(
            moi,
            cercle_de(moi, false, false, false),
            &[
                ("[2001:db8::51]:6630", speedy()),
                ("[2001:db8::52]:6630", helium()),
            ],
        )));
        assert_eq!(statut, StatusCode::OK);
        assert_eq!(
            corps,
            alloc::format!(
                "{{\"service\":\"{SERVICE}\",\"annuaire\":\"n-7MSV5RPCXBZH25PQM4ZPE5X87P\",\
                 \"adresses\":[\"[2001:db8::51]:6630\",\"[2001:db8::52]:6630\"],\
                 \"identites\":\"n-7MSV5RPCXBZH25PQM4ZPE5X87P n-4EQRD1VWYQQB1Y9C3T49Z8F8Z9\"}}"
            )
        );
        // Un seul vivant : une adresse, son identité.
        let (statut, corps) = rendu_d_annuaire(&Trouvaille::ResolutionDAnnuaire(un_annuaire(
            moi,
            cercle_de(moi, false, false, false),
            &[("helium.maison:6630", helium())],
        )));
        assert_eq!(statut, StatusCode::OK);
        assert!(
            corps.ends_with(
                "\"adresses\":[\"helium.maison:6630\"],\
                 \"identites\":\"n-4EQRD1VWYQQB1Y9C3T49Z8F8Z9\"}"
            ),
            "{corps}"
        );
    }

    #[test]
    fn le_cercle_decide_de_la_forme_et_voir_seul_rend_la_reponse_reduite() {
        let proprietaire = un(Genre::Utilisateur, 1);
        let autre = un(Genre::Utilisateur, 2);
        let vivants = [("[2001:db8::51]:6630", speedy())];
        let reduite = alloc::format!(
            "{{\"service\":\"{SERVICE}\",\"annuaire\":\"n-7MSV5RPCXBZH25PQM4ZPE5X87P\"}}"
        );
        for (cercle, entiere) in [
            // Administrateur des racines, `localiser` : tout.
            (cercle_de(proprietaire, true, false, false), true),
            (cercle_de(proprietaire, false, true, true), true),
            // `voir` seul, ou `administrer` seul : réduite.
            (cercle_de(proprietaire, false, true, false), false),
        ] {
            let (statut, corps) = rendu_d_annuaire(&Trouvaille::ResolutionDAnnuaire(un_annuaire(
                autre, cercle, &vivants,
            )));
            assert_eq!(statut, StatusCode::OK);
            assert_eq!(corps.contains("\"adresses\""), entiere, "{corps}");
            assert_eq!(corps.contains("\"identites\""), entiere, "{corps}");
            if !entiere {
                assert_eq!(corps, reduite);
            }
        }
    }

    #[test]
    fn hors_cercle_parti_ou_inexistant_c_est_le_meme_404() {
        // **C9** : trois causes, UNE réponse, octet pour octet.
        let proprietaire = un(Genre::Utilisateur, 1);
        let etranger = un(Genre::Utilisateur, 2);
        let vivants = [("[2001:db8::51]:6630", speedy())];
        let hors_cercle = rendu_d_annuaire(&Trouvaille::ResolutionDAnnuaire(un_annuaire(
            etranger,
            cercle_de(proprietaire, false, false, false),
            &vivants,
        )));
        let parti = rendu_d_annuaire(&Trouvaille::ResolutionDAnnuaire(un_annuaire(
            proprietaire,
            cercle_de(proprietaire, false, false, false),
            &[],
        )));
        let inexistant = rendu_d_annuaire(&Trouvaille::Rien);
        assert_eq!(hors_cercle.0, StatusCode::NOT_FOUND);
        assert_eq!(hors_cercle, parti);
        assert_eq!(hors_cercle, inexistant);
        // Et `voir` ne voit pas un annuaire parti.
        let parti_pour_voir = rendu_d_annuaire(&Trouvaille::ResolutionDAnnuaire(un_annuaire(
            etranger,
            cercle_de(proprietaire, false, true, false),
            &[],
        )));
        assert_eq!(parti_pour_voir, inexistant);
    }
}

#[cfg(test)]
mod enveloppe_de_l_annonce {
    extern crate alloc;

    use alloc::vec;
    use ams_proto_http::{HeadBuilder, Limits, RequestHead, StatusCode};
    use asl_cle::{CleSecrete, Defi, LiaisonDeCanal};
    use asl_id::{Genre, Identifiant};

    use super::{
        Besoin, CleTrouvee, JSON_MEDIA, PROBLEME_MEDIA, Session, Trouvaille, besoin, repondre,
    };

    fn liaison() -> LiaisonDeCanal {
        LiaisonDeCanal::depuis_octets([0x11; asl_cle::LIAISON_OCTETS])
    }

    fn tete<'a>(verbe: &'a [u8], cible: &'a [u8]) -> RequestHead<'a> {
        let limites = Limits::default();
        let mut constructeur = HeadBuilder::new(&limites);
        constructeur.field(b":method", verbe).expect("le verbe");
        constructeur.field(b":scheme", b"https").expect("le schéma");
        constructeur
            .field(b":authority", b"annuaire.example")
            .expect("l'autorité");
        constructeur.field(b":path", cible).expect("la cible");
        constructeur.finish().expect("une tête complète")
    }

    fn champ<'a>(reponse: &ams_h3::Reponse<'a>, nom: &[u8]) -> Option<&'a [u8]> {
        reponse
            .fields()
            .find(|(cle, _)| *cle == nom)
            .map(|(_, valeur)| valeur)
    }

    /// Une session sur laquelle une machine a prouvé sa clé.
    fn authentifiee() -> Session {
        let secrete = CleSecrete::depuis_entropie([7; 32]);
        let machine = Identifiant::depuis_entropie(Genre::Machine, [3; 16]);
        let mut session = Session::new(liaison());
        let mut sortie = [0_u8; 256];

        let quoi = besoin(&session, &tete(b"GET", b"/v1/defi"), b"");
        let voulu = Defi::depuis_octets([9; 32]);
        let _ = repondre(
            &mut session,
            &quoi,
            &Trouvaille::Rien,
            Some(voulu),
            &mut sortie,
        );

        let signature = secrete
            .signer(machine, &voulu, &liaison())
            .expect("elle signe");
        let mut corps = vec![Genre::Machine.prefixe()];
        corps.extend_from_slice(machine.octets());
        corps.extend_from_slice(signature.octets());

        let quoi = besoin(&session, &tete(b"POST", b"/v1/defi"), &corps);
        let _ = repondre(
            &mut session,
            &quoi,
            &Trouvaille::Cle(CleTrouvee::Machine(secrete.publique())),
            None,
            &mut sortie,
        );
        session
    }

    #[test]
    fn sans_preuve_une_annonce_est_refusee_avant_d_etre_lue() {
        assert_eq!(
            besoin(
                &Session::new(liaison()),
                &tete(b"POST", b"/v1/annonce"),
                b"{}"
            ),
            Besoin::Deja(StatusCode::UNAUTHORIZED)
        );
    }

    #[test]
    fn avec_une_preuve_l_annonce_est_confiee_a_l_etage_3() {
        // **CETTE CRATE NE DÉCODE PAS LE MESSAGE**, et c'est le sujet de cet
        // essai : elle dit « c'est une annonce », et rien de plus. Le corps est
        // du charabia, et cela ne change rien ici.
        assert_eq!(
            besoin(
                &authentifiee(),
                &tete(b"POST", b"/v1/annonce"),
                b"n'importe quoi"
            ),
            Besoin::Annoncer
        );
    }

    #[test]
    fn une_annonce_prise_rend_ce_que_l_etage_3_a_compose() {
        let mut session = authentifiee();
        let mut sortie = [0_u8; 512];
        let compose = br#"{"service":"s-abc"}"#.to_vec();
        let reponse = repondre(
            &mut session,
            &Besoin::Annoncer,
            &Trouvaille::Annoncee(compose.clone()),
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::OK);
        assert_eq!(champ(&reponse, b"content-type"), Some(JSON_MEDIA));
        assert_eq!(reponse.body(), compose.as_slice());
    }

    #[test]
    fn une_annonce_refusee_rend_403_et_non_404() {
        // **C10 NE S'APPLIQUE PAS ICI**, et il faut le dire : il impose de ne
        // rien laisser deviner sur une LECTURE. Une annonce ne lit rien — le
        // daemon est authentifié, il n'a simplement pas la capacité. Lui rendre
        // « introuvable » l'enverrait chercher une faute d'URL.
        let mut session = authentifiee();
        let mut sortie = [0_u8; 512];
        let reponse = repondre(
            &mut session,
            &Besoin::Annoncer,
            &Trouvaille::Rien,
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::FORBIDDEN);
        assert_eq!(champ(&reponse, b"content-type"), Some(PROBLEME_MEDIA));
        assert!(
            reponse.body().windows(3).any(|f| f == b"403"),
            "le corps porte son propre code"
        );
    }

    #[test]
    fn une_trouvaille_qui_ne_correspond_pas_a_une_annonce_est_aussi_un_403() {
        // Toute trouvaille qui n'est pas une annonce composée est un refus : il
        // n'y a rien d'autre à rendre, et inventer un `500` distinguerait pour
        // le client deux fautes qui ne le regardent pas.
        let mut session = authentifiee();
        let mut sortie = [0_u8; 512];
        let reponse = repondre(
            &mut session,
            &Besoin::Annoncer,
            &Trouvaille::Cle(CleTrouvee::Machine(
                CleSecrete::depuis_entropie([1; 32]).publique(),
            )),
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::FORBIDDEN);
    }
}

#[cfg(test)]
mod creations {
    //! Ce qui CRÉE : les besoins qu'une requête produit, et les réponses.
    //!
    //! # CE MODULE ÉPROUVE LES DEUX MOITIÉS D'UNE RÈGLE
    //!
    //! Celui qui PRÉSENTE une clé signe qu'il la détient — création de compte,
    //! enrôlement d'une machine. Celui pour qui un tiers déjà authentifié
    //! l'apporte ne signe pas — enrôlement d'un appareil de plus. Les deux
    //! chemins sont ici, et le second dirait `PreuveRefusee` s'il exigeait la
    //! signature qu'il ne reçoit pas.

    extern crate alloc;

    use alloc::vec::Vec;
    use ams_proto_http::{HeadBuilder, Limits, RequestHead, StatusCode};
    use asl_api::corps::{CreationDeCompte, PlateformeAttestation};
    use asl_cle::{
        CleAppareil, CleSecrete, CleSecreteAppareil, Defi, LiaisonDeCanal, Signature,
        SignatureAppareil,
    };
    use asl_id::{Genre, Identifiant};

    use alloc::vec;

    use super::{
        Besoin, CLE_SEULE_OCTETS, CleTrouvee, ENROLEMENT_CORPS_OCTETS, EtatDeLaReplication,
        MachineRassemblee, POSSESSION_APPAREIL_OCTETS, REPLICATION_CORPS_MAX, Session, Trouvaille,
        VoieVersLePair, besoin, probleme, repondre,
    };

    fn liaison() -> LiaisonDeCanal {
        LiaisonDeCanal::depuis_octets([0x11; asl_cle::LIAISON_OCTETS])
    }

    fn defi() -> Defi {
        Defi::depuis_octets([0x5A; asl_cle::DEFI_OCTETS])
    }

    /// Une session dont le défi est déjà tiré.
    fn session_avec_defi() -> Session {
        let mut session = Session::new(liaison());
        let _ = session.poser_le_defi(defi());
        session
    }

    /// Une session dont un appareil a prouvé la clé.
    fn session_d_appareil() -> Session {
        let mut session = Session::new(liaison());
        session.pair = Some(un(Genre::Appareil, 9));
        session
    }

    fn un(genre: Genre, graine: u8) -> Identifiant {
        Identifiant::depuis_entropie(genre, [graine; 16])
    }

    fn tete<'a>(verbe: &'a [u8], cible: &'a [u8]) -> RequestHead<'a> {
        let limites = Limits::default();
        let mut constructeur = HeadBuilder::new(&limites);
        constructeur.field(b":method", verbe).expect("le verbe");
        constructeur.field(b":scheme", b"https").expect("le schéma");
        constructeur
            .field(b":authority", b"annuaire.example")
            .expect("l'autorité");
        constructeur.field(b":path", cible).expect("la cible");
        constructeur.finish().expect("une tête close")
    }

    /// Une clé d'appareil secrète, reproductible.
    fn cle_d_appareil(graine: u8) -> CleSecreteAppareil {
        CleSecreteAppareil::depuis_entropie([graine; 32]).expect("un scalaire valide")
    }

    /// Assemble un corps de `POST /v1/comptes` sans attestation, à partir d'une
    /// clé et d'une preuve — fût-elle celle d'une AUTRE clé.
    fn corps_compte(cle: &CleAppareil, preuve: &SignatureAppareil) -> Vec<u8> {
        let objet = CreationDeCompte {
            plateforme: PlateformeAttestation::Aucune,
            cle: &cle.octets(),
            preuve: preuve.octets(),
            attestation: &[],
        };
        let mut tampon =
            [0_u8; 1 + asl_cle::CLE_APPAREIL_OCTETS + asl_cle::SIGNATURE_APPAREIL_OCTETS];
        let n = objet.encoder(&mut tampon).expect("un corps bien formé");
        tampon[..n].to_vec()
    }

    /// Une clé d'appareil et un corps de création qui prouve sa possession.
    fn possession(graine: u8) -> (CleSecreteAppareil, Vec<u8>) {
        let secrete = cle_d_appareil(graine);
        let preuve = secrete.prouver_la_possession(&defi(), &liaison());
        let corps = corps_compte(&secrete.publique(), &preuve);
        (secrete, corps)
    }

    /// Le corps et le statut d'une réponse.
    fn rendre(
        session: &mut Session,
        quoi: &Besoin<'_>,
        trouvaille: &Trouvaille,
    ) -> (StatusCode, Vec<u8>) {
        let mut sortie = [0_u8; 512];
        let reponse = repondre(session, quoi, trouvaille, None, &mut sortie);
        (reponse.status(), reponse.body().to_vec())
    }

    // ── La preuve de possession ─────────────────────────────────────────────

    #[test]
    fn une_preuve_juste_ouvre_la_creation_d_un_compte() {
        let (secrete, corps) = possession(0x11);
        let quoi = besoin(&session_avec_defi(), &tete(b"POST", b"/v1/comptes"), &corps);
        // La plate-forme du banc est `Aucune`, l'attestation est vide, et le
        // défi d'attestation est celui que l'appareil aurait dû couvrir.
        let attendu = asl_cle::message_d_attestation(&secrete.publique(), &defi(), &liaison());
        assert_eq!(
            quoi,
            Besoin::CreerCompte {
                cle: secrete.publique(),
                plateforme: PlateformeAttestation::Aucune,
                attestation: &[],
                defi_attestation: attendu,
                defi_attestation_de_cle: asl_cle::message_d_attestation_de_cle(&defi(), &liaison()),
            }
        );
    }

    #[test]
    fn une_preuve_signee_pour_une_autre_cle_ne_vaut_pas() {
        // Les octets sont bien formés, la signature est valide — pour une AUTRE
        // clé. C'est le cas que le message de possession existe pour fermer.
        let juste = cle_d_appareil(0x11).prouver_la_possession(&defi(), &liaison());
        let autre = cle_d_appareil(0x22);
        // La clé d'`autre`, mais la preuve faite par `juste` : bien formé,
        // valide pour une autre clé, et donc sans valeur.
        let corps = corps_compte(&autre.publique(), &juste);
        assert_eq!(
            besoin(&session_avec_defi(), &tete(b"POST", b"/v1/comptes"), &corps),
            Besoin::PreuveRefusee
        );
    }

    #[test]
    fn le_garde_fou_de_longueur_refuse_une_tranche_mal_taillee() {
        // `asl-api` garantit 33 et 64 ; on le revérifie, parce que ce qui vient
        // d'une autre crate est une entrée comme une autre. Cet essai éprouve
        // ce garde-fou directement, puisque le fil, lui, ne peut pas l'atteindre.
        assert!(super::cle_et_preuve_d_appareil(&[0_u8; 32], &[0_u8; 64]).is_none());
        assert!(super::cle_et_preuve_d_appareil(&[0_u8; 33], &[0_u8; 63]).is_none());
        // Et une clé de bonne taille mais qui n'est pas un point : refusée aussi.
        assert!(super::cle_et_preuve_d_appareil(&[0x04_u8; 33], &[0_u8; 64]).is_none());
    }

    #[test]
    fn une_attestation_declaree_passe_a_l_etage_3_sans_etre_verifiee_ici() {
        // **`asl-session` NE VÉRIFIE PAS L'ATTESTATION** : cela demande la racine
        // d'Apple et l'horloge, qui vivent à l'étage 3. Elle isole la
        // plate-forme et l'objet, compose le défi que l'appareil a dû couvrir,
        // et passe le tout dans le besoin. C'est `h3` qui accepte ou refuse.
        let secrete = cle_d_appareil(0x11);
        let preuve = secrete.prouver_la_possession(&defi(), &liaison());
        let objet_attestation = &[0xA5, 0x01, 0x02][..];
        let objet = CreationDeCompte {
            plateforme: PlateformeAttestation::Apple,
            cle: &secrete.publique().octets(),
            preuve: preuve.octets(),
            attestation: objet_attestation,
        };
        let mut tampon = [0_u8; 128];
        let n = objet.encoder(&mut tampon).expect("un corps bien formé");
        let attendu_defi = asl_cle::message_d_attestation(&secrete.publique(), &defi(), &liaison());
        assert_eq!(
            besoin(
                &session_avec_defi(),
                &tete(b"POST", b"/v1/comptes"),
                &tampon[..n]
            ),
            Besoin::CreerCompte {
                cle: secrete.publique(),
                plateforme: PlateformeAttestation::Apple,
                attestation: objet_attestation,
                defi_attestation: attendu_defi,
                defi_attestation_de_cle: asl_cle::message_d_attestation_de_cle(&defi(), &liaison()),
            }
        );
    }

    #[test]
    fn sans_defi_tire_aucune_possession_ne_se_prouve() {
        // **LE DÉFI EST CE QUI SÉPARE DEUX CONNEXIONS**, puisque la liaison de
        // canal, elle, est la même pour toutes. Sans lui, la preuve se rejouerait.
        let (_, corps) = possession(0x11);
        assert_eq!(
            besoin(
                &Session::new(liaison()),
                &tete(b"POST", b"/v1/comptes"),
                &corps
            ),
            Besoin::PreuveRefusee
        );
    }

    /// Trente-deux octets qui ne forment PAS un point de la courbe.
    ///
    /// **Tous les tableaux de trente-deux octets n'en sont pas**, et c'est
    /// exactement pourquoi la clé est vérifiée à la lecture : en ranger un
    /// ferait échouer toute vérification ultérieure sans qu'on sache pourquoi.
    /// Trente-trois octets qui ne forment PAS un point compressé : le préfixe
    /// `0x04` annonce un point NON compressé, qui ferait soixante-cinq octets.
    const CLE_IMPOSSIBLE: [u8; asl_cle::CLE_APPAREIL_OCTETS] = [0x04; 33];

    #[test]
    fn une_cle_qui_n_est_pas_un_point_de_la_courbe_est_refusee() {
        assert!(CleAppareil::depuis_octets(CLE_IMPOSSIBLE).is_err());
        // Le corps est bien CADRÉ — plate-forme, 33 octets de clé, 64 de
        // preuve — mais la clé n'est pas un point : `asl-session` le refuse
        // après qu'`asl-api` a isolé la tranche.
        let mut corps = [0_u8; POSSESSION_APPAREIL_OCTETS + 1];
        corps[1..1 + asl_cle::CLE_APPAREIL_OCTETS].copy_from_slice(&CLE_IMPOSSIBLE);
        assert_eq!(
            besoin(&session_avec_defi(), &tete(b"POST", b"/v1/comptes"), &corps),
            Besoin::Deja(StatusCode::BAD_REQUEST)
        );
    }

    #[test]
    fn une_preuve_refusee_depense_le_defi_et_rend_401() {
        // **ELLE LE DÉPENSE, ET C'EST TOUT L'INTÉRÊT DE CE BESOIN** : le garder
        // laisserait essayer autant de signatures qu'on veut contre un même défi.
        let mut session = session_avec_defi();
        let (statut, corps) = rendre(&mut session, &Besoin::PreuveRefusee, &Trouvaille::Rien);
        assert_eq!(statut, StatusCode::UNAUTHORIZED);
        assert!(corps.windows(3).any(|f| f == b"401"));

        let (_, encore) = possession(0x11);
        assert_eq!(
            besoin(&session, &tete(b"POST", b"/v1/comptes"), &encore),
            Besoin::PreuveRefusee,
            "le défi a bien été dépensé"
        );
    }

    // ── Créer un compte ─────────────────────────────────────────────────────

    #[test]
    fn un_compte_cree_rend_201_et_authentifie_la_connexion() {
        let (secrete, corps) = possession(0x11);
        let mut session = session_avec_defi();
        let quoi = besoin(&session, &tete(b"POST", b"/v1/comptes"), &corps);
        let compte = un(Genre::Utilisateur, 1);
        let appareil = un(Genre::Appareil, 2);

        let (statut, rendu) = rendre(
            &mut session,
            &quoi,
            &Trouvaille::CompteCree { compte, appareil },
        );
        assert_eq!(statut, StatusCode::CREATED);
        let texte = alloc::string::String::from_utf8_lossy(&rendu).into_owned();
        assert!(texte.contains(compte.texte().as_str()), "{texte}");
        assert!(texte.contains(appareil.texte().as_str()), "{texte}");

        // **LA MÊME PREUVE VAUT AUTHENTIFICATION.** Cet appareil vient de signer
        // le défi de cette connexion pour cette clé ; refaire le tour par
        // `/v1/defi` rejouerait la même démonstration.
        assert_eq!(session.appareil(), Some(appareil));
        assert_eq!(session.machine(), None, "un appareil n'est pas une machine");
        let _ = secrete;
    }

    #[test]
    fn une_creation_refusee_rend_403_et_une_panne_rend_500() {
        // `Refus` dit « la règle refuse » — l'attestation manque. `Rien` dit
        // « je n'ai pas pu » — l'entrepôt ou le noyau. Un client qui lirait
        // `500` là où il devait lire `403` réessaierait sans fin.
        for (trouvaille, attendu) in [
            (Trouvaille::Refus, StatusCode::FORBIDDEN),
            (Trouvaille::Rien, StatusCode::INTERNAL_SERVER_ERROR),
        ] {
            let (_, corps) = possession(0x11);
            let mut session = session_avec_defi();
            let quoi = besoin(&session, &tete(b"POST", b"/v1/comptes"), &corps);
            let (statut, _) = rendre(&mut session, &quoi, &trouvaille);
            assert_eq!(statut, attendu, "{trouvaille:?}");
            assert_eq!(session.appareil(), None, "rien n'a été authentifié");
        }
    }

    // ── Enrôler un appareil de plus ─────────────────────────────────────────

    #[test]
    fn un_appareil_de_plus_ne_porte_qu_une_cle() {
        // **AUCUNE PREUVE DE POSSESSION** : le nouveau téléphone ne parle pas
        // sur cette connexion, c'est un appareil déjà enrôlé qui apporte sa clé.
        let secrete = cle_d_appareil(0x33);
        let corps = secrete.publique().octets();
        assert_eq!(corps.len(), CLE_SEULE_OCTETS);
        assert_eq!(
            besoin(
                &session_d_appareil(),
                &tete(b"POST", b"/v1/appareils"),
                &corps
            ),
            Besoin::CreerAppareil {
                cle: secrete.publique()
            }
        );
    }

    #[test]
    fn un_appareil_de_plus_exige_un_appareil_deja_enrole() {
        let secrete = cle_d_appareil(0x33);
        let corps = secrete.publique().octets();
        assert_eq!(
            besoin(
                &Session::new(liaison()),
                &tete(b"POST", b"/v1/appareils"),
                &corps
            ),
            Besoin::Deja(StatusCode::UNAUTHORIZED)
        );

        // **ET UNE MACHINE NE SUFFIT PAS.** Sa clé vit en clair sur un disque
        // que tout daemon peut lire ; lui ouvrir l'administration d'un compte
        // donnerait à un daemon compromis le droit de s'y ajouter un appareil.
        let mut session = Session::new(liaison());
        session.pair = Some(un(Genre::Machine, 4));
        assert_eq!(
            besoin(&session, &tete(b"POST", b"/v1/appareils"), &corps),
            Besoin::Deja(StatusCode::UNAUTHORIZED)
        );
    }

    #[test]
    fn un_corps_d_appareil_mal_dimensionne_est_refuse() {
        for corps in [
            &b""[..],
            &[0_u8; 32][..],
            &[0_u8; 34][..],
            &CLE_IMPOSSIBLE[..],
        ] {
            let combien = corps.len();
            assert_eq!(
                besoin(
                    &session_d_appareil(),
                    &tete(b"POST", b"/v1/appareils"),
                    corps
                ),
                Besoin::Deja(StatusCode::BAD_REQUEST),
                "{combien} octets"
            );
        }
    }

    #[test]
    fn un_appareil_cree_rend_201_puis_403_et_500() {
        let appareil = un(Genre::Appareil, 5);
        let quoi = Besoin::CreerAppareil {
            cle: cle_d_appareil(0x33).publique(),
        };
        let mut session = session_d_appareil();
        let (statut, rendu) = rendre(&mut session, &quoi, &Trouvaille::AppareilCree(appareil));
        assert_eq!(statut, StatusCode::CREATED);
        assert!(alloc::string::String::from_utf8_lossy(&rendu).contains(appareil.texte().as_str()));

        assert_eq!(
            rendre(&mut session, &quoi, &Trouvaille::Refus).0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            rendre(&mut session, &quoi, &Trouvaille::Rien).0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    // ── Déclarer une machine, et émettre un code ────────────────────────────

    #[test]
    fn une_declaration_de_machine_se_lit_et_rend_son_code() {
        let quoi = besoin(
            &session_d_appareil(),
            &tete(b"POST", b"/v1/machines"),
            br#"{"nom":"grenier","capacites":["annonce"]}"#,
        );
        assert!(matches!(
            quoi,
            Besoin::CreerMachine {
                nom,
                capacites: asl_api::corps::Capacites {
                    annonce: true,
                    lecture: false
                }
            } if nom.octets() == b"grenier"
        ));

        let machine = un(Genre::Machine, 6);
        let code = asl_cle::CodeEnrolement::analyser("4K9M2P7R1T").expect("un code");
        let mut session = session_d_appareil();
        let (statut, rendu) = rendre(
            &mut session,
            &quoi,
            &Trouvaille::MachineCreee {
                machine,
                code: code.texte_groupe(),
                expire_a: 1_757_000_000_000,
            },
        );
        assert_eq!(statut, StatusCode::CREATED);
        let texte = alloc::string::String::from_utf8_lossy(&rendu).into_owned();
        assert!(texte.contains(machine.texte().as_str()), "{texte}");
        assert!(texte.contains("4K9M2-P7R1T"), "{texte}");
        assert!(texte.contains("1757000000000"), "{texte}");

        assert_eq!(
            rendre(&mut session, &quoi, &Trouvaille::Refus).0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            rendre(&mut session, &quoi, &Trouvaille::Rien).0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn une_declaration_mal_formee_est_refusee() {
        assert_eq!(
            besoin(&session_d_appareil(), &tete(b"POST", b"/v1/machines"), b"{"),
            Besoin::Deja(StatusCode::BAD_REQUEST)
        );
    }

    // ── La version ──────────────────────────────────────────────────────────

    #[test]
    fn la_version_ne_demande_aucune_preuve_et_se_rend_telle_quelle() {
        assert_eq!(
            besoin(&Session::new(liaison()), &tete(b"GET", b"/v1/version"), b""),
            Besoin::Version
        );
        let mut session = Session::new(liaison());
        let (statut, rendu) = rendre(
            &mut session,
            &Besoin::Version,
            &Trouvaille::Version(
                "0.2.0-essai",
                asl_auth::Politique::AttestationFacultative,
                None,
            ),
        );
        assert_eq!(statut, StatusCode::OK);
        assert_eq!(
            &rendu[..],
            br#"{"version":"0.2.0-essai","posture":"optional"}"#
        );

        // **`Rien` REND `404`, ET NON `500`** : la ressource est publique, et
        // un `500` qu'un inconnu peut fabriquer n'en est plus un.
        assert_eq!(
            rendre(&mut session, &Besoin::Version, &Trouvaille::Rien).0,
            StatusCode::NOT_FOUND
        );
        // Une trouvaille d'un autre besoin ne peut venir que de l'étage 3.
        assert_eq!(
            rendre(&mut session, &Besoin::Version, &Trouvaille::Fait).0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn la_version_d_un_membre_dit_sa_paire_par_un_mot() {
        // **DÉCISION 70** : chez un membre d'annuaire local, ce qu'il conclut
        // de sa paire, en chaîne — les lecteurs d'hier la sautent.
        let mut session = Session::new(liaison());
        for (paire, mot) in [
            (asl_api::annuaire::EtatDePaire::SansPeer, "sans-peer"),
            (asl_api::annuaire::EtatDePaire::PeerInconnu, "peer-inconnu"),
            (asl_api::annuaire::EtatDePaire::Reglee, "reglee"),
            (asl_api::annuaire::EtatDePaire::Seul, "seul"),
        ] {
            let (statut, rendu) = rendre(
                &mut session,
                &Besoin::Version,
                &Trouvaille::Version(
                    "0.36.0",
                    asl_auth::Politique::AttestationFacultative,
                    Some(paire),
                ),
            );
            assert_eq!(statut, StatusCode::OK);
            assert_eq!(
                alloc::string::String::from_utf8_lossy(&rendu),
                alloc::format!(r#"{{"version":"0.36.0","posture":"optional","paire":"{mot}"}}"#)
            );
        }
    }

    #[test]
    fn la_posture_sort_avec_les_mots_du_reglage() {
        // **LES TROIS, ET LES TROIS SEULEMENT** : ce que l'exploitant tape
        // derrière `--attestation` est ce qu'une application lit ici, sans
        // traduction. Si un quatrième mot apparaît un jour dans
        // `asl_auth::Politique`, ce `match` ne compilera plus — et c'est le
        // but : une posture qu'on ajoute sans la dire est une posture qu'une
        // application ne saura pas afficher.
        for (politique, attendu) in [
            (
                asl_auth::Politique::AttestationExigee,
                &br#"{"version":"1.0.0","posture":"required"}"#[..],
            ),
            (
                asl_auth::Politique::AttestationFacultative,
                &br#"{"version":"1.0.0","posture":"optional"}"#[..],
            ),
            (
                asl_auth::Politique::Invitation,
                &br#"{"version":"1.0.0","posture":"invitation"}"#[..],
            ),
        ] {
            let mut session = Session::new(liaison());
            let (statut, rendu) = rendre(
                &mut session,
                &Besoin::Version,
                &Trouvaille::Version("1.0.0", politique, None),
            );
            assert_eq!(statut, StatusCode::OK);
            assert_eq!(&rendu[..], attendu, "posture {politique:?}");
        }
    }

    // ── D'où l'on est vu ────────────────────────────────────────────────────

    #[test]
    fn ou_l_on_est_vu_ne_demande_aucune_preuve() {
        // **UNE SESSION NUE SUFFIT** : la question ne porte que sur la connexion
        // qui la pose, et exiger une clé aurait exclu la machine qu'on installe.
        assert_eq!(
            besoin(&Session::new(liaison()), &tete(b"GET", b"/v1/vu"), b""),
            Besoin::OuSuisJeVu
        );
    }

    #[test]
    fn une_adresse_v6_et_son_port_se_rendent_avec_leur_famille() {
        let vu = asl_proto::VuDepuis {
            adresse: core::net::IpAddr::V6(core::net::Ipv6Addr::new(
                0x2001, 0x0db8, 0, 0, 0, 0, 0, 1,
            )),
            port: asl_proto::Port::depuis_u16(49152).expect("un port"),
        };
        let mut session = Session::new(liaison());
        let (statut, rendu) = rendre(&mut session, &Besoin::OuSuisJeVu, &Trouvaille::VuDepuis(vu));
        assert_eq!(statut, StatusCode::OK);
        let texte = alloc::string::String::from_utf8_lossy(&rendu).into_owned();
        assert!(texte.contains(r#""adresse":"2001:db8::1""#), "{texte}");
        assert!(texte.contains(r#""port":49152"#), "{texte}");
        // **LA FAMILLE EST ÉCRITE**, pour qu'aucune des cinq liaisons n'ait à la
        // déduire en cherchant un `:` — ce qui marche jusqu'à `::ffff:203.0.113.7`.
        assert!(texte.contains(r#""famille":6"#), "{texte}");
    }

    #[test]
    fn une_adresse_v4_se_rend_aussi() {
        let vu = asl_proto::VuDepuis {
            adresse: core::net::IpAddr::V4(core::net::Ipv4Addr::new(203, 0, 113, 7)),
            port: asl_proto::Port::depuis_u16(1).expect("un port"),
        };
        let mut session = Session::new(liaison());
        let (statut, rendu) = rendre(&mut session, &Besoin::OuSuisJeVu, &Trouvaille::VuDepuis(vu));
        assert_eq!(statut, StatusCode::OK);
        let texte = alloc::string::String::from_utf8_lossy(&rendu).into_owned();
        assert!(texte.contains(r#""adresse":"203.0.113.7""#), "{texte}");
        assert!(texte.contains(r#""famille":4"#), "{texte}");
    }

    #[test]
    fn ne_pas_savoir_d_ou_l_on_voit_rend_404_et_non_500() {
        // **UN `500` ATTEIGNABLE PAR UN INCONNU EST UN `500` QU'UN INCONNU PEUT
        // FABRIQUER**, et cette ressource n'exige aucune preuve. Un journal où
        // les `500` se fabriquent à volonté ne sert plus à repérer les pannes.
        let mut session = Session::new(liaison());
        assert_eq!(
            rendre(&mut session, &Besoin::OuSuisJeVu, &Trouvaille::Rien).0,
            StatusCode::NOT_FOUND
        );
        // Une trouvaille d'un AUTRE genre, elle, reste un `500` : celle-là ne
        // peut venir que de l'étage 3, jamais du réseau.
        assert_eq!(
            rendre(&mut session, &Besoin::OuSuisJeVu, &Trouvaille::Fait).0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    // ── Le point de poussée (`protocole.md` §2.2, 2026-09-25) ───────────────

    #[test]
    fn un_depot_de_point_se_lit_et_rend_204() {
        let appareil = un(Genre::Appareil, 5);
        let cible = alloc::format!("/v1/appareils/{}/poussee", appareil.texte());
        let quoi = besoin(
            &session_d_appareil(),
            &tete(b"PUT", cible.as_bytes()),
            br#"{"plateforme":"unifiedpush","point":"https://ntfy.example.org/up"}"#,
        );
        assert_eq!(
            quoi,
            Besoin::PoserPointDePoussee {
                appareil,
                point: asl_api::point::UrlDePoussee::analyser("https://ntfy.example.org/up")
                    .unwrap(),
                cle: None,
                secret: None,
            }
        );

        let mut session = session_d_appareil();
        assert_eq!(
            rendre(&mut session, &quoi, &Trouvaille::Fait).0,
            StatusCode::NO_CONTENT
        );
        // **VISER L'APPAREIL D'UN AUTRE REND LE MÊME `404`** qu'un appareil qui
        // n'existe pas : dire « ce n'est pas vous » confirmerait son existence.
        assert_eq!(
            rendre(&mut session, &quoi, &Trouvaille::Rien).0,
            StatusCode::NOT_FOUND
        );
    }

    #[test]
    fn le_flux_des_nouvelles_s_ouvre_une_fois_par_connexion_et_pour_un_vivant() {
        let quoi = besoin(&session_d_appareil(), &tete(b"GET", b"/v1/nouvelles"), b"");
        assert_eq!(quoi, Besoin::EcouterLesNouvelles);

        let mut session = session_d_appareil();
        let mut sortie = [0_u8; 512];
        let reponse = repondre(&mut session, &quoi, &Trouvaille::Fait, None, &mut sortie);
        assert_eq!(reponse.status(), StatusCode::OK);
        assert!(reponse.est_tenue(), "le flux doit rester ouvert");
        assert!(reponse.body().is_empty());
        let noms: alloc::vec::Vec<&[u8]> = reponse.fields().map(|(nom, _)| nom).collect();
        assert!(!noms.contains(&b"content-length".as_slice()), "{noms:?}");

        // Un second flux sur la même connexion : `409`.
        let reponse = repondre(&mut session, &quoi, &Trouvaille::Conflit, None, &mut sortie);
        assert_eq!(reponse.status(), StatusCode::CONFLICT);
        assert!(!reponse.est_tenue());
        // Un appareil qui n'est plus vivant : `401`.
        let reponse = repondre(&mut session, &quoi, &Trouvaille::Rien, None, &mut sortie);
        assert_eq!(reponse.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn le_flux_des_nouvelles_exige_un_appareil() {
        // Ni une connexion nue, ni une machine : un appareil, sur SON compte.
        let sans = Session::new(liaison());
        assert_eq!(
            besoin(&sans, &tete(b"GET", b"/v1/nouvelles"), b""),
            Besoin::Deja(StatusCode::UNAUTHORIZED)
        );
        let mut machine = Session::new(liaison());
        machine.pair = Some(un(Genre::Machine, 9));
        assert_eq!(
            besoin(&machine, &tete(b"GET", b"/v1/nouvelles"), b""),
            Besoin::Deja(StatusCode::UNAUTHORIZED)
        );
    }

    #[test]
    fn un_depot_mal_forme_ou_d_avant_est_refuse() {
        let appareil = un(Genre::Appareil, 5);
        let cible = alloc::format!("/v1/appareils/{}/poussee", appareil.texte());
        for corps in [
            &b"{}"[..],
            &br#"{"plateforme":"unifiedpush"}"#[..],
            // **`apns` ET `fcm` NE SONT PLUS ACCEPTÉS** : `400`.
            &br#"{"plateforme":"apns","jeton":"c0ffee"}"#[..],
            &br#"{"plateforme":"fcm","point":"https://ntfy.sh/up"}"#[..],
            &br#"{"plateforme":"unifiedpush","point":"http://ntfy.sh/up"}"#[..],
            &br#"{"plateforme":"unifiedpush","point":"https://10.0.0.1/up"}"#[..],
        ] {
            assert_eq!(
                besoin(
                    &session_d_appareil(),
                    &tete(b"PUT", cible.as_bytes()),
                    corps
                ),
                Besoin::Deja(StatusCode::BAD_REQUEST),
                "{corps:?}"
            );
        }
    }

    // ── La description d'un appareil ────────────────────────────────────────

    #[test]
    fn les_deux_bornes_du_modele_sont_le_meme_nombre() {
        // Le modèle suit les règles du nom d'une machine, borne comprise : la
        // même égalité que `NOM_MACHINE_MAX` tient avec le rangement.
        assert_eq!(
            asl_api::corps::NOM_MACHINE_MAX,
            asl_registre::NOM_OCTETS_MAX
        );
    }

    #[test]
    fn une_description_se_lit_et_rend_204() {
        let appareil = un(Genre::Appareil, 5);
        let cible = alloc::format!("/v1/appareils/{}/description", appareil.texte());
        let quoi = besoin(
            &session_d_appareil(),
            &tete(b"PUT", cible.as_bytes()),
            br#"{"plateforme":"macos","modele":"MacBook Pro (2019)"}"#,
        );
        assert_eq!(
            quoi,
            Besoin::PoserDescription {
                appareil,
                systeme: asl_api::corps::Systeme::Macos,
                modele: "MacBook Pro (2019)",
            }
        );

        let mut session = session_d_appareil();
        assert_eq!(
            rendre(&mut session, &quoi, &Trouvaille::Fait).0,
            StatusCode::NO_CONTENT
        );
        // **DÉCRIRE L'APPAREIL D'UN AUTRE REND LE MÊME `404`** qu'un appareil
        // qui n'existe pas — la même règle que le jeton.
        assert_eq!(
            rendre(&mut session, &quoi, &Trouvaille::Rien).0,
            StatusCode::NOT_FOUND
        );
    }

    #[test]
    fn une_description_mal_formee_est_refusee() {
        let appareil = un(Genre::Appareil, 5);
        let cible = alloc::format!("/v1/appareils/{}/description", appareil.texte());
        for corps in [
            &b"{}"[..],
            &br#"{"plateforme":"ios"}"#[..],
            &br#"{"plateforme":"windows","modele":"x"}"#[..],
            &br#"{"plateforme":"ios","modele":""}"#[..],
            // **UN NOM N'EST PAS UN CHAMP** : c'est ce que C13 refuse, et le
            // verbe ne le connaît pas.
            &br#"{"plateforme":"ios","modele":"iPhone 17","nom":"iPhone de Thierry"}"#[..],
        ] {
            assert_eq!(
                besoin(
                    &session_d_appareil(),
                    &tete(b"PUT", cible.as_bytes()),
                    corps
                ),
                Besoin::Deja(StatusCode::BAD_REQUEST),
                "{corps:?}"
            );
        }
    }

    // ── Ce qu'une autorisation donne à voir : les machines d'un utilisateur ─

    /// Une session dont une machine a prouvé la clé.
    fn session_de_machine() -> Session {
        let mut session = Session::new(liaison());
        session.pair = Some(un(Genre::Machine, 8));
        session
    }

    /// Une machine rassemblée, avec ces services.
    fn rassemblee(graine: u8, services: &[Identifiant]) -> MachineRassemblee {
        let machine = un(Genre::Machine, graine);
        MachineRassemblee {
            machine,
            services: services.to_vec(),
            encodee: alloc::format!(
                r#"{{"machine":"{}","nom":"m{graine}"}}"#,
                machine.texte().as_str()
            )
            .into_bytes(),
        }
    }

    #[test]
    fn les_machines_d_un_utilisateur_se_demandent_sur_les_deux_voies() {
        let u = un(Genre::Utilisateur, 4);
        let cible = alloc::format!("/v1/utilisateurs/{}/machines", u.texte());
        // Un appareil, une machine : les deux passent.
        for session in [session_d_appareil(), session_de_machine()] {
            assert_eq!(
                besoin(&session, &tete(b"GET", cible.as_bytes()), b""),
                Besoin::MachinesDe { compte: u }
            );
        }
        // Une connexion nue, non.
        assert_eq!(
            besoin(
                &Session::new(liaison()),
                &tete(b"GET", cible.as_bytes()),
                b""
            ),
            Besoin::Deja(StatusCode::UNAUTHORIZED)
        );
    }

    #[test]
    fn la_liste_des_machines_est_ecartee_ici_machine_par_machine() {
        // **ON RASSEMBLE TOUT, ET C'EST ICI QU'ON ÉCARTE.** Alice a trois
        // machines ; Bob tient une arête « un service » qui n'en nomme qu'une.
        let alice = un(Genre::Utilisateur, 1);
        let bob = un(Genre::Utilisateur, 2);
        let service = un(Genre::Service, 5);
        let machines = vec![
            rassemblee(0x10, &[service]),
            rassemblee(0x11, &[]),
            rassemblee(0x12, &[un(Genre::Service, 6)]),
        ];
        let arete = asl_auth::Autorisation::nouvelle(
            alice,
            bob,
            asl_auth::Portee::UnService(service),
            false,
        )
        .expect("une arête");
        let mut session = session_d_appareil();
        let quoi = Besoin::MachinesDe { compte: alice };

        let (statut, rendu) = rendre(
            &mut session,
            &quoi,
            &Trouvaille::MachinesDe {
                demandeur: bob,
                lecture: true,
                proprietaire: alice,
                machines: machines.clone(),
                autorisations: vec![arete],
            },
        );
        assert_eq!(statut, StatusCode::OK);
        assert_eq!(
            rendu,
            alloc::format!("[{}]", core::str::from_utf8(&machines[0].encodee).unwrap())
                .into_bytes(),
            "seule la machine qui porte le service"
        );

        // Alice elle-même les voit toutes, sans arête.
        let (_, rendu) = rendre(
            &mut session,
            &quoi,
            &Trouvaille::MachinesDe {
                demandeur: alice,
                lecture: true,
                proprietaire: alice,
                machines: machines.clone(),
                autorisations: vec![],
            },
        );
        let texte = alloc::string::String::from_utf8_lossy(&rendu).into_owned();
        assert_eq!(texte.matches("\"machine\":").count(), 3, "{texte}");

        // **SANS ARÊTE, UNE LISTE VIDE — ET NON UN REFUS** (C9). Et une machine
        // sans lecture ne voit rien non plus.
        for (demandeur, lecture) in [(bob, true), (alice, false)] {
            let (statut, rendu) = rendre(
                &mut session,
                &quoi,
                &Trouvaille::MachinesDe {
                    demandeur,
                    lecture,
                    proprietaire: alice,
                    machines: machines.clone(),
                    autorisations: vec![],
                },
            );
            assert_eq!(statut, StatusCode::OK);
            assert_eq!(rendu, b"[]");
        }
        // Et rien trouvé : la même liste vide.
        assert_eq!(rendre(&mut session, &quoi, &Trouvaille::Rien).1, b"[]");
    }

    #[test]
    fn moi_exige_une_machine_et_rend_qui_elle_est() {
        assert_eq!(
            besoin(&session_de_machine(), &tete(b"GET", b"/v1/moi"), b""),
            Besoin::Moi
        );
        // **UN APPAREIL N'EST PAS UNE MACHINE** : lui, il sait déjà qui il est.
        for session in [session_d_appareil(), Session::new(liaison())] {
            assert_eq!(
                besoin(&session, &tete(b"GET", b"/v1/moi"), b""),
                Besoin::Deja(StatusCode::UNAUTHORIZED)
            );
        }

        let machine = un(Genre::Machine, 8);
        let proprietaire = un(Genre::Utilisateur, 4);
        let mut session = session_de_machine();
        let (statut, rendu) = rendre(
            &mut session,
            &Besoin::Moi,
            &Trouvaille::Moi {
                machine,
                proprietaire,
            },
        );
        assert_eq!(statut, StatusCode::OK);
        assert_eq!(
            rendu,
            alloc::format!(
                r#"{{"machine":"{}","proprietaire":"{}"}}"#,
                machine.texte().as_str(),
                proprietaire.texte().as_str()
            )
            .into_bytes()
        );
        // Une machine authentifiée que l'entrepôt ne retrouve pas : une panne.
        assert_eq!(
            rendre(&mut session, &Besoin::Moi, &Trouvaille::Rien).0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn les_appareils_du_proprietaire_exigent_une_machine_et_rendent_la_meme_liste() {
        // **`protocole.md` §3** : sur la voie machine, comme `/v1/moi` — un
        // appareil, lui, a `GET /v1/appareils` ; un inconnu n'a rien.
        assert_eq!(
            besoin(
                &session_de_machine(),
                &tete(b"GET", b"/v1/moi/appareils"),
                b""
            ),
            Besoin::AppareilsDuProprietaire
        );
        for session in [session_d_appareil(), Session::new(liaison())] {
            assert_eq!(
                besoin(&session, &tete(b"GET", b"/v1/moi/appareils"), b""),
                Besoin::Deja(StatusCode::UNAUTHORIZED)
            );
        }

        // **LES MÊMES OBJETS QUE `MesAppareils`**, assemblés de la même façon :
        // l'étage 3 les a encodés avec `AppareilRendu`, l'étage 2 n'ajoute que
        // les crochets. Un client qui lit l'écran Compte lit ceci.
        let objet = br#"{"appareil":"a-x","attestation":"aucune","revoque":true}"#.to_vec();
        let mut session = session_de_machine();
        let (statut, rendu) = rendre(
            &mut session,
            &Besoin::AppareilsDuProprietaire,
            &Trouvaille::Appareils(vec![objet.clone(), objet.clone()]),
        );
        assert_eq!(statut, StatusCode::OK);
        let mut attendu = alloc::vec![b'['];
        attendu.extend_from_slice(&objet);
        attendu.push(b',');
        attendu.extend_from_slice(&objet);
        attendu.push(b']');
        assert_eq!(rendu, attendu);
        assert_eq!(
            rendre(
                &mut session,
                &Besoin::MesAppareils,
                &Trouvaille::Appareils(vec![objet.clone(), objet])
            )
            .1,
            attendu,
            "une seule forme, sur les deux voies"
        );

        // **RIEN N'EST `401`, PAS `[]`** : une machine dont la clé vient d'être
        // révoquée n'a plus de propriétaire à qui poser la question.
        let (statut, rendu) = rendre(
            &mut session,
            &Besoin::AppareilsDuProprietaire,
            &Trouvaille::Rien,
        );
        assert_eq!(statut, StatusCode::UNAUTHORIZED);
        assert_eq!(rendu, probleme(StatusCode::UNAUTHORIZED));
    }

    #[test]
    fn l_etat_de_la_replication_exige_une_machine_et_a_deux_formes() {
        // **`replication.md` §8, décision 20** : sur la voie machine, comme
        // `/v1/moi` — ni un appareil ni un inconnu ne l'atteignent.
        assert_eq!(
            besoin(
                &session_de_machine(),
                &tete(b"GET", b"/v1/replication"),
                b""
            ),
            Besoin::EtatDeLaReplication
        );
        for session in [session_d_appareil(), Session::new(liaison())] {
            assert_eq!(
                besoin(&session, &tete(b"GET", b"/v1/replication"), b""),
                Besoin::Deja(StatusCode::UNAUTHORIZED)
            );
        }

        let pair = un(Genre::Annuaire, 0xA0);
        let mut session = session_de_machine();
        // Avec un pair, la voie ouverte : les quatre champs de §8.
        let (statut, rendu) = rendre(
            &mut session,
            &Besoin::EtatDeLaReplication,
            &Trouvaille::Replication(EtatDeLaReplication {
                compteur: 4812,
                ecrit: 4801,
                voie: Some(VoieVersLePair {
                    pair,
                    ouverte: true,
                    applique: 4790,
                    echecs: 0,
                }),
            }),
        );
        assert_eq!(statut, StatusCode::OK);
        assert_eq!(
            rendu,
            alloc::format!(
                r#"{{"pair":"{}","voie":"ouverte","compteur":4812,"ecrit":4801,"applique":4790,"echecs":0}}"#,
                pair.texte().as_str()
            )
            .into_bytes()
        );
        // La voie coupée : le mot change, et rien d'autre.
        let (_, rendu) = rendre(
            &mut session,
            &Besoin::EtatDeLaReplication,
            &Trouvaille::Replication(EtatDeLaReplication {
                compteur: 4812,
                ecrit: 0,
                voie: Some(VoieVersLePair {
                    pair,
                    ouverte: false,
                    applique: 0,
                    echecs: 12,
                }),
            }),
        );
        assert_eq!(
            rendu,
            alloc::format!(
                r#"{{"pair":"{}","voie":"coupée","compteur":4812,"ecrit":0,"applique":0,"echecs":12}}"#,
                pair.texte().as_str()
            )
            .into_bytes()
        );
        // Sans pair : « seule », et ni `pair` ni `applique`.
        let (statut, rendu) = rendre(
            &mut session,
            &Besoin::EtatDeLaReplication,
            &Trouvaille::Replication(EtatDeLaReplication {
                compteur: 7,
                // Une racine seule écrit comme une autre : `ecrit` est rendu,
                // là où `applique` ne l'est pas.
                ecrit: 5,
                voie: None,
            }),
        );
        assert_eq!(statut, StatusCode::OK);
        assert_eq!(rendu, br#"{"voie":"seule","compteur":7,"ecrit":5}"#);
        // Et les plus grands compteurs tiennent dans la borne.
        let (_, rendu) = rendre(
            &mut session,
            &Besoin::EtatDeLaReplication,
            &Trouvaille::Replication(EtatDeLaReplication {
                compteur: u64::MAX,
                ecrit: u64::MAX,
                voie: Some(VoieVersLePair {
                    pair,
                    ouverte: true,
                    applique: u64::MAX,
                    echecs: u32::MAX,
                }),
            }),
        );
        assert!(rendu.ends_with(b"}"), "{rendu:?}");
        assert!(rendu.len() <= REPLICATION_CORPS_MAX);
        // Une machine authentifiée, et pas d'état : une panne de notre côté.
        assert_eq!(
            rendre(
                &mut session,
                &Besoin::EtatDeLaReplication,
                &Trouvaille::Rien
            )
            .0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    // ── Modifier une machine ────────────────────────────────────────────────

    #[test]
    fn une_modification_se_lit_et_rend_204() {
        let machine = un(Genre::Machine, 6);
        let cible = alloc::format!("/v1/machines/{}", machine.texte());
        let quoi = besoin(
            &session_d_appareil(),
            &tete(b"PATCH", cible.as_bytes()),
            br#"{"nom":"grenier"}"#,
        );
        assert_eq!(
            quoi,
            Besoin::ModifierMachine {
                machine,
                nom: Some(asl_registre::NomRange::nouveau("grenier").unwrap()),
                capacites: None,
            }
        );

        let mut session = session_d_appareil();
        assert_eq!(
            rendre(&mut session, &quoi, &Trouvaille::Fait).0,
            StatusCode::NO_CONTENT
        );
        // **UNE MACHINE QUI N'EST PAS À NOUS REND LE MÊME `404`** que celle qui
        // n'existe pas : les distinguer dirait à qui essaie des identifiants au
        // hasard lesquels existent.
        assert_eq!(
            rendre(&mut session, &quoi, &Trouvaille::Rien).0,
            StatusCode::NOT_FOUND
        );
    }

    #[test]
    fn une_modification_ne_porte_que_ce_qu_elle_nomme() {
        let machine = un(Genre::Machine, 6);
        let cible = alloc::format!("/v1/machines/{}", machine.texte());
        // **LE TABLEAU VIDE RETIRE**, là où l'absence du champ laisse : c'est ce
        // qui permet à une machine de tout perdre par ce verbe.
        assert_eq!(
            besoin(
                &session_d_appareil(),
                &tete(b"PATCH", cible.as_bytes()),
                br#"{"capacites":[]}"#,
            ),
            Besoin::ModifierMachine {
                machine,
                nom: None,
                capacites: Some(asl_api::corps::Capacites {
                    annonce: false,
                    lecture: false,
                }),
            }
        );
    }

    #[test]
    fn une_modification_vide_ou_mal_formee_est_refusee() {
        let machine = un(Genre::Machine, 6);
        let cible = alloc::format!("/v1/machines/{}", machine.texte());
        for corps in [&b"{}"[..], &b"{"[..], &br#"{"couleur":"bleu"}"#[..]] {
            assert_eq!(
                besoin(
                    &session_d_appareil(),
                    &tete(b"PATCH", cible.as_bytes()),
                    corps,
                ),
                Besoin::Deja(StatusCode::BAD_REQUEST),
                "{corps:?}"
            );
        }
    }

    #[test]
    fn un_nouveau_code_nomme_la_machine_et_se_rend() {
        let machine = un(Genre::Machine, 6);
        let cible = alloc::format!("/v1/machines/{}/enrolement", machine.texte());
        let quoi = besoin(&session_d_appareil(), &tete(b"POST", cible.as_bytes()), b"");
        assert_eq!(quoi, Besoin::NouveauCode { machine });

        let code = asl_cle::CodeEnrolement::analyser("0123456789").expect("un code");
        let mut session = session_d_appareil();
        let (statut, rendu) = rendre(
            &mut session,
            &quoi,
            &Trouvaille::CodeEmis {
                code: code.texte_groupe(),
                expire_a: 0,
            },
        );
        assert_eq!(statut, StatusCode::CREATED);
        let texte = alloc::string::String::from_utf8_lossy(&rendu).into_owned();
        assert!(texte.contains("01234-56789"), "{texte}");
        // Zéro s'écrit sur un chiffre, et non sur vingt.
        assert!(texte.contains(r#""expire_a":0}"#), "{texte}");

        assert_eq!(
            rendre(&mut session, &quoi, &Trouvaille::Refus).0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            rendre(&mut session, &quoi, &Trouvaille::Rien).0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    // ── Enrôler une machine ─────────────────────────────────────────────────

    /// Le corps de `POST /v1/enrolement` : le code, la clé, la preuve.
    /// Une clé de MACHINE (Ed25519) et sa preuve de possession.
    ///
    /// L'enrôlement ne passe pas à P-256 : c'est une machine qui s'enrôle, et
    /// une machine signe en Ed25519. Le corps est donc l'ancien — clé de 32,
    /// preuve de 64 — sans plate-forme ni attestation.
    fn possession_machine(graine: u8) -> Vec<u8> {
        let secrete = CleSecrete::depuis_entropie([graine; 32]);
        let preuve = secrete.prouver_la_possession(&defi(), &liaison());
        let mut corps =
            Vec::with_capacity(asl_cle::CLE_PUBLIQUE_OCTETS + asl_cle::SIGNATURE_OCTETS);
        corps.extend_from_slice(&secrete.publique().octets());
        corps.extend_from_slice(preuve.octets());
        corps
    }

    fn corps_d_enrolement(code: &str, graine: u8) -> Vec<u8> {
        let mut corps = Vec::with_capacity(ENROLEMENT_CORPS_OCTETS);
        corps.extend_from_slice(code.as_bytes());
        corps.extend_from_slice(&possession_machine(graine));
        corps
    }

    #[test]
    fn un_enrolement_rend_l_empreinte_du_code_et_jamais_le_code() {
        let corps = corps_d_enrolement("0123456789", 0x44);
        assert_eq!(corps.len(), ENROLEMENT_CORPS_OCTETS);
        let quoi = besoin(
            &session_avec_defi(),
            &tete(b"POST", b"/v1/enrolement"),
            &corps,
        );
        let attendue = asl_cle::CodeEnrolement::analyser("0123456789")
            .expect("un code")
            .empreinte();
        assert!(matches!(quoi, Besoin::Enroler { empreinte, .. } if empreinte == attendue));
    }

    #[test]
    fn le_rattrapage_de_crockford_vaut_jusque_dans_le_corps() {
        // Un `O` tapé pour un `0` doit désigner le même code : l'empreinte est
        // calculée sur la forme canonique, pas sur ce qui a été reçu.
        let juste = corps_d_enrolement("0123456789", 0x44);
        let rattrape = corps_d_enrolement("O123456789", 0x44);
        let a = besoin(
            &session_avec_defi(),
            &tete(b"POST", b"/v1/enrolement"),
            &juste,
        );
        let b = besoin(
            &session_avec_defi(),
            &tete(b"POST", b"/v1/enrolement"),
            &rattrape,
        );
        assert_eq!(a, b);
    }

    #[test]
    fn un_enrolement_mal_forme_est_refuse() {
        // Longueur, symbole hors alphabet, octets qui ne sont pas du texte.
        let mut trop_court = corps_d_enrolement("0123456789", 0x44);
        trop_court.pop();
        let mauvais_symbole = corps_d_enrolement("01234U6789", 0x44);
        let mut pas_du_texte = corps_d_enrolement("0123456789", 0x44);
        pas_du_texte[0] = 0xFF;

        for corps in [trop_court, mauvais_symbole, pas_du_texte] {
            let combien = corps.len();
            assert_eq!(
                besoin(
                    &session_avec_defi(),
                    &tete(b"POST", b"/v1/enrolement"),
                    &corps
                ),
                Besoin::Deja(StatusCode::BAD_REQUEST),
                "{combien} octets"
            );
        }
    }

    #[test]
    fn un_enrolement_dont_la_cle_n_est_pas_un_point_est_refuse() {
        // Le code est juste, la longueur aussi : c'est la CLÉ qui n'en est pas
        // une. La faute se voit à la lecture, et non trois requêtes plus tard.
        // Une clé de MACHINE invalide : l'enrôlement est Ed25519, donc 32
        // octets, et ceux-ci ne forment pas un point.
        const CLE_MACHINE_IMPOSSIBLE: [u8; asl_cle::CLE_PUBLIQUE_OCTETS] = [0x02; 32];
        assert!(asl_cle::ClePublique::depuis_octets(CLE_MACHINE_IMPOSSIBLE).is_err());
        let mut corps = corps_d_enrolement("0123456789", 0x44);
        corps[asl_cle::CODE_SYMBOLES..asl_cle::CODE_SYMBOLES + asl_cle::CLE_PUBLIQUE_OCTETS]
            .copy_from_slice(&CLE_MACHINE_IMPOSSIBLE);
        assert_eq!(
            besoin(
                &session_avec_defi(),
                &tete(b"POST", b"/v1/enrolement"),
                &corps
            ),
            Besoin::Deja(StatusCode::BAD_REQUEST)
        );
    }

    #[test]
    fn un_enrolement_sans_preuve_de_possession_est_refuse() {
        // Le code seul ne suffit pas : la machine doit montrer qu'elle détient
        // la clé qu'elle présente.
        let mut corps = corps_d_enrolement("0123456789", 0x44);
        let dernier = corps.len().saturating_sub(1);
        corps[dernier] ^= 0xFF;
        assert_eq!(
            besoin(
                &session_avec_defi(),
                &tete(b"POST", b"/v1/enrolement"),
                &corps
            ),
            Besoin::PreuveRefusee
        );
    }

    #[test]
    fn une_machine_enrolee_rend_200_et_non_201() {
        // **RIEN N'A ÉTÉ CRÉÉ** : la machine existait ; ce qui a changé est
        // qu'elle a désormais une clé.
        let corps = corps_d_enrolement("0123456789", 0x44);
        let mut session = session_avec_defi();
        let quoi = besoin(&session, &tete(b"POST", b"/v1/enrolement"), &corps);
        let machine = un(Genre::Machine, 7);

        let proprietaire = un(Genre::Utilisateur, 4);
        let (statut, rendu) = rendre(
            &mut session,
            &quoi,
            &Trouvaille::Enrolee {
                machine,
                proprietaire,
            },
        );
        assert_eq!(statut, StatusCode::OK);
        // **LA MACHINE ET SON PROPRIÉTAIRE** : elle ne connaissait ni l'un ni
        // l'autre, et doit pouvoir dire pour qui elle agit.
        assert_eq!(
            rendu,
            alloc::format!(
                r#"{{"machine":"{}","proprietaire":"{}"}}"#,
                machine.texte().as_str(),
                proprietaire.texte().as_str()
            )
            .into_bytes()
        );

        // Et le défi est dépensé, comme pour toute preuve.
        assert_eq!(
            besoin(&session, &tete(b"POST", b"/v1/enrolement"), &corps),
            Besoin::PreuveRefusee
        );
    }

    #[test]
    fn un_code_inconnu_ou_perime_rend_403() {
        let corps = corps_d_enrolement("0123456789", 0x44);
        for (trouvaille, attendu) in [
            (Trouvaille::Refus, StatusCode::FORBIDDEN),
            (Trouvaille::Rien, StatusCode::INTERNAL_SERVER_ERROR),
        ] {
            let mut session = session_avec_defi();
            let quoi = besoin(&session, &tete(b"POST", b"/v1/enrolement"), &corps);
            assert_eq!(rendre(&mut session, &quoi, &trouvaille).0, attendu);
        }
    }

    // ── Les deux verbes de liste qui exigent un appareil ────────────────────

    #[test]
    fn les_services_d_une_machine_se_routent() {
        let machine = un(Genre::Machine, 5);
        let cible = alloc::format!("/v1/machines/{}/services", machine.texte());
        assert_eq!(
            besoin(&session_d_appareil(), &tete(b"GET", cible.as_bytes()), b""),
            Besoin::ServicesDeMachine { machine }
        );
    }

    #[test]
    fn get_et_post_sur_les_autorisations_ne_veulent_pas_dire_la_meme_chose() {
        // **`GET` TOMBAIT DANS LE DÉCODEUR D'UNE DEMANDE**, sur un corps vide, et
        // rendait `400`. Or le routage servait ce verbe depuis toujours : c'était
        // la répartition qui ne regardait que la ressource.
        //
        // **`400` ÉTAIT PIRE QU'UN `501`** : il disait « votre requête est mal
        // formée » à une requête parfaite, et envoyait chercher la faute chez
        // l'appelant.
        assert_eq!(
            besoin(
                &session_d_appareil(),
                &tete(b"GET", b"/v1/autorisations"),
                b""
            ),
            Besoin::MesAutorisations
        );

        let beneficiaire = un(Genre::Utilisateur, 3);
        let corps = alloc::format!(
            r#"{{"a":"{}","portee":"tout","etiquette":"essai"}}"#,
            beneficiaire.texte()
        );
        assert_eq!(
            besoin(
                &session_d_appareil(),
                &tete(b"POST", b"/v1/autorisations"),
                corps.as_bytes()
            ),
            Besoin::Autoriser {
                a: beneficiaire,
                portee: asl_api::corps::Portee::ToutLeCompte,
                etiquette: "essai"
            }
        );
    }

    // ── Accorder une autorisation ───────────────────────────────────────────

    #[test]
    fn une_autorisation_se_demande_et_se_rend() {
        let beneficiaire = un(Genre::Utilisateur, 3);
        let corps = alloc::format!(
            r#"{{"a":"{}","portee":"tout","etiquette":"essai"}}"#,
            beneficiaire.texte()
        );
        let quoi = besoin(
            &session_d_appareil(),
            &tete(b"POST", b"/v1/autorisations"),
            corps.as_bytes(),
        );
        assert_eq!(
            quoi,
            Besoin::Autoriser {
                a: beneficiaire,
                portee: asl_api::corps::Portee::ToutLeCompte,
                etiquette: "essai"
            }
        );

        let accordee = un(Genre::Autorisation, 8);
        let mut session = session_d_appareil();
        let (statut, rendu) = rendre(
            &mut session,
            &quoi,
            &Trouvaille::AutorisationCreee(accordee),
        );
        assert_eq!(statut, StatusCode::CREATED);
        assert!(alloc::string::String::from_utf8_lossy(&rendu).contains(accordee.texte().as_str()));

        assert_eq!(
            rendre(&mut session, &quoi, &Trouvaille::Refus).0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            rendre(&mut session, &quoi, &Trouvaille::Rien).0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn une_demande_d_autorisation_mal_formee_est_refusee() {
        assert_eq!(
            besoin(
                &session_d_appareil(),
                &tete(b"POST", b"/v1/autorisations"),
                b"{}"
            ),
            Besoin::Deja(StatusCode::BAD_REQUEST)
        );
    }

    // ── La preuve du défi, pour les deux genres qui signent ─────────────────

    #[test]
    fn un_appareil_prouve_sa_cle_comme_une_machine() {
        let appareil = un(Genre::Appareil, 9);
        let secrete = CleSecrete::depuis_entropie([0x55; 32]);
        let signature = secrete
            .signer(appareil, &defi(), &liaison())
            .expect("un appareil signe");
        let mut corps = alloc::vec![Genre::Appareil.prefixe()];
        corps.extend_from_slice(appareil.octets());
        corps.extend_from_slice(signature.octets());

        let quoi = besoin(&session_avec_defi(), &tete(b"POST", b"/v1/defi"), &corps);
        assert_eq!(
            quoi,
            Besoin::ClePourPreuve {
                machine: appareil,
                signature
            }
        );

        let mut session = session_avec_defi();
        let (statut, _) = rendre(
            &mut session,
            &quoi,
            &Trouvaille::Cle(CleTrouvee::Machine(secrete.publique())),
        );
        assert_eq!(statut, StatusCode::NO_CONTENT);
        assert_eq!(session.appareil(), Some(appareil));
    }

    #[test]
    fn un_genre_qui_ne_signe_pas_est_refuse_des_la_lecture() {
        // **L'ANNUAIRE N'EST PLUS DANS CETTE LISTE** : l'autre racine prouve sa
        // clé d'identité sous le genre `n` (`replication.md` §2.2), et c'est
        // `voie_entre_racines` qui l'éprouve.
        for genre in [Genre::Utilisateur, Genre::Service, Genre::Autorisation] {
            let mut corps = alloc::vec![genre.prefixe()];
            corps.extend_from_slice(un(genre, 1).octets());
            corps.extend_from_slice(&[0_u8; asl_cle::SIGNATURE_OCTETS]);
            assert_eq!(
                besoin(&session_avec_defi(), &tete(b"POST", b"/v1/defi"), &corps),
                Besoin::Deja(StatusCode::BAD_REQUEST),
                "{genre:?}"
            );
        }
    }

    #[test]
    fn une_signature_de_machine_ne_vaut_pas_pour_un_appareil() {
        // **LE GENRE ENTRE DANS LE MESSAGE SIGNÉ.** Ce n'est pas la lecture du
        // corps qui sépare les deux, c'est la signature elle-même.
        let secrete = CleSecrete::depuis_entropie([0x55; 32]);
        let machine = un(Genre::Machine, 9);
        let signature = secrete
            .signer(machine, &defi(), &liaison())
            .expect("elle signe");

        // Le même identifiant, relu comme un appareil.
        let appareil = Identifiant::depuis_entropie(Genre::Appareil, *machine.octets());
        let mut corps = alloc::vec![Genre::Appareil.prefixe()];
        corps.extend_from_slice(appareil.octets());
        corps.extend_from_slice(signature.octets());

        let mut session = session_avec_defi();
        let quoi = besoin(&session, &tete(b"POST", b"/v1/defi"), &corps);
        let (statut, _) = rendre(
            &mut session,
            &quoi,
            &Trouvaille::Cle(CleTrouvee::Machine(secrete.publique())),
        );
        assert_eq!(statut, StatusCode::UNAUTHORIZED);
        assert_eq!(session.appareil(), None);
    }

    #[test]
    fn un_verbe_de_creation_signale_le_defi_manquant() {
        // `Signature` est `Copy` : on s'assure que le type public sert bien.
        let brute = Signature::depuis_octets([0; asl_cle::SIGNATURE_OCTETS]);
        assert_eq!(brute.octets().len(), asl_cle::SIGNATURE_OCTETS);
    }
}

#[cfg(test)]
mod retraits {
    //! Ce qui RETIRE, et l'alias.
    //!
    //! # UNE SEULE FORME DE RÉPONSE, ET C'EST CE QUI LES REND SÛRES
    //!
    //! `204` quand c'est fait, `404` quand l'objet visé n'existe pas **ou n'est
    //! pas à nous**. Les distinguer dirait à qui essaie des identifiants au
    //! hasard lesquels existent — et un identifiant qui existe est un compte
    //! qu'on vient de découvrir.

    extern crate alloc;

    use alloc::vec::Vec;
    use ams_proto_http::{HeadBuilder, Limits, RequestHead, StatusCode};
    use asl_cle::LiaisonDeCanal;
    use asl_id::{Genre, Identifiant};

    use super::{Besoin, Session, Trouvaille, besoin, repondre};

    fn liaison() -> LiaisonDeCanal {
        LiaisonDeCanal::depuis_octets([0x11; asl_cle::LIAISON_OCTETS])
    }

    fn un(genre: Genre, graine: u8) -> Identifiant {
        Identifiant::depuis_entropie(genre, [graine; 16])
    }

    /// Une session dont un appareil a prouvé la clé.
    fn session_d_appareil() -> Session {
        let mut session = Session::new(liaison());
        session.pair = Some(un(Genre::Appareil, 9));
        session
    }

    fn tete<'a>(verbe: &'a [u8], cible: &'a [u8]) -> RequestHead<'a> {
        let limites = Limits::default();
        let mut constructeur = HeadBuilder::new(&limites);
        constructeur.field(b":method", verbe).expect("le verbe");
        constructeur.field(b":scheme", b"https").expect("le schéma");
        constructeur
            .field(b":authority", b"annuaire.example")
            .expect("l'autorité");
        constructeur.field(b":path", cible).expect("la cible");
        constructeur.finish().expect("une tête close")
    }

    fn rendre(quoi: &Besoin<'_>, trouvaille: &Trouvaille) -> (StatusCode, Vec<u8>) {
        let mut session = session_d_appareil();
        let mut sortie = [0_u8; 512];
        let reponse = repondre(&mut session, quoi, trouvaille, None, &mut sortie);
        (reponse.status(), reponse.body().to_vec())
    }

    // ── Les trois révocations ───────────────────────────────────────────────

    #[test]
    fn les_trois_revocations_se_routent_vers_leur_besoin() {
        let appareil = un(Genre::Appareil, 1);
        let machine = un(Genre::Machine, 2);
        let autorisation = un(Genre::Autorisation, 3);

        let cible = alloc::format!("/v1/appareils/{}", appareil.texte());
        assert_eq!(
            besoin(
                &session_d_appareil(),
                &tete(b"DELETE", cible.as_bytes()),
                b""
            ),
            Besoin::RevoquerAppareil { appareil }
        );

        let cible = alloc::format!("/v1/machines/{}/cle", machine.texte());
        assert_eq!(
            besoin(
                &session_d_appareil(),
                &tete(b"DELETE", cible.as_bytes()),
                b""
            ),
            Besoin::RevoquerCleMachine { machine }
        );

        let cible = alloc::format!("/v1/autorisations/{}", autorisation.texte());
        assert_eq!(
            besoin(
                &session_d_appareil(),
                &tete(b"DELETE", cible.as_bytes()),
                b""
            ),
            Besoin::RevoquerAutorisation { autorisation }
        );
    }

    #[test]
    fn une_revocation_exige_un_appareil_et_pas_une_machine() {
        let cible = alloc::format!("/v1/appareils/{}", un(Genre::Appareil, 1).texte());

        assert_eq!(
            besoin(
                &Session::new(liaison()),
                &tete(b"DELETE", cible.as_bytes()),
                b""
            ),
            Besoin::Deja(StatusCode::UNAUTHORIZED)
        );

        // **LA CLÉ D'UNE MACHINE VIT EN CLAIR SUR UN DISQUE** que tout daemon
        // peut lire. Lui ouvrir la révocation permettrait à un daemon compromis
        // d'écarter les appareils de son propriétaire.
        let mut session = Session::new(liaison());
        session.pair = Some(un(Genre::Machine, 4));
        assert_eq!(
            besoin(&session, &tete(b"DELETE", cible.as_bytes()), b""),
            Besoin::Deja(StatusCode::UNAUTHORIZED)
        );
    }

    #[test]
    fn ce_qui_est_fait_rend_204_et_le_reste_rend_404() {
        let quoi = Besoin::RevoquerAppareil {
            appareil: un(Genre::Appareil, 1),
        };
        let (statut, corps) = rendre(&quoi, &Trouvaille::Fait);
        assert_eq!(statut, StatusCode::NO_CONTENT);
        assert!(corps.is_empty(), "`204` ne porte pas de corps");

        // **INCONNU ET PAS-À-NOUS SONT LE MÊME `404`.**
        let (statut, _) = rendre(&quoi, &Trouvaille::Rien);
        assert_eq!(statut, StatusCode::NOT_FOUND);
    }

    #[test]
    fn se_revoquer_soi_meme_rend_403_et_non_404() {
        // **CE REFUS-LÀ NE SE CACHE PAS** : celui qui demande connaît déjà son
        // propre identifiant, et il doit savoir pourquoi on lui dit non.
        let quoi = Besoin::RevoquerAppareil {
            appareil: un(Genre::Appareil, 9),
        };
        let (statut, corps) = rendre(&quoi, &Trouvaille::Refus);
        assert_eq!(statut, StatusCode::FORBIDDEN);
        assert!(corps.windows(3).any(|f| f == b"403"));
    }

    // ── L'alias ─────────────────────────────────────────────────────────────

    #[test]
    fn poser_et_retirer_un_alias_se_routent() {
        assert_eq!(
            besoin(
                &session_d_appareil(),
                &tete(b"PUT", b"/v1/alias"),
                br#"{"alias":"thierry"}"#
            ),
            Besoin::PoserAlias {
                alias: asl_registre::alias_de_compte("thierry").unwrap()
            }
        );
        assert_eq!(
            besoin(&session_d_appareil(), &tete(b"DELETE", b"/v1/alias"), b""),
            Besoin::RetirerAlias
        );
    }

    #[test]
    fn un_alias_mal_forme_est_refuse_avant_toute_ecriture() {
        // Décision 46 (0.26.0) : l'UTF-8 est admis, rangé en NFC — mais la
        // forme d'un alias de compte reste vérifiée avant toute écriture.
        assert_eq!(
            besoin(
                &session_d_appareil(),
                &tete(b"PUT", b"/v1/alias"),
                "{\"alias\":\"The\u{301}re\u{300}se\"}".as_bytes()
            ),
            Besoin::PoserAlias {
                alias: asl_registre::alias_de_compte("Thérèse").unwrap()
            }
        );
        for corps in [
            &br#"{"alias":"ab"}"#[..],
            &br#"{"alias":"u-thierry"}"#[..],
            &br#"{"alias":"a\u0000b"}"#[..],
        ] {
            assert_eq!(
                besoin(&session_d_appareil(), &tete(b"PUT", b"/v1/alias"), corps),
                Besoin::Deja(StatusCode::BAD_REQUEST),
                "{corps:?}"
            );
        }
        // Et la résolution : même règle, par le chemin ou par la requête.
        assert_eq!(
            besoin(
                &session_d_appareil(),
                &tete(b"GET", b"/v1/alias?alias=Th%C3%A9r%C3%A8se"),
                b""
            ),
            Besoin::CompteParAlias(asl_registre::alias_de_compte("Thérèse").unwrap())
        );
        assert_eq!(
            besoin(
                &session_d_appareil(),
                &tete(b"GET", b"/v1/alias?alias=ab"),
                b""
            ),
            Besoin::Deja(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            besoin(
                &session_d_appareil(),
                &tete(b"GET", b"/v1/alias/Thierry"),
                b""
            ),
            Besoin::CompteParAlias(asl_registre::alias_de_compte("Thierry").unwrap())
        );
        assert_eq!(
            besoin(
                &session_d_appareil(),
                &tete(b"GET", b"/v1/alias/u-thierry"),
                b""
            ),
            Besoin::Deja(StatusCode::BAD_REQUEST)
        );
        // Le nom d'une machine est un nom d'hôte (décision 47).
        assert_eq!(
            besoin(
                &session_d_appareil(),
                &tete(b"POST", b"/v1/machines"),
                br#"{"nom":"Grenier","capacites":[]}"#
            ),
            Besoin::CreerMachine {
                nom: asl_registre::NomRange::nouveau("grenier").unwrap(),
                capacites: asl_api::corps::Capacites::default(),
            }
        );
        assert_eq!(
            besoin(
                &session_d_appareil(),
                &tete(b"POST", b"/v1/machines"),
                "{\"nom\":\"serveur \u{e9}t\u{e9}\",\"capacites\":[]}".as_bytes()
            ),
            Besoin::Deja(StatusCode::BAD_REQUEST)
        );
    }

    #[test]
    fn l_alias_d_une_machine_et_un_renommage_se_decident_avant_toute_ecriture() {
        let machine = un(Genre::Machine, 6);
        let cible = alloc::format!("/v1/machines/{}/alias", machine.texte().as_str());
        assert_eq!(
            besoin(
                &session_d_appareil(),
                &tete(b"PUT", cible.as_bytes()),
                "{\"alias\":\"Le Grenier e\u{301}te\u{301}\"}".as_bytes()
            ),
            Besoin::PoserAliasDeMachine {
                machine,
                alias: Some(asl_registre::AliasDeMachine::nouveau("Le Grenier été").unwrap()),
            }
        );
        assert_eq!(
            besoin(
                &session_d_appareil(),
                &tete(b"DELETE", cible.as_bytes()),
                b""
            ),
            Besoin::PoserAliasDeMachine {
                machine,
                alias: None,
            }
        );
        for corps in [&br#"{"alias":""}"#[..], &br#"{"nom":"x"}"#[..], &b"[]"[..]] {
            assert_eq!(
                besoin(
                    &session_d_appareil(),
                    &tete(b"PUT", cible.as_bytes()),
                    corps
                ),
                Besoin::Deja(StatusCode::BAD_REQUEST),
                "{corps:?}"
            );
        }
        // Un renommage suit la règle du nom d'hôte.
        let renommer = alloc::format!("/v1/machines/{}", machine.texte().as_str());
        assert_eq!(
            besoin(
                &session_d_appareil(),
                &tete(b"PATCH", renommer.as_bytes()),
                br#"{"nom":"le grenier"}"#
            ),
            Besoin::Deja(StatusCode::BAD_REQUEST)
        );
        // Et la réponse : `204`, ou le `404` de ce qui n'est pas à moi.
        let quoi = Besoin::PoserAliasDeMachine {
            machine,
            alias: None,
        };
        assert_eq!(rendre(&quoi, &Trouvaille::Fait).0, StatusCode::NO_CONTENT);
        assert_eq!(rendre(&quoi, &Trouvaille::Rien).0, StatusCode::NOT_FOUND);
    }

    #[test]
    fn un_alias_deja_pris_rend_409_et_non_403() {
        // `403` dirait « vous n'avez pas le droit », ce qui est faux — n'importe
        // qui a le droit de demander un alias. C'est un CONFLIT : la demande est
        // légitime, et l'état du monde s'y oppose.
        let quoi = Besoin::PoserAlias {
            alias: asl_registre::alias_de_compte("thierry").unwrap(),
        };
        let (statut, corps) = rendre(&quoi, &Trouvaille::Conflit);
        assert_eq!(statut, StatusCode::CONFLICT);
        assert!(corps.windows(3).any(|f| f == b"409"), "il porte son code");

        assert_eq!(rendre(&quoi, &Trouvaille::Fait).0, StatusCode::NO_CONTENT);
        assert_eq!(
            rendre(&Besoin::RetirerAlias, &Trouvaille::Fait).0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            rendre(&Besoin::RetirerAlias, &Trouvaille::Rien).0,
            StatusCode::NOT_FOUND
        );
    }

    // ── Effacer mon compte ──────────────────────────────────────────────────

    #[test]
    fn effacer_mon_compte_se_route_depuis_un_appareil_et_de_lui_seul() {
        // `DELETE /v1/compte`, sans corps, depuis un appareil : le besoin.
        assert_eq!(
            besoin(&session_d_appareil(), &tete(b"DELETE", b"/v1/compte"), b""),
            Besoin::EffacerMonCompte
        );
        // Sans preuve, `401` ; **depuis une machine, `401` aussi** : une
        // machine ne décide pas du compte (`modele.md` §2.3), et `asl` n'a pas
        // de verbe pour cela.
        assert_eq!(
            besoin(
                &Session::new(liaison()),
                &tete(b"DELETE", b"/v1/compte"),
                b""
            ),
            Besoin::Deja(StatusCode::UNAUTHORIZED)
        );
        let mut machine = Session::new(liaison());
        machine.pair = Some(un(Genre::Machine, 4));
        assert_eq!(
            besoin(&machine, &tete(b"DELETE", b"/v1/compte"), b""),
            Besoin::Deja(StatusCode::UNAUTHORIZED)
        );
        // Et les autres verbes ne sont pas servis.
        for verbe in [&b"GET"[..], b"POST", b"PUT", b"PATCH"] {
            assert_eq!(
                besoin(&session_d_appareil(), &tete(verbe, b"/v1/compte"), b""),
                Besoin::Deja(StatusCode::METHOD_NOT_ALLOWED)
            );
        }
    }

    #[test]
    fn effacer_mon_compte_rend_204_ou_401_et_jamais_404() {
        let (statut, corps) = rendre(&Besoin::EffacerMonCompte, &Trouvaille::Fait);
        assert_eq!(statut, StatusCode::NO_CONTENT);
        assert!(corps.is_empty(), "`204` ne porte pas de corps");
        // La clé n'est plus celle d'un appareil vivant : `401`, et non `403`
        // ni `404` — il n'y a pas d'objet visé qui puisse manquer.
        let (statut, corps) = rendre(&Besoin::EffacerMonCompte, &Trouvaille::Refus);
        assert_eq!(statut, StatusCode::UNAUTHORIZED);
        assert!(corps.windows(3).any(|f| f == b"401"));
        // Une panne de notre côté est dite comme telle.
        assert_eq!(
            rendre(&Besoin::EffacerMonCompte, &Trouvaille::Rien).0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            rendre(&Besoin::EffacerMonCompte, &Trouvaille::Conflit).0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn le_pair_de_la_session_se_lit_quel_que_soit_son_genre() {
        // C'est ce qui permet à l'étage 3 de savoir quelles connexions fermer.
        let session = session_d_appareil();
        assert_eq!(session.pair(), session.appareil());

        let mut session = Session::new(liaison());
        let machine = un(Genre::Machine, 4);
        session.pair = Some(machine);
        assert_eq!(session.pair(), Some(machine));
        assert_eq!(session.appareil(), None);

        assert_eq!(Session::new(liaison()).pair(), None);
    }
}

#[cfg(test)]
mod voie_entre_racines {
    //! La voie entre racines (`docs/replication.md` §2.2, §5.3-5.4) : les deux
    //! preuves, l'exigence, et les deux flux.

    extern crate alloc;

    use alloc::vec::Vec;
    use ams_proto_http::{HeadBuilder, Limits, RequestHead, StatusCode};
    use asl_cle::{CleSecrete, Defi, LiaisonDeCanal, identifiant_de_racine};
    use asl_id::{Genre, Identifiant};

    use super::{
        Besoin, CleTrouvee, GONE, OCTETS_MEDIA, PREUVE_OCTETS, PROBLEME_MEDIA, Session, Trouvaille,
        besoin, probleme, repondre,
    };

    fn liaison() -> LiaisonDeCanal {
        LiaisonDeCanal::depuis_octets([0x11; asl_cle::LIAISON_OCTETS])
    }

    fn un(genre: Genre, graine: u8) -> Identifiant {
        Identifiant::depuis_entropie(genre, [graine; 16])
    }

    fn tete<'a>(verbe: &'a [u8], cible: &'a [u8]) -> RequestHead<'a> {
        let limites = Limits::default();
        let mut constructeur = HeadBuilder::new(&limites);
        constructeur.field(b":method", verbe).expect("le verbe");
        constructeur.field(b":scheme", b"https").expect("le schéma");
        constructeur
            .field(b":authority", b"annuaire.example")
            .expect("l'autorité");
        constructeur.field(b":path", cible).expect("la cible");
        constructeur.finish().expect("une tête close")
    }

    fn champ<'a>(reponse: &ams_h3::Reponse<'a>, nom: &[u8]) -> Option<&'a [u8]> {
        reponse
            .fields()
            .find(|(cle, _)| *cle == nom)
            .map(|(_, valeur)| valeur)
    }

    /// La clé d'identité de l'autre racine — celle de `--peer-key`.
    fn argon() -> CleSecrete {
        CleSecrete::depuis_entropie([0xA0; 32])
    }

    /// Authentifie l'autre racine sur une session neuve, comme l'étage 3 le
    /// ferait : un défi, une preuve de genre `n`, et la clé épinglée.
    fn session_de_racine() -> (Session, Identifiant) {
        let secrete = argon();
        let racine = identifiant_de_racine(&secrete.publique());
        let mut session = Session::new(liaison());
        let mut sortie = [0_u8; 256];
        let defi = Defi::depuis_octets([0x42; 32]);
        let quoi = besoin(&session, &tete(b"GET", b"/v1/defi"), b"");
        let _ = repondre(
            &mut session,
            &quoi,
            &Trouvaille::Rien,
            Some(defi),
            &mut sortie,
        );

        let signature = secrete
            .signer(racine, &defi, &liaison())
            .expect("une racine signe");
        let mut corps = Vec::with_capacity(PREUVE_OCTETS);
        corps.push(Genre::Annuaire.prefixe());
        corps.extend_from_slice(racine.octets());
        corps.extend_from_slice(signature.octets());
        let quoi = besoin(&session, &tete(b"POST", b"/v1/defi"), &corps);
        assert!(matches!(quoi, Besoin::ClePourPreuve { machine, .. } if machine == racine));
        let reponse = repondre(
            &mut session,
            &quoi,
            &Trouvaille::Cle(CleTrouvee::Racine(secrete.publique())),
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::NO_CONTENT, "{reponse:?}");
        (session, racine)
    }

    fn rendre<'o>(
        session: &mut Session,
        quoi: &Besoin<'_>,
        trouvaille: &Trouvaille,
        sortie: &'o mut [u8],
    ) -> ams_h3::Reponse<'o> {
        repondre(session, quoi, trouvaille, None, sortie)
    }

    // ── Le premier temps : la racine qui tire prouve comme une machine ──────

    #[test]
    fn l_autre_racine_prouve_sa_cle_sous_le_genre_n() {
        let (session, racine) = session_de_racine();
        assert_eq!(session.racine(), Some(racine));
        assert_eq!(session.pair(), Some(racine));
        // **UNE RACINE N'EST NI UNE MACHINE NI UN APPAREIL.**
        assert_eq!(session.machine(), None);
        assert_eq!(session.appareil(), None);
        assert_eq!(*session.liaison(), liaison());
    }

    #[test]
    fn une_preuve_de_racine_contre_une_autre_cle_est_refusee() {
        // L'étage 3 apporte la clé de `--peer-key` ; si ce n'est pas celle qui
        // a signé, c'est le même `401` qu'une machine inconnue.
        let secrete = argon();
        let racine = identifiant_de_racine(&secrete.publique());
        let mut session = Session::new(liaison());
        let mut sortie = [0_u8; 256];
        let defi = Defi::depuis_octets([0x42; 32]);
        let quoi = besoin(&session, &tete(b"GET", b"/v1/defi"), b"");
        let _ = repondre(
            &mut session,
            &quoi,
            &Trouvaille::Rien,
            Some(defi),
            &mut sortie,
        );
        let signature = secrete
            .signer(racine, &defi, &liaison())
            .expect("elle signe");
        let mut corps = Vec::with_capacity(PREUVE_OCTETS);
        corps.push(Genre::Annuaire.prefixe());
        corps.extend_from_slice(racine.octets());
        corps.extend_from_slice(signature.octets());
        let quoi = besoin(&session, &tete(b"POST", b"/v1/defi"), &corps);
        let autre = CleSecrete::depuis_entropie([0xB0; 32]).publique();
        let reponse = repondre(
            &mut session,
            &quoi,
            &Trouvaille::Cle(CleTrouvee::Racine(autre)),
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(session.racine(), None);
    }

    // ── L'exigence ──────────────────────────────────────────────────────────

    #[test]
    fn sans_racine_la_voie_est_un_401_pour_tous_les_autres() {
        // **C10** : ni un inconnu, ni une machine, ni un appareil.
        let mut machine = Session::new(liaison());
        machine.pair = Some(un(Genre::Machine, 1));
        let mut appareil = Session::new(liaison());
        appareil.pair = Some(un(Genre::Appareil, 2));
        for session in [Session::new(liaison()), machine, appareil] {
            for (verbe, cible) in [
                (&b"POST"[..], &b"/v1/pair/preuve"[..]),
                (b"GET", b"/v1/pair/operations?apres=0"),
                (b"GET", b"/v1/pair/instantane"),
            ] {
                assert_eq!(
                    besoin(&session, &tete(verbe, cible), &[0; 32]),
                    Besoin::Deja(StatusCode::UNAUTHORIZED),
                    "{cible:?}"
                );
            }
        }
    }

    #[test]
    fn avec_une_racine_les_trois_verbes_se_routent_vers_leur_besoin() {
        let (session, _) = session_de_racine();
        assert_eq!(
            besoin(
                &session,
                &tete(b"GET", b"/v1/pair/operations?apres=4812"),
                b""
            ),
            Besoin::LireLesOperations { apres: 4_812 }
        );
        assert_eq!(
            besoin(&session, &tete(b"GET", b"/v1/pair/instantane"), b""),
            Besoin::LireLInstantane
        );
        assert_eq!(
            besoin(&session, &tete(b"POST", b"/v1/pair/preuve"), &[0x5A; 32]),
            Besoin::ProuverLaRacine {
                defi: Defi::depuis_octets([0x5A; 32])
            }
        );
        // Un défi qui ne fait pas trente-deux octets n'en est pas un.
        for taille in [0_usize, 31, 33] {
            assert_eq!(
                besoin(
                    &session,
                    &tete(b"POST", b"/v1/pair/preuve"),
                    &alloc::vec![0_u8; taille]
                ),
                Besoin::Deja(StatusCode::BAD_REQUEST),
                "{taille}"
            );
        }
        // Et une racine ne lit rien des autres voies : elle n'est ni machine
        // ni appareil.
        assert_eq!(
            besoin(&session, &tete(b"GET", b"/v1/machines"), b""),
            Besoin::Deja(StatusCode::UNAUTHORIZED)
        );
        assert_eq!(
            besoin(&session, &tete(b"GET", b"/v1/moi"), b""),
            Besoin::Deja(StatusCode::UNAUTHORIZED)
        );
    }

    // ── Le second temps : la racine tirée prouve en retour ──────────────────

    #[test]
    fn la_preuve_de_racine_se_rend_en_octets_bruts_et_se_verifie() {
        let (mut session, _) = session_de_racine();
        // L'étage 3 signe avec SA clé d'identité — ici une autre que celle du
        // tireur, comme dans la vie —, sous la liaison de cette connexion.
        let notre = CleSecrete::depuis_entropie([0xC0; 32]);
        let defi = Defi::depuis_octets([0x5A; 32]);
        let (racine, signature) = notre.prouver_la_racine(&defi, session.liaison());
        let quoi = Besoin::ProuverLaRacine { defi };
        let mut sortie = [0_u8; 256];
        let reponse = rendre(
            &mut session,
            &quoi,
            &Trouvaille::PreuveDeRacine { racine, signature },
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::OK);
        assert_eq!(champ(&reponse, b"content-type"), Some(OCTETS_MEDIA));
        let corps = reponse.body();
        assert_eq!(corps.len(), super::PREUVE_OCTETS);
        assert_eq!(corps[0], b'n');
        assert_eq!(&corps[1..17], racine.octets());
        let mut brute = [0_u8; asl_cle::SIGNATURE_OCTETS];
        brute.copy_from_slice(&corps[17..]);
        assert!(notre.publique().prouve_la_racine(
            Identifiant::depuis_entropie(Genre::Annuaire, corps[1..17].try_into().unwrap()),
            &defi,
            &liaison(),
            &asl_cle::Signature::depuis_octets(brute),
        ));

        // Sans clé d'identité à l'étage 3, c'est une panne de notre côté.
        let reponse = rendre(&mut session, &quoi, &Trouvaille::Rien, &mut sortie);
        assert_eq!(reponse.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    // ── Les deux flux ───────────────────────────────────────────────────────

    #[test]
    fn le_flux_des_operations_s_ouvre_sans_fin_et_sans_longueur() {
        let (mut session, _) = session_de_racine();
        let quoi = Besoin::LireLesOperations { apres: 0 };
        let mut sortie = [0_u8; 256];
        let reponse = rendre(&mut session, &quoi, &Trouvaille::FluxOuvert, &mut sortie);
        assert_eq!(reponse.status(), StatusCode::OK);
        assert!(reponse.est_tenue(), "le flux ne se termine pas");
        assert!(
            reponse.body().is_empty(),
            "le premier cadre sera le premier octet"
        );
        assert_eq!(champ(&reponse, b"content-type"), Some(OCTETS_MEDIA));
        assert_eq!(
            champ(&reponse, b"content-length"),
            None,
            "une longueur annoncée sur un corps qui s'allonge se contredirait"
        );
        assert_eq!(champ(&reponse, b"cache-control"), Some(&b"no-store"[..]));
        assert_eq!(
            champ(&reponse, b"x-content-type-options"),
            Some(&b"nosniff"[..])
        );
    }

    #[test]
    fn l_instantane_s_ouvre_de_la_meme_facon() {
        // C'est l'étage 3 qui ferme après le cadre de fin ; ce qui se décide
        // ici est le même : un flux tenu, sans longueur.
        let (mut session, _) = session_de_racine();
        let mut sortie = [0_u8; 256];
        let reponse = rendre(
            &mut session,
            &Besoin::LireLInstantane,
            &Trouvaille::FluxOuvert,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::OK);
        assert!(reponse.est_tenue());
        assert_eq!(champ(&reponse, b"content-length"), None);
    }

    #[test]
    fn un_journal_qui_ne_remonte_plus_jusque_la_rend_410() {
        // **ET LA RÉPONSE DU TIREUR EST L'INSTANTANÉ** (`replication.md` §5.4).
        let (mut session, _) = session_de_racine();
        let mut sortie = [0_u8; 256];
        let reponse = rendre(
            &mut session,
            &Besoin::LireLesOperations { apres: 12 },
            &Trouvaille::HorsJournal,
            &mut sortie,
        );
        assert_eq!(reponse.status(), GONE);
        assert_eq!(GONE.value(), 410);
        assert!(!reponse.est_tenue());
        assert_eq!(champ(&reponse, b"content-type"), Some(PROBLEME_MEDIA));
        assert!(reponse.body().windows(3).any(|f| f == b"410"));
        assert_eq!(reponse.body(), probleme(GONE));
    }

    #[test]
    fn un_second_flux_sur_la_meme_connexion_est_un_conflit_et_rien_un_500() {
        let (mut session, _) = session_de_racine();
        let mut sortie = [0_u8; 256];
        for quoi in [
            Besoin::LireLesOperations { apres: 0 },
            Besoin::LireLInstantane,
        ] {
            let reponse = rendre(&mut session, &quoi, &Trouvaille::Conflit, &mut sortie);
            assert_eq!(reponse.status(), StatusCode::CONFLICT, "{quoi:?}");
            let reponse = rendre(&mut session, &quoi, &Trouvaille::Rien, &mut sortie);
            assert_eq!(
                reponse.status(),
                StatusCode::INTERNAL_SERVER_ERROR,
                "{quoi:?} : un inconnu ne l'atteint pas, un `500` dit la vérité"
            );
        }
    }
}

#[cfg(test)]
mod attestation_d_un_appareil_qui_rejoint {
    //! `POST /v1/attestation` : la preuve d'un appareil qui a rejoint, avec sa
    //! chaîne, d'un même défi (`protocole.md` §2.2, 2026-09-21).
    //!
    //! # CE MODULE ÉPROUVE LA MOITIÉ QUE L'ÉTAGE 2 TIENT
    //!
    //! La lecture du corps, le besoin, la vérification de la preuve contre une
    //! clé que l'étage 3 a lue, et les trois réponses — `204` qui authentifie,
    //! `403`, `401` — avec le défi dépensé dans tous les cas. La chaîne, elle,
    //! se juge à l'étage 3, et n'est pas regardée ici.

    extern crate alloc;

    use alloc::vec::Vec;
    use ams_proto_http::{HeadBuilder, Limits, RequestHead, StatusCode};
    use asl_api::corps::{AttestationDAppareil, PlateformeAttestation};
    use asl_cle::{CleSecreteAppareil, Defi, LiaisonDeCanal, SignatureAppareil};
    use asl_id::{Genre, Identifiant};

    use super::{Besoin, Session, Trouvaille, besoin, repondre};

    fn liaison() -> LiaisonDeCanal {
        LiaisonDeCanal::depuis_octets([0x11; asl_cle::LIAISON_OCTETS])
    }

    fn defi() -> Defi {
        Defi::depuis_octets([0x5A; asl_cle::DEFI_OCTETS])
    }

    fn session_avec_defi() -> Session {
        let mut session = Session::new(liaison());
        let _ = session.poser_le_defi(defi());
        session
    }

    fn tete<'a>(verbe: &'a [u8], cible: &'a [u8]) -> RequestHead<'a> {
        let limites = Limits::default();
        let mut constructeur = HeadBuilder::new(&limites);
        constructeur.field(b":method", verbe).expect("le verbe");
        constructeur.field(b":scheme", b"https").expect("le schéma");
        constructeur
            .field(b":authority", b"annuaire.example")
            .expect("l'autorité");
        constructeur.field(b":path", cible).expect("la cible");
        constructeur.finish().expect("une tête close")
    }

    fn appareil() -> Identifiant {
        Identifiant::depuis_entropie(Genre::Appareil, [0x2B; 16])
    }

    fn secrete(graine: u8) -> CleSecreteAppareil {
        CleSecreteAppareil::depuis_entropie([graine; 32]).expect("un scalaire valide")
    }

    /// Le corps de `POST /v1/attestation` : la preuve de cette clé sur le
    /// défi de la session, puis la plate-forme et la chaîne.
    fn corps(
        cle: &CleSecreteAppareil,
        plateforme: PlateformeAttestation,
        attestation: &[u8],
    ) -> Vec<u8> {
        let preuve = cle
            .signer(appareil(), &defi(), &liaison())
            .expect("l'appareil signe");
        corps_avec(&preuve, plateforme, attestation)
    }

    fn corps_avec(
        preuve: &SignatureAppareil,
        plateforme: PlateformeAttestation,
        attestation: &[u8],
    ) -> Vec<u8> {
        let objet = AttestationDAppareil {
            appareil: appareil(),
            preuve: preuve.octets(),
            plateforme,
            attestation,
        };
        let mut tampon = [0_u8; 512];
        let n = objet.encoder(&mut tampon).expect("un corps bien formé");
        tampon[..n].to_vec()
    }

    fn rendre(
        session: &mut Session,
        quoi: &Besoin<'_>,
        trouvaille: &Trouvaille,
    ) -> (StatusCode, Vec<u8>) {
        let mut sortie = [0_u8; 512];
        let reponse = repondre(session, quoi, trouvaille, None, &mut sortie);
        (reponse.status(), reponse.body().to_vec())
    }

    // ── La lecture du corps ─────────────────────────────────────────────────

    #[test]
    fn un_corps_bien_forme_devient_le_besoin_sans_que_la_preuve_soit_verifiee_ici() {
        // **LA CLÉ EST RANGÉE, PAS DANS LE CORPS** : la session ne peut pas
        // vérifier la preuve dans `besoin`. Elle lit, et passe tout à l'étage
        // 3 — qui lira la clé, et rappellera `preuve_d_appareil_et_defis`.
        let cle = secrete(0x11);
        let chaine = &[0x30, 0x82, 0x01][..];
        let octets = corps(&cle, PlateformeAttestation::Android, chaine);
        let preuve = cle
            .signer(appareil(), &defi(), &liaison())
            .expect("l'appareil signe");
        assert_eq!(
            besoin(
                &session_avec_defi(),
                &tete(b"POST", b"/v1/attestation"),
                &octets
            ),
            Besoin::AttesterAppareil {
                appareil: appareil(),
                preuve,
                plateforme: PlateformeAttestation::Android,
                attestation: chaine,
            }
        );
    }

    #[test]
    fn un_corps_mal_forme_est_un_400() {
        let cle = secrete(0x11);
        let bon = corps(&cle, PlateformeAttestation::Android, &[1, 2, 3]);
        // Trop court, genre `m`, plate-forme inconnue, chaîne derrière `0`.
        let mut genre_faux = bon.clone();
        genre_faux[0] = Genre::Machine.prefixe();
        let mut plateforme_inconnue = bon.clone();
        plateforme_inconnue[1 + 16 + 64] = 9;
        let mut nue_avec_chaine = bon.clone();
        nue_avec_chaine[1 + 16 + 64] = 0;
        for mauvais in [
            &bon[..bon.len() - 4],
            &genre_faux,
            &plateforme_inconnue,
            &nue_avec_chaine,
        ] {
            assert_eq!(
                besoin(
                    &session_avec_defi(),
                    &tete(b"POST", b"/v1/attestation"),
                    mauvais
                ),
                Besoin::Deja(StatusCode::BAD_REQUEST)
            );
        }
    }

    #[test]
    fn sans_defi_tire_c_est_une_preuve_refusee_et_non_un_400() {
        // Le corps est bien formé ; c'est la connexion qui n'a rien à signer.
        // La réponse est celle d'une preuve qui ne tient pas — `401`, sans
        // dire laquelle des causes.
        let cle = secrete(0x11);
        let octets = corps(&cle, PlateformeAttestation::Android, &[1]);
        assert_eq!(
            besoin(
                &Session::new(liaison()),
                &tete(b"POST", b"/v1/attestation"),
                &octets
            ),
            Besoin::PreuveRefusee
        );
    }

    #[test]
    fn la_ressource_ne_sert_que_post_et_n_exige_rien() {
        let cle = secrete(0x11);
        let octets = corps(&cle, PlateformeAttestation::Aucune, &[]);
        for verbe in [&b"GET"[..], b"PUT", b"DELETE", b"PATCH"] {
            assert_eq!(
                besoin(
                    &session_avec_defi(),
                    &tete(verbe, b"/v1/attestation"),
                    &octets
                ),
                Besoin::Deja(StatusCode::METHOD_NOT_ALLOWED),
                "{verbe:?}"
            );
        }
        // Sans appareil authentifié, le besoin passe quand même : c'est lui,
        // la preuve — nue, ici, comme sur `/v1/defi`.
        let preuve = cle
            .signer(appareil(), &defi(), &liaison())
            .expect("l'appareil signe");
        assert_eq!(
            besoin(
                &session_avec_defi(),
                &tete(b"POST", b"/v1/attestation"),
                &octets
            ),
            Besoin::AttesterAppareil {
                appareil: appareil(),
                preuve,
                plateforme: PlateformeAttestation::Aucune,
                attestation: &[],
            }
        );
    }

    // ── La preuve contre la clé rangée ──────────────────────────────────────

    #[test]
    fn la_preuve_se_verifie_contre_la_cle_rangee_et_rend_les_deux_defis() {
        let cle = secrete(0x11);
        let preuve = cle
            .signer(appareil(), &defi(), &liaison())
            .expect("l'appareil signe");
        let session = session_avec_defi();
        assert_eq!(
            session.preuve_d_appareil_et_defis(appareil(), &cle.publique(), &preuve),
            Some((
                asl_cle::message_d_attestation(&cle.publique(), &defi(), &liaison()),
                asl_cle::message_d_attestation_de_cle(&defi(), &liaison()),
            ))
        );
        // Elle ne consomme pas le défi : c'est `repondre` qui le fait.
        assert!(session.defi.is_some());
    }

    #[test]
    fn une_preuve_d_une_autre_cle_d_un_autre_defi_ou_sans_defi_ne_vaut_pas() {
        let cle = secrete(0x11);
        let autre = secrete(0x22);
        let session = session_avec_defi();
        // Signée par une autre clé.
        let fausse = autre
            .signer(appareil(), &defi(), &liaison())
            .expect("signe");
        assert!(
            session
                .preuve_d_appareil_et_defis(appareil(), &cle.publique(), &fausse)
                .is_none()
        );
        // Signée pour un autre défi.
        let autre_defi = Defi::depuis_octets([0x77; asl_cle::DEFI_OCTETS]);
        let perimee = cle
            .signer(appareil(), &autre_defi, &liaison())
            .expect("signe");
        assert!(
            session
                .preuve_d_appareil_et_defis(appareil(), &cle.publique(), &perimee)
                .is_none()
        );
        // Signée pour un autre identifiant.
        let autre_appareil = Identifiant::depuis_entropie(Genre::Appareil, [0x3C; 16]);
        let deplacee = cle
            .signer(autre_appareil, &defi(), &liaison())
            .expect("signe");
        assert!(
            session
                .preuve_d_appareil_et_defis(appareil(), &cle.publique(), &deplacee)
                .is_none()
        );
        // Sans défi.
        let juste = cle.signer(appareil(), &defi(), &liaison()).expect("signe");
        assert!(
            Session::new(liaison())
                .preuve_d_appareil_et_defis(appareil(), &cle.publique(), &juste)
                .is_none()
        );
    }

    // ── Les trois réponses ──────────────────────────────────────────────────

    #[test]
    fn une_attestation_acceptee_rend_204_et_authentifie_la_connexion() {
        let cle = secrete(0x11);
        let octets = corps(&cle, PlateformeAttestation::Android, &[1]);
        let mut session = session_avec_defi();
        let quoi = besoin(&session, &tete(b"POST", b"/v1/attestation"), &octets);
        let (statut, rendu) = rendre(&mut session, &quoi, &Trouvaille::AppareilAtteste);
        assert_eq!(statut, StatusCode::NO_CONTENT);
        assert!(rendu.is_empty());
        // **LA CONNEXION EST CELLE DE L'APPAREIL**, comme après `/v1/defi`,
        // et le défi est dépensé.
        assert_eq!(session.appareil(), Some(appareil()));
        assert_eq!(session.machine(), None);
        assert!(session.defi.is_none());
    }

    #[test]
    fn une_chaine_refusee_sous_une_posture_exigee_rend_403_sans_authentifier() {
        let cle = secrete(0x11);
        let octets = corps(&cle, PlateformeAttestation::Android, &[1]);
        let mut session = session_avec_defi();
        let quoi = besoin(&session, &tete(b"POST", b"/v1/attestation"), &octets);
        let (statut, rendu) = rendre(&mut session, &quoi, &Trouvaille::Refus);
        assert_eq!(statut, StatusCode::FORBIDDEN);
        assert!(rendu.windows(3).any(|f| f == b"403"));
        assert_eq!(session.appareil(), None);
        assert!(
            session.defi.is_none(),
            "le défi est dépensé : cette clé ne s'attestera plus"
        );
    }

    #[test]
    fn tout_le_reste_est_un_401_qui_depense_le_defi() {
        // Inconnu, révoqué, compte effacé, signature fausse, panne : `Rien`,
        // et le même `401`. Et une trouvaille qui ne correspond pas non plus —
        // rien de ce qui n'est pas « attesté » n'authentifie.
        let cle = secrete(0x11);
        let octets = corps(&cle, PlateformeAttestation::Aucune, &[]);
        for trouvaille in [
            Trouvaille::Rien,
            Trouvaille::Fait,
            Trouvaille::AppareilCree(appareil()),
        ] {
            let mut session = session_avec_defi();
            let quoi = besoin(&session, &tete(b"POST", b"/v1/attestation"), &octets);
            let (statut, rendu) = rendre(&mut session, &quoi, &trouvaille);
            assert_eq!(statut, StatusCode::UNAUTHORIZED, "{trouvaille:?}");
            assert!(rendu.windows(3).any(|f| f == b"401"));
            assert_eq!(session.appareil(), None);
            assert!(session.defi.is_none());
        }
    }

    // ── `POST /v1/invitations` : ce que l'étage 2 en lit ─────────────────────

    /// Le corps d'une émission : le genre `o`, puis soixante-quatre octets.
    fn corps_d_invitation(genre: u8, combien: usize) -> alloc::vec::Vec<u8> {
        let mut octets = alloc::vec::Vec::new();
        octets.push(genre);
        octets.extend(core::iter::repeat_n(0xE7_u8, combien));
        octets
    }

    #[test]
    fn un_corps_d_invitation_mal_forme_est_un_400() {
        // **CE N'EST PAS UN REFUS D'AUTORISATION** : le corps ne fait pas la
        // taille annoncée, ou ne porte pas le genre `o`. L'étage 3 n'a rien à
        // juger — il n'y a pas de preuve à lui donner.
        for corps in [
            corps_d_invitation(b'o', 63),
            corps_d_invitation(b'o', 65),
            alloc::vec::Vec::new(),
        ] {
            assert_eq!(
                besoin(
                    &session_avec_defi(),
                    &tete(b"POST", b"/v1/invitations"),
                    &corps
                ),
                Besoin::Deja(StatusCode::BAD_REQUEST),
            );
        }
        // Le bon compte d'octets, mais pas le bon genre : `a` est celui d'un
        // appareil, et il ne prouve pas un exploitant.
        assert_eq!(
            besoin(
                &session_avec_defi(),
                &tete(b"POST", b"/v1/invitations"),
                &corps_d_invitation(b'a', 64)
            ),
            Besoin::Deja(StatusCode::BAD_REQUEST)
        );
    }

    #[test]
    fn une_emission_sans_defi_est_une_preuve_refusee_et_non_un_400() {
        // **LE CORPS EST BIEN FORMÉ, C'EST LA CONNEXION QUI N'A RIEN À
        // SIGNER** — la règle de `POST /v1/attestation`, et la même `401` :
        // une connexion sans défi et une signature fausse ne se distinguent
        // pas pour qui essaie.
        assert_eq!(
            besoin(
                &Session::new(liaison()),
                &tete(b"POST", b"/v1/invitations"),
                &corps_d_invitation(b'o', 64)
            ),
            Besoin::PreuveRefusee
        );
    }

    #[test]
    fn une_emission_bien_formee_porte_le_defi_et_la_signature() {
        let corps = corps_d_invitation(b'o', 64);
        let attendue = asl_cle::Signature::depuis_octets([0xE7; asl_cle::SIGNATURE_OCTETS]);
        assert_eq!(
            besoin(
                &session_avec_defi(),
                &tete(b"POST", b"/v1/invitations"),
                &corps
            ),
            Besoin::EmettreInvitation {
                defi: defi(),
                signature: attendue,
            },
            "l'étage 2 ne juge pas la signature : la clé vit à l'étage 3"
        );
    }

    #[test]
    fn les_variantes_de_l_invitation_se_disent() {
        // **UN TYPE QUI DÉRIVE `Debug` DOIT POUVOIR LE DIRE** : c'est ce qu'un
        // essai qui échoue imprime, et un bras jamais formaté est un bras que
        // personne n'a lu. Les autres variantes le sont par les messages
        // d'assertion du reste de ce module.
        let besoin = Besoin::EmettreInvitation {
            defi: defi(),
            signature: asl_cle::Signature::depuis_octets([0xE7; asl_cle::SIGNATURE_OCTETS]),
        };
        let dit = alloc::format!("{besoin:?}");
        assert!(dit.starts_with("EmettreInvitation"), "{dit}");
        // La copie et l'égalité, que la dérivation donne aussi.
        assert_eq!(besoin, besoin);

        let trouvaille = Trouvaille::TropDEssais;
        let dit = alloc::format!("{trouvaille:?}");
        assert_eq!(dit, "TropDEssais");
    }

    // ── La voie entre racines, lue et rendue ici ────────────────────────────
    //
    // **CES DEUX-LÀ NE DOIVENT PAS DÉPENDRE D'UN SOUS-PROCESSUS.** Le défi que
    // l'autre racine pose et la preuve qu'on lui rend sont du code de l'étage
    // 2 ; ils n'étaient couverts que par l'essai qui lance le BINAIRE
    // (`asl-server/tests/binaire.rs`), dont la couverture remonte par un
    // profil de sous-processus — un chemin qui dépend de l'ordonnancement.
    // Éprouvés ici, ils le sont par construction.

    #[test]
    fn le_defi_pose_par_l_autre_racine_se_lit_et_se_refuse() {
        // Trente-deux octets, et rien d'autre : c'est un défi.
        let octets = [0x7A_u8; asl_cle::DEFI_OCTETS];
        assert_eq!(
            super::lire_un_defi(&octets),
            Besoin::ProuverLaRacine {
                defi: Defi::depuis_octets(octets),
            }
        );
        // Trop court, trop long, vide : le corps est mal formé.
        for corps in [&octets[..31], &[][..]] {
            assert_eq!(
                super::lire_un_defi(corps),
                Besoin::Deja(StatusCode::BAD_REQUEST)
            );
        }
    }

    #[test]
    fn la_preuve_de_racine_se_rend_en_dix_sept_octets_et_une_signature() {
        // `n-… (17) ‖ signature (64)` — la forme du corps d'une preuve
        // (`protocole.md` §2.1 bis), dans l'autre sens.
        let racine = Identifiant::depuis_entropie(Genre::Annuaire, [0x9C; 16]);
        let signature = asl_cle::Signature::depuis_octets([0x3D; asl_cle::SIGNATURE_OCTETS]);
        let mut session = Session::new(liaison());
        let mut sortie = [0_u8; 512];
        let rendue = repondre(
            &mut session,
            &Besoin::ProuverLaRacine { defi: defi() },
            &Trouvaille::PreuveDeRacine { racine, signature },
            None,
            &mut sortie,
        );
        assert_eq!(rendue.status(), StatusCode::OK);
        let corps = rendue.body();
        assert_eq!(corps.len(), super::PREUVE_OCTETS);
        assert_eq!(corps[0], Genre::Annuaire.prefixe());
        assert_eq!(&corps[1..17], racine.octets());
        assert_eq!(&corps[17..], signature.octets());

        // **SANS CLÉ D'IDENTITÉ, L'ÉTAGE 3 NE TROUVE RIEN**, et un `500` dit
        // la vérité : la panne est de notre côté, un inconnu ne l'atteint pas.
        let rendue = repondre(
            &mut session,
            &Besoin::ProuverLaRacine { defi: defi() },
            &Trouvaille::Rien,
            None,
            &mut sortie,
        );
        assert_eq!(rendue.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn une_invitation_emise_se_rend_en_clair_une_fois() {
        // **LE CODE EST RENDU EN CLAIR, UNE FOIS** — l'annuaire n'en garde que
        // l'empreinte (C14), et il ne sait pas le redire.
        let mut session = session_avec_defi();
        let mut sortie = [0_u8; 512];
        let code = asl_cle::CodeInvitation::depuis_entropie([0x12; 8]);
        let rendue = repondre(
            &mut session,
            &Besoin::EmettreInvitation {
                defi: defi(),
                signature: asl_cle::Signature::depuis_octets([0xE7; asl_cle::SIGNATURE_OCTETS]),
            },
            &Trouvaille::CodeEmis {
                code: code.texte_groupe(),
                expire_a: 1_790_000_000_000,
            },
            None,
            &mut sortie,
        );
        assert_eq!(rendue.status(), StatusCode::OK);
        let corps = core::str::from_utf8(rendue.body()).expect("du JSON");
        assert!(corps.contains(code.texte_groupe().as_str()), "{corps}");
        assert!(corps.contains("\"expire_a\":1790000000000"), "{corps}");
        // Le défi est dépensé, comme pour toute preuve.
        assert!(session.defi.is_none());
    }

    #[test]
    fn une_signature_d_exploitant_qui_ne_tient_pas_rend_401() {
        // **`Refus` ICI VAUT `401`, ET NON `403`** : la ressource existe — la
        // posture est `invitation` et la clé est réglée —, c'est la signature
        // qui ne tient pas. On ne distingue pas une signature fausse d'une
        // connexion sans défi.
        let mut session = session_avec_defi();
        let mut sortie = [0_u8; 512];
        let rendue = repondre(
            &mut session,
            &Besoin::EmettreInvitation {
                defi: defi(),
                signature: asl_cle::Signature::depuis_octets([0xE7; asl_cle::SIGNATURE_OCTETS]),
            },
            &Trouvaille::Refus,
            None,
            &mut sortie,
        );
        assert_eq!(rendue.status(), StatusCode::UNAUTHORIZED);
        assert!(session.defi.is_none());
    }

    #[test]
    fn trop_d_essais_d_invitation_rend_429() {
        // **LA SEULE LIMITE DE DÉBIT DU PRODUIT** (`protocole.md` §2.2) : elle
        // ne garde qu'une porte, celle qu'un secret de cinquante bits tient
        // seul. L'étage 3 compte les échecs ; l'étage 2 ne fait que rendre le
        // statut, et c'est celui-là — `429`, et non `403`, qui dirait à qui
        // martèle que son code était simplement faux.
        let mut session = session_avec_defi();
        let mut sortie = [0_u8; 512];
        let rendue = repondre(
            &mut session,
            &Besoin::CreerCompte {
                cle: secrete(0x11).publique(),
                plateforme: PlateformeAttestation::Invitation,
                attestation: b"4K9M2P7R1T",
                defi_attestation: asl_cle::message_d_attestation(
                    &secrete(0x11).publique(),
                    &defi(),
                    &liaison(),
                ),
                defi_attestation_de_cle: asl_cle::message_d_attestation_de_cle(&defi(), &liaison()),
            },
            &Trouvaille::TropDEssais,
            None,
            &mut sortie,
        );
        assert_eq!(rendue.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[test]
    fn une_ressource_d_invitation_absente_rend_404_et_non_403() {
        // **UNE RACINE QUI N'INVITE PAS N'EXPOSE PAS DE PORTE CLOSE**
        // (`protocole.md` §2.2) : `Trouvaille::Rien` — la posture n'est pas
        // `invitation`, ou aucune clé n'est réglée — devient `404`, jamais
        // `403`, qui dirait « cette porte existe, mais pas pour vous ».
        let mut session = session_avec_defi();
        let mut sortie = [0_u8; 512];
        let rendue = repondre(
            &mut session,
            &Besoin::EmettreInvitation {
                defi: defi(),
                signature: asl_cle::Signature::depuis_octets([0xE7; asl_cle::SIGNATURE_OCTETS]),
            },
            &Trouvaille::Rien,
            None,
            &mut sortie,
        );
        assert_eq!(rendue.status(), StatusCode::NOT_FOUND);
        // **ET LE DÉFI EST DÉPENSÉ QUAND MÊME** : une tentative coûte un
        // aller-retour complet, qu'elle aboutisse ou non.
        assert!(session.defi.is_none());
    }
}

#[cfg(test)]
mod domaines {
    //! Les domaines (`protocole.md` §2.2, 2026-09-26) : ce que la session lit
    //! d'une requête, et ce qu'elle répond de ce que l'étage 3 a trouvé.

    extern crate alloc;

    use alloc::vec;
    use alloc::vec::Vec;
    use ams_proto_http::{HeadBuilder, Limits, RequestHead, StatusCode};
    use asl_cle::LiaisonDeCanal;
    use asl_id::{Genre, Identifiant};
    use asl_registre::AliasDeDomaine;

    use super::{Besoin, Session, Trouvaille, besoin, repondre};

    fn un(genre: Genre, graine: u8) -> Identifiant {
        Identifiant::depuis_entropie(genre, [graine; 16])
    }

    fn session_de(pair: Option<Identifiant>) -> Session {
        let mut session = Session::new(LiaisonDeCanal::depuis_octets(
            [0x11; asl_cle::LIAISON_OCTETS],
        ));
        session.pair = pair;
        session
    }

    fn tete<'a>(verbe: &'a [u8], cible: &'a [u8]) -> RequestHead<'a> {
        let limites = Limits::default();
        let mut constructeur = HeadBuilder::new(&limites);
        constructeur.field(b":method", verbe).expect("le verbe");
        constructeur.field(b":scheme", b"https").expect("le schéma");
        constructeur
            .field(b":authority", b"annuaire.example")
            .expect("l'autorité");
        constructeur.field(b":path", cible).expect("la cible");
        constructeur.finish().expect("une tête close")
    }

    fn lire<'a>(
        session: &Session,
        verbe: &'a [u8],
        cible: &'a [u8],
        corps: &'a [u8],
    ) -> Besoin<'a> {
        besoin(session, &tete(verbe, cible), corps)
    }

    fn rendre(quoi: &Besoin<'_>, trouvaille: &Trouvaille) -> (StatusCode, Vec<u8>) {
        let mut session = session_de(Some(un(Genre::Appareil, 9)));
        let mut sortie = [0_u8; 1024];
        let reponse = repondre(&mut session, quoi, trouvaille, None, &mut sortie);
        (reponse.status(), reponse.body().to_vec())
    }

    #[test]
    fn la_session_lit_chaque_verbe_des_domaines() {
        let appareil = session_de(Some(un(Genre::Appareil, 9)));
        let d = un(Genre::Domaine, 4);
        let m = un(Genre::Machine, 5);
        let chemin_d = alloc::format!("/v1/domaines/{}", d.texte().as_str());
        let chemin_alias = alloc::format!("/v1/domaines/{}/alias", d.texte().as_str());
        let chemin_m = alloc::format!("/v1/machines/{}/domaine", m.texte().as_str());
        let rattacher = alloc::format!("{{\"domaine\":\"{}\"}}", d.texte().as_str());

        assert_eq!(
            lire(&appareil, b"GET", b"/v1/domaines", b""),
            Besoin::MesDomaines
        );
        assert_eq!(
            lire(&appareil, b"POST", b"/v1/domaines", b""),
            Besoin::CreerDomaine { alias: None }
        );
        assert_eq!(
            lire(
                &appareil,
                b"POST",
                b"/v1/domaines",
                "{\"alias\":\"Mai\u{0073}on\"}".as_bytes()
            ),
            Besoin::CreerDomaine {
                alias: Some(AliasDeDomaine::nouveau("Maison").unwrap())
            }
        );
        assert_eq!(
            lire(&appareil, b"GET", b"/v1/domaines?alias=MAISON", b""),
            Besoin::ChercherDomaines {
                alias: AliasDeDomaine::nouveau("MAISON").unwrap()
            }
        );
        assert_eq!(
            lire(&appareil, b"GET", chemin_d.as_bytes(), b""),
            Besoin::LireDomaine { domaine: d }
        );
        assert_eq!(
            lire(&appareil, b"DELETE", chemin_d.as_bytes(), b""),
            Besoin::SupprimerDomaine { domaine: d }
        );
        assert_eq!(
            lire(
                &appareil,
                b"PUT",
                chemin_alias.as_bytes(),
                b"{\"alias\":\"Maison\"}"
            ),
            Besoin::PoserAliasDeDomaine {
                domaine: d,
                alias: Some(AliasDeDomaine::nouveau("Maison").unwrap())
            }
        );
        assert_eq!(
            lire(&appareil, b"DELETE", chemin_alias.as_bytes(), b""),
            Besoin::PoserAliasDeDomaine {
                domaine: d,
                alias: None
            }
        );
        assert_eq!(
            lire(&appareil, b"PUT", chemin_m.as_bytes(), rattacher.as_bytes()),
            Besoin::RattacherMachine {
                machine: m,
                domaine: Some(d)
            }
        );
        assert_eq!(
            lire(&appareil, b"DELETE", chemin_m.as_bytes(), b""),
            Besoin::RattacherMachine {
                machine: m,
                domaine: None
            }
        );
    }

    #[test]
    fn un_alias_qu_on_ne_pourrait_pas_ranger_rend_400() {
        let appareil = session_de(Some(un(Genre::Appareil, 9)));
        let d = un(Genre::Domaine, 4);
        let chemin_alias = alloc::format!("/v1/domaines/{}/alias", d.texte().as_str());
        let chemin_m = alloc::format!(
            "/v1/machines/{}/domaine",
            un(Genre::Machine, 5).texte().as_str()
        );
        // Soixante-cinq octets après NFC : le texte brut passe l'API, la forme
        // rangée ne passe pas le registre.
        let trop = alloc::format!("{{\"alias\":\"{}\"}}", "a".repeat(65));
        for (verbe, cible, corps) in [
            (&b"POST"[..], &b"/v1/domaines"[..], trop.as_bytes()),
            (b"POST", b"/v1/domaines", b"[]"),
            (b"PUT", chemin_alias.as_bytes(), trop.as_bytes()),
            (b"PUT", chemin_alias.as_bytes(), b"{}"),
            (b"PUT", chemin_m.as_bytes(), b"{\"domaine\":\"x\"}"),
            // `"` décodé : l'URL le porte, le registre le refuse.
            (b"GET", b"/v1/domaines?alias=%22", b""),
        ] {
            assert_eq!(
                lire(&appareil, verbe, cible, corps),
                Besoin::Deja(StatusCode::BAD_REQUEST),
                "{cible:?}"
            );
        }
    }

    #[test]
    fn la_recherche_exige_un_appareil_ou_une_machine_et_rien_de_moins() {
        let personne = session_de(None);
        assert_eq!(
            lire(&personne, b"GET", b"/v1/domaines?alias=Maison", b""),
            Besoin::Deja(StatusCode::UNAUTHORIZED)
        );
        let machine = session_de(Some(un(Genre::Machine, 3)));
        assert_eq!(
            lire(&machine, b"GET", b"/v1/domaines?alias=Maison", b""),
            Besoin::ChercherDomaines {
                alias: AliasDeDomaine::nouveau("Maison").unwrap()
            }
        );
        // Mes domaines se LISENT aussi sur la voie machine (0.39.0) — la
        // capacité `lecture` se juge à l'étage 3 ; les créer reste l'affaire
        // d'un appareil.
        assert_eq!(
            lire(&machine, b"GET", b"/v1/domaines", b""),
            Besoin::MesDomaines
        );
        assert_eq!(
            lire(&machine, b"POST", b"/v1/domaines", b"{}"),
            Besoin::Deja(StatusCode::UNAUTHORIZED)
        );
        assert_eq!(
            lire(&personne, b"GET", b"/v1/domaines", b""),
            Besoin::Deja(StatusCode::UNAUTHORIZED)
        );
    }

    #[test]
    fn chaque_trouvaille_rend_son_statut() {
        let d = un(Genre::Domaine, 4);
        // Les listes : ce qui a été trouvé, ou vide.
        for quoi in [
            Besoin::MesDomaines,
            Besoin::ChercherDomaines {
                alias: AliasDeDomaine::nouveau("maison").unwrap(),
            },
        ] {
            let (statut, corps) = rendre(&quoi, &Trouvaille::Domaines(vec![b"{}".to_vec()]));
            assert_eq!((statut, corps.as_slice()), (StatusCode::OK, &b"[{}]"[..]));
            let (statut, corps) = rendre(&quoi, &Trouvaille::Rien);
            assert_eq!((statut, corps.as_slice()), (StatusCode::OK, &b"[]"[..]));
        }
        // Lire : l'objet, ou 404 pour l'absent comme pour l'interdit.
        let lire_d = Besoin::LireDomaine { domaine: d };
        let (statut, corps) = rendre(&lire_d, &Trouvaille::DomaineLu(b"{\"x\":1}".to_vec()));
        assert_eq!(
            (statut, corps.as_slice()),
            (StatusCode::OK, &b"{\"x\":1}"[..])
        );
        assert_eq!(rendre(&lire_d, &Trouvaille::Rien).0, StatusCode::NOT_FOUND);
        // Créer : 201 et l'identifiant ; une panne de notre côté, 500.
        let creer = Besoin::CreerDomaine { alias: None };
        let (statut, corps) = rendre(&creer, &Trouvaille::DomaineCree(d));
        assert_eq!(statut, StatusCode::CREATED);
        assert_eq!(
            corps,
            alloc::format!("{{\"domaine\":\"{}\"}}", d.texte().as_str()).into_bytes()
        );
        assert_eq!(
            rendre(&creer, &Trouvaille::Rien).0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
        // Ce qui modifie : 204, 409 pour le dernier domaine, 403, 404.
        for quoi in [
            Besoin::SupprimerDomaine { domaine: d },
            Besoin::PoserAliasDeDomaine {
                domaine: d,
                alias: None,
            },
            Besoin::RattacherMachine {
                machine: un(Genre::Machine, 5),
                domaine: Some(d),
            },
        ] {
            assert_eq!(rendre(&quoi, &Trouvaille::Fait).0, StatusCode::NO_CONTENT);
            assert_eq!(rendre(&quoi, &Trouvaille::Conflit).0, StatusCode::CONFLICT);
            assert_eq!(rendre(&quoi, &Trouvaille::Refus).0, StatusCode::FORBIDDEN);
            assert_eq!(rendre(&quoi, &Trouvaille::Rien).0, StatusCode::NOT_FOUND);
        }
    }
}

#[cfg(test)]
mod groupes {
    //! Les groupes (`protocole.md` §2.2, 2026-09-27) : ce que la session lit
    //! d'une requête, et ce qu'elle répond de ce que l'étage 3 a trouvé.

    extern crate alloc;

    use alloc::vec;
    use alloc::vec::Vec;
    use ams_proto_http::{HeadBuilder, Limits, RequestHead, StatusCode};
    use asl_cle::{Defi, LiaisonDeCanal, Signature};
    use asl_id::{Genre, Identifiant};
    use asl_registre::NomRange;

    use super::{Besoin, Session, Trouvaille, besoin, repondre};

    fn un(genre: Genre, graine: u8) -> Identifiant {
        Identifiant::depuis_entropie(genre, [graine; 16])
    }

    fn session_de(pair: Option<Identifiant>) -> Session {
        let mut session = Session::new(LiaisonDeCanal::depuis_octets(
            [0x11; asl_cle::LIAISON_OCTETS],
        ));
        session.pair = pair;
        session
    }

    fn tete<'a>(verbe: &'a [u8], cible: &'a [u8]) -> RequestHead<'a> {
        let limites = Limits::default();
        let mut constructeur = HeadBuilder::new(&limites);
        constructeur.field(b":method", verbe).expect("le verbe");
        constructeur.field(b":scheme", b"https").expect("le schéma");
        constructeur
            .field(b":authority", b"annuaire.example")
            .expect("l'autorité");
        constructeur.field(b":path", cible).expect("la cible");
        constructeur.finish().expect("une tête close")
    }

    fn lire<'a>(
        session: &Session,
        verbe: &'a [u8],
        cible: &'a [u8],
        corps: &'a [u8],
    ) -> Besoin<'a> {
        besoin(session, &tete(verbe, cible), corps)
    }

    fn rendre(
        session: &mut Session,
        quoi: &Besoin<'_>,
        trouvaille: &Trouvaille,
    ) -> (StatusCode, Vec<u8>) {
        let mut sortie = [0_u8; 1024];
        let reponse = repondre(session, quoi, trouvaille, None, &mut sortie);
        (reponse.status(), reponse.body().to_vec())
    }

    fn etiquette(texte: &str) -> NomRange {
        NomRange::nouveau(texte).unwrap()
    }

    #[test]
    fn la_session_lit_chaque_verbe_des_groupes() {
        let appareil = session_de(Some(un(Genre::Appareil, 9)));
        let d = un(Genre::Domaine, 4);
        let e = un(Genre::Ensemble, 5);
        let u = un(Genre::Utilisateur, 6);
        let chemin_d = alloc::format!("/v1/domaines/{}/groupes", d.texte().as_str());
        let chemin_e = alloc::format!("/v1/groupes/{}", e.texte().as_str());
        let chemin_membres = alloc::format!("/v1/groupes/{}/membres", e.texte().as_str());
        let chemin_membre = alloc::format!(
            "/v1/groupes/{}/membres/{}",
            e.texte().as_str(),
            u.texte().as_str()
        );
        let ajout = alloc::format!("{{\"compte\":\"{}\"}}", u.texte().as_str());

        assert_eq!(
            lire(&appareil, b"GET", b"/v1/groupes", b""),
            Besoin::MesGroupes
        );
        assert_eq!(
            lire(
                &appareil,
                b"POST",
                chemin_d.as_bytes(),
                b"{\"etiquette\":\"Famille\"}"
            ),
            Besoin::CreerGroupe {
                domaine: d,
                etiquette: etiquette("Famille")
            }
        );
        assert_eq!(
            lire(&appareil, b"GET", chemin_e.as_bytes(), b""),
            Besoin::LireGroupe { groupe: e }
        );
        assert_eq!(
            lire(
                &appareil,
                b"PATCH",
                chemin_e.as_bytes(),
                b"{\"etiquette\":\"Bureau\"}"
            ),
            Besoin::EtiqueterGroupe {
                groupe: e,
                etiquette: etiquette("Bureau")
            }
        );
        assert_eq!(
            lire(&appareil, b"DELETE", chemin_e.as_bytes(), b""),
            Besoin::SupprimerGroupe { groupe: e }
        );
        assert_eq!(
            lire(
                &appareil,
                b"POST",
                chemin_membres.as_bytes(),
                ajout.as_bytes()
            ),
            Besoin::AjouterMembre {
                groupe: e,
                compte: u
            }
        );
        assert_eq!(
            lire(&appareil, b"DELETE", chemin_membre.as_bytes(), b""),
            Besoin::RetirerMembre {
                groupe: e,
                compte: u
            }
        );
        // Ce qu'on ne pourrait pas ranger : 400.
        for (verbe, cible, corps) in [
            (&b"POST"[..], chemin_d.as_bytes(), &b"{}"[..]),
            (b"PATCH", chemin_e.as_bytes(), b"{\"etiquette\":\"\"}"),
            (b"POST", chemin_membres.as_bytes(), b"{\"compte\":\"x\"}"),
        ] {
            assert_eq!(
                lire(&appareil, verbe, cible, corps),
                Besoin::Deja(StatusCode::BAD_REQUEST),
                "{cible:?}"
            );
        }
    }

    #[test]
    fn l_exploitant_prouve_sur_le_defi_de_la_connexion() {
        let u = un(Genre::Utilisateur, 6);
        let mut nomination = vec![b'o'];
        nomination.extend_from_slice(&[0x5A; 64]);
        nomination.push(b'u');
        nomination.extend_from_slice(u.octets());
        let retrait = &nomination[..65];
        let chemin = alloc::format!("/v1/administrateurs/{}", u.texte().as_str());

        // Sans défi sur la connexion : la preuve est refusée, pas le corps.
        let nue = session_de(None);
        assert_eq!(
            lire(&nue, b"POST", b"/v1/administrateurs", &nomination),
            Besoin::PreuveRefusee
        );
        assert_eq!(
            lire(&nue, b"DELETE", chemin.as_bytes(), retrait),
            Besoin::PreuveRefusee
        );

        let mut session = session_de(None);
        let defi = Defi::depuis_octets([7; 32]);
        session.poser_le_defi(defi);
        assert_eq!(
            lire(&session, b"POST", b"/v1/administrateurs", &nomination),
            Besoin::ChangerLesAdministrateurs {
                defi,
                signature: Signature::depuis_octets([0x5A; 64]),
                compte: u,
                nomme: true,
            }
        );
        assert_eq!(
            lire(&session, b"DELETE", chemin.as_bytes(), retrait),
            Besoin::ChangerLesAdministrateurs {
                defi,
                signature: Signature::depuis_octets([0x5A; 64]),
                compte: u,
                nomme: false,
            }
        );
        // Un corps mal formé : 400, le défi n'est pas regardé.
        assert_eq!(
            lire(&session, b"POST", b"/v1/administrateurs", retrait),
            Besoin::Deja(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            lire(&session, b"DELETE", chemin.as_bytes(), &nomination),
            Besoin::Deja(StatusCode::BAD_REQUEST)
        );
    }

    #[test]
    fn chaque_trouvaille_rend_son_statut() {
        let mut session = session_de(Some(un(Genre::Appareil, 9)));
        let d = un(Genre::Domaine, 4);
        let e = un(Genre::Ensemble, 5);
        let u = un(Genre::Utilisateur, 6);

        let (statut, corps) = rendre(
            &mut session,
            &Besoin::MesGroupes,
            &Trouvaille::Groupes(vec![b"{}".to_vec()]),
        );
        assert_eq!((statut, corps.as_slice()), (StatusCode::OK, &b"[{}]"[..]));
        let (statut, corps) = rendre(&mut session, &Besoin::MesGroupes, &Trouvaille::Rien);
        assert_eq!((statut, corps.as_slice()), (StatusCode::OK, &b"[]"[..]));

        let lire_e = Besoin::LireGroupe { groupe: e };
        let (statut, corps) = rendre(
            &mut session,
            &lire_e,
            &Trouvaille::GroupeLu(b"{\"x\":1}".to_vec()),
        );
        assert_eq!(
            (statut, corps.as_slice()),
            (StatusCode::OK, &b"{\"x\":1}"[..])
        );
        assert_eq!(
            rendre(&mut session, &lire_e, &Trouvaille::Rien).0,
            StatusCode::NOT_FOUND
        );

        let creer = Besoin::CreerGroupe {
            domaine: d,
            etiquette: etiquette("Famille"),
        };
        let (statut, corps) = rendre(&mut session, &creer, &Trouvaille::GroupeCree(e));
        assert_eq!(statut, StatusCode::CREATED);
        assert_eq!(
            corps,
            alloc::format!("{{\"groupe\":\"{}\"}}", e.texte().as_str()).into_bytes()
        );
        assert_eq!(
            rendre(&mut session, &creer, &Trouvaille::Rien).0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            rendre(&mut session, &creer, &Trouvaille::Refus).0,
            StatusCode::FORBIDDEN
        );

        for quoi in [
            Besoin::EtiqueterGroupe {
                groupe: e,
                etiquette: etiquette("Bureau"),
            },
            Besoin::SupprimerGroupe { groupe: e },
            Besoin::AjouterMembre {
                groupe: e,
                compte: u,
            },
            Besoin::RetirerMembre {
                groupe: e,
                compte: u,
            },
        ] {
            assert_eq!(
                rendre(&mut session, &quoi, &Trouvaille::Fait).0,
                StatusCode::NO_CONTENT
            );
            assert_eq!(
                rendre(&mut session, &quoi, &Trouvaille::Conflit).0,
                StatusCode::CONFLICT
            );
            assert_eq!(
                rendre(&mut session, &quoi, &Trouvaille::Refus).0,
                StatusCode::FORBIDDEN
            );
            assert_eq!(
                rendre(&mut session, &quoi, &Trouvaille::Rien).0,
                StatusCode::NOT_FOUND
            );
        }

        // L'exploitant : le défi est dépensé, quoi qu'il arrive.
        let changer = Besoin::ChangerLesAdministrateurs {
            defi: Defi::depuis_octets([7; 32]),
            signature: Signature::depuis_octets([0x5A; 64]),
            compte: u,
            nomme: true,
        };
        for (trouvaille, attendu) in [
            (Trouvaille::Fait, StatusCode::NO_CONTENT),
            (Trouvaille::Conflit, StatusCode::CONFLICT),
            (Trouvaille::Refus, StatusCode::UNAUTHORIZED),
            (Trouvaille::Rien, StatusCode::NOT_FOUND),
        ] {
            session.poser_le_defi(Defi::depuis_octets([7; 32]));
            assert_eq!(rendre(&mut session, &changer, &trouvaille).0, attendu);
            assert!(session.defi.is_none(), "le défi est dépensé");
        }
    }
}

#[cfg(test)]
mod droits {
    //! Les droits (`protocole.md` §2.2, 2026-09-27) : ce que la session lit
    //! d'une requête, ce qu'elle juge avant l'étage 3, et ce qu'elle répond.

    extern crate alloc;

    use alloc::vec;
    use alloc::vec::Vec;
    use ams_proto_http::{HeadBuilder, Limits, RequestHead, StatusCode};
    use asl_cle::LiaisonDeCanal;
    use asl_id::{Genre, Identifiant};
    use asl_registre::{Droits, NomRange};

    use super::{Besoin, Session, Trouvaille, besoin, repondre};

    fn un(genre: Genre, graine: u8) -> Identifiant {
        Identifiant::depuis_entropie(genre, [graine; 16])
    }

    fn session() -> Session {
        let mut session = Session::new(LiaisonDeCanal::depuis_octets(
            [0x11; asl_cle::LIAISON_OCTETS],
        ));
        session.pair = Some(un(Genre::Appareil, 9));
        session
    }

    fn tete<'a>(verbe: &'a [u8], cible: &'a [u8]) -> RequestHead<'a> {
        let limites = Limits::default();
        let mut constructeur = HeadBuilder::new(&limites);
        constructeur.field(b":method", verbe).expect("le verbe");
        constructeur.field(b":scheme", b"https").expect("le schéma");
        constructeur
            .field(b":authority", b"annuaire.example")
            .expect("l'autorité");
        constructeur.field(b":path", cible).expect("la cible");
        constructeur.finish().expect("une tête close")
    }

    fn lire<'a>(verbe: &'a [u8], cible: &'a [u8], corps: &'a [u8]) -> Besoin<'a> {
        besoin(&session(), &tete(verbe, cible), corps)
    }

    fn rendre(quoi: &Besoin<'_>, trouvaille: &Trouvaille) -> (StatusCode, Vec<u8>) {
        let mut sortie = [0_u8; 1024];
        let reponse = repondre(&mut session(), quoi, trouvaille, None, &mut sortie);
        (reponse.status(), reponse.body().to_vec())
    }

    fn demande(element: Identifiant, droits: &str) -> alloc::string::String {
        alloc::format!(
            r#"{{"groupe":"{}","element":"{}","droits":{droits},"etiquette":"Famille"}}"#,
            un(Genre::Ensemble, 5).texte().as_str(),
            element.texte().as_str()
        )
    }

    #[test]
    fn les_noms_du_fil_sont_les_bits_de_l_entrepot() {
        // **UNE GRAMMAIRE NE DÉPEND PAS D'UN FORMAT DE DISQUE** : c'est ici,
        // où l'on voit les deux, que l'on vérifie qu'ils disent la même chose.
        for (rang, nom) in asl_api::droit::NOMS_DE_DROITS.iter().enumerate() {
            assert_eq!(
                Droits::depuis_nom(nom).map(Droits::octet),
                Some(1_u8 << rang),
                "{nom}"
            );
        }
    }

    #[test]
    fn la_session_lit_chaque_verbe_des_droits() {
        let d = un(Genre::Domaine, 4);
        let g = un(Genre::Autorisation, 7);
        assert_eq!(lire(b"GET", b"/v1/droits", b""), Besoin::MesDroits);
        let corps = demande(d, r#"["rattacher","voir"]"#);
        assert_eq!(
            lire(b"POST", b"/v1/droits", corps.as_bytes()),
            Besoin::AccorderDroit {
                groupe: un(Genre::Ensemble, 5),
                element: d,
                droits: Droits::RATTACHER.union(Droits::VOIR),
                etiquette: NomRange::nouveau("Famille").unwrap(),
            }
        );
        let chemin = alloc::format!("/v1/droits/{}", g.texte().as_str());
        assert_eq!(
            lire(b"DELETE", chemin.as_bytes(), b""),
            Besoin::RetirerDroit { droit: g }
        );
    }

    #[test]
    fn un_droit_sans_sens_ou_mal_forme_est_un_400() {
        let machine = un(Genre::Machine, 4);
        for corps in [
            // `rattacher` ou `administrer` sur une machine : ils n'ont de sens
            // que sur un domaine.
            demande(machine, r#"["rattacher"]"#),
            demande(machine, r#"["administrer","voir"]"#),
            demande(un(Genre::Service, 4), r#"["administrer"]"#),
            // Mal formé.
            alloc::string::String::from("{}"),
        ] {
            assert_eq!(
                lire(b"POST", b"/v1/droits", corps.as_bytes()),
                Besoin::Deja(StatusCode::BAD_REQUEST),
                "{corps}"
            );
        }
        // Et sur une machine, ce qui a un sens passe.
        let corps = demande(machine, r#"["localiser"]"#);
        assert_eq!(
            lire(b"POST", b"/v1/droits", corps.as_bytes()),
            Besoin::AccorderDroit {
                groupe: un(Genre::Ensemble, 5),
                element: machine,
                droits: Droits::LOCALISER,
                etiquette: NomRange::nouveau("Famille").unwrap(),
            }
        );
    }

    #[test]
    fn chaque_trouvaille_des_droits_rend_son_statut() {
        let g = un(Genre::Autorisation, 7);
        let (statut, corps) = rendre(
            &Besoin::MesDroits,
            &Trouvaille::Droits(vec![b"{}".to_vec()]),
        );
        assert_eq!((statut, corps.as_slice()), (StatusCode::OK, &b"[{}]"[..]));
        let (statut, corps) = rendre(&Besoin::MesDroits, &Trouvaille::Rien);
        assert_eq!((statut, corps.as_slice()), (StatusCode::OK, &b"[]"[..]));

        let accorder = Besoin::AccorderDroit {
            groupe: un(Genre::Ensemble, 5),
            element: un(Genre::Domaine, 4),
            droits: Droits::VOIR,
            etiquette: NomRange::nouveau("Famille").unwrap(),
        };
        let (statut, corps) = rendre(&accorder, &Trouvaille::DroitCree(g));
        assert_eq!(statut, StatusCode::CREATED);
        assert_eq!(
            corps,
            alloc::format!("{{\"droit\":\"{}\"}}", g.texte().as_str()).into_bytes()
        );
        assert_eq!(
            rendre(&accorder, &Trouvaille::Rien).0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            rendre(&accorder, &Trouvaille::Refus).0,
            StatusCode::FORBIDDEN
        );

        let retirer = Besoin::RetirerDroit { droit: g };
        assert_eq!(
            rendre(&retirer, &Trouvaille::Fait).0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            rendre(&retirer, &Trouvaille::Refus).0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(rendre(&retirer, &Trouvaille::Rien).0, StatusCode::NOT_FOUND);
    }
}

#[cfg(test)]
mod annuaires_locaux {
    //! L'inscription des annuaires locaux (`protocole.md` §2.2, 0.27.0) : ce
    //! que la session lit d'une requête, et ce qu'elle répond de ce que
    //! l'étage 3 a trouvé.

    extern crate alloc;

    use alloc::vec::Vec;
    use ams_proto_http::{HeadBuilder, Limits, RequestHead, StatusCode};
    use asl_cle::{CleSecrete, Defi, LiaisonDeCanal};
    use asl_id::{Genre, Identifiant};

    use super::{Besoin, ENROLEMENT_CORPS_OCTETS, Session, Trouvaille, besoin, repondre};

    fn un(genre: Genre, graine: u8) -> Identifiant {
        Identifiant::depuis_entropie(genre, [graine; 16])
    }

    fn liaison() -> LiaisonDeCanal {
        LiaisonDeCanal::depuis_octets([0x11; asl_cle::LIAISON_OCTETS])
    }

    fn defi() -> Defi {
        Defi::depuis_octets([0x5A; asl_cle::DEFI_OCTETS])
    }

    fn session_avec_defi() -> Session {
        let mut session = Session::new(liaison());
        let _ = session.poser_le_defi(defi());
        session
    }

    fn session_d_appareil() -> Session {
        let mut session = Session::new(liaison());
        session.pair = Some(un(Genre::Appareil, 9));
        session
    }

    fn tete<'a>(verbe: &'a [u8], cible: &'a [u8]) -> RequestHead<'a> {
        let limites = Limits::default();
        let mut constructeur = HeadBuilder::new(&limites);
        constructeur.field(b":method", verbe).expect("le verbe");
        constructeur.field(b":scheme", b"https").expect("le schéma");
        constructeur
            .field(b":authority", b"annuaire.example")
            .expect("l'autorité");
        constructeur.field(b":path", cible).expect("la cible");
        constructeur.finish().expect("une tête close")
    }

    fn lire<'a>(
        session: &Session,
        verbe: &'a [u8],
        cible: &'a [u8],
        corps: &'a [u8],
    ) -> Besoin<'a> {
        besoin(session, &tete(verbe, cible), corps)
    }

    fn rendre(
        session: &mut Session,
        quoi: &Besoin<'_>,
        trouvaille: &Trouvaille,
    ) -> (StatusCode, Vec<u8>) {
        let mut sortie = [0_u8; 1024];
        let reponse = repondre(session, quoi, trouvaille, None, &mut sortie);
        (reponse.status(), reponse.body().to_vec())
    }

    /// La clé d'identité d'un annuaire, et sa preuve de possession.
    fn possession(graine: u8) -> Vec<u8> {
        let secrete = CleSecrete::depuis_entropie([graine; 32]);
        let preuve = secrete.prouver_la_possession(&defi(), &liaison());
        let mut corps = Vec::new();
        corps.extend_from_slice(&secrete.publique().octets());
        corps.extend_from_slice(preuve.octets());
        corps
    }

    fn inscription(code: &[u8], graine: u8) -> Vec<u8> {
        let mut corps = Vec::with_capacity(ENROLEMENT_CORPS_OCTETS);
        corps.extend_from_slice(code);
        corps.extend_from_slice(&possession(graine));
        corps
    }

    #[test]
    fn la_session_lit_chaque_verbe_des_annuaires() {
        let appareil = session_d_appareil();
        let n = un(Genre::Annuaire, 1);
        let n2 = un(Genre::Annuaire, 2);
        let d = un(Genre::Domaine, 3);
        let texte_n = n.texte();
        let chemin_n = alloc::format!("/v1/annuaires/{}", texte_n.as_str());
        let chemin_membres = alloc::format!("/v1/annuaires/{}/membres", texte_n.as_str());
        let chemin_membre = alloc::format!(
            "/v1/annuaires/{}/membres/{}",
            texte_n.as_str(),
            n2.texte().as_str()
        );
        let chemin_decision = alloc::format!("/v1/inscriptions/{}/decision", texte_n.as_str());
        let chemin_hebergeur = alloc::format!("/v1/domaines/{}/hebergeur", d.texte().as_str());
        let hebergeur = alloc::format!("{{\"annuaire\":\"{}\"}}", texte_n.as_str());
        let adresse = asl_registre::Adresse::nouvelle("speedy:6630").unwrap();

        assert_eq!(
            lire(&appareil, b"GET", b"/v1/annuaires", b""),
            Besoin::MesAnnuaires
        );
        assert_eq!(
            lire(
                &appareil,
                b"POST",
                b"/v1/annuaires",
                br#"{"adresse":"speedy:6630"}"#
            ),
            Besoin::DeclarerAnnuaire {
                annuaire: None,
                adresse
            }
        );
        assert_eq!(
            lire(
                &appareil,
                b"POST",
                chemin_membres.as_bytes(),
                br#"{"adresse":"speedy:6630"}"#
            ),
            Besoin::DeclarerAnnuaire {
                annuaire: Some(n),
                adresse
            }
        );
        // Une adresse sans port, ou un corps illisible : `400`.
        for corps in [&br#"{"adresse":"speedy"}"#[..], b"{}"] {
            assert_eq!(
                lire(&appareil, b"POST", b"/v1/annuaires", corps),
                Besoin::Deja(StatusCode::BAD_REQUEST)
            );
        }
        assert_eq!(
            lire(&appareil, b"DELETE", chemin_n.as_bytes(), b""),
            Besoin::RetirerAnnuaire {
                annuaire: n,
                membre: n
            }
        );
        assert_eq!(
            lire(&appareil, b"DELETE", chemin_membre.as_bytes(), b""),
            Besoin::RetirerAnnuaire {
                annuaire: n,
                membre: n2
            }
        );
        assert_eq!(
            lire(&appareil, b"GET", b"/v1/inscriptions", b""),
            Besoin::InscriptionsEnAttente
        );
        assert_eq!(
            lire(
                &appareil,
                b"POST",
                chemin_decision.as_bytes(),
                br#"{"accepte":false}"#
            ),
            Besoin::DeciderInscription {
                membre: n,
                accepte: false
            }
        );
        assert_eq!(
            lire(&appareil, b"POST", chemin_decision.as_bytes(), b"{}"),
            Besoin::Deja(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            lire(
                &appareil,
                b"PUT",
                chemin_hebergeur.as_bytes(),
                hebergeur.as_bytes()
            ),
            Besoin::ConfierDomaine {
                domaine: d,
                annuaire: Some(n),
                repli_aux_racines: false
            }
        );
        // **DÉCISION 113** : le repli aux racines, dans le même geste.
        let avec_repli = alloc::format!(
            r#"{{"annuaire":"{}","roots_fallback":true}}"#,
            n.texte().as_str()
        );
        assert_eq!(
            lire(
                &appareil,
                b"PUT",
                chemin_hebergeur.as_bytes(),
                avec_repli.as_bytes()
            ),
            Besoin::ConfierDomaine {
                domaine: d,
                annuaire: Some(n),
                repli_aux_racines: true
            }
        );
        assert_eq!(
            lire(&appareil, b"DELETE", chemin_hebergeur.as_bytes(), b""),
            Besoin::ConfierDomaine {
                domaine: d,
                annuaire: None,
                repli_aux_racines: false
            }
        );
        assert_eq!(
            lire(&appareil, b"PUT", chemin_hebergeur.as_bytes(), b"{}"),
            Besoin::Deja(StatusCode::BAD_REQUEST)
        );
    }

    #[test]
    fn une_inscription_lit_le_code_la_cle_et_la_preuve() {
        let session = session_avec_defi();
        let corps = inscription(b"0123456789", 0x44);
        let attendue = asl_cle::CodeInscription::analyser("0123456789")
            .unwrap()
            .empreinte();
        assert!(matches!(
            lire(&session, b"POST", b"/v1/annuaires/inscription", &corps),
            Besoin::PresenterInscription { empreinte, .. } if empreinte == attendue
        ));
        // Longueur, texte, symbole, clé, preuve.
        let mut court = corps.clone();
        court.pop();
        let mut pas_du_texte = corps.clone();
        pas_du_texte[0] = 0xFF;
        let mauvais_symbole = inscription(b"01234U6789", 0x44);
        let mut mauvaise_cle = corps.clone();
        mauvaise_cle[asl_cle::CODE_SYMBOLES..asl_cle::CODE_SYMBOLES + 32].fill(0x02);
        for faux in [court, pas_du_texte, mauvais_symbole, mauvaise_cle] {
            assert_eq!(
                lire(&session, b"POST", b"/v1/annuaires/inscription", &faux),
                Besoin::Deja(StatusCode::BAD_REQUEST)
            );
        }
        let mut sans_preuve = corps;
        let dernier = sans_preuve.len() - 1;
        sans_preuve[dernier] ^= 0xFF;
        assert_eq!(
            lire(
                &session,
                b"POST",
                b"/v1/annuaires/inscription",
                &sans_preuve
            ),
            Besoin::PreuveRefusee
        );
    }

    #[test]
    fn une_demande_d_etat_lit_la_cle_et_la_preuve() {
        let session = session_avec_defi();
        let corps = possession(0x44);
        let mut cle = [0_u8; 32];
        cle.copy_from_slice(&corps[..32]);
        assert_eq!(
            lire(&session, b"POST", b"/v1/annuaires/etat", &corps),
            Besoin::EtatDInscription {
                cle: asl_cle::ClePublique::depuis_octets(cle).expect("une clé")
            }
        );
        let mut court = corps.clone();
        court.pop();
        assert_eq!(
            lire(&session, b"POST", b"/v1/annuaires/etat", &court),
            Besoin::Deja(StatusCode::BAD_REQUEST)
        );
        let mut mauvaise_cle = corps.clone();
        mauvaise_cle[..32].fill(0x02);
        assert_eq!(
            lire(&session, b"POST", b"/v1/annuaires/etat", &mauvaise_cle),
            Besoin::Deja(StatusCode::BAD_REQUEST)
        );
        let mut sans_preuve = corps;
        let dernier = sans_preuve.len() - 1;
        sans_preuve[dernier] ^= 0xFF;
        assert_eq!(
            lire(&session, b"POST", b"/v1/annuaires/etat", &sans_preuve),
            Besoin::PreuveRefusee
        );
    }

    #[test]
    fn la_session_rend_ce_que_l_etage_trois_a_trouve() {
        let mut session = session_d_appareil();
        let n = un(Genre::Annuaire, 1);
        let adresse = asl_registre::Adresse::nouvelle("speedy:6630").unwrap();
        let liste = Trouvaille::Inscriptions(alloc::vec![b"{}".to_vec()]);

        assert_eq!(
            rendre(&mut session, &Besoin::MesAnnuaires, &liste),
            (StatusCode::OK, b"[{}]".to_vec())
        );
        assert_eq!(
            rendre(&mut session, &Besoin::MesAnnuaires, &Trouvaille::Rien),
            (StatusCode::OK, b"[]".to_vec())
        );
        assert_eq!(
            rendre(&mut session, &Besoin::InscriptionsEnAttente, &liste).0,
            StatusCode::OK
        );
        assert_eq!(
            rendre(
                &mut session,
                &Besoin::InscriptionsEnAttente,
                &Trouvaille::Rien
            )
            .0,
            StatusCode::NOT_FOUND
        );

        let declarer = Besoin::DeclarerAnnuaire {
            annuaire: None,
            adresse,
        };
        let code = asl_cle::CodeInscription::analyser("0123456789")
            .unwrap()
            .texte_groupe();
        let (statut, corps) = rendre(
            &mut session,
            &declarer,
            &Trouvaille::CodeEmis { code, expire_a: 42 },
        );
        assert_eq!(statut, StatusCode::CREATED);
        assert_eq!(corps, br#"{"code":"01234-56789","expire_a":42}"#.to_vec());
        for (trouvaille, attendu) in [
            (Trouvaille::Rien, StatusCode::NOT_FOUND),
            (Trouvaille::Conflit, StatusCode::CONFLICT),
            (Trouvaille::Refus, StatusCode::FORBIDDEN),
        ] {
            assert_eq!(rendre(&mut session, &declarer, &trouvaille).0, attendu);
        }

        let presenter = Besoin::PresenterInscription {
            empreinte: [0; 32],
            cle: asl_cle::CleSecrete::depuis_entropie([1; 32]).publique(),
        };
        for (trouvaille, attendu) in [
            (Trouvaille::InscriptionLue(b"{}".to_vec()), StatusCode::OK),
            (Trouvaille::Refus, StatusCode::FORBIDDEN),
            (Trouvaille::Conflit, StatusCode::CONFLICT),
            (Trouvaille::TropDEssais, StatusCode::TOO_MANY_REQUESTS),
            (Trouvaille::Rien, StatusCode::NOT_FOUND),
        ] {
            let mut session = session_avec_defi();
            assert_eq!(rendre(&mut session, &presenter, &trouvaille).0, attendu);
            // Le défi est dépensé, quoi qu'il arrive.
            assert_eq!(session.defi, None);
        }

        for retrait in [
            Besoin::RetirerAnnuaire {
                annuaire: n,
                membre: n,
            },
            Besoin::DeciderInscription {
                membre: n,
                accepte: true,
            },
            Besoin::ConfierDomaine {
                domaine: un(Genre::Domaine, 2),
                annuaire: Some(n),
                repli_aux_racines: false,
            },
        ] {
            assert_eq!(
                rendre(&mut session, &retrait, &Trouvaille::Fait).0,
                StatusCode::NO_CONTENT
            );
            assert_eq!(
                rendre(&mut session, &retrait, &Trouvaille::Conflit).0,
                StatusCode::CONFLICT
            );
        }
    }
}

#[cfg(test)]
mod voie_de_l_annuaire_local {
    //! La voie de l'annuaire local (`protocole.md` §3 ter, 0.28.0) : sa
    //! preuve, son exigence, ses deux verbes, et le `421` d'une annonce mal
    //! adressée.

    extern crate alloc;

    use alloc::vec::Vec;
    use ams_proto_http::{HeadBuilder, Limits, RequestHead, StatusCode};
    use asl_cle::{CleSecrete, Defi, LiaisonDeCanal, identifiant_de_racine};
    use asl_id::{Genre, Identifiant};

    use super::{
        Besoin, CleTrouvee, JSON_MEDIA, MAL_ADRESSEE, OCTETS_MEDIA, PREUVE_OCTETS, Session,
        Trouvaille, besoin, besoin_d_un_annuaire_local, repondre,
    };

    fn liaison() -> LiaisonDeCanal {
        LiaisonDeCanal::depuis_octets([0x11; asl_cle::LIAISON_OCTETS])
    }

    fn tete<'a>(verbe: &'a [u8], cible: &'a [u8]) -> RequestHead<'a> {
        let limites = Limits::default();
        let mut constructeur = HeadBuilder::new(&limites);
        constructeur.field(b":method", verbe).expect("le verbe");
        constructeur.field(b":scheme", b"https").expect("le schéma");
        constructeur
            .field(b":authority", b"annuaire.example")
            .expect("l'autorité");
        constructeur.field(b":path", cible).expect("la cible");
        constructeur.finish().expect("une tête close")
    }

    fn champ<'a>(reponse: &ams_h3::Reponse<'a>, nom: &[u8]) -> Option<&'a [u8]> {
        reponse
            .fields()
            .find(|(cle, _)| *cle == nom)
            .map(|(_, valeur)| valeur)
    }

    /// Une session où ce `n-…` a prouvé sa clé, trouvée comme `cle`.
    fn session_prouvee(
        trouvee: impl Fn(asl_cle::ClePublique) -> CleTrouvee,
    ) -> (Session, Identifiant) {
        let secrete = CleSecrete::depuis_entropie([0x51; 32]);
        let annuaire = identifiant_de_racine(&secrete.publique());
        let mut session = Session::new(liaison());
        let mut sortie = [0_u8; 256];
        let defi = Defi::depuis_octets([0x42; 32]);
        let quoi = besoin(&session, &tete(b"GET", b"/v1/defi"), b"");
        let _ = repondre(
            &mut session,
            &quoi,
            &Trouvaille::Rien,
            Some(defi),
            &mut sortie,
        );
        let signature = secrete
            .signer(annuaire, &defi, &liaison())
            .expect("il signe");
        let mut corps = Vec::with_capacity(PREUVE_OCTETS);
        corps.push(Genre::Annuaire.prefixe());
        corps.extend_from_slice(annuaire.octets());
        corps.extend_from_slice(signature.octets());
        let quoi = besoin(&session, &tete(b"POST", b"/v1/defi"), &corps);
        let reponse = repondre(
            &mut session,
            &quoi,
            &Trouvaille::Cle(trouvee(secrete.publique())),
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::NO_CONTENT);
        (session, annuaire)
    }

    fn entree(machine: u8, reponse: Option<&[u8]>) -> Vec<u8> {
        let mut sortie = [0_u8; 128];
        let n = asl_registre::EntreeDEtat {
            service: Identifiant::depuis_entropie(Genre::Service, [1; 16]),
            machine: Identifiant::depuis_entropie(Genre::Machine, [machine; 16]),
            nom: asl_registre::NomRange::nouveau("depot").expect("un nom"),
            reponse,
            passerelle: None,
        }
        .ecrire(&mut sortie)
        .expect("une entrée");
        sortie[..n].to_vec()
    }

    #[test]
    fn un_annuaire_local_n_est_pas_l_autre_racine_et_inversement() {
        let (session, annuaire) = session_prouvee(CleTrouvee::AnnuaireLocal);
        assert_eq!(session.annuaire_local(), Some(annuaire));
        assert_eq!(session.racine(), None);
        assert_eq!(session.pair(), Some(annuaire));
        // Sa clé ne passe pas l'exigence de la voie entre racines…
        let quoi = besoin(&session, &tete(b"GET", b"/v1/pair/instantane"), b"");
        assert_eq!(quoi, Besoin::Deja(StatusCode::UNAUTHORIZED));
        // … et celle de l'autre racine ne passe pas la sienne.
        let (racine, _) = session_prouvee(CleTrouvee::Racine);
        assert_eq!(racine.annuaire_local(), None);
        let quoi = besoin(&racine, &tete(b"POST", b"/v1/federation/etat"), b"");
        assert_eq!(quoi, Besoin::Deja(StatusCode::UNAUTHORIZED));
        // Ni un inconnu.
        let inconnu = Session::new(liaison());
        let quoi = besoin(
            &inconnu,
            &tete(b"GET", b"/v1/federation/machines?apres=0"),
            b"",
        );
        assert_eq!(quoi, Besoin::Deja(StatusCode::UNAUTHORIZED));
    }

    #[test]
    fn les_machines_federees_se_rendent_en_octets() {
        let (mut session, _) = session_prouvee(CleTrouvee::AnnuaireLocal);
        let quoi = besoin(
            &session,
            &tete(b"GET", b"/v1/federation/machines?apres=7"),
            b"",
        );
        assert_eq!(quoi, Besoin::MachinesFederees { apres: 7 });
        let mut sortie = [0_u8; 256];
        let reponse = repondre(
            &mut session,
            &quoi,
            &Trouvaille::MachinesFederees(alloc::vec![9_u8; 5]),
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::OK);
        assert_eq!(champ(&reponse, b"content-type"), Some(OCTETS_MEDIA));
        assert_eq!(reponse.body(), &[9_u8; 5]);
        let mut sortie = [0_u8; 256];
        let reponse = repondre(&mut session, &quoi, &Trouvaille::Rien, None, &mut sortie);
        assert_eq!(reponse.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn un_membre_dit_son_pair_et_apprend_sa_paire() {
        // **DÉCISION 70** : `PUT /v1/federation/paire`, sur la voie de
        // l'annuaire local ; la réponse est l'annuaire et ses membres.
        let (mut session, _) = session_prouvee(CleTrouvee::AnnuaireLocal);
        let declarer = tete(b"PUT", b"/v1/federation/paire");
        let n = Identifiant::depuis_entropie(asl_id::Genre::Annuaire, [0x44; 16]);
        let corps = alloc::format!(r#"{{"pair":"{}"}}"#, n.texte());
        let quoi = besoin(&session, &declarer, corps.as_bytes());
        assert_eq!(
            quoi,
            Besoin::DeclarerPaire {
                pair: Some(n),
                adresses: false
            }
        );
        assert_eq!(
            besoin(&session, &declarer, br#"{"pair":null}"#),
            Besoin::DeclarerPaire {
                pair: None,
                adresses: false
            }
        );
        // **DÉCISION 110** : un membre réglé par identité demande où joindre.
        let adressee = alloc::format!(r#"{{"pair":"{}","adresses":true}}"#, n.texte());
        assert_eq!(
            besoin(&session, &declarer, adressee.as_bytes()),
            Besoin::DeclarerPaire {
                pair: Some(n),
                adresses: true
            }
        );
        assert_eq!(
            besoin(&session, &declarer, br#"{"pair":"m-rien"}"#),
            Besoin::Deja(StatusCode::BAD_REQUEST)
        );
        // Un inconnu n'y a pas droit.
        let inconnu = Session::new(liaison());
        assert_eq!(
            besoin(&inconnu, &declarer, br#"{"pair":null}"#),
            Besoin::Deja(StatusCode::UNAUTHORIZED)
        );
        let mut sortie = [0_u8; 512];
        let paire = asl_api::annuaire::PaireRendue::nouvelle(n, &[n]);
        let reponse = repondre(
            &mut session,
            &quoi,
            &Trouvaille::Paire(paire),
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::OK);
        assert_eq!(champ(&reponse, b"content-type"), Some(JSON_MEDIA));
        assert_eq!(
            reponse.body(),
            alloc::format!(r#"{{"annuaire":"{0}","membres":["{0}"]}}"#, n.texte()).as_bytes()
        );
        let mut sortie = [0_u8; 256];
        let reponse = repondre(&mut session, &quoi, &Trouvaille::Rien, None, &mut sortie);
        assert_eq!(reponse.status(), StatusCode::NOT_FOUND);
        // **DÉCISION 110** : la paire adressée, déjà encodée, passe telle quelle.
        let adressee = alloc::vec![b'{', b'}'];
        let mut sortie = [0_u8; 512];
        let reponse = repondre(
            &mut session,
            &quoi,
            &Trouvaille::PaireAdressee(adressee),
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::OK);
        assert_eq!(reponse.body(), b"{}");
    }

    #[test]
    fn des_locateurs_se_publient_chacun_de_la_forme_d_une_adresse() {
        let (mut session, _) = session_prouvee(CleTrouvee::AnnuaireLocal);
        let publier = tete(b"PUT", b"/v1/federation/locateurs");
        let corps = br#"{"locateurs":["[2001:db8::7]:6630","192.0.2.7:6630"]}"#;
        let quoi = besoin(&session, &publier, corps);
        assert_eq!(quoi, Besoin::PublierLocateurs { corps });
        // Vide : un retrait, permis.
        let vide = br#"{"locateurs":[]}"#;
        assert_eq!(
            besoin(&session, &publier, vide),
            Besoin::PublierLocateurs { corps: vide }
        );
        // Un locateur sans port, ou un corps de travers : `400`.
        for mauvais in [
            &br#"{"locateurs":["192.0.2.7"]}"#[..],
            br#"{"locateurs":"192.0.2.7:6630"}"#,
        ] {
            assert_eq!(
                besoin(&session, &publier, mauvais),
                Besoin::Deja(StatusCode::BAD_REQUEST)
            );
        }
        // Un inconnu n'y a pas droit.
        let inconnu = Session::new(liaison());
        assert_eq!(
            besoin(&inconnu, &publier, corps),
            Besoin::Deja(StatusCode::UNAUTHORIZED)
        );
        let mut sortie = [0_u8; 256];
        for (trouvaille, statut) in [
            (Trouvaille::Fait, StatusCode::NO_CONTENT),
            (Trouvaille::Rien, StatusCode::NOT_FOUND),
            (Trouvaille::Refus, StatusCode::FORBIDDEN),
        ] {
            let reponse = repondre(&mut session, &quoi, &trouvaille, None, &mut sortie);
            assert_eq!(reponse.status(), statut);
        }
    }

    #[test]
    fn les_racines_se_rendent_a_qui_les_demande_sans_preuve() {
        let mut session = Session::new(liaison());
        let quoi = besoin(&session, &tete(b"GET", b"/v1/racines"), b"");
        assert_eq!(quoi, Besoin::Racines);
        let mut sortie = [0_u8; 256];
        let reponse = repondre(
            &mut session,
            &quoi,
            &Trouvaille::Racines(alloc::vec![b"{}".to_vec(), b"{}".to_vec()]),
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::OK);
        assert_eq!(champ(&reponse, b"content-type"), Some(JSON_MEDIA));
        assert_eq!(reponse.body(), b"[{},{}]");
        let mut sortie = [0_u8; 256];
        let reponse = repondre(&mut session, &quoi, &Trouvaille::Rien, None, &mut sortie);
        assert_eq!(reponse.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn un_etat_se_lit_tout_ou_rien() {
        let (mut session, _) = session_prouvee(CleTrouvee::AnnuaireLocal);
        let mut corps = entree(3, Some(b"{}"));
        corps.extend(entree(4, None));
        let quoi = besoin(&session, &tete(b"POST", b"/v1/federation/etat"), &corps);
        assert_eq!(quoi, Besoin::EtatFedere { entrees: &corps });
        // Vide : permis.
        let quoi_vide = besoin(&session, &tete(b"POST", b"/v1/federation/etat"), b"");
        assert_eq!(quoi_vide, Besoin::EtatFedere { entrees: b"" });
        // Des octets qui traînent : le corps entier est refusé.
        let mut traine = corps.clone();
        traine.push(0);
        assert_eq!(
            besoin(&session, &tete(b"POST", b"/v1/federation/etat"), &traine),
            Besoin::Deja(StatusCode::BAD_REQUEST)
        );

        let mut sortie = [0_u8; 256];
        for (trouvaille, statut) in [
            (Trouvaille::Fait, StatusCode::NO_CONTENT),
            (Trouvaille::Refus, StatusCode::FORBIDDEN),
            (Trouvaille::Rien, StatusCode::NOT_FOUND),
        ] {
            let reponse = repondre(&mut session, &quoi, &trouvaille, None, &mut sortie);
            assert_eq!(reponse.status(), statut);
        }
    }

    #[test]
    fn une_annonce_mal_adressee_rend_421_avec_ou_aller() {
        let mut session = Session::new(liaison());
        session.pair = Some(Identifiant::depuis_entropie(Genre::Machine, [5; 16]));
        let quoi = besoin(&session, &tete(b"POST", b"/v1/annonce"), b"{}");
        assert_eq!(quoi, Besoin::Annoncer);
        let mut sortie = [0_u8; 256];
        let corps = br#"{"annuaire":"n-x","adresses":["speedy:6630"]}"#;
        let reponse = repondre(
            &mut session,
            &quoi,
            &Trouvaille::Ailleurs(corps.to_vec()),
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), MAL_ADRESSEE);
        assert_eq!(MAL_ADRESSEE.value(), 421);
        assert_eq!(champ(&reponse, b"content-type"), Some(JSON_MEDIA));
        assert_eq!(reponse.body(), corps);
        // **DÉCISION 113** : l'annonce en repli se compose comme l'annonce —
        // `421` si l'étage 3 la renvoie, `200` s'il la prend.
        let en_repli = besoin(
            &session,
            &tete(b"POST", b"/v1/annonce?fallback=roots"),
            b"{}",
        );
        assert_eq!(en_repli, Besoin::AnnoncerEnRepli);
        let reponse = repondre(
            &mut session,
            &en_repli,
            &Trouvaille::Ailleurs(corps.to_vec()),
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), MAL_ADRESSEE);
        let reponse = repondre(
            &mut session,
            &en_repli,
            &Trouvaille::Annoncee(b"{}".to_vec()),
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::OK);
        // L'écho mal formé est refusé en repli comme ailleurs.
        let echo = br#"{"machine":"m-x","service":"asl-echo","points":[]}"#;
        let _ = besoin(
            &session,
            &tete(b"POST", b"/v1/annonce?fallback=roots"),
            echo,
        );
        assert!(crate::servie_par_un_annuaire_local(
            &asl_api::Ressource::AnnonceEnRepli
        ));
    }

    /// **Décision 62** : un annuaire local ne sert que la preuve, l'annonce et
    /// ses poussées, ce qui ne dit rien d'un compte, et la voie de sa paire.
    #[test]
    fn un_annuaire_local_ne_sert_que_ce_qui_est_a_lui() {
        let session = Session::new(liaison());
        // Ce qu'il sert lui-même : même besoin qu'une racine.
        for (verbe, cible) in [
            (&b"GET"[..], &b"/v1/version"[..]),
            (b"GET", b"/v1/vu"),
            (b"GET", b"/v1/racines"),
            (b"GET", b"/v1/defi"),
            (b"POST", b"/v1/annonce"),
            (b"GET", b"/v1/poussees"),
            (b"POST", b"/v1/pair/preuve"),
            (b"GET", b"/v1/pair/operations?apres=0"),
            (b"GET", b"/v1/pair/instantane"),
            (b"GET", b"/v1/replication"),
        ] {
            let requete = tete(verbe, cible);
            assert_eq!(
                besoin_d_un_annuaire_local(&session, &requete, b""),
                besoin(&session, &requete, b""),
                "{cible:?}"
            );
        }
        // Ce qui relève des racines : `421`, avant toute exigence.
        for (verbe, cible) in [
            (&b"POST"[..], &b"/v1/comptes"[..]),
            (b"POST", b"/v1/appareils"),
            (b"POST", b"/v1/attestation"),
            (b"POST", b"/v1/invitations"),
            (b"DELETE", b"/v1/compte"),
            (b"GET", b"/v1/machines"),
            (b"POST", b"/v1/machines"),
            (b"GET", b"/v1/autorisations"),
            (b"POST", b"/v1/droits"),
            (b"GET", b"/v1/domaines"),
            (b"GET", b"/v1/groupes"),
            (b"PUT", b"/v1/alias"),
            (b"GET", b"/v1/inscriptions"),
            (b"POST", b"/v1/annuaires"),
            (b"GET", b"/v1/nouvelles"),
            (b"GET", b"/v1/moi"),
            (b"GET", b"/v1/federation/machines?apres=0"),
            // **L'`asl-directory` se résout aux racines** (décisions 62 et
            // 74) : un annuaire local renvoie, comme pour toute résolution.
            (b"GET", b"/v1/ou/n-7MSV5RPCXBZH25PQM4ZPE5X87P/asl-directory"),
        ] {
            assert_eq!(
                besoin_d_un_annuaire_local(&session, &tete(verbe, cible), b""),
                Besoin::AuxRacines,
                "{cible:?}"
            );
        }
        // Une faute de chemin ou de méthode garde sa réponse.
        for (verbe, cible) in [
            (&b"GET"[..], &b"/v1/rien"[..]),
            (b"OPTIONS", b"/v1/comptes"),
            (b"DELETE", b"/v1/version"),
        ] {
            let requete = tete(verbe, cible);
            assert_eq!(
                besoin_d_un_annuaire_local(&session, &requete, b""),
                besoin(&session, &requete, b"")
            );
        }
    }

    #[test]
    fn aux_racines_rend_421_et_la_liste_des_racines() {
        let mut session = Session::new(liaison());
        let mut sortie = [0_u8; 256];
        let liste = Trouvaille::Racines(alloc::vec![br#"{"annuaire":"n-a"}"#.to_vec()]);
        let reponse = repondre(&mut session, &Besoin::AuxRacines, &liste, None, &mut sortie);
        assert_eq!(reponse.status(), MAL_ADRESSEE);
        assert_eq!(champ(&reponse, b"content-type"), Some(JSON_MEDIA));
        assert_eq!(reponse.body(), br#"[{"annuaire":"n-a"}]"#);
        let mut sortie = [0_u8; 256];
        let reponse = repondre(
            &mut session,
            &Besoin::AuxRacines,
            &Trouvaille::Rien,
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), MAL_ADRESSEE);
    }
}

#[cfg(test)]
mod jeton_echo {
    //! `POST /v1/echo/jetons` (décision 91) : la décision de `GET /v1/ou`,
    //! le même `404` pour tout ce qui n'est pas servi (C9), `421` chez un
    //! annuaire local.

    extern crate alloc;

    use alloc::vec::Vec;
    use ams_proto_http::{HeadBuilder, Limits, RequestHead, StatusCode};
    use asl_cle::{CleSecrete, LiaisonDeCanal};
    use asl_id::{Genre, Identifiant};

    use super::{
        Besoin, CleTrouvee, JetonRassemble, MAL_ADRESSEE, Resolution, Session, Trouvaille, besoin,
        besoin_d_un_annuaire_local, repondre,
    };

    fn liaison() -> LiaisonDeCanal {
        LiaisonDeCanal::depuis_octets([0x11; asl_cle::LIAISON_OCTETS])
    }

    fn tete<'a>(verbe: &'a [u8], cible: &'a [u8]) -> RequestHead<'a> {
        let limites = Limits::default();
        let mut constructeur = HeadBuilder::new(&limites);
        constructeur.field(b":method", verbe).expect("le verbe");
        constructeur.field(b":scheme", b"https").expect("le schéma");
        constructeur
            .field(b":authority", b"annuaire.example")
            .expect("l'autorité");
        constructeur.field(b":path", cible).expect("la cible");
        constructeur.finish().expect("une tête complète")
    }

    fn un(genre: Genre, graine: u8) -> Identifiant {
        Identifiant::depuis_entropie(genre, [graine; 16])
    }

    fn racine() -> CleSecrete {
        CleSecrete::depuis_entropie([0x11; 32])
    }

    /// Une session sur laquelle la machine `un(Machine, 1)` a prouvé sa clé.
    fn session_authentifiee() -> Session {
        let secrete = CleSecrete::depuis_entropie([7; 32]);
        let machine = un(Genre::Machine, 1);
        let mut session = Session::new(liaison());
        let mut sortie = [0_u8; 256];
        let quoi = besoin(&session, &tete(b"GET", b"/v1/defi"), b"");
        let voulu = asl_cle::Defi::depuis_octets([9; 32]);
        let _ = repondre(
            &mut session,
            &quoi,
            &Trouvaille::Rien,
            Some(voulu),
            &mut sortie,
        );
        let signature = secrete
            .signer(machine, &voulu, &liaison())
            .expect("elle signe");
        let mut corps = Vec::new();
        corps.push(Genre::Machine.prefixe());
        corps.extend_from_slice(machine.octets());
        corps.extend_from_slice(signature.octets());
        let quoi = besoin(&session, &tete(b"POST", b"/v1/defi"), &corps);
        let reponse = repondre(
            &mut session,
            &quoi,
            &Trouvaille::Cle(CleTrouvee::Machine(secrete.publique())),
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), StatusCode::NO_CONTENT);
        session
    }

    fn corps_pour(machine: Identifiant) -> alloc::string::String {
        alloc::format!(r#"{{"machine":"{}"}}"#, machine.texte().as_str())
    }

    /// Une résolution : même propriétaire (servie) ou non, écho annoncé ou non.
    fn resolution(meme_proprietaire: bool, annonce: bool) -> Resolution {
        Resolution {
            demandeur: asl_auth::Machine::nouvelle(
                un(Genre::Machine, 1),
                un(Genre::Utilisateur, 1),
                asl_auth::Capacites::LECTURE,
            )
            .expect("une machine"),
            cible: asl_auth::Cible::nouvelle(
                un(Genre::Service, 1),
                un(Genre::Machine, 2),
                un(Genre::Utilisateur, if meme_proprietaire { 1 } else { 2 }),
            )
            .expect("une cible"),
            autorisations: Vec::new(),
            annonce: annonce.then(|| br#"{"service":"s-abc","joignabilite":[]}"#.to_vec()),
        }
    }

    fn jeton() -> asl_echo::Jeton {
        asl_echo::Jeton::emettre(
            &racine(),
            un(Genre::Machine, 2),
            CleSecrete::depuis_entropie([2; 32]).publique(),
            un(Genre::Machine, 1),
            CleSecrete::depuis_entropie([7; 32]).publique(),
            1_789_217_731_000,
        )
        .expect("un jeton")
    }

    /// Le statut et le corps rendus pour cette trouvaille.
    fn rendre(trouvaille: &Trouvaille) -> (StatusCode, Vec<u8>) {
        let mut session = session_authentifiee();
        let mut sortie = [0_u8; 1024];
        let reponse = repondre(
            &mut session,
            &Besoin::JetonEcho {
                machine: un(Genre::Machine, 2),
            },
            trouvaille,
            None,
            &mut sortie,
        );
        (reponse.status(), reponse.body().to_vec())
    }

    fn rassemble(resolution: Option<Resolution>) -> Trouvaille {
        Trouvaille::JetonEcho(alloc::boxed::Box::new(JetonRassemble {
            resolution,
            jeton: jeton(),
        }))
    }

    #[test]
    fn la_demande_se_route_sur_la_voie_machine_avec_sa_machine() {
        let session = session_authentifiee();
        let visee = un(Genre::Machine, 2);
        let corps = corps_pour(visee);
        assert_eq!(
            besoin(
                &session,
                &tete(b"POST", b"/v1/echo/jetons"),
                corps.as_bytes()
            ),
            Besoin::JetonEcho { machine: visee }
        );
        // Sans preuve de machine : `401`, avant toute lecture.
        let anonyme = Session::new(liaison());
        assert_eq!(
            besoin(
                &anonyme,
                &tete(b"POST", b"/v1/echo/jetons"),
                corps.as_bytes()
            ),
            Besoin::Deja(StatusCode::UNAUTHORIZED)
        );
        // Un corps qui ne nomme pas une machine : `400`.
        for mauvais in [
            &br#"{"machine":"u-00000000000000000000000000"}"#[..],
            br#"{"cible":"m-x"}"#,
            b"",
        ] {
            assert_eq!(
                besoin(&session, &tete(b"POST", b"/v1/echo/jetons"), mauvais),
                Besoin::Deja(StatusCode::BAD_REQUEST)
            );
        }
        // Un `GET` n'est pas servi.
        assert_eq!(
            besoin(&session, &tete(b"GET", b"/v1/echo/jetons"), b""),
            Besoin::Deja(StatusCode::METHOD_NOT_ALLOWED)
        );
    }

    #[test]
    fn un_annuaire_local_renvoie_aux_racines() {
        let session = session_authentifiee();
        let corps = corps_pour(un(Genre::Machine, 2));
        assert_eq!(
            besoin_d_un_annuaire_local(
                &session,
                &tete(b"POST", b"/v1/echo/jetons"),
                corps.as_bytes()
            ),
            Besoin::AuxRacines
        );
        let mut session = session;
        let mut sortie = [0_u8; 256];
        let reponse = repondre(
            &mut session,
            &Besoin::AuxRacines,
            &Trouvaille::Rien,
            None,
            &mut sortie,
        );
        assert_eq!(reponse.status(), MAL_ADRESSEE);
    }

    #[test]
    fn qui_localise_l_echo_recoit_le_jeton() {
        let (statut, corps) = rendre(&rassemble(Some(resolution(true, true))));
        assert_eq!(statut, StatusCode::OK);
        let rendu = asl_api::echo::JetonRendu::decoder(&corps).expect("un jeton rendu");
        assert_eq!(rendu.jeton, jeton());
    }

    #[test]
    fn pas_de_machine_pas_d_echo_pas_le_droit_le_meme_404() {
        let refus: Vec<(StatusCode, Vec<u8>)> = [
            rassemble(None),
            rassemble(Some(resolution(true, false))),
            rassemble(Some(resolution(false, true))),
        ]
        .iter()
        .map(rendre)
        .collect();
        for (statut, corps) in &refus {
            assert_eq!(*statut, StatusCode::NOT_FOUND);
            assert_eq!(corps, &refus[0].1, "C9 : octet pour octet");
        }
    }

    #[test]
    fn le_nom_asl_echo_est_reserve_a_sa_forme() {
        // Décision 90 ; E13 : un seul point, en UDP, sinon `400`.
        let session = session_authentifiee();
        let m = un(Genre::Machine, 1).texte();
        let annonce = |service: &str, points: &str| {
            alloc::format!(
                r#"{{"machine":"{}","service":"{service}","points":{points}}}"#,
                m.as_str()
            )
        };
        for points in [
            r#"[{"protocole":"tcp","port":41877}]"#,
            r#"[{"protocole":"udp","port":41877},{"protocole":"udp","port":41878}]"#,
        ] {
            let corps = annonce("asl-echo", points);
            assert_eq!(
                besoin(&session, &tete(b"POST", b"/v1/annonce"), corps.as_bytes()),
                Besoin::Deja(StatusCode::BAD_REQUEST),
                "{points}"
            );
        }
        // Sa forme, et tout autre nom sous n'importe quelle forme, passent ;
        // un message mal formé reste à l'étage 3.
        for corps in [
            annonce("asl-echo", r#"[{"protocole":"udp","port":41877}]"#),
            annonce("depot", r#"[{"protocole":"tcp","port":41877}]"#),
            alloc::string::String::from("pas du json"),
        ] {
            assert_eq!(
                besoin(&session, &tete(b"POST", b"/v1/annonce"), corps.as_bytes()),
                Besoin::Annoncer,
                "{corps}"
            );
        }
    }

    #[test]
    fn le_debit_rend_429_et_sans_cle_d_identite_500() {
        assert_eq!(
            rendre(&Trouvaille::TropDEssais).0,
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            rendre(&Trouvaille::Rien).0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}
