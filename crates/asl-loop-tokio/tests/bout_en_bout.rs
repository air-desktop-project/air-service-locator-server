//! **Un vrai client, une vraie socket, une vraie réponse.**
//!
//! # CE QUE CET ESSAI PROUVE, ET QU'AUCUN AUTRE NE PROUVE
//!
//! Toutes les pièces sont éprouvées séparément : `asl-session` à 100 %, le
//! certificat d'identité par `asl-cle`, et la pile QUIC chez son amont.
//! **Rien ne dit qu'elles s'emboîtent.** Un ALPN oublié, un flux de contrôle
//! jamais ouvert, une réponse écrite sur le mauvais flux : chacune de ces fautes
//! laisse tout compiler, tous les essais unitaires passer, et le serveur ne rien
//! répondre.
//!
//! Ici, la chaîne entière tourne :
//!
//!   1. [`asl_loop_tokio::configuration_d_annuaire`] monte le certificat
//!      d'identité d'une clé de banc, ALPN comprise ;
//!   2. [`asl_loop_tokio::servir_quic`] écoute sur une vraie socket UDP ;
//!   3. un client QUIC réel, qui n'attend QUE cette clé, monte la poignée de
//!      main et envoie une requête ;
//!   4. la réponse est celle qu'`asl-session` décide.
//!
//! # POURQUOI IPv4, DANS UN PRODUIT QUI EST « IPv6 D'ABORD »
//!
//! **C'est une limite du harnais, pas du serveur.** `ams_quic_client::Client`
//! se lie sur `127.0.0.1:0`, en dur. Notre écoute, elle, prend la socket qu'on
//! lui donne et ne connaît aucune famille d'adresses.
//!
//! # LE HARNAIS ENVOIE LE NOM `localhost`, ET PERSONNE NE LE LIT
//!
//! `ams_quic_client::Client` construit un `ServerName::try_from("localhost")`.
//! Depuis la fin de la transition (décision 58), l'annuaire ne présente que
//! son certificat d'identité, à qui que ce soit, et le client ne juge que sa
//! clé : le nom part, et ne décide rien.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ams_proto_h3::{FrameHeader, FrameKind, qpack};
use asl_api::corps::{CreationDeCompte, PlateformeAttestation};
use asl_id::{Genre, Identifiant};
use asl_loop_tokio::h3::{Attestations, ConfigAndroid, ConfigApple, Voie};
use asl_loop_tokio::{Annuaire, Comptes, servir_quic};
use asl_registre::{AliasRange, Provenance};
use asl_store::Entrepot;

/// L'identité de banc d'un annuaire : la clé qu'il présente à la poignée de
/// main, et ce qu'un client en attend (décisions 53, 58). **Une par essai**,
/// tirée de son nom.
fn banc(quoi: &str) -> (asl_loop_tokio::Confiance, &'static asl_cle::CleSecrete) {
    let mut graine = [0x5B_u8; 32];
    for (rang, octet) in quoi.bytes().enumerate() {
        let place = &mut graine[rang % 32];
        *place = place.rotate_left(3) ^ octet;
    }
    let identite: &'static asl_cle::CleSecrete =
        Box::leak(Box::new(asl_cle::CleSecrete::depuis_entropie(graine)));
    (
        asl_loop_tokio::Confiance::par_identite(&[identite.publique()]),
        identite,
    )
}

/// La configuration cliente qui attend cette identité — ce qu'un client
/// d'aujourd'hui monte, et rien d'autre.
fn client_tls(racine: &asl_loop_tokio::Confiance) -> Arc<rustls::ClientConfig> {
    asl_loop_tokio::confiance::configuration_cliente_de(racine).expect("une identité attendue")
}

/// Une autorité WebPKI et un certificat pour `localhost`, pour le faux
/// serveur de POUSSÉE seulement : `--push-roots` reste une autorité (la
/// périphérie, vers ntfy.sh), là où les annuaires n'en ont plus.
fn poussee(quoi: &str) -> (PathBuf, Vec<u8>, Vec<u8>, Vec<u8>) {
    let autorite = std::env::temp_dir().join(format!("asl-bout-{}-{quoi}", std::process::id()));
    std::fs::create_dir_all(&autorite).expect("un répertoire");
    let (racine, chaine, cle) = ams_quic_client::materiel(&autorite)
        .expect("une autorité de banc — `openssl` doit être présent");
    (autorite, racine, chaine, cle)
}

/// Un entrepôt neuf, dans un fichier à nous.
fn entrepot(quoi: &str) -> (Entrepot, PathBuf) {
    let chemin = std::env::temp_dir().join(format!("asl-bout-{}-{quoi}.redb", std::process::id()));
    let _ = std::fs::remove_file(&chemin);
    let racine = Identifiant::depuis_entropie(Genre::Annuaire, [0xEE; 16]);
    (
        Entrepot::ouvrir(&chemin, racine).expect("un entrepôt neuf"),
        chemin,
    )
}

/// Une machine de ce compte, avec cette clé déjà liée — enrôlée sans code,
/// comme le banc la veut.
fn machine_enrolee(
    base: &Entrepot,
    quelle: Identifiant,
    proprietaire: Identifiant,
    cle: [u8; 32],
    capacites: asl_registre::Capacites,
) {
    base.creer_machine(
        quelle,
        Provenance::Ici,
        proprietaire,
        nom_de_machine("grenier"),
        capacites,
    )
    .expect("la machine est écrite");
    let emission = asl_registre::Estampille {
        compteur: 0,
        racine: base.racine(),
    };
    base.lier_cle(quelle, cle, [0; 32], emission)
        .expect("la clé est liée");
}

/// Les deux capacités.
const TOUT: asl_registre::Capacites = asl_registre::Capacites {
    annonce: true,
    lecture: true,
};

/// Lance l'écoute sur une socket éphémère, et rend son adresse et de quoi
/// l'arrêter.
async fn lever(
    identite: &'static asl_cle::CleSecrete,
    entrepot: Entrepot,
) -> (
    SocketAddr,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<Comptes>,
) {
    // Le bail du produit : dix secondes de cadence, trente d'inactivité.
    lever_avec_bail(
        identite,
        entrepot,
        asl_proto::Bail::nouveau(10, 30).expect("un bail"),
    )
    .await
}

/// La même, en choisissant le bail qu'on accorde.
///
/// **C'EST CE QUI REND LE MAINTIEN ÉPROUVABLE EN QUELQUES SECONDES.** Avec le
/// bail du produit, voir une annonce expirer demanderait d'attendre trente
/// secondes par essai.
async fn lever_avec_bail(
    identite: &'static asl_cle::CleSecrete,
    entrepot: Entrepot,
    bail: asl_proto::Bail,
) -> (
    SocketAddr,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<Comptes>,
) {
    lever_complet(
        identite,
        entrepot,
        bail,
        asl_auth::Politique::AttestationFacultative,
        Attestations::AUCUNE,
        None,
        ClesDeLExploitant::default(),
    )
    .await
}

/// Ce que l'annuaire dit à son journal d'exploitation, pour les essais qui
/// veulent lire la cause d'un refus.
static JOURNAL: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

fn journaliser(ligne: &str) {
    JOURNAL
        .lock()
        .expect("le journal n'est pas empoisonné")
        .push(ligne.to_owned());
}

/// La plus générale : on choisit la posture, les configurations
/// d'attestation, et le délai de la règle des orphelins (`None` : jamais).
/// Les clés que l'exploitant pose, pour un harnais qui en a besoin.
///
/// **Un seul paramètre plutôt que trois** : elles vont ensemble, et la plupart
/// des essais n'en veulent aucune.
#[derive(Default)]
struct ClesDeLExploitant {
    /// `--operator-key`, pour la posture `invitation`.
    exploitant: Option<asl_cle::ClePublique>,
    /// `--peer-key`, celle de l'autre racine.
    pair: Option<asl_cle::ClePublique>,
    /// `--identity-key`, la nôtre.
    identite: Option<&'static asl_cle::CleSecrete>,
    /// Pas une clé, mais un réglage de la même famille — ce que l'exploitant
    /// ne pose pas et que l'essai pose : la lenteur de chaque lecture
    /// d'instantané, par la porte d'essai (décision 28).
    lenteur_d_instantane: Option<std::time::Duration>,
    /// Par la même porte : ce qui remplace chaque lecture d'instantané.
    panne_d_instantane: Option<asl_loop_tokio::PanneDInstantane>,
    /// Par la même porte : le retard de chaque verdict de sonde.
    lenteur_de_sonde: Option<std::time::Duration>,
    /// Où rendre à l'essai ce par quoi le tireur nomme ce qu'il faut fermer
    /// — l'essai tient alors le rôle du tireur.
    fermetures: Option<tokio::sync::oneshot::Sender<asl_loop_tokio::Fermetures>>,
    /// Côté annuaire local : où la boucle publie l'état de ses services.
    publies: Option<Arc<asl_loop_tokio::ServicesPublies>>,
    /// Côté racine : combien de temps croire un rapport d'annuaire local.
    expiration_federee_us: Option<u64>,
    /// Où rendre à l'essai l'entrepôt que la boucle sert — pour un
    /// fédérateur qui y range, ou pour vérifier ce qui n'y est pas écrit.
    entrepot_partage: Option<tokio::sync::oneshot::Sender<Arc<Entrepot>>>,
    /// Côté annuaire local : ce que les fédérateurs concluent de la paire
    /// (décision 70), que `GET /v1/version` rend.
    paire: Option<Arc<asl_loop_tokio::PaireJugee>>,
    /// Par la porte d'essai : où partent les sondes par l'écho.
    detour_d_echo: Option<SocketAddr>,
    /// Par la porte d'essai, côté racine : l'adresse IPv4 qu'elle croit
    /// observée chez tout membre (décision 107).
    ipv4_des_membres: Option<std::net::Ipv4Addr>,
}

#[allow(
    clippy::too_many_arguments,
    reason = "un harnais d'essai : chaque réglage est distinct, et les grouper \
              dans une structure ajouterait une indirection sans rien rendre \
              plus sûr"
)]
async fn lever_complet(
    identite: &'static asl_cle::CleSecrete,
    entrepot: Entrepot,
    bail: asl_proto::Bail,
    politique: asl_auth::Politique,
    attestations: Attestations<'static>,
    orphelins: Option<u64>,
    // Ce que l'exploitant pose dans `/etc/asl-server/` : la clé d'invitation,
    // celle du pair, la nôtre. `Default` pour un annuaire seul.
    cles: ClesDeLExploitant,
) -> (
    SocketAddr,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<Comptes>,
) {
    // **L'ANNUAIRE NE PRÉSENTE QUE SON CERTIFICAT D'IDENTITÉ** (décision 58).
    // C'est la clé du banc ; celle de la voie (`cles.identite`), quand un
    // essai en pose une, signe les preuves de racine — le binaire tient les
    // deux sous la même clé, l'essai les distingue sans que rien n'en dépende.
    let tls = Arc::new(
        asl_loop_tokio::configuration_d_annuaire(identite).expect("une configuration TLS"),
    );
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("une socket");
    let adresse = socket.local_addr().expect("une adresse");

    let (dire_stop, entendre_stop) = tokio::sync::oneshot::channel();
    let tache = tokio::spawn(async move {
        // Un défi FIXE dans l'essai : ce qui est éprouvé ici est le transport,
        // pas la qualité du tirage — celle-là l'est dans `asl-server::entropie`.
        let tirer = || Some(asl_cle::Defi::depuis_octets([0x5A; 32]));
        // **UN IDENTIFIANT DE SERVICE QUI VARIE**, même dans l'essai : deux
        // annonces de noms différents doivent donner deux services.
        let compteur = std::sync::atomic::AtomicU8::new(1);
        let nommer = || {
            let rang = compteur.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Some([rang; 16])
        };
        let entrepot = Arc::new(entrepot);
        // **COMME LE BINAIRE** : un annuaire qui publie aux racines est local,
        // et son entrepôt garde ce que le pair donne avant ses machines
        // (décision 69).
        if cles.publies.is_some() {
            entrepot.se_savoir_annuaire_local();
        }
        let mut application = Annuaire::new(
            &entrepot,
            &tirer,
            &nommer,
            politique,
            attestations,
            bail,
            Voie {
                journal: &journaliser,
                exploitant: cles.exploitant,
                pair: cles.pair,
                identite: cles.identite,
                ..Voie::AUCUNE
            },
        );
        if let Some(delai) = orphelins {
            application.effacer_les_orphelins_apres(delai);
        }
        if let Some(lenteur) = cles.lenteur_d_instantane {
            application.ralentir_les_instantanes_pour_un_essai(lenteur);
        }
        if let Some(panne) = cles.panne_d_instantane {
            application.faire_tomber_les_instantanes_pour_un_essai(panne);
        }
        if let Some(lenteur) = cles.lenteur_de_sonde {
            application.retarder_les_verdicts_pour_un_essai(lenteur);
        }
        if let Some(ou) = cles.detour_d_echo {
            application.detourner_l_echo_pour_un_essai(ou);
        }
        if let Some(habit) = cles.ipv4_des_membres {
            application.habiller_l_ipv4_des_membres_pour_un_essai(habit);
        }
        if let Some(rendre) = cles.fermetures {
            let _ = rendre.send(application.fermetures());
        }
        if let Some(publies) = cles.publies {
            application.publier_l_etat_dans(publies);
        }
        if let Some(paire) = cles.paire {
            application.dire_la_paire_depuis(paire);
        }
        if let Some(delai) = cles.expiration_federee_us {
            application.expirer_l_etat_federe_apres(delai);
        }
        if let Some(rendre) = cles.entrepot_partage {
            let _ = rendre.send(Arc::clone(&entrepot));
        }
        let arret = async {
            let _ = entendre_stop.await;
        };
        // Trente secondes d'inactivité : bien plus que ce que l'essai prend, et
        // assez pour qu'un délai ne vienne pas fermer la connexion en cours de
        // route sur une machine chargée.
        // **L'INACTIVITÉ DU TRANSPORT SUIT CELLE DU BAIL**, comme dans le
        // binaire : `protocole.md` §1.2 promet que la connexion EST le bail, et
        // un essai qui les laisserait diverger n'éprouverait pas le produit.
        let inactivite = u64::from(bail.inactivite_secondes()).saturating_mul(1_000_000);
        servir_quic(socket, tls, 16, inactivite, &mut application, arret)
            .await
            .expect("l'écoute rend ses comptes")
    });

    (adresse, dire_stop, tache)
}

/// Les champs de la réponse, décodés.
///
/// # POURQUOI DÉCODER, PLUTÔT QUE CHERCHER UNE CHAÎNE DANS LES OCTETS
///
/// La première version de cet essai cherchait `no-store` dans la charge du
/// flux, et échouait. **Le champ était pourtant là** : `cache-control: no-store`
/// est une entrée de la TABLE STATIQUE de QPACK (annexe A de RFC 9204), donc il
/// voyage sur un seul octet d'index et la chaîne n'apparaît jamais sur le fil.
///
/// Un essai qui cherche des octets ne distingue pas « le champ est absent » de
/// « le champ est encodé mieux que je ne croyais ». Celui-ci décode, et peut
/// donc affirmer sur le STATUT autant que sur les champs.
fn champs(reponse: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    // §4.1 de RFC 9114 : les en-têtes d'abord, le corps ensuite.
    let entete = FrameHeader::parse(reponse).expect("une trame HTTP/3");
    assert_eq!(
        entete.kind(),
        FrameKind::Headers,
        "la première trame doit être HEADERS"
    );
    let fin = usize::try_from(entete.total()).expect("tient");
    let mut section = reponse
        .get(entete.header_len()..fin)
        .expect("la section entière");

    // Le préfixe : nous n'annonçons aucune capacité de table dynamique, donc il
    // se lit avec zéro insertion.
    let prefixe = qpack::read_prefix(section, 0, 0).expect("un préfixe");
    section = section.get(prefixe.read..).unwrap_or_default();

    let mut sortie = Vec::new();
    let mut place = [0_u8; 4096];
    let mut libre = &mut place[..];
    while !section.is_empty() {
        let decode = qpack::read_field_line(section, libre).expect("une ligne de champ");
        libre = decode.rest;
        section = section.get(decode.read..).unwrap_or_default();
        let (nom, valeur) = match decode.line {
            qpack::FieldLine::Indexed { index, .. } => {
                qpack::entree_statique(index).expect("une entrée statique")
            }
            qpack::FieldLine::LiteralWithName { index, value, .. } => {
                let (nom, _) = qpack::entree_statique(index).expect("un nom statique");
                (nom, value)
            }
            qpack::FieldLine::Literal { name, value, .. } => (name, value),
            autre => panic!("une représentation qu'on n'attend pas : {autre:?}"),
        };
        sortie.push((nom.to_vec(), valeur.to_vec()));
    }
    sortie
}

/// La valeur de ce champ, si la réponse le porte.
fn champ<'a>(champs: &'a [(Vec<u8>, Vec<u8>)], nom: &[u8]) -> Option<&'a [u8]> {
    champs
        .iter()
        .find(|(cle, _)| cle == nom)
        .map(|(_, valeur)| valeur.as_slice())
}

#[tokio::test]
async fn une_requete_traverse_toute_la_pile_et_revient() {
    let (racine, identite) = banc("servie");
    let (base, fichier) = entrepot("servie");
    let (adresse, dire_stop, tache) = lever(identite, base).await;

    let mut client = ams_quic_client::Client::new(client_tls(&racine), adresse).await;
    // La poignée de main : on parle, on écoute, jusqu'à ce qu'elle aboutisse.
    for _ in 0..64_u32 {
        client.parler().await;
        if !client.ecouter().await {
            break;
        }
    }

    // `17` est l'index QPACK de `:method: GET` (annexe A de RFC 9204).
    //
    // `/v1/expositions` SE ROUTE et sert `GET`, et la réponse est `401` — et
    // non `404`, qui dirait que la cible n'existe pas, ni `501`, qui dirait
    // qu'elle existe et n'est pas écrite.
    //
    // **L'EXIGENCE EST EXAMINÉE AVANT L'IMPLÉMENTATION, ET C'EST L'ORDRE
    // JUSTE.** Un inconnu qui reçoit `501` apprend quels verbes cet annuaire ne
    // sait pas encore servir, donc lesquels il saura servir demain. Il n'a
    // aucun besoin de le savoir : il n'a pas prouvé de clé.
    ams_quic_client::envoyer_une_requete(&mut client, 0, 17, b"/v1/expositions", None, b"").await;
    // **ELLE NE REND QUE LE CORPS** : le harnais jette les en-têtes après les
    // avoir validés. Elle sert donc à ATTENDRE, et le flux brut se lit à côté.
    let corps = ams_quic_client::attendre_la_reponse(&mut client, 0).await;
    let brut = client.recu(0).to_vec();

    let champs = champs(&brut);
    assert_eq!(
        champ(&champs, b":status"),
        Some(&b"401"[..]),
        "la réponse n'est pas celle qu'`asl-session` décide : {champs:?}"
    );
    assert_eq!(
        champ(&champs, b"cache-control"),
        Some(&b"no-store"[..]),
        "la garde `no-store` n'a pas traversé QPACK"
    );
    assert_eq!(
        champ(&champs, b"x-content-type-options"),
        Some(&b"nosniff"[..]),
        "la garde `nosniff` n'a pas traversé QPACK"
    );
    assert_eq!(
        champ(&champs, b"content-type"),
        Some(&b"application/problem+json"[..]),
        "le type de média d'un refus est celui de RFC 9457"
    );

    // **LE CORPS EST ARRIVÉ ENTIER**, et sa longueur est celle qui a été
    // annoncée. C'est ce qui éprouve la réservation que le fuzz avait imposée à
    // `asl_session::composer` : une longueur tronquée ferait couper ici.
    let annoncee = champ(&champs, b"content-length").expect("une longueur annoncée");
    let annoncee: usize = core::str::from_utf8(annoncee)
        .expect("des chiffres")
        .parse()
        .expect("un nombre");
    assert_eq!(corps.len(), annoncee, "le corps ne fait pas sa longueur");
    assert!(
        corps.windows(3).any(|f| f == b"401"),
        "le corps d'un problème porte son propre code : {:?}",
        String::from_utf8_lossy(&corps)
    );

    // **L'EXTINCTION VA JUSQU'AU BOUT.** Si le second temps de §5.2 bloquait,
    // cette attente ne rendrait jamais et l'essai expirerait sans rien dire de
    // plus. Les comptes prouvent en outre que la connexion a bien été comptée
    // là où il faut : une acceptée, aucune refusée, aucune perdue.
    let _ = dire_stop.send(());
    let comptes = tache.await.expect("l'écoute s'éteint proprement");
    assert_eq!(comptes.acceptees, 1, "{comptes:?}");
    assert_eq!(comptes.refusees, 0, "{comptes:?}");
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn une_cible_inconnue_revient_en_404_et_non_en_501() {
    // **LES DEUX REFUS DOIVENT SE DISTINGUER SUR LE FIL**, et pas seulement dans
    // un essai unitaire : `404` dit « cette cible ne désigne rien », `501` dit
    // « elle désigne quelque chose que je ne sais pas encore servir ». Les
    // confondre ferait chercher une faute d'URL là où il n'y en a pas.
    let (racine, identite) = banc("inconnue");
    let (base, fichier) = entrepot("inconnue");
    let (adresse, dire_stop, tache) = lever(identite, base).await;

    let mut client = ams_quic_client::Client::new(client_tls(&racine), adresse).await;
    for _ in 0..64_u32 {
        client.parler().await;
        if !client.ecouter().await {
            break;
        }
    }

    ams_quic_client::envoyer_une_requete(&mut client, 0, 17, b"/v1/rien-de-tel", None, b"").await;
    let _ = ams_quic_client::attendre_la_reponse(&mut client, 0).await;
    let brut = client.recu(0).to_vec();

    let champs = champs(&brut);
    assert_eq!(
        champ(&champs, b":status"),
        Some(&b"404"[..]),
        "une cible inconnue n'a pas rendu 404 : {champs:?}"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn un_compte_ecrit_dans_l_entrepot_revient_par_son_alias() {
    // **C'EST LA CHAÎNE ENTIÈRE**, et c'est le premier essai où l'annuaire rend
    // une donnée qu'il a vraiment rangée : la cérémonie frappe un certificat,
    // l'entrepôt garde un compte, la boucle sert QUIC, la session dit ce qu'il
    // lui faut, l'étage 3 va le chercher, et le client reçoit l'identifiant.
    let (racine, identite) = banc("alias");
    let (base, fichier) = entrepot("alias");

    let qui = Identifiant::depuis_entropie(Genre::Utilisateur, [0x2A; 16]);
    base.creer_compte(
        qui,
        Provenance::Ici,
        Some(AliasRange::nouveau("thierry").expect("il tient")),
    )
    .expect("le compte est écrit");

    let (adresse, dire_stop, tache) = lever(identite, base).await;
    let mut client = ams_quic_client::Client::new(client_tls(&racine), adresse).await;
    for _ in 0..64_u32 {
        client.parler().await;
        if !client.ecouter().await {
            break;
        }
    }

    ams_quic_client::envoyer_une_requete(&mut client, 0, 17, b"/v1/alias/thierry", None, b"").await;
    let corps = ams_quic_client::attendre_la_reponse(&mut client, 0).await;
    let brut = client.recu(0).to_vec();

    let champs = champs(&brut);
    assert_eq!(
        champ(&champs, b":status"),
        Some(&b"200"[..]),
        "l'alias n'a pas été résolu : {champs:?}"
    );
    assert_eq!(
        champ(&champs, b"content-type"),
        Some(&b"application/json"[..])
    );

    let rendu = String::from_utf8_lossy(&corps);
    assert!(
        rendu.contains(qui.texte().as_str()),
        "l'identifiant n'est pas dans la réponse : {rendu}"
    );
    assert!(
        rendu.contains("thierry"),
        "l'alias n'est pas dans la réponse : {rendu}"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn un_alias_que_personne_ne_porte_revient_en_404() {
    let (racine, identite) = banc("sans-alias");
    let (base, fichier) = entrepot("sans-alias");
    let (adresse, dire_stop, tache) = lever(identite, base).await;

    let mut client = ams_quic_client::Client::new(client_tls(&racine), adresse).await;
    for _ in 0..64_u32 {
        client.parler().await;
        if !client.ecouter().await {
            break;
        }
    }

    ams_quic_client::envoyer_une_requete(&mut client, 0, 17, b"/v1/alias/personne", None, b"")
        .await;
    let _ = ams_quic_client::attendre_la_reponse(&mut client, 0).await;
    let brut = client.recu(0).to_vec();

    assert_eq!(champ(&champs(&brut), b":status"), Some(&b"404"[..]));

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn une_machine_s_authentifie_de_bout_en_bout() {
    // **LA CHAÎNE CRYPTOGRAPHIQUE ENTIÈRE**, sur une vraie socket : le client
    // tire un défi, le signe avec sa clé Ed25519 en le liant au certificat du
    // serveur, et la connexion devient authentifiée.
    let (racine, identite) = banc("authentifie");
    let (base, fichier) = entrepot("authentifie");

    // La machine et sa clé. L'annuaire ne connaît que la PUBLIQUE.
    let secrete = asl_cle::CleSecrete::depuis_entropie([0x33; 32]);
    let machine = Identifiant::depuis_entropie(Genre::Machine, [0x44; 16]);
    let proprietaire = Identifiant::depuis_entropie(Genre::Utilisateur, [0x55; 16]);
    machine_enrolee(
        &base,
        machine,
        proprietaire,
        secrete.publique().octets(),
        TOUT,
    );

    let (adresse, dire_stop, tache) = lever(identite, base).await;
    let mut client = ams_quic_client::Client::new(client_tls(&racine), adresse).await;
    for _ in 0..64_u32 {
        client.parler().await;
        if !client.ecouter().await {
            break;
        }
    }

    // ── SANS PREUVE, UNE LECTURE EST REFUSÉE ────────────────────────────────
    ams_quic_client::envoyer_une_requete(&mut client, 0, 17, b"/v1/ou?service=imap", None, b"")
        .await;
    let _ = ams_quic_client::attendre_la_reponse(&mut client, 0).await;
    assert_eq!(
        champ(&champs(client.recu(0)), b":status"),
        Some(&b"401"[..]),
        "une lecture sans preuve doit être refusée"
    );

    // ── LE DÉFI ─────────────────────────────────────────────────────────────
    ams_quic_client::envoyer_une_requete(&mut client, 4, 17, b"/v1/defi", None, b"").await;
    let octets = ams_quic_client::attendre_la_reponse(&mut client, 4).await;
    assert_eq!(
        octets.len(),
        asl_cle::DEFI_OCTETS,
        "un défi fait trente-deux octets : {octets:?}"
    );
    let mut brut = [0_u8; asl_cle::DEFI_OCTETS];
    brut.copy_from_slice(&octets);
    let defi = asl_cle::Defi::depuis_octets(brut);

    // ── LA PREUVE ───────────────────────────────────────────────────────────
    //
    // **LE CLIENT EXPORTE DE SA PROPRE POIGNÉE DE MAIN** (RFC 8446 §7.5), et le
    // serveur de la sienne. Les deux valeurs ne s'accordent que si c'est LA MÊME
    // poignée de main — ce qui est exactement ce que la liaison doit prouver.
    let liaison = liaison_du_client(&client);
    let signature = secrete
        .signer(machine, &defi, &liaison)
        .expect("la machine signe");
    let mut preuve = Vec::with_capacity(81);
    preuve.push(Genre::Machine.prefixe());
    preuve.extend_from_slice(machine.octets());
    preuve.extend_from_slice(signature.octets());

    ams_quic_client::envoyer_avec_media(
        &mut client,
        8,
        20, // `:method: POST`
        b"/v1/defi",
        None,
        &preuve,
        b"application/octet-stream",
    )
    .await;
    let _ = ams_quic_client::attendre_la_reponse(&mut client, 8).await;
    assert_eq!(
        champ(&champs(client.recu(8)), b":status"),
        Some(&b"204"[..]),
        "la preuve a été refusée"
    );

    // ── ET LA MÊME LECTURE N'EST PLUS REFUSÉE POUR DÉFAUT DE PREUVE ─────────
    ams_quic_client::envoyer_une_requete(&mut client, 12, 17, b"/v1/ou?service=imap", None, b"")
        .await;
    let _ = ams_quic_client::attendre_la_reponse(&mut client, 12).await;
    let apres = champs(client.recu(12));
    assert_ne!(
        champ(&apres, b":status"),
        Some(&b"401"[..]),
        "la connexion est authentifiée, le refus ne peut plus être celui-là : {apres:?}"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

/// Authentifie ce client comme cette machine, sur cette connexion.
async fn authentifier(
    client: &mut ams_quic_client::Client,
    machine: Identifiant,
    secrete: &asl_cle::CleSecrete,
    flux_defi: u64,
    flux_preuve: u64,
) {
    ams_quic_client::envoyer_une_requete(client, flux_defi, 17, b"/v1/defi", None, b"").await;
    let octets = ams_quic_client::attendre_la_reponse(client, flux_defi).await;
    let mut brut = [0_u8; asl_cle::DEFI_OCTETS];
    brut.copy_from_slice(&octets);
    let defi = asl_cle::Defi::depuis_octets(brut);

    let liaison = liaison_du_client(client);
    let signature = secrete
        .signer(machine, &defi, &liaison)
        .expect("elle signe");
    let mut preuve = Vec::with_capacity(81);
    preuve.push(Genre::Machine.prefixe());
    preuve.extend_from_slice(machine.octets());
    preuve.extend_from_slice(signature.octets());

    ams_quic_client::envoyer_avec_media(
        client,
        flux_preuve,
        20,
        b"/v1/defi",
        None,
        &preuve,
        b"application/octet-stream",
    )
    .await;
    let _ = ams_quic_client::attendre_la_reponse(client, flux_preuve).await;
    assert_eq!(
        champ(&champs(client.recu(flux_preuve)), b":status"),
        Some(&b"204"[..]),
        "l'authentification a échoué"
    );
}

#[tokio::test]
async fn une_autorisation_ouvre_le_service_d_un_autre_compte() {
    // **C'EST LE PRODUIT ENTIER, EN UN ESSAI.** A possède une machine qui sert
    // `imap`. B possède une machine qui cherche. Sans autorisation, B ne
    // trouve rien — et il ne peut même pas savoir que ça existe. Avec, il
    // trouve.
    let (racine, identite) = banc("autorise");
    let (base, fichier) = entrepot("autorise");

    let compte_a = Identifiant::depuis_entropie(Genre::Utilisateur, [0xA1; 16]);
    let compte_b = Identifiant::depuis_entropie(Genre::Utilisateur, [0xB2; 16]);
    let machine_a = Identifiant::depuis_entropie(Genre::Machine, [0xA1; 16]);
    let machine_b = Identifiant::depuis_entropie(Genre::Machine, [0xB2; 16]);
    let secrete_b = asl_cle::CleSecrete::depuis_entropie([0xB2; 32]);

    for (quelle, proprietaire, cle_publique) in [
        (machine_a, compte_a, [0_u8; 32]),
        (machine_b, compte_b, secrete_b.publique().octets()),
    ] {
        machine_enrolee(&base, quelle, proprietaire, cle_publique, TOUT);
    }
    base.declarer_service(
        Provenance::Ici,
        machine_a,
        asl_registre::NomRange::nouveau("imap").expect("il tient"),
    )
    .expect("le service est écrit");

    let cible = format!("/v1/ou/{}/imap", machine_a.texte());
    let (adresse, dire_stop, tache) = lever(identite, base).await;
    let mut client = ams_quic_client::Client::new(client_tls(&racine), adresse).await;
    for _ in 0..64_u32 {
        client.parler().await;
        if !client.ecouter().await {
            break;
        }
    }
    authentifier(&mut client, machine_b, &secrete_b, 0, 4).await;

    // ── SANS AUTORISATION : INTROUVABLE, ET NON « INTERDIT » ─────────────────
    ams_quic_client::envoyer_une_requete(&mut client, 8, 17, cible.as_bytes(), None, b"").await;
    let _ = ams_quic_client::attendre_la_reponse(&mut client, 8).await;
    assert_eq!(
        champ(&champs(client.recu(8)), b":status"),
        Some(&b"404"[..]),
        "un `403` dirait à B que ce service existe (C10)"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn avec_l_autorisation_le_meme_service_cesse_d_etre_introuvable() {
    let (racine, identite) = banc("ouvert");
    let (base, fichier) = entrepot("ouvert");

    let compte_a = Identifiant::depuis_entropie(Genre::Utilisateur, [0xA1; 16]);
    let compte_b = Identifiant::depuis_entropie(Genre::Utilisateur, [0xB2; 16]);
    let machine_a = Identifiant::depuis_entropie(Genre::Machine, [0xA1; 16]);
    let machine_b = Identifiant::depuis_entropie(Genre::Machine, [0xB2; 16]);
    let secrete_b = asl_cle::CleSecrete::depuis_entropie([0xB2; 32]);

    for (quelle, proprietaire, cle_publique) in [
        (machine_a, compte_a, [0_u8; 32]),
        (machine_b, compte_b, secrete_b.publique().octets()),
    ] {
        machine_enrolee(&base, quelle, proprietaire, cle_publique, TOUT);
    }
    base.declarer_service(
        Provenance::Ici,
        machine_a,
        asl_registre::NomRange::nouveau("imap").expect("il tient"),
    )
    .expect("le service est écrit");

    // **L'ARÊTE ENTRE LES DEUX COMPTES** : A autorise B, sur tout son compte.
    // Les deux comptes existent : l'autorisation d'hier est un droit au groupe
    // personnel de B, qui naît avec lui (décision 41).
    for compte in [compte_a, compte_b] {
        base.creer_compte(compte, Provenance::Ici, None)
            .expect("le compte est écrit");
    }
    base.accorder_autorisation(
        Identifiant::depuis_entropie(Genre::Autorisation, [0x01; 16]),
        Provenance::Ici,
        compte_a,
        compte_b,
        asl_registre::Portee::ToutLeCompte,
        asl_registre::NomRange::nouveau("essai").expect("court"),
    )
    .expect("l'autorisation est écrite");

    let cible = format!("/v1/ou/{}/imap", machine_a.texte());
    let (adresse, dire_stop, tache) = lever(identite, base).await;
    let mut client = ams_quic_client::Client::new(client_tls(&racine), adresse).await;
    for _ in 0..64_u32 {
        client.parler().await;
        if !client.ecouter().await {
            break;
        }
    }
    authentifier(&mut client, machine_b, &secrete_b, 0, 4).await;

    ams_quic_client::envoyer_une_requete(&mut client, 8, 17, cible.as_bytes(), None, b"").await;
    let _ = ams_quic_client::attendre_la_reponse(&mut client, 8).await;
    let apres = champs(client.recu(8));
    assert_eq!(
        champ(&apres, b":status"),
        Some(&b"404"[..]),
        "l'autorisation ouvre l'accès, et il n'y a pourtant rien à joindre : \
         aucun daemon ne tient de connexion pour ce service : {apres:?}"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn un_daemon_annonce_et_son_service_devient_trouvable() {
    // **LA RAISON D'ÊTRE DU PRODUIT, EN UN ESSAI.** Un daemon obtient du système
    // le port qu'il veut, l'annonce, et ses clients le retrouvent — sans qu'il
    // ait jamais eu besoin d'un numéro de port fixe.
    let (racine, identite) = banc("annonce");
    let (base, fichier) = entrepot("annonce");

    let compte = Identifiant::depuis_entropie(Genre::Utilisateur, [0xC1; 16]);
    let machine = Identifiant::depuis_entropie(Genre::Machine, [0xD1; 16]);
    let secrete = asl_cle::CleSecrete::depuis_entropie([0xD1; 32]);
    machine_enrolee(&base, machine, compte, secrete.publique().octets(), TOUT);

    let (adresse, dire_stop, tache) = lever(identite, base).await;
    let mut client = ams_quic_client::Client::new(client_tls(&racine), adresse).await;
    for _ in 0..64_u32 {
        client.parler().await;
        if !client.ecouter().await {
            break;
        }
    }
    authentifier(&mut client, machine, &secrete, 0, 4).await;

    // ── L'ANNONCE ───────────────────────────────────────────────────────────
    //
    // Le daemon dit sur quel port il écoute. Le port est celui que le système
    // lui a donné — ici 49152, un éphémère.
    let annonce = format!(
        r#"{{"machine":"{}","service":"depot-de-messages",\
"points":[{{"protocole":"tcp","port":49152}}],\
"adresses_locales":["192.168.1.20"]}}"#,
        machine.texte()
    )
    .replace('\\', "");

    ams_quic_client::envoyer_avec_media(
        &mut client,
        8,
        20,
        b"/v1/annonce",
        None,
        annonce.as_bytes(),
        b"application/json",
    )
    .await;
    let rendu = ams_quic_client::attendre_la_reponse(&mut client, 8).await;
    let apres = champs(client.recu(8));
    assert_eq!(
        champ(&apres, b":status"),
        Some(&b"200"[..]),
        "l'annonce a été refusée : {apres:?}"
    );

    let dit = String::from_utf8_lossy(&rendu);
    assert!(
        dit.contains("49152"),
        "la réponse doit porter le port annoncé : {dit}"
    );
    // **`en_cours` PLUTÔT QU'UN VERDICT** : l'annuaire n'a pas encore sondé, et
    // il le DIT au lieu de l'affirmer. C'est C6 dans la réponse.
    assert!(
        dit.contains("en_cours"),
        "l'annuaire ne doit rien affirmer qu'il n'a pas mesuré : {dit}"
    );

    // **LE VERDICT DE NAT EST CALCULÉ, ET IL EST JUSTE.** Le daemon annonce
    // `192.168.1.20` ; l'annuaire le voit venir de `127.0.0.1`. Les deux ne
    // concordent pas, donc il est derrière un NAT — et c'est le seul endroit du
    // produit où cette comparaison peut se faire, puisque le daemon ne sait pas
    // comment on le voit.
    assert!(
        dit.contains(r#""derriere_nat":"oui""#),
        "le verdict de NAT n'a pas été tiré de la comparaison : {dit}"
    );

    // **L'ADRESSE CONSTATÉE, ET NON CELLE QU'ON A ENTENDUE.**
    assert!(
        dit.contains("127.0.0.1"),
        "la réponse doit dire d'où l'annuaire a VU ce daemon : {dit}"
    );

    // Le service a reçu un identifiant : la première annonce d'un nom le crée.
    assert!(
        dit.contains(r#""service":"s-"#),
        "l'annonce doit avoir créé le service : {dit}"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn une_machine_sans_capacite_d_annonce_est_refusee() {
    // La capacité est une décision de l'utilisateur sur SA machine. Une machine
    // de lecture seule ne doit rien pouvoir écrire dans l'annuaire.
    let (racine, identite) = banc("sans-annonce");
    let (base, fichier) = entrepot("sans-annonce");

    let machine = Identifiant::depuis_entropie(Genre::Machine, [0xE1; 16]);
    let secrete = asl_cle::CleSecrete::depuis_entropie([0xE1; 32]);
    machine_enrolee(
        &base,
        machine,
        Identifiant::depuis_entropie(Genre::Utilisateur, [0xE1; 16]),
        secrete.publique().octets(),
        asl_registre::Capacites {
            annonce: false,
            lecture: true,
        },
    );

    let (adresse, dire_stop, tache) = lever(identite, base).await;
    let mut client = ams_quic_client::Client::new(client_tls(&racine), adresse).await;
    for _ in 0..64_u32 {
        client.parler().await;
        if !client.ecouter().await {
            break;
        }
    }
    authentifier(&mut client, machine, &secrete, 0, 4).await;

    let annonce = format!(
        r#"{{"machine":"{}","service":"imap","points":[{{"protocole":"tcp","port":993}}],"adresses_locales":[]}}"#,
        machine.texte()
    );
    ams_quic_client::envoyer_avec_media(
        &mut client,
        8,
        20,
        b"/v1/annonce",
        None,
        annonce.as_bytes(),
        b"application/json",
    )
    .await;
    let _ = ams_quic_client::attendre_la_reponse(&mut client, 8).await;
    assert_eq!(
        champ(&champs(client.recu(8)), b":status"),
        Some(&b"403"[..]),
        "une machine sans capacité `annonce` a pu annoncer"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn un_service_annonce_par_a_se_retrouve_chez_b_qui_y_a_droit() {
    // **LE PRODUIT ENTIER, D'UN BOUT À L'AUTRE.** Le daemon d'A annonce le port
    // que son système lui a donné. B, qu'A a autorisé, demande où est ce
    // service — et reçoit le port, sans qu'aucun numéro n'ait été fixé
    // d'avance ni convenu entre eux.
    let (racine, identite) = banc("trouve");
    let (base, fichier) = entrepot("trouve");

    let compte_a = Identifiant::depuis_entropie(Genre::Utilisateur, [0xA1; 16]);
    let compte_b = Identifiant::depuis_entropie(Genre::Utilisateur, [0xB2; 16]);
    let machine_a = Identifiant::depuis_entropie(Genre::Machine, [0xA1; 16]);
    let machine_b = Identifiant::depuis_entropie(Genre::Machine, [0xB2; 16]);
    let secrete_a = asl_cle::CleSecrete::depuis_entropie([0xA1; 32]);
    let secrete_b = asl_cle::CleSecrete::depuis_entropie([0xB2; 32]);

    for (quelle, proprietaire, secrete) in [
        (machine_a, compte_a, &secrete_a),
        (machine_b, compte_b, &secrete_b),
    ] {
        machine_enrolee(
            &base,
            quelle,
            proprietaire,
            secrete.publique().octets(),
            TOUT,
        );
    }
    for compte in [compte_a, compte_b] {
        base.creer_compte(compte, Provenance::Ici, None)
            .expect("le compte est écrit");
    }
    base.accorder_autorisation(
        Identifiant::depuis_entropie(Genre::Autorisation, [0x01; 16]),
        Provenance::Ici,
        compte_a,
        compte_b,
        asl_registre::Portee::ToutLeCompte,
        asl_registre::NomRange::nouveau("essai").expect("court"),
    )
    .expect("l'autorisation est écrite");

    let (adresse, dire_stop, tache) = lever(identite, base).await;

    // ── A ANNONCE, SUR SA CONNEXION ─────────────────────────────────────────
    let mut daemon = ams_quic_client::Client::new(client_tls(&racine), adresse).await;
    for _ in 0..64_u32 {
        daemon.parler().await;
        if !daemon.ecouter().await {
            break;
        }
    }
    authentifier(&mut daemon, machine_a, &secrete_a, 0, 4).await;

    let annonce = format!(
        r#"{{"machine":"{}","service":"depot","points":[{{"protocole":"tcp","port":49152}}],"adresses_locales":[]}}"#,
        machine_a.texte()
    );
    ams_quic_client::envoyer_avec_media(
        &mut daemon,
        8,
        20,
        b"/v1/annonce",
        None,
        annonce.as_bytes(),
        b"application/json",
    )
    .await;
    let _ = ams_quic_client::attendre_la_reponse(&mut daemon, 8).await;
    assert_eq!(
        champ(&champs(daemon.recu(8)), b":status"),
        Some(&b"200"[..]),
        "l'annonce a échoué"
    );

    // ── B CHERCHE, SUR LA SIENNE ────────────────────────────────────────────
    //
    // **UNE AUTRE CONNEXION** : c'est bien l'annuaire qui fait le lien, pas un
    // état de session partagé par hasard.
    let mut chercheur = ams_quic_client::Client::new(client_tls(&racine), adresse).await;
    for _ in 0..64_u32 {
        chercheur.parler().await;
        if !chercheur.ecouter().await {
            break;
        }
    }
    authentifier(&mut chercheur, machine_b, &secrete_b, 0, 4).await;

    let cible = format!("/v1/ou/{}/depot", machine_a.texte());
    ams_quic_client::envoyer_une_requete(&mut chercheur, 8, 17, cible.as_bytes(), None, b"").await;
    let corps = ams_quic_client::attendre_la_reponse(&mut chercheur, 8).await;
    let apres = champs(chercheur.recu(8));

    assert_eq!(
        champ(&apres, b":status"),
        Some(&b"200"[..]),
        "B n'a pas trouvé le service qu'A lui a ouvert : {apres:?}"
    );
    let dit = String::from_utf8_lossy(&corps);
    assert!(
        dit.contains("49152"),
        "B doit recevoir le PORT, c'est tout l'objet du produit : {dit}"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn la_sonde_mesure_la_joignabilite_et_le_verdict_bascule() {
    // **C'EST LA FONCTION LA PLUS UTILE DU PRODUIT** (`modele.md` §4.3) :
    // l'annuaire dit au propriétaire si son service est joignable, à la seconde
    // où il démarre — plutôt qu'il ne le découvre quand quelqu'un essaie.
    let (racine, identite) = banc("sonde");
    let (base, fichier) = entrepot("sonde");

    let compte = Identifiant::depuis_entropie(Genre::Utilisateur, [0xF1; 16]);
    let machine = Identifiant::depuis_entropie(Genre::Machine, [0xF1; 16]);
    let secrete = asl_cle::CleSecrete::depuis_entropie([0xF1; 32]);
    machine_enrolee(&base, machine, compte, secrete.publique().octets(), TOUT);

    // **UN VRAI SERVICE QUI ÉCOUTE**, sur la boucle locale — c'est-à-dire
    // exactement l'adresse d'où l'annuaire verra le daemon venir, donc le
    // candidat RÉFLEXIF qu'il a le droit de sonder.
    let service = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("un service d'essai");
    let port = service.local_addr().expect("une adresse").port();
    tokio::spawn(async move {
        // On accepte et l'on referme : la sonde ne dit rien, on ne lui répond
        // rien.
        while let Ok((flux, _)) = service.accept().await {
            drop(flux);
        }
    });

    let (adresse, dire_stop, tache) = lever(identite, base).await;
    let mut client = ams_quic_client::Client::new(client_tls(&racine), adresse).await;
    for _ in 0..64_u32 {
        client.parler().await;
        if !client.ecouter().await {
            break;
        }
    }
    authentifier(&mut client, machine, &secrete, 0, 4).await;

    let annonce = format!(
        r#"{{"machine":"{}","service":"depot","points":[{{"protocole":"tcp","port":{port}}}],"adresses_locales":[]}}"#,
        machine.texte()
    );
    ams_quic_client::envoyer_avec_media(
        &mut client,
        8,
        20,
        b"/v1/annonce",
        None,
        annonce.as_bytes(),
        b"application/json",
    )
    .await;
    let rendu = ams_quic_client::attendre_la_reponse(&mut client, 8).await;

    // **LA RÉPONSE N'ATTEND PAS LA MESURE.** Attendre le trois-temps ferait
    // patienter le daemon, et bloquerait une boucle qui n'a qu'une tâche.
    assert!(
        String::from_utf8_lossy(&rendu).contains("en_cours"),
        "l'annonce doit répondre avant d'avoir sondé : {}",
        String::from_utf8_lossy(&rendu)
    );

    // ── ET LE VERDICT BASCULE ───────────────────────────────────────────────
    //
    // On redemande jusqu'à ce que la sonde ait rapporté. Chaque requête fait un
    // tour de boucle, et c'est au tour que les verdicts sont recueillis.
    let cible = format!("/v1/ou/{}/depot", machine.texte());
    let mut vu = String::new();
    let mut flux = 12_u64;
    for _ in 0..40_u32 {
        ams_quic_client::envoyer_une_requete(&mut client, flux, 17, cible.as_bytes(), None, b"")
            .await;
        let corps = ams_quic_client::attendre_la_reponse(&mut client, flux).await;
        vu = String::from_utf8_lossy(&corps).into_owned();
        if vu.contains("joignable") {
            break;
        }
        flux = flux.saturating_add(4);
        tokio::time::sleep(core::time::Duration::from_millis(50)).await;
    }

    assert!(
        vu.contains("joignable"),
        "la sonde n'a jamais rapporté que le service était joignable : {vu}"
    );
    assert!(
        vu.contains(&port.to_string()),
        "et le port sondé doit être celui qu'on a annoncé : {vu}"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn un_port_ou_rien_n_ecoute_reste_injoignable() {
    // **C6 EN ACTION** : l'annuaire ne dit `joignable` que de ce qu'il a mesuré,
    // et dit `injoignable` de ce qu'il a mesuré aussi. C'est ce qui prévient un
    // administrateur derrière un NAT AVANT que quelqu'un n'essaie.
    let (racine, identite) = banc("injoignable");
    let (base, fichier) = entrepot("injoignable");

    let machine = Identifiant::depuis_entropie(Genre::Machine, [0xF2; 16]);
    let secrete = asl_cle::CleSecrete::depuis_entropie([0xF2; 32]);
    machine_enrolee(
        &base,
        machine,
        Identifiant::depuis_entropie(Genre::Utilisateur, [0xF2; 16]),
        secrete.publique().octets(),
        TOUT,
    );

    // Un port qu'on prend puis qu'on rend : plus personne n'écoute.
    let port = {
        let ecoute = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("une écoute");
        ecoute.local_addr().expect("une adresse").port()
    };

    let (adresse, dire_stop, tache) = lever(identite, base).await;
    let mut client = ams_quic_client::Client::new(client_tls(&racine), adresse).await;
    for _ in 0..64_u32 {
        client.parler().await;
        if !client.ecouter().await {
            break;
        }
    }
    authentifier(&mut client, machine, &secrete, 0, 4).await;

    let annonce = format!(
        r#"{{"machine":"{}","service":"depot","points":[{{"protocole":"tcp","port":{port}}}],"adresses_locales":[]}}"#,
        machine.texte()
    );
    ams_quic_client::envoyer_avec_media(
        &mut client,
        8,
        20,
        b"/v1/annonce",
        None,
        annonce.as_bytes(),
        b"application/json",
    )
    .await;
    let _ = ams_quic_client::attendre_la_reponse(&mut client, 8).await;

    let cible = format!("/v1/ou/{}/depot", machine.texte());
    let mut vu = String::new();
    let mut flux = 12_u64;
    for _ in 0..40_u32 {
        ams_quic_client::envoyer_une_requete(&mut client, flux, 17, cible.as_bytes(), None, b"")
            .await;
        let corps = ams_quic_client::attendre_la_reponse(&mut client, flux).await;
        vu = String::from_utf8_lossy(&corps).into_owned();
        if vu.contains("injoignable") {
            break;
        }
        flux = flux.saturating_add(4);
        tokio::time::sleep(core::time::Duration::from_millis(50)).await;
    }

    assert!(
        vu.contains("injoignable"),
        "la sonde devait rapporter que rien n'écoute : {vu}"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

/// Un nom de machine, pour les essais.
fn nom_de_machine(texte: &str) -> asl_registre::NomRange {
    asl_registre::NomRange::nouveau(texte).expect("un nom court se range")
}

/// Monte une connexion cliente et achève sa poignée de main.
async fn connecter(
    racine: &asl_loop_tokio::Confiance,
    adresse: SocketAddr,
) -> ams_quic_client::Client {
    let mut client = ams_quic_client::Client::new(client_tls(racine), adresse).await;
    for _ in 0..64_u32 {
        client.parler().await;
        if !client.ecouter().await {
            break;
        }
    }
    client
}

/// Tire le défi de cette connexion.
async fn tirer_le_defi(client: &mut ams_quic_client::Client, flux: u64) -> asl_cle::Defi {
    ams_quic_client::envoyer_une_requete(client, flux, 17, b"/v1/defi", None, b"").await;
    let octets = ams_quic_client::attendre_la_reponse(client, flux).await;
    let mut brut = [0_u8; asl_cle::DEFI_OCTETS];
    brut.copy_from_slice(&octets);
    asl_cle::Defi::depuis_octets(brut)
}

/// Poste ce corps d'octets bruts, et rend le statut et le corps de la réponse.
async fn poster(
    client: &mut ams_quic_client::Client,
    flux: u64,
    cible: &[u8],
    corps: &[u8],
    media: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    // `20` est l'index QPACK de `:method: POST`.
    ams_quic_client::envoyer_avec_media(client, flux, 20, cible, None, corps, media).await;
    let rendu = ams_quic_client::attendre_la_reponse(client, flux).await;
    let statut = champ(&champs(client.recu(flux)), b":status")
        .expect("un statut")
        .to_vec();
    (statut, rendu)
}

/// Envoie un `PATCH`, **dont la méthode ne tient dans aucun index**.
///
/// # POURQUOI CELUI-CI SE BÂTIT À LA MAIN
///
/// L'annexe A de RFC 9204 donne un index à `GET`, `POST`, `PUT` et `DELETE` —
/// et **aucun à `PATCH`**. `une_section` ne sait donc pas l'écrire, et il faut
/// une ligne de champ littérale (§4.5.6). Les pseudo-champs restent en tête,
/// comme §4.3 de RFC 9114 l'exige : un serveur qui recevrait `content-type`
/// avant `:method` doit clore le flux.
async fn patcher(
    client: &mut ams_quic_client::Client,
    flux: u64,
    cible: &[u8],
    corps: &[u8],
) -> Vec<u8> {
    let mut section = vec![0x00_u8, 0x00];
    for (nom, valeur) in [
        (&b":method"[..], &b"PATCH"[..]),
        (b":scheme", b"https"),
        (b":authority", b"exemple.test"),
        (b":path", cible),
        (b"content-type", b"application/json"),
    ] {
        ams_quic_client::poser_champ(nom, valeur, &mut section);
    }
    ams_quic_client::envoyer_la_section(client, flux, &section, corps).await;
    let _ = ams_quic_client::attendre_la_reponse(client, flux).await;
    champ(&champs(client.recu(flux)), b":status")
        .expect("un statut")
        .to_vec()
}

/// La valeur d'un champ JSON plat, sans analyseur.
///
/// Ces corps sont écrits par `asl-session`, à champs fixes et sans échappement :
/// une recherche de `"nom":"` suffit, et évite de tirer un analyseur JSON dans
/// un essai pour vérifier ce qu'un encodeur vient d'écrire.
fn valeur_json(corps: &[u8], nom: &str) -> String {
    let texte = String::from_utf8_lossy(corps).into_owned();
    let marque = alloc_format(nom);
    let debut = texte
        .find(&marque)
        .unwrap_or_else(|| panic!("`{nom}` absent de {texte}"))
        .saturating_add(marque.len());
    let reste = &texte[debut..];
    let fin = reste
        .find(['"', ',', '}'])
        .expect("une valeur se termine toujours");
    reste[..fin].to_owned()
}

/// `"<nom>":` suivi du guillemet ouvrant, s'il y en a un.
fn alloc_format(nom: &str) -> String {
    format!("\"{nom}\":\"")
}

/// La valeur d'un champ JSON numérique.
fn nombre_json(corps: &[u8], nom: &str) -> u64 {
    let texte = String::from_utf8_lossy(corps).into_owned();
    let marque = format!("\"{nom}\":");
    let debut = texte
        .find(&marque)
        .expect("le champ existe")
        .saturating_add(marque.len());
    let reste = &texte[debut..];
    let fin = reste.find([',', '}']).expect("une valeur se termine");
    reste[..fin].parse().expect("un nombre")
}

/// Crée un compte : une clé d'appareil, sa preuve de possession, et le tour.
///
/// Rend le compte, l'appareil, et la clé secrète de l'appareil.
async fn creer_un_compte(
    client: &mut ams_quic_client::Client,
    flux: u64,
    graine: u8,
) -> (Identifiant, Identifiant, asl_cle::CleSecreteAppareil) {
    // **UNE CLÉ D'APPAREIL, P-256** : c'est un téléphone, et sa clé vit dans la
    // Secure Enclave, qui ne fait que cette courbe.
    let secrete =
        asl_cle::CleSecreteAppareil::depuis_entropie([graine; 32]).expect("un scalaire valide");
    let defi = tirer_le_defi(client, flux).await;
    let liaison = liaison_du_client(client);
    let preuve = secrete.prouver_la_possession(&defi, &liaison);

    // **PLATE-FORME `Aucune`** : ce banc n'a pas d'attestation à présenter. Le
    // corps est plate-forme (1) ‖ clé (33) ‖ preuve (64), sans rien derrière.
    let objet = asl_api::corps::CreationDeCompte {
        plateforme: asl_api::corps::PlateformeAttestation::Aucune,
        cle: &secrete.publique().octets(),
        preuve: preuve.octets(),
        attestation: &[],
    };
    let mut tampon = [0_u8; 98];
    let n = objet.encoder(&mut tampon).expect("un corps bien formé");
    let corps = tampon[..n].to_vec();

    let (statut, rendu) = poster(
        client,
        flux.saturating_add(4),
        b"/v1/comptes",
        &corps,
        b"application/octet-stream",
    )
    .await;
    assert_eq!(statut, b"201", "{}", String::from_utf8_lossy(&rendu));

    let compte = Identifiant::analyser(&valeur_json(&rendu, "compte")).expect("un identifiant");
    let appareil = Identifiant::analyser(&valeur_json(&rendu, "appareil")).expect("un identifiant");
    assert_eq!(compte.genre(), Genre::Utilisateur);
    assert_eq!(appareil.genre(), Genre::Appareil);
    (compte, appareil, secrete)
}

/// La capture réelle du Fairphone 5 — `docs/attestation/captures/
/// keystore-fp5-2026-09-16/` : une case qui porte la feuille et le premier
/// intermédiaire, et la racine de Google.
///
/// **Pas la chaîne entière** : le harnais `ams-quic-client` scelle chaque
/// requête dans UN paquet, et les 3 421 octets de la chaîne n'y tiennent pas.
/// La feuille et l'intermédiaire de TEE font 1 193 octets, et suffisent à ce
/// que cet essai prouve — que la plate-forme `2` arrive bien à
/// `asl_keystore::verifier`, sous les réglages de l'exploitant, et que le
/// refus se journalise avec sa cause. La chaîne entière, elle, remonte à
/// Google dans les essais d'`asl-keystore`.
fn capture_android() -> (Vec<u8>, Vec<u8>) {
    let dossier = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/attestation/captures/keystore-fp5-2026-09-16");
    let certificats: Vec<Vec<u8>> = (0..4)
        .map(|i| std::fs::read(dossier.join(format!("cert{i}.der"))).expect("la capture"))
        .collect();
    let case =
        asl_keystore::case::assembler(&[&certificats[0], &certificats[1]]).expect("la case tient");
    (case, certificats[3].clone())
}

#[tokio::test]
async fn une_attestation_que_l_annuaire_ne_peut_pas_prouver_est_refusee() {
    // **CE QUE CET ESSAI PROUVE** : une attestation déclarée mais invalide ne
    // crée pas de compte, et le journal d'exploitation dit pourquoi. L'annuaire
    // est configuré pour Apple ET pour Android (la racine de Google, le paquet
    // et l'empreinte du Fairphone 5), donc il ESSAIE de vérifier — et échoue :
    // les octets d'Apple ne remontent pas à sa racine ; la chaîne du Fairphone
    // 5, amputée de ce que le harnais ne sait pas porter, ne remonte pas à
    // Google. L'invitation n'est pas servie. Les trois rendent `403` : la règle refuse,
    // ce n'est pas une panne (`500`). La possession, elle, est bien prouvée :
    // c'est l'attestation seule qui fait tomber la création.
    let (racine, identite) = banc("attest");
    let (base, fichier) = entrepot("attest");
    let bail = asl_proto::Bail::nouveau(10, 30).expect("un bail");
    let apple = Some(ConfigApple {
        identifiant_app: "ABCDE12345.ch.narro.essai",
        environnement: asl_apple::Environnement::Production,
    });
    let (case_reelle, google) = capture_android();
    let racines: &'static [Vec<u8>] = Box::leak(vec![google].into_boxed_slice());
    let signataires: &'static [[u8; 32]] = signataires_android();
    let android = Some(ConfigAndroid {
        racines,
        paquet: "org.airdesktop.servicelocator",
        signataires,
    });
    let (adresse, dire_stop, tache) = lever_complet(
        identite,
        base,
        bail,
        asl_auth::Politique::AttestationFacultative,
        Attestations { apple, android },
        None,
        ClesDeLExploitant::default(),
    )
    .await;
    let mut client = connecter(&racine, adresse).await;

    let cas: [(PlateformeAttestation, &[u8], &str); 3] = [
        // Des octets qui ne sont même pas une attestation : peu importe, la
        // chaîne ne remonte de toute façon pas à Apple.
        (
            PlateformeAttestation::Apple,
            &[0xA5, 0x01, 0x02, 0x03, 0x04],
            "attestation refusée : Apple, ",
        ),
        (
            PlateformeAttestation::Android,
            &case_reelle,
            "attestation refusée : Android, chaîne refusée",
        ),
        // **SERVIE DEPUIS 0.14.0, MAIS PAS SOUS CETTE POSTURE-CI** : une
        // racine en `optional` n'a pas de code à reconnaître
        // (`protocole.md` §2.2).
        (
            PlateformeAttestation::Invitation,
            b"4K9M2P7R1T",
            "invitation refusée : la posture de cette racine n'est pas",
        ),
    ];
    for (rang, (plateforme, attestation, cause)) in cas.into_iter().enumerate() {
        let flux_defi = (rang as u64).saturating_mul(8);
        let flux_post = flux_defi.saturating_add(4);
        let defi = tirer_le_defi(&mut client, flux_defi).await;
        let liaison = liaison_du_client(&client);
        let secrete =
            asl_cle::CleSecreteAppareil::depuis_entropie([0x5C; 32]).expect("un scalaire valide");
        let preuve = secrete.prouver_la_possession(&defi, &liaison);
        let objet = CreationDeCompte {
            plateforme,
            cle: &secrete.publique().octets(),
            preuve: preuve.octets(),
            attestation,
        };
        let mut tampon = [0_u8; asl_api::corps::COMPTE_CORPS_MAX];
        let n = objet.encoder(&mut tampon).expect("un corps bien formé");
        let (statut, _) = poster(
            &mut client,
            flux_post,
            b"/v1/comptes",
            &tampon[..n],
            b"application/octet-stream",
        )
        .await;
        assert_eq!(statut, b"403", "{plateforme:?} aurait dû être refusée");
        // **LE JOURNAL DIT LA CAUSE, SANS L'ATTESTATION.** C'est ce que
        // l'exploitant lit ; une chaîne de certificats n'y a pas sa place.
        let journal = JOURNAL.lock().expect("le journal n'est pas empoisonné");
        let ligne = journal
            .iter()
            .rev()
            .find(|ligne| {
                ligne.starts_with("attestation refusée") || ligne.starts_with("invitation refusée")
            })
            .cloned()
            .unwrap_or_default();
        assert!(ligne.starts_with(cause), "{plateforme:?} : « {ligne} »");
        assert!(ligne.len() < 200, "le journal ne porte pas l'attestation");
    }

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn le_produit_entier_se_monte_par_l_api_et_rien_d_autre() {
    // ── CE QUE CET ESSAI PROUVE, ET QU'AUCUN AUTRE NE PROUVAIT ──────────────
    //
    // Jusqu'ici, tous les essais de résolution ÉCRIVAIENT L'ENTREPÔT À LA MAIN :
    // comptes, machines, clés et autorisations étaient posés par le harnais,
    // parce qu'aucun verbe ne savait les créer. L'annuaire était donc éprouvé
    // sur un état que personne n'aurait pu produire en s'en servant.
    //
    // Ici, **rien n'est écrit à la main**. Tout passe par l'API :
    //
    //   A crée son compte, déclare une machine, l'enrôle avec le code reçu ;
    //   B fait de même ; A autorise B ; le daemon d'A annonce son port ;
    //   la machine de B demande où il est, et l'obtient.
    //
    // C'est l'énoncé du produit, du premier geste au dernier, sans qu'aucun
    // numéro de port n'ait été convenu ni aucune ligne posée sous la table.
    let (racine, identite) = banc("api");
    let (base, fichier) = entrepot("api");
    let (adresse, dire_stop, tache) = lever(identite, base).await;

    // ── A : COMPTE, MACHINE, ENRÔLEMENT ─────────────────────────────────────
    let mut alice = connecter(&racine, adresse).await;
    let (compte_a, _appareil_a, _cle_a) = creer_un_compte(&mut alice, 0, 0xA1).await;

    // La connexion est désormais celle de cet appareil : `POST /v1/comptes`
    // portait déjà sa preuve, et la refaire par `/v1/defi` serait la même
    // démonstration deux fois.
    let (statut, rendu) = poster(
        &mut alice,
        8,
        b"/v1/machines",
        br#"{"nom":"grenier","capacites":["annonce"]}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201", "{}", String::from_utf8_lossy(&rendu));
    let machine_a = Identifiant::analyser(&valeur_json(&rendu, "machine")).expect("une machine");
    let code_a = valeur_json(&rendu, "code");
    assert_eq!(code_a.len(), 11, "le code s'affiche groupé : {code_a}");
    assert!(nombre_json(&rendu, "expire_a") > 0, "le code expire");

    // **LA MACHINE PARLE SUR SA PROPRE CONNEXION**, et elle ne connaît que le
    // code — pas le compte, pas l'appareil, rien d'autre.
    let mut daemon = connecter(&racine, adresse).await;
    let secrete_a = asl_cle::CleSecrete::depuis_entropie([0xD1; 32]);
    let enrolee = enroler(&mut daemon, 0, &code_a, &secrete_a).await;
    assert_eq!(enrolee, machine_a, "le code désigne la machine d'A");

    // ── B : COMPTE ET MACHINE DE LECTURE ────────────────────────────────────
    let mut bob = connecter(&racine, adresse).await;
    let (compte_b, _appareil_b, _cle_b) = creer_un_compte(&mut bob, 0, 0xB1).await;
    let (statut, rendu) = poster(
        &mut bob,
        8,
        b"/v1/machines",
        br#"{"nom":"portable","capacites":["lecture"]}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201", "{}", String::from_utf8_lossy(&rendu));
    let machine_b = Identifiant::analyser(&valeur_json(&rendu, "machine")).expect("une machine");
    let code_b = valeur_json(&rendu, "code");

    let mut chercheur = connecter(&racine, adresse).await;
    let secrete_b = asl_cle::CleSecrete::depuis_entropie([0xD2; 32]);
    assert_eq!(
        enroler(&mut chercheur, 0, &code_b, &secrete_b).await,
        machine_b
    );

    // ── B CHERCHE AVANT D'ÊTRE AUTORISÉ, ET NE TROUVE RIEN ──────────────────
    authentifier(&mut chercheur, machine_b, &secrete_b, 12, 16).await;

    // ── LE DAEMON D'A ANNONCE ───────────────────────────────────────────────
    authentifier(&mut daemon, machine_a, &secrete_a, 12, 16).await;
    let annonce = format!(
        r#"{{"machine":"{}","service":"depot","points":[{{"protocole":"tcp","port":49152}}]}}"#,
        machine_a.texte()
    );
    let (statut, _) = poster(
        &mut daemon,
        20,
        b"/v1/annonce",
        annonce.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"200", "l'annonce est prise");

    let cible = format!("/v1/ou/{}/depot", machine_a.texte());
    ams_quic_client::envoyer_une_requete(&mut chercheur, 20, 17, cible.as_bytes(), None, b"").await;
    let _ = ams_quic_client::attendre_la_reponse(&mut chercheur, 20).await;
    assert_eq!(
        champ(&champs(chercheur.recu(20)), b":status"),
        Some(&b"404"[..]),
        "sans autorisation, B ne trouve rien — et n'apprend pas que ça existe"
    );

    // ── A AUTORISE B ────────────────────────────────────────────────────────
    let demande = format!(
        r#"{{"a":"{}","portee":"tout","etiquette":"banc d'essai"}}"#,
        compte_b.texte()
    );
    let (statut, rendu) = poster(
        &mut alice,
        12,
        b"/v1/autorisations",
        demande.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201", "{}", String::from_utf8_lossy(&rendu));
    let accordee =
        Identifiant::analyser(&valeur_json(&rendu, "autorisation")).expect("une autorisation");
    assert_eq!(accordee.genre(), Genre::Autorisation);

    // ── ET B TROUVE LE PORT ─────────────────────────────────────────────────
    ams_quic_client::envoyer_une_requete(&mut chercheur, 24, 17, cible.as_bytes(), None, b"").await;
    let rendu = ams_quic_client::attendre_la_reponse(&mut chercheur, 24).await;
    assert_eq!(
        champ(&champs(chercheur.recu(24)), b":status"),
        Some(&b"200"[..]),
        "l'autorisation ouvre le service"
    );
    let texte = String::from_utf8_lossy(&rendu);
    assert!(
        texte.contains("49152"),
        "B doit obtenir le port qu'A a annoncé : {texte}"
    );
    assert_ne!(compte_a, compte_b, "deux comptes distincts");

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

/// Présente un code et une clé neuve, et rend la machine que le code désignait.
async fn enroler(
    client: &mut ams_quic_client::Client,
    flux: u64,
    code: &str,
    secrete: &asl_cle::CleSecrete,
) -> Identifiant {
    let defi = tirer_le_defi(client, flux).await;
    let liaison = liaison_du_client(client);
    let preuve = secrete.prouver_la_possession(&defi, &liaison);

    // **DIX SYMBOLES, ET NON ONZE** : le corps porte la forme canonique, sans le
    // tiret d'affichage. C'est un champ de longueur fixe, comme la clé et la
    // signature qui le suivent.
    let sans_tiret: String = code.chars().filter(|c| *c != '-').collect();
    let mut corps = Vec::with_capacity(106);
    corps.extend_from_slice(sans_tiret.as_bytes());
    corps.extend_from_slice(&secrete.publique().octets());
    corps.extend_from_slice(preuve.octets());

    let (statut, rendu) = poster(
        client,
        flux.saturating_add(4),
        b"/v1/enrolement",
        &corps,
        b"application/octet-stream",
    )
    .await;
    assert_eq!(statut, b"200", "{}", String::from_utf8_lossy(&rendu));
    // **LA MACHINE ET SON PROPRIÉTAIRE** (`protocole.md` §2.0) : la machine ne
    // connaissait que le code, et repart en sachant pour qui elle agit.
    let proprietaire =
        Identifiant::analyser(&valeur_json(&rendu, "proprietaire")).expect("un propriétaire");
    assert_eq!(proprietaire.genre(), Genre::Utilisateur);
    Identifiant::analyser(&valeur_json(&rendu, "machine")).expect("une machine")
}

#[tokio::test]
async fn une_autorisation_donne_a_voir_les_machines_et_une_machine_sait_qui_elle_est() {
    // ── CE QUE CET ESSAI PROUVE ─────────────────────────────────────────────
    //
    // `modele.md` §2.5 : « tout mon compte » veut dire tout, les machines
    // comprises. Bob ne voit rien des machines d'Alice — une liste vide, pas un
    // refus — tant qu'elle ne lui a rien accordé ; avec « tout », il les voit
    // toutes, par son téléphone comme par sa machine de lecture. Et une machine
    // sait dire qui elle est et à qui elle appartient.
    let (racine, identite) = banc("machines-vues");
    let (base, fichier) = entrepot("machines-vues");
    let (adresse, dire_stop, tache) = lever(identite, base).await;

    // ── ALICE : DEUX MACHINES, DONT UNE QUI NE SERT RIEN ────────────────────
    let mut alice = connecter(&racine, adresse).await;
    let (compte_a, _, _) = creer_un_compte(&mut alice, 0, 0xA3).await;
    let mut machines_a = Vec::new();
    for (flux, corps) in [
        (8_u64, &br#"{"nom":"grenier","capacites":["annonce"]}"#[..]),
        (12, &br#"{"nom":"nas","capacites":[]}"#[..]),
    ] {
        let (statut, rendu) = poster(
            &mut alice,
            flux,
            b"/v1/machines",
            corps,
            b"application/json",
        )
        .await;
        assert_eq!(statut, b"201", "{}", String::from_utf8_lossy(&rendu));
        machines_a
            .push(Identifiant::analyser(&valeur_json(&rendu, "machine")).expect("une machine"));
    }

    // ── BOB : UN COMPTE, UNE MACHINE DE LECTURE ENRÔLÉE ─────────────────────
    let mut bob = connecter(&racine, adresse).await;
    let (compte_b, _, _) = creer_un_compte(&mut bob, 0, 0xB3).await;
    let (statut, rendu) = poster(
        &mut bob,
        8,
        b"/v1/machines",
        br#"{"nom":"portable","capacites":["lecture"]}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201", "{}", String::from_utf8_lossy(&rendu));
    let machine_b = Identifiant::analyser(&valeur_json(&rendu, "machine")).expect("une machine");
    let code_b = valeur_json(&rendu, "code");
    let mut chercheur = connecter(&racine, adresse).await;
    let secrete_b = asl_cle::CleSecrete::depuis_entropie([0xD3; 32]);
    assert_eq!(
        enroler(&mut chercheur, 0, &code_b, &secrete_b).await,
        machine_b
    );
    authentifier(&mut chercheur, machine_b, &secrete_b, 12, 16).await;

    // ── LA MACHINE SAIT QUI ELLE EST ────────────────────────────────────────
    ams_quic_client::envoyer_une_requete(&mut chercheur, 20, 17, b"/v1/moi", None, b"").await;
    let rendu = ams_quic_client::attendre_la_reponse(&mut chercheur, 20).await;
    assert_eq!(
        champ(&champs(chercheur.recu(20)), b":status"),
        Some(&b"200"[..])
    );
    assert_eq!(
        rendu,
        format!(
            r#"{{"machine":"{}","proprietaire":"{}"}}"#,
            machine_b.texte(),
            compte_b.texte()
        )
        .into_bytes()
    );
    // Et un appareil, lui, n'a pas ce verbe : il sait déjà qui il est.
    ams_quic_client::envoyer_une_requete(&mut bob, 12, 17, b"/v1/moi", None, b"").await;
    let _ = ams_quic_client::attendre_la_reponse(&mut bob, 12).await;
    assert_eq!(champ(&champs(bob.recu(12)), b":status"), Some(&b"401"[..]));

    // ── SANS ARÊTE : UNE LISTE VIDE, ET NON UN REFUS (C9) ───────────────────
    let cible = format!("/v1/utilisateurs/{}/machines", compte_a.texte());
    for (client, flux) in [(&mut bob, 16_u64), (&mut chercheur, 24)] {
        ams_quic_client::envoyer_une_requete(client, flux, 17, cible.as_bytes(), None, b"").await;
        let rendu = ams_quic_client::attendre_la_reponse(client, flux).await;
        assert_eq!(
            champ(&champs(client.recu(flux)), b":status"),
            Some(&b"200"[..])
        );
        assert_eq!(
            rendu, b"[]",
            "sans arête, Bob n'apprend rien du parc d'Alice"
        );
    }

    // ── ALICE ACCORDE « TOUT LE COMPTE » ────────────────────────────────────
    let demande = format!(
        r#"{{"a":"{}","portee":"tout","etiquette":"bob"}}"#,
        compte_b.texte()
    );
    let (statut, _) = poster(
        &mut alice,
        16,
        b"/v1/autorisations",
        demande.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201");

    // ── ET BOB VOIT LES DEUX MACHINES, SUR LES DEUX VOIES ───────────────────
    for (client, flux) in [(&mut bob, 20_u64), (&mut chercheur, 28)] {
        ams_quic_client::envoyer_une_requete(client, flux, 17, cible.as_bytes(), None, b"").await;
        let rendu = ams_quic_client::attendre_la_reponse(client, flux).await;
        assert_eq!(
            champ(&champs(client.recu(flux)), b":status"),
            Some(&b"200"[..])
        );
        let texte = String::from_utf8_lossy(&rendu).into_owned();
        for (machine, nom) in machines_a.iter().zip(["grenier", "nas"]) {
            assert!(
                texte.contains(&format!(
                    r#"{{"machine":"{}","nom":"{nom}"}}"#,
                    machine.texte()
                )),
                "{texte}"
            );
        }
        // **L'IDENTIFIANT ET LE NOM, ET RIEN D'AUTRE** : ni capacités, ni clé.
        assert!(
            !texte.contains("capacites") && !texte.contains("\"cle\""),
            "{texte}"
        );
    }

    // ── ALICE VOIT LES SIENNES, SANS ARÊTE ──────────────────────────────────
    ams_quic_client::envoyer_une_requete(&mut alice, 20, 17, cible.as_bytes(), None, b"").await;
    let rendu = ams_quic_client::attendre_la_reponse(&mut alice, 20).await;
    let texte = String::from_utf8_lossy(&rendu).into_owned();
    assert_eq!(texte.matches("\"machine\":").count(), 2, "{texte}");

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn une_machine_voit_les_appareils_de_son_compte_et_d_aucun_autre() {
    // ── CE QUE CET ESSAI PROUVE ─────────────────────────────────────────────
    //
    // `protocole.md` §3, `GET /v1/moi/appareils` : une machine enrôlée lit la
    // liste des appareils du compte qui la possède — OCTET POUR OCTET celle
    // que `GET /v1/appareils` rend à un appareil de ce compte : révoqués
    // marqués, description quand elle a été posée. Un compte étranger n'y
    // apparaît pas ; un appareil n'a pas ce verbe ; et une machine dont la clé
    // est révoquée n'a plus de propriétaire à qui poser la question.
    let (racine, identite) = banc("appareils-du-proprietaire");
    let (base, fichier) = entrepot("appareils-du-proprietaire");
    let (adresse, dire_stop, tache) = lever(identite, base).await;

    // ── ALICE : DEUX APPAREILS, DONT UN RÉVOQUÉ, ET UNE MACHINE ─────────────
    let mut alice = connecter(&racine, adresse).await;
    let (_compte_a, premier, _secrete_a) = creer_un_compte(&mut alice, 0, 0xA4).await;
    // Le premier se décrit : c'est ce que l'écran Compte montre, et ce que la
    // machine doit voir aussi. `21` est l'index QPACK de `:method: PUT`.
    let cible = format!("/v1/appareils/{}/description", premier.texte());
    ams_quic_client::envoyer_avec_media(
        &mut alice,
        8,
        21,
        cible.as_bytes(),
        None,
        br#"{"plateforme":"macos","modele":"MacBookPro15,2"}"#,
        b"application/json",
    )
    .await;
    let _ = ams_quic_client::attendre_la_reponse(&mut alice, 8).await;
    assert_eq!(champ(&champs(alice.recu(8)), b":status"), Some(&b"204"[..]));
    // Un second appareil entre — une clé nue, signée par le premier —, puis
    // il est révoqué : il doit RESTER dans la liste, marqué.
    let seconde = asl_cle::CleSecreteAppareil::depuis_entropie([0xA5; 32]).expect("un scalaire");
    let (statut, rendu) = poster(
        &mut alice,
        12,
        b"/v1/appareils",
        &seconde.publique().octets(),
        b"application/octet-stream",
    )
    .await;
    assert_eq!(statut, b"201", "{}", String::from_utf8_lossy(&rendu));
    let second = Identifiant::analyser(&valeur_json(&rendu, "appareil")).expect("un appareil");
    let cible = format!("/v1/appareils/{}", second.texte());
    // `16` est l'index QPACK de `:method: DELETE`.
    ams_quic_client::envoyer_une_requete(&mut alice, 16, 16, cible.as_bytes(), None, b"").await;
    let _ = ams_quic_client::attendre_la_reponse(&mut alice, 16).await;
    assert_eq!(
        champ(&champs(alice.recu(16)), b":status"),
        Some(&b"204"[..]),
        "le second appareil est révoqué"
    );
    let (statut, rendu) = poster(
        &mut alice,
        20,
        b"/v1/machines",
        br#"{"nom":"grenier","capacites":[]}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201", "{}", String::from_utf8_lossy(&rendu));
    let machine = Identifiant::analyser(&valeur_json(&rendu, "machine")).expect("une machine");
    let code = valeur_json(&rendu, "code");

    // ── BOB : UN COMPTE ÉTRANGER, QUI NE DOIT PAS APPARAÎTRE ────────────────
    let mut bob = connecter(&racine, adresse).await;
    let (_compte_b, etranger, _secrete_b) = creer_un_compte(&mut bob, 0, 0xB4).await;

    // ── LA MACHINE S'ENRÔLE, PROUVE SA CLÉ, ET LIT LES APPAREILS ────────────
    let mut daemon = connecter(&racine, adresse).await;
    let secrete = asl_cle::CleSecrete::depuis_entropie([0xD4; 32]);
    assert_eq!(enroler(&mut daemon, 0, &code, &secrete).await, machine);
    authentifier(&mut daemon, machine, &secrete, 8, 12).await;
    ams_quic_client::envoyer_une_requete(&mut daemon, 16, 17, b"/v1/moi/appareils", None, b"")
        .await;
    let vu_par_la_machine = ams_quic_client::attendre_la_reponse(&mut daemon, 16).await;
    assert_eq!(
        champ(&champs(daemon.recu(16)), b":status"),
        Some(&b"200"[..]),
        "{}",
        String::from_utf8_lossy(&vu_par_la_machine)
    );
    let texte = String::from_utf8_lossy(&vu_par_la_machine).into_owned();
    assert!(
        texte.contains(&format!(
            r#"{{"appareil":"{}","attestation":"aucune","revoque":false,"plateforme":"macos","modele":"MacBookPro15,2"}}"#,
            premier.texte()
        )),
        "le premier, décrit : {texte}"
    );
    assert!(
        texte.contains(&format!(
            r#"{{"appareil":"{}","attestation":"aucune","revoque":true}}"#,
            second.texte()
        )),
        "le second, révoqué et marqué : {texte}"
    );
    assert!(
        !texte.contains(etranger.texte().as_str()),
        "un appareil d'un autre compte n'y est pas : {texte}"
    );
    // Et chaque objet se relit avec le décodeur de `GET /v1/appareils` : c'est
    // LE MÊME objet, pas un cousin.
    let objets = texte
        .strip_prefix('[')
        .and_then(|reste| reste.strip_suffix(']'))
        .unwrap_or_else(|| panic!("une liste : {texte}"));
    let mut lus = 0_usize;
    for objet in objets.split("},{") {
        let entier = format!(
            "{}{}{}",
            if objet.starts_with('{') { "" } else { "{" },
            objet,
            if objet.ends_with('}') { "" } else { "}" }
        );
        let lu = asl_api::corps::AppareilRendu::decoder(entier.as_bytes())
            .unwrap_or_else(|faute| panic!("{entier} : {faute:?}"));
        assert!(lu.appareil == premier || lu.appareil == second);
        lus = lus.saturating_add(1);
    }
    assert_eq!(lus, 2, "{texte}");

    // ── OCTET POUR OCTET CE QUE L'APPAREIL LIT LUI-MÊME ─────────────────────
    ams_quic_client::envoyer_une_requete(&mut alice, 24, 17, b"/v1/appareils", None, b"").await;
    let vu_par_l_appareil = ams_quic_client::attendre_la_reponse(&mut alice, 24).await;
    assert_eq!(
        vu_par_la_machine, vu_par_l_appareil,
        "la voie machine rend la liste de l'écran Compte, sans une virgule de différence"
    );

    // ── UN APPAREIL N'A PAS CE VERBE ; UN INCONNU NON PLUS ──────────────────
    ams_quic_client::envoyer_une_requete(&mut bob, 12, 17, b"/v1/moi/appareils", None, b"").await;
    let _ = ams_quic_client::attendre_la_reponse(&mut bob, 12).await;
    assert_eq!(champ(&champs(bob.recu(12)), b":status"), Some(&b"401"[..]));
    let mut inconnu = connecter(&racine, adresse).await;
    ams_quic_client::envoyer_une_requete(&mut inconnu, 0, 17, b"/v1/moi/appareils", None, b"")
        .await;
    let _ = ams_quic_client::attendre_la_reponse(&mut inconnu, 0).await;
    assert_eq!(
        champ(&champs(inconnu.recu(0)), b":status"),
        Some(&b"401"[..])
    );

    // ── LA CLÉ RÉVOQUÉE : PLUS DE PROPRIÉTAIRE, DONC `401` ──────────────────
    //
    // La révocation ferme la connexion du daemon ; celle qu'il rouvrirait ne
    // peut plus prouver une clé que l'annuaire ne tient plus. Ici, la preuve
    // est rejouée avec l'ancienne clé, et c'est elle qui est refusée.
    let cible = format!("/v1/machines/{}/cle", machine.texte());
    ams_quic_client::envoyer_une_requete(&mut alice, 28, 16, cible.as_bytes(), None, b"").await;
    let _ = ams_quic_client::attendre_la_reponse(&mut alice, 28).await;
    assert_eq!(
        champ(&champs(alice.recu(28)), b":status"),
        Some(&b"204"[..]),
        "la clé est retirée"
    );
    for _ in 0..32_u32 {
        daemon.parler().await;
        if !daemon.ecouter().await {
            break;
        }
    }
    assert!(daemon.ferme().is_some(), "la révocation ferme la connexion");
    let mut revenant = connecter(&racine, adresse).await;
    let defi = tirer_le_defi(&mut revenant, 0).await;
    let liaison = liaison_du_client(&revenant);
    let signature = secrete
        .signer(machine, &defi, &liaison)
        .expect("elle signe");
    let mut preuve = Vec::with_capacity(81);
    preuve.push(Genre::Machine.prefixe());
    preuve.extend_from_slice(machine.octets());
    preuve.extend_from_slice(signature.octets());
    let (statut, _) = poster(
        &mut revenant,
        4,
        b"/v1/defi",
        &preuve,
        b"application/octet-stream",
    )
    .await;
    assert_ne!(statut, b"204", "une clé révoquée ne prouve plus rien");
    ams_quic_client::envoyer_une_requete(&mut revenant, 8, 17, b"/v1/moi/appareils", None, b"")
        .await;
    let _ = ams_quic_client::attendre_la_reponse(&mut revenant, 8).await;
    assert_eq!(
        champ(&champs(revenant.recu(8)), b":status"),
        Some(&b"401"[..]),
        "sans propriétaire, pas de liste"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn revoquer_la_cle_d_une_machine_ferme_sa_connexion_et_fait_tomber_son_bail() {
    // ── CE QUE CET ESSAI PROUVE ─────────────────────────────────────────────
    //
    // `protocole.md` §2.2 promet un EFFET IMMÉDIAT : « connexions fermées, baux
    // tombés ». Effacer la clé dans l'entrepôt ne suffirait pas — une connexion
    // déjà authentifiée porte son pair avec elle, c'est tout l'intérêt du
    // transport tenu, et elle continuerait de servir.
    //
    // Ici le daemon annonce, son propriétaire révoque la clé depuis une AUTRE
    // connexion, et l'annonce disparaît sans que le daemon ait rien fait.
    let (racine, identite) = banc("revoque");
    let (base, fichier) = entrepot("revoque");
    let (adresse, dire_stop, tache) = lever(identite, base).await;

    // A crée son compte, déclare une machine, et l'enrôle.
    let mut alice = connecter(&racine, adresse).await;
    let (_compte, _appareil, _secrete) = creer_un_compte(&mut alice, 0, 0xA1).await;
    let (statut, rendu) = poster(
        &mut alice,
        8,
        b"/v1/machines",
        br#"{"nom":"grenier","capacites":["annonce"]}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201", "{}", String::from_utf8_lossy(&rendu));
    let machine = Identifiant::analyser(&valeur_json(&rendu, "machine")).expect("une machine");
    let code = valeur_json(&rendu, "code");

    let mut daemon = connecter(&racine, adresse).await;
    let secrete = asl_cle::CleSecrete::depuis_entropie([0xD1; 32]);
    assert_eq!(enroler(&mut daemon, 0, &code, &secrete).await, machine);
    authentifier(&mut daemon, machine, &secrete, 12, 16).await;

    let annonce = format!(
        r#"{{"machine":"{}","service":"depot","points":[{{"protocole":"tcp","port":49152}}]}}"#,
        machine.texte()
    );
    let (statut, _) = poster(
        &mut daemon,
        20,
        b"/v1/annonce",
        annonce.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"200", "l'annonce est prise");

    // ── LA RÉVOCATION, DEPUIS L'AUTRE CONNEXION ─────────────────────────────
    let cible = format!("/v1/machines/{}/cle", machine.texte());
    // `16` est l'index QPACK de `:method: DELETE` (annexe A de RFC 9204).
    ams_quic_client::envoyer_une_requete(&mut alice, 12, 16, cible.as_bytes(), None, b"").await;
    let _ = ams_quic_client::attendre_la_reponse(&mut alice, 12).await;
    assert_eq!(
        champ(&champs(alice.recu(12)), b":status"),
        Some(&b"204"[..]),
        "la clé est retirée"
    );

    // ── ET LA CONNEXION DU DAEMON TOMBE ─────────────────────────────────────
    //
    // On laisse la boucle passer quelques tours : `au_tour` traduit le pair
    // révoqué en connexions à fermer, et la fermeture part au tour suivant.
    for _ in 0..32_u32 {
        daemon.parler().await;
        if !daemon.ecouter().await {
            break;
        }
    }
    // `ferme()` rend le code applicatif reçu dans le `CONNECTION_CLOSE`.
    assert!(
        daemon.ferme().is_some(),
        "la connexion du daemon aurait dû être fermée par la révocation"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn on_apprend_d_ou_l_on_est_vu_sans_rien_annoncer_ni_prouver() {
    // ── CE QUE CET ESSAI PROUVE ─────────────────────────────────────────────
    //
    // La réponse à une annonce porte le candidat réflexif — mais il faut avoir
    // annoncé pour l'obtenir. Une machine de lecture seule, ou un daemon qu'on
    // est en train d'installer, n'avaient donc aucun moyen de savoir sous quelle
    // adresse ils sortent : c'est précisément ce qu'on veut regarder en premier
    // quand personne n'arrive à joindre un port.
    //
    // **AUCUNE PREUVE N'EST PRÉSENTÉE ICI** : la connexion vient d'être ouverte,
    // et rien n'a été signé.
    let (racine, identite) = banc("vu");
    let (base, fichier) = entrepot("vu");
    let (adresse, dire_stop, tache) = lever(identite, base).await;

    let mut client = connecter(&racine, adresse).await;
    // `17` est l'index QPACK de `:method: GET`.
    ams_quic_client::envoyer_une_requete(&mut client, 0, 17, b"/v1/vu", None, b"").await;
    let rendu = ams_quic_client::attendre_la_reponse(&mut client, 0).await;
    assert_eq!(
        champ(&champs(client.recu(0)), b":status"),
        Some(&b"200"[..]),
        "elle n'exige rien"
    );

    // L'essai tourne sur la boucle locale : ce qu'on doit y lire est l'adresse
    // de bouclage, et le port éphémère que le noyau a donné au client.
    let texte = String::from_utf8_lossy(&rendu).into_owned();
    let vue = valeur_json(&rendu, "adresse");
    assert!(
        vue == "::1" || vue == "127.0.0.1",
        "l'annuaire doit nous voir sur la boucle locale, pas sur {vue}"
    );
    assert!(
        texte.contains(r#""famille":6"#) || texte.contains(r#""famille":4"#),
        "{texte}"
    );
    // **LE PORT N'EST PAS ZÉRO** : c'est celui de la socket, pas un champ oublié.
    // `valeur_json` ne sait lire que des chaînes ; celui-ci est un nombre, et
    // c'est bien ainsi qu'on veut le rendre.
    let port: u32 = texte
        .split(r#""port":"#)
        .nth(1)
        .and_then(|reste| reste.split(',').next())
        .and_then(|chiffres| chiffres.parse().ok())
        .unwrap_or_else(|| panic!("pas de port dans {texte}"));
    assert!(port > 0, "{texte}");

    // ── ET DEUX APPELS SUR LA MÊME CONNEXION DISENT LA MÊME CHOSE ───────────
    //
    // Ce n'est pas une évidence : le port source d'une connexion QUIC peut
    // changer si le client migre. Sur la même socket, il ne doit pas.
    ams_quic_client::envoyer_une_requete(&mut client, 4, 17, b"/v1/vu", None, b"").await;
    let encore = ams_quic_client::attendre_la_reponse(&mut client, 4).await;
    assert_eq!(encore, rendu, "la même connexion est vue du même endroit");

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn la_version_se_lit_sans_rien_prouver() {
    // ── CE QUE CET ESSAI PROUVE ─────────────────────────────────────────────
    //
    // Une connexion qui n'a présenté aucune clé lit la version de l'annuaire,
    // et c'est celle du workspace — la même que `asl-server --version`.
    let (racine, identite) = banc("version");
    let (base, fichier) = entrepot("version");
    let (adresse, dire_stop, tache) = lever(identite, base).await;

    let mut client = connecter(&racine, adresse).await;
    ams_quic_client::envoyer_une_requete(&mut client, 0, 17, b"/v1/version", None, b"").await;
    let rendu = ams_quic_client::attendre_la_reponse(&mut client, 0).await;
    assert_eq!(
        champ(&champs(client.recu(0)), b":status"),
        Some(&b"200"[..]),
        "{}",
        String::from_utf8_lossy(&rendu)
    );
    // **ET LA POSTURE**, celle de ce banc — `lever` monte l'annuaire en
    // `AttestationFacultative`. C'est ce qu'une application lira pour savoir
    // s'il lui faut demander un code d'invitation avant d'ouvrir un compte.
    assert_eq!(
        rendu,
        format!(
            r#"{{"version":"{}","posture":"optional"}}"#,
            env!("CARGO_PKG_VERSION")
        )
        .into_bytes()
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn une_racine_seule_dit_qu_elle_est_seule_a_une_machine_et_a_personne_d_autre() {
    // ── CE QUE CET ESSAI PROUVE ─────────────────────────────────────────────
    //
    // `GET /v1/replication` (`replication.md` §8) est sur la voie MACHINE : un
    // inconnu reçoit `401`, une machine enrôlée — quelle que soit sa capacité —
    // lit l'état. Sans `--peer`, la racine dit « seule », avec son compteur, et
    // ni `pair` ni `applique`.
    let (racine, identite) = banc("replication-seule");
    let (base, fichier) = entrepot("replication-seule");
    let proprietaire = Identifiant::depuis_entropie(Genre::Utilisateur, [0x01; 16]);
    let machine = Identifiant::depuis_entropie(Genre::Machine, [0x02; 16]);
    let secrete = asl_cle::CleSecrete::depuis_entropie([0x03; 32]);
    base.creer_compte(proprietaire, Provenance::Ici, None)
        .expect("le compte");
    machine_enrolee(
        &base,
        machine,
        proprietaire,
        secrete.publique().octets(),
        asl_registre::Capacites {
            annonce: false,
            lecture: false,
        },
    );
    let compteur = base.compteur().expect("lisible");
    // **`ecrit` est rendu même seule**, et il vaut ce que cette racine a écrit
    // elle-même — ici tout, puisqu'elle n'a rien reçu de personne.
    let ecrit = base.ecrit().expect("lisible");
    assert_eq!(ecrit, compteur, "seule, elle n'a reçu de personne");
    let (adresse, dire_stop, tache) = lever(identite, base).await;

    // Un inconnu : `401`.
    let mut inconnu = connecter(&racine, adresse).await;
    ams_quic_client::envoyer_une_requete(&mut inconnu, 0, 17, b"/v1/replication", None, b"").await;
    let _ = ams_quic_client::attendre_la_reponse(&mut inconnu, 0).await;
    assert_eq!(
        champ(&champs(inconnu.recu(0)), b":status"),
        Some(&b"401"[..])
    );

    // Une machine sans aucune capacité : elle lit.
    let mut client = connecter(&racine, adresse).await;
    authentifier(&mut client, machine, &secrete, 0, 4).await;
    ams_quic_client::envoyer_une_requete(&mut client, 8, 17, b"/v1/replication", None, b"").await;
    let rendu = ams_quic_client::attendre_la_reponse(&mut client, 8).await;
    assert_eq!(
        champ(&champs(client.recu(8)), b":status"),
        Some(&b"200"[..]),
        "{}",
        String::from_utf8_lossy(&rendu)
    );
    assert_eq!(
        rendu,
        format!(r#"{{"voie":"seule","compteur":{compteur},"ecrit":{ecrit}}}"#).into_bytes()
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn un_point_de_poussee_se_depose_pour_soi_et_pour_personne_d_autre() {
    // ── CE QUE CET ESSAI PROUVE ─────────────────────────────────────────────
    //
    // Le point vient du distributeur du téléphone qui le porte, et personne
    // d'autre ne l'a. Déposer pour l'appareil d'un AUTRE détournerait ses notifications
    // — c'est-à-dire celles d'un compte vers le téléphone de qui l'a volé.
    //
    // Le refus est un `404`, et non un `403` : dire « ce n'est pas vous » à qui
    // vise l'identifiant d'un autre confirmerait que cet identifiant existe.
    let (racine, identite) = banc("jeton-poussee");
    let (base, fichier) = entrepot("jeton-poussee");
    let (adresse, dire_stop, tache) = lever(identite, base).await;

    let mut alice = connecter(&racine, adresse).await;
    let (_compte, appareil, _secrete) = creer_un_compte(&mut alice, 0, 0xA1).await;

    let mut bob = connecter(&racine, adresse).await;
    let (_autre_compte, autre, _autre_secrete) = creer_un_compte(&mut bob, 0, 0xB1).await;

    // `21` est l'index QPACK de `:method: PUT`.
    let cible = format!("/v1/appareils/{}/poussee", appareil.texte());
    ams_quic_client::envoyer_avec_media(
        &mut alice,
        12,
        21,
        cible.as_bytes(),
        None,
        br#"{"plateforme":"unifiedpush","point":"https://ntfy.example.org/upAb3kZq9"}"#,
        b"application/json",
    )
    .await;
    let _ = ams_quic_client::attendre_la_reponse(&mut alice, 12).await;
    assert_eq!(
        champ(&champs(alice.recu(12)), b":status"),
        Some(&b"204"[..]),
        "un appareil dépose pour lui-même"
    );

    // ── ET POUR CELUI D'UN AUTRE, RIEN ──────────────────────────────────────
    let cible = format!("/v1/appareils/{}/poussee", autre.texte());
    ams_quic_client::envoyer_avec_media(
        &mut alice,
        16,
        21,
        cible.as_bytes(),
        None,
        br#"{"plateforme":"unifiedpush","point":"https://ntfy.example.org/vole"}"#,
        b"application/json",
    )
    .await;
    let _ = ams_quic_client::attendre_la_reponse(&mut alice, 16).await;
    assert_eq!(
        champ(&champs(alice.recu(16)), b":status"),
        Some(&b"404"[..]),
        "déposer pour l'appareil d'un autre ne dit pas qu'il existe"
    );

    // ── UN CORPS MAL FORMÉ EST UN `400`, ET NON UN `404` ────────────────────
    //
    // Là, la faute est bien celle de l'appelant, et la lui cacher ne protège
    // rien : il vise son propre appareil.
    let cible = format!("/v1/appareils/{}/poussee", appareil.texte());
    ams_quic_client::envoyer_avec_media(
        &mut alice,
        20,
        21,
        cible.as_bytes(),
        None,
        br#"{"plateforme":"apns","jeton":"c0ffee"}"#,
        b"application/json",
    )
    .await;
    let _ = ams_quic_client::attendre_la_reponse(&mut alice, 20).await;
    assert_eq!(
        champ(&champs(alice.recu(20)), b":status"),
        Some(&b"400"[..]),
        "apns n'est plus accepté : une requête mal formée"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn un_appareil_se_decrit_et_l_ecran_compte_le_montre() {
    // ── CE QUE CET ESSAI PROUVE ─────────────────────────────────────────────
    //
    // L'écran Compte montrait le Mac comme « Autre » : `GET /v1/appareils` ne
    // rendait ni système ni modèle, et c'est pourtant l'écran qu'on regarde pour
    // vérifier qu'aucun appareil de trop n'est entré. Ici, un appareil se
    // décrit, et la liste le rend — pour lui seul, et jamais un « nom ».
    let (racine, identite) = banc("description-appareil");
    let (base, fichier) = entrepot("description-appareil");
    let (adresse, dire_stop, tache) = lever(identite, base).await;

    let mut alice = connecter(&racine, adresse).await;
    let (_compte, appareil, _secrete) = creer_un_compte(&mut alice, 0, 0xA2).await;

    let mut bob = connecter(&racine, adresse).await;
    let (_autre_compte, autre, _autre_secrete) = creer_un_compte(&mut bob, 0, 0xB2).await;

    // ── AVANT : LA LISTE NE PORTE NI PLATE-FORME NI MODÈLE ───────────────────
    ams_quic_client::envoyer_une_requete(&mut alice, 12, 17, b"/v1/appareils", None, b"").await;
    let rendu = ams_quic_client::attendre_la_reponse(&mut alice, 12).await;
    assert_eq!(
        champ(&champs(alice.recu(12)), b":status"),
        Some(&b"200"[..])
    );
    let texte = String::from_utf8_lossy(&rendu).into_owned();
    assert!(texte.contains(appareil.texte().as_str()), "{texte}");
    assert!(
        !texte.contains("plateforme") && !texte.contains("modele"),
        "absents tant qu'ils n'ont pas été posés : {texte}"
    );

    // ── L'APPAREIL SE DÉCRIT ─────────────────────────────────────────────────
    // `21` est l'index QPACK de `:method: PUT`.
    let cible = format!("/v1/appareils/{}/description", appareil.texte());
    ams_quic_client::envoyer_avec_media(
        &mut alice,
        16,
        21,
        cible.as_bytes(),
        None,
        br#"{"plateforme":"macos","modele":"MacBook Pro (2019)"}"#,
        b"application/json",
    )
    .await;
    let _ = ams_quic_client::attendre_la_reponse(&mut alice, 16).await;
    assert_eq!(
        champ(&champs(alice.recu(16)), b":status"),
        Some(&b"204"[..]),
        "un appareil se décrit lui-même"
    );

    // ── APRÈS : L'ÉCRAN COMPTE MONTRE « MacBook Pro », ET NON « Autre » ─────
    ams_quic_client::envoyer_une_requete(&mut alice, 20, 17, b"/v1/appareils", None, b"").await;
    let rendu = ams_quic_client::attendre_la_reponse(&mut alice, 20).await;
    let texte = String::from_utf8_lossy(&rendu).into_owned();
    assert!(
        texte.contains(r#""plateforme":"macos","modele":"MacBook Pro (2019)""#),
        "{texte}"
    );
    // Un seul appareil sur ce compte : la liste est cet objet entre crochets, et
    // il se relit avec le décodeur des liaisons.
    let seul = texte
        .strip_prefix('[')
        .and_then(|reste| reste.strip_suffix(']'))
        .unwrap_or_else(|| panic!("une liste : {texte}"));
    let lu = asl_api::corps::AppareilRendu::decoder(seul.as_bytes()).expect("il se relit");
    assert_eq!(lu.appareil, appareil);
    assert_eq!(
        lu.description,
        Some(asl_api::corps::DescriptionAppareil {
            systeme: asl_api::corps::Systeme::Macos,
            modele: "MacBook Pro (2019)",
        })
    );

    // ── ET BOB NE VOIT PAS LA DESCRIPTION D'ALICE : CE N'EST PAS SON COMPTE ─
    ams_quic_client::envoyer_une_requete(&mut bob, 12, 17, b"/v1/appareils", None, b"").await;
    let rendu = ams_quic_client::attendre_la_reponse(&mut bob, 12).await;
    let texte = String::from_utf8_lossy(&rendu).into_owned();
    assert!(texte.contains(autre.texte().as_str()), "{texte}");
    assert!(!texte.contains("MacBook"), "{texte}");

    // ── DÉCRIRE L'APPAREIL D'UN AUTRE : LE `404` DE CE QUI N'EXISTE PAS ─────
    let cible = format!("/v1/appareils/{}/description", autre.texte());
    ams_quic_client::envoyer_avec_media(
        &mut alice,
        24,
        21,
        cible.as_bytes(),
        None,
        br#"{"plateforme":"ios","modele":"iPhone 17"}"#,
        b"application/json",
    )
    .await;
    let _ = ams_quic_client::attendre_la_reponse(&mut alice, 24).await;
    assert_eq!(
        champ(&champs(alice.recu(24)), b":status"),
        Some(&b"404"[..]),
        "décrire l'appareil d'un autre ne dit pas qu'il existe"
    );

    // ── UN « NOM » N'EST PAS UN CHAMP, ET C'EST `400` ────────────────────────
    //
    // « iPhone de Thierry » est ce que C13 refuse. Le verbe ne connaît pas ce
    // champ, et le dit à l'appelant : c'est lui qui vise son propre appareil.
    let cible = format!("/v1/appareils/{}/description", appareil.texte());
    ams_quic_client::envoyer_avec_media(
        &mut alice,
        28,
        21,
        cible.as_bytes(),
        None,
        br#"{"plateforme":"ios","nom":"iPhone de Thierry"}"#,
        b"application/json",
    )
    .await;
    let _ = ams_quic_client::attendre_la_reponse(&mut alice, 28).await;
    assert_eq!(
        champ(&champs(alice.recu(28)), b":status"),
        Some(&b"400"[..]),
        "un nom n'est pas une description"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn retirer_la_capacite_d_annonce_ferme_la_connexion_du_daemon() {
    // ── CE QUE CET ESSAI PROUVE ─────────────────────────────────────────────
    //
    // Décocher « annonce » dans l'application doit RETIRER quelque chose. Écrire
    // la nouvelle capacité dans l'entrepôt ne suffirait pas : la connexion déjà
    // authentifiée porte son pair avec elle, son bail vit tant qu'elle vit, et
    // l'annuaire continuerait de publier les adresses d'une machine à qui l'on
    // vient d'interdire d'annoncer.
    //
    // **Un changement de NOM, lui, ne ferme rien**, et l'essai le montre dans le
    // même souffle : le daemon survit au premier `PATCH` et tombe au second.
    let (racine, identite) = banc("patch-machine");
    let (base, fichier) = entrepot("patch-machine");
    let (adresse, dire_stop, tache) = lever(identite, base).await;

    let mut alice = connecter(&racine, adresse).await;
    let (_compte, _appareil, _secrete) = creer_un_compte(&mut alice, 0, 0xA1).await;
    let (statut, rendu) = poster(
        &mut alice,
        8,
        b"/v1/machines",
        br#"{"nom":"grenier","capacites":["annonce"]}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201", "{}", String::from_utf8_lossy(&rendu));
    let machine = Identifiant::analyser(&valeur_json(&rendu, "machine")).expect("une machine");
    let code = valeur_json(&rendu, "code");

    let mut daemon = connecter(&racine, adresse).await;
    let secrete = asl_cle::CleSecrete::depuis_entropie([0xD2; 32]);
    assert_eq!(enroler(&mut daemon, 0, &code, &secrete).await, machine);
    authentifier(&mut daemon, machine, &secrete, 12, 16).await;

    let annonce = format!(
        r#"{{"machine":"{}","service":"depot","points":[{{"protocole":"tcp","port":49152}}]}}"#,
        machine.texte()
    );
    let (statut, _) = poster(
        &mut daemon,
        20,
        b"/v1/annonce",
        annonce.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"200", "l'annonce est prise");

    // ── LE NOM CHANGE, ET RIEN NE TOMBE ─────────────────────────────────────
    let cible = format!("/v1/machines/{}", machine.texte());
    assert_eq!(
        patcher(&mut alice, 16, cible.as_bytes(), br#"{"nom":"cave"}"#).await,
        b"204",
        "le nom se change"
    );
    for _ in 0..16_u32 {
        daemon.parler().await;
        if !daemon.ecouter().await {
            break;
        }
    }
    assert!(
        daemon.ferme().is_none(),
        "renommer ne retire aucun droit, et ne doit rien fermer"
    );

    // ── LA CAPACITÉ PART, ET LA CONNEXION AVEC ──────────────────────────────
    assert_eq!(
        patcher(&mut alice, 20, cible.as_bytes(), br#"{"capacites":[]}"#).await,
        b"204",
        "les capacités se retirent"
    );
    for _ in 0..32_u32 {
        daemon.parler().await;
        if !daemon.ecouter().await {
            break;
        }
    }
    assert!(
        daemon.ferme().is_some(),
        "la connexion du daemon aurait dû être fermée par le retrait de l'annonce"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn l_alias_se_pose_se_cherche_et_se_retire() {
    // **C'EST LA SEULE DONNÉE PERSONNELLE DU PRODUIT** (C13), et jusqu'ici aucun
    // verbe ne savait la poser : `GET /v1/alias/{alias}` interrogeait un champ
    // que rien ne remplissait.
    let (racine, identite) = banc("alias-api");
    let (base, fichier) = entrepot("alias-api");
    let (adresse, dire_stop, tache) = lever(identite, base).await;

    let mut alice = connecter(&racine, adresse).await;
    let (compte, _appareil, _secrete) = creer_un_compte(&mut alice, 0, 0xA1).await;

    // Avant : personne ne répond à cet alias.
    ams_quic_client::envoyer_une_requete(&mut alice, 8, 17, b"/v1/alias/thierry", None, b"").await;
    let _ = ams_quic_client::attendre_la_reponse(&mut alice, 8).await;
    assert_eq!(champ(&champs(alice.recu(8)), b":status"), Some(&b"404"[..]));

    // On le pose. `21` est l'index QPACK de `:method: PUT`.
    ams_quic_client::envoyer_avec_media(
        &mut alice,
        12,
        21,
        b"/v1/alias",
        None,
        br#"{"alias":"thierry"}"#,
        b"application/json",
    )
    .await;
    let _ = ams_quic_client::attendre_la_reponse(&mut alice, 12).await;
    assert_eq!(
        champ(&champs(alice.recu(12)), b":status"),
        Some(&b"204"[..]),
        "l'alias est posé"
    );

    // **ET IL EST PUBLIC** : la recherche n'exige rien, et ne rend QUE
    // l'identifiant.
    ams_quic_client::envoyer_une_requete(&mut alice, 16, 17, b"/v1/alias/thierry", None, b"").await;
    let rendu = ams_quic_client::attendre_la_reponse(&mut alice, 16).await;
    assert_eq!(
        champ(&champs(alice.recu(16)), b":status"),
        Some(&b"200"[..])
    );
    let texte = String::from_utf8_lossy(&rendu).into_owned();
    assert!(texte.contains(compte.texte().as_str()), "{texte}");
    assert!(
        !texte.contains("machine") && !texte.contains("service"),
        "l'alias ne rend qu'un identifiant : {texte}"
    );

    // Un autre compte ne peut pas le prendre.
    let mut bob = connecter(&racine, adresse).await;
    let (_, _, _) = creer_un_compte(&mut bob, 0, 0xB1).await;
    ams_quic_client::envoyer_avec_media(
        &mut bob,
        12,
        21,
        b"/v1/alias",
        None,
        br#"{"alias":"thierry"}"#,
        b"application/json",
    )
    .await;
    let _ = ams_quic_client::attendre_la_reponse(&mut bob, 12).await;
    assert_eq!(
        champ(&champs(bob.recu(12)), b":status"),
        Some(&b"409"[..]),
        "un alias pris est un CONFLIT, et non un refus de droit"
    );

    // A le retire, et il redevient introuvable.
    ams_quic_client::envoyer_une_requete(&mut alice, 20, 16, b"/v1/alias", None, b"").await;
    let _ = ams_quic_client::attendre_la_reponse(&mut alice, 20).await;
    assert_eq!(
        champ(&champs(alice.recu(20)), b":status"),
        Some(&b"204"[..])
    );

    ams_quic_client::envoyer_une_requete(&mut alice, 24, 17, b"/v1/alias/thierry", None, b"").await;
    let _ = ams_quic_client::attendre_la_reponse(&mut alice, 24).await;
    assert_eq!(
        champ(&champs(alice.recu(24)), b":status"),
        Some(&b"404"[..]),
        "l'index part avec l'alias"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

/// La liaison de canal, vue du client.
///
/// # ELLE S'EXPORTE, ELLE NE SE CALCULE PLUS
///
/// Elle était l'empreinte du certificat que le client avait vérifié — la même
/// pour toutes ses connexions à ce serveur. Elle est désormais dérivée du secret
/// maître de CETTE poignée de main, et le serveur dérive la sienne pareillement.
///
/// **C'est ce que l'essai éprouve sans le dire** : chaque authentification qui
/// réussit dans ce fichier prouve que les deux camps sont tombés sur les mêmes
/// octets, sans jamais se les être transmis.
fn liaison_du_client(client: &ams_quic_client::Client) -> asl_cle::LiaisonDeCanal {
    asl_cle::LiaisonDeCanal::depuis_octets(
        client
            .export(asl_cle::ETIQUETTE_LIAISON, None)
            .expect("la poignée de main est terminée"),
    )
}

// ── UN `ClientHello` QUI NE TIENT PAS DANS UN DATAGRAMME ────────────────────

/// Monte une configuration cliente dont le `ClientHello` dépasse 1200 octets.
///
/// **L'ALPN SERT DE LEST**, et n'importe quoi d'autre ferait l'affaire : ce
/// qu'on veut est un `ClientHello` que §14.1 oblige à répartir sur DEUX paquets
/// `Initial`. Dans la vraie vie, c'est un échange de clés post-quantique qui le
/// produit — les navigateurs en proposent un par défaut depuis 2024, et leur
/// `ClientHello` fait environ 1600 octets.
fn config_cliente_bavarde(
    racine: &asl_loop_tokio::Confiance,
) -> std::sync::Arc<rustls::ClientConfig> {
    let mut config = (*client_tls(racine)).clone();

    // `h3` d'abord — c'est celui que l'annuaire offre —, puis du lest.
    let mut alpn = ams_tls::alpn_h3();
    for rang in 0..24_u8 {
        alpn.push(format!("lest-{rang:02}-{}", "x".repeat(48)).into_bytes());
    }
    config.alpn_protocols = alpn;
    Arc::new(config)
}

#[tokio::test]
async fn un_client_hello_en_deux_paquets_monte_une_seule_connexion() {
    // ── CE QUE CET ESSAI PROUVE, ET CE QU'IL A ATTRAPÉ ──────────────────────
    //
    // §7.2 : un client invente un identifiant de destination et le garde
    // **jusqu'à ce qu'il ait vu le nôtre**. Un `ClientHello` qui ne tient pas
    // dans un datagramme part donc en DEUX paquets `Initial` portant le MÊME
    // identifiant, d'affilée, avant toute réponse de notre part.
    //
    // L'annuaire ne connaissait que les identifiants QU'IL AVAIT DISTRIBUÉS. Il
    // prenait le second paquet pour une connexion neuve, chaque moitié du
    // `ClientHello` atterrissait dans une connexion différente, et les deux
    // attendaient l'autre moitié pour toujours. **Sans faute, sans message, et
    // sans qu'aucun essai ne le voie** — les deux bancs de ce produit ne
    // tiennent qu'une connexion et routent tout vers elle.
    //
    // Ce n'est pas un cas limite : un `ClientHello` dépasse 1200 octets dès
    // qu'il porte un échange de clés post-quantique.
    let (racine, identite) = banc("hello-long");
    let (base, fichier) = entrepot("hello-long");
    let (adresse, dire_stop, tache) = lever(identite, base).await;

    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("une socket");
    socket.connect(adresse).await.expect("la cible");

    let horloge = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |ecoule| u64::try_from(ecoule.as_micros()).unwrap_or(0))
    };
    let mut client = ams_quic_tls::Connection::connect(
        config_cliente_bavarde(&racine),
        rustls::pki_types::ServerName::try_from("localhost").expect("un nom"),
        ams_quic_client::identifiant(&[0x11; 8]),
        ams_quic_client::identifiant(&[0x22; 8]),
        ams_quic_tls::INACTIVITE_US,
        horloge(),
    )
    .expect("le client se monte");

    // **LA PREMIÈRE VOLÉE FAIT PLUS D'UN DATAGRAMME**, et c'est la prémisse de
    // l'essai : s'il n'en faisait qu'un, l'essai ne prouverait rien.
    let mut place = vec![0_u8; 1_500];
    let mut premiers = 0_u32;
    while let Ok(ecrit) = client.poll_transmit(&mut place, horloge()) {
        if ecrit == 0 {
            break;
        }
        socket.send(&place[..ecrit]).await.expect("l'envoi");
        premiers = premiers.saturating_add(1);
    }
    assert!(
        premiers >= 2,
        "le `ClientHello` tient dans un seul paquet : cet essai n'éprouve rien"
    );

    // ── ET LA POIGNÉE DE MAIN ABOUTIT ───────────────────────────────────────
    let mut recu = vec![0_u8; 1_500];
    let echeance = tokio::time::Instant::now() + tokio::time::Duration::from_secs(10);
    while !client.is_established() && tokio::time::Instant::now() < echeance {
        let attente = tokio::time::Duration::from_millis(200);
        if let Ok(Ok(lus)) = tokio::time::timeout(attente, socket.recv(&mut recu)).await {
            let mut datagramme = recu[..lus].to_vec();
            let _ = client.on_datagram(&mut datagramme, horloge());
        } else {
            client.on_timeout(horloge());
        }
        while let Ok(ecrit) = client.poll_transmit(&mut place, horloge()) {
            if ecrit == 0 {
                break;
            }
            let _ = socket.send(&place[..ecrit]).await;
        }
    }
    assert!(
        client.is_established(),
        "un `ClientHello` en deux paquets doit monter une connexion"
    );

    let _ = dire_stop.send(());
    let comptes = tache.await.expect("la tâche finit");
    // **UNE SEULE**, et non deux : c'est tout le défaut, et il se compte.
    assert_eq!(
        comptes.acceptees, 1,
        "deux paquets d'un même client ont monté deux connexions"
    );
    let _ = std::fs::remove_file(&fichier);
}

// ── LE BAIL QU'ON ACCORDE ───────────────────────────────────────────────────

#[tokio::test]
async fn le_bail_accorde_est_celui_que_la_mesure_a_choisi() {
    // ── CE QUE CET ESSAI ÉPINGLE, ET POURQUOI IL MANQUAIT ───────────────────
    //
    // **RIEN NE VÉRIFIAIT LE BAIL QUE L'ANNUAIRE ACCORDE.** C'est pourtant une
    // décision de produit, et la seule que tous les daemons du monde appliquent
    // sans pouvoir la discuter : `modele.md` §4.1 dit que les deux valeurs
    // viennent du serveur, précisément pour qu'on puisse les changer sans mettre
    // à jour ce qui est installé chez des tiers.
    //
    // Une décision que personne ne vérifie se perd à la première réécriture.
    //
    // Le DIX vient d'une mesure — `bancs/nat/README.md`, 2026-09-10 : sur un
    // lien résidentiel, vingt-huit secondes de silence tiennent et trente non.
    // À quinze, un SEUL keepalive perdu atteignait la borne.
    let (racine, identite) = banc("bail");
    let (base, fichier) = entrepot("bail");
    let (adresse, dire_stop, tache) = lever(identite, base).await;

    let mut alice = connecter(&racine, adresse).await;
    let (_compte, _appareil, _secrete) = creer_un_compte(&mut alice, 0, 0xA1).await;
    let (statut, rendu) = poster(
        &mut alice,
        8,
        b"/v1/machines",
        br#"{"nom":"grenier","capacites":["annonce"]}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201", "{}", String::from_utf8_lossy(&rendu));
    let machine = Identifiant::analyser(&valeur_json(&rendu, "machine")).expect("une machine");
    let code = valeur_json(&rendu, "code");

    let mut daemon = connecter(&racine, adresse).await;
    let secrete = asl_cle::CleSecrete::depuis_entropie([0xD3; 32]);
    assert_eq!(enroler(&mut daemon, 0, &code, &secrete).await, machine);
    authentifier(&mut daemon, machine, &secrete, 12, 16).await;

    let annonce = format!(
        r#"{{"machine":"{}","service":"depot","points":[{{"protocole":"tcp","port":49152}}]}}"#,
        machine.texte()
    );
    let (statut, rendu) = poster(
        &mut daemon,
        20,
        b"/v1/annonce",
        annonce.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"200", "l'annonce est prise");

    // **LE BAIL VOYAGE DANS LA RÉPONSE**, et c'est là qu'un daemon le lit.
    let mut tampons = asl_proto::cadrage::TamponsReponse::nouveaux();
    let lue = asl_proto::Reponse::decoder(&rendu, &mut tampons).expect("une réponse lisible");
    assert_eq!(
        lue.bail.keepalive_secondes(),
        10,
        "le keepalive accordé n'est plus celui que la mesure a choisi"
    );
    assert_eq!(
        lue.bail.inactivite_secondes(),
        30,
        "l'inactivité accordée a changé sans que personne le dise"
    );
    // **TROIS KEEPALIVES MANQUÉS**, qui est la politique écrite dans
    // `modele.md` §4.1 — et aussi ce que le chemin tolère.
    assert_eq!(
        u32::from(lue.bail.inactivite_secondes()),
        u32::from(lue.bail.keepalive_secondes()).saturating_mul(3),
        "le rapport de trois pour un a changé sans que personne le dise"
    );
    assert!(
        u32::from(lue.bail.inactivite_secondes())
            >= u32::from(lue.bail.keepalive_secondes()).saturating_mul(2),
        "l'invariant du type : l'inactivité vaut au moins deux keepalives"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn un_daemon_qui_ne_fait_que_maintenir_garde_son_annonce() {
    // ── CE QUE CET ESSAI PROUVE, ET CE QU'IL A FALLU CORRIGER POUR LUI ──────
    //
    // `modele.md` §4.1 promet que « le mapping NAT reste ouvert par le keepalive
    // lui-même ». Deux choses manquaient pour que ce soit vrai :
    //
    //   1. **rien n'émettait de keepalive** — corrigé dans `ams-quic-tls` ;
    //   2. **l'annuaire ne le comptait pas comme un signe de vie.** Le bail se
    //      rafraîchissait dans `a_la_lecture`, c'est-à-dire « un flux est
    //      lisible ». **Un `PING` n'ouvre aucun flux** (§10.1.2 de RFC 9000) :
    //      un daemon qui tenait sa connexion voyait donc son annonce expirer
    //      sous lui, alors qu'il faisait exactement ce qu'on lui demande.
    //
    // Le bail de cet essai vaut une seconde de cadence pour deux d'inactivité :
    // avec celui du produit — dix et trente —, il faudrait attendre trente
    // secondes pour voir quoi que ce soit.
    let (racine, identite) = banc("maintien");
    let (base, fichier) = entrepot("maintien");
    let bail = asl_proto::Bail::nouveau(1, 2).expect("un bail court");
    let (adresse, dire_stop, tache) = lever_avec_bail(identite, base, bail).await;

    let mut alice = connecter(&racine, adresse).await;
    let (compte, _appareil, _secrete) = creer_un_compte(&mut alice, 0, 0xA1).await;
    let (statut, rendu) = poster(
        &mut alice,
        8,
        b"/v1/machines",
        br#"{"nom":"grenier","capacites":["annonce","lecture"]}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201", "{}", String::from_utf8_lossy(&rendu));
    let machine = Identifiant::analyser(&valeur_json(&rendu, "machine")).expect("une machine");
    let code = valeur_json(&rendu, "code");

    let mut daemon = connecter(&racine, adresse).await;
    let secrete = asl_cle::CleSecrete::depuis_entropie([0xD4; 32]);
    assert_eq!(enroler(&mut daemon, 0, &code, &secrete).await, machine);
    authentifier(&mut daemon, machine, &secrete, 12, 16).await;

    let annonce = format!(
        r#"{{"machine":"{}","service":"depot","points":[{{"protocole":"tcp","port":49152}}]}}"#,
        machine.texte()
    );
    let (statut, _) = poster(
        &mut daemon,
        20,
        b"/v1/annonce",
        annonce.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"200", "l'annonce est prise");

    // ── LE DAEMON SE TAIT, ET NE FAIT QUE MAINTENIR ─────────────────────────
    //
    // **AUCUNE REQUÊTE**, donc aucun flux lisible côté annuaire : c'est tout
    // l'objet. Cinq secondes, soit plus du double de l'inactivité du bail.
    //
    // **`0x01` EST UNE TRAME `PING`** (§19.2 de RFC 9000), et `dire` pose des
    // trames applicatives brutes. C'est le maintien le plus dépouillé qui
    // soit : un octet, aucun flux, rien à lire pour l'application d'en face.
    //
    // Le client d'essai n'a pas d'émetteur de maintien — c'est `ams-quic-tls`
    // qui en porte un, et ses propres essais l'éprouvent. Ce qui est éprouvé
    // ICI est l'autre moitié : que l'annuaire COMPTE ce datagramme.
    let jusqu_a = tokio::time::Instant::now() + tokio::time::Duration::from_secs(5);
    while tokio::time::Instant::now() < jusqu_a {
        daemon.dire(&[0x01]);
        daemon.parler().await;
        daemon.ecouter().await;
        tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;
    }
    assert!(
        daemon.ferme().is_none(),
        "la connexion du daemon doit tenir : il la maintient"
    );

    // ── ET L'ANNONCE EST TOUJOURS LÀ ────────────────────────────────────────
    //
    // **C'EST LE DAEMON QUI DEMANDE, ET APRÈS LA FENÊTRE DE SILENCE.** La
    // résolution exige une machine porteuse de `lecture` (`protocole.md` §3) :
    // `alice` est un APPAREIL, et l'annuaire lui rend `401`. C'est la bonne
    // règle — une autorisation de lecture accordée pour joindre un service ne
    // doit pas ouvrir l'administration d'un compte.
    let cible = format!("/v1/ou/{}/depot", machine.texte());
    ams_quic_client::envoyer_une_requete(&mut daemon, 28, 17, cible.as_bytes(), None, b"").await;
    let rendu = ams_quic_client::attendre_la_reponse(&mut daemon, 28).await;
    assert_eq!(
        champ(&champs(daemon.recu(28)), b":status"),
        Some(&b"200"[..]),
        "après cinq secondes de maintien seul, l'annonce doit tenir"
    );
    let texte = String::from_utf8_lossy(&rendu);
    assert!(
        texte.contains("49152"),
        "et porter le port annoncé : {texte}"
    );
    assert_ne!(compte, machine, "deux identifiants distincts");

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

// ── Effacer mon compte (`protocole.md` §2.2, `modele.md` §2.1) ───────────────

/// Prouve la clé d'un appareil (P-256) sur cette connexion, et rend le statut.
async fn prouver_l_appareil(
    client: &mut ams_quic_client::Client,
    appareil: Identifiant,
    secrete: &asl_cle::CleSecreteAppareil,
    flux: u64,
) -> Vec<u8> {
    let defi = tirer_le_defi(client, flux).await;
    let signature = secrete
        .signer(appareil, &defi, &liaison_du_client(client))
        .expect("l'appareil signe");
    let mut preuve = Vec::with_capacity(81);
    preuve.push(Genre::Appareil.prefixe());
    preuve.extend_from_slice(appareil.octets());
    preuve.extend_from_slice(signature.octets());
    let suivant = flux.saturating_add(4);
    ams_quic_client::envoyer_avec_media(
        client,
        suivant,
        20,
        b"/v1/defi",
        None,
        &preuve,
        b"application/octet-stream",
    )
    .await;
    let _ = ams_quic_client::attendre_la_reponse(client, suivant).await;
    champ(&champs(client.recu(suivant)), b":status")
        .expect("un statut")
        .to_vec()
}

/// Le statut d'un `GET` sans corps sur cette cible, depuis une connexion neuve.
async fn statut_de(
    racine: &asl_loop_tokio::Confiance,
    adresse: SocketAddr,
    cible: &str,
) -> Vec<u8> {
    let mut client = connecter(racine, adresse).await;
    ams_quic_client::envoyer_une_requete(&mut client, 0, 17, cible.as_bytes(), None, b"").await;
    let _ = ams_quic_client::attendre_la_reponse(&mut client, 0).await;
    champ(&champs(client.recu(0)), b":status")
        .expect("un statut")
        .to_vec()
}

/// Laisse passer des tours de boucle jusqu'à ce que cette connexion tombe, ou
/// que la patience s'épuise. Rend `true` si elle est tombée.
async fn attendre_la_fermeture(client: &mut ams_quic_client::Client) -> bool {
    for _ in 0..64_u32 {
        client.parler().await;
        if !client.ecouter().await {
            break;
        }
    }
    client.ferme().is_some()
}

#[tokio::test]
async fn effacer_mon_compte_retire_tout_ferme_les_connexions_et_le_compte_devient_inconnu() {
    // ── CE QUE CET ESSAI PROUVE ─────────────────────────────────────────────
    //
    // `protocole.md` §2.2 : `DELETE /v1/compte`, depuis un appareil vivant,
    // rend `204` puis l'annuaire ferme la connexion ; tout ce que le compte
    // tenait part dans une transaction — la machine et ses services, l'alias,
    // l'autorisation accordée à Bob — ; et le compte est un inconnu pour
    // qui tient encore son `u-…`.
    let (racine, identite) = banc("effacer");
    let (base, fichier) = entrepot("effacer");
    let (adresse, dire_stop, tache) = lever(identite, base).await;

    // Alice : un compte, un alias, une machine enrôlée qui annonce, une
    // autorisation accordée à Bob.
    let mut alice = connecter(&racine, adresse).await;
    let (compte, appareil, secrete_alice) = creer_un_compte(&mut alice, 0, 0xA7).await;
    ams_quic_client::envoyer_avec_media(
        &mut alice,
        8,
        21,
        b"/v1/alias",
        None,
        br#"{"alias":"alice-qui-part"}"#,
        b"application/json",
    )
    .await;
    let _ = ams_quic_client::attendre_la_reponse(&mut alice, 8).await;
    assert_eq!(champ(&champs(alice.recu(8)), b":status"), Some(&b"204"[..]));
    let (statut, rendu) = poster(
        &mut alice,
        12,
        b"/v1/machines",
        br#"{"nom":"grenier","capacites":["annonce","lecture"]}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201", "{}", String::from_utf8_lossy(&rendu));
    let machine = Identifiant::analyser(&valeur_json(&rendu, "machine")).expect("une machine");
    let code = valeur_json(&rendu, "code");

    let mut bob = connecter(&racine, adresse).await;
    let (compte_bob, _appareil_bob, _secrete_bob) = creer_un_compte(&mut bob, 0, 0xB7).await;
    let demande = format!(
        r#"{{"a":"{}","portee":"tout","etiquette":"pour Bob"}}"#,
        compte_bob.texte()
    );
    let (statut, rendu) = poster(
        &mut alice,
        16,
        b"/v1/autorisations",
        demande.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201", "{}", String::from_utf8_lossy(&rendu));

    let mut daemon = connecter(&racine, adresse).await;
    let secrete_daemon = asl_cle::CleSecrete::depuis_entropie([0xD7; 32]);
    assert_eq!(
        enroler(&mut daemon, 0, &code, &secrete_daemon).await,
        machine
    );
    authentifier(&mut daemon, machine, &secrete_daemon, 8, 12).await;
    let annonce = format!(
        r#"{{"machine":"{}","service":"depot","points":[{{"protocole":"tcp","port":49152}}]}}"#,
        machine.texte()
    );
    let (statut, _) = poster(
        &mut daemon,
        16,
        b"/v1/annonce",
        annonce.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"200", "l'annonce est prise");

    // Avant : le compte existe, l'alias répond, Bob voit son autorisation.
    assert_eq!(
        statut_de(
            &racine,
            adresse,
            &format!("/v1/utilisateurs/{}", compte.texte())
        )
        .await,
        b"200"
    );
    assert_eq!(
        statut_de(&racine, adresse, "/v1/alias/alice-qui-part").await,
        b"200"
    );

    // ── L'EFFACEMENT : `204`, PUIS LA CONNEXION TOMBE ───────────────────────
    //
    // `16` est l'index QPACK de `:method: DELETE`.
    ams_quic_client::envoyer_une_requete(&mut alice, 20, 16, b"/v1/compte", None, b"").await;
    let _ = ams_quic_client::attendre_la_reponse(&mut alice, 20).await;
    assert_eq!(
        champ(&champs(alice.recu(20)), b":status"),
        Some(&b"204"[..]),
        "le compte est effacé"
    );
    assert!(
        attendre_la_fermeture(&mut alice).await,
        "la connexion qui a porté la demande est fermée par l'annuaire"
    );
    assert!(
        attendre_la_fermeture(&mut daemon).await,
        "la connexion de la machine du compte est fermée — son bail tombe avec"
    );
    // Et le journal d'exploitation l'a dit, avec l'identifiant et la cause.
    let dit = JOURNAL
        .lock()
        .expect("le journal n'est pas empoisonné")
        .iter()
        .any(|ligne| {
            ligne.contains(&format!("compte {} effacé", compte.texte()))
                && ligne.contains("cause titulaire")
        });
    assert!(
        dit,
        "le journal d'exploitation dit l'effacement et sa cause"
    );

    // ── APRÈS : UN INCONNU, UN ALIAS LIBRE, RIEN CHEZ BOB ───────────────────
    assert_eq!(
        statut_de(
            &racine,
            adresse,
            &format!("/v1/utilisateurs/{}", compte.texte())
        )
        .await,
        b"404",
        "le même 404 qu'un identifiant qui n'a jamais existé"
    );
    assert_eq!(
        statut_de(&racine, adresse, "/v1/alias/alice-qui-part").await,
        b"404",
        "l'alias est libéré"
    );
    ams_quic_client::envoyer_une_requete(&mut bob, 8, 17, b"/v1/autorisations", None, b"").await;
    let rendu = ams_quic_client::attendre_la_reponse(&mut bob, 8).await;
    assert_eq!(champ(&champs(bob.recu(8)), b":status"), Some(&b"200"[..]));
    assert_eq!(
        String::from_utf8_lossy(&rendu),
        "[]",
        "l'autre partie ne voit plus rien — pas même une ligne révoquée"
    );
    // La clé de l'appareil ne vaut plus, celle de la machine non plus.
    let mut encore = connecter(&racine, adresse).await;
    assert_eq!(
        prouver_l_appareil(&mut encore, appareil, &secrete_alice, 0).await,
        b"401",
        "la clé qui a demandé est révoquée"
    );
    let mut daemon = connecter(&racine, adresse).await;
    ams_quic_client::envoyer_une_requete(&mut daemon, 0, 17, b"/v1/defi", None, b"").await;
    let octets = ams_quic_client::attendre_la_reponse(&mut daemon, 0).await;
    let mut brut = [0_u8; asl_cle::DEFI_OCTETS];
    brut.copy_from_slice(&octets);
    let defi = asl_cle::Defi::depuis_octets(brut);
    let signature = secrete_daemon
        .signer(machine, &defi, &liaison_du_client(&daemon))
        .expect("elle signe");
    let mut preuve = Vec::with_capacity(81);
    preuve.push(Genre::Machine.prefixe());
    preuve.extend_from_slice(machine.octets());
    preuve.extend_from_slice(signature.octets());
    ams_quic_client::envoyer_avec_media(
        &mut daemon,
        4,
        20,
        b"/v1/defi",
        None,
        &preuve,
        b"application/octet-stream",
    )
    .await;
    let _ = ams_quic_client::attendre_la_reponse(&mut daemon, 4).await;
    assert_eq!(
        champ(&champs(daemon.recu(4)), b":status"),
        Some(&b"401"[..]),
        "la machine du compte effacé ne peut plus se connecter"
    );
    // Bob, lui, est intact.
    assert_eq!(
        statut_de(
            &racine,
            adresse,
            &format!("/v1/utilisateurs/{}", compte_bob.texte())
        )
        .await,
        b"200"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn un_compte_orphelin_est_efface_au_passage_et_pas_un_compte_vivant() {
    // ── CE QUE CET ESSAI PROUVE ─────────────────────────────────────────────
    //
    // `modele.md` §2.1, la règle des orphelins : un compte dont TOUS les
    // appareils sont révoqués depuis plus de `--orphans` jours est effacé par
    // la racine, au premier passage — au démarrage — ; un compte dont un
    // appareil est vivant ne l'est pas ; et `--orphans 0` n'efface jamais.
    let (racine, identite) = banc("orphelins");
    let jour = 24 * 60 * 60 * 1_000_u64;
    let maintenant = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |ecoule| {
            u64::try_from(ecoule.as_millis()).unwrap_or(u64::MAX)
        });
    let orphelin = Identifiant::depuis_entropie(Genre::Utilisateur, [0x61; 16]);
    let vivant = Identifiant::depuis_entropie(Genre::Utilisateur, [0x62; 16]);

    /// Garnit l'entrepôt : l'orphelin a deux appareils révoqués il y a
    /// quarante et trente et un jours ; le vivant en a un révoqué il y a
    /// quarante jours, et un vivant.
    fn garnir(base: &Entrepot, orphelin: Identifiant, vivant: Identifiant, maintenant: u64) {
        let jour = 24 * 60 * 60 * 1_000_u64;
        for (qui, graine, second_revoque) in [(orphelin, 0x61_u8, true), (vivant, 0x62, false)] {
            base.creer_compte(
                qui,
                Provenance::Ici,
                Some(AliasRange::nouveau(&format!("compte-{graine:x}")).unwrap()),
            )
            .expect("compte");
            let premier = Identifiant::depuis_entropie(Genre::Appareil, [graine; 16]);
            let second = Identifiant::depuis_entropie(Genre::Appareil, [graine ^ 0xFF; 16]);
            for quel in [premier, second] {
                base.creer_appareil(
                    quel,
                    Provenance::Ici,
                    qui,
                    [graine; 33],
                    asl_registre::Attestation::Aucune,
                )
                .expect("appareil");
            }
            base.revoquer_appareil(premier, maintenant - 40 * jour)
                .expect("révoqué");
            if second_revoque {
                base.revoquer_appareil(second, maintenant - 31 * jour)
                    .expect("révoqué");
            }
            machine_enrolee(
                base,
                Identifiant::depuis_entropie(Genre::Machine, [graine; 16]),
                qui,
                asl_cle::CleSecrete::depuis_entropie([graine; 32])
                    .publique()
                    .octets(),
                TOUT,
            );
        }
    }

    // ── `--orphans 30` : L'ORPHELIN PART AU PREMIER PASSAGE, LE VIVANT RESTE ─
    let (base, fichier) = entrepot("orphelins-trente");
    garnir(&base, orphelin, vivant, maintenant);
    let (adresse, dire_stop, tache) = lever_complet(
        identite,
        base,
        asl_proto::Bail::nouveau(10, 30).expect("un bail"),
        asl_auth::Politique::AttestationFacultative,
        Attestations::AUCUNE,
        Some(30 * jour),
        ClesDeLExploitant::default(),
    )
    .await;
    assert_eq!(
        statut_de(
            &racine,
            adresse,
            &format!("/v1/utilisateurs/{}", orphelin.texte())
        )
        .await,
        b"404",
        "l'orphelin est effacé au passage du démarrage"
    );
    assert_eq!(
        statut_de(&racine, adresse, "/v1/alias/compte-61").await,
        b"404",
        "son alias est libre"
    );
    assert_eq!(
        statut_de(
            &racine,
            adresse,
            &format!("/v1/utilisateurs/{}", vivant.texte())
        )
        .await,
        b"200",
        "un appareil vivant suffit : le compte reste"
    );
    // Sa machine ne se connecte plus ; celle du vivant, si.
    for (graine, attendu) in [(0x61_u8, &b"401"[..]), (0x62, &b"204"[..])] {
        let mut client = connecter(&racine, adresse).await;
        let machine = Identifiant::depuis_entropie(Genre::Machine, [graine; 16]);
        let secrete = asl_cle::CleSecrete::depuis_entropie([graine; 32]);
        ams_quic_client::envoyer_une_requete(&mut client, 0, 17, b"/v1/defi", None, b"").await;
        let octets = ams_quic_client::attendre_la_reponse(&mut client, 0).await;
        let mut brut = [0_u8; asl_cle::DEFI_OCTETS];
        brut.copy_from_slice(&octets);
        let defi = asl_cle::Defi::depuis_octets(brut);
        let signature = secrete
            .signer(machine, &defi, &liaison_du_client(&client))
            .expect("elle signe");
        let mut preuve = Vec::with_capacity(81);
        preuve.push(Genre::Machine.prefixe());
        preuve.extend_from_slice(machine.octets());
        preuve.extend_from_slice(signature.octets());
        ams_quic_client::envoyer_avec_media(
            &mut client,
            4,
            20,
            b"/v1/defi",
            None,
            &preuve,
            b"application/octet-stream",
        )
        .await;
        let _ = ams_quic_client::attendre_la_reponse(&mut client, 4).await;
        assert_eq!(
            champ(&champs(client.recu(4)), b":status"),
            Some(attendu),
            "machine {graine:x}"
        );
    }
    let dit = JOURNAL
        .lock()
        .expect("le journal n'est pas empoisonné")
        .iter()
        .any(|ligne| {
            ligne.contains(&format!("compte {} effacé", orphelin.texte()))
                && ligne.contains("cause orphelin")
        });
    assert!(
        dit,
        "le journal d'exploitation dit l'effacement et sa cause"
    );
    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);

    // ── `--orphans 0` : JAMAIS ──────────────────────────────────────────────
    let (base, fichier) = entrepot("orphelins-jamais");
    garnir(&base, orphelin, vivant, maintenant);
    let (adresse, dire_stop, tache) = lever(identite, base).await;
    assert_eq!(
        statut_de(
            &racine,
            adresse,
            &format!("/v1/utilisateurs/{}", orphelin.texte())
        )
        .await,
        b"200",
        "sans délai, la racine n'efface jamais"
    );
    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

// ── Attester un appareil qui rejoint ────────────────────────────────────────

/// **DEUX EMPREINTES ÉPINGLÉES, ET LE FAIRPHONE EST LA SECONDE** (décision
/// 109) : la première est une empreinte que personne n'a — celle qu'une build
/// publiée sur le Play Store, resignée par Google, présenterait —, la seconde
/// est celle de la build de débogage du Fairphone 5, dont la capture réelle est
/// signée. L'annuaire accepte n'importe laquelle de la liste, et cet essai
/// vérifie que la SECONDE suffit : avec une seule empreinte, la première aurait
/// tout refusé.
fn signataires_android() -> &'static [[u8; 32]] {
    let mut fairphone = [0_u8; 32];
    for (place, paire) in fairphone.iter_mut().zip(
        "5ea316f1b50f2ce54b8225aba85ff5cc8238a710b8fae44b4f3a195aadeb5f68"
            .as_bytes()
            .chunks(2),
    ) {
        *place = u8::from_str_radix(std::str::from_utf8(paire).expect("ascii"), 16)
            .expect("hexadécimal");
    }
    Box::leak(vec![[0x5A_u8; 32], fairphone].into_boxed_slice())
}

/// Les réglages Android du Fairphone 5 : la racine de Google, notre paquet,
/// l'empreinte de la build de débogage — de quoi que l'annuaire ESSAIE de
/// vérifier une chaîne, et la refuse quand elle ne remonte pas.
fn reglages_android_du_fp5() -> (Vec<u8>, Attestations<'static>) {
    let (case_reelle, google) = capture_android();
    let racines: &'static [Vec<u8>] = Box::leak(vec![google].into_boxed_slice());
    let signataires: &'static [[u8; 32]] = signataires_android();
    let android = Some(ConfigAndroid {
        racines,
        paquet: "org.airdesktop.servicelocator",
        signataires,
    });
    (
        case_reelle,
        Attestations {
            apple: None,
            android,
        },
    )
}

/// Un appareil déjà enrôlé apporte la clé d'un nouvel appareil, et rend
/// l'identifiant que l'annuaire lui a attribué.
async fn apporter_une_cle(
    client: &mut ams_quic_client::Client,
    flux: u64,
    nouvelle: &asl_cle::CleSecreteAppareil,
) -> (Vec<u8>, Option<Identifiant>) {
    let (statut, rendu) = poster(
        client,
        flux,
        b"/v1/appareils",
        &nouvelle.publique().octets(),
        b"application/octet-stream",
    )
    .await;
    let appareil = (statut == b"201")
        .then(|| Identifiant::analyser(&valeur_json(&rendu, "appareil")).expect("un identifiant"));
    (statut, appareil)
}

/// Le nouvel appareil prouve sa clé ET présente sa chaîne, d'un même défi :
/// `GET /v1/defi` sur `flux`, puis `POST /v1/attestation` sur le suivant.
async fn attester(
    client: &mut ams_quic_client::Client,
    flux: u64,
    appareil: Identifiant,
    secrete: &asl_cle::CleSecreteAppareil,
    plateforme: PlateformeAttestation,
    chaine: &[u8],
) -> Vec<u8> {
    let defi = tirer_le_defi(client, flux).await;
    let preuve = secrete
        .signer(appareil, &defi, &liaison_du_client(client))
        .expect("l'appareil signe");
    let objet = asl_api::corps::AttestationDAppareil {
        appareil,
        preuve: preuve.octets(),
        plateforme,
        attestation: chaine,
    };
    let mut tampon = vec![0_u8; asl_api::corps::ATTESTATION_CORPS_MAX];
    let n = objet.encoder(&mut tampon).expect("un corps bien formé");
    let (statut, _) = poster(
        client,
        flux.saturating_add(4),
        b"/v1/attestation",
        &tampon[..n],
        b"application/octet-stream",
    )
    .await;
    statut
}

/// Ce que `GET /v1/appareils` dit de cet appareil, depuis cette connexion.
async fn attestation_rendue(
    client: &mut ams_quic_client::Client,
    flux: u64,
    appareil: Identifiant,
) -> asl_api::corps::AttestationRendue {
    ams_quic_client::envoyer_une_requete(client, flux, 17, b"/v1/appareils", None, b"").await;
    let rendu = ams_quic_client::attendre_la_reponse(client, flux).await;
    assert_eq!(
        champ(&champs(client.recu(flux)), b":status"),
        Some(&b"200"[..])
    );
    let texte = String::from_utf8_lossy(&rendu).into_owned();
    let objets = texte
        .strip_prefix('[')
        .and_then(|reste| reste.strip_suffix(']'))
        .unwrap_or_else(|| panic!("une liste : {texte}"));
    // Les objets sont séparés par `},{` ; chacun se relit avec le décodeur
    // des liaisons.
    objets
        .split("},{")
        .map(|morceau| {
            let mut entier = String::new();
            if !morceau.starts_with('{') {
                entier.push('{');
            }
            entier.push_str(morceau);
            if !morceau.ends_with('}') {
                entier.push('}');
            }
            let lu = asl_api::corps::AppareilRendu::decoder(entier.as_bytes())
                .unwrap_or_else(|faute| panic!("{entier} : {faute}"));
            (lu.appareil, lu.attestation)
        })
        .find(|(quel, _)| *quel == appareil)
        .unwrap_or_else(|| panic!("{appareil} absent de {texte}"))
        .1
}

#[tokio::test]
async fn un_appareil_qui_rejoint_prouve_sa_cle_et_presente_sa_chaine_sous_une_posture_facultative()
{
    // ── CE QUE CET ESSAI PROUVE ─────────────────────────────────────────────
    //
    // `protocole.md` §2.2, « Attester un appareil qui rejoint » : l'ancien
    // appareil apporte la clé (`POST /v1/appareils`, `201`, `aucune`) ; le
    // nouveau, sur SA connexion, tire un défi puis `POST /v1/attestation`
    // avec sa preuve et sa chaîne. Sous une posture facultative, une chaîne
    // que l'annuaire ne peut pas prouver — celle du Fairphone 5, amputée de
    // ce que le harnais ne sait pas porter — rend `204` quand même :
    // l'appareil reste `aucune`, la connexion est authentifiée, le journal
    // dit le refus. Une preuve nue passe aussi. Une signature fausse, un
    // appareil révoqué : `401`, le même.
    let (racine, identite) = banc("rejoindre-facultative");
    let (base, fichier) = entrepot("rejoindre-facultative");
    let bail = asl_proto::Bail::nouveau(10, 30).expect("un bail");
    let (case_reelle, attestations) = reglages_android_du_fp5();
    let (adresse, dire_stop, tache) = lever_complet(
        identite,
        base,
        bail,
        asl_auth::Politique::AttestationFacultative,
        attestations,
        None,
        ClesDeLExploitant::default(),
    )
    .await;

    // L'ancien appareil : un compte, sa connexion authentifiée.
    let mut ancien = connecter(&racine, adresse).await;
    let (_compte, _appareil_ancien, _secrete_ancien) = creer_un_compte(&mut ancien, 0, 0xA1).await;

    // Le nouveau : sa connexion, son défi AVANT sa clé — l'ordre du Keystore.
    let mut nouveau = connecter(&racine, adresse).await;
    let _defi = tirer_le_defi(&mut nouveau, 0).await;
    let secrete_nouveau =
        asl_cle::CleSecreteAppareil::depuis_entropie([0xB1; 32]).expect("un scalaire valide");

    // L'ancien apporte la clé : `201`, et l'appareil entre `aucune`.
    let (statut, appareil) = apporter_une_cle(&mut ancien, 8, &secrete_nouveau).await;
    assert_eq!(statut, b"201");
    let appareil = appareil.expect("un identifiant");
    assert_eq!(
        attestation_rendue(&mut ancien, 12, appareil).await,
        asl_api::corps::AttestationRendue::Aucune
    );

    // Le nouveau prouve et présente sa chaîne, sur la connexion tenue depuis
    // le défi — le défi fixe du banc rend le second tirage égal au premier.
    assert_eq!(
        attester(
            &mut nouveau,
            4,
            appareil,
            &secrete_nouveau,
            PlateformeAttestation::Android,
            &case_reelle
        )
        .await,
        b"204",
        "posture facultative : la chaîne refusée ne ferme pas la porte"
    );
    // La connexion est celle de l'appareil : il lit son compte, et se voit
    // `aucune` — la chaîne n'a rien prouvé.
    assert_eq!(
        attestation_rendue(&mut nouveau, 12, appareil).await,
        asl_api::corps::AttestationRendue::Aucune
    );
    {
        let journal = JOURNAL.lock().expect("le journal n'est pas empoisonné");
        assert!(
            journal
                .iter()
                .any(|ligne| ligne.starts_with("attestation refusée : Android, ")),
            "le journal dit pourquoi la chaîne n'a pas été acceptée"
        );
        assert!(
            journal.iter().any(|ligne| ligne
                == &format!(
                    "appareil {appareil} : chaîne refusée, posture facultative : reste sans preuve"
                )),
            "et ce qu'il en est advenu"
        );
    }

    // Une preuve nue sur ce verbe vaut `POST /v1/defi` : `204`.
    let mut encore = connecter(&racine, adresse).await;
    assert_eq!(
        attester(
            &mut encore,
            0,
            appareil,
            &secrete_nouveau,
            PlateformeAttestation::Aucune,
            &[]
        )
        .await,
        b"204"
    );

    // Une signature d'une autre clé : `401`, et le défi est dépensé — la
    // même preuve refaite sans défi rend encore `401`.
    let mut intrus = connecter(&racine, adresse).await;
    let autre = asl_cle::CleSecreteAppareil::depuis_entropie([0xC1; 32]).expect("un scalaire");
    assert_eq!(
        attester(
            &mut intrus,
            0,
            appareil,
            &autre,
            PlateformeAttestation::Android,
            &case_reelle
        )
        .await,
        b"401"
    );

    // Révoqué par l'ancien : sa preuve, nue ou avec chaîne, rend `401`.
    let cible = format!("/v1/appareils/{}", appareil.texte());
    ams_quic_client::envoyer_une_requete(&mut ancien, 16, 16, cible.as_bytes(), None, b"").await;
    let _ = ams_quic_client::attendre_la_reponse(&mut ancien, 16).await;
    assert_eq!(
        champ(&champs(ancien.recu(16)), b":status"),
        Some(&b"204"[..]),
        "révoqué"
    );
    let mut revoque = connecter(&racine, adresse).await;
    assert_eq!(
        attester(
            &mut revoque,
            0,
            appareil,
            &secrete_nouveau,
            PlateformeAttestation::Android,
            &case_reelle
        )
        .await,
        b"401",
        "un appareil révoqué ne s'atteste plus"
    );
    assert_eq!(
        prouver_l_appareil(&mut revoque, appareil, &secrete_nouveau, 8).await,
        b"401",
        "et sa preuve nue non plus"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn sous_une_posture_exigee_un_appareil_apporte_est_attendu_jusqu_a_sa_chaine() {
    // ── CE QUE CET ESSAI PROUVE ─────────────────────────────────────────────
    //
    // La table des postures de `protocole.md` §2.2 : sous `required`,
    // `POST /v1/appareils` écrit `attendue` là où il refusait ; la preuve nue
    // du nouvel appareil rend `401`, comme une clé révoquée ; sa chaîne
    // refusée rend `403`, et il reste `attendue` — visible dans Appareils,
    // révocable. Un appareil `aucune` d'hier, sur cette racine, reste servi :
    // la posture qualifie l'entrée, jamais ce qui est déjà entré.
    let (racine, identite) = banc("rejoindre-exigee");
    let (base, fichier) = entrepot("rejoindre-exigee");
    // L'ancien appareil est entré `aucune` sous une posture d'hier : on le
    // range à la main, puisque `POST /v1/comptes` ne l'admettrait plus.
    let compte = Identifiant::depuis_entropie(Genre::Utilisateur, [0xA2; 16]);
    let appareil_ancien = Identifiant::depuis_entropie(Genre::Appareil, [0xA3; 16]);
    let secrete_ancien =
        asl_cle::CleSecreteAppareil::depuis_entropie([0xA4; 32]).expect("un scalaire valide");
    base.creer_compte(compte, asl_registre::Provenance::Ici, None)
        .expect("le compte");
    base.creer_appareil(
        appareil_ancien,
        asl_registre::Provenance::Ici,
        compte,
        secrete_ancien.publique().octets(),
        asl_registre::Attestation::Aucune,
    )
    .expect("l'appareil d'hier");
    let bail = asl_proto::Bail::nouveau(10, 30).expect("un bail");
    let (case_reelle, attestations) = reglages_android_du_fp5();
    let (adresse, dire_stop, tache) = lever_complet(
        identite,
        base,
        bail,
        asl_auth::Politique::AttestationExigee,
        attestations,
        None,
        ClesDeLExploitant::default(),
    )
    .await;

    let mut ancien = connecter(&racine, adresse).await;
    assert_eq!(
        prouver_l_appareil(&mut ancien, appareil_ancien, &secrete_ancien, 0).await,
        b"204",
        "un appareil `aucune` d'hier reste servi"
    );

    let mut nouveau = connecter(&racine, adresse).await;
    let _defi = tirer_le_defi(&mut nouveau, 0).await;
    let secrete_nouveau =
        asl_cle::CleSecreteAppareil::depuis_entropie([0xB2; 32]).expect("un scalaire valide");

    // Apporté : `201`, et `attendue` — pas refusé.
    let (statut, appareil) = apporter_une_cle(&mut ancien, 8, &secrete_nouveau).await;
    assert_eq!(
        statut, b"201",
        "sous `required`, la clé est apportée quand même"
    );
    let appareil = appareil.expect("un identifiant");
    assert_eq!(
        attestation_rendue(&mut ancien, 12, appareil).await,
        asl_api::corps::AttestationRendue::Attendue
    );

    // Sa preuve nue : `401`, il n'est pas entré — par `/v1/defi` comme par
    // `/v1/attestation` sans chaîne.
    let mut nu = connecter(&racine, adresse).await;
    assert_eq!(
        prouver_l_appareil(&mut nu, appareil, &secrete_nouveau, 0).await,
        b"401"
    );
    assert_eq!(
        attester(
            &mut nu,
            8,
            appareil,
            &secrete_nouveau,
            PlateformeAttestation::Aucune,
            &[]
        )
        .await,
        b"401"
    );

    // Sa chaîne, que l'annuaire ne peut pas prouver : `403`, il reste
    // `attendue`, et la connexion n'est pas authentifiée.
    assert_eq!(
        attester(
            &mut nouveau,
            4,
            appareil,
            &secrete_nouveau,
            PlateformeAttestation::Android,
            &case_reelle
        )
        .await,
        b"403"
    );
    ams_quic_client::envoyer_une_requete(&mut nouveau, 12, 17, b"/v1/appareils", None, b"").await;
    let _ = ams_quic_client::attendre_la_reponse(&mut nouveau, 12).await;
    assert_eq!(
        champ(&champs(nouveau.recu(12)), b":status"),
        Some(&b"401"[..]),
        "la connexion du nouveau n'est pas authentifiée"
    );
    assert_eq!(
        attestation_rendue(&mut ancien, 16, appareil).await,
        asl_api::corps::AttestationRendue::Attendue,
        "il reste attendu — visible, et révocable"
    );
    {
        let journal = JOURNAL.lock().expect("le journal n'est pas empoisonné");
        assert!(
            journal.iter().any(|ligne| ligne
                == &format!("appareil {appareil} : chaîne refusée, posture exigée : refusé")),
            "le journal dit le refus"
        );
    }

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn la_posture_invitation_de_bout_en_bout() {
    // **`protocole.md` §2.2, la posture `invitation`.** L'exploitant émet un
    // code sur l'annuaire EN MARCHE (`POST /v1/invitations`, signé de la clé
    // de `--operator-key`) ; un appareil l'présente sous la plate-forme `3` et
    // son compte s'ouvre, l'appareil entré sous `invitation`. Le même code ne
    // sert pas deux fois, un code inconnu est refusé sans dire lequel des
    // trois, et la limite de débit ferme la porte à qui martèle.
    let (racine, identite) = banc("posture-invitation");
    let (base, fichier) = entrepot("posture-invitation");
    let bail = asl_proto::Bail::nouveau(10, 30).expect("un bail");

    // La clé de l'exploitant : sa partie PRIVÉE ne vit que dans cet essai,
    // comme elle ne vivrait que chez l'exploitant.
    let secrete = asl_cle::CleSecrete::depuis_entropie([0x0E; 32]);
    let publique = secrete.publique();

    let (adresse, dire_stop, tache) = lever_complet(
        identite,
        base,
        bail,
        asl_auth::Politique::Invitation,
        Attestations::AUCUNE,
        None,
        ClesDeLExploitant {
            exploitant: Some(publique),
            ..ClesDeLExploitant::default()
        },
    )
    .await;
    let mut client = connecter(&racine, adresse).await;

    // ── 1. L'exploitant émet, et lui seul ───────────────────────────────────
    let defi = tirer_le_defi(&mut client, 0).await;
    let liaison = liaison_du_client(&client);

    // **UNE SIGNATURE QUI N'EST PAS LA SIENNE NE VAUT RIEN** : `401`, et le
    // défi est dépensé — il faut en retirer un pour le vrai essai.
    let imposteur = asl_cle::CleSecrete::depuis_entropie([0x11; 32]);
    let mut corps = vec![b'o'];
    corps.extend_from_slice(imposteur.signer_l_exploitant(&defi, &liaison).octets());
    let (statut, _) = poster(
        &mut client,
        4,
        b"/v1/invitations",
        &corps,
        b"application/octet-stream",
    )
    .await;
    assert_eq!(statut, b"401", "une autre clé n'émet pas d'invitation");

    let defi = tirer_le_defi(&mut client, 8).await;
    let mut corps = vec![b'o'];
    corps.extend_from_slice(secrete.signer_l_exploitant(&defi, &liaison).octets());
    let (statut, rendu) = poster(
        &mut client,
        12,
        b"/v1/invitations",
        &corps,
        b"application/octet-stream",
    )
    .await;
    assert_eq!(statut, b"200", "l'exploitant émet");
    let texte = String::from_utf8(rendu).expect("du JSON");
    let code = texte
        .split("\"code\":\"")
        .nth(1)
        .and_then(|reste| reste.split('"').next())
        .expect("le code est rendu EN CLAIR, une fois")
        .to_owned();
    assert_eq!(code.len(), 11, "dix symboles et un tiret : {code}");

    // ── 2. Un compte s'ouvre sur ce code ────────────────────────────────────
    let ouvrir = |code: String, graine: u8, flux: u64| {
        let racine = racine.clone();
        async move {
            let mut client = connecter(&racine, adresse).await;
            let defi = tirer_le_defi(&mut client, flux).await;
            let liaison = liaison_du_client(&client);
            let secrete = asl_cle::CleSecreteAppareil::depuis_entropie([graine; 32])
                .expect("un scalaire valide");
            let preuve = secrete.prouver_la_possession(&defi, &liaison);
            // Le code voyage SANS son tiret d'affichage : les deux formes se
            // lisent (`asl_cle::CodeInvitation::analyser`).
            let sans_tiret = code.replace('-', "");
            let objet = CreationDeCompte {
                plateforme: PlateformeAttestation::Invitation,
                cle: &secrete.publique().octets(),
                preuve: preuve.octets(),
                attestation: sans_tiret.as_bytes(),
            };
            let mut tampon = [0_u8; asl_api::corps::COMPTE_CORPS_MAX];
            let n = objet.encoder(&mut tampon).expect("un corps bien formé");
            let (statut, rendu) = poster(
                &mut client,
                flux.saturating_add(4),
                b"/v1/comptes",
                &tampon[..n],
                b"application/octet-stream",
            )
            .await;
            (statut, rendu)
        }
    };

    let (statut, rendu) = ouvrir(code.clone(), 0x5C, 0).await;
    assert_eq!(statut, b"201", "le compte s'ouvre sur l'invitation");
    let corps = String::from_utf8(rendu).expect("du JSON");
    assert!(corps.contains("\"compte\":\"u-"), "{corps}");

    // ── 3. Le même code ne sert pas deux fois ───────────────────────────────
    let (statut, _) = ouvrir(code.clone(), 0x6C, 0).await;
    assert_eq!(statut, b"403", "consommer, c'est supprimer");

    // ── 4. Un code inconnu : le MÊME refus, et rien qui le distingue ────────
    let (statut, _) = ouvrir("4K9M2-P7R1T".to_owned(), 0x7C, 0).await;
    assert_eq!(
        statut, b"403",
        "un code inconnu et un code servi sont le même fait"
    );

    // ── 5. La limite de débit ferme la porte ────────────────────────────────
    // Cinq échecs par minute et par adresse : les deux ci-dessus comptent,
    // trois de plus épuisent la fenêtre, et le sixième rend `429`.
    for essai in 0..3_u8 {
        let (statut, _) = ouvrir("4K9M2-P7R1T".to_owned(), 0x80 + essai, 0).await;
        assert_eq!(statut, b"403", "essai {essai} : encore dans la fenêtre");
    }
    let (statut, _) = ouvrir("4K9M2-P7R1T".to_owned(), 0x90, 0).await;
    assert_eq!(
        statut, b"429",
        "cinq échecs par minute, puis la porte se ferme"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn la_racine_tiree_prouve_son_identite_sur_le_defi_du_tireur() {
    // **`replication.md` §2.2, LE SECOND TEMPS, SERVI EN PROCESSUS.** Le
    // tireur a prouvé sa clé (genre `n` sur `/v1/defi`) ; il pose maintenant
    // un défi sur `/v1/pair/preuve`, et c'est la racine TIRÉE qui signe — la
    // preuve applicative, liée au canal, que §2.2 exige en plus de la
    // poignée de main.
    //
    // Ce chemin n'était éprouvé que par les essais qui lancent le BINAIRE
    // (`asl-server/tests/binaire.rs`) : ce qu'un sous-processus exerce ne
    // remonte pas dans la mesure de couverture, et le code de l'étage 2 qui
    // lit ce défi et compose cette preuve n'était donc mesuré nulle part.
    let (racine_tls, identite) = banc("preuve-de-racine");
    let (base, fichier) = entrepot("preuve-de-racine");
    let bail = asl_proto::Bail::nouveau(10, 30).expect("un bail");

    // La nôtre — celle qui signera —, et celle du tireur, qu'on autorise.
    let notre: &'static asl_cle::CleSecrete =
        Box::leak(Box::new(asl_cle::CleSecrete::depuis_entropie([0xB1; 32])));
    let tireur = asl_cle::CleSecrete::depuis_entropie([0xA2; 32]);

    let (adresse, dire_stop, tache) = lever_complet(
        identite,
        base,
        bail,
        asl_auth::Politique::AttestationFacultative,
        Attestations::AUCUNE,
        None,
        ClesDeLExploitant {
            pair: Some(tireur.publique()),
            identite: Some(notre),
            ..ClesDeLExploitant::default()
        },
    )
    .await;
    let mut client = connecter(&racine_tls, adresse).await;

    // ── 1. Le tireur prouve SA clé, genre `n` ───────────────────────────────
    let defi = tirer_le_defi(&mut client, 0).await;
    let liaison = liaison_du_client(&client);
    let moi = asl_cle::identifiant_de_racine(&tireur.publique());
    let signature = tireur
        .signer(moi, &defi, &liaison)
        .expect("la racine signe");
    let mut corps = Vec::new();
    corps.push(moi.genre().prefixe());
    corps.extend_from_slice(moi.octets());
    corps.extend_from_slice(signature.octets());
    let (statut, _) = poster(
        &mut client,
        4,
        b"/v1/defi",
        &corps,
        b"application/octet-stream",
    )
    .await;
    assert_eq!(statut, b"204", "le tireur prouve sa clé");

    // ── 2. Il pose un défi, et la racine tirée signe ────────────────────────
    let son_defi = [0x7A_u8; asl_cle::DEFI_OCTETS];
    let (statut, rendu) = poster(
        &mut client,
        8,
        b"/v1/pair/preuve",
        &son_defi,
        b"application/octet-stream",
    )
    .await;
    assert_eq!(statut, b"200", "la racine tirée prouve son identité");

    // `n-… (17) ‖ signature (64)` — et la signature vérifie contre NOTRE clé,
    // sur le défi que le tireur a posé et la liaison de CETTE connexion.
    assert_eq!(rendu.len(), 17 + asl_cle::SIGNATURE_OCTETS);
    assert_eq!(rendu[0], asl_id::Genre::Annuaire.prefixe());
    let mut octets = [0_u8; asl_cle::SIGNATURE_OCTETS];
    octets.copy_from_slice(&rendu[17..]);
    assert!(
        notre.publique().prouve_la_racine(
            asl_cle::identifiant_de_racine(&notre.publique()),
            &asl_cle::Defi::depuis_octets(son_defi),
            &liaison,
            &asl_cle::Signature::depuis_octets(octets),
        ),
        "la preuve rendue vérifie contre la clé d'identité de la racine tirée"
    );

    // ── 3. Un défi mal formé est un corps mal formé, pas un refus ───────────
    let (statut, _) = poster(
        &mut client,
        12,
        b"/v1/pair/preuve",
        &son_defi[..31],
        b"application/octet-stream",
    )
    .await;
    assert_eq!(statut, b"400", "trente-deux octets, et rien d'autre");

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

// ── L'instantané se lit hors de la boucle (décision 28) ────────────────────

/// Prouve la clé de racine du tireur sur cette connexion (genre `n`).
async fn prouver_la_racine(
    client: &mut ams_quic_client::Client,
    tireur: &asl_cle::CleSecrete,
    flux_defi: u64,
    flux_preuve: u64,
) {
    let defi = tirer_le_defi(client, flux_defi).await;
    let liaison = liaison_du_client(client);
    let moi = asl_cle::identifiant_de_racine(&tireur.publique());
    let signature = tireur
        .signer(moi, &defi, &liaison)
        .expect("la racine signe");
    let mut corps = Vec::new();
    corps.push(moi.genre().prefixe());
    corps.extend_from_slice(moi.octets());
    corps.extend_from_slice(signature.octets());
    let (statut, _) = poster(
        client,
        flux_preuve,
        b"/v1/defi",
        &corps,
        b"application/octet-stream",
    )
    .await;
    assert_eq!(statut, b"204", "le tireur prouve sa clé");
}

#[tokio::test]
async fn la_boucle_sert_pendant_qu_un_instantane_se_prepare() {
    // **LA DÉCISION 28, ÉPROUVÉE PAR CE QU'ELLE PROMET** : pendant qu'un
    // instantané se lit — ici ralenti à trois secondes par la porte d'essai,
    // ce qu'une base d'un million d'enregistrements coûterait —, une autre
    // connexion est servie aussitôt. Avant, la lecture se faisait dans la
    // boucle, et cette requête attendait qu'elle finisse.
    let (racine_tls, identite) = banc("instantane-hors-boucle");
    let (base, fichier) = entrepot("instantane-hors-boucle");
    for rang in 0..3_u8 {
        base.creer_compte(
            Identifiant::depuis_entropie(Genre::Utilisateur, [rang; 16]),
            Provenance::Ici,
            None,
        )
        .expect("un compte");
    }
    let bail = asl_proto::Bail::nouveau(10, 30).expect("un bail");
    let notre: &'static asl_cle::CleSecrete =
        Box::leak(Box::new(asl_cle::CleSecrete::depuis_entropie([0xB3; 32])));
    let tireur = asl_cle::CleSecrete::depuis_entropie([0xA4; 32]);
    const LENTEUR: std::time::Duration = std::time::Duration::from_secs(3);

    let (adresse, dire_stop, tache) = lever_complet(
        identite,
        base,
        bail,
        asl_auth::Politique::AttestationFacultative,
        Attestations::AUCUNE,
        None,
        ClesDeLExploitant {
            pair: Some(tireur.publique()),
            identite: Some(notre),
            lenteur_d_instantane: Some(LENTEUR),
            ..ClesDeLExploitant::default()
        },
    )
    .await;

    // ── 1. Le tireur prouve sa clé, et demande l'instantané ────────────────
    let mut pair = connecter(&racine_tls, adresse).await;
    prouver_la_racine(&mut pair, &tireur, 0, 4).await;
    let depart = std::time::Instant::now();
    ams_quic_client::envoyer_une_requete(&mut pair, 8, 17, b"/v1/pair/instantane", None, b"").await;
    // La réponse part tout de suite : `200`, flux ouvert, encore vide.
    while pair.recu(8).is_empty() && depart.elapsed() < LENTEUR {
        pair.parler().await;
        pair.ecouter().await;
    }
    assert!(
        !pair.recu(8).is_empty(),
        "rien reçu en {:?} — la réponse a attendu la lecture, la boucle était tenue",
        depart.elapsed()
    );
    assert_eq!(
        champ(&champs(pair.recu(8)), b":status"),
        Some(&b"200"[..]),
        "la réponse n'attend pas la lecture"
    );
    assert!(
        !pair.fin_recue(8),
        "le flux attend ses cadres sans se clore"
    );

    // ── 2. Un second instantané sur la même connexion : le flux est tenu ──
    ams_quic_client::envoyer_une_requete(&mut pair, 12, 17, b"/v1/pair/instantane", None, b"")
        .await;
    let _ = ams_quic_client::attendre_la_reponse(&mut pair, 12).await;
    assert_eq!(
        champ(&champs(pair.recu(12)), b":status"),
        Some(&b"409"[..]),
        "un flux de la voie par connexion, préparation comprise"
    );

    // ── 3. Une autre connexion est servie PENDANT la lecture ───────────────
    let avant = std::time::Instant::now();
    assert_eq!(statut_de(&racine_tls, adresse, "/v1/version").await, b"200");
    let servie_en = avant.elapsed();
    assert!(
        depart.elapsed() < LENTEUR,
        "l'essai n'a rien prouvé : la lecture était déjà finie ({:?})",
        depart.elapsed()
    );
    assert!(
        servie_en < std::time::Duration::from_secs(1),
        "une autre connexion a attendu {servie_en:?} — la boucle était tenue par la lecture"
    );

    // ── 4. Puis l'instantané arrive, entier, avec sa fin ────────────────────
    let corps = ams_quic_client::attendre_la_reponse(&mut pair, 8).await;
    let arrive = depart.elapsed();
    assert!(
        arrive >= LENTEUR,
        "les cadres ne peuvent pas précéder la lecture"
    );
    // **ET ILS SUIVENT LA LECTURE DE PRÈS** : la lecture revenue RÉVEILLE la
    // boucle (`Application::reveil`). Sans ce réveil, les cadres attendaient
    // qu'un pair parle ou qu'un délai échoie — des secondes sur une connexion
    // calme, et c'est ce que la CI macOS a montré.
    assert!(
        arrive < LENTEUR + std::time::Duration::from_secs(1),
        "l'instantané est arrivé {arrive:?} après la demande, pour une lecture de {LENTEUR:?} \
         — la boucle ne s'est pas réveillée à son retour"
    );
    let mut reste = &corps[..];
    let mut derniere = None;
    while !reste.is_empty() {
        let (cadre, combien) = asl_registre::Cadre::lire(reste).expect("un cadre lisible");
        reste = &reste[combien..];
        derniere = Some(cadre);
    }
    assert!(
        matches!(derniere, Some(asl_registre::Cadre::Fin { .. })),
        "l'instantané se termine par son cadre de fin"
    );

    // ── 5. Une connexion qui tombe pendant la lecture : rien ne casse ──────
    let mut partant = connecter(&racine_tls, adresse).await;
    prouver_la_racine(&mut partant, &tireur, 0, 4).await;
    ams_quic_client::envoyer_une_requete(&mut partant, 8, 17, b"/v1/pair/instantane", None, b"")
        .await;
    partant.parler().await;
    drop(partant);
    tokio::time::sleep(LENTEUR + std::time::Duration::from_millis(500)).await;
    assert_eq!(
        statut_de(&racine_tls, adresse, "/v1/version").await,
        b"200",
        "la lecture revenue pour une connexion tombée est jetée, et la boucle sert"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

// ── Ce qui arrive par canal réveille la boucle (décision 28) ────────────────
//
// # POURQUOI CES ESSAIS ÉCOUTENT SANS PARLER
//
// La boucle se réveille sur une échéance QUIC ou sur un datagramme. Un client
// qui parle pendant qu'il attend lui fournit ce datagramme, et le défaut que
// ces essais cherchent — un dépôt par canal qui ne réveille pas — ne se
// verrait plus. Une fois tout acquitté, ils ne font donc qu'ÉCOUTER : la
// connexion est silencieuse, aucune échéance n'est proche (trente secondes
// d'inactivité), et seul le réveil peut faire partir ce qu'ils attendent.
//
// **« TOUT ACQUITTÉ » SE CONSTATE, IL NE SE SUPPOSE PAS.** Un seul `parler`
// ne suffit pas : ce que le serveur a envoyé après lui reste sans
// acquittement, et ses retransmissions (140 ms, 280, 560…) réveillent la
// boucle — la première version de ces essais passait ainsi réveil retiré.
// On parle et on écoute jusqu'à un demi-seconde de silence du serveur.

/// Acquitte tout ce que le serveur a dit, jusqu'à ce qu'il se taise.
async fn acquitter_jusqu_au_silence(client: &mut ams_quic_client::Client) {
    for _ in 0..64_u32 {
        client.parler().await;
        if !client.ecouter().await {
            return;
        }
    }
    panic!("le serveur ne se tait pas : l'essai ne peut pas écouter en silence");
}

/// Écoute sans rien dire jusqu'à ce que la condition tienne, au plus `pendant`.
async fn ecouter_sans_parler(
    client: &mut ams_quic_client::Client,
    pendant: std::time::Duration,
    mut condition: impl FnMut(&ams_quic_client::Client) -> bool,
) -> Option<std::time::Duration> {
    let depart = std::time::Instant::now();
    while depart.elapsed() < pendant {
        if condition(client) {
            return Some(depart.elapsed());
        }
        client.ecouter().await;
    }
    condition(client).then(|| depart.elapsed())
}

#[tokio::test]
async fn un_verdict_de_sonde_part_sans_attendre_qu_un_paquet_arrive() {
    // La sonde est une tâche à part ; son verdict revient par canal. Avant
    // la 0.21.0, il attendait le prochain paquet de n'importe qui — sur une
    // connexion de daemon calme, le keepalive, dix secondes — pour être
    // recueilli et poussé. Retardé de trois secondes par la porte d'essai, il
    // arrive quand la connexion est silencieuse : seul le réveil le fait
    // partir.
    const RETARD: std::time::Duration = std::time::Duration::from_secs(3);
    let (racine, identite) = banc("sonde-reveil");
    let (base, fichier) = entrepot("sonde-reveil");
    let compte = Identifiant::depuis_entropie(Genre::Utilisateur, [0xE7; 16]);
    let machine = Identifiant::depuis_entropie(Genre::Machine, [0xE7; 16]);
    let secrete = asl_cle::CleSecrete::depuis_entropie([0xE7; 32]);
    machine_enrolee(&base, machine, compte, secrete.publique().octets(), TOUT);

    let service = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("un service d'essai");
    let port = service.local_addr().expect("une adresse").port();
    tokio::spawn(async move {
        while let Ok((flux, _)) = service.accept().await {
            drop(flux);
        }
    });

    let (adresse, dire_stop, tache) = lever_complet(
        identite,
        base,
        asl_proto::Bail::nouveau(10, 30).expect("un bail"),
        asl_auth::Politique::AttestationFacultative,
        Attestations::AUCUNE,
        None,
        ClesDeLExploitant {
            lenteur_de_sonde: Some(RETARD),
            ..ClesDeLExploitant::default()
        },
    )
    .await;
    let mut client = connecter(&racine, adresse).await;
    authentifier(&mut client, machine, &secrete, 0, 4).await;

    // Le flux des poussées, ouvert d'abord : c'est par lui que le verdict
    // arrivera.
    ams_quic_client::envoyer_une_requete(&mut client, 8, 17, b"/v1/poussees", None, b"").await;
    while client.recu(8).is_empty() {
        client.ecouter().await;
        client.parler().await;
    }
    let annonce = format!(
        r#"{{"machine":"{}","service":"depot","points":[{{"protocole":"tcp","port":{port}}}],"adresses_locales":[]}}"#,
        machine.texte()
    );
    let depart = std::time::Instant::now();
    ams_quic_client::envoyer_avec_media(
        &mut client,
        12,
        20,
        b"/v1/annonce",
        None,
        annonce.as_bytes(),
        b"application/json",
    )
    .await;
    let rendu = ams_quic_client::attendre_la_reponse(&mut client, 12).await;
    assert!(String::from_utf8_lossy(&rendu).contains("en_cours"));
    // Tout est acquitté ; désormais on n'écoute plus qu'en silence.
    acquitter_jusqu_au_silence(&mut client).await;
    assert!(
        depart.elapsed() < RETARD,
        "l'essai n'a rien prouvé : le verdict était déjà là ({:?})",
        depart.elapsed()
    );

    let joignable = |client: &ams_quic_client::Client| {
        String::from_utf8_lossy(client.recu(8)).contains("joignable")
    };
    let vu = ecouter_sans_parler(&mut client, RETARD * 4, joignable).await;
    let apres = depart.elapsed();
    assert!(
        vu.is_some(),
        "aucune poussée en {apres:?} pour un verdict retardé de {RETARD:?} — le verdict \
         attend qu'un paquet réveille la boucle"
    );
    assert!(
        apres < RETARD + std::time::Duration::from_secs(1),
        "la poussée est arrivée {apres:?} après l'annonce, pour un verdict retardé de \
         {RETARD:?}"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn une_fermeture_demandee_par_le_tireur_ferme_sans_attendre() {
    // Le tireur applique une révocation reçue de l'autre racine et nomme la
    // machine dont la connexion doit tomber ici. Avant la 0.21.0, le nom
    // attendait dans son canal le prochain paquet de n'importe qui — le
    // keepalive du tireur d'en face, dix secondes par défaut. L'essai tient le
    // rôle du tireur, et la machine n'écoute qu'en silence.
    let (racine, identite) = banc("fermeture-reveil");
    let (base, fichier) = entrepot("fermeture-reveil");
    let compte = Identifiant::depuis_entropie(Genre::Utilisateur, [0xE8; 16]);
    let machine = Identifiant::depuis_entropie(Genre::Machine, [0xE8; 16]);
    let secrete = asl_cle::CleSecrete::depuis_entropie([0xE8; 32]);
    machine_enrolee(&base, machine, compte, secrete.publique().octets(), TOUT);

    let (rendre, recevoir) = tokio::sync::oneshot::channel();
    let (adresse, dire_stop, tache) = lever_complet(
        identite,
        base,
        asl_proto::Bail::nouveau(10, 30).expect("un bail"),
        asl_auth::Politique::AttestationFacultative,
        Attestations::AUCUNE,
        None,
        ClesDeLExploitant {
            fermetures: Some(rendre),
            ..ClesDeLExploitant::default()
        },
    )
    .await;
    let fermetures = recevoir.await.expect("l'annuaire rend ses fermetures");
    let mut client = connecter(&racine, adresse).await;
    authentifier(&mut client, machine, &secrete, 0, 4).await;
    acquitter_jusqu_au_silence(&mut client).await;
    // Rien ne doit arriver avant la demande : la connexion est calme.
    let calme = ecouter_sans_parler(&mut client, std::time::Duration::from_millis(600), |c| {
        c.ferme().is_some()
    })
    .await;
    assert!(calme.is_none(), "la connexion ne tombe pas d'elle-même");

    fermetures.fermer(machine);
    let fermee = ecouter_sans_parler(&mut client, std::time::Duration::from_secs(3), |c| {
        c.ferme().is_some()
    })
    .await;
    let Some(en) = fermee else {
        panic!(
            "la connexion n'est pas tombée en 3 s — la fermeture attend qu'un paquet réveille \
             la boucle"
        );
    };
    assert!(
        en < std::time::Duration::from_secs(1),
        "la connexion est tombée {en:?} après la demande"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

/// Lève une racine dont chaque lecture d'instantané tombe de cette façon,
/// et y prouve un tireur.
async fn lever_une_racine_en_panne(
    quoi: &str,
    panne: asl_loop_tokio::PanneDInstantane,
) -> (
    ams_quic_client::Client,
    asl_loop_tokio::Confiance,
    SocketAddr,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<Comptes>,
    PathBuf,
) {
    let (racine_tls, identite) = banc(quoi);
    let (base, fichier) = entrepot(quoi);
    base.creer_compte(
        Identifiant::depuis_entropie(Genre::Utilisateur, [0x31; 16]),
        Provenance::Ici,
        None,
    )
    .expect("un compte");
    let notre: &'static asl_cle::CleSecrete =
        Box::leak(Box::new(asl_cle::CleSecrete::depuis_entropie([0xB5; 32])));
    let tireur = asl_cle::CleSecrete::depuis_entropie([0xA6; 32]);
    let (adresse, dire_stop, tache) = lever_complet(
        identite,
        base,
        asl_proto::Bail::nouveau(10, 30).expect("un bail"),
        asl_auth::Politique::AttestationFacultative,
        Attestations::AUCUNE,
        None,
        ClesDeLExploitant {
            pair: Some(tireur.publique()),
            identite: Some(notre),
            panne_d_instantane: Some(panne),
            ..ClesDeLExploitant::default()
        },
    )
    .await;
    let mut pair = connecter(&racine_tls, adresse).await;
    prouver_la_racine(&mut pair, &tireur, 0, 4).await;
    (pair, racine_tls, adresse, dire_stop, tache, fichier)
}

#[tokio::test]
async fn une_lecture_d_instantane_en_faute_ferme_le_flux_vide_et_le_tireur_reprend() {
    // **CE QUE LA DÉCISION 28 PROMET D'UNE FAUTE DE REDB** : la réponse `200`
    // est déjà partie, on ne peut plus dire `500`. Le flux se ferme donc vide,
    // sans cadre de fin — le tireur y lit un instantané tronqué, et redemande.
    // La connexion reste bonne, et le flux de la voie est rendu.
    let (mut pair, racine_tls, adresse, dire_stop, tache, fichier) =
        lever_une_racine_en_panne("instantane-faute", asl_loop_tokio::PanneDInstantane::Faute)
            .await;

    for flux in [8_u64, 12] {
        ams_quic_client::envoyer_une_requete(
            &mut pair,
            flux,
            17,
            b"/v1/pair/instantane",
            None,
            b"",
        )
        .await;
        let corps = ams_quic_client::attendre_la_reponse(&mut pair, flux).await;
        assert_eq!(
            champ(&champs(pair.recu(flux)), b":status"),
            Some(&b"200"[..]),
            "la réponse est partie avant la lecture"
        );
        assert!(
            corps.is_empty(),
            "le flux se ferme vide, sans cadre — donc sans cadre de fin : {corps:?}"
        );
        // Le second passage prouve que le flux de la voie a été RENDU : un
        // flux tenu aurait valu `409` à la reprise du tireur.
    }
    assert_eq!(
        statut_de(&racine_tls, adresse, "/v1/version").await,
        b"200",
        "et la racine sert toujours"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn une_panique_pendant_la_lecture_fait_tomber_la_boucle_comme_avant() {
    // **LA PANIQUE N'EST PAS TUE** : rattrapée sur le fil qui lit, elle voyage
    // avec le résultat et `au_tour` la relance (`resume_unwind`). La boucle
    // tombe donc avec LA MÊME panique — c'est ce qu'elle faisait quand la
    // lecture se faisait chez elle, avant la décision 28. Sans cela, le fil
    // mourrait seul et le flux attendrait pour toujours.
    let (mut pair, _racine_tls, _adresse, _dire_stop, tache, fichier) = lever_une_racine_en_panne(
        "instantane-panique",
        asl_loop_tokio::PanneDInstantane::Panique,
    )
    .await;

    ams_quic_client::envoyer_une_requete(&mut pair, 8, 17, b"/v1/pair/instantane", None, b"").await;
    pair.parler().await;
    let issue = tokio::time::timeout(std::time::Duration::from_secs(5), tache)
        .await
        .expect("la boucle tombe sans attendre qu'un paquet la réveille");
    let Err(chute) = issue else {
        panic!("la boucle a rendu ses comptes : la panique a été tue");
    };
    assert!(chute.is_panic(), "la tâche tombe par panique : {chute}");
    let charge = chute.into_panic();
    assert_eq!(
        charge.downcast_ref::<&str>().copied(),
        Some("panique d'essai pendant la lecture de l'instantané"),
        "et c'est la panique du fil qui lit, relancée telle quelle"
    );
    let _ = std::fs::remove_file(&fichier);
}

// ── Les notifications (`protocole.md` §2.2, 2026-09-25) ─────────────────────
//
// # UN FAUX SERVEUR DE POUSSÉE, EN VRAI HTTPS, ET LA PORTE D'ESSAI
//
// Le réveilleur refuse d'appeler la boucle locale — c'est sa règle la plus
// élémentaire. Pour qu'un envoi atteigne un faux serveur sur `127.0.0.1`,
// ces essais ouvrent la porte d'essai (`Reveilleur::resoudre_pour_un_essai`,
// fonctionnalité `porte-d-essai`, activée par les seules dépendances de
// développement de cette crate) : le nom du point se résout en l'adresse du
// faux serveur, qui échappe au jugement. **Rien d'autre n'est contourné** :
// le TLS se vérifie contre la racine de banc donnée comme `--push-roots`, le
// certificat porte le nom du point (`localhost`), et la requête est celle du
// produit, octet pour octet. Le dernier essai ferme la porte, et le même nom
// est alors refusé par la règle de bouclage.

/// Un faux serveur de poussée : il accepte des connexions TLS sur la boucle
/// locale, lit une requête jusqu'à la fin de ses en-têtes, rend ce statut, et
/// rapporte ce qu'il a lu.
fn faux_serveur_de_poussee(
    chaine: &[u8],
    cle: &[u8],
    statut: &'static str,
) -> (SocketAddr, tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>) {
    use std::io::{Read, Write};

    let config = Arc::new(ams_tls::server_config(chaine, cle).expect("un serveur TLS"));
    let ecoute = std::net::TcpListener::bind("127.0.0.1:0").expect("une écoute TCP");
    let adresse = ecoute.local_addr().expect("une adresse");
    let (rapporter, rapports) = tokio::sync::mpsc::unbounded_channel();
    std::thread::spawn(move || {
        for arrivee in ecoute.incoming() {
            let Ok(tcp) = arrivee else { return };
            let _ = tcp.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let Ok(connexion) = rustls::ServerConnection::new(Arc::clone(&config)) else {
                continue;
            };
            let mut tls = rustls::StreamOwned::new(connexion, tcp);
            let mut requete = Vec::new();
            let mut tampon = [0_u8; 1024];
            while !requete.windows(4).any(|fin| fin == b"\r\n\r\n") {
                match tls.read(&mut tampon) {
                    Ok(0) | Err(_) => break,
                    Ok(lus) => requete.extend_from_slice(&tampon[..lus]),
                }
            }
            let _ =
                tls.write_all(format!("HTTP/1.1 {statut}\r\nContent-Length: 0\r\n\r\n").as_bytes());
            let _ = tls.flush();
            if rapporter.send(requete).is_err() {
                return;
            }
        }
    });
    (adresse, rapports)
}

/// Lève l'annuaire avec un réveilleur, s'il y en a un — le montage du
/// binaire quand `--push-roots` est donné.
async fn lever_avec_reveil(
    identite: &'static asl_cle::CleSecrete,
    entrepot: Arc<Entrepot>,
    reveilleur: Option<asl_loop_tokio::reveil::Reveilleur>,
) -> (
    SocketAddr,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<Comptes>,
) {
    let tls = Arc::new(
        asl_loop_tokio::configuration_d_annuaire(identite).expect("une configuration TLS"),
    );
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("une socket");
    let adresse = socket.local_addr().expect("une adresse");
    let (dire_stop, entendre_stop) = tokio::sync::oneshot::channel();
    let tache = tokio::spawn(async move {
        let tirer = || Some(asl_cle::Defi::depuis_octets([0x5A; 32]));
        let compteur = std::sync::atomic::AtomicU8::new(1);
        let nommer = || {
            let rang = compteur.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Some([rang; 16])
        };
        let bail = asl_proto::Bail::nouveau(10, 30).expect("un bail");
        let mut application = Annuaire::new(
            &entrepot,
            &tirer,
            &nommer,
            asl_auth::Politique::AttestationFacultative,
            Attestations::AUCUNE,
            bail,
            Voie {
                journal: &journaliser,
                ..Voie::AUCUNE
            },
        );
        let reveil = reveilleur.map(|reveilleur| {
            let (dire, entendre) = tokio::sync::mpsc::unbounded_channel();
            application.reveiller_par(dire);
            tokio::spawn(reveilleur.reveiller_sans_fin(entendre))
        });
        let arret = async {
            let _ = entendre_stop.await;
        };
        let comptes = servir_quic(socket, tls, 16, 30_000_000, &mut application, arret)
            .await
            .expect("l'écoute rend ses comptes");
        if let Some(reveil) = reveil {
            reveil.abort();
        }
        comptes
    });
    (adresse, dire_stop, tache)
}

/// Fait tourner ce client jusqu'à ce que ce flux porte ce motif, ou que la
/// patience s'épuise. Rend `true` s'il l'a porté.
async fn attendre_dans_le_flux(
    client: &mut ams_quic_client::Client,
    flux: u64,
    motif: &[u8],
    combien: usize,
) -> bool {
    let depart = std::time::Instant::now();
    while depart.elapsed() < std::time::Duration::from_secs(10) {
        let vus = client
            .recu(flux)
            .windows(motif.len())
            .filter(|fenetre| *fenetre == motif)
            .count();
        if vus >= combien {
            return true;
        }
        client.parler().await;
        client.ecouter().await;
    }
    false
}

/// Ce que le faux serveur a reçu dans ce délai, s'il a reçu quelque chose.
async fn recue_dans(
    rapports: &mut tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    delai: std::time::Duration,
) -> Option<Vec<u8>> {
    tokio::time::timeout(delai, rapports.recv())
        .await
        .ok()
        .flatten()
}

/// Dépose ce point pour cet appareil, sur sa propre connexion.
async fn deposer_un_point(
    client: &mut ams_quic_client::Client,
    flux: u64,
    appareil: Identifiant,
    point: &str,
) {
    let cible = format!("/v1/appareils/{}/poussee", appareil.texte());
    let corps = format!(r#"{{"plateforme":"unifiedpush","point":"{point}"}}"#);
    // `21` est l'index QPACK de `:method: PUT`.
    ams_quic_client::envoyer_avec_media(
        client,
        flux,
        21,
        cible.as_bytes(),
        None,
        corps.as_bytes(),
        b"application/json",
    )
    .await;
    let _ = ams_quic_client::attendre_la_reponse(client, flux).await;
    assert_eq!(
        champ(&champs(client.recu(flux)), b":status"),
        Some(&b"204"[..]),
        "le point est déposé"
    );
}

#[tokio::test]
async fn une_autorisation_ecrite_ici_reveille_le_beneficiaire_et_une_repliquee_non() {
    // ── CE QUE CET ESSAI PROUVE ─────────────────────────────────────────────
    //
    // 1. Une autorisation ÉCRITE ICI réveille le bénéficiaire : un `POST` vide
    //    part vers son point, avec la requête constante du produit, et une
    //    ligne arrive sur son flux `GET /v1/nouvelles`. La réponse au `POST`
    //    n'a rien attendu.
    // 2. **DÉCISION 9** : le point et une autorisation arrivés de l'AUTRE
    //    racine ne font rien partir d'ici — ni envoi, ni ligne. Le point
    //    répliqué sert pourtant : c'est lui que l'autorisation locale réveille.
    // 3. Un second réveil dans la minute ne part pas (le frein par appareil),
    //    mais la ligne du flux, elle, arrive : elle ne coûte rien à personne.
    // 4. Un second flux des nouvelles sur la même connexion : `409`.
    let (racine, identite) = banc("reveil");
    let (autorite, racines_de_poussee, chaine, cle) = poussee("reveil");
    let (base, fichier) = entrepot("reveil");
    let base = Arc::new(base);
    let (point_de_poussee, mut recues) = faux_serveur_de_poussee(&chaine, &cle, "201 Created");
    let reveilleur = asl_loop_tokio::reveil::Reveilleur::nouveau(
        Arc::clone(&base),
        &racines_de_poussee,
        Box::new(journaliser),
    )
    .expect("la racine de banc s'épingle")
    .resoudre_pour_un_essai(point_de_poussee);
    assert_eq!(reveilleur.racines(), 1);
    let (adresse, dire_stop, tache) =
        lever_avec_reveil(identite, Arc::clone(&base), Some(reveilleur)).await;

    let mut alice = connecter(&racine, adresse).await;
    let (compte_a, _appareil_a, _) = creer_un_compte(&mut alice, 0, 0xA2).await;
    let mut bob = connecter(&racine, adresse).await;
    let (compte_b, telephone_b, _) = creer_un_compte(&mut bob, 0, 0xB2).await;

    // ── LE POINT ARRIVE DE L'AUTRE RACINE, ET UNE AUTORISATION AUSSI ────────
    let pair = Identifiant::depuis_entropie(Genre::Annuaire, [0xAA; 16]);
    let estampille = |compteur| asl_registre::Estampille {
        compteur,
        racine: pair,
    };
    let repliquee = |compteur, operation| asl_registre::Cadre::Operation {
        estampille: estampille(compteur),
        operation,
    };
    base.appliquer(
        pair,
        &repliquee(
            1,
            asl_registre::Operation::PointDePoussee {
                appareil: telephone_b,
                enregistrement: asl_registre::PointDePoussee {
                    provenance: Provenance::Ici,
                    estampille: estampille(1),
                    point: asl_registre::PointRange::nouveau("https://localhost/up/bob")
                        .expect("il tient"),
                    cle: None,
                    secret: None,
                },
            },
        ),
        true,
    )
    .expect("le point s'applique");

    // Bob écoute ses nouvelles sur sa connexion tenue.
    ams_quic_client::envoyer_une_requete(&mut bob, 12, 17, b"/v1/nouvelles", None, b"").await;
    let depart = std::time::Instant::now();
    while bob.recu(12).is_empty() && depart.elapsed() < std::time::Duration::from_secs(10) {
        bob.parler().await;
        bob.ecouter().await;
    }
    assert_eq!(
        champ(&champs(bob.recu(12)), b":status"),
        Some(&b"200"[..]),
        "le flux des nouvelles s'ouvre"
    );
    assert!(!bob.fin_recue(12), "et il ne se ferme pas");
    // Un second flux sur la même connexion : un par connexion.
    ams_quic_client::envoyer_une_requete(&mut bob, 16, 17, b"/v1/nouvelles", None, b"").await;
    let _ = ams_quic_client::attendre_la_reponse(&mut bob, 16).await;
    assert_eq!(
        champ(&champs(bob.recu(16)), b":status"),
        Some(&b"409"[..]),
        "un flux des nouvelles par connexion"
    );

    let autorisation_repliquee = Identifiant::depuis_entropie(Genre::Autorisation, [0xAA; 16]);
    base.appliquer(
        pair,
        &repliquee(
            2,
            asl_registre::Operation::Autorisation {
                autorisation: autorisation_repliquee,
                enregistrement: asl_registre::Autorisation {
                    provenance: Provenance::Ici,
                    estampille: estampille(2),
                    par: compte_a,
                    a: compte_b,
                    portee: asl_registre::Portee::ToutLeCompte,
                    revoquee: false,
                    etiquette: nom_de_machine("chez l'autre"),
                },
            },
        ),
        true,
    )
    .expect("l'autorisation s'applique");
    assert!(
        !attendre_dans_le_flux(&mut bob, 12, b"autorisation", 1).await,
        "une autorisation répliquée n'écrit rien sur le flux (décision 9)"
    );
    assert_eq!(
        recue_dans(&mut recues, std::time::Duration::from_millis(500)).await,
        None,
        "une autorisation répliquée ne réveille personne d'ici (décision 9)"
    );

    // ── ALICE AUTORISE BOB, ICI ─────────────────────────────────────────────
    let demande = format!(
        r#"{{"a":"{}","portee":"tout","etiquette":"banc"}}"#,
        compte_b.texte()
    );
    let (statut, rendu) = poster(
        &mut alice,
        12,
        b"/v1/autorisations",
        demande.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201", "{}", String::from_utf8_lossy(&rendu));

    let requete = recue_dans(&mut recues, std::time::Duration::from_secs(10))
        .await
        .expect("le point répliqué est réveillé par l'autorisation locale");
    assert_eq!(
        String::from_utf8_lossy(&requete),
        "POST /up/bob HTTP/1.1\r\nHost: localhost\r\nTTL: 86400\r\nTopic: nouvelles\r\n\
         Urgency: normal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        "la requête constante, et un corps vide"
    );
    assert!(
        attendre_dans_le_flux(&mut bob, 12, b"{\"quoi\":\"autorisation\"}\n", 1).await,
        "une ligne sur le flux des nouvelles : {:?}",
        String::from_utf8_lossy(bob.recu(12))
    );

    // ── UNE SECONDE DANS LA MINUTE : LA LIGNE, PAS L'ENVOI ──────────────────
    let demande = format!(
        r#"{{"a":"{}","portee":"tout","etiquette":"encore"}}"#,
        compte_b.texte()
    );
    let (statut, _) = poster(
        &mut alice,
        16,
        b"/v1/autorisations",
        demande.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201");
    assert!(
        attendre_dans_le_flux(&mut bob, 12, b"{\"quoi\":\"autorisation\"}\n", 2).await,
        "la seconde ligne arrive"
    );
    assert_eq!(
        recue_dans(&mut recues, std::time::Duration::from_secs(1)).await,
        None,
        "un appareil se réveille une fois par minute"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
    let _ = std::fs::remove_dir_all(&autorite);
}

#[tokio::test]
async fn un_point_mort_et_une_adresse_de_bouclage_se_journalisent() {
    // ── CE QUE CET ESSAI PROUVE ─────────────────────────────────────────────
    //
    // Les deux lignes qu'un exploitant doit voir en premier (§2.2, « Échec ») :
    // un point qui répond `410` est dit mort, avec l'appareil et le statut ;
    // et un point dont le nom mène à la boucle locale est refusé AVANT toute
    // connexion — ici sans porte d'essai : `localhost` se résout par le
    // système, et la règle de bouclage le refuse.
    let (racine, identite) = banc("reveil-journal");
    let (autorite, racines_de_poussee, chaine, cle) = poussee("reveil-journal");

    // ── 410 ─────────────────────────────────────────────────────────────────
    let (base, fichier) = entrepot("reveil-mort");
    let base = Arc::new(base);
    let (point_de_poussee, mut recues) = faux_serveur_de_poussee(&chaine, &cle, "410 Gone");
    let reveilleur = asl_loop_tokio::reveil::Reveilleur::nouveau(
        Arc::clone(&base),
        &racines_de_poussee,
        Box::new(journaliser),
    )
    .expect("la racine de banc s'épingle")
    .resoudre_pour_un_essai(point_de_poussee);
    let (adresse, dire_stop, tache) =
        lever_avec_reveil(identite, Arc::clone(&base), Some(reveilleur)).await;
    let mut alice = connecter(&racine, adresse).await;
    let _ = creer_un_compte(&mut alice, 0, 0xA3).await;
    let mut bob = connecter(&racine, adresse).await;
    let (compte_b, telephone_b, _) = creer_un_compte(&mut bob, 0, 0xB3).await;
    deposer_un_point(&mut bob, 12, telephone_b, "https://localhost/up/mort").await;
    let demande = format!(
        r#"{{"a":"{}","portee":"tout","etiquette":"x"}}"#,
        compte_b.texte()
    );
    let (statut, _) = poster(
        &mut alice,
        12,
        b"/v1/autorisations",
        demande.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201");
    assert!(
        recue_dans(&mut recues, std::time::Duration::from_secs(10))
            .await
            .is_some(),
        "l'envoi part"
    );
    let mort = format!("point mort — appareil {telephone_b}, statut 410");
    let mut vu = false;
    for _ in 0..50_u32 {
        vu = JOURNAL
            .lock()
            .expect("le journal")
            .iter()
            .any(|ligne| ligne.contains(&mort));
        if vu {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(vu, "le journal dit le point mort : {mort}");
    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);

    // ── LA BOUCLE LOCALE, SANS PORTE D'ESSAI ────────────────────────────────
    let (base, fichier) = entrepot("reveil-bouclage");
    let base = Arc::new(base);
    let reveilleur = asl_loop_tokio::reveil::Reveilleur::nouveau(
        Arc::clone(&base),
        &racines_de_poussee,
        Box::new(journaliser),
    )
    .expect("la racine de banc s'épingle");
    let (adresse, dire_stop, tache) =
        lever_avec_reveil(identite, Arc::clone(&base), Some(reveilleur)).await;
    let mut alice = connecter(&racine, adresse).await;
    let _ = creer_un_compte(&mut alice, 0, 0xA4).await;
    let mut bob = connecter(&racine, adresse).await;
    let (compte_b, telephone_b, _) = creer_un_compte(&mut bob, 0, 0xB4).await;
    deposer_un_point(&mut bob, 12, telephone_b, "https://localhost/up/interne").await;
    let demande = format!(
        r#"{{"a":"{}","portee":"tout","etiquette":"x"}}"#,
        compte_b.texte()
    );
    let (statut, _) = poster(
        &mut alice,
        12,
        b"/v1/autorisations",
        demande.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201");
    let refus = format!(
        "réveil refusé par les règles d'adresse — appareil {telephone_b}, hôte localhost, \
         règle « bouclage »"
    );
    let mut vu = false;
    for _ in 0..50_u32 {
        vu = JOURNAL
            .lock()
            .expect("le journal")
            .iter()
            .any(|ligne| ligne.contains(&refus));
        if vu {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(vu, "le journal dit le refus, l'hôte et la règle : {refus}");
    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
    let _ = std::fs::remove_dir_all(&autorite);
}

// ── Ce qu'une requête écrit part avec sa réponse (décision 29) ─────────────

/// L'écart au-delà duquel ce qu'une écriture dépose n'est PAS parti dans le
/// même lot d'émission que sa réponse.
///
/// # POURQUOI CE SEUIL SÉPARE LES DEUX CAS SANS DÉPENDRE DE LA MACHINE
///
/// Avant la décision 29, ce qu'une requête déposait attendait le tour suivant.
/// Les essais ci-dessous font taire tout le monde : ce tour ne peut donc venir
/// que d'une échéance, et la plus proche est la retransmission de la réponse,
/// qui compte l'`max_ack_delay` que la pile annonce (25 ms,
/// `ams_quic_tls::ACQUITTEMENT_MAX_MS`) — une borne BASSE, qu'aucune charge
/// n'avance. Mesuré sur carbon le 2026-09-26, défaut réintroduit : 1,5 s pour
/// les trois essais, l'estimation de départ du RTT pesant encore sur la
/// retransmission. Dans le même lot, l'écart est celui de deux lectures de
/// socket — 0,25 à 1,1 ms mesurés : l'essai tourne sur une seule tâche, et le
/// serveur a tout émis avant qu'elle ne reprenne la main.
const MEME_LOT: std::time::Duration = std::time::Duration::from_millis(20);

/// Écoute sans rien dire jusqu'à la fin de la réponse sur ce flux.
async fn la_reponse_sans_parler(client: &mut ams_quic_client::Client, flux: u64) {
    let depart = std::time::Instant::now();
    while !client.fin_recue(flux) {
        assert!(
            depart.elapsed() < std::time::Duration::from_secs(10),
            "la réponse sur le flux {flux} n'est pas arrivée en 10 s"
        );
        client.ecouter().await;
    }
}

#[tokio::test]
async fn une_autorisation_ecrit_la_ligne_des_nouvelles_avec_sa_reponse() {
    // Bob écoute ses nouvelles ; Alice l'autorise, puis tout le monde se tait.
    // La ligne doit arriver avec le `201` d'Alice, et non à la première
    // retransmission.
    let (racine, identite) = banc("ligne-meme-lot");
    let (base, fichier) = entrepot("ligne-meme-lot");
    let (adresse, dire_stop, tache) = lever_avec_reveil(identite, Arc::new(base), None).await;

    let mut alice = connecter(&racine, adresse).await;
    let _ = creer_un_compte(&mut alice, 0, 0xA3).await;
    let mut bob = connecter(&racine, adresse).await;
    let (compte_b, _, _) = creer_un_compte(&mut bob, 0, 0xB3).await;
    ams_quic_client::envoyer_une_requete(&mut bob, 12, 17, b"/v1/nouvelles", None, b"").await;
    let depart = std::time::Instant::now();
    while bob.recu(12).is_empty() && depart.elapsed() < std::time::Duration::from_secs(10) {
        bob.parler().await;
        bob.ecouter().await;
    }
    assert_eq!(champ(&champs(bob.recu(12)), b":status"), Some(&b"200"[..]));
    acquitter_jusqu_au_silence(&mut bob).await;
    acquitter_jusqu_au_silence(&mut alice).await;

    let demande = format!(
        r#"{{"a":"{}","portee":"tout","etiquette":"meme-lot"}}"#,
        compte_b.texte()
    );
    ams_quic_client::envoyer_avec_media(
        &mut alice,
        8,
        20,
        b"/v1/autorisations",
        None,
        demande.as_bytes(),
        b"application/json",
    )
    .await;
    la_reponse_sans_parler(&mut alice, 8).await;
    assert_eq!(champ(&champs(alice.recu(8)), b":status"), Some(&b"201"[..]));
    let ligne = ecouter_sans_parler(&mut bob, std::time::Duration::from_secs(3), |bob| {
        bob.recu(12)
            .windows(12)
            .any(|fenetre| fenetre == b"autorisation")
    })
    .await
    .expect("la ligne arrive");
    journaliser(&format!(
        "ligne des nouvelles, après la réponse : {ligne:?}"
    ));
    assert!(
        ligne < MEME_LOT,
        "la ligne est arrivée {ligne:?} après la réponse — elle a attendu le tour suivant"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn une_operation_ecrite_part_au_pair_avec_sa_reponse() {
    // Le pair tient son flux des opérations ; Alice déclare une machine, puis
    // tout le monde se tait. L'opération doit partir au pair avec le `201`.
    let (racine, identite) = banc("operation-meme-lot");
    let (base, fichier) = entrepot("operation-meme-lot");
    let tireur = asl_cle::CleSecrete::depuis_entropie([0xC5; 32]);
    let (adresse, dire_stop, tache) = lever_complet(
        identite,
        base,
        asl_proto::Bail::nouveau(10, 30).expect("un bail"),
        asl_auth::Politique::AttestationFacultative,
        Attestations::AUCUNE,
        None,
        ClesDeLExploitant {
            pair: Some(tireur.publique()),
            ..ClesDeLExploitant::default()
        },
    )
    .await;

    let mut alice = connecter(&racine, adresse).await;
    let _ = creer_un_compte(&mut alice, 0, 0xA5).await;
    let mut pair = connecter(&racine, adresse).await;
    prouver_la_racine(&mut pair, &tireur, 0, 4).await;
    ams_quic_client::envoyer_une_requete(
        &mut pair,
        8,
        17,
        b"/v1/pair/operations?apres=0",
        None,
        b"",
    )
    .await;
    let depart = std::time::Instant::now();
    while pair.recu(8).is_empty() && depart.elapsed() < std::time::Duration::from_secs(10) {
        pair.parler().await;
        pair.ecouter().await;
    }
    assert_eq!(champ(&champs(pair.recu(8)), b":status"), Some(&b"200"[..]));
    acquitter_jusqu_au_silence(&mut pair).await;
    acquitter_jusqu_au_silence(&mut alice).await;
    assert!(!pair.fin_recue(8), "le flux des opérations reste tenu");
    let avant = pair.recu(8).len();

    ams_quic_client::envoyer_avec_media(
        &mut alice,
        8,
        20,
        b"/v1/machines",
        None,
        br#"{"nom":"grenier","capacites":["annonce"]}"#,
        b"application/json",
    )
    .await;
    la_reponse_sans_parler(&mut alice, 8).await;
    assert_eq!(champ(&champs(alice.recu(8)), b":status"), Some(&b"201"[..]));
    let poussee = ecouter_sans_parler(&mut pair, std::time::Duration::from_secs(3), |pair| {
        pair.recu(8).len() > avant
    })
    .await
    .expect("l'opération part au pair");
    journaliser(&format!(
        "opération chez le pair, après la réponse : {poussee:?}"
    ));
    assert!(
        poussee < MEME_LOT,
        "l'opération est partie {poussee:?} après la réponse — elle a attendu le tour suivant"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn une_cle_revoquee_ferme_la_connexion_du_daemon_avec_la_reponse() {
    // Le daemon tient sa connexion ; son propriétaire révoque sa clé depuis
    // une autre, puis tout le monde se tait. La connexion du daemon doit
    // tomber avec le `204`, et celle qui a révoqué, elle, rester debout.
    let (racine, identite) = banc("fermeture-meme-lot");
    let (base, fichier) = entrepot("fermeture-meme-lot");
    let base = Arc::new(base);
    let (adresse, dire_stop, tache) = lever_avec_reveil(identite, Arc::clone(&base), None).await;

    let mut alice = connecter(&racine, adresse).await;
    let (compte_a, _, _) = creer_un_compte(&mut alice, 0, 0xA6).await;
    let machine = Identifiant::depuis_entropie(Genre::Machine, [0xA6; 16]);
    let secrete = asl_cle::CleSecrete::depuis_entropie([0xA6; 32]);
    machine_enrolee(&base, machine, compte_a, secrete.publique().octets(), TOUT);
    let mut daemon = connecter(&racine, adresse).await;
    authentifier(&mut daemon, machine, &secrete, 0, 4).await;
    acquitter_jusqu_au_silence(&mut daemon).await;
    acquitter_jusqu_au_silence(&mut alice).await;

    let cible = format!("/v1/machines/{}/cle", machine.texte());
    // `16` est l'index QPACK de `:method: DELETE`.
    ams_quic_client::envoyer_une_requete(&mut alice, 8, 16, cible.as_bytes(), None, b"").await;
    la_reponse_sans_parler(&mut alice, 8).await;
    assert_eq!(champ(&champs(alice.recu(8)), b":status"), Some(&b"204"[..]));
    let fermee = ecouter_sans_parler(&mut daemon, std::time::Duration::from_secs(3), |daemon| {
        daemon.ferme().is_some()
    })
    .await
    .expect("la connexion du daemon tombe");
    journaliser(&format!(
        "fermeture du daemon, après la réponse : {fermee:?}"
    ));
    assert!(
        fermee < MEME_LOT,
        "la connexion est tombée {fermee:?} après la réponse — elle a attendu le tour suivant"
    );
    assert!(alice.ferme().is_none(), "celle qui a révoqué reste debout");

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

// ── Les domaines (`protocole.md` §2.2, 2026-09-26) ──────────────────────────

/// Un `GET` sur cette cible, et le statut et le corps de la réponse.
async fn lire_json(
    client: &mut ams_quic_client::Client,
    flux: u64,
    cible: &[u8],
) -> (Vec<u8>, String) {
    ams_quic_client::envoyer_une_requete(client, flux, 17, cible, None, b"").await;
    let rendu = ams_quic_client::attendre_la_reponse(client, flux).await;
    let statut = champ(&champs(client.recu(flux)), b":status")
        .expect("un statut")
        .to_vec();
    (statut, String::from_utf8_lossy(&rendu).into_owned())
}

/// Un `PUT` JSON, et le statut. `21` est l'index QPACK de `:method: PUT`.
async fn poser_json(
    client: &mut ams_quic_client::Client,
    flux: u64,
    cible: &[u8],
    corps: &[u8],
) -> Vec<u8> {
    ams_quic_client::envoyer_avec_media(client, flux, 21, cible, None, corps, b"application/json")
        .await;
    let _ = ams_quic_client::attendre_la_reponse(client, flux).await;
    champ(&champs(client.recu(flux)), b":status")
        .expect("un statut")
        .to_vec()
}

/// Un `DELETE`, et le statut. `16` est l'index QPACK de `:method: DELETE`.
async fn retirer(client: &mut ams_quic_client::Client, flux: u64, cible: &[u8]) -> Vec<u8> {
    ams_quic_client::envoyer_une_requete(client, flux, 16, cible, None, b"").await;
    let _ = ams_quic_client::attendre_la_reponse(client, flux).await;
    champ(&champs(client.recu(flux)), b":status")
        .expect("un statut")
        .to_vec()
}

#[tokio::test]
async fn les_domaines_se_creent_se_cherchent_rangent_des_machines_et_gardent_le_dernier() {
    let (racine, identite) = banc("domaines-api");
    let (base, fichier) = entrepot("domaines-api");
    let (adresse, dire_stop, tache) = lever(identite, base).await;

    // ── A : SON PREMIER DOMAINE, NÉ AVEC LE COMPTE ──────────────────────────
    let mut alice = connecter(&racine, adresse).await;
    let (compte_a, _, _) = creer_un_compte(&mut alice, 0, 0xA1).await;
    let premier_a = asl_registre::premier_domaine(compte_a);
    let (statut, liste) = lire_json(&mut alice, 8, b"/v1/domaines").await;
    assert_eq!(statut, b"200", "{liste}");
    assert!(liste.contains(premier_a.texte().as_str()), "{liste}");
    assert!(
        liste.contains("\"heberge_par\":\"racines\"")
            && liste.contains("\"droits\":[\"administrer\",\"rattacher\",\"voir\",\"localiser\"]"),
        "{liste}"
    );

    // Un second, avec un alias écrit décomposé : il se range en NFC.
    let (statut, rendu) = poster(
        &mut alice,
        12,
        b"/v1/domaines",
        "{\"alias\":\"Maison e\u{0301}te\u{0301}\"}".as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201", "{}", String::from_utf8_lossy(&rendu));
    let maison_a = Identifiant::analyser(&valeur_json(&rendu, "domaine")).expect("un domaine");
    assert_eq!(maison_a.genre(), Genre::Domaine);
    let cible_maison_a = format!("/v1/domaines/{}", maison_a.texte().as_str());
    let (statut, detail) = lire_json(&mut alice, 16, cible_maison_a.as_bytes()).await;
    assert_eq!(statut, b"200", "{detail}");
    assert!(detail.contains("\"alias\":\"Maison été\""), "{detail}");
    assert!(detail.contains("\"machines\":[]"), "{detail}");

    // Un corps qu'on ne sait pas lire, un alias qu'on ne peut pas ranger :
    // `400`.
    let (statut, _) = poster(&mut alice, 20, b"/v1/domaines", b"[]", b"application/json").await;
    assert_eq!(statut, b"400");
    let trop = format!("{{\"alias\":\"{}\"}}", "a".repeat(65));
    let (statut, _) = poster(
        &mut alice,
        24,
        b"/v1/domaines",
        trop.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"400");

    // ── B : LE MÊME ALIAS — ÉCRIT DÉCOMPOSÉ ─────────────────────────────────
    let mut bob = connecter(&racine, adresse).await;
    let (compte_b, _, _) = creer_un_compte(&mut bob, 0, 0xB1).await;
    let (statut, rendu) = poster(
        &mut bob,
        8,
        b"/v1/domaines",
        "{\"alias\":\"Maison e\u{301}te\u{301}\"}".as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201", "{}", String::from_utf8_lossy(&rendu));
    let maison_b = Identifiant::analyser(&valeur_json(&rendu, "domaine")).expect("un domaine");

    // La recherche les rend tous les deux — une LISTE, sans propriétaire :
    // le NFC fait des deux écritures une seule.
    let (statut, trouves) =
        lire_json(&mut bob, 12, b"/v1/domaines?alias=Maison%20%C3%A9t%C3%A9").await;
    assert_eq!(statut, b"200", "{trouves}");
    assert!(
        trouves.contains(maison_a.texte().as_str()) && trouves.contains(maison_b.texte().as_str()),
        "{trouves}"
    );
    // **La casse compte** (décision 45) : « maison été » ne trouve rien.
    let (statut, casse) =
        lire_json(&mut bob, 16, b"/v1/domaines?alias=maison%20%C3%A9t%C3%A9").await;
    assert_eq!((statut.as_slice(), casse.as_str()), (&b"200"[..], "[]"));
    assert!(trouves.contains("\"autorite\":\"racines\""), "{trouves}");
    assert!(
        !trouves.contains(compte_a.texte().as_str()) && !trouves.contains("proprietaire"),
        "une recherche ne rend ni propriétaire ni machine : {trouves}"
    );
    // Rien ne porte « Maisons » : une liste vide, et `200`.
    let (statut, vide) = lire_json(&mut bob, 20, b"/v1/domaines?alias=Maisons").await;
    assert_eq!((statut.as_slice(), vide.as_str()), (&b"200"[..], "[]"));
    // Sans preuve, rien.
    assert_eq!(
        statut_de(&racine, adresse, "/v1/domaines?alias=Maison").await,
        b"401"
    );

    // Le domaine d'un autre n'existe pas pour qui le demande.
    let cible_maison_b = format!("/v1/domaines/{}", maison_b.texte().as_str());
    let (statut, _) = lire_json(&mut alice, 28, cible_maison_b.as_bytes()).await;
    assert_eq!(statut, b"404");
    assert_eq!(
        retirer(&mut alice, 32, cible_maison_b.as_bytes()).await,
        b"404"
    );
    let alias_maison_b = format!("{cible_maison_b}/alias");
    assert_eq!(
        poser_json(
            &mut alice,
            36,
            alias_maison_b.as_bytes(),
            br#"{"alias":"x"}"#
        )
        .await,
        b"404"
    );

    // ── RANGER UNE MACHINE ──────────────────────────────────────────────────
    let (statut, rendu) = poster(
        &mut alice,
        40,
        b"/v1/machines",
        br#"{"nom":"grenier","capacites":["annonce"]}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201");
    let machine = Identifiant::analyser(&valeur_json(&rendu, "machine")).expect("une machine");
    let cible_machine = format!("/v1/machines/{}/domaine", machine.texte().as_str());
    let vers_maison_a = format!("{{\"domaine\":\"{}\"}}", maison_a.texte().as_str());
    assert_eq!(
        poser_json(
            &mut alice,
            44,
            cible_machine.as_bytes(),
            vers_maison_a.as_bytes()
        )
        .await,
        b"204"
    );
    let (_, detail) = lire_json(&mut alice, 48, cible_maison_a.as_bytes()).await;
    assert!(
        detail.contains(machine.texte().as_str()) && detail.contains("\"nom\":\"grenier\""),
        "{detail}"
    );
    // Dans le domaine d'un autre : `403`. La machine d'un autre : `404`.
    let vers_maison_b = format!("{{\"domaine\":\"{}\"}}", maison_b.texte().as_str());
    assert_eq!(
        poser_json(
            &mut alice,
            52,
            cible_machine.as_bytes(),
            vers_maison_b.as_bytes()
        )
        .await,
        b"403"
    );
    assert_eq!(
        poser_json(
            &mut bob,
            24,
            cible_machine.as_bytes(),
            vers_maison_b.as_bytes()
        )
        .await,
        b"404"
    );
    // Un corps qui ne nomme pas un domaine : `400`. Un domaine qui n'existe
    // pas : `404`.
    assert_eq!(
        poser_json(
            &mut alice,
            56,
            cible_machine.as_bytes(),
            br#"{"domaine":"x"}"#
        )
        .await,
        b"400"
    );
    let inconnu = format!(
        "{{\"domaine\":\"{}\"}}",
        Identifiant::depuis_entropie(Genre::Domaine, [0x77; 16])
            .texte()
            .as_str()
    );
    assert_eq!(
        poser_json(&mut alice, 60, cible_machine.as_bytes(), inconnu.as_bytes()).await,
        b"404"
    );

    // ── L'ALIAS CHANGE, PUIS PART ───────────────────────────────────────────
    let alias_maison_a = format!("{cible_maison_a}/alias");
    assert_eq!(
        poser_json(
            &mut alice,
            64,
            alias_maison_a.as_bytes(),
            br#"{"alias":"Bureau"}"#
        )
        .await,
        b"204"
    );
    assert_eq!(
        poser_json(
            &mut alice,
            68,
            alias_maison_a.as_bytes(),
            br#"{"alias":""}"#
        )
        .await,
        b"400"
    );
    let (_, trouves) =
        lire_json(&mut alice, 72, b"/v1/domaines?alias=Maison%20%C3%A9t%C3%A9").await;
    assert!(
        !trouves.contains(maison_a.texte().as_str()) && trouves.contains(maison_b.texte().as_str()),
        "{trouves}"
    );
    assert_eq!(
        retirer(&mut alice, 76, alias_maison_a.as_bytes()).await,
        b"204"
    );
    let (_, detail) = lire_json(&mut alice, 80, cible_maison_a.as_bytes()).await;
    assert!(!detail.contains("\"alias\""), "{detail}");

    // ── LA MACHINE SORT, LE PREMIER PART, LE DERNIER RESTE ──────────────────
    assert_eq!(
        retirer(&mut alice, 84, cible_machine.as_bytes()).await,
        b"204"
    );
    let cible_premier_a = format!("/v1/domaines/{}", premier_a.texte().as_str());
    assert_eq!(
        retirer(&mut alice, 88, cible_premier_a.as_bytes()).await,
        b"204"
    );
    let (_, liste) = lire_json(&mut alice, 92, b"/v1/domaines").await;
    assert!(
        !liste.contains(premier_a.texte().as_str()) && liste.contains(maison_a.texte().as_str()),
        "{liste}"
    );
    assert_eq!(
        retirer(&mut alice, 96, cible_maison_a.as_bytes()).await,
        b"409",
        "un compte a toujours au moins un domaine"
    );
    let _ = compte_b;

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

// ── Les alias et les noms (0.26.0, décisions 45 à 47) ───────────────────────

#[tokio::test]
async fn les_alias_sont_sensibles_a_la_casse_et_le_nom_d_une_machine_est_un_nom_d_hote() {
    let (racine, identite) = banc("alias-et-noms");
    let (base, fichier) = entrepot("alias-et-noms");
    let (adresse, dire_stop, tache) = lever(identite, base).await;

    // ── L'ALIAS DE COMPTE : UNIQUE, MAIS « Thierry » N'EST PAS « thierry » ──
    let mut alice = connecter(&racine, adresse).await;
    let (compte_a, _, _) = creer_un_compte(&mut alice, 0, 0xA7).await;
    let mut bob = connecter(&racine, adresse).await;
    let (compte_b, _, _) = creer_un_compte(&mut bob, 0, 0xB7).await;
    assert_eq!(
        poser_json(&mut alice, 8, b"/v1/alias", br#"{"alias":"Thierry"}"#).await,
        b"204"
    );
    assert_eq!(
        poser_json(&mut bob, 8, b"/v1/alias", br#"{"alias":"thierry"}"#).await,
        b"204",
        "une autre casse est un autre alias"
    );
    let (statut, qui) = lire_json(&mut bob, 12, b"/v1/alias/Thierry").await;
    assert_eq!(statut, b"200", "{qui}");
    assert!(qui.contains(compte_a.texte().as_str()), "{qui}");
    let (_, qui) = lire_json(&mut bob, 16, b"/v1/alias/thierry").await;
    assert!(qui.contains(compte_b.texte().as_str()), "{qui}");
    // De l'UTF-8, rangé en NFC, résolu par la requête — écrit décomposé.
    assert_eq!(
        poser_json(
            &mut alice,
            12,
            b"/v1/alias",
            "{\"alias\":\"Thérèse\"}".as_bytes()
        )
        .await,
        b"204"
    );
    let (statut, qui) = lire_json(&mut bob, 20, b"/v1/alias?alias=The%CC%81re%CC%80se").await;
    assert_eq!(statut, b"200", "{qui}");
    assert!(qui.contains(compte_a.texte().as_str()), "{qui}");
    let (statut, _) = lire_json(&mut bob, 24, b"/v1/alias?alias=TH%C3%89R%C3%88SE").await;
    assert_eq!(statut, b"404", "la casse compte");
    // Un alias qui ressemble à un `u-…` ne se pose pas.
    assert_eq!(
        poser_json(&mut alice, 16, b"/v1/alias", br#"{"alias":"u-thierry"}"#).await,
        b"400"
    );

    // ── LE NOM D'UNE MACHINE : UN NOM D'HÔTE, EN MINUSCULES ─────────────────
    let (statut, _) = poster(
        &mut alice,
        20,
        b"/v1/machines",
        "{\"nom\":\"Salle à manger\",\"capacites\":[]}".as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"400", "un nom qui ne peut pas servir de hostname");
    let (statut, rendu) = poster(
        &mut alice,
        24,
        b"/v1/machines",
        br#"{"nom":"Grenier","capacites":[]}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201", "{}", String::from_utf8_lossy(&rendu));
    let machine = Identifiant::analyser(&valeur_json(&rendu, "machine")).expect("une machine");
    let (_, liste) = lire_json(&mut alice, 28, b"/v1/machines").await;
    assert!(liste.contains("\"nom\":\"grenier\""), "{liste}");
    assert!(!liste.contains("\"alias\""), "{liste}");

    // ── L'ALIAS D'UNE MACHINE : TOUT AUTRE CHOSE QU'UN NOM ──────────────────
    let cible = format!("/v1/machines/{}/alias", machine.texte().as_str());
    assert_eq!(
        poser_json(
            &mut alice,
            32,
            cible.as_bytes(),
            "{\"alias\":\"Le Grenier — NAS.maison\"}".as_bytes()
        )
        .await,
        b"204"
    );
    let (_, liste) = lire_json(&mut alice, 36, b"/v1/machines").await;
    assert!(
        liste.contains("\"nom\":\"grenier\",\"alias\":\"Le Grenier — NAS.maison\""),
        "{liste}"
    );
    // Rangée dans un domaine, elle garde son alias dans le détail.
    let premier = asl_registre::premier_domaine(compte_a);
    let vers = format!("{{\"domaine\":\"{}\"}}", premier.texte().as_str());
    let rattacher = format!("/v1/machines/{}/domaine", machine.texte().as_str());
    assert_eq!(
        poser_json(&mut alice, 40, rattacher.as_bytes(), vers.as_bytes()).await,
        b"204"
    );
    let detail = format!("/v1/domaines/{}", premier.texte().as_str());
    let (_, detail) = lire_json(&mut alice, 44, detail.as_bytes()).await;
    assert!(
        detail.contains("\"alias\":\"Le Grenier — NAS.maison\""),
        "{detail}"
    );
    // La machine d'un autre : `404`. Un alias vide : `400`.
    assert_eq!(
        poser_json(&mut bob, 28, cible.as_bytes(), br#"{"alias":"x"}"#).await,
        b"404"
    );
    assert_eq!(
        poser_json(&mut alice, 48, cible.as_bytes(), br#"{"alias":""}"#).await,
        b"400"
    );
    // Retiré : il ne se rend plus.
    assert_eq!(retirer(&mut alice, 52, cible.as_bytes()).await, b"204");
    let (_, liste) = lire_json(&mut alice, 56, b"/v1/machines").await;
    assert!(!liste.contains("\"alias\""), "{liste}");

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

// ── Les groupes (`protocole.md` §2.2, 2026-09-27) ───────────────────────────

/// Le corps d'un exploitant : `o ‖ signature`, et le compte s'il le nomme.
fn corps_d_exploitant(
    secrete: &asl_cle::CleSecrete,
    defi: &asl_cle::Defi,
    liaison: &asl_cle::LiaisonDeCanal,
    compte: Option<Identifiant>,
) -> Vec<u8> {
    let mut corps = vec![b'o'];
    corps.extend_from_slice(secrete.signer_l_exploitant(defi, liaison).octets());
    if let Some(compte) = compte {
        corps.push(b'u');
        corps.extend_from_slice(compte.octets());
    }
    corps
}

#[tokio::test]
async fn les_groupes_administrent_un_domaine_et_les_racines_se_nomment_sous_la_cle() {
    let (racine, identite) = banc("groupes-api");
    let (base, fichier) = entrepot("groupes-api");
    let bail = asl_proto::Bail::nouveau(10, 30).expect("un bail");
    let secrete = asl_cle::CleSecrete::depuis_entropie([0x0E; 32]);
    let (adresse, dire_stop, tache) = lever_complet(
        identite,
        base,
        bail,
        asl_auth::Politique::AttestationFacultative,
        Attestations::AUCUNE,
        None,
        ClesDeLExploitant {
            exploitant: Some(secrete.publique()),
            ..ClesDeLExploitant::default()
        },
    )
    .await;

    let mut alice = connecter(&racine, adresse).await;
    let (compte_a, _, _) = creer_un_compte(&mut alice, 0, 0xA1).await;
    let mut bob = connecter(&racine, adresse).await;
    let (compte_b, _, _) = creer_un_compte(&mut bob, 0, 0xB1).await;
    let mut carole = connecter(&racine, adresse).await;
    let (_compte_c, _, _) = creer_un_compte(&mut carole, 0, 0xC1).await;

    let domaine_a = asl_registre::premier_domaine(compte_a);
    let admins_a = asl_registre::groupe_d_administrateurs(domaine_a);
    let personnel_b = asl_registre::groupe_personnel(compte_b);

    // ── SES GROUPES DÉDUITS, NÉS AVEC LE COMPTE ET LE DOMAINE ───────────────
    let (statut, liste) = lire_json(&mut alice, 8, b"/v1/groupes").await;
    assert_eq!(statut, b"200", "{liste}");
    assert!(
        liste.contains(&format!(
            "\"groupe\":\"{}\",\"domaine\":\"{}\",\"sorte\":\"administrateurs\",\"membre\":true",
            admins_a.texte().as_str(),
            domaine_a.texte().as_str()
        )),
        "{liste}"
    );
    assert!(
        liste.contains(&format!(
            "\"groupe\":\"{}\",\"domaine\":null,\"sorte\":\"personnel\",\"membre\":true",
            asl_registre::groupe_personnel(compte_a).texte().as_str()
        )),
        "{liste}"
    );

    // ── UN GROUPE CRÉÉ, QUE BOB NE VOIT PAS ─────────────────────────────────
    let cible_groupes = format!("/v1/domaines/{}/groupes", domaine_a.texte().as_str());
    let (statut, rendu) = poster(
        &mut alice,
        12,
        cible_groupes.as_bytes(),
        br#"{"etiquette":"Famille"}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201", "{}", String::from_utf8_lossy(&rendu));
    let famille = Identifiant::analyser(&valeur_json(&rendu, "groupe")).expect("un groupe");
    assert_eq!(famille.genre(), Genre::Ensemble);
    let cible_famille = format!("/v1/groupes/{}", famille.texte().as_str());
    let (statut, _) = lire_json(&mut bob, 8, cible_famille.as_bytes()).await;
    assert_eq!(
        statut, b"404",
        "ni membre ni administrateur : il n'existe pas"
    );
    // Bob ne crée rien dans le domaine d'Alice.
    let (statut, _) = poster(
        &mut bob,
        12,
        cible_groupes.as_bytes(),
        br#"{"etiquette":"Intrus"}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"404");

    // ── BOB ENTRE AU GROUPE D'ADMINISTRATEURS ───────────────────────────────
    let cible_admins = format!("/v1/groupes/{}/membres", admins_a.texte().as_str());
    let bob_en_json = format!("{{\"compte\":\"{}\"}}", compte_b.texte().as_str());
    let (statut, _) = poster(
        &mut alice,
        16,
        cible_admins.as_bytes(),
        bob_en_json.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"204");
    let (statut, _) = poster(
        &mut alice,
        20,
        cible_admins.as_bytes(),
        bob_en_json.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"409", "déjà membre");
    // Un compte qui n'existe pas : `404`. Un groupe personnel : `403`.
    let inconnu = format!(
        "{{\"compte\":\"{}\"}}",
        Identifiant::depuis_entropie(Genre::Utilisateur, [0x77; 16])
            .texte()
            .as_str()
    );
    let (statut, _) = poster(
        &mut alice,
        24,
        cible_admins.as_bytes(),
        inconnu.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"404");
    let cible_personnel = format!("/v1/groupes/{}/membres", personnel_b.texte().as_str());
    let (statut, _) = poster(
        &mut bob,
        16,
        cible_personnel.as_bytes(),
        bob_en_json.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"403", "un groupe personnel ne se modifie pas");

    // Bob voit désormais le domaine d'Alice, et l'administre.
    let (_, liste) = lire_json(&mut bob, 20, b"/v1/domaines").await;
    assert!(
        liste.contains(&format!(
            "\"domaine\":\"{}\",\"proprietaire\":\"{}\"",
            domaine_a.texte().as_str(),
            compte_a.texte().as_str()
        )) && liste.contains("\"droits\":[\"administrer\",\"rattacher\",\"voir\"]"),
        "{liste}"
    );
    let alias_a = format!("/v1/domaines/{}/alias", domaine_a.texte().as_str());
    assert_eq!(
        poser_json(
            &mut bob,
            24,
            alias_a.as_bytes(),
            br#"{"alias":"Chez Alice"}"#
        )
        .await,
        b"204",
        "un membre du groupe d'administrateurs pose l'alias"
    );
    assert_eq!(
        poser_json(&mut carole, 8, alias_a.as_bytes(), br#"{"alias":"x"}"#).await,
        b"404",
        "qui n'en est pas ne le voit pas"
    );
    // Mais il ne le supprime pas : le propriétaire seul.
    let cible_domaine_a = format!("/v1/domaines/{}", domaine_a.texte().as_str());
    assert_eq!(
        retirer(&mut bob, 28, cible_domaine_a.as_bytes()).await,
        b"404"
    );
    // Il voit le groupe créé, et ses groupes.
    let (statut, detail) = lire_json(&mut bob, 32, cible_famille.as_bytes()).await;
    assert_eq!(statut, b"200", "{detail}");
    assert!(
        detail.contains("\"etiquette\":\"Famille\"") && detail.contains("\"membres\":[]"),
        "{detail}"
    );

    // Le propriétaire ne se retire pas de son groupe d'administrateurs.
    let alice_hors = format!("{cible_admins}/{}", compte_a.texte().as_str());
    assert_eq!(retirer(&mut bob, 36, alice_hors.as_bytes()).await, b"409");

    // ── BOB RANGE SA MACHINE CHEZ ALICE, PUIS PERD SA PLACE ─────────────────
    let (statut, rendu) = poster(
        &mut bob,
        40,
        b"/v1/machines",
        br#"{"nom":"atelier","capacites":["annonce"]}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201");
    let machine_b = Identifiant::analyser(&valeur_json(&rendu, "machine")).expect("une machine");
    let cible_machine_b = format!("/v1/machines/{}/domaine", machine_b.texte().as_str());
    let vers_a = format!("{{\"domaine\":\"{}\"}}", domaine_a.texte().as_str());
    assert_eq!(
        poser_json(&mut bob, 44, cible_machine_b.as_bytes(), vers_a.as_bytes()).await,
        b"204"
    );
    let (_, detail) = lire_json(&mut alice, 28, cible_domaine_a.as_bytes()).await;
    assert!(
        detail.contains(machine_b.texte().as_str())
            && detail.contains(&format!("\"groupe\":\"{}\"", famille.texte().as_str())),
        "{detail}"
    );
    // Alice retire Bob : sa machine n'est plus rangée chez elle — sans
    // qu'aucune écriture l'ait détachée.
    let bob_hors = format!("{cible_admins}/{}", compte_b.texte().as_str());
    assert_eq!(retirer(&mut alice, 32, bob_hors.as_bytes()).await, b"204");
    let (_, detail) = lire_json(&mut alice, 36, cible_domaine_a.as_bytes()).await;
    assert!(!detail.contains(machine_b.texte().as_str()), "{detail}");
    let (_, liste) = lire_json(&mut bob, 48, b"/v1/domaines").await;
    assert!(!liste.contains(domaine_a.texte().as_str()), "{liste}");
    assert_eq!(retirer(&mut alice, 40, bob_hors.as_bytes()).await, b"404");

    // ── L'ÉTIQUETTE, PUIS LA SUPPRESSION ────────────────────────────────────
    assert_eq!(
        patcher(
            &mut alice,
            44,
            cible_famille.as_bytes(),
            br#"{"etiquette":"Proches"}"#
        )
        .await,
        b"204"
    );
    let cible_admins_seul = format!("/v1/groupes/{}", admins_a.texte().as_str());
    assert_eq!(
        patcher(
            &mut alice,
            48,
            cible_admins_seul.as_bytes(),
            br#"{"etiquette":"x"}"#
        )
        .await,
        b"409",
        "un groupe déduit ne s'étiquette pas"
    );
    assert_eq!(
        retirer(&mut alice, 52, cible_admins_seul.as_bytes()).await,
        b"409",
        "ni ne se supprime"
    );
    assert_eq!(
        retirer(&mut alice, 56, cible_famille.as_bytes()).await,
        b"204"
    );
    let (statut, _) = lire_json(&mut alice, 60, cible_famille.as_bytes()).await;
    assert_eq!(statut, b"404");

    // ── LES ADMINISTRATEURS DES RACINES, SOUS LA CLÉ D'EXPLOITANT ───────────
    let mut exploitant = connecter(&racine, adresse).await;
    let liaison = liaison_du_client(&exploitant);
    let defi = tirer_le_defi(&mut exploitant, 0).await;
    let imposteur = asl_cle::CleSecrete::depuis_entropie([0x11; 32]);
    let (statut, _) = poster(
        &mut exploitant,
        4,
        b"/v1/administrateurs",
        &corps_d_exploitant(&imposteur, &defi, &liaison, Some(compte_a)),
        b"application/octet-stream",
    )
    .await;
    assert_eq!(statut, b"401", "une autre clé ne nomme personne");
    let defi = tirer_le_defi(&mut exploitant, 8).await;
    let (statut, _) = poster(
        &mut exploitant,
        12,
        b"/v1/administrateurs",
        &corps_d_exploitant(&secrete, &defi, &liaison, Some(compte_a)),
        b"application/octet-stream",
    )
    .await;
    assert_eq!(statut, b"204");
    let defi = tirer_le_defi(&mut exploitant, 16).await;
    let (statut, _) = poster(
        &mut exploitant,
        20,
        b"/v1/administrateurs",
        &corps_d_exploitant(&secrete, &defi, &liaison, Some(compte_a)),
        b"application/octet-stream",
    )
    .await;
    assert_eq!(statut, b"409", "déjà administrateur");

    // Alice voit le domaine racine, et en est la propriétaire : la première
    // nommée.
    let racine_d = asl_registre::domaine_racine();
    let (_, liste) = lire_json(&mut alice, 64, b"/v1/domaines").await;
    assert!(
        liste.contains(&format!(
            "\"domaine\":\"{}\",\"proprietaire\":\"{}\"",
            racine_d.texte().as_str(),
            compte_a.texte().as_str()
        )),
        "{liste}"
    );
    // **ELLE LUI POSE UN ALIAS, ET IL SE RELIT PARTOUT** (vu le 27/09 : « R »
    // accepté en 204, mais absent de la liste et du détail). `21` est l'index
    // QPACK de `:method: PUT`.
    let cible_alias = format!("/v1/domaines/{}/alias", racine_d.texte().as_str());
    ams_quic_client::envoyer_avec_media(
        &mut alice,
        76,
        21,
        cible_alias.as_bytes(),
        None,
        br#"{"alias":"R"}"#,
        b"application/json",
    )
    .await;
    let _ = ams_quic_client::attendre_la_reponse(&mut alice, 76).await;
    assert_eq!(
        champ(&champs(alice.recu(76)), b":status"),
        Some(&b"204"[..]),
        "un administrateur des racines nomme le domaine racine"
    );
    let (_, liste) = lire_json(&mut alice, 80, b"/v1/domaines").await;
    assert!(
        liste.contains(&format!(
            "\"domaine\":\"{}\",\"proprietaire\":\"{}\",\"alias\":\"R\"",
            racine_d.texte().as_str(),
            compte_a.texte().as_str()
        )),
        "la liste dit l'alias du domaine racine, à sa ligne : {liste}"
    );
    let (statut, detail) = lire_json(
        &mut alice,
        84,
        format!("/v1/domaines/{}", racine_d.texte().as_str()).as_bytes(),
    )
    .await;
    assert_eq!(statut, b"200", "{detail}");
    assert!(
        detail.contains("\"alias\":\"R\""),
        "le détail dit l'alias du domaine racine : {detail}"
    );
    let (statut, trouves) = lire_json(&mut alice, 88, b"/v1/domaines?alias=R").await;
    assert_eq!(statut, b"200", "{trouves}");
    assert!(trouves.contains(racine_d.texte().as_str()), "{trouves}");

    // Mais elle ne nomme personne par la voie des groupes.
    let admins_racine = asl_registre::groupe_d_administrateurs(racine_d);
    let par_les_groupes = format!("/v1/groupes/{}/membres", admins_racine.texte().as_str());
    let (statut, _) = poster(
        &mut alice,
        68,
        par_les_groupes.as_bytes(),
        bob_en_json.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(
        statut, b"403",
        "sous la clé d'exploitant, et sous elle seule"
    );

    // Le retrait, sous la clé.
    let cible_retrait = format!("/v1/administrateurs/{}", compte_a.texte().as_str());
    let defi = tirer_le_defi(&mut exploitant, 24).await;
    ams_quic_client::envoyer_avec_media(
        &mut exploitant,
        28,
        16,
        cible_retrait.as_bytes(),
        None,
        &corps_d_exploitant(&secrete, &defi, &liaison, None),
        b"application/octet-stream",
    )
    .await;
    let _ = ams_quic_client::attendre_la_reponse(&mut exploitant, 28).await;
    assert_eq!(
        champ(&champs(exploitant.recu(28)), b":status").expect("un statut"),
        b"204"
    );
    let (_, liste) = lire_json(&mut alice, 92, b"/v1/domaines").await;
    assert!(!liste.contains(racine_d.texte().as_str()), "{liste}");

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn sans_cle_d_exploitant_les_administrateurs_n_existent_pas() {
    let (racine, identite) = banc("groupes-sans-cle");
    let (base, fichier) = entrepot("groupes-sans-cle");
    let (adresse, dire_stop, tache) = lever(identite, base).await;
    let mut client = connecter(&racine, adresse).await;
    let liaison = liaison_du_client(&client);
    let defi = tirer_le_defi(&mut client, 0).await;
    let secrete = asl_cle::CleSecrete::depuis_entropie([0x0E; 32]);
    let (statut, _) = poster(
        &mut client,
        4,
        b"/v1/administrateurs",
        &corps_d_exploitant(
            &secrete,
            &defi,
            &liaison,
            Some(Identifiant::depuis_entropie(Genre::Utilisateur, [1; 16])),
        ),
        b"application/octet-stream",
    )
    .await;
    assert_eq!(statut, b"404");
    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

// ── Les droits (`protocole.md` §2.2, `docs/modele.md` §2.13, 2026-09-27) ─────

/// Le texte d'un identifiant.
fn t(quoi: Identifiant) -> String {
    quoi.texte().as_str().to_owned()
}

#[tokio::test]
async fn les_droits_s_accordent_par_l_api_et_la_forme_d_hier_reste_a_l_octet() {
    // ── CE QUE CET ESSAI PROUVE ─────────────────────────────────────────────
    //
    // 1. **Un droit sur un domaine descend aux machines qui y sont rangées** :
    //    A range sa machine dans son premier domaine, accorde `localiser` sur
    //    le DOMAINE au groupe personnel de B, et la machine de B trouve le
    //    port. Rien n'a été accordé sur la machine elle-même.
    // 2. **Les verbes d'hier rendent exactement ce qu'ils rendaient** : le
    //    corps que l'application Android envoie (clés dans l'ordre où elle
    //    les pose), celui de l'application iOS (clés triées), et les octets
    //    que les deux relisent — `{"autorisation":"g-…"}`, puis le tableau
    //    de `GET /v1/autorisations`, champ pour champ, dans l'ordre d'hier.
    // 3. **Un droit sur un domaine n'a pas de forme d'hier** : il ne paraît
    //    pas dans `GET /v1/autorisations`, et paraît dans `GET /v1/droits`.
    let (racine, identite) = banc("droits-api");
    let (base, fichier) = entrepot("droits-api");
    let (adresse, dire_stop, tache) = lever(identite, base).await;

    // ── A : COMPTE, MACHINE ENRÔLÉE ET RANGÉE, SERVICE ANNONCÉ ──────────────
    let mut alice = connecter(&racine, adresse).await;
    let (compte_a, _, _) = creer_un_compte(&mut alice, 0, 0xA1).await;
    let maison = asl_registre::premier_domaine(compte_a);
    let (statut, rendu) = poster(
        &mut alice,
        8,
        b"/v1/machines",
        br#"{"nom":"grenier","capacites":["annonce"]}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201", "{}", String::from_utf8_lossy(&rendu));
    let machine_a = Identifiant::analyser(&valeur_json(&rendu, "machine")).expect("une machine");
    let code_a = valeur_json(&rendu, "code");
    let mut daemon = connecter(&racine, adresse).await;
    let secrete_a = asl_cle::CleSecrete::depuis_entropie([0xD1; 32]);
    assert_eq!(
        enroler(&mut daemon, 0, &code_a, &secrete_a).await,
        machine_a
    );
    let rangement = format!(r#"{{"domaine":"{}"}}"#, t(maison));
    let chemin_rangement = format!("/v1/machines/{}/domaine", t(machine_a));
    assert_eq!(
        poser_json(
            &mut alice,
            12,
            chemin_rangement.as_bytes(),
            rangement.as_bytes()
        )
        .await,
        b"204"
    );
    authentifier(&mut daemon, machine_a, &secrete_a, 12, 16).await;
    let annonce = format!(
        r#"{{"machine":"{}","service":"depot","points":[{{"protocole":"tcp","port":49152}}]}}"#,
        t(machine_a)
    );
    let (statut, _) = poster(
        &mut daemon,
        20,
        b"/v1/annonce",
        annonce.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"200");

    // ── B : COMPTE ET MACHINE DE LECTURE ────────────────────────────────────
    let mut bob = connecter(&racine, adresse).await;
    let (compte_b, _, _) = creer_un_compte(&mut bob, 0, 0xB1).await;
    let (statut, rendu) = poster(
        &mut bob,
        8,
        b"/v1/machines",
        br#"{"nom":"portable","capacites":["lecture"]}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201");
    let machine_b = Identifiant::analyser(&valeur_json(&rendu, "machine")).expect("une machine");
    let code_b = valeur_json(&rendu, "code");
    let mut chercheur = connecter(&racine, adresse).await;
    let secrete_b = asl_cle::CleSecrete::depuis_entropie([0xD2; 32]);
    assert_eq!(
        enroler(&mut chercheur, 0, &code_b, &secrete_b).await,
        machine_b
    );
    authentifier(&mut chercheur, machine_b, &secrete_b, 12, 16).await;
    let cible = format!("/v1/ou/{}/depot", t(machine_a));
    let mut chercher = async |flux: u64| -> Vec<u8> {
        ams_quic_client::envoyer_une_requete(&mut chercheur, flux, 17, cible.as_bytes(), None, b"")
            .await;
        let _ = ams_quic_client::attendre_la_reponse(&mut chercheur, flux).await;
        champ(&champs(chercheur.recu(flux)), b":status")
            .expect("un statut")
            .to_vec()
    };
    assert_eq!(chercher(20).await, b"404", "rien n'est accordé");

    // ── A ACCORDE `localiser` SUR SON DOMAINE AU GROUPE PERSONNEL DE B ─────
    let demande = format!(
        r#"{{"groupe":"{}","element":"{}","droits":["localiser"],"etiquette":"maison"}}"#,
        t(asl_registre::groupe_personnel(compte_b)),
        t(maison)
    );
    let (statut, rendu) = poster(
        &mut alice,
        16,
        b"/v1/droits",
        demande.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201", "{}", String::from_utf8_lossy(&rendu));
    let sur_le_domaine = Identifiant::analyser(&valeur_json(&rendu, "droit")).expect("un droit");
    assert_eq!(
        String::from_utf8_lossy(&rendu),
        format!(r#"{{"droit":"{}"}}"#, t(sur_le_domaine))
    );
    assert_eq!(
        chercher(24).await,
        b"200",
        "le droit sur le domaine descend à la machine"
    );

    // B le voit dans ses droits ; aucun des deux ne le voit dans la forme
    // d'hier.
    let rendu_droit = format!(
        r#"{{"droit":"{}","groupe":"{}","element":"{}","droits":["localiser"],"etiquette":"maison","par":"{}","retire":false}}"#,
        t(sur_le_domaine),
        t(asl_registre::groupe_personnel(compte_b)),
        t(maison),
        t(compte_a)
    );
    let (statut, liste) = lire_json(&mut bob, 12, b"/v1/droits").await;
    assert_eq!(
        (statut.as_slice(), liste.as_str()),
        (&b"200"[..], format!("[{rendu_droit}]").as_str())
    );
    let (statut, liste) = lire_json(&mut alice, 20, b"/v1/autorisations").await;
    assert_eq!((statut.as_slice(), liste.as_str()), (&b"200"[..], "[]"));

    // ── LA FORME D'HIER, À L'OCTET ──────────────────────────────────────────
    //
    // Le corps d'Android, clés dans l'ordre où `JSONObject` les pose.
    let android = format!(
        r#"{{"a":"{}","portee":"tout","etiquette":"banc d'essai"}}"#,
        t(compte_b)
    );
    let (statut, rendu) = poster(
        &mut alice,
        24,
        b"/v1/autorisations",
        android.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201");
    let tout = Identifiant::analyser(&valeur_json(&rendu, "autorisation")).expect("un g-…");
    assert_eq!(
        String::from_utf8_lossy(&rendu),
        format!(r#"{{"autorisation":"{}"}}"#, t(tout)),
        "la réponse d'hier, à l'octet"
    );
    let hier_tout = |revoquee: bool| {
        format!(
            r#"{{"autorisation":"{}","par":"{}","a":"{}","portee":"tout","revoquee":{revoquee},"etiquette":"banc d'essai"}}"#,
            t(tout),
            t(compte_a),
            t(compte_b)
        )
    };
    let (_, liste) = lire_json(&mut alice, 28, b"/v1/autorisations").await;
    assert_eq!(liste, format!("[{}]", hier_tout(false)), "A, à l'octet");
    let (_, liste) = lire_json(&mut bob, 16, b"/v1/autorisations").await;
    assert_eq!(liste, format!("[{}]", hier_tout(false)), "B, à l'octet");

    // Le corps d'iOS, clés triées, sur une machine.
    let ios = format!(
        r#"{{"a":"{}","etiquette":"le grenier","portee":"{}"}}"#,
        t(compte_b),
        t(machine_a)
    );
    let (statut, rendu) = poster(
        &mut alice,
        32,
        b"/v1/autorisations",
        ios.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201");
    let sur_la_machine =
        Identifiant::analyser(&valeur_json(&rendu, "autorisation")).expect("un g-…");
    let hier_machine = format!(
        r#"{{"autorisation":"{}","par":"{}","a":"{}","portee":"{}","revoquee":false,"etiquette":"le grenier"}}"#,
        t(sur_la_machine),
        t(compte_a),
        t(compte_b),
        t(machine_a)
    );
    let (_, liste) = lire_json(&mut bob, 20, b"/v1/autorisations").await;
    assert!(
        liste.starts_with('[')
            && liste.ends_with(']')
            && liste.contains(&hier_tout(false))
            && liste.contains(&hier_machine)
            && liste.len() == hier_tout(false).len() + hier_machine.len() + 3,
        "{liste}"
    );

    // ── RETIRER, PAR LES DEUX VOIES ─────────────────────────────────────────
    assert_eq!(
        retirer(
            &mut bob,
            24,
            format!("/v1/droits/{}", t(sur_le_domaine)).as_bytes()
        )
        .await,
        b"403",
        "B voit le droit qu'il a reçu, et ne le retire pas"
    );
    assert_eq!(
        retirer(
            &mut alice,
            36,
            format!("/v1/droits/{}", t(sur_le_domaine)).as_bytes()
        )
        .await,
        b"204"
    );
    assert_eq!(
        chercher(28).await,
        b"200",
        "les autorisations d'hier tiennent encore"
    );
    for (flux, quelle) in [(40, tout), (44, sur_la_machine)] {
        assert_eq!(
            retirer(
                &mut alice,
                flux,
                format!("/v1/autorisations/{}", t(quelle)).as_bytes()
            )
            .await,
            b"204"
        );
    }
    assert_eq!(chercher(32).await, b"404", "plus rien n'est accordé");
    let (_, liste) = lire_json(&mut alice, 48, b"/v1/autorisations").await;
    assert!(
        liste.contains(&hier_tout(true)),
        "retirée, et marquée : {liste}"
    );
    let (_, liste) = lire_json(&mut alice, 52, b"/v1/droits").await;
    assert!(
        liste.contains(&rendu_droit.replace("\"retire\":false", "\"retire\":true")),
        "{liste}"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

#[tokio::test]
async fn un_droit_accorde_reveille_les_membres_du_groupe_et_un_ajout_aussi() {
    // **`docs/modele.md` §2.13** : un droit accordé réveille les membres du
    // groupe qui le reçoit ; ajouter un compte à un groupe qui porte des
    // droits réveille ce compte. La ligne garde son genre — c'est sur elle
    // que les applications déployées relisent.
    let (racine, identite) = banc("droits-reveil");
    let (base, fichier) = entrepot("droits-reveil");
    let (adresse, dire_stop, tache) = lever_avec_reveil(identite, Arc::new(base), None).await;

    let mut alice = connecter(&racine, adresse).await;
    let (compte_a, _, _) = creer_un_compte(&mut alice, 0, 0xA4).await;
    let mut bob = connecter(&racine, adresse).await;
    let (compte_b, _, _) = creer_un_compte(&mut bob, 0, 0xB4).await;
    let mut carole = connecter(&racine, adresse).await;
    let (compte_c, _, _) = creer_un_compte(&mut carole, 0, 0xC4).await;
    let maison = asl_registre::premier_domaine(compte_a);

    // Un groupe « Famille » dans le domaine d'Alice, Bob dedans.
    let (statut, rendu) = poster(
        &mut alice,
        8,
        format!("/v1/domaines/{}/groupes", t(maison)).as_bytes(),
        br#"{"etiquette":"Famille"}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201", "{}", String::from_utf8_lossy(&rendu));
    let famille = Identifiant::analyser(&valeur_json(&rendu, "groupe")).expect("un groupe");
    let membres = format!("/v1/groupes/{}/membres", t(famille));
    let (statut, _) = poster(
        &mut alice,
        12,
        membres.as_bytes(),
        format!(r#"{{"compte":"{}"}}"#, t(compte_b)).as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"204");

    // Bob et Carole écoutent leurs nouvelles.
    for client in [&mut bob, &mut carole] {
        ams_quic_client::envoyer_une_requete(client, 12, 17, b"/v1/nouvelles", None, b"").await;
        let depart = std::time::Instant::now();
        while client.recu(12).is_empty() && depart.elapsed() < std::time::Duration::from_secs(10) {
            client.parler().await;
            client.ecouter().await;
        }
        assert_eq!(
            champ(&champs(client.recu(12)), b":status"),
            Some(&b"200"[..])
        );
    }
    let ligne_recue = |client: &ams_quic_client::Client| {
        client
            .recu(12)
            .windows(12)
            .any(|fenetre| fenetre == b"autorisation")
    };

    // Un droit au groupe : Bob est réveillé, Carole non.
    let demande = format!(
        r#"{{"groupe":"{}","element":"{}","droits":["voir"],"etiquette":"famille"}}"#,
        t(famille),
        t(maison)
    );
    let (statut, rendu) = poster(
        &mut alice,
        16,
        b"/v1/droits",
        demande.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201", "{}", String::from_utf8_lossy(&rendu));
    acquitter_jusqu_au_silence(&mut alice).await;
    assert!(
        ecouter_sans_parler(&mut bob, std::time::Duration::from_secs(3), |bob| {
            ligne_recue(bob)
        })
        .await
        .is_some(),
        "Bob, membre du groupe, est réveillé"
    );

    // Carole ajoutée au groupe, qui porte désormais un droit : réveillée.
    let (statut, _) = poster(
        &mut alice,
        20,
        membres.as_bytes(),
        format!(r#"{{"compte":"{}"}}"#, t(compte_c)).as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"204");
    assert!(
        ecouter_sans_parler(&mut carole, std::time::Duration::from_secs(3), |carole| {
            ligne_recue(carole)
        })
        .await
        .is_some(),
        "Carole, ajoutée à un groupe qui porte un droit, est réveillée"
    );
    // Et Carole voit maintenant le domaine d'Alice, avec `voir`.
    let (_, liste) = lire_json(&mut carole, 16, b"/v1/domaines").await;
    assert!(
        liste.contains(&t(maison)) && liste.contains(r#""droits":["voir"]"#),
        "{liste}"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

// ── L'INSCRIPTION DES ANNUAIRES LOCAUX (0.27.0) ─────────────────────────────

/// Le corps d'une présentation : le code, la clé d'identité, la preuve — ou,
/// sans code, celui d'une demande d'état.
fn corps_d_annuaire(
    identite: &asl_cle::CleSecrete,
    defi: &asl_cle::Defi,
    liaison: &asl_cle::LiaisonDeCanal,
    code: Option<&str>,
) -> Vec<u8> {
    let mut corps = Vec::new();
    if let Some(code) = code {
        corps.extend_from_slice(
            asl_cle::CodeInscription::analyser(code)
                .expect("un code")
                .texte()
                .as_bytes(),
        );
    }
    corps.extend_from_slice(&identite.publique().octets());
    corps.extend_from_slice(identite.prouver_la_possession(defi, liaison).octets());
    corps
}

/// Un annuaire local se présente — ou relit son état — sur une connexion
/// neuve : le statut, et l'état rendu.
async fn se_presenter(
    racine: &asl_loop_tokio::Confiance,
    adresse: SocketAddr,
    identite: &asl_cle::CleSecrete,
    code: Option<&str>,
) -> (Vec<u8>, String) {
    let mut local = connecter(racine, adresse).await;
    let liaison = liaison_du_client(&local);
    let defi = tirer_le_defi(&mut local, 0).await;
    let cible: &[u8] = if code.is_some() {
        b"/v1/annuaires/inscription"
    } else {
        b"/v1/annuaires/etat"
    };
    let (statut, rendu) = poster(
        &mut local,
        4,
        cible,
        &corps_d_annuaire(identite, &defi, &liaison, code),
        b"application/octet-stream",
    )
    .await;
    (statut, String::from_utf8_lossy(&rendu).into_owned())
}

#[tokio::test]
async fn un_annuaire_local_s_inscrit_est_tranche_et_heberge_les_domaines_de_son_proprietaire() {
    let (racine, identite) = banc("inscriptions");
    let (base, fichier) = entrepot("inscriptions");
    let bail = asl_proto::Bail::nouveau(10, 30).expect("un bail");
    let exploitant_cle = asl_cle::CleSecrete::depuis_entropie([0x0E; 32]);
    let (adresse, dire_stop, tache) = lever_complet(
        identite,
        base,
        bail,
        asl_auth::Politique::AttestationFacultative,
        Attestations::AUCUNE,
        None,
        ClesDeLExploitant {
            exploitant: Some(exploitant_cle.publique()),
            ..ClesDeLExploitant::default()
        },
    )
    .await;

    let mut alice = connecter(&racine, adresse).await;
    let (compte_a, _, _) = creer_un_compte(&mut alice, 0, 0xA1).await;
    let mut bob = connecter(&racine, adresse).await;
    let (compte_b, _, _) = creer_un_compte(&mut bob, 0, 0xB1).await;
    let mut carole = connecter(&racine, adresse).await;
    let (compte_c, _, _) = creer_un_compte(&mut carole, 0, 0xC1).await;

    // Bob administre les racines, sous la clé d'exploitant.
    let mut exploitant = connecter(&racine, adresse).await;
    let liaison = liaison_du_client(&exploitant);
    let defi = tirer_le_defi(&mut exploitant, 0).await;
    let (statut, _) = poster(
        &mut exploitant,
        4,
        b"/v1/administrateurs",
        &corps_d_exploitant(&exploitant_cle, &defi, &liaison, Some(compte_b)),
        b"application/octet-stream",
    )
    .await;
    assert_eq!(statut, b"204");

    // ── ALICE DÉCLARE SON ANNUAIRE ; SPEEDY SE PRÉSENTE ─────────────────────
    let (statut, rendu) = poster(
        &mut alice,
        8,
        b"/v1/annuaires",
        br#"{"adresse":"speedy.maison:6630"}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201", "{}", String::from_utf8_lossy(&rendu));
    let code_1 = valeur_json(&rendu, "code");
    let (statut, attente) = lire_json(&mut alice, 12, b"/v1/annuaires").await;
    assert_eq!(statut, b"200");
    assert!(
        attente.contains("\"etat\":\"attendue\",\"adresse\":\"speedy.maison:6630\""),
        "{attente}"
    );

    let speedy = asl_cle::CleSecrete::depuis_entropie([0x51; 32]);
    let n_speedy = asl_cle::identifiant_de_racine(&speedy.publique());
    let (statut, etat) = se_presenter(&racine, adresse, &speedy, Some(&code_1)).await;
    assert_eq!(statut, b"200", "{etat}");
    assert!(
        etat.contains(&format!("\"membre\":\"{}\"", n_speedy.texte().as_str()))
            && etat.contains("\"etat\":\"en attente\""),
        "{etat}"
    );
    // La même clé, le même code : l'état, rien de plus.
    let (statut, _) = se_presenter(&racine, adresse, &speedy, Some(&code_1)).await;
    assert_eq!(statut, b"200");
    // Une autre clé, le même code : `409`. Un code inconnu : `404`.
    let intrus = asl_cle::CleSecrete::depuis_entropie([0x52; 32]);
    let (statut, _) = se_presenter(&racine, adresse, &intrus, Some(&code_1)).await;
    assert_eq!(statut, b"409");
    let (statut, _) = se_presenter(&racine, adresse, &intrus, Some("00000-00000")).await;
    assert_eq!(statut, b"404");
    let (statut, _) = se_presenter(&racine, adresse, &intrus, None).await;
    assert_eq!(statut, b"404", "une clé membre de rien n'a pas d'état");

    // ── LES ADMINISTRATEURS, ET EUX SEULS, TRANCHENT ────────────────────────
    let (statut, _) = lire_json(&mut carole, 8, b"/v1/inscriptions").await;
    assert_eq!(
        statut, b"404",
        "qui n'administre pas les racines ne voit rien"
    );
    let (statut, liste) = lire_json(&mut bob, 8, b"/v1/inscriptions").await;
    assert_eq!(statut, b"200");
    assert!(
        liste.contains(n_speedy.texte().as_str())
            && liste.contains(&format!(
                "\"proprietaire\":\"{}\"",
                compte_a.texte().as_str()
            )),
        "{liste}"
    );
    let decision = format!("/v1/inscriptions/{}/decision", n_speedy.texte().as_str());
    let (statut, _) = poster(
        &mut carole,
        12,
        decision.as_bytes(),
        br#"{"accepte":true}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"404");
    let (statut, _) = poster(
        &mut bob,
        12,
        decision.as_bytes(),
        br#"{"accepte":true}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"204");
    let (statut, etat) = se_presenter(&racine, adresse, &speedy, None).await;
    assert_eq!(statut, b"200");
    assert!(etat.contains("\"etat\":\"acceptée\""), "{etat}");

    // ── LE DOMAINE D'ALICE, CONFIÉ À SON ANNUAIRE — ET À PERSONNE D'AUTRE ───
    let domaine_a = asl_registre::premier_domaine(compte_a);
    let vers_speedy = format!("{{\"annuaire\":\"{}\"}}", n_speedy.texte().as_str());
    let hebergeur_a = format!("/v1/domaines/{}/hebergeur", domaine_a.texte().as_str());
    assert_eq!(
        poser_json(
            &mut alice,
            16,
            hebergeur_a.as_bytes(),
            vers_speedy.as_bytes()
        )
        .await,
        b"204"
    );
    let (_, liste) = lire_json(&mut alice, 20, b"/v1/domaines").await;
    assert!(
        liste.contains(&format!(
            "\"heberge_par\":\"{}\"",
            n_speedy.texte().as_str()
        )),
        "{liste}"
    );
    // Carole ne confie pas son domaine à l'annuaire d'Alice (décision 48).
    let hebergeur_c = format!(
        "/v1/domaines/{}/hebergeur",
        asl_registre::premier_domaine(compte_c).texte().as_str()
    );
    assert_eq!(
        poser_json(
            &mut carole,
            16,
            hebergeur_c.as_bytes(),
            vers_speedy.as_bytes()
        )
        .await,
        b"404"
    );

    // ── LA PAIRE : UN SECOND REFUSÉ, UN AUTRE ACCEPTÉ, UN TROISIÈME DE TROP ─
    let membres = format!("/v1/annuaires/{}/membres", n_speedy.texte().as_str());
    let (statut, rendu) = poster(
        &mut alice,
        24,
        membres.as_bytes(),
        br#"{"adresse":"helium.maison:6630"}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201");
    let helium_refuse = asl_cle::CleSecrete::depuis_entropie([0x53; 32]);
    let n_refuse = asl_cle::identifiant_de_racine(&helium_refuse.publique());
    let (statut, _) = se_presenter(
        &racine,
        adresse,
        &helium_refuse,
        Some(&valeur_json(&rendu, "code")),
    )
    .await;
    assert_eq!(statut, b"200");
    let decision_refuse = format!("/v1/inscriptions/{}/decision", n_refuse.texte().as_str());
    let (statut, _) = poster(
        &mut bob,
        16,
        decision_refuse.as_bytes(),
        br#"{"accepte":false}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"204");
    let (statut, _) = poster(
        &mut bob,
        20,
        decision_refuse.as_bytes(),
        br#"{"accepte":true}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"409", "un refus ne s'accepte plus");

    let (statut, rendu) = poster(
        &mut alice,
        28,
        membres.as_bytes(),
        br#"{"adresse":"helium.maison:6630"}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201", "le refusé ne compte plus pour le second");
    let helium = asl_cle::CleSecrete::depuis_entropie([0x54; 32]);
    let n_helium = asl_cle::identifiant_de_racine(&helium.publique());
    let (statut, etat) = se_presenter(
        &racine,
        adresse,
        &helium,
        Some(&valeur_json(&rendu, "code")),
    )
    .await;
    assert_eq!(statut, b"200");
    assert!(
        etat.contains(&format!("\"annuaire\":\"{}\"", n_speedy.texte().as_str())),
        "{etat}"
    );
    let (statut, _) = poster(
        &mut alice,
        32,
        membres.as_bytes(),
        br#"{"adresse":"xenon.maison:6630"}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"409", "un annuaire n'a qu'un second");
    // Carole ne déclare pas de membre dans l'annuaire d'Alice.
    let (statut, _) = poster(
        &mut carole,
        20,
        membres.as_bytes(),
        br#"{"adresse":"x.maison:1"}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"404");

    // Le refus l'emporte sur l'acceptation, même venue avant : ce que deux
    // racines décident chacune de leur côté converge vers le refus.
    let decision_helium = format!("/v1/inscriptions/{}/decision", n_helium.texte().as_str());
    for (flux, accepte) in [(24, "true"), (28, "false")] {
        let (statut, _) = poster(
            &mut bob,
            flux,
            decision_helium.as_bytes(),
            format!("{{\"accepte\":{accepte}}}").as_bytes(),
            b"application/json",
        )
        .await;
        assert_eq!(statut, b"204");
    }
    let (_, etat) = se_presenter(&racine, adresse, &helium, None).await;
    assert!(etat.contains("\"etat\":\"refusée\""), "{etat}");

    // ── LA RECHERCHE DIT QUI FAIT AUTORITÉ, COMME `heberge_par` ─────────────
    // Jusqu'à 0.28.0, `autorite` valait « racines » écrit en dur, même pour un
    // domaine confié : la recherche contredisait `GET /v1/domaines`.
    let alias_a = format!("/v1/domaines/{}/alias", domaine_a.texte().as_str());
    assert_eq!(
        poser_json(
            &mut alice,
            36,
            alias_a.as_bytes(),
            br#"{"alias":"Dictateur"}"#
        )
        .await,
        b"204"
    );
    let (statut, trouves) = lire_json(&mut carole, 24, b"/v1/domaines?alias=Dictateur").await;
    assert_eq!(statut, b"200");
    assert!(
        trouves.contains(&format!("\"autorite\":\"{}\"", n_speedy.texte().as_str())),
        "un domaine confié est trouvé sous son annuaire local : {trouves}"
    );

    // ── LE RETRAIT : L'ANNUAIRE ENTIER, ET SON DOMAINE REVIENT ──────────────
    let cible_speedy = format!("/v1/annuaires/{}", n_speedy.texte().as_str());
    assert_eq!(
        retirer(&mut carole, 28, cible_speedy.as_bytes()).await,
        b"404"
    );
    assert_eq!(
        retirer(&mut alice, 40, cible_speedy.as_bytes()).await,
        b"204"
    );
    let (_, liste) = lire_json(&mut alice, 44, b"/v1/domaines").await;
    assert!(liste.contains("\"heberge_par\":\"racines\""), "{liste}");
    let (_, trouves) = lire_json(&mut carole, 32, b"/v1/domaines?alias=Dictateur").await;
    assert!(
        trouves.contains("\"autorite\":\"racines\""),
        "rendu aux racines, la recherche le dit aussi : {trouves}"
    );
    let (_, etat) = se_presenter(&racine, adresse, &helium, None).await;
    assert!(
        etat.contains("\"etat\":\"retirée\""),
        "le second part avec son titulaire : {etat}"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

// ── LA FÉDÉRATION (0.28.0) ──────────────────────────────────────────────────

/// Un annuaire local levé : son adresse, l'identité qu'on en attend, de
/// quoi l'arrêter, sa boucle, son fédérateur, et son entrepôt.
struct AnnuaireLocal {
    adresse: SocketAddr,
    racine: asl_loop_tokio::Confiance,
    fichier: PathBuf,
    dire_stop: tokio::sync::oneshot::Sender<()>,
    tache: tokio::task::JoinHandle<Comptes>,
    federateur: tokio::task::JoinHandle<()>,
    entrepot: Arc<Entrepot>,
    /// Ses locateurs, que l'essai peut changer en service (décision 64).
    locateurs: Arc<asl_loop_tokio::LocateursPublies>,
    /// Ce qu'il conclut de sa paire (décision 70).
    paire: Arc<asl_loop_tokio::PaireJugee>,
    /// Où les racines disent que son pair se joint — tout membre réglé avec
    /// un pair le demande ici, comme `--peer <n-…>` (décision 110).
    adresses_du_pair: Option<Arc<asl_loop_tokio::AdressesDuPair>>,
}

/// Lève un annuaire local qui fédère vers cette racine, avec cette clé
/// d'identité, et rafraîchit tout à cette cadence — avec ce `--peer`, s'il en
/// a un (le `n-…` de sa clé).
async fn lever_un_annuaire_local(
    nom: &str,
    confiance: asl_loop_tokio::Confiance,
    vers: SocketAddr,
    identite: asl_cle::CleSecrete,
    cadence_ms: u64,
    locateurs: &[&str],
    pair: Option<Identifiant>,
) -> AnnuaireLocal {
    lever_un_annuaire_local_qui_sonde(
        nom, confiance, vers, identite, cadence_ms, locateurs, pair, None, None, None,
    )
    .await
}

/// Le même, qui **sonde les échos** : sa clé d'identité signe les sondes
/// (le binaire la tient toujours ; les autres essais s'en passent), et la
/// porte d'essai les envoie vers ce faux écho.
#[allow(
    clippy::too_many_arguments,
    reason = "un harnais d'essai, la même raison que `lever_complet`"
)]
async fn lever_un_annuaire_local_qui_sonde(
    nom: &str,
    confiance: asl_loop_tokio::Confiance,
    vers: SocketAddr,
    identite: asl_cle::CleSecrete,
    cadence_ms: u64,
    locateurs: &[&str],
    pair: Option<Identifiant>,
    sondeur: Option<&'static asl_cle::CleSecrete>,
    detour_d_echo: Option<SocketAddr>,
    visite_ipv4: Option<SocketAddr>,
) -> AnnuaireLocal {
    // Le certificat que l'annuaire local présente est celui de son banc ; la
    // clé qu'il prouve aux racines est `identite` — le binaire tient les deux
    // sous la même clé.
    let (racine, presente) = banc(nom);
    let (base, fichier) = entrepot(nom);
    let publies = Arc::new(asl_loop_tokio::ServicesPublies::nouvelle());
    let paire = Arc::new(asl_loop_tokio::PaireJugee::nouvelle());
    let (rendre_fermetures, fermetures) = tokio::sync::oneshot::channel();
    let (rendre_entrepot, entrepot_local) = tokio::sync::oneshot::channel();
    let (adresse, dire_stop, tache) = lever_complet(
        presente,
        base,
        asl_proto::Bail::nouveau(10, 30).expect("un bail"),
        asl_auth::Politique::AttestationFacultative,
        Attestations::AUCUNE,
        None,
        ClesDeLExploitant {
            publies: Some(Arc::clone(&publies)),
            fermetures: Some(rendre_fermetures),
            entrepot_partage: Some(rendre_entrepot),
            paire: Some(Arc::clone(&paire)),
            identite: sondeur,
            detour_d_echo,
            ..ClesDeLExploitant::default()
        },
    )
    .await;
    let fermetures = fermetures.await.expect("les fermetures");
    let entrepot_local = entrepot_local.await.expect("l'entrepôt");
    let locateurs = Arc::new(asl_loop_tokio::LocateursPublies::fixes(
        locateurs.iter().map(|&texte| texte.to_owned()).collect(),
    ));
    let adresses_du_pair = pair.map(|_| Arc::new(asl_loop_tokio::AdressesDuPair::inconnues()));
    let federateur = asl_loop_tokio::Federateur {
        entrepot: Arc::clone(&entrepot_local),
        adresse: format!("127.0.0.1:{}", vers.port()),
        confiance,
        identite,
        keepalive_us: 1_000_000,
        idle_us: 30_000_000,
        cadence_ms,
        publies,
        fermetures,
        alea: Box::new(|| 0),
        journal: Box::new(|ligne| journaliser(&ligne)),
        plafond_recul_ms: 200,
        locateurs: Arc::clone(&locateurs),
        pair,
        paire: Arc::clone(&paire),
        visite_ipv4,
        adresses_du_pair: adresses_du_pair.clone(),
    };
    AnnuaireLocal {
        adresse,
        racine,
        fichier,
        dire_stop,
        tache,
        federateur: tokio::spawn(federateur.federer_sans_fin()),
        entrepot: entrepot_local,
        locateurs,
        paire,
        adresses_du_pair,
    }
}

impl AnnuaireLocal {
    /// Attend que les racines aient dit où joindre son pair (décision 110).
    async fn attendre_l_adresse_du_pair(&self) -> Vec<String> {
        let ou = self
            .adresses_du_pair
            .as_ref()
            .expect("un membre réglé avec un pair");
        for _ in 0..100_u32 {
            let lues = ou.lire();
            if !lues.is_empty() {
                return lues;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("les racines n'ont pas dit où joindre le pair");
    }

    /// Attend que les racines lui aient transmis cette machine.
    async fn attendre_la_machine(&self, machine: Identifiant) {
        for _ in 0..100_u32 {
            if self
                .entrepot
                .machines_federees()
                .expect("les machines reçues")
                .iter()
                .any(|(quelle, _)| *quelle == machine)
            {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("les racines n'ont pas transmis {machine}");
    }

    /// Attend qu'il ait conclu ceci de sa paire (décision 70).
    async fn attendre_la_paire(&self, voulue: asl_api::annuaire::EtatDePaire) {
        for _ in 0..100_u32 {
            if self.paire.etat() == Some(voulue) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!(
            "la paire devait être {:?}, elle est {:?}",
            voulue,
            self.paire.etat()
        );
    }

    /// L'arrête tout entier.
    async fn arreter(self) {
        self.federateur.abort();
        let _ = self.dire_stop.send(());
        let _ = self.tache.await;
        let _ = std::fs::remove_file(&self.fichier);
    }
}

/// Un daemon s'authentifie sur cette connexion et annonce `depot` ; le statut
/// et le corps.
async fn annoncer_depot(
    daemon: &mut ams_quic_client::Client,
    machine: Identifiant,
    secrete: &asl_cle::CleSecrete,
) -> (Vec<u8>, String) {
    authentifier(daemon, machine, secrete, 0, 4).await;
    let annonce = format!(
        r#"{{"machine":"{}","service":"depot","points":[{{"protocole":"tcp","port":49152}}]}}"#,
        machine.texte()
    );
    let (statut, rendu) = poster(
        daemon,
        8,
        b"/v1/annonce",
        annonce.as_bytes(),
        b"application/json",
    )
    .await;
    (statut, String::from_utf8_lossy(&rendu).into_owned())
}

/// Déclare une machine de ce compte, l'enrôle avec cette clé, et rend son
/// identifiant.
async fn machine_du_compte(
    appareil: &mut ams_quic_client::Client,
    flux: u64,
    racine: &asl_loop_tokio::Confiance,
    adresse: SocketAddr,
    corps: &[u8],
    secrete: &asl_cle::CleSecrete,
) -> Identifiant {
    let (statut, rendu) = poster(appareil, flux, b"/v1/machines", corps, b"application/json").await;
    assert_eq!(statut, b"201", "{}", String::from_utf8_lossy(&rendu));
    let mut machine = connecter(racine, adresse).await;
    enroler(&mut machine, 0, &valeur_json(&rendu, "code"), secrete).await
}

/// Cherche `depot` sur cette machine, depuis ce chercheur déjà authentifié,
/// jusqu'à obtenir ce statut ; rend le temps qu'il a fallu et le corps.
async fn chercher_jusqu_a(
    chercheur: &mut ams_quic_client::Client,
    flux: &mut u64,
    machine: Identifiant,
    voulu: &[u8],
    patience: std::time::Duration,
) -> Option<(std::time::Duration, String)> {
    let cible = format!("/v1/ou/{}/depot", machine.texte());
    let depart = std::time::Instant::now();
    while depart.elapsed() < patience {
        let (statut, corps) = lire_json(chercheur, *flux, cible.as_bytes()).await;
        *flux = flux.saturating_add(4);
        if statut == voulu {
            return Some((depart.elapsed(), corps));
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    None
}

/// **Décision 62** : un annuaire local renvoie aux racines, par `421` et la
/// liste des racines, tout ce qui vit chez elles — et sert toujours ce qui est
/// à lui ; une racine, elle, ne renvoie rien de tout cela.
async fn un_annuaire_local_renvoie_aux_racines(
    racine_locale: &asl_loop_tokio::Confiance,
    adresse_locale: SocketAddr,
    a_la_racine: &mut ams_quic_client::Client,
    flux: &mut u64,
) {
    // **UN ANNUAIRE LOCAL N'A AUCUN COMPTE** (décision 62) : ce qui vit aux
    // racines leur est renvoyé par `421`, avec la liste des racines pour
    // corps ; ce qui est à lui — la version — reste servi. La racine, elle,
    // ne renvoie rien de tout cela.
    let mut egare = connecter(racine_locale, adresse_locale).await;
    let (statut, corps) = poster(
        &mut egare,
        0,
        b"/v1/comptes",
        b"n'importe quoi",
        b"application/octet-stream",
    )
    .await;
    let corps = String::from_utf8_lossy(&corps).into_owned();
    assert_eq!(statut, b"421", "{corps}");
    assert!(
        asl_loop_tokio::racines::RACINES
            .iter()
            .all(|racine| corps.contains(racine.identifiant)),
        "le `421` d'un annuaire local dit où sont les racines : {corps}"
    );
    let (statut, corps) = lire_json(&mut egare, 4, b"/v1/domaines").await;
    assert_eq!(statut, b"421", "{corps}");
    let (statut, corps) = lire_json(&mut egare, 8, b"/v1/version").await;
    assert_eq!(statut, b"200", "{corps}");
    // **LE JETON D'ÉCHO SE DÉLIVRE AUX RACINES** (décision 91) : un annuaire
    // local ne sait rien des droits, il renvoie.
    let (statut, corps) = poster(
        &mut egare,
        12,
        b"/v1/echo/jetons",
        br#"{"machine":"m-00000000000000000000000000"}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"421", "{}", String::from_utf8_lossy(&corps));
    // Une racine ne renvoie rien de tout cela : une machine n'a pas droit aux
    // groupes, c'est `401` — pas `421`. (Les domaines, eux, se LISENT sur la
    // voie machine depuis la 0.39.0 : la même racine les sert, `200`.)
    let (statut, corps) = lire_json(a_la_racine, *flux, b"/v1/groupes").await;
    *flux = flux.saturating_add(4);
    assert_eq!(
        statut, b"401",
        "une racine sert les groupes, elle ne renvoie pas : {corps}"
    );
    let (statut, corps) = lire_json(a_la_racine, *flux, b"/v1/domaines").await;
    *flux = flux.saturating_add(4);
    assert_eq!(
        statut, b"200",
        "une racine sert les domaines à une machine qui lit : {corps}"
    );
}

/// **Décision 70**, hors du futur déjà long de `la_federation_de_bout_en_bout` :
/// speedy, le titulaire, tourne sans `--peer` alors qu'helium est accepté ;
/// helium a un `--peer` qui n'est pas speedy. Chacun l'apprend des racines, le
/// dit à son journal et dans `GET /v1/version` — et continue de servir.
async fn la_paire_mal_reglee_se_dit(
    speedy_local: &AnnuaireLocal,
    helium_local: &AnnuaireLocal,
    alice: &mut ams_quic_client::Client,
    [n_speedy, n_helium, n_etranger]: [Identifiant; 3],
) {
    speedy_local
        .attendre_la_paire(asl_api::annuaire::EtatDePaire::SansPeer)
        .await;
    helium_local
        .attendre_la_paire(asl_api::annuaire::EtatDePaire::PeerInconnu)
        .await;
    {
        let journal = JOURNAL.lock().expect("le journal n'est pas empoisonné");
        assert!(
            journal
                .iter()
                .any(|ligne| ligne.starts_with("PAIRE MAL RÉGLÉE (sans-peer)")
                    && ligne.contains(n_speedy.texte().as_str())
                    && ligne.contains(n_helium.texte().as_str())),
            "speedy dit qu'il tourne sans --peer, et qui est l'autre membre"
        );
        assert!(
            journal
                .iter()
                .any(|ligne| ligne.starts_with("PAIRE MAL RÉGLÉE (peer-inconnu)")
                    && ligne.contains(n_etranger.texte().as_str())),
            "helium dit que son --peer ne désigne aucun membre accepté"
        );
    }
    let mut curieux = connecter(&speedy_local.racine, speedy_local.adresse).await;
    let (statut, version) = lire_json(&mut curieux, 0, b"/v1/version").await;
    assert_eq!(statut, b"200", "{version}");
    assert!(
        version.contains(r#""paire":"sans-peer""#),
        "GET /v1/version d'un membre dit sa paire : {version}"
    );
    let (statut, mes_annuaires) = lire_json(alice, 40, b"/v1/annuaires").await;
    assert_eq!(statut, b"200", "{mes_annuaires}");
    assert!(
        mes_annuaires.contains(r#""paire":"sans-peer""#)
            && mes_annuaires.contains(r#""paire":"peer-inconnu""#),
        "l'écran de l'annuaire le montre, membre par membre : {mes_annuaires}"
    );
}

#[tokio::test]
async fn la_federation_de_bout_en_bout() {
    let (racine, identite) = banc("federation");
    let (base, fichier) = entrepot("federation");
    let exploitant_cle = asl_cle::CleSecrete::depuis_entropie([0x0E; 32]);
    let (rendre_entrepot, entrepot_racine) = tokio::sync::oneshot::channel();
    // **LA RACINE NE PRÉSENTE QUE SON CERTIFICAT D'IDENTITÉ** (décision 58).
    let identite_racine = identite;
    // **TROIS SECONDES D'EXPIRATION** au lieu de trente : l'essai voit tomber
    // un service sans attendre la demi-minute du produit.
    let (adresse, dire_stop, tache) = lever_complet(
        identite,
        base,
        asl_proto::Bail::nouveau(10, 30).expect("un bail"),
        asl_auth::Politique::AttestationFacultative,
        Attestations::AUCUNE,
        None,
        ClesDeLExploitant {
            exploitant: Some(exploitant_cle.publique()),
            expiration_federee_us: Some(3_000_000),
            entrepot_partage: Some(rendre_entrepot),
            ..ClesDeLExploitant::default()
        },
    )
    .await;
    let entrepot_racine = entrepot_racine.await.expect("l'entrepôt de la racine");

    // ── LES COMPTES : ALICE POSSÈDE, BOB ADMINISTRE LES RACINES, CAROLE RIEN ─
    let mut alice = connecter(&racine, adresse).await;
    let (compte_a, _, _) = creer_un_compte(&mut alice, 0, 0xA1).await;
    let mut bob = connecter(&racine, adresse).await;
    let (compte_b, _, _) = creer_un_compte(&mut bob, 0, 0xB1).await;
    let mut carole = connecter(&racine, adresse).await;
    let _ = creer_un_compte(&mut carole, 0, 0xC1).await;
    let mut exploitant = connecter(&racine, adresse).await;
    let liaison = liaison_du_client(&exploitant);
    let defi = tirer_le_defi(&mut exploitant, 0).await;
    let (statut, _) = poster(
        &mut exploitant,
        4,
        b"/v1/administrateurs",
        &corps_d_exploitant(&exploitant_cle, &defi, &liaison, Some(compte_b)),
        b"application/octet-stream",
    )
    .await;
    assert_eq!(statut, b"204");

    // ── SPEEDY : DÉCLARÉ, PRÉSENTÉ, ACCEPTÉ ; LE DOMAINE LUI EST CONFIÉ ─────
    let (statut, rendu) = poster(
        &mut alice,
        8,
        b"/v1/annuaires",
        br#"{"adresse":"speedy.maison:6630"}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201");
    let speedy = asl_cle::CleSecrete::depuis_entropie([0x51; 32]);
    let n_speedy = asl_cle::identifiant_de_racine(&speedy.publique());
    let (statut, _) = se_presenter(
        &racine,
        adresse,
        &speedy,
        Some(&valeur_json(&rendu, "code")),
    )
    .await;
    assert_eq!(statut, b"200");
    let (statut, _) = poster(
        &mut bob,
        8,
        format!("/v1/inscriptions/{}/decision", n_speedy.texte()).as_bytes(),
        br#"{"accepte":true}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"204");
    let domaine_a = asl_registre::premier_domaine(compte_a);
    assert_eq!(
        poser_json(
            &mut alice,
            12,
            format!("/v1/domaines/{}/hebergeur", domaine_a.texte()).as_bytes(),
            format!("{{\"annuaire\":\"{}\"}}", n_speedy.texte()).as_bytes(),
        )
        .await,
        b"204"
    );

    // ── LES MACHINES : CELLE QUI SERT, RANGÉE ; CELLES QUI CHERCHENT ────────
    let cle_d = asl_cle::CleSecrete::depuis_entropie([0xD1; 32]);
    let machine_d = machine_du_compte(
        &mut alice,
        16,
        &racine,
        adresse,
        br#"{"nom":"grenier","capacites":["annonce"]}"#,
        &cle_d,
    )
    .await;
    assert_eq!(
        poser_json(
            &mut alice,
            20,
            format!("/v1/machines/{}/domaine", machine_d.texte()).as_bytes(),
            format!("{{\"domaine\":\"{}\"}}", domaine_a.texte()).as_bytes(),
        )
        .await,
        b"204"
    );
    let cle_l = asl_cle::CleSecrete::depuis_entropie([0xD2; 32]);
    let machine_l = machine_du_compte(
        &mut alice,
        24,
        &racine,
        adresse,
        br#"{"nom":"portable","capacites":["lecture"]}"#,
        &cle_l,
    )
    .await;
    let cle_c = asl_cle::CleSecrete::depuis_entropie([0xD3; 32]);
    let machine_c = machine_du_compte(
        &mut carole,
        8,
        &racine,
        adresse,
        br#"{"nom":"intrus","capacites":["lecture"]}"#,
        &cle_c,
    )
    .await;

    // ── L'ANNUAIRE LOCAL SE LÈVE, ET REÇOIT LA MACHINE DE SON DOMAINE ───────
    let speedy_local =
        // **SPEEDY FÉDÈRE SOUS LA SEULE IDENTITÉ DE LA RACINE** (décision 53) :
        // aucune autorité, un locateur IP, la clé attendue.
        lever_un_annuaire_local(
            "federation-speedy",
            asl_loop_tokio::Confiance::par_identite(&[identite_racine.publique()]),
            adresse,
            speedy,
            200,
            // **SPEEDY PUBLIE SES LOCATEURS** (décision 57) : ils remplacent
            // l'adresse déclarée.
            &["[2001:db8::51]:6630", "192.0.2.51:6630"],
            // **ET TOURNE SANS `--peer`** — l'oubli du 2026-09-28.
            None,
        )
        .await;
    speedy_local.attendre_la_machine(machine_d).await;
    // **LA VOIE S'EST OUVERTE SOUS LA SEULE IDENTITÉ** — et le journal le dit.
    let ouverte_par_cle = format!(
        "fédération vers 127.0.0.1:{} ouverte : clé prouvée (TLS : identité par la clé)",
        adresse.port()
    );
    assert!(
        JOURNAL
            .lock()
            .expect("le journal n'est pas empoisonné")
            .iter()
            .any(|ligne| ligne == &ouverte_par_cle),
        "speedy devait croire la racine par sa clé"
    );
    assert!(
        !speedy_local
            .entrepot
            .machines_federees()
            .expect("les machines reçues")
            .iter()
            .any(|(quelle, _)| *quelle == machine_l || *quelle == machine_c),
        "seules les machines de ses domaines lui sont transmises"
    );

    // ── À LA RACINE, LA MACHINE EST RENVOYÉE CHEZ ELLE : `421` ──────────────
    let mut a_la_racine = connecter(&racine, adresse).await;
    let (statut, corps) = annoncer_depot(&mut a_la_racine, machine_d, &cle_d).await;
    assert_eq!(statut, b"421", "{corps}");
    assert!(
        corps.contains(n_speedy.texte().as_str())
            && corps.contains(r#""adresses":["[2001:db8::51]:6630","192.0.2.51:6630"]"#)
            && identite_de_chaque_adresse(&corps)
                .iter()
                .all(|(_, identite)| identite == n_speedy.texte().as_str())
            && !corps.contains("speedy.maison"),
        "le `421` rend les locateurs publiés, pas l'adresse déclarée : {corps}"
    );
    // **SEUL, ET RIEN À REDIRE** (décision 70) : speedy n'a pas d'autre
    // membre accepté, et pas de `--peer`.
    speedy_local
        .attendre_la_paire(asl_api::annuaire::EtatDePaire::Seul)
        .await;
    // Et l'application du propriétaire les lit dans `GET /v1/annuaires`.
    let (statut, mes_annuaires) = lire_json(&mut alice, 28, b"/v1/annuaires").await;
    assert!(
        mes_annuaires.contains(r#""paire":"seul""#),
        "l'écran de l'annuaire dit ce que le membre conclut : {mes_annuaires}"
    );
    assert_eq!(statut, b"200", "{mes_annuaires}");
    assert!(
        mes_annuaires.contains(
            r#""adresse":"speedy.maison:6630","locateurs":["[2001:db8::51]:6630","192.0.2.51:6630"]"#
        ),
        "{mes_annuaires}"
    );
    // **LA LISTE DES RACINES, LUE ET VÉRIFIÉE** sur une connexion vérifiée
    // par la clé de la racine (décision 56) : la liste embarquée.
    let apprises = asl_loop_tokio::racines::apprendre_les_racines(
        &format!("127.0.0.1:{}", adresse.port()),
        &asl_loop_tokio::Confiance::par_identite(&[identite_racine.publique()]),
    )
    .await
    .expect("la liste se lit et se vérifie");
    assert_eq!(
        apprises
            .iter()
            .map(|apprise| apprise.identifiant.texte().as_str().to_owned())
            .collect::<Vec<_>>(),
        asl_loop_tokio::racines::RACINES.map(|racine| racine.identifiant.to_owned())
    );

    // ── CHEZ ELLE, ELLE ANNONCE ; PAR LA RACINE, ON LA TROUVE ───────────────
    let mut chercheur = connecter(&racine, adresse).await;
    authentifier(&mut chercheur, machine_l, &cle_l, 0, 4).await;
    let mut flux = 8_u64;
    let mut daemon = connecter(&speedy_local.racine, speedy_local.adresse).await;
    let annonce_faite = std::time::Instant::now();
    let (statut, corps) = annoncer_depot(&mut daemon, machine_d, &cle_d).await;
    assert_eq!(statut, b"200", "{corps}");

    // **UN ANNUAIRE LOCAL N'A AUCUN COMPTE** (décision 62) — voir
    // `un_annuaire_local_renvoie_aux_racines`, hors de ce futur déjà long.
    Box::pin(un_annuaire_local_renvoie_aux_racines(
        &speedy_local.racine,
        speedy_local.adresse,
        &mut chercheur,
        &mut flux,
    ))
    .await;

    let (latence, trouve) = chercher_jusqu_a(
        &mut chercheur,
        &mut flux,
        machine_d,
        b"200",
        std::time::Duration::from_secs(5),
    )
    .await
    .expect("le service annoncé à l'annuaire local se trouve par la racine");
    assert!(trouve.contains("49152"), "{trouve}");
    eprintln!(
        "fédération : annoncé chez l'annuaire local, trouvé par la racine en {:?} ({:?} \
         depuis le début de l'annonce)",
        latence,
        annonce_faite.elapsed()
    );

    // Qui n'a pas le droit de localiser ne trouve rien.
    let mut intrus = connecter(&racine, adresse).await;
    authentifier(&mut intrus, machine_c, &cle_c, 0, 4).await;
    let (statut, _) = lire_json(
        &mut intrus,
        8,
        format!("/v1/ou/{}/depot", machine_d.texte()).as_bytes(),
    )
    .await;
    assert_eq!(statut, b"404", "sans droit, un service fédéré n'existe pas");

    // **L'ÉCRAN DU PROPRIÉTAIRE VOIT LE SERVICE, PAR LA RACINE** (décision
    // 60) : `GET /v1/machines/{m}/services` rend ce que l'annuaire local
    // rapporte, et dit qui l'a sondé. Le daemon est venu de 127.0.0.1, et
    // l'annuaire local se joint ailleurs (ses locateurs publiés) : sa sonde
    // n'est pas une sonde de l'intérieur.
    let (statut, services) = lire_json(
        &mut alice,
        32,
        format!("/v1/machines/{}/services", machine_d.texte()).as_bytes(),
    )
    .await;
    assert_eq!(statut, b"200", "{services}");
    assert!(
        services.contains("\"nom\":\"depot\"") && services.contains("\"etat\":\"annonce\""),
        "le service fédéré se voit vivant par la racine : {services}"
    );
    assert!(
        services.contains(&format!("\"sonde_par\":\"{}\"", n_speedy.texte().as_str())),
        "l'écran sait QUI a sondé : {services}"
    );
    assert!(
        services.contains("\"sonde_locale\":false"),
        "le daemon n'est pas venu d'une adresse de l'annuaire local : {services}"
    );
    // Un autre compte ne voit rien de cette machine par cette porte.
    let (statut, rien) = lire_json(
        &mut carole,
        12,
        format!("/v1/machines/{}/services", machine_d.texte()).as_bytes(),
    )
    .await;
    assert_eq!(statut, b"200");
    assert_eq!(
        rien, "[]",
        "la porte de l'administration n'ouvre que ses propres machines"
    );

    // **LE NOM SEUL EST ÉCRIT DANS L'ENTREPÔT DES RACINES** (C13 amendée,
    // décision 100) : une ligne de service — machine, nom, `s-…` dérivé —,
    // jamais l'état vivant ni l'adresse, qui n'ont pas de colonne.
    let derive = asl_registre::service_derive(machine_d, b"depot");
    assert_eq!(
        entrepot_racine
            .service_par_nom(machine_d, "depot")
            .expect("une lecture"),
        Some(derive),
        "le nom du service fédéré est rangé, sous son identifiant dérivé"
    );
    let rangees = entrepot_racine
        .services_de_machine(machine_d)
        .expect("les services");
    assert_eq!(rangees.len(), 1);
    assert_eq!(
        rangees.first().map(|(_, rangee)| rangee.nom.octets()),
        Some(&b"depot"[..])
    );

    // ── LA CLÉ DE L'ANNUAIRE LOCAL N'OUVRE PAS LA VOIE ENTRE RACINES, ET IL ─
    // ── N'EST CRU QUE SUR SES DOMAINES (C11) ────────────────────────────────
    let speedy_brut = asl_cle::CleSecrete::depuis_entropie([0x51; 32]);
    let mut brut = connecter(&racine, adresse).await;
    prouver_la_racine(&mut brut, &speedy_brut, 0, 4).await;
    let (statut, _) = lire_json(&mut brut, 8, b"/v1/pair/operations?apres=0").await;
    assert_eq!(statut, b"401", "un annuaire local n'est pas l'autre racine");
    let mut entree = [0_u8; 64];
    let etrangere = asl_registre::EntreeDEtat {
        service: Identifiant::depuis_entropie(Genre::Service, [0x99; 16]),
        machine: machine_c,
        nom: asl_registre::NomRange::nouveau("depot").expect("un nom"),
        reponse: None,
        passerelle: None,
    };
    let n = etrangere.ecrire(&mut entree).expect("une entrée");
    let (statut, _) = poster(
        &mut brut,
        12,
        b"/v1/federation/etat",
        &entree[..n],
        b"application/octet-stream",
    )
    .await;
    assert_eq!(
        statut, b"403",
        "une machine hors de ses domaines refuse le rapport"
    );
    assert!(
        JOURNAL
            .lock()
            .expect("le journal")
            .iter()
            .any(|ligne| ligne.contains("C11") && ligne.contains(machine_c.texte().as_str())),
        "le refus se journalise"
    );
    // Une machine, même accréditée, n'atteint pas la voie de l'annuaire local.
    let (statut, _) = lire_json(&mut chercheur, flux, b"/v1/federation/machines?apres=0").await;
    flux = flux.saturating_add(4);
    assert_eq!(statut, b"401");

    // ── LA PAIRE : HELIUM, ACCEPTÉ ; SPEEDY TOMBE, HELIUM PORTE ─────────────
    let (statut, rendu) = poster(
        &mut alice,
        36,
        format!("/v1/annuaires/{}/membres", n_speedy.texte()).as_bytes(),
        br#"{"adresse":"helium.maison:6630"}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201");
    let helium = asl_cle::CleSecrete::depuis_entropie([0x53; 32]);
    let n_helium = asl_cle::identifiant_de_racine(&helium.publique());
    let n_etranger = asl_cle::identifiant_de_racine(
        &asl_cle::CleSecrete::depuis_entropie([0x5F; 32]).publique(),
    );
    let (statut, _) = se_presenter(
        &racine,
        adresse,
        &helium,
        Some(&valeur_json(&rendu, "code")),
    )
    .await;
    assert_eq!(statut, b"200");
    let (statut, _) = poster(
        &mut bob,
        12,
        format!("/v1/inscriptions/{}/decision", n_helium.texte()).as_bytes(),
        br#"{"accepte":true}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"204");
    let helium_local =
        // **HELIUM, PAR L'IDENTITÉ DITE** — `--federation <locateur>=<n-…>`
        // (décision 58) : l'identifiant, pas la clé.
        lever_un_annuaire_local(
            "federation-helium",
            asl_loop_tokio::Confiance::par_identifiants(&[asl_cle::identifiant_de_racine(
                &identite_racine.publique(),
            )]),
            adresse,
            helium,
            200,
            // Helium n'en publie aucun : son adresse déclarée sert.
            &[],
            // **ET SON `--peer` DÉSIGNE UNE CLÉ QUI N'EST PAS CELLE DE SPEEDY**
            // (décision 70) : une faute de copie de `pair.pub`.
            Some(n_etranger),
        )
        .await;
    helium_local.attendre_la_machine(machine_d).await;
    assert!(
        JOURNAL
            .lock()
            .expect("le journal n'est pas empoisonné")
            .iter()
            .filter(|ligne| *ligne == &ouverte_par_cle)
            .count()
            >= 2,
        "helium devait croire la racine par son identité, comme speedy"
    );
    // ── DÉCISION 70 : LA PAIRE MAL RÉGLÉE SE DIT, DES DEUX CÔTÉS ────────────
    //
    // Speedy, le titulaire, tourne sans `--peer` alors qu'helium est accepté ;
    // helium a un `--peer` qui n'est pas speedy. Chacun l'apprend des racines,
    // le dit à son journal et dans `GET /v1/version` — et continue de servir.
    Box::pin(la_paire_mal_reglee_se_dit(
        &speedy_local,
        &helium_local,
        &mut alice,
        [n_speedy, n_helium, n_etranger],
    ))
    .await;

    // **LA PAIRE DANS LE `421`** : les locateurs de speedy, l'adresse
    // déclarée d'helium — chaque membre les siens.
    // La même connexion que le premier `421` : le harnais borne les siennes.
    let annonce = format!(
        r#"{{"machine":"{}","service":"depot","points":[{{"protocole":"tcp","port":49152}}]}}"#,
        machine_d.texte()
    );
    let (statut, corps) = poster(
        &mut a_la_racine,
        12,
        b"/v1/annonce",
        annonce.as_bytes(),
        b"application/json",
    )
    .await;
    let corps = String::from_utf8_lossy(&corps);
    assert_eq!(statut, b"421", "{corps}");
    assert!(
        corps.contains("[2001:db8::51]:6630") && corps.contains("helium.maison:6630"),
        "{corps}"
    );
    // **CHAQUE ADRESSE AVEC L'IDENTITÉ DE SON MEMBRE** (décision 59) : les deux
    // locateurs de speedy sous speedy, l'adresse d'helium sous helium — c'est
    // la clé d'helium qu'un client doit trouver au bout de la sienne.
    let face_a_face = identite_de_chaque_adresse(&corps);
    assert_eq!(
        face_a_face.len(),
        3,
        "deux locateurs de speedy, l'adresse d'helium : {corps}"
    );
    for (adresse, identite) in &face_a_face {
        let attendue = if adresse == "helium.maison:6630" {
            n_helium
        } else {
            n_speedy
        };
        assert_eq!(identite, attendue.texte().as_str(), "{adresse} : {corps}");
    }

    // ── LE PRÉFIXE CHANGE EN SERVICE : LA VOIE LE POUSSE, SANS SE ROUVRIR ───
    //
    // (décision 64) Le détecteur de `--locator auto` republie ; le fédérateur
    // le voit au tour suivant de sa boucle et le pose à la racine, qui le
    // prend pour le même membre — la même clé prouvée, une autre adresse — et
    // remplace l'ancienne.
    assert!(
        speedy_local
            .locateurs
            .publier(vec!["[2001:db8:1::51]:6630".to_owned()])
    );
    let ou_joindre_speedy = || -> Vec<String> {
        entrepot_racine
            .membre_d_annuaire(n_speedy)
            .expect("lisible")
            .expect("speedy est membre")
            .ou_joindre()
            .iter()
            .map(|adresse| adresse.texte().to_owned())
            .collect()
    };
    // La racine range AVANT de répondre, et le fédérateur ne le dit qu'à la
    // réponse : on attend les deux.
    let publie = format!(
        "fédération vers 127.0.0.1:{} : localisateur publié — [2001:db8:1::51]:6630 (204)",
        adresse.port()
    );
    let dit = || {
        JOURNAL
            .lock()
            .expect("le journal n'est pas empoisonné")
            .iter()
            .any(|ligne| ligne == &publie)
    };
    for _ in 0..100_u32 {
        if ou_joindre_speedy() == ["[2001:db8:1::51]:6630"] && dit() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(
        ou_joindre_speedy(),
        ["[2001:db8:1::51]:6630"],
        "la nouvelle adresse remplace les deux anciennes"
    );
    assert!(dit(), "le fédérateur dit ce qu'il a publié");

    // Speedy s'arrête ; le daemon se replie sur helium.
    speedy_local.arreter().await;
    let mut daemon = connecter(&helium_local.racine, helium_local.adresse).await;
    let (statut, corps) = annoncer_depot(&mut daemon, machine_d, &cle_d).await;
    assert_eq!(statut, b"200", "{corps}");
    // Au-delà de l'expiration de ce que speedy disait, helium porte seul.
    tokio::time::sleep(std::time::Duration::from_millis(3_500)).await;
    let (_, trouve) = chercher_jusqu_a(
        &mut chercheur,
        &mut flux,
        machine_d,
        b"200",
        std::time::Duration::from_secs(2),
    )
    .await
    .expect("le second membre porte le service quand le premier est tombé");
    assert!(trouve.contains("49152"), "{trouve}");
    // L'écran le voit aussi, et sait que c'est HELIUM qui le rapporte.
    let (statut, services) = lire_json(
        &mut alice,
        44,
        format!("/v1/machines/{}/services", machine_d.texte()).as_bytes(),
    )
    .await;
    assert_eq!(statut, b"200", "{services}");
    assert!(
        services.contains(&format!("\"sonde_par\":\"{}\"", n_helium.texte().as_str())),
        "le rapport retenu est celui du membre qui le dit vivant : {services}"
    );

    // ── HELIUM SE TAIT : EN MOINS DE L'EXPIRATION, PLUS RIEN ────────────────
    helium_local.federateur.abort();
    let tait = std::time::Instant::now();
    let (apres, _) = chercher_jusqu_a(
        &mut chercheur,
        &mut flux,
        machine_d,
        b"404",
        std::time::Duration::from_secs(6),
    )
    .await
    .expect("un annuaire local qui se tait ne fait plus rien vivre aux racines");
    assert!(
        apres <= std::time::Duration::from_millis(4_000),
        "le service doit tomber dans l'expiration : {apres:?}"
    );
    eprintln!(
        "fédération : l'annuaire local s'est tu, le service est tombé en {:?}",
        tait.elapsed()
    );
    // Et l'écran le montre parti, sans motif : plus personne ne le confirme
    // (C6), mais sa ligne se garde pour toujours (décision 102).
    let (statut, services) = lire_json(
        &mut alice,
        48,
        format!("/v1/machines/{}/services", machine_d.texte()).as_bytes(),
    )
    .await;
    assert_eq!(statut, b"200");
    assert_eq!(
        services,
        format!(
            r#"[{{"service":"{}","nom":"depot","etat":"parti","volontaire":null}}]"#,
            derive.texte().as_str()
        ),
        "un service que plus personne ne rapporte est parti, et reste"
    );

    helium_local.arreter().await;
    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
}

// ── LA CONVERGENCE D'UNE PAIRE ET LE VIVIER (décisions 69 et 72) ──────────

#[tokio::test]
async fn une_session_vivante_ne_bouge_pas_quand_un_pair_d_avant_la_derivation_declare_le_meme_service()
 {
    // **CE QUE LA DÉCISION 72 FAIT DU DÉFAUT (b) DE LA DÉCISION 69.** Un
    // membre tient un daemon sous le `s-…` DÉRIVÉ ; l'opération de son pair,
    // encore en 0.36.0, arrive, plus ancienne, pour le même `(machine, nom)`,
    // sous un ALÉA. En 0.36.0, l'entrepôt aurait gardé celle du pair et la
    // session aurait dû suivre ; en 0.37.0, le service est RÉ-IDENTIFIÉ par
    // dérivation : rien ne se remplace, la session reste où elle est, le
    // daemon reste publié vivant sous le dérivé — jamais `parti` —, et
    // l'effet nomme l'écart pour le journal. L'essai tient le rôle du tireur.
    let (racine, identite) = banc("convergence-vivier");
    let (base, fichier) = entrepot("convergence-vivier");
    // La machine est enrôlée AUX RACINES ; ce membre la reçoit d'elles.
    let (aux_racines, fichier_racines) = entrepot("convergence-vivier-racines");
    let compte = Identifiant::depuis_entropie(Genre::Utilisateur, [0xC7; 16]);
    let machine = Identifiant::depuis_entropie(Genre::Machine, [0xC7; 16]);
    let secrete = asl_cle::CleSecrete::depuis_entropie([0xC7; 32]);
    machine_enrolee(
        &aux_racines,
        machine,
        compte,
        secrete.publique().octets(),
        TOUT,
    );
    let enregistrement = aux_racines
        .machine(machine)
        .expect("lisible")
        .expect("enrôlée");
    base.ranger_les_machines_federees(&[asl_registre::MachineFederee {
        machine,
        enregistrement,
    }])
    .expect("reçue des racines");

    let publies = Arc::new(asl_loop_tokio::ServicesPublies::nouvelle());
    let (rendre_fermetures, fermetures) = tokio::sync::oneshot::channel();
    let (rendre_entrepot, entrepot_local) = tokio::sync::oneshot::channel();
    let (adresse, dire_stop, tache) = lever_complet(
        identite,
        base,
        asl_proto::Bail::nouveau(10, 30).expect("un bail"),
        asl_auth::Politique::AttestationFacultative,
        Attestations::AUCUNE,
        None,
        ClesDeLExploitant {
            publies: Some(Arc::clone(&publies)),
            fermetures: Some(rendre_fermetures),
            entrepot_partage: Some(rendre_entrepot),
            ..ClesDeLExploitant::default()
        },
    )
    .await;
    let fermetures = fermetures.await.expect("les fermetures");
    let entrepot_local = entrepot_local.await.expect("l'entrepôt");

    let mut daemon = connecter(&racine, adresse).await;
    let (statut, corps) = annoncer_depot(&mut daemon, machine, &secrete).await;
    assert_eq!(statut, b"200", "{corps}");
    let frappe = entrepot_local
        .service_par_nom(machine, "depot")
        .expect("lisible")
        .expect("déclaré à l'annonce");

    // Ce que la boucle publie pour `depot` : `(s-…, vivant ?)`. La boucle ne
    // publie qu'à son tour ; un datagramme du daemon la réveille.
    let mut flux = 12_u64;
    let mut attendre = async |voulu: (Identifiant, bool), daemon: &mut ams_quic_client::Client| {
        for _ in 0..60_u32 {
            let (_, liste) = publies.lire();
            let vu = liste
                .iter()
                .find(|publie| publie.nom.octets() == b"depot")
                .map(|publie| (publie.service, publie.reponse.clone()));
            if let Some((service, reponse)) = &vu
                && (*service, reponse.is_some()) == voulu
            {
                return reponse.clone();
            }
            let _ = lire_json(daemon, flux, b"/v1/vu").await;
            flux = flux.saturating_add(4);
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("la publication n'est jamais devenue {voulu:?}");
    };
    attendre((frappe, true), &mut daemon).await;

    // Le pair avait déclaré `depot` AVANT : même compteur, un identifiant
    // d'annuaire plus petit — le cas du 2026-09-28, où `n-4EQ…` a gagné.
    let tenue = entrepot_local
        .service(frappe)
        .expect("lisible")
        .expect("déclaré")
        .estampille;
    let pair = Identifiant::depuis_entropie(Genre::Annuaire, [0x00; 16]);
    let plus_ancienne = asl_registre::Estampille {
        compteur: tenue.compteur,
        racine: pair,
    };
    assert!(plus_ancienne < tenue);
    assert_eq!(
        frappe,
        asl_registre::service_derive(machine, b"depot"),
        "le `s-…` frappé à l'annonce est le dérivé"
    );
    let alea = Identifiant::depuis_entropie(Genre::Service, [0xC8; 16]);
    let fait = entrepot_local
        .appliquer(
            pair,
            &asl_registre::Cadre::Operation {
                estampille: plus_ancienne,
                operation: asl_registre::Operation::Service {
                    service: alea,
                    enregistrement: asl_registre::Service {
                        provenance: Provenance::Ici,
                        estampille: plus_ancienne,
                        machine,
                        nom: asl_registre::NomRange::nouveau("depot").expect("un nom"),
                    },
                },
            },
            false,
        )
        .expect("appliquée");
    let asl_store::Applique::Faite { effets, .. } = fait else {
        panic!("appliquée : {fait:?}");
    };
    assert!(effets.remplaces.is_empty(), "rien ne se remplace");
    assert_eq!(effets.reidentifies, vec![(alea, frappe)]);
    assert_eq!(
        entrepot_local
            .service_par_nom(machine, "depot")
            .expect("lisible"),
        Some(frappe)
    );

    // **LE DAEMON RESTE VIVANT, sous le dérivé** — la publication suivante le
    // dit, et sa réponse ne porte pas l'aléa du pair.
    let _ = &fermetures;
    let reponse = attendre((frappe, true), &mut daemon)
        .await
        .expect("vivant, avec sa réponse");
    let reponse = String::from_utf8_lossy(&reponse);
    assert!(
        reponse.contains(frappe.texte().as_str()),
        "la réponse publiée porte le dérivé : {reponse}"
    );
    assert!(
        !reponse.contains(alea.texte().as_str()),
        "et jamais l'aléa du pair : {reponse}"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
    let _ = std::fs::remove_file(&fichier_racines);
}

#[tokio::test]
async fn les_deux_membres_d_une_paire_rendent_le_meme_service_sans_se_parler() {
    // **I1 DE BOUT EN BOUT, SANS `--peer`** (décisions 65 et 66) : le cas du
    // 2026-09-28, où speedy et helium, qui ne se répliquaient pas, avaient
    // chacun frappé le sien. Deux membres, deux entrepôts, aucune voie entre
    // eux ; le même daemon s'annonce à l'un, puis à l'autre : le même `s-…`,
    // le dérivé, dans les deux réponses.
    let (aux_racines, fichier_racines) = entrepot("paire-derivee-racines");
    let compte = Identifiant::depuis_entropie(Genre::Utilisateur, [0xD1; 16]);
    let machine = Identifiant::depuis_entropie(Genre::Machine, [0xD1; 16]);
    let secrete = asl_cle::CleSecrete::depuis_entropie([0xD1; 32]);
    machine_enrolee(
        &aux_racines,
        machine,
        compte,
        secrete.publique().octets(),
        TOUT,
    );
    let enregistrement = aux_racines
        .machine(machine)
        .expect("lisible")
        .expect("enrôlée");
    let derive = asl_registre::service_derive(machine, b"depot");

    let mut rendus = Vec::new();
    for membre in ["paire-derivee-speedy", "paire-derivee-helium"] {
        let (racine, identite) = banc(membre);
        let (base, fichier) = entrepot(membre);
        base.se_savoir_annuaire_local();
        base.ranger_les_machines_federees(&[asl_registre::MachineFederee {
            machine,
            enregistrement,
        }])
        .expect("reçue des racines");
        let (adresse, dire_stop, tache) = lever(identite, base).await;
        let mut daemon = connecter(&racine, adresse).await;
        let (statut, corps) = annoncer_depot(&mut daemon, machine, &secrete).await;
        assert_eq!(statut, b"200", "{corps}");
        rendus.push(corps);
        let _ = dire_stop.send(());
        let _ = tache.await;
        let _ = std::fs::remove_file(&fichier);
    }
    for corps in &rendus {
        assert!(
            corps.contains(derive.texte().as_str()),
            "chaque membre rend le dérivé {derive} : {corps}"
        );
    }
    let _ = std::fs::remove_file(&fichier_racines);
}

#[tokio::test]
async fn un_daemon_qui_se_reannonce_apres_la_migration_retrouve_le_derive_et_n_est_pas_parti() {
    // **LE REDÉMARRAGE EN 0.37.0** : l'entrepôt de la 0.36.0 (la fixture
    // d'`asl-store`, `s-…` tirés) est migré à l'ouverture ; le daemon qui
    // était connecté se reconnecte et se ré-annonce. Il retrouve SON service
    // — sous le dérivé, pas un second —, il est publié vivant, et rien n'est
    // publié sous l'aléa d'hier : aucun `parti` qui ne soit vrai.
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../asl-store/tests/fixtures/entrepot-0.36.0.redb");
    let chemin = std::env::temp_dir().join(format!(
        "asl-bout-{}-reannonce-migree.redb",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&chemin);
    std::fs::copy(&fixture, &chemin).expect("la fixture se copie");
    let base = Entrepot::ouvrir(
        &chemin,
        Identifiant::depuis_entropie(Genre::Annuaire, [0xEE; 16]),
    )
    .expect("migrée à l'ouverture");
    let migration = base.migration_des_identifiants().expect("elle a eu lieu");
    assert_eq!(migration.reidentifies, 3);
    let grenier = Identifiant::analyser("m-1P7N24PMJSC1KPWXBWGE59364Z").expect("le grenier");
    let alea_d_hier = Identifiant::analyser("s-52N6RBFFP5SK9XNRF8XZVFT10B").expect("l'aléa");
    let derive = asl_registre::service_derive(grenier, b"depot");
    let secrete = asl_cle::CleSecrete::depuis_entropie([0x10; 32]);
    // Le rôle d'un membre : la boucle publie les services des machines
    // reçues des racines, et c'est cette publication que l'essai lit.
    let enregistrement = base.machine(grenier).expect("lisible").expect("le grenier");
    base.se_savoir_annuaire_local();
    base.ranger_les_machines_federees(&[asl_registre::MachineFederee {
        machine: grenier,
        enregistrement,
    }])
    .expect("reçue");

    let (racine, identite) = banc("reannonce-migree");
    let publies = Arc::new(asl_loop_tokio::ServicesPublies::nouvelle());
    let (adresse, dire_stop, tache) = lever_complet(
        identite,
        base,
        asl_proto::Bail::nouveau(10, 30).expect("un bail"),
        asl_auth::Politique::AttestationFacultative,
        Attestations::AUCUNE,
        None,
        ClesDeLExploitant {
            publies: Some(Arc::clone(&publies)),
            ..ClesDeLExploitant::default()
        },
    )
    .await;
    let mut daemon = connecter(&racine, adresse).await;
    let (statut, corps) = annoncer_depot(&mut daemon, grenier, &secrete).await;
    assert_eq!(statut, b"200", "{corps}");
    assert!(
        corps.contains(derive.texte().as_str()),
        "le daemon retrouve le dérivé : {corps}"
    );
    assert!(!corps.contains(alea_d_hier.texte().as_str()), "{corps}");

    // Ce que la boucle publie : `depot` vivant sous le dérivé, et l'aléa
    // d'hier nulle part.
    let mut flux = 12_u64;
    let mut vivant = false;
    for _ in 0..60_u32 {
        let (_, liste) = publies.lire();
        assert!(
            liste.iter().all(|publie| publie.service != alea_d_hier),
            "l'aléa d'hier n'est plus publié"
        );
        if liste
            .iter()
            .any(|publie| publie.service == derive && publie.reponse.is_some())
        {
            vivant = true;
            break;
        }
        let _ = lire_json(&mut daemon, flux, b"/v1/vu").await;
        flux = flux.saturating_add(4);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        vivant,
        "le daemon ré-annoncé est publié vivant sous le dérivé"
    );
    let (_, liste) = publies.lire();
    assert_eq!(
        liste
            .iter()
            .filter(|publie| publie.machine == grenier && publie.nom.octets() == b"depot")
            .count(),
        1,
        "un seul `depot` : rien ne s'est dédoublé"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&chemin);
}

// ── L'IDENTITÉ PAR LA CLÉ (décisions 53 à 58) ──────────────────────────────

#[tokio::test]
async fn un_annuaire_ne_presente_que_son_identite_et_la_forme_d_hier_est_refusee() {
    // **C'EST LA FIN DE LA DÉCISION 58, SUR UNE VRAIE SOCKET** : l'annuaire
    // présente son certificat d'identité à tous — même à qui envoie un nom —,
    // un client qui attend sa clé le croit, un client qui en attend une autre
    // ne le croit pas, et **un client d'hier — une autorité PEM, un nom — est
    // refusé** : aucune chaîne ne lui est plus servie.
    let (racine, identite) = banc("identite-seule");
    let (base, fichier) = entrepot("identite-seule");
    let (adresse, dire_stop, tache) = lever(identite, base).await;
    let locateur = format!("127.0.0.1:{}", adresse.port());

    asl_loop_tokio::confiance::sonder(&locateur, &racine)
        .await
        .expect("l'annuaire est cru par sa clé");
    // Par son identifiant `n-…` aussi — `--federation <locateur>=<n-…>`.
    asl_loop_tokio::confiance::sonder(
        &locateur,
        &asl_loop_tokio::Confiance::par_identifiants(&[asl_cle::identifiant_de_racine(
            &identite.publique(),
        )]),
    )
    .await
    .expect("l'annuaire est cru par son identifiant");
    // **UNE AUTRE CLÉ N'EST PAS L'ANNUAIRE.**
    let autre = asl_cle::CleSecrete::depuis_entropie([0x62; 32]);
    assert!(
        asl_loop_tokio::confiance::sonder(
            &locateur,
            &asl_loop_tokio::Confiance::par_identite(&[autre.publique()]),
        )
        .await
        .is_err(),
        "un annuaire qui ne tient pas la clé attendue ne doit pas être cru"
    );
    // Rien à croire ne se monte pas.
    assert!(
        asl_loop_tokio::confiance::sonder(&locateur, &asl_loop_tokio::Confiance::default())
            .await
            .is_err()
    );

    // **UN CLIENT D'HIER** : une autorité PEM épinglée, le nom `localhost`
    // en SNI — la forme que `--peer-ca`, `--federation-ca` et `--ca` montaient.
    // Le certificat d'identité ne remonte à aucune autorité : la poignée de
    // main échoue chez lui (le harnais le dit en paniquant sur la faute TLS).
    let (autorite, racine_d_hier, _, _) = poussee("identite-seule-hier");
    let hier = tokio::spawn(async move {
        let mut client =
            ams_quic_client::Client::new(ams_quic_client::config_client(&racine_d_hier), adresse)
                .await;
        for _ in 0..64_u32 {
            client.parler().await;
            if !client.ecouter().await {
                break;
            }
        }
        client.export(b"essai", None).is_some()
    })
    .await;
    let refus = match hier {
        Ok(etablie) => panic!("un client d'hier a fini sa poignée de main : {etablie}"),
        Err(chute) => chute,
    };
    assert!(refus.is_panic(), "{refus}");
    let dit = refus.into_panic();
    let dit = dit
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| dit.downcast_ref::<&str>().map(|quoi| (*quoi).to_owned()))
        .unwrap_or_default();
    assert!(
        dit.contains("InvalidCertificate"),
        "le client d'hier refuse le certificat d'identité : {dit}"
    );

    let _ = dire_stop.send(());
    let _ = tache.await;
    let _ = std::fs::remove_file(&fichier);
    let _ = std::fs::remove_dir_all(&autorite);
}

/// Chaque adresse d'un `421`, et l'identité écrite en face (décision 59) :
/// `adresses` et `identites` se lisent ensemble, rang par rang.
fn identite_de_chaque_adresse(corps: &str) -> Vec<(String, String)> {
    let entre = |debut: &str, fin: &str| -> String {
        let depart = corps
            .find(debut)
            .map_or(0, |i| i.saturating_add(debut.len()));
        let reste = &corps[depart..];
        reste[..reste.find(fin).unwrap_or(reste.len())].to_owned()
    };
    // Une adresse IPv6 porte ses crochets : la liste finit à `"]`, pas au
    // premier `]`.
    let adresses: Vec<String> = entre("\"adresses\":[\"", "\"]")
        .split("\",\"")
        .map(str::to_owned)
        .collect();
    let identites: Vec<String> = entre("\"identites\":\"", "\"")
        .split(' ')
        .map(str::to_owned)
        .collect();
    assert_eq!(adresses.len(), identites.len(), "{corps}");
    adresses.into_iter().zip(identites).collect()
}

// ── L'`asl-directory` (décisions 73 à 87, 0.38.0) ───────────────────────────

/// Le flux suivant d'une connexion : un flux bidirectionnel ouvert par le
/// client tous les quatre.
fn suivant(flux: &mut u64) -> u64 {
    let pris = *flux;
    *flux = flux.saturating_add(4);
    pris
}

/// Une racine de trois secondes d'expiration fédérée ; alice possède, bob
/// administre les racines ; speedy — l'annuaire d'alice — est accepté, et le
/// premier domaine d'alice lui est confié.
struct SceneDAnnuaire {
    racine: asl_loop_tokio::Confiance,
    identite: &'static asl_cle::CleSecrete,
    adresse: SocketAddr,
    dire_stop: tokio::sync::oneshot::Sender<()>,
    tache: tokio::task::JoinHandle<Comptes>,
    fichier: PathBuf,
    alice: ams_quic_client::Client,
    flux_alice: u64,
    bob: ams_quic_client::Client,
    flux_bob: u64,
    compte_b: Identifiant,
    /// Le compte d'alice.
    compte_a: Identifiant,
    domaine_a: Identifiant,
    n_speedy: Identifiant,
    /// L'entrepôt de la racine, pour voir ce qui est rangé sur son disque.
    entrepot: Arc<Entrepot>,
}

async fn monter_une_scene_d_annuaire(nom: &str) -> SceneDAnnuaire {
    monter_une_scene_d_annuaire_detournee(nom, None).await
}

/// La même, dont les sondes par l'écho partent vers ce faux écho.
async fn monter_une_scene_d_annuaire_detournee(
    nom: &str,
    detour_d_echo: Option<SocketAddr>,
) -> SceneDAnnuaire {
    monter_une_scene_d_annuaire_habillee(nom, detour_d_echo, None).await
}

/// La même, dont la racine croit voir tout membre depuis cette adresse IPv4
/// (décision 107).
async fn monter_une_scene_d_annuaire_habillee(
    nom: &str,
    detour_d_echo: Option<SocketAddr>,
    ipv4_des_membres: Option<std::net::Ipv4Addr>,
) -> SceneDAnnuaire {
    let (racine, identite) = banc(nom);
    let (base, fichier) = entrepot(nom);
    let exploitant_cle = asl_cle::CleSecrete::depuis_entropie([0x0E; 32]);
    let (rendre_entrepot, entrepot_racine) = tokio::sync::oneshot::channel();
    let (adresse, dire_stop, tache) = lever_complet(
        identite,
        base,
        asl_proto::Bail::nouveau(10, 30).expect("un bail"),
        asl_auth::Politique::AttestationFacultative,
        Attestations::AUCUNE,
        None,
        ClesDeLExploitant {
            exploitant: Some(exploitant_cle.publique()),
            expiration_federee_us: Some(3_000_000),
            entrepot_partage: Some(rendre_entrepot),
            // La clé d'identité de la racine, qui signe les jetons d'écho
            // (décision 91) — la même que celle du banc, comme le binaire.
            identite: Some(identite),
            detour_d_echo,
            ipv4_des_membres,
            ..ClesDeLExploitant::default()
        },
    )
    .await;
    let entrepot_racine = entrepot_racine.await.expect("l'entrepôt de la racine");
    let mut alice = connecter(&racine, adresse).await;
    let (compte_a, _, _) = creer_un_compte(&mut alice, 0, 0xA1).await;
    let mut bob = connecter(&racine, adresse).await;
    let (compte_b, _, _) = creer_un_compte(&mut bob, 0, 0xB1).await;
    let mut exploitant = connecter(&racine, adresse).await;
    let liaison = liaison_du_client(&exploitant);
    let defi = tirer_le_defi(&mut exploitant, 0).await;
    let (statut, _) = poster(
        &mut exploitant,
        4,
        b"/v1/administrateurs",
        &corps_d_exploitant(&exploitant_cle, &defi, &liaison, Some(compte_b)),
        b"application/octet-stream",
    )
    .await;
    assert_eq!(statut, b"204");
    let (statut, rendu) = poster(
        &mut alice,
        8,
        b"/v1/annuaires",
        br#"{"adresse":"speedy.maison:6630"}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201");
    let speedy = asl_cle::CleSecrete::depuis_entropie([0x51; 32]);
    let n_speedy = asl_cle::identifiant_de_racine(&speedy.publique());
    let (statut, _) = se_presenter(
        &racine,
        adresse,
        &speedy,
        Some(&valeur_json(&rendu, "code")),
    )
    .await;
    assert_eq!(statut, b"200");
    let (statut, _) = poster(
        &mut bob,
        8,
        format!("/v1/inscriptions/{}/decision", n_speedy.texte()).as_bytes(),
        br#"{"accepte":true}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"204");
    let domaine_a = asl_registre::premier_domaine(compte_a);
    assert_eq!(
        poser_json(
            &mut alice,
            12,
            format!("/v1/domaines/{}/hebergeur", domaine_a.texte()).as_bytes(),
            format!("{{\"annuaire\":\"{}\"}}", n_speedy.texte()).as_bytes(),
        )
        .await,
        b"204"
    );
    SceneDAnnuaire {
        racine,
        identite,
        adresse,
        dire_stop,
        tache,
        fichier,
        alice,
        flux_alice: 16,
        bob,
        flux_bob: 12,
        compte_b,
        compte_a,
        domaine_a,
        n_speedy,
        entrepot: entrepot_racine,
    }
}

/// Un compte neuf sur une connexion neuve.
async fn un_compte(
    scene: &SceneDAnnuaire,
    graine: u8,
) -> (ams_quic_client::Client, u64, Identifiant) {
    let mut appareil = connecter(&scene.racine, scene.adresse).await;
    let (compte, _, _) = creer_un_compte(&mut appareil, 0, graine).await;
    (appareil, 8, compte)
}

/// Déclare une machine de ce compte avec ces capacités, l'enrôle et la fait
/// prouver sa clé **sur la même connexion**, qui sert ensuite à demander :
/// la machine, sa connexion, et le flux suivant.
async fn une_machine_prouvee(
    scene: &SceneDAnnuaire,
    appareil: &mut ams_quic_client::Client,
    flux: &mut u64,
    corps: &[u8],
    graine: u8,
) -> (
    Identifiant,
    ams_quic_client::Client,
    u64,
    asl_cle::CleSecrete,
) {
    let (statut, rendu) = poster(
        appareil,
        suivant(flux),
        b"/v1/machines",
        corps,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201", "{}", String::from_utf8_lossy(&rendu));
    let secrete = asl_cle::CleSecrete::depuis_entropie([graine; 32]);
    let mut connexion = connecter(&scene.racine, scene.adresse).await;
    let machine = enroler(&mut connexion, 0, &valeur_json(&rendu, "code"), &secrete).await;
    authentifier(&mut connexion, machine, &secrete, 8, 12).await;
    (machine, connexion, 16, secrete)
}

/// Alice accorde ces droits sur cet élément au groupe personnel de ce
/// compte ; rend le droit.
async fn accorder(
    alice: &mut ams_quic_client::Client,
    flux: &mut u64,
    a: Identifiant,
    element: Identifiant,
    droits: &str,
) -> Identifiant {
    let demande = format!(
        r#"{{"groupe":"{}","element":"{}","droits":{droits},"etiquette":"essai"}}"#,
        t(asl_registre::groupe_personnel(a)),
        t(element)
    );
    let (statut, rendu) = poster(
        alice,
        suivant(flux),
        b"/v1/droits",
        demande.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201", "{}", String::from_utf8_lossy(&rendu));
    Identifiant::analyser(&valeur_json(&rendu, "droit")).expect("un droit")
}

/// `GET /v1/ou/{n-…}/asl-directory` : le statut et le corps.
async fn resoudre_l_annuaire(
    client: &mut ams_quic_client::Client,
    flux: &mut u64,
    annuaire: Identifiant,
) -> (Vec<u8>, String) {
    let cible = format!("/v1/ou/{}/asl-directory", annuaire.texte());
    lire_json(client, suivant(flux), cible.as_bytes()).await
}

/// Résout jusqu'à ce statut, trois secondes et demie de plus que
/// l'expiration au plus ; rend le corps.
async fn resoudre_jusqu_a(
    client: &mut ams_quic_client::Client,
    flux: &mut u64,
    annuaire: Identifiant,
    voulu: impl Fn(&[u8], &str) -> bool,
) -> String {
    let depart = std::time::Instant::now();
    loop {
        let (statut, corps) = resoudre_l_annuaire(client, flux, annuaire).await;
        if voulu(&statut, &corps) {
            return corps;
        }
        assert!(
            depart.elapsed() < std::time::Duration::from_secs(8),
            "l'asl-directory n'a pas atteint l'état voulu : {} {corps}",
            String::from_utf8_lossy(&statut)
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// L'objet de ce membre dans une liste de `GET /v1/annuaires`.
fn objet_du_membre(liste: &str, membre: Identifiant) -> String {
    let marque = format!("\"membre\":\"{}\"", membre.texte().as_str());
    liste
        .split("},{")
        .find(|objet| objet.contains(&marque))
        .unwrap_or_else(|| panic!("{membre} n'est pas dans {liste}"))
        .to_owned()
}

impl SceneDAnnuaire {
    /// Speedy se lève et fédère, ses locateurs publiés.
    /// Speedy, qui sonde les échos vers ce faux écho — de sa clé, `0x51`.
    async fn lever_speedy_qui_sonde(&self, nom: &str, detour: SocketAddr) -> AnnuaireLocal {
        self.lever_speedy_qui_visite(nom, detour, None).await
    }

    /// Le même, qui visite aussi la racine en IPv4 à cette adresse
    /// (décision 107).
    async fn lever_speedy_qui_visite(
        &self,
        nom: &str,
        detour: SocketAddr,
        visite_ipv4: Option<SocketAddr>,
    ) -> AnnuaireLocal {
        lever_un_annuaire_local_qui_sonde(
            nom,
            asl_loop_tokio::Confiance::par_identite(&[self.identite.publique()]),
            self.adresse,
            asl_cle::CleSecrete::depuis_entropie([0x51; 32]),
            200,
            &["[2001:db8::51]:6630"],
            None,
            Some(Box::leak(Box::new(asl_cle::CleSecrete::depuis_entropie(
                [0x51; 32],
            )))),
            Some(detour),
            visite_ipv4,
        )
        .await
    }

    async fn lever_speedy(&self, nom: &str) -> AnnuaireLocal {
        lever_un_annuaire_local(
            nom,
            asl_loop_tokio::Confiance::par_identite(&[self.identite.publique()]),
            self.adresse,
            asl_cle::CleSecrete::depuis_entropie([0x51; 32]),
            200,
            &["[2001:db8::51]:6630"],
            None,
        )
        .await
    }

    /// Mes annuaires, vus par alice.
    async fn mes_annuaires(&mut self) -> String {
        let (statut, liste) = lire_json(
            &mut self.alice,
            suivant(&mut self.flux_alice),
            b"/v1/annuaires",
        )
        .await;
        assert_eq!(statut, b"200", "{liste}");
        liste
    }

    async fn arreter(self) {
        let _ = self.dire_stop.send(());
        let _ = self.tache.await;
        let _ = std::fs::remove_file(&self.fichier);
    }
}

#[tokio::test]
async fn l_asl_directory_suit_les_voies_de_la_paire_et_voie_le_dit() {
    // ── CE QUE CET ESSAI PROUVE ─────────────────────────────────────────────
    //
    // 1. **Le `s-…` est dérivé sous le titulaire** et la réponse est le corps
    //    du `421` plus `service` (décisions 73 et 75).
    // 2. **Deux membres vivants, deux adresses et deux `n-…`** ; le second,
    //    sans locateur publié, sous son adresse déclarée (décision 81).
    // 3. **Un membre qui se tait disparaît** en trente secondes au plus (ici
    //    trois) ; **aucun vivant, `404`** — le même que l'hors-cercle et
    //    l'inexistant (décision 82, C9).
    // 4. **`voie`** dans `GET /v1/annuaires` : absente avant toute nouvelle,
    //    `ouverte`, puis `tombee` ; jamais dans une inscription en attente
    //    (décision 86).
    let mut scene = monter_une_scene_d_annuaire("asl-directory-paire").await;
    let n_speedy = scene.n_speedy;
    let service = asl_registre::asl_directory_derive(n_speedy);

    // Le portable d'alice, qui lit ; une machine de carole, hors du cercle.
    let mut alice = std::mem::replace(
        &mut scene.alice,
        connecter(&scene.racine, scene.adresse).await,
    );
    let mut flux_alice = scene.flux_alice;
    let (_, mut portable, mut flux_p, _) = une_machine_prouvee(
        &scene,
        &mut alice,
        &mut flux_alice,
        br#"{"nom":"portable","capacites":["lecture"]}"#,
        0xD2,
    )
    .await;
    scene.alice = alice;
    scene.flux_alice = flux_alice;
    let (mut carole, mut flux_carole, _) = un_compte(&scene, 0xC1).await;
    let (_, mut intrus, mut flux_i, _) = une_machine_prouvee(
        &scene,
        &mut carole,
        &mut flux_carole,
        br#"{"nom":"intrus","capacites":["lecture"]}"#,
        0xD3,
    )
    .await;

    // ── ACCEPTÉ, MAIS AUCUNE VOIE : `404`, ET `voie` ABSENTE ────────────────
    let (statut, rien) = resoudre_l_annuaire(&mut portable, &mut flux_p, n_speedy).await;
    assert_eq!(statut, b"404", "aucun membre n'a parlé : {rien}");
    let liste = scene.mes_annuaires().await;
    assert!(
        !liste.contains("\"voie\""),
        "pas de nouvelles depuis le démarrage, pas de mot (C6) : {liste}"
    );

    // ── SPEEDY FÉDÈRE : UNE ADRESSE, SON `n-…` ──────────────────────────────
    let speedy_local = scene.lever_speedy("asl-directory-paire-speedy").await;
    let corps = resoudre_jusqu_a(&mut portable, &mut flux_p, n_speedy, |statut, _| {
        statut == b"200"
    })
    .await;
    assert_eq!(
        corps,
        format!(
            "{{\"service\":\"{}\",\"annuaire\":\"{n}\",\"adresses\":[\"[2001:db8::51]:6630\"],\
             \"identites\":\"{n}\"}}",
            service.texte().as_str(),
            n = n_speedy.texte().as_str()
        ),
        "le corps du `421`, plus le `s-…` dérivé sous le titulaire"
    );
    assert!(
        objet_du_membre(&scene.mes_annuaires().await, n_speedy).contains("\"voie\":\"ouverte\"")
    );

    // ── HELIUM, SECOND MEMBRE : EN ATTENTE, PUIS ACCEPTÉ ET FÉDÉRÉ ──────────
    let (statut, rendu) = poster(
        &mut scene.alice,
        suivant(&mut scene.flux_alice),
        format!("/v1/annuaires/{}/membres", n_speedy.texte()).as_bytes(),
        br#"{"adresse":"helium.maison:6630"}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"201");
    let helium = asl_cle::CleSecrete::depuis_entropie([0x53; 32]);
    let n_helium = asl_cle::identifiant_de_racine(&helium.publique());
    let (statut, _) = se_presenter(
        &scene.racine,
        scene.adresse,
        &helium,
        Some(&valeur_json(&rendu, "code")),
    )
    .await;
    assert_eq!(statut, b"200");
    // **EN ATTENTE : `voie` N'Y EST PAS**, ni dans la vue des
    // administrateurs, ni dans celle du propriétaire.
    let (statut, attente) = lire_json(
        &mut scene.bob,
        suivant(&mut scene.flux_bob),
        b"/v1/inscriptions",
    )
    .await;
    assert_eq!(statut, b"200", "{attente}");
    assert!(
        attente.contains(n_helium.texte().as_str()) && !attente.contains("\"voie\""),
        "{attente}"
    );
    assert!(!objet_du_membre(&scene.mes_annuaires().await, n_helium).contains("\"voie\""));
    let (statut, _) = poster(
        &mut scene.bob,
        suivant(&mut scene.flux_bob),
        format!("/v1/inscriptions/{}/decision", n_helium.texte()).as_bytes(),
        br#"{"accepte":true}"#,
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"204");
    let helium_local = lever_un_annuaire_local(
        "asl-directory-paire-helium",
        asl_loop_tokio::Confiance::par_identite(&[scene.identite.publique()]),
        scene.adresse,
        helium,
        200,
        // **AUCUN LOCATEUR** : son adresse déclarée sert (décision 81).
        &[],
        Some(n_speedy),
    )
    .await;
    let corps = resoudre_jusqu_a(&mut portable, &mut flux_p, n_speedy, |statut, corps| {
        statut == b"200" && corps.contains("helium")
    })
    .await;
    let mut face_a_face = identite_de_chaque_adresse(&corps);
    face_a_face.sort();
    assert_eq!(
        face_a_face,
        [
            (
                "[2001:db8::51]:6630".to_owned(),
                n_speedy.texte().as_str().to_owned()
            ),
            (
                "helium.maison:6630".to_owned(),
                n_helium.texte().as_str().to_owned()
            ),
        ],
        "chaque membre vivant, avec SON `n-…` : {corps}"
    );
    // **DÉCISION 110** : helium, réglé avec speedy pour pair, apprend des
    // racines où le joindre — son locateur publié, et rien de son propre.
    assert_eq!(
        helium_local.attendre_l_adresse_du_pair().await,
        vec!["[2001:db8::51]:6630".to_owned()],
        "le pair se joint où il publie"
    );
    let liste = scene.mes_annuaires().await;
    for membre in [n_speedy, n_helium] {
        assert!(
            objet_du_membre(&liste, membre).contains("\"voie\":\"ouverte\""),
            "{liste}"
        );
    }
    // **LE SECOND NE NOMME PAS L'ANNUAIRE** : sous son `n-…`, rien.
    let (statut, _) = resoudre_l_annuaire(&mut portable, &mut flux_p, n_helium).await;
    assert_eq!(statut, b"404");

    // ── HELIUM SE TAIT : UNE SEULE ADRESSE, ET `tombee` ─────────────────────
    helium_local.federateur.abort();
    let corps = resoudre_jusqu_a(&mut portable, &mut flux_p, n_speedy, |statut, corps| {
        statut == b"200" && !corps.contains("helium")
    })
    .await;
    assert_eq!(identite_de_chaque_adresse(&corps).len(), 1, "{corps}");
    let liste = scene.mes_annuaires().await;
    assert!(objet_du_membre(&liste, n_helium).contains("\"voie\":\"tombee\""));
    assert!(objet_du_membre(&liste, n_speedy).contains("\"voie\":\"ouverte\""));

    // ── SPEEDY SE TAIT AUSSI : `404`, LE MÊME QUE L'HORS-CERCLE ET QUE ──────
    // ── L'INEXISTANT (C9) ───────────────────────────────────────────────────
    //
    // Pendant qu'il est vivant, l'hors-cercle reçoit déjà ce `404`.
    let hors_cercle = resoudre_l_annuaire(&mut intrus, &mut flux_i, n_speedy).await;
    speedy_local.federateur.abort();
    let parti = resoudre_jusqu_a(&mut portable, &mut flux_p, n_speedy, |statut, _| {
        statut == b"404"
    })
    .await;
    let inexistant = asl_cle::identifiant_de_racine(
        &asl_cle::CleSecrete::depuis_entropie([0x5E; 32]).publique(),
    );
    let jamais = resoudre_l_annuaire(&mut portable, &mut flux_p, inexistant).await;
    assert_eq!(hors_cercle.0, b"404");
    assert_eq!(hors_cercle, (b"404".to_vec(), parti.clone()));
    assert_eq!(jamais, (b"404".to_vec(), parti));
    let liste = scene.mes_annuaires().await;
    for membre in [n_speedy, n_helium] {
        assert!(
            objet_du_membre(&liste, membre).contains("\"voie\":\"tombee\""),
            "{liste}"
        );
    }

    helium_local.arreter().await;
    speedy_local.arreter().await;
    scene.arreter().await;
}

#[tokio::test]
async fn le_cercle_de_l_asl_directory_et_le_nom_reserve() {
    // ── CE QUE CET ESSAI PROUVE ─────────────────────────────────────────────
    //
    // 1. **Le cercle étroit** (décisions 79, 80, 87) : le propriétaire et un
    //    administrateur des racines reçoivent tout ; `localiser` sur le
    //    domaine hébergé, tout ; `voir` seul, ou `administrer` seul, la
    //    réponse réduite ; `rattacher` seul, un droit sur une machine du
    //    domaine, ou rien — `404`, le même.
    // 2. **Le nom est réservé** (décision 73) : une annonce d'`asl-directory`
    //    est refusée `403` et journalisée, à la racine — avant le `421` — et
    //    chez l'annuaire local.
    let mut scene = monter_une_scene_d_annuaire("asl-directory-cercle").await;
    let n_speedy = scene.n_speedy;
    let entiere = |corps: &str| corps.contains("\"adresses\":[\"[2001:db8::51]:6630\"]");
    let reduite = format!(
        "{{\"service\":\"{}\",\"annuaire\":\"{}\"}}",
        asl_registre::asl_directory_derive(n_speedy)
            .texte()
            .as_str(),
        n_speedy.texte().as_str()
    );

    // Le portable d'alice, et le grenier rangé dans le domaine confié.
    let mut alice = std::mem::replace(
        &mut scene.alice,
        connecter(&scene.racine, scene.adresse).await,
    );
    let mut flux_alice = scene.flux_alice;
    let (_, mut portable, mut flux_p, _) = une_machine_prouvee(
        &scene,
        &mut alice,
        &mut flux_alice,
        br#"{"nom":"portable","capacites":["lecture"]}"#,
        0xD2,
    )
    .await;
    let (grenier, mut daemon, mut flux_g, cle_g) = une_machine_prouvee(
        &scene,
        &mut alice,
        &mut flux_alice,
        br#"{"nom":"grenier","capacites":["annonce"]}"#,
        0xD1,
    )
    .await;
    assert_eq!(
        poser_json(
            &mut alice,
            suivant(&mut flux_alice),
            format!("/v1/machines/{}/domaine", grenier.texte()).as_bytes(),
            format!("{{\"domaine\":\"{}\"}}", scene.domaine_a.texte()).as_bytes(),
        )
        .await,
        b"204"
    );
    // Bob, administrateur des racines, et sa machine.
    let mut bob = std::mem::replace(
        &mut scene.bob,
        connecter(&scene.racine, scene.adresse).await,
    );
    let mut flux_bob = scene.flux_bob;
    let (_, mut bob_lit, mut flux_bl, _) = une_machine_prouvee(
        &scene,
        &mut bob,
        &mut flux_bob,
        br#"{"nom":"console","capacites":["lecture"]}"#,
        0xD4,
    )
    .await;
    // Dan, dont les droits changent au fil de l'essai.
    let (mut dan, mut flux_dan, compte_d) = un_compte(&scene, 0xD0).await;
    let (_, mut dan_lit, mut flux_dl, _) = une_machine_prouvee(
        &scene,
        &mut dan,
        &mut flux_dan,
        br#"{"nom":"curieux","capacites":["lecture"]}"#,
        0xD5,
    )
    .await;

    let speedy_local = scene.lever_speedy("asl-directory-cercle-speedy").await;
    let corps = resoudre_jusqu_a(&mut portable, &mut flux_p, n_speedy, |statut, _| {
        statut == b"200"
    })
    .await;
    assert!(entiere(&corps), "le propriétaire reçoit tout : {corps}");
    let (statut, corps) = resoudre_l_annuaire(&mut bob_lit, &mut flux_bl, n_speedy).await;
    assert_eq!(statut, b"200", "{corps}");
    assert!(
        entiere(&corps),
        "un administrateur des racines reçoit tout : {corps}"
    );
    let _ = scene.compte_b;
    let (statut, refus) = resoudre_l_annuaire(&mut dan_lit, &mut flux_dl, n_speedy).await;
    assert_eq!(statut, b"404", "sans droit, rien : {refus}");

    // ── LES DROITS DE DAN, UN À UN ──────────────────────────────────────────
    let domaine = scene.domaine_a;
    // `rattacher` seul, et `localiser` sur une seule machine du domaine :
    // hors du cercle — le même `404`.
    let rattacher = accorder(
        &mut alice,
        &mut flux_alice,
        compte_d,
        domaine,
        r#"["rattacher"]"#,
    )
    .await;
    let sur_la_machine = accorder(
        &mut alice,
        &mut flux_alice,
        compte_d,
        grenier,
        r#"["localiser"]"#,
    )
    .await;
    let (statut, corps) = resoudre_l_annuaire(&mut dan_lit, &mut flux_dl, n_speedy).await;
    assert_eq!(
        (statut.as_slice(), corps.as_str()),
        (&b"404"[..], refus.as_str()),
        "rattacher seul, ou un droit sur une machine, n'ouvre pas le cercle"
    );
    // `administrer` seul : la réponse réduite (décision 87).
    let administrer = accorder(
        &mut alice,
        &mut flux_alice,
        compte_d,
        domaine,
        r#"["administrer"]"#,
    )
    .await;
    let (statut, corps) = resoudre_l_annuaire(&mut dan_lit, &mut flux_dl, n_speedy).await;
    assert_eq!(
        (statut.as_slice(), corps.as_str()),
        (&b"200"[..], reduite.as_str()),
        "administrer n'emporte pas localiser"
    );
    // `voir` seul, `administrer` retiré : la réponse réduite (décision 80).
    let voir = accorder(
        &mut alice,
        &mut flux_alice,
        compte_d,
        domaine,
        r#"["voir"]"#,
    )
    .await;
    let cible = format!("/v1/droits/{}", t(administrer));
    assert_eq!(
        retirer(&mut alice, suivant(&mut flux_alice), cible.as_bytes()).await,
        b"204"
    );
    let (statut, corps) = resoudre_l_annuaire(&mut dan_lit, &mut flux_dl, n_speedy).await;
    assert_eq!(
        (statut.as_slice(), corps.as_str()),
        (&b"200"[..], reduite.as_str())
    );
    // `localiser` sur le domaine : tout.
    let _ = accorder(
        &mut alice,
        &mut flux_alice,
        compte_d,
        domaine,
        r#"["localiser"]"#,
    )
    .await;
    let (statut, corps) = resoudre_l_annuaire(&mut dan_lit, &mut flux_dl, n_speedy).await;
    assert_eq!(statut, b"200", "{corps}");
    assert!(entiere(&corps), "localiser donne les adresses : {corps}");
    let _ = (rattacher, sur_la_machine, voir);

    // ── LE NOM RÉSERVÉ : `403` ET UNE LIGNE AU JOURNAL, PARTOUT ─────────────
    let annonce = format!(
        r#"{{"machine":"{}","service":"asl-directory","points":[{{"protocole":"tcp","port":6630}}]}}"#,
        grenier.texte()
    );
    let (statut, corps) = poster(
        &mut daemon,
        suivant(&mut flux_g),
        b"/v1/annonce",
        annonce.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(
        statut,
        b"403",
        "à la racine, avant le `421` : {}",
        String::from_utf8_lossy(&corps)
    );
    speedy_local.attendre_la_machine(grenier).await;
    // Le même daemon annonce ses services ordinaires chez lui…
    let mut chez_speedy = connecter(&speedy_local.racine, speedy_local.adresse).await;
    let (statut, corps) = annoncer_depot(&mut chez_speedy, grenier, &cle_g).await;
    assert_eq!(statut, b"200", "{corps}");
    // … mais pas le nom réservé.
    let (statut, _) = poster(
        &mut chez_speedy,
        12,
        b"/v1/annonce",
        annonce.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"403", "chez l'annuaire local aussi");
    let refusees = JOURNAL
        .lock()
        .expect("le journal n'est pas empoisonné")
        .iter()
        .filter(|ligne| {
            ligne.starts_with("annonce refusée")
                && ligne.contains(grenier.texte().as_str())
                && ligne.contains("asl-directory")
        })
        .count();
    assert!(refusees >= 2, "les deux refus se journalisent");

    speedy_local.arreter().await;
    scene.arreter().await;
}

// ── Des machines dans le domaine racine (décision 88, 0.39.0) ──────────────

#[tokio::test]
async fn un_administrateur_des_racines_range_ses_machines_dans_le_domaine_racine() {
    let mut scene = monter_une_scene_d_annuaire("machines-dans-r").await;
    let racine_d = asl_registre::domaine_racine();
    let dans_r = format!("{{\"domaine\":\"{}\"}}", t(racine_d));
    let detail_r = format!("/v1/domaines/{}", t(racine_d));

    // Bob administre les racines ; nitrogen est à lui, et lit.
    let mut bob = std::mem::replace(
        &mut scene.bob,
        connecter(&scene.racine, scene.adresse).await,
    );
    let mut flux_bob = scene.flux_bob;
    let (nitrogen, mut nitrogen_lit, mut flux_n, cle_n) = une_machine_prouvee(
        &scene,
        &mut bob,
        &mut flux_bob,
        br#"{"nom":"nitrogen","capacites":["annonce","lecture"]}"#,
        0xE1,
    )
    .await;
    // Alice n'administre pas les racines ; grenier est à elle.
    let mut alice = std::mem::replace(
        &mut scene.alice,
        connecter(&scene.racine, scene.adresse).await,
    );
    let mut flux_alice = scene.flux_alice;
    let (grenier, mut grenier_lit, mut flux_g, _) = une_machine_prouvee(
        &scene,
        &mut alice,
        &mut flux_alice,
        br#"{"nom":"grenier","capacites":["lecture"]}"#,
        0xE2,
    )
    .await;

    // ── Les droits rendus : les quatre, à ses administrateurs ───────────────
    let (statut, liste) = lire_json(&mut bob, suivant(&mut flux_bob), b"/v1/domaines").await;
    assert_eq!(statut, b"200", "{liste}");
    assert!(
        liste.contains(&format!(
            "\"domaine\":\"{}\",\"proprietaire\":\"{}\",\"heberge_par\":\"racines\",\"droits\":[\"administrer\",\"rattacher\",\"voir\",\"localiser\"]",
            t(racine_d),
            t(scene.compte_b)
        )),
        "{liste}"
    );
    // **`"sorte":"racine"`, sur R et sur lui seul** : les applications n'y
    // proposent ni hébergeur ni suppression.
    assert!(
        liste.contains("\"localiser\"],\"sorte\":\"racine\"}"),
        "{liste}"
    );
    assert_eq!(liste.matches("\"sorte\"").count(), 1, "{liste}");
    let (_, liste) = lire_json(&mut alice, suivant(&mut flux_alice), b"/v1/domaines").await;
    assert!(!liste.contains(&t(racine_d)), "{liste}");
    assert!(!liste.contains("\"sorte\""), "{liste}");

    // ── Ranger dans R ───────────────────────────────────────────────────────
    let cible = format!("/v1/machines/{}/domaine", t(nitrogen));
    assert_eq!(
        poser_json(
            &mut bob,
            suivant(&mut flux_bob),
            cible.as_bytes(),
            dans_r.as_bytes()
        )
        .await,
        b"204"
    );
    let (statut, detail) = lire_json(&mut bob, suivant(&mut flux_bob), detail_r.as_bytes()).await;
    assert_eq!(statut, b"200", "{detail}");
    assert!(
        detail.contains(&format!(
            "\"machines\":[{{\"machine\":\"{}\",\"proprietaire\":\"{}\",\"nom\":\"nitrogen\"}}]",
            t(nitrogen),
            t(scene.compte_b)
        )),
        "le détail de R liste ce qui y est rangé : {detail}"
    );
    assert!(
        detail.contains("\"sorte\":\"racine\",\"groupes\":["),
        "le détail dit la sorte, avant les groupes : {detail}"
    );
    // Et il ne se supprime pas.
    assert_eq!(
        retirer(&mut bob, suivant(&mut flux_bob), detail_r.as_bytes()).await,
        b"404"
    );
    // Qui n'administre pas les racines : `403`, comme pour tout domaine où
    // l'on ne peut pas ranger — le domaine racine existe toujours.
    let cible_g = format!("/v1/machines/{}/domaine", t(grenier));
    assert_eq!(
        poser_json(
            &mut alice,
            suivant(&mut flux_alice),
            cible_g.as_bytes(),
            dans_r.as_bytes()
        )
        .await,
        b"403"
    );
    let (statut, _) = lire_json(&mut alice, suivant(&mut flux_alice), detail_r.as_bytes()).await;
    assert_eq!(statut, b"404", "qui n'y tient rien ne le voit pas (C10)");
    // Ni l'administrateur des racines ne range la machine d'un autre.
    assert_eq!(
        poser_json(
            &mut bob,
            suivant(&mut flux_bob),
            cible_g.as_bytes(),
            dans_r.as_bytes()
        )
        .await,
        b"404"
    );

    // ── R n'est pas un ancêtre, ne se confie pas, ne reçoit aucun droit ─────
    let (statut, _) = lire_json(
        &mut bob,
        suivant(&mut flux_bob),
        format!("/v1/domaines/{}", t(scene.domaine_a)).as_bytes(),
    )
    .await;
    assert_eq!(
        statut, b"404",
        "rien ne descend dans un domaine du niveau 1"
    );
    assert_eq!(
        poser_json(
            &mut bob,
            suivant(&mut flux_bob),
            format!("/v1/machines/{}/domaine", t(nitrogen)).as_bytes(),
            format!("{{\"domaine\":\"{}\"}}", t(scene.domaine_a)).as_bytes(),
        )
        .await,
        b"403",
        "ni ranger chez alice"
    );
    assert_eq!(
        poser_json(
            &mut bob,
            suivant(&mut flux_bob),
            format!("/v1/domaines/{}/hebergeur", t(racine_d)).as_bytes(),
            format!("{{\"annuaire\":\"{}\"}}", t(scene.n_speedy)).as_bytes(),
        )
        .await,
        b"404",
        "le domaine racine reste aux racines"
    );
    let demande = format!(
        r#"{{"groupe":"{}","element":"{}","droits":["voir"],"etiquette":"essai"}}"#,
        t(asl_registre::groupe_personnel(scene.compte_b)),
        t(racine_d)
    );
    let (statut, _) = poster(
        &mut bob,
        suivant(&mut flux_bob),
        b"/v1/droits",
        demande.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(
        statut, b"403",
        "aucun droit ne s'écrit sur le domaine racine"
    );

    // ── La voie machine lit le domaine et les services ──────────────────────
    let mut annonceur = connecter(&scene.racine, scene.adresse).await;
    let (statut, corps) = annoncer_depot(&mut annonceur, nitrogen, &cle_n).await;
    assert_eq!(statut, b"200", "{corps}");
    let (statut, liste) = lire_json(&mut nitrogen_lit, suivant(&mut flux_n), b"/v1/domaines").await;
    assert_eq!(statut, b"200", "{liste}");
    assert!(liste.contains(&t(racine_d)), "{liste}");
    let (statut, detail) =
        lire_json(&mut nitrogen_lit, suivant(&mut flux_n), detail_r.as_bytes()).await;
    assert_eq!(statut, b"200", "{detail}");
    assert!(detail.contains(&t(nitrogen)), "{detail}");
    let services = format!("/v1/machines/{}/services", t(nitrogen));
    let (statut, corps) =
        lire_json(&mut nitrogen_lit, suivant(&mut flux_n), services.as_bytes()).await;
    assert_eq!(statut, b"200", "{corps}");
    assert!(corps.contains("\"nom\":\"depot\""), "{corps}");
    // La même règle que sur la voie appareil : le propriétaire, et lui seul.
    let (statut, corps) =
        lire_json(&mut grenier_lit, suivant(&mut flux_g), services.as_bytes()).await;
    assert_eq!((statut.as_slice(), corps.as_str()), (&b"200"[..], "[]"));
    let (statut, _) = lire_json(&mut grenier_lit, suivant(&mut flux_g), detail_r.as_bytes()).await;
    assert_eq!(statut, b"404");
    // Une écriture reste à un appareil.
    let (statut, _) = poster(
        &mut nitrogen_lit,
        suivant(&mut flux_n),
        b"/v1/domaines",
        b"{}",
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"401");
    // Une machine sans `lecture` ne lit rien.
    let (_, mut muette, mut flux_m, _) = une_machine_prouvee(
        &scene,
        &mut bob,
        &mut flux_bob,
        br#"{"nom":"muette","capacites":["annonce"]}"#,
        0xE3,
    )
    .await;
    let (statut, liste) = lire_json(&mut muette, suivant(&mut flux_m), b"/v1/domaines").await;
    assert_eq!((statut.as_slice(), liste.as_str()), (&b"200"[..], "[]"));
    let (statut, _) = lire_json(&mut muette, suivant(&mut flux_m), detail_r.as_bytes()).await;
    assert_eq!(statut, b"404");

    // ── Retirer de R, puis y revenir ────────────────────────────────────────
    assert_eq!(
        retirer(&mut bob, suivant(&mut flux_bob), cible.as_bytes()).await,
        b"204"
    );
    let (_, detail) = lire_json(&mut bob, suivant(&mut flux_bob), detail_r.as_bytes()).await;
    assert!(detail.contains("\"machines\":[]"), "{detail}");
    let chez_bob = asl_registre::premier_domaine(scene.compte_b);
    assert_eq!(
        poser_json(
            &mut bob,
            suivant(&mut flux_bob),
            cible.as_bytes(),
            format!("{{\"domaine\":\"{}\"}}", t(chez_bob)).as_bytes(),
        )
        .await,
        b"204"
    );
    assert_eq!(
        poser_json(
            &mut bob,
            suivant(&mut flux_bob),
            cible.as_bytes(),
            dans_r.as_bytes()
        )
        .await,
        b"204",
        "d'un domaine à R"
    );
    assert_eq!(
        poser_json(
            &mut bob,
            suivant(&mut flux_bob),
            cible.as_bytes(),
            format!("{{\"domaine\":\"{}\"}}", t(chez_bob)).as_bytes(),
        )
        .await,
        b"204",
        "de R à un domaine"
    );
    let (_, detail) = lire_json(&mut bob, suivant(&mut flux_bob), detail_r.as_bytes()).await;
    assert!(detail.contains("\"machines\":[]"), "{detail}");

    scene.arreter().await;
}

#[tokio::test]
async fn un_service_ne_aux_racines_puis_confie_suit_l_annuaire_local() {
    // ── CE QUE CET ESSAI PROUVE (0.39.2) ────────────────────────────────────
    //
    // Un service né aux racines — sa ligne y est rangée — dont la machine
    // passe ensuite dans un domaine confié à un annuaire local : **la ligne
    // ne donne que l'identité, l'état vivant vient de l'annuaire local**.
    // Avant la 0.39.2, la ligne l'emportait, et le vivier vide des racines
    // le disait parti alors que l'annuaire local le voyait vivant.
    let mut scene = monter_une_scene_d_annuaire("ne-aux-racines").await;
    let n_speedy = scene.n_speedy;
    let domaine_a = scene.domaine_a;

    // Le grenier d'alice, HORS de tout domaine confié ; son portable, qui lit.
    let cle_d = asl_cle::CleSecrete::depuis_entropie([0xD1; 32]);
    let flux = suivant(&mut scene.flux_alice);
    let machine_d = machine_du_compte(
        &mut scene.alice,
        flux,
        &scene.racine,
        scene.adresse,
        br#"{"nom":"grenier","capacites":["annonce"]}"#,
        &cle_d,
    )
    .await;
    let mut alice = std::mem::replace(
        &mut scene.alice,
        connecter(&scene.racine, scene.adresse).await,
    );
    let mut flux_alice = scene.flux_alice;
    let (_, mut portable, mut flux_p, _) = une_machine_prouvee(
        &scene,
        &mut alice,
        &mut flux_alice,
        br#"{"nom":"portable","capacites":["lecture"]}"#,
        0xD2,
    )
    .await;

    // ── NÉ AUX RACINES : ANNONCÉ SUR UN AUTRE PORT, ET TROUVÉ ──────────────
    //
    // **La session des racines reste peut-être ouverte** : rien ne dit quand
    // la racine la verra tomber. Le port la distingue — 40000 ici, 49152
    // chez l'annuaire local : c'est ce dernier qu'on doit trouver.
    let mut aux_racines = connecter(&scene.racine, scene.adresse).await;
    authentifier(&mut aux_racines, machine_d, &cle_d, 0, 4).await;
    let annonce = format!(
        r#"{{"machine":"{}","service":"depot","points":[{{"protocole":"tcp","port":40000}}]}}"#,
        machine_d.texte()
    );
    let (statut, corps) = poster(
        &mut aux_racines,
        8,
        b"/v1/annonce",
        annonce.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"200", "{}", String::from_utf8_lossy(&corps));
    let (_, trouve) = chercher_jusqu_a(
        &mut portable,
        &mut flux_p,
        machine_d,
        b"200",
        std::time::Duration::from_secs(5),
    )
    .await
    .expect("annoncé aux racines, il s'y trouve");
    assert!(trouve.contains("40000"), "{trouve}");
    assert!(
        scene
            .entrepot
            .service_par_nom(machine_d, "depot")
            .expect("une lecture")
            .is_some(),
        "sa ligne est rangée aux racines"
    );
    drop(aux_racines);

    // ── LA MACHINE PASSE DANS LE DOMAINE CONFIÉ À SPEEDY ────────────────────
    assert_eq!(
        poser_json(
            &mut alice,
            suivant(&mut flux_alice),
            format!("/v1/machines/{}/domaine", machine_d.texte()).as_bytes(),
            format!("{{\"domaine\":\"{}\"}}", domaine_a.texte()).as_bytes(),
        )
        .await,
        b"204"
    );
    let speedy_local = scene.lever_speedy("ne-aux-racines-speedy").await;
    speedy_local.attendre_la_machine(machine_d).await;
    let mut chez_speedy = connecter(&speedy_local.racine, speedy_local.adresse).await;
    let (statut, corps) = annoncer_depot(&mut chez_speedy, machine_d, &cle_d).await;
    assert_eq!(statut, b"200", "{corps}");

    // ── PAR LA RACINE, IL SE TROUVE : L'ÉTAT FÉDÉRÉ L'EMPORTE ───────────────
    let (_, trouve) = chercher_jusqu_a(
        &mut portable,
        &mut flux_p,
        machine_d,
        b"200",
        std::time::Duration::from_secs(5),
    )
    .await
    .expect("la ligne rangée ne masque plus ce que l'annuaire local voit vivant");
    assert!(
        trouve.contains("49152") && !trouve.contains("40000"),
        "l'adresse vient de l'annuaire local : {trouve}"
    );
    let (statut, services) = lire_json(
        &mut alice,
        suivant(&mut flux_alice),
        format!("/v1/machines/{}/services", machine_d.texte()).as_bytes(),
    )
    .await;
    assert_eq!(statut, b"200", "{services}");
    assert!(
        services.contains("\"etat\":\"annonce\"")
            && services.contains(&format!("\"sonde_par\":\"{}\"", n_speedy.texte().as_str())),
        "l'écran le voit vivant, sondé par l'annuaire local : {services}"
    );
    assert_eq!(
        services.matches("\"nom\":\"depot\"").count(),
        1,
        "un seul service, sous l'identité de sa ligne : {services}"
    );
    let derive = asl_registre::service_derive(machine_d, b"depot");
    assert!(
        services.contains(&format!("\"service\":\"{}\"", derive.texte().as_str())),
        "{services}"
    );

    drop(chez_speedy);
    speedy_local.arreter().await;
    scene.alice = alice;
    scene.arreter().await;
}

/// Attend que la racine ait rangé le nom de ce service fédéré (décision 100).
async fn attendre_la_ligne(entrepot: &Entrepot, machine: Identifiant, nom: &str) -> Identifiant {
    for _ in 0..100_u32 {
        if let Some(service) = entrepot.service_par_nom(machine, nom).expect("lisible") {
            return service;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("la racine n'a pas rangé {nom} de {machine}");
}

#[tokio::test]
async fn un_droit_un_service_se_pose_sur_un_service_federe() {
    // ── CE QUE CET ESSAI PROUVE (0.40.0) ────────────────────────────────────
    //
    // 1. **Au premier rapport, la racine range le NOM** du service fédéré —
    //    une ligne ordinaire sous le `s-…` dérivé, jamais l'adresse
    //    (décision 100) — et le journal le dit.
    // 2. **Un droit « Un service » se pose dessus** par `POST /v1/droits`, et
    //    `GET /v1/ou` le rend à qui l'a reçu — l'adresse, celle que
    //    l'annuaire local rapporte ; `404` à qui ne l'a pas, comme avant.
    // 3. **La ligne se réplique** : le journal de la racine porte
    //    l'opération `service`, et une autre racine qui l'applique la range.
    // 4. **Elle se garde** quand l'annuaire local se tait (décision 102).
    let mut scene = monter_une_scene_d_annuaire("service-federe-droit").await;
    let domaine_a = scene.domaine_a;

    // Le grenier d'alice, dans le domaine confié à speedy.
    let cle_d = asl_cle::CleSecrete::depuis_entropie([0xD1; 32]);
    let flux = suivant(&mut scene.flux_alice);
    let machine_d = machine_du_compte(
        &mut scene.alice,
        flux,
        &scene.racine,
        scene.adresse,
        br#"{"nom":"grenier","capacites":["annonce"]}"#,
        &cle_d,
    )
    .await;
    let flux = suivant(&mut scene.flux_alice);
    assert_eq!(
        poser_json(
            &mut scene.alice,
            flux,
            format!("/v1/machines/{}/domaine", machine_d.texte()).as_bytes(),
            format!("{{\"domaine\":\"{}\"}}", domaine_a.texte()).as_bytes(),
        )
        .await,
        b"204"
    );
    // Carole, qui recevra le droit ; dan, qui ne recevra rien.
    let (mut carole, mut flux_carole, compte_c) = un_compte(&scene, 0xC1).await;
    let (_, mut carole_lit, mut flux_cl, _) = une_machine_prouvee(
        &scene,
        &mut carole,
        &mut flux_carole,
        br#"{"nom":"portable","capacites":["lecture"]}"#,
        0xC2,
    )
    .await;
    let (mut dan, mut flux_dan, _) = un_compte(&scene, 0xD4).await;
    let (_, mut dan_lit, mut flux_dl, _) = une_machine_prouvee(
        &scene,
        &mut dan,
        &mut flux_dan,
        br#"{"nom":"curieux","capacites":["lecture"]}"#,
        0xD5,
    )
    .await;

    // ── AVANT TOUT RAPPORT, AUCUN DROIT NE SE POSE (décision 101) ───────────
    let derive = asl_registre::service_derive(machine_d, b"depot");
    let demande = format!(
        r#"{{"groupe":"{}","element":"{}","droits":["localiser"],"etiquette":"essai"}}"#,
        t(asl_registre::groupe_personnel(compte_c)),
        t(derive)
    );
    let flux = suivant(&mut scene.flux_alice);
    let (statut, _) = poster(
        &mut scene.alice,
        flux,
        b"/v1/droits",
        demande.as_bytes(),
        b"application/json",
    )
    .await;
    assert_ne!(statut, b"201", "pas de droit sur un service jamais annoncé");

    // ── SPEEDY FÉDÈRE, LE DAEMON S'ANNONCE CHEZ LUI ─────────────────────────
    let speedy_local = scene.lever_speedy("service-federe-droit-speedy").await;
    speedy_local.attendre_la_machine(machine_d).await;
    let mut chez_speedy = connecter(&speedy_local.racine, speedy_local.adresse).await;
    let (statut, corps) = annoncer_depot(&mut chez_speedy, machine_d, &cle_d).await;
    assert_eq!(statut, b"200", "{corps}");
    let range = attendre_la_ligne(&scene.entrepot, machine_d, "depot").await;
    assert_eq!(range, derive, "le nom est rangé sous le dérivé");
    assert!(
        JOURNAL.lock().expect("le journal").iter().any(
            |ligne| ligne.contains("nom rangé sous") && ligne.contains(derive.texte().as_str())
        ),
        "la racine dit qu'elle a rangé le nom"
    );

    // Sans droit, rien — ni pour carole, ni pour dan.
    let cible = format!("/v1/ou/{}/depot", machine_d.texte());
    let (statut, refus) = lire_json(&mut carole_lit, suivant(&mut flux_cl), cible.as_bytes()).await;
    assert_eq!(statut, b"404", "{refus}");

    // ── LE DROIT « UN SERVICE », POSÉ SUR LE SERVICE FÉDÉRÉ ─────────────────
    let droit = accorder(
        &mut scene.alice,
        &mut scene.flux_alice,
        compte_c,
        derive,
        r#"["localiser"]"#,
    )
    .await;
    let (_, trouve) = chercher_jusqu_a(
        &mut carole_lit,
        &mut flux_cl,
        machine_d,
        b"200",
        std::time::Duration::from_secs(5),
    )
    .await
    .expect("le droit « Un service » ouvre le service fédéré");
    assert!(trouve.contains("49152"), "{trouve}");
    let (statut, corps) = lire_json(&mut dan_lit, suivant(&mut flux_dl), cible.as_bytes()).await;
    assert_eq!(
        (statut.as_slice(), corps.as_str()),
        (&b"404"[..], refus.as_str()),
        "hors droit, le même 404 qu'avant (C9, C10)"
    );
    let flux = suivant(&mut scene.flux_alice);
    let (statut, droits) = lire_json(&mut scene.alice, flux, b"/v1/droits").await;
    assert_eq!(statut, b"200", "{droits}");
    assert!(
        droits.contains(t(droit).as_str()) && droits.contains(t(derive).as_str()),
        "GET /v1/droits le montre : {droits}"
    );

    // ── LA LIGNE SE RÉPLIQUE ────────────────────────────────────────────────
    let cadres = match scene.entrepot.operations_apres(0).expect("le journal") {
        asl_store::Rattrapage::Operations(cadres) => cadres,
        asl_store::Rattrapage::HorsJournal { .. } => panic!("rien d'expiré"),
    };
    let chemin = std::env::temp_dir().join(format!(
        "asl-bout-en-bout-{}-autre-racine.redb",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&chemin);
    let autre = Entrepot::ouvrir(
        &chemin,
        Identifiant::depuis_entropie(Genre::Annuaire, [0xAB; 16]),
    )
    .expect("un entrepôt neuf");
    let emetteur = Identifiant::depuis_entropie(Genre::Annuaire, [0xAC; 16]);
    for brut in &cadres {
        let (cadre, _) = asl_registre::Cadre::lire(brut).expect("un cadre");
        let _ = autre.appliquer(emetteur, &cadre, false).expect("appliqué");
    }
    assert_eq!(
        autre.service_par_nom(machine_d, "depot").expect("lisible"),
        Some(derive),
        "l'autre racine range la même ligne"
    );
    let _ = std::fs::remove_file(&chemin);

    // ── SPEEDY SE TAIT : LA LIGNE ET LE DROIT RESTENT (décision 102) ────────
    drop(chez_speedy);
    speedy_local.arreter().await;
    chercher_jusqu_a(
        &mut carole_lit,
        &mut flux_cl,
        machine_d,
        b"404",
        std::time::Duration::from_secs(10),
    )
    .await
    .expect("plus personne ne le confirme : introuvable");
    assert_eq!(
        scene
            .entrepot
            .service_par_nom(machine_d, "depot")
            .expect("lisible"),
        Some(derive),
        "la ligne se garde pour toujours"
    );
    let flux = suivant(&mut scene.flux_alice);
    let (_, droits) = lire_json(&mut scene.alice, flux, b"/v1/droits").await;
    assert!(droits.contains(t(droit).as_str()), "{droits}");

    scene.arreter().await;
}

#[tokio::test]
async fn les_droits_d_un_domaine_valent_sur_les_machines_des_autres_qui_y_sont_rangees() {
    // ── CE QUE CET ESSAI PROUVE (0.40.0) ────────────────────────────────────
    //
    // Bob possède un domaine ; alice y range SA machine (bob lui a donné
    // `rattacher`) — geste de son propriétaire, et d'elle seule.
    //
    // 1. **Décision 103** : qui tient `localiser` sur le domaine — ici son
    //    propriétaire, sans droit écrit — localise la machine d'alice, par
    //    `GET /v1/ou` et par la recherche `GET /v1/ou?service=…`.
    // 2. **Décision 104** : qui tient `voir` sur le domaine lit ses services
    //    par `GET /v1/machines/{m}/services`, **sans adresse** ; qui tient
    //    `localiser`, avec.
    // 3. Hors droit, les mêmes réponses qu'avant : `[]` et `404` (C9, C10).
    let mut scene = monter_une_scene_d_annuaire("droits-de-domaine").await;
    let chez_bob = asl_registre::premier_domaine(scene.compte_b);

    // Le grenier d'alice.
    let cle_g = asl_cle::CleSecrete::depuis_entropie([0xE1; 32]);
    let flux = suivant(&mut scene.flux_alice);
    let grenier = machine_du_compte(
        &mut scene.alice,
        flux,
        &scene.racine,
        scene.adresse,
        br#"{"nom":"grenier","capacites":["annonce"]}"#,
        &cle_g,
    )
    .await;
    let cible_domaine = format!("/v1/machines/{}/domaine", grenier.texte());
    let dans_chez_bob = format!("{{\"domaine\":\"{}\"}}", chez_bob.texte());
    // Sans `rattacher`, alice ne range pas chez bob : `403`.
    let flux = suivant(&mut scene.flux_alice);
    assert_eq!(
        poser_json(
            &mut scene.alice,
            flux,
            cible_domaine.as_bytes(),
            dans_chez_bob.as_bytes()
        )
        .await,
        b"403"
    );
    let compte_alice = scene.compte_a;
    let mut bob = std::mem::replace(
        &mut scene.bob,
        connecter(&scene.racine, scene.adresse).await,
    );
    let mut flux_bob = scene.flux_bob;
    let _ = accorder(
        &mut bob,
        &mut flux_bob,
        compte_alice,
        chez_bob,
        r#"["rattacher"]"#,
    )
    .await;
    let flux = suivant(&mut scene.flux_alice);
    assert_eq!(
        poser_json(
            &mut scene.alice,
            flux,
            cible_domaine.as_bytes(),
            dans_chez_bob.as_bytes()
        )
        .await,
        b"204",
        "ranger chez bob : un geste d'alice, avec `rattacher`"
    );
    let mut daemon = connecter(&scene.racine, scene.adresse).await;
    let (statut, corps) = annoncer_depot(&mut daemon, grenier, &cle_g).await;
    assert_eq!(statut, b"200", "{corps}");

    // Les lecteurs : bob, carole (`voir`), dan (rien).
    let (_, mut bob_lit, mut flux_bl, _) = une_machine_prouvee(
        &scene,
        &mut bob,
        &mut flux_bob,
        br#"{"nom":"console","capacites":["lecture"]}"#,
        0xB2,
    )
    .await;
    let (mut carole, mut flux_carole, compte_c) = un_compte(&scene, 0xC1).await;
    let (_, mut carole_lit, mut flux_cl, _) = une_machine_prouvee(
        &scene,
        &mut carole,
        &mut flux_carole,
        br#"{"nom":"portable","capacites":["lecture"]}"#,
        0xC2,
    )
    .await;
    let (mut dan, mut flux_dan, _) = un_compte(&scene, 0xD4).await;
    let (_, mut dan_lit, mut flux_dl, _) = une_machine_prouvee(
        &scene,
        &mut dan,
        &mut flux_dan,
        br#"{"nom":"curieux","capacites":["lecture"]}"#,
        0xD5,
    )
    .await;
    let cible_ou = format!("/v1/ou/{}/depot", grenier.texte());
    let cible_services = format!("/v1/machines/{}/services", grenier.texte());
    let (statut, refus) = lire_json(&mut dan_lit, suivant(&mut flux_dl), cible_ou.as_bytes()).await;
    assert_eq!(statut, b"404");

    // ── 1. LE PROPRIÉTAIRE DU DOMAINE LOCALISE LA MACHINE D'ALICE ───────────
    let (_, trouve) = chercher_jusqu_a(
        &mut bob_lit,
        &mut flux_bl,
        grenier,
        b"200",
        std::time::Duration::from_secs(5),
    )
    .await
    .expect("localiser sur le domaine atteint la machine d'un autre qui y est rangée");
    assert!(trouve.contains("49152"), "{trouve}");
    let (statut, liste) =
        lire_json(&mut bob_lit, suivant(&mut flux_bl), b"/v1/ou?service=depot").await;
    assert_eq!(statut, b"200", "{liste}");
    assert!(
        liste.contains(
            asl_registre::service_derive(grenier, b"depot")
                .texte()
                .as_str()
        ),
        "la recherche par nom la trouve aussi : {liste}"
    );
    // Et ses services, adresses comprises.
    let (statut, services) =
        lire_json(&mut bob, suivant(&mut flux_bob), cible_services.as_bytes()).await;
    assert_eq!(statut, b"200", "{services}");
    assert!(
        services.contains("\"etat\":\"annonce\"") && services.contains("vu_depuis"),
        "localiser : l'objet d'annonce entier : {services}"
    );

    // ── 2. `voir` : LES NOMS ET L'ÉTAT, SANS ADRESSE ────────────────────────
    let _ = accorder(&mut bob, &mut flux_bob, compte_c, chez_bob, r#"["voir"]"#).await;
    let (statut, vus) = lire_json(
        &mut carole,
        suivant(&mut flux_carole),
        cible_services.as_bytes(),
    )
    .await;
    assert_eq!(statut, b"200", "{vus}");
    assert_eq!(
        vus,
        format!(
            r#"[{{"service":"{}","nom":"depot","etat":"annonce","annonce":{{}}}}]"#,
            asl_registre::service_derive(grenier, b"depot")
                .texte()
                .as_str()
        ),
        "voir : vivant, sans adresse"
    );
    // Par la voie machine, la même chose.
    let (statut, vus_machine) = lire_json(
        &mut carole_lit,
        suivant(&mut flux_cl),
        cible_services.as_bytes(),
    )
    .await;
    assert_eq!(
        (statut.as_slice(), vus_machine.as_str()),
        (&b"200"[..], vus.as_str())
    );
    let (statut, corps) =
        lire_json(&mut carole_lit, suivant(&mut flux_cl), cible_ou.as_bytes()).await;
    assert_eq!(
        (statut.as_slice(), corps.as_str()),
        (&b"404"[..], refus.as_str()),
        "voir ne localise pas"
    );

    // ── 3. HORS DROIT, RIEN — LES RÉPONSES D'AVANT ──────────────────────────
    let (statut, rien) =
        lire_json(&mut dan, suivant(&mut flux_dan), cible_services.as_bytes()).await;
    assert_eq!((statut.as_slice(), rien.as_str()), (&b"200"[..], "[]"));
    let (statut, corps) = lire_json(&mut dan_lit, suivant(&mut flux_dl), cible_ou.as_bytes()).await;
    assert_eq!(
        (statut.as_slice(), corps.as_str()),
        (&b"404"[..], refus.as_str())
    );

    // Sortie du domaine par alice : bob ne la localise plus.
    let flux = suivant(&mut scene.flux_alice);
    assert_eq!(
        retirer(&mut scene.alice, flux, cible_domaine.as_bytes()).await,
        b"204"
    );
    let (statut, _) = lire_json(&mut bob_lit, suivant(&mut flux_bl), cible_ou.as_bytes()).await;
    assert_eq!(statut, b"404", "rangée ailleurs, elle n'est plus à bob");

    drop(daemon);
    scene.bob = bob;
    scene.arreter().await;
}

/// Demande un jeton d'écho pour cette machine : le statut et le corps.
async fn demander_un_jeton(
    client: &mut ams_quic_client::Client,
    flux: &mut u64,
    machine: Identifiant,
) -> (Vec<u8>, Vec<u8>) {
    let corps = format!(r#"{{"machine":"{}"}}"#, machine.texte());
    poster(
        client,
        suivant(flux),
        b"/v1/echo/jetons",
        corps.as_bytes(),
        b"application/json",
    )
    .await
}

#[tokio::test]
async fn un_jeton_d_echo_se_delivre_a_qui_localise_l_echo_et_ne_sert_qu_a_sa_cle() {
    // ── CE QUE CET ESSAI PROUVE (décision 91, 0.42.0) ───────────────────────
    //
    // Alice range son grenier chez bob, qui y tient donc `localiser` sans
    // droit écrit (décision 103), et le grenier annonce `asl-echo`.
    //
    // 1. **Accordé** : la console de bob obtient un jeton, signé par la clé
    //    d'identité de la racine, qui nomme le grenier et SA clé, la console
    //    et SA clé ; l'écho le croit, hors ligne, et une ligne va au journal.
    // 2. **Lié à une autre clé** : une sonde munie de ce jeton mais signée
    //    d'une autre clé que celle de la console est refusée ; un jeton pour le
    //    grenier ne vaut pas sous une autre clé de grenier.
    // 3. **Expiré** : au-delà de soixante secondes et des deux minutes de
    //    tolérance, l'écho ne le croit plus.
    // 4. **Refusé** : `voir` seul, aucun droit, une machine qui n'existe pas,
    //    une machine sans écho — le MÊME `404`, octet pour octet (C9, C10).
    let mut scene = monter_une_scene_d_annuaire("jeton-echo").await;
    let chez_bob = asl_registre::premier_domaine(scene.compte_b);

    let cle_g = asl_cle::CleSecrete::depuis_entropie([0xE1; 32]);
    let flux = suivant(&mut scene.flux_alice);
    let grenier = machine_du_compte(
        &mut scene.alice,
        flux,
        &scene.racine,
        scene.adresse,
        br#"{"nom":"grenier","capacites":["annonce","lecture"]}"#,
        &cle_g,
    )
    .await;
    let compte_alice = scene.compte_a;
    let mut bob = std::mem::replace(
        &mut scene.bob,
        connecter(&scene.racine, scene.adresse).await,
    );
    let mut flux_bob = scene.flux_bob;
    let _ = accorder(
        &mut bob,
        &mut flux_bob,
        compte_alice,
        chez_bob,
        r#"["rattacher"]"#,
    )
    .await;
    let flux = suivant(&mut scene.flux_alice);
    assert_eq!(
        poser_json(
            &mut scene.alice,
            flux,
            format!("/v1/machines/{}/domaine", grenier.texte()).as_bytes(),
            format!("{{\"domaine\":\"{}\"}}", chez_bob.texte()).as_bytes(),
        )
        .await,
        b"204"
    );

    // Le grenier annonce son écho : un seul point, UDP.
    let mut daemon = connecter(&scene.racine, scene.adresse).await;
    authentifier(&mut daemon, grenier, &cle_g, 0, 4).await;
    let annonce = format!(
        r#"{{"machine":"{}","service":"asl-echo","points":[{{"protocole":"udp","port":41877}}]}}"#,
        grenier.texte()
    );
    let (statut, rendu) = poster(
        &mut daemon,
        8,
        b"/v1/annonce",
        annonce.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"200", "{}", String::from_utf8_lossy(&rendu));

    // Les demandeurs : la console de bob, carole (`voir`), dan (rien).
    let (console, mut bob_lit, mut flux_bl, cle_console) = une_machine_prouvee(
        &scene,
        &mut bob,
        &mut flux_bob,
        br#"{"nom":"console","capacites":["lecture"]}"#,
        0xB2,
    )
    .await;
    let (mut carole, mut flux_carole, compte_c) = un_compte(&scene, 0xC1).await;
    let (_, mut carole_lit, mut flux_cl, _) = une_machine_prouvee(
        &scene,
        &mut carole,
        &mut flux_carole,
        br#"{"nom":"portable","capacites":["lecture"]}"#,
        0xC2,
    )
    .await;
    let _ = accorder(&mut bob, &mut flux_bob, compte_c, chez_bob, r#"["voir"]"#).await;
    let (mut dan, mut flux_dan, _) = un_compte(&scene, 0xD4).await;
    let (curieux, mut dan_lit, mut flux_dl, _) = une_machine_prouvee(
        &scene,
        &mut dan,
        &mut flux_dan,
        br#"{"nom":"curieux","capacites":["lecture"]}"#,
        0xD5,
    )
    .await;

    // ── 1. ACCORDÉ ──────────────────────────────────────────────────────────
    let (statut, corps) = demander_un_jeton(&mut bob_lit, &mut flux_bl, grenier).await;
    assert_eq!(statut, b"200", "{}", String::from_utf8_lossy(&corps));
    let jeton = asl_api::echo::JetonRendu::decoder(&corps)
        .expect("un jeton rendu se lit")
        .jeton;
    let racine = asl_cle::identifiant_de_racine(&scene.identite.publique());
    assert_eq!(
        jeton.racine(),
        racine,
        "signé par la clé d'identité de la racine"
    );
    assert_eq!(jeton.cible(), grenier);
    assert_eq!(jeton.cle_cible(), cle_g.publique(), "la clé de la cible");
    assert_eq!(jeton.sondeur(), console);
    assert_eq!(
        jeton.cle_sondeur(),
        cle_console.publique(),
        "la clé que la connexion a prouvée"
    );
    assert_eq!(
        jeton.expire_a().checked_sub(jeton.emis_a()),
        Some(asl_echo::DUREE_JETON_MS),
        "soixante secondes"
    );
    let identite = scene.identite;
    let racines = move |n: Identifiant| (n == racine).then(|| identite.publique());
    assert_eq!(
        jeton.verifier(grenier, &cle_g.publique(), &racines, jeton.emis_a()),
        Ok(()),
        "l'écho le croit, hors ligne"
    );
    assert!(
        JOURNAL
            .lock()
            .expect("le journal")
            .iter()
            .any(|ligne| ligne.contains("jeton d'écho délivré")
                && ligne.contains(console.texte().as_str())
                && ligne.contains(grenier.texte().as_str())),
        "une ligne au journal par jeton délivré"
    );

    // ── 2. LIÉ À LA CLÉ DU SONDEUR, ET À CELLE DE LA CIBLE ──────────────────
    let defi = asl_echo::DefiEcho::depuis_octets([0x5E; 16]);
    let volee = asl_echo::SondeJeton::signer(
        defi,
        jeton,
        &asl_cle::CleSecrete::depuis_entropie([0x66; 32]),
    );
    assert_eq!(
        volee.accepter(grenier, &cle_g.publique(), &racines, jeton.emis_a()),
        Err(asl_echo::RefusSonde::SignatureDuSondeur),
        "un jeton intercepté ne sert à rien sans la clé qu'il nomme"
    );
    let sonde = asl_echo::SondeJeton::signer(defi, jeton, &cle_console);
    let acceptee = sonde
        .accepter(grenier, &cle_g.publique(), &racines, jeton.emis_a())
        .expect("la console, avec sa clé, fait répondre l'écho");
    assert_eq!(acceptee.sondeur(), console);
    assert_eq!(
        jeton.verifier(
            grenier,
            &asl_cle::CleSecrete::depuis_entropie([0x67; 32]).publique(),
            &racines,
            jeton.emis_a()
        ),
        Err(asl_echo::RefusJeton::AutreCible),
        "ré-enrôlé sous une autre clé, le grenier ne croit plus ce jeton"
    );

    // ── 3. EXPIRÉ ───────────────────────────────────────────────────────────
    let trop_tard = jeton
        .expire_a()
        .saturating_add(asl_echo::FENETRE_HORLOGE_MS)
        .saturating_add(1);
    assert_eq!(
        jeton.verifier(grenier, &cle_g.publique(), &racines, trop_tard),
        Err(asl_echo::RefusJeton::Expire)
    );
    assert_eq!(
        sonde.accepter(grenier, &cle_g.publique(), &racines, trop_tard),
        Err(asl_echo::RefusSonde::Jeton(asl_echo::RefusJeton::Expire))
    );

    // ── 4. REFUSÉ : LE MÊME 404 ─────────────────────────────────────────────
    let inconnue = Identifiant::depuis_entropie(Genre::Machine, [0x99; 16]);
    let refus = [
        demander_un_jeton(&mut carole_lit, &mut flux_cl, grenier).await,
        demander_un_jeton(&mut dan_lit, &mut flux_dl, grenier).await,
        demander_un_jeton(&mut dan_lit, &mut flux_dl, inconnue).await,
        demander_un_jeton(&mut dan_lit, &mut flux_dl, curieux).await,
    ];
    for (statut, corps) in &refus {
        assert_eq!(statut, b"404", "{}", String::from_utf8_lossy(corps));
        assert_eq!(corps, &refus[0].1, "C9 : la même réponse, octet pour octet");
    }

    scene.arreter().await;
}

/// Ce que l'essai règle pour le faux écho : la machine, et la graine de la
/// clé dont il signe.
type ReglageDEcho = Arc<std::sync::Mutex<Option<(Identifiant, [u8; 32])>>>;

/// Un faux écho, sur la boucle locale : il lit une sonde d'annuaire, la croit
/// sous la clé de `racine`, et répond pour la machine et de la clé que
/// l'essai règle dans `qui` — la bonne, ou une autre. Rien de réglé : silence.
async fn un_faux_echo(racine: &'static asl_cle::CleSecrete, qui: ReglageDEcho) -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("une socket");
    let ou = socket.local_addr().expect("une adresse");
    tokio::spawn(async move {
        let mut tampon = [0_u8; 512];
        let n = asl_cle::identifiant_de_racine(&racine.publique());
        while let Ok((lus, source)) = socket.recv_from(&mut tampon).await {
            let Some((machine, graine)) = *qui.lock().expect("le réglage") else {
                continue;
            };
            let Ok(sonde) = asl_echo::SondeAnnuaire::lire(&tampon[..lus]) else {
                continue;
            };
            let maintenant = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(0));
            let cle_de = |quel| (quel == n).then(|| racine.publique());
            if let Ok(acceptee) = sonde.accepter(machine, &cle_de, maintenant) {
                let reponse =
                    acceptee.repondre(source, &asl_cle::CleSecrete::depuis_entropie(graine));
                let _ = socket.send_to(&reponse.octets(), source).await;
            }
        }
    });
    ou
}

/// Annonce `asl-echo` sur cette connexion, avec ces points : le statut.
async fn annoncer_l_echo(
    daemon: &mut ams_quic_client::Client,
    flux: u64,
    machine: Identifiant,
    points: &str,
) -> (Vec<u8>, String) {
    let annonce = format!(
        r#"{{"machine":"{}","service":"asl-echo","points":{points}}}"#,
        machine.texte()
    );
    let (statut, rendu) = poster(
        daemon,
        flux,
        b"/v1/annonce",
        annonce.as_bytes(),
        b"application/json",
    )
    .await;
    (statut, String::from_utf8_lossy(&rendu).into_owned())
}

/// Relit `GET /v1/machines` jusqu'à ce que la machine y porte ce mot d'écho.
async fn attendre_l_echo(
    appareil: &mut ams_quic_client::Client,
    flux: &mut u64,
    machine: Identifiant,
    mot: &str,
) -> String {
    let depart = std::time::Instant::now();
    loop {
        let (statut, liste) = lire_json(appareil, suivant(flux), b"/v1/machines").await;
        assert_eq!(statut, b"200", "{liste}");
        let objet = liste
            .split("},{")
            .find(|objet| objet.contains(machine.texte().as_str()))
            .unwrap_or_default()
            .to_owned();
        if objet.contains(&format!("\"echo\":\"{mot}\"")) {
            return objet;
        }
        assert!(
            depart.elapsed() < std::time::Duration::from_secs(10),
            "l'écho n'est jamais devenu « {mot} » : {objet}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn l_annuaire_sonde_l_echo_et_dit_son_etat_au_proprietaire_et_a_qui_voit() {
    // ── CE QUE CET ESSAI PROUVE (décisions 90 à 92, 0.43.0) ─────────────────
    //
    // 1. **Le nom est réservé à sa forme** : deux points, ou un point TCP,
    //    `400`.
    // 2. **L'annuaire sonde l'écho** d'une sonde signée de sa clé d'identité ;
    //    l'écho répond de la clé de la machine, et l'annuaire la vérifie sous
    //    celle qu'il tient : le point UDP devient `joignable` sur le fil — lu
    //    par `asl_proto` —, et la machine porte `echo: verifie`, `echo_a`,
    //    `echo_par` (cette racine), `echo_depuis` (`interieur` : la boucle
    //    locale), pour son propriétaire et pour qui a `voir` sur le domaine.
    // 3. **Une autre clé répond** : `autre_cle` sur la machine, `injoignable`
    //    sur le fil.
    // 4. **Pas d'écho, pas de champ** ; et qui n'a rien ne voit rien.
    let nom = "sonde-par-l-echo";
    let reglage = Arc::new(std::sync::Mutex::new(None));
    let echo = un_faux_echo(banc(nom).1, Arc::clone(&reglage)).await;
    let mut scene = monter_une_scene_d_annuaire_detournee(nom, Some(echo)).await;
    let chez_bob = asl_registre::premier_domaine(scene.compte_b);
    let racine_n = asl_cle::identifiant_de_racine(&scene.identite.publique());

    // Le grenier d'alice, rangé chez bob : bob y tient `voir` et plus, sans
    // droit écrit (décision 103).
    let cle_g = asl_cle::CleSecrete::depuis_entropie([0xE7; 32]);
    let flux = suivant(&mut scene.flux_alice);
    let grenier = machine_du_compte(
        &mut scene.alice,
        flux,
        &scene.racine,
        scene.adresse,
        br#"{"nom":"grenier","capacites":["annonce"]}"#,
        &cle_g,
    )
    .await;
    let compte_alice = scene.compte_a;
    let mut bob = std::mem::replace(
        &mut scene.bob,
        connecter(&scene.racine, scene.adresse).await,
    );
    let mut flux_bob = scene.flux_bob;
    let _ = accorder(
        &mut bob,
        &mut flux_bob,
        compte_alice,
        chez_bob,
        r#"["rattacher"]"#,
    )
    .await;
    let flux = suivant(&mut scene.flux_alice);
    assert_eq!(
        poser_json(
            &mut scene.alice,
            flux,
            format!("/v1/machines/{}/domaine", grenier.texte()).as_bytes(),
            format!("{{\"domaine\":\"{}\"}}", chez_bob.texte()).as_bytes(),
        )
        .await,
        b"204"
    );

    // ── 4. PAS D'ÉCHO, PAS DE CHAMP ─────────────────────────────────────────
    let (statut, liste) = lire_json(
        &mut scene.alice,
        suivant(&mut scene.flux_alice),
        b"/v1/machines",
    )
    .await;
    assert_eq!(statut, b"200", "{liste}");
    assert!(
        !liste.contains("\"echo\""),
        "rien d'annoncé, rien à dire : {liste}"
    );

    // ── 1. LE NOM RÉSERVÉ À SA FORME ────────────────────────────────────────
    let mut daemon = connecter(&scene.racine, scene.adresse).await;
    authentifier(&mut daemon, grenier, &cle_g, 0, 4).await;
    for (flux, points) in [
        (
            8,
            r#"[{"protocole":"udp","port":41877},{"protocole":"udp","port":41878}]"#,
        ),
        (12, r#"[{"protocole":"tcp","port":41877}]"#),
    ] {
        let (statut, rendu) = annoncer_l_echo(&mut daemon, flux, grenier, points).await;
        assert_eq!(statut, b"400", "{points} : {rendu}");
    }

    // ── 2. VÉRIFIÉ ──────────────────────────────────────────────────────────
    *reglage.lock().expect("le réglage") = Some((grenier, [0xE7; 32]));
    let (statut, rendu) = annoncer_l_echo(
        &mut daemon,
        16,
        grenier,
        r#"[{"protocole":"udp","port":41877}]"#,
    )
    .await;
    assert_eq!(statut, b"200", "{rendu}");
    let objet = attendre_l_echo(&mut scene.alice, &mut scene.flux_alice, grenier, "verifie").await;
    assert!(objet.contains("\"echo_a\":"), "{objet}");
    assert!(
        objet.contains(&format!("\"echo_par\":\"{}\"", racine_n.texte())),
        "{objet}"
    );
    assert!(objet.contains("\"echo_depuis\":\"interieur\""), "{objet}");
    assert!(
        objet.contains("\"echo_via\":\"nat\""),
        "le bail, sans adresse locale annoncée : nat — jamais « direct » sans l'avoir constaté : {objet}"
    );
    assert!(
        !objet.contains("127.0.0.1"),
        "pas d'adresse dans l'état : {objet}"
    );

    // Sur le fil de l'annonce, `joignable` — et le lecteur d'aujourd'hui le
    // lit. Bob localise par son domaine.
    let (_, mut bob_lit, mut flux_bl, _) = une_machine_prouvee(
        &scene,
        &mut bob,
        &mut flux_bob,
        br#"{"nom":"console","capacites":["lecture"]}"#,
        0xB3,
    )
    .await;
    let cible = format!("/v1/ou/{}/asl-echo", grenier.texte());
    let (statut, corps) = lire_json(&mut bob_lit, suivant(&mut flux_bl), cible.as_bytes()).await;
    assert_eq!(statut, b"200", "{corps}");
    let mut tampons = asl_proto::cadrage::TamponsReponse::nouveaux();
    let lue = asl_proto::Reponse::decoder(corps.as_bytes(), &mut tampons).expect("elle se lit");
    assert!(
        matches!(
            lue.joignabilite[0].verdict,
            asl_proto::Verdict::Joignable { .. }
        ),
        "le point UDP de l'écho, joignable : {corps}"
    );
    // Qui a `voir` sur le domaine lit l'état ; qui n'a rien, rien.
    let (statut, domaine) = lire_json(
        &mut bob,
        suivant(&mut flux_bob),
        format!("/v1/domaines/{}", chez_bob.texte()).as_bytes(),
    )
    .await;
    assert_eq!(statut, b"200", "{domaine}");
    assert!(domaine.contains("\"echo\":\"verifie\""), "{domaine}");
    let (mut dan, mut flux_dan, _) = un_compte(&scene, 0xD6).await;
    let (statut, _) = lire_json(
        &mut dan,
        suivant(&mut flux_dan),
        format!("/v1/domaines/{}", chez_bob.texte()).as_bytes(),
    )
    .await;
    assert_eq!(statut, b"404", "hors droit, rien");

    // ── 3. UNE AUTRE CLÉ RÉPOND ─────────────────────────────────────────────
    *reglage.lock().expect("le réglage") = Some((grenier, [0x66; 32]));
    let mut autre = connecter(&scene.racine, scene.adresse).await;
    authentifier(&mut autre, grenier, &cle_g, 0, 4).await;
    let (statut, rendu) = annoncer_l_echo(
        &mut autre,
        8,
        grenier,
        r#"[{"protocole":"udp","port":41879}]"#,
    )
    .await;
    assert_eq!(statut, b"200", "{rendu}");
    attendre_l_echo(
        &mut scene.alice,
        &mut scene.flux_alice,
        grenier,
        "autre_cle",
    )
    .await;
    let (_, corps) = lire_json(&mut bob_lit, suivant(&mut flux_bl), cible.as_bytes()).await;
    assert!(
        corps.contains("\"verdict\":\"injoignable\""),
        "sur le fil, une autre clé est injoignable : {corps}"
    );
    assert!(
        !attendre_l_echo(
            &mut scene.alice,
            &mut scene.flux_alice,
            grenier,
            "autre_cle"
        )
        .await
        .contains("echo_via"),
        "echo_via ne vient qu'avec verifie"
    );

    // ── 5. PAR OÙ (décision 97, 0.44.0) ─────────────────────────────────────
    //
    // La box a accordé un port : l'écho le dit dans `passerelle`, l'annuaire
    // le sonde en tête, à l'adresse observée — `upnp`. Puis sans passerelle,
    // mais avec l'adresse observée parmi les siennes : `direct`.
    *reglage.lock().expect("le réglage") = Some((grenier, [0xE7; 32]));
    for (flux, corps_d_annonce, via) in [
        (
            8,
            r#"[{"protocole":"udp","port":6632}],"passerelle":{"port":51377,"via":"upnp"}"#,
            "upnp",
        ),
        (
            12,
            r#"[{"protocole":"udp","port":6633}],"adresses_locales":["127.0.0.1"]"#,
            "direct",
        ),
    ] {
        let mut encore = connecter(&scene.racine, scene.adresse).await;
        authentifier(&mut encore, grenier, &cle_g, 0, 4).await;
        let (statut, rendu) = annoncer_l_echo(&mut encore, flux, grenier, corps_d_annonce).await;
        assert_eq!(statut, b"200", "{rendu}");
        let objet =
            attendre_l_echo(&mut scene.alice, &mut scene.flux_alice, grenier, "verifie").await;
        assert!(
            objet.contains(&format!("\"echo_via\":\"{via}\"")),
            "{via} : {objet}"
        );
    }
    // Une passerelle sur un autre service ne s'annonce pas : le décodeur la
    // refuse.
    let mut autre_service = connecter(&scene.racine, scene.adresse).await;
    authentifier(&mut autre_service, grenier, &cle_g, 0, 4).await;
    let annonce = format!(
        r#"{{"machine":"{}","service":"depot","points":[{{"protocole":"tcp","port":49152}}],"passerelle":{{"port":51377,"via":"upnp"}}}}"#,
        grenier.texte()
    );
    let (statut, _) = poster(
        &mut autre_service,
        8,
        b"/v1/annonce",
        annonce.as_bytes(),
        b"application/json",
    )
    .await;
    assert_ne!(
        statut, b"200",
        "une passerelle hors de l'écho ne s'annonce pas"
    );

    scene.arreter().await;
}

#[tokio::test]
async fn l_echo_d_une_machine_hebergee_se_sonde_chez_l_annuaire_local_et_se_dit_aux_racines() {
    // ── CE QUE CET ESSAI PROUVE (décision 92, 0.43.0) ───────────────────────
    //
    // Le grenier d'alice est dans son domaine, confié à speedy : il annonce
    // son écho À SPEEDY, qui le sonde d'une sonde signée de SA clé
    // d'identité, vérifie la réponse sous la clé que les racines lui ont
    // transmise, et rapporte l'objet d'annonce aux racines. Les racines
    // rendent alors l'état à alice : `verifie`, `echo_par` au `n-…` de
    // speedy. L'adresse de speedy est la boucle locale : pas globale, donc
    // aucune sonde du dehors ne part des racines (décision 92).
    let speedy = Box::leak(Box::new(asl_cle::CleSecrete::depuis_entropie([0x51; 32])));
    let reglage = Arc::new(std::sync::Mutex::new(None));
    let echo = un_faux_echo(speedy, Arc::clone(&reglage)).await;
    let mut scene = monter_une_scene_d_annuaire("echo-heberge").await;
    let cle_g = asl_cle::CleSecrete::depuis_entropie([0xE8; 32]);
    let flux = suivant(&mut scene.flux_alice);
    let grenier = machine_du_compte(
        &mut scene.alice,
        flux,
        &scene.racine,
        scene.adresse,
        br#"{"nom":"grenier","capacites":["annonce"]}"#,
        &cle_g,
    )
    .await;
    let flux = suivant(&mut scene.flux_alice);
    assert_eq!(
        poser_json(
            &mut scene.alice,
            flux,
            format!("/v1/machines/{}/domaine", grenier.texte()).as_bytes(),
            format!("{{\"domaine\":\"{}\"}}", scene.domaine_a.texte()).as_bytes(),
        )
        .await,
        b"204"
    );
    *reglage.lock().expect("le réglage") = Some((grenier, [0xE8; 32]));
    let speedy_local = scene
        .lever_speedy_qui_sonde("echo-heberge-speedy", echo)
        .await;
    speedy_local.attendre_la_machine(grenier).await;
    let mut chez_speedy = connecter(&speedy_local.racine, speedy_local.adresse).await;
    authentifier(&mut chez_speedy, grenier, &cle_g, 0, 4).await;
    let (statut, rendu) = annoncer_l_echo(
        &mut chez_speedy,
        8,
        grenier,
        r#"[{"protocole":"udp","port":41877}]"#,
    )
    .await;
    assert_eq!(statut, b"200", "{rendu}");
    let objet = attendre_l_echo(&mut scene.alice, &mut scene.flux_alice, grenier, "verifie").await;
    assert!(
        objet.contains(&format!("\"echo_par\":\"{}\"", scene.n_speedy.texte())),
        "c'est speedy qui a sondé : {objet}"
    );
    assert!(objet.contains("\"echo_depuis\":"), "{objet}");
    assert!(
        objet.contains("\"echo_via\":\"nat\""),
        "au port du bail, sans adresse locale : nat : {objet}"
    );

    drop(chez_speedy);
    speedy_local.arreter().await;
    scene.arreter().await;
}

/// Relit `GET /v1/machines` jusqu'à ce que la machine y porte ce fragment.
async fn attendre_dans_l_echo(
    appareil: &mut ams_quic_client::Client,
    flux: &mut u64,
    machine: Identifiant,
    fragment: &str,
) -> String {
    let depart = std::time::Instant::now();
    loop {
        let (statut, liste) = lire_json(appareil, suivant(flux), b"/v1/machines").await;
        assert_eq!(statut, b"200", "{liste}");
        let objet = liste
            .split("},{")
            .find(|objet| objet.contains(machine.texte().as_str()))
            .unwrap_or_default()
            .to_owned();
        if objet.contains(fragment) {
            return objet;
        }
        assert!(
            depart.elapsed() < std::time::Duration::from_secs(10),
            "la machine n'a jamais porté « {fragment} » : {objet}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// La scène de la décision 107 : le grenier d'alice, dans son domaine confié
/// à speedy, annonce son écho À SPEEDY avec une passerelle qui confirme
/// l'adresse externe `externe` ; la racine croit voir speedy depuis `vue`.
/// Rend la scène, speedy, et le grenier.
async fn monter_l_echo_derriere_la_box(
    nom: &str,
    vue: std::net::Ipv4Addr,
    externe: &str,
) -> (
    SceneDAnnuaire,
    AnnuaireLocal,
    Identifiant,
    ams_quic_client::Client,
) {
    // Deux faux échos : l'un croit speedy (la sonde de l'intérieur), l'autre
    // la racine (la sonde du dehors).
    let speedy = Box::leak(Box::new(asl_cle::CleSecrete::depuis_entropie([0x51; 32])));
    let reglage = Arc::new(std::sync::Mutex::new(None));
    let echo_speedy = un_faux_echo(speedy, Arc::clone(&reglage)).await;
    let echo_racine = un_faux_echo(banc(nom).1, Arc::clone(&reglage)).await;
    let mut scene = monter_une_scene_d_annuaire_habillee(nom, Some(echo_racine), Some(vue)).await;
    let cle_g = asl_cle::CleSecrete::depuis_entropie([0xE9; 32]);
    let flux = suivant(&mut scene.flux_alice);
    let grenier = machine_du_compte(
        &mut scene.alice,
        flux,
        &scene.racine,
        scene.adresse,
        br#"{"nom":"grenier","capacites":["annonce"]}"#,
        &cle_g,
    )
    .await;
    let flux = suivant(&mut scene.flux_alice);
    assert_eq!(
        poser_json(
            &mut scene.alice,
            flux,
            format!("/v1/machines/{}/domaine", grenier.texte()).as_bytes(),
            format!("{{\"domaine\":\"{}\"}}", scene.domaine_a.texte()).as_bytes(),
        )
        .await,
        b"204"
    );
    *reglage.lock().expect("le réglage") = Some((grenier, [0xE9; 32]));
    // Speedy visite la racine « en IPv4 » : ici, à la même adresse que sa
    // voie — ce qui compte est que la visite se fasse, et se dise.
    let speedy_local = scene
        .lever_speedy_qui_visite(&format!("{nom}-speedy"), echo_speedy, Some(scene.adresse))
        .await;
    speedy_local.attendre_la_machine(grenier).await;
    let mut chez_speedy = connecter(&speedy_local.racine, speedy_local.adresse).await;
    authentifier(&mut chez_speedy, grenier, &cle_g, 0, 4).await;
    let annonce = format!(
        r#"{{"machine":"{}","service":"asl-echo","points":[{{"protocole":"udp","port":6633}}],"passerelle":{{"port":6633,"via":"upnp","externe":"{externe}"}}}}"#,
        grenier.texte()
    );
    let (statut, rendu) = poster(
        &mut chez_speedy,
        8,
        b"/v1/annonce",
        annonce.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"200", "{}", String::from_utf8_lossy(&rendu));
    (scene, speedy_local, grenier, chez_speedy)
}

#[tokio::test]
async fn derriere_la_box_d_un_annuaire_local_la_racine_sonde_l_ipv4_qu_elle_a_vue_et_que_l_echo_confirme()
 {
    // ── CE QUE CET ESSAI PROUVE (décision 107, 0.45.0) ──────────────────────
    //
    // Le bail de l'écho est chez speedy, qui ne voit pas l'adresse de la box.
    // Speedy fait voir la sienne à la racine (sa visite, sa voie) ; l'écho
    // confirme la même adresse externe. La racine sonde alors, du dehors,
    // `adresse observée:port accordé` : `verifie`, `echo_via: upnp`,
    // `echo_depuis: exterieur`, `echo_par` à la racine. Et speedy dit sa
    // visite au journal.
    let nom = "echo-box-concordante";
    let livebox = std::net::Ipv4Addr::new(203, 0, 113, 7);
    let (mut scene, speedy_local, grenier, chez_speedy) =
        monter_l_echo_derriere_la_box(nom, livebox, "203.0.113.7").await;
    let racine_n = asl_cle::identifiant_de_racine(&scene.identite.publique());
    let objet = attendre_dans_l_echo(
        &mut scene.alice,
        &mut scene.flux_alice,
        grenier,
        &format!("\"echo_par\":\"{}\"", racine_n.texte()),
    )
    .await;
    assert!(objet.contains("\"echo\":\"verifie\""), "{objet}");
    assert!(
        objet.contains("\"echo_via\":\"upnp\""),
        "par la redirection : {objet}"
    );
    assert!(objet.contains("\"echo_depuis\":\"exterieur\""), "{objet}");
    {
        let journal = JOURNAL.lock().expect("le journal n'est pas empoisonné");
        assert!(
            journal
                .iter()
                .any(|ligne| ligne.contains("vue en IPv4 depuis 127.0.0.1 (visite)")),
            "speedy dit sa visite"
        );
        assert!(
            journal.iter().any(|ligne| ligne.contains(&format!(
                "écho de {} : la box dit 203.0.113.7",
                grenier.texte()
            )) && ligne.contains("sonde du dehors en IPv4, udp 6633")),
            "la racine dit qu'elle sonde"
        );
    }

    drop(chez_speedy);
    speedy_local.arreter().await;
    scene.arreter().await;
}

#[tokio::test]
async fn derriere_une_autre_box_la_racine_ne_sonde_pas_l_ipv4_et_le_dit() {
    // ── CE QUE CET ESSAI PROUVE (décision 107, 0.45.0) ──────────────────────
    //
    // La box de l'écho dit une adresse, la racine voit speedy depuis une
    // autre : une autre box, ou un double NAT. Aucune sonde vers l'adresse
    // que l'écho confirme ; la racine le dit à son journal, et l'état reste
    // celui que speedy rapporte (la sonde de l'intérieur).
    let nom = "echo-box-discordante";
    let (mut scene, speedy_local, grenier, chez_speedy) =
        monter_l_echo_derriere_la_box(nom, std::net::Ipv4Addr::new(198, 51, 100, 9), "203.0.113.7")
            .await;
    let objet = attendre_dans_l_echo(
        &mut scene.alice,
        &mut scene.flux_alice,
        grenier,
        &format!("\"echo_par\":\"{}\"", scene.n_speedy.texte()),
    )
    .await;
    assert!(objet.contains("\"echo\":\"verifie\""), "{objet}");
    let attendue = format!(
        "écho de {} : la box dit 203.0.113.7, l'annuaire local {} nous parle depuis \
         198.51.100.9 — autre box, ou double NAT — pas de sonde en IPv4",
        grenier.texte(),
        scene.n_speedy.texte()
    );
    let depart = std::time::Instant::now();
    while !JOURNAL
        .lock()
        .expect("le journal n'est pas empoisonné")
        .contains(&attendue)
    {
        assert!(
            depart.elapsed() < std::time::Duration::from_secs(10),
            "la racine n'a jamais dit : {attendue}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    // Et jamais la racine n'a prouvé l'écho : son constat du dehors
    // l'emporterait sur celui de speedy.
    let objet = attendre_dans_l_echo(
        &mut scene.alice,
        &mut scene.flux_alice,
        grenier,
        "\"echo\":\"verifie\"",
    )
    .await;
    assert!(
        objet.contains(&format!("\"echo_par\":\"{}\"", scene.n_speedy.texte())),
        "{objet}"
    );

    drop(chez_speedy);
    speedy_local.arreter().await;
    scene.arreter().await;
}

/// **Décision 113 — le repli aux racines.** Une machine d'un domaine confié à
/// un annuaire local annonce `POST /v1/annonce?fallback=roots` : sans
/// `roots_fallback`, le `421` comme toujours ; avec, la racine tient le bail,
/// le dit au journal, et le service se trouve par elle — son vivier
/// l'emporte sur l'état fédéré, qui n'en sait rien. L'annonce ordinaire est
/// toujours renvoyée.
#[tokio::test]
async fn le_repli_aux_racines_tient_le_bail_si_le_domaine_le_permet() {
    let mut scene = monter_une_scene_d_annuaire("repli-aux-racines").await;
    let mut alice = std::mem::replace(
        &mut scene.alice,
        connecter(&scene.racine, scene.adresse).await,
    );
    let mut flux_alice = scene.flux_alice;
    let (grenier, mut daemon, mut flux_d, _) = une_machine_prouvee(
        &scene,
        &mut alice,
        &mut flux_alice,
        br#"{"nom":"grenier","capacites":["annonce"]}"#,
        0xD7,
    )
    .await;
    let (_, mut portable, mut flux_p, _) = une_machine_prouvee(
        &scene,
        &mut alice,
        &mut flux_alice,
        br#"{"nom":"portable","capacites":["lecture"]}"#,
        0xD8,
    )
    .await;
    // Le grenier est rattaché au domaine confié à speedy.
    assert_eq!(
        poser_json(
            &mut alice,
            suivant(&mut flux_alice),
            format!("/v1/machines/{}/domaine", grenier.texte()).as_bytes(),
            format!("{{\"domaine\":\"{}\"}}", scene.domaine_a.texte()).as_bytes(),
        )
        .await,
        b"204"
    );
    let annonce = format!(
        r#"{{"machine":"{}","service":"depot","points":[{{"protocole":"tcp","port":49152}}]}}"#,
        grenier.texte()
    );

    // ── SANS LE RÉGLAGE : LE `421`, MÊME EN REPLI ───────────────────────────
    let (statut, corps) = poster(
        &mut daemon,
        suivant(&mut flux_d),
        b"/v1/annonce?fallback=roots",
        annonce.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"421", "{}", String::from_utf8_lossy(&corps));

    // ── LE PROPRIÉTAIRE LE PERMET, DANS LE MÊME GESTE QUE L'HÉBERGEMENT ─────
    let chemin = format!("/v1/domaines/{}/hebergeur", scene.domaine_a.texte());
    assert_eq!(
        poser_json(
            &mut alice,
            suivant(&mut flux_alice),
            chemin.as_bytes(),
            format!(
                "{{\"annuaire\":\"{}\",\"roots_fallback\":true}}",
                scene.n_speedy.texte()
            )
            .as_bytes(),
        )
        .await,
        b"204"
    );
    let (statut, domaine) = lire_json(
        &mut alice,
        suivant(&mut flux_alice),
        format!("/v1/domaines/{}", scene.domaine_a.texte()).as_bytes(),
    )
    .await;
    assert_eq!(statut, b"200", "{domaine}");
    assert!(
        domaine.contains(&format!(
            "\"heberge_par\":\"{}\",\"roots_fallback\":\"allowed\"",
            scene.n_speedy.texte()
        )),
        "{domaine}"
    );

    // ── L'ANNONCE ORDINAIRE EST TOUJOURS RENVOYÉE ───────────────────────────
    let (statut, _) = poster(
        &mut daemon,
        suivant(&mut flux_d),
        b"/v1/annonce",
        annonce.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"421");

    // ── EN REPLI, LA RACINE TIENT LE BAIL, ET LE DIT ────────────────────────
    let (statut, corps) = poster(
        &mut daemon,
        suivant(&mut flux_d),
        b"/v1/annonce?fallback=roots",
        annonce.as_bytes(),
        b"application/json",
    )
    .await;
    assert_eq!(statut, b"200", "{}", String::from_utf8_lossy(&corps));
    assert!(
        JOURNAL
            .lock()
            .expect("le journal n'est pas empoisonné")
            .iter()
            .any(|ligne| ligne.starts_with("repli aux racines : ")
                && ligne.contains(grenier.texte().as_str())),
        "la racine dit qu'elle tient un bail en repli"
    );

    // ── ET LE SERVICE SE TROUVE PAR ELLE : SON VIVIER L'EMPORTE ─────────────
    let (_, trouve) = chercher_jusqu_a(
        &mut portable,
        &mut flux_p,
        grenier,
        b"200",
        std::time::Duration::from_secs(5),
    )
    .await
    .expect("le bail tenu en repli se résout par la racine");
    assert!(trouve.contains("49152"), "{trouve}");
    let (statut, services) = lire_json(
        &mut portable,
        suivant(&mut flux_p),
        format!("/v1/machines/{}/services", grenier.texte()).as_bytes(),
    )
    .await;
    assert!(
        statut == b"200" && services.contains("\"etat\":\"annonce\""),
        "{statut:?} {services}"
    );

    // ── RENDU AUX RACINES, LE DOMAINE N'A PLUS RIEN À REPLIER ───────────────
    assert_eq!(
        poser_json(
            &mut alice,
            suivant(&mut flux_alice),
            chemin.as_bytes(),
            format!("{{\"annuaire\":\"{}\"}}", scene.n_speedy.texte()).as_bytes(),
        )
        .await,
        b"204"
    );
    assert!(
        !scene
            .entrepot
            .repli_aux_racines(scene.domaine_a)
            .expect("lisible"),
        "réécrit sans le réglage, le repli n'est plus permis"
    );
    scene.alice = alice;
    scene.arreter().await;
}
