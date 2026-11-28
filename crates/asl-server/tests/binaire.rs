//! **Le binaire livré, lancé pour de vrai, et interrogé par un vrai client.**
//!
//! # CE QUE CET ESSAI PROUVE, ET QU'AUCUN AUTRE NE PROUVE
//!
//! Les essais de `asl-loop-tokio` montent l'écoute EN BIBLIOTHÈQUE : ils
//! appellent `servir_quic` depuis le harnais. Rien n'y dit que le BINAIRE lit
//! ses arguments, ouvre son entrepôt, charge son certificat et se lie à sa
//! socket dans un ordre qui marche.
//!
//! Ici, c'est `target/debug/asl-server` qui tourne, dans son propre processus,
//! avec sa vraie ligne de commande.
//!
//! # LE PORT EST ZÉRO, ET LE SERVEUR DIT LEQUEL IL A EU
//!
//! Un port fixe ferait une course entre essais et un échec aléatoire en CI. Le
//! noyau choisit donc, et l'essai lit l'adresse sur la sortie d'erreur du
//! serveur — ce qui éprouve au passage que ce message est exact.

use std::io::{BufRead as _, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use ams_proto_h3::{FrameHeader, FrameKind, qpack};
use asl_cle::{ClePublique, CleSecrete, identifiant_de_racine};
use asl_id::{Genre, Identifiant};
use asl_registre::{AliasRange, Cadre, Cause, Operation, Provenance};
use asl_store::{Entrepot, Rattrapage};

/// L'identité de banc d'un annuaire, frappée PAR LE BINAIRE : le fichier de
/// sa clé (`--identity-key`), et ce qu'un client en attend — sa clé, rien
/// d'autre (décision 58).
fn banc(quoi: &str) -> (PathBuf, asl_loop_tokio::Confiance) {
    let (cle, _, _, publique) = identite(&format!("banc-{quoi}"));
    (cle, asl_loop_tokio::Confiance::par_identite(&[publique]))
}

/// Lance le binaire, et rend l'adresse qu'il annonce.
///
/// **ON LIT SON ANNONCE PLUTÔT QUE D'ATTENDRE UN DÉLAI** : une attente fixe est
/// soit trop courte sur une machine chargée, soit du temps perdu à chaque
/// exécution.
fn lancer(cle: &Path, base: &Path) -> (Child, SocketAddr) {
    lancer_avec(cle, base, &[])
}

/// Éteint ce serveur PROPREMENT, et attend qu'il soit sorti.
///
/// # POURQUOI PAS `kill()`
///
/// `Child::kill` envoie `SIGKILL` : le processus meurt sur-le-champ, sans
/// exécuter la moindre ligne de sortie. Le binaire, lui, sait s'éteindre en
/// deux temps sur `SIGTERM` (`main::arret`, `replication.md` §5.2) — c'est ce
/// que systemd lui envoie, et c'est donc ce chemin-là qu'un essai doit
/// éprouver, pas la mort brutale.
///
/// **Et c'est ce qui rend sa couverture mesurable** : un processus tué de
/// force n'écrit pas son profil, et tout ce qu'il a exercé est perdu pour la
/// mesure — y compris du code des étages 1 et 2, que C2 veut à 100 %.
fn eteindre(serveur: &mut Child) {
    // SAFETY : `kill(2)` sur le PID d'un enfant qu'on tient, avec un signal
    // valide ; la valeur de retour est ignorée à dessein — si le processus
    // est déjà sorti, il n'y a rien à faire.
    let pid = i32::try_from(serveur.id()).unwrap_or(-1);
    if pid > 0 {
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
    }
    // **L'ATTENTE DÉPASSE LA GRÂCE DU SERVEUR, ET S'EN DÉDUIT.** Il s'éteint en
    // deux temps (RFC 9114 §5.2) et garde ses connexions `GRACE_EXTINCTION_US`
    // — la fenêtre entière dès qu'une voie entre racines est ouverte. Cette
    // attente valait cinq secondes, recopiées à la main : exactement la grâce.
    // Le SIGKILL tombait donc à l'instant où le serveur finissait de sortir, et
    // sous la mesure de couverture, finir, c'est écrire son profil — tué en
    // pleine écriture, il laissait un `.profraw` à l'en-tête corrompu, et
    // `llvm-profdata` refusait toute la fusion (« no profile can be merged »).
    // La couverture de `main` en a échoué une fois sur deux, sans rien dire.
    let attente = std::time::Duration::from_micros(asl_loop_tokio::GRACE_EXTINCTION_US)
        .saturating_add(std::time::Duration::from_secs(10));
    let limite = std::time::Instant::now()
        .checked_add(attente)
        .expect("une échéance à quelques secondes se représente");
    while std::time::Instant::now() < limite {
        match serveur.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(100)),
            Err(_) => break,
        }
    }
    // Il ne s'est pas éteint : on ne laisse pas un processus derrière soi.
    let _ = serveur.kill();
    let _ = serveur.wait();
}

/// La même chose, avec des arguments de plus — ceux de la voie entre racines.
fn lancer_avec(cle: &Path, base: &Path, en_plus: &[&str]) -> (Child, SocketAddr) {
    let mut enfant = Command::new(env!("CARGO_BIN_EXE_asl-server"))
        .arg("--store")
        .arg(base)
        .arg("--identity-key")
        .arg(cle)
        .args(["--port", "0"])
        // Le banc crée des comptes : il tient donc la posture faible, et le
        // binaire l'annonce dans son journal.
        .args(["--attestation", "optional"])
        .args(en_plus)
        .stderr(Stdio::piped())
        .spawn()
        .expect("le binaire se lance");

    let erreurs = enfant.stderr.take().expect("sa sortie d'erreur");
    let mut lignes = BufReader::new(erreurs).lines();
    let annonce = lignes
        .find_map(|ligne| {
            let ligne = ligne.ok()?;
            let apres = ligne.split("écoute sur ").nth(1)?;
            apres.split(' ').next()?.parse::<SocketAddr>().ok()
        })
        .expect("le serveur annonce son adresse avant de servir");

    // **LE TUYAU RESTE OUVERT TANT QUE LE SERVEUR VIT.** Le lâcher ici
    // fermerait la lecture de sa sortie d'erreur, et sa PROCHAINE ligne — la
    // posture, l'identité sous laquelle il estampille — tomberait sur un tuyau
    // fermé : `eprintln!` panique alors, et le serveur meurt avant d'avoir
    // servi. C'était une course, gagnée le plus souvent ; une ligne de plus au
    // démarrage l'a fait perdre une fois sur deux.
    // **`ASL_ESSAI_JOURNAL=1` MONTRE CE QUE LE SERVEUR DIT** : sans lui, le
    // journal d'exploitation est bu en silence, et un essai qui échoue ne dit
    // pas ce que le binaire a vu.
    let montrer = std::env::var_os("ASL_ESSAI_JOURNAL").is_some();
    std::thread::spawn(move || {
        for ligne in lignes.map_while(Result::ok) {
            if montrer {
                eprintln!("[{}] {ligne}", annonce.port());
            }
        }
    });

    (enfant, annonce)
}

#[tokio::test]
async fn le_binaire_sert_un_compte_de_son_entrepot() {
    let (banc_cle, racine) = banc("sert");
    let base = std::env::temp_dir().join(format!("asl-bin-{}-sert.redb", std::process::id()));
    let _ = std::fs::remove_file(&base);

    // **L'ENTREPÔT EST GARNI AVANT LE LANCEMENT**, et il le faut : le serveur en
    // prend le verrou exclusif, donc on n'y écrit plus une fois qu'il tourne.
    let qui = Identifiant::depuis_entropie(Genre::Utilisateur, [0x11; 16]);
    {
        let racine = Identifiant::depuis_entropie(Genre::Annuaire, [0xEE; 16]);
        let entrepot = Entrepot::ouvrir(&base, racine).expect("un entrepôt");
        entrepot
            .creer_compte(
                qui,
                Provenance::Ici,
                Some(AliasRange::nouveau("nitrogen").expect("il tient")),
            )
            .expect("le compte est écrit");
    }

    let (mut serveur, ou) = lancer(&banc_cle, &base);

    // Le harnais client se lie en IPv4 : on parle donc au serveur par sa face
    // IPv4, ce que la double pile rend possible sur la MÊME socket.
    let vers = SocketAddr::from(([127, 0, 0, 1], ou.port()));
    let mut client = ams_quic_client::Client::new(
        asl_loop_tokio::confiance::configuration_cliente_de(&racine)
            .expect("une identité attendue"),
        vers,
    )
    .await;
    for _ in 0..64_u32 {
        client.parler().await;
        if !client.ecouter().await {
            break;
        }
    }

    ams_quic_client::envoyer_une_requete(&mut client, 0, 17, b"/v1/alias/nitrogen", None, b"")
        .await;
    let corps = ams_quic_client::attendre_la_reponse(&mut client, 0).await;
    let rendu = String::from_utf8_lossy(&corps);

    assert!(
        rendu.contains(qui.texte().as_str()),
        "le binaire n'a pas rendu l'identifiant : {rendu}"
    );
    assert!(
        rendu.contains("nitrogen"),
        "le binaire n'a pas rendu l'alias : {rendu}"
    );

    eteindre(&mut serveur);
    let _ = std::fs::remove_file(&banc_cle);
    let _ = std::fs::remove_file(&base);
}

#[test]
fn sans_arguments_il_refuse_et_montre_comment_faire() {
    let sortie = Command::new(env!("CARGO_BIN_EXE_asl-server"))
        .output()
        .expect("le binaire se lance");
    assert!(!sortie.status.success(), "il aurait dû refuser");

    let dit = String::from_utf8_lossy(&sortie.stderr);
    assert!(
        dit.contains("--store"),
        "il doit nommer ce qui manque : {dit}"
    );
    assert!(
        dit.contains("--identity-key"),
        "et montrer l'usage complet : {dit}"
    );
}

#[test]
fn l_ancienne_grammaire_est_refusee_et_traduite() {
    // **UNE UNITÉ SYSTEMD D'AVANT 0.4.0 DOIT APPRENDRE LE NOUVEAU NOM**, et non
    // seulement « drapeau inconnu » : la grammaire est passée en anglais, et
    // le message reste en français.
    let sortie = Command::new(env!("CARGO_BIN_EXE_asl-server"))
        .args(["--entrepot", "/tmp/x"])
        .output()
        .expect("le binaire se lance");
    assert!(!sortie.status.success(), "il aurait dû refuser");
    let dit = String::from_utf8_lossy(&sortie.stderr);
    assert!(
        dit.contains("--entrepot n'existe plus : --store"),
        "il doit dire le nouveau nom : {dit}"
    );
}

#[test]
fn l_aide_sort_sans_erreur() {
    let sortie = Command::new(env!("CARGO_BIN_EXE_asl-server"))
        .arg("--help")
        .output()
        .expect("le binaire se lance");
    assert!(sortie.status.success(), "`--help` n'est pas une faute");
    let dit = String::from_utf8_lossy(&sortie.stdout);
    assert!(
        dit.contains("6630"),
        "l'aide annonce le port par défaut : {dit}"
    );
    assert!(
        dit.contains("root"),
        "et le refus de root, qui surprendrait sinon : {dit}"
    );
}

// ── La voie entre racines (`docs/replication.md` §2.2, §5.3-5.4) ────────────

/// Une identité de racine, frappée PAR LE BINAIRE : la clé privée, la publique
/// relue du fichier `.pub`, et l'identifiant que le binaire a imprimé.
fn identite(quoi: &str) -> (PathBuf, PathBuf, CleSecrete, ClePublique) {
    let privee = std::env::temp_dir().join(format!("asl-bin-{}-{quoi}.key", std::process::id()));
    let publique = privee.with_extension("key.pub");
    let certificat = privee.with_extension("key.crt");
    let _ = std::fs::remove_file(&privee);
    let _ = std::fs::remove_file(&publique);
    let _ = std::fs::remove_file(&certificat);
    let sortie = Command::new(env!("CARGO_BIN_EXE_asl-server"))
        .arg("--new-identity-key")
        .arg(&privee)
        .output()
        .expect("le binaire se lance");
    assert!(
        sortie.status.success(),
        "la frappe a échoué : {}",
        String::from_utf8_lossy(&sortie.stderr)
    );
    let secrete = {
        let octets: [u8; 32] = std::fs::read(&privee)
            .expect("la clé privée est écrite")
            .as_slice()
            .try_into()
            .expect("trente-deux octets bruts");
        CleSecrete::depuis_entropie(octets)
    };
    let cle = {
        let octets: [u8; 32] = std::fs::read(&publique)
            .expect("la clé publique est écrite à côté")
            .as_slice()
            .try_into()
            .expect("trente-deux octets bruts");
        ClePublique::depuis_octets(octets).expect("un point valide")
    };
    assert_eq!(secrete.publique(), cle, "les deux fichiers vont ensemble");
    // **LE CERTIFICAT D'IDENTITÉ EST ÉCRIT À CÔTÉ** (décision 55), et c'est
    // celui que la clé frappe — le démarrage refrappe le même.
    let pem = std::fs::read(&certificat).expect("le certificat est écrit à côté");
    assert_eq!(
        asl_loop_tokio::racines_depuis_pem(&pem).expect("un PEM"),
        vec![asl_cle::certificat_d_identite(&secrete).to_vec()]
    );
    // Et `--identity-certificate` le réimprime, à l'identique.
    let reimprime = Command::new(env!("CARGO_BIN_EXE_asl-server"))
        .arg("--identity-certificate")
        .arg(&privee)
        .output()
        .expect("le binaire se lance");
    assert!(reimprime.status.success());
    assert_eq!(reimprime.stdout, pem);
    // Et ce qui est imprimé est ce qu'on porte chez l'autre : l'identifiant
    // se déduit de la clé, et l'exploitant le compare à l'œil.
    let dit = String::from_utf8_lossy(&sortie.stdout);
    assert!(
        dit.contains(identifiant_de_racine(&cle).texte().as_str()),
        "le binaire n'imprime pas l'identifiant déduit : {dit}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let droits = std::fs::metadata(&privee).expect("là").permissions().mode() & 0o777;
        assert_eq!(droits, 0o600, "la clé privée est en 0600");
    }
    (privee, publique, secrete, cle)
}

/// Mène la poignée de main.
async fn poignee(client: &mut ams_quic_client::Client) {
    for _ in 0..64_u32 {
        client.parler().await;
        if !client.ecouter().await {
            break;
        }
    }
}

/// La liaison de canal, exportée de la poignée de main du client.
fn liaison_du_client(client: &ams_quic_client::Client) -> asl_cle::LiaisonDeCanal {
    asl_cle::LiaisonDeCanal::depuis_octets(
        client
            .export(asl_cle::ETIQUETTE_LIAISON, None)
            .expect("la poignée de main est terminée"),
    )
}

/// Les champs d'une réponse, décodés — le statut n'est pas en clair sur le fil.
fn champs(reponse: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let entete = FrameHeader::parse(reponse).expect("une trame HTTP/3");
    assert_eq!(entete.kind(), FrameKind::Headers);
    let fin = usize::try_from(entete.total()).expect("tient");
    let mut section = reponse
        .get(entete.header_len()..fin)
        .expect("la section entière");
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

/// Le statut d'une réponse reçue sur ce flux.
fn statut(client: &ams_quic_client::Client, flux: u64) -> String {
    let champs = champs(client.recu(flux));
    let (_, valeur) = champs
        .iter()
        .find(|(nom, _)| nom == b":status")
        .expect("un statut");
    String::from_utf8_lossy(valeur).into_owned()
}

/// Tire un défi sur ce flux.
async fn un_defi(client: &mut ams_quic_client::Client, flux: u64) -> asl_cle::Defi {
    ams_quic_client::envoyer_une_requete(client, flux, 17, b"/v1/defi", None, b"").await;
    let octets = ams_quic_client::attendre_la_reponse(client, flux).await;
    let mut brut = [0_u8; asl_cle::DEFI_OCTETS];
    brut.copy_from_slice(&octets);
    asl_cle::Defi::depuis_octets(brut)
}

/// Prouve une clé Ed25519 sous cet identifiant — machine ou racine —, et rend
/// le statut.
async fn prouver(
    client: &mut ams_quic_client::Client,
    qui: Identifiant,
    secrete: &CleSecrete,
    flux: u64,
) -> String {
    let defi = un_defi(client, flux).await;
    let signature = secrete
        .signer(qui, &defi, &liaison_du_client(client))
        .expect("elle signe");
    let mut preuve = Vec::with_capacity(81);
    preuve.push(qui.genre().prefixe());
    preuve.extend_from_slice(qui.octets());
    preuve.extend_from_slice(signature.octets());
    // Le flux suivant, de quatre en quatre : les bidirectionnels du client.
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
    statut(client, suivant)
}

/// Demande à la racine tirée de prouver son identité, et vérifie ce qu'elle
/// rend contre la clé qu'on tient d'elle.
async fn preuve_de_la_racine(
    client: &mut ams_quic_client::Client,
    flux: u64,
    attendue: &ClePublique,
) {
    let defi = asl_cle::Defi::depuis_octets([0x5A; 32]);
    ams_quic_client::envoyer_avec_media(
        client,
        flux,
        20,
        b"/v1/pair/preuve",
        None,
        defi.octets(),
        b"application/octet-stream",
    )
    .await;
    let corps = ams_quic_client::attendre_la_reponse(client, flux).await;
    assert_eq!(statut(client, flux), "200");
    assert_eq!(corps.len(), 81, "n-… (17) ‖ signature (64)");
    assert_eq!(corps[0], b'n');
    let racine =
        Identifiant::depuis_entropie(Genre::Annuaire, corps[1..17].try_into().expect("seize"));
    let mut brute = [0_u8; 64];
    brute.copy_from_slice(&corps[17..]);
    let signature = asl_cle::Signature::depuis_octets(brute);
    assert_eq!(racine, identifiant_de_racine(attendue));
    assert!(
        attendue.prouve_la_racine(racine, &defi, &liaison_du_client(client), &signature),
        "la racine tirée n'a pas prouvé la clé qu'on tient d'elle"
    );
}

/// Lit les cadres d'un flux tenu, jusqu'à en avoir `combien` — ou jusqu'au
/// cadre de fin si `jusqu_a_la_fin`.
///
/// **LE FLUX NE SE TERMINE PAS**, donc on ne peut pas attendre sa fin : on lit
/// ce qui est arrivé, on découpe les trames `DATA` ENTIÈRES, et l'on
/// recommence tant qu'il manque quelque chose.
async fn lire_les_cadres(
    client: &mut ams_quic_client::Client,
    flux: u64,
    combien: usize,
    jusqu_a_la_fin: bool,
) -> Vec<Cadre> {
    let depart = std::time::Instant::now();
    loop {
        let recu = client.recu(flux).to_vec();
        let cadres = cadres_de(&recu);
        let fini = cadres
            .iter()
            .any(|cadre| matches!(cadre, Cadre::Fin { .. }));
        if cadres.len() >= combien && (!jusqu_a_la_fin || fini) {
            if jusqu_a_la_fin {
                // L'instantané se termine : le flux aussi.
                while !client.fin_recue(flux) {
                    assert!(
                        depart.elapsed() < std::time::Duration::from_secs(10),
                        "l'instantané ne se ferme pas"
                    );
                    client.ecouter().await;
                    client.parler().await;
                }
            }
            return cadres;
        }
        assert!(
            depart.elapsed() < std::time::Duration::from_secs(10),
            "{combien} cadres attendus sur le flux {flux}, {} reçus : {cadres:?}",
            cadres.len()
        );
        client.ecouter().await;
        client.parler().await;
    }
}

/// Les cadres portés par les trames `DATA` entières d'un flux.
fn cadres_de(recu: &[u8]) -> Vec<Cadre> {
    let Ok(entete) = FrameHeader::parse(recu) else {
        return Vec::new();
    };
    let mut reste = recu
        .get(usize::try_from(entete.total()).expect("tient")..)
        .unwrap_or_default();
    let mut charge = Vec::new();
    while let Ok(trame) = FrameHeader::parse(reste) {
        let fin = usize::try_from(trame.total()).expect("tient");
        let Some(entiere) = reste.get(trame.header_len()..fin) else {
            break;
        };
        charge.extend_from_slice(entiere);
        reste = reste.get(fin..).unwrap_or_default();
    }
    let mut cadres = Vec::new();
    let mut a_lire = charge.as_slice();
    while !a_lire.is_empty() {
        let Ok((cadre, combien)) = Cadre::lire(a_lire) else {
            break;
        };
        cadres.push(cadre);
        a_lire = a_lire.get(combien..).unwrap_or_default();
    }
    cadres
}

#[tokio::test]
async fn deux_racines_se_prouvent_et_l_une_tire_chez_l_autre() {
    // **C'EST `replication.md` §2.2, §5.3 ET §5.4, SUR DEUX VRAIS BINAIRES.**
    // `nitrogen` et `argon`, chacun avec sa clé et la clé de l'autre ; le
    // harnais joue `argon` qui tire chez `nitrogen` — la connexion sortante
    // n'est pas écrite, mais tout ce qu'elle fera est servi ici.
    let (cle_nitrogen, pub_nitrogen, secrete_nitrogen, publique_nitrogen) = identite("nitrogen");
    let (cle_argon, pub_argon, secrete_argon, publique_argon) = identite("argon");
    // **UN CLIENT CROIT CHACUNE PAR SA CLÉ** (décision 58) : l'une ou l'autre,
    // comme un locateur partagé.
    let racine_tls = asl_loop_tokio::Confiance::par_identite(&[publique_nitrogen, publique_argon]);
    let n_argon = identifiant_de_racine(&publique_argon);

    // L'entrepôt de `nitrogen`, garni avant le lancement : un compte, son
    // appareil — dont on tient la clé, pour écrire pendant que ça tourne —,
    // et une machine enrôlée, pour le tiers.
    let base_nitrogen =
        std::env::temp_dir().join(format!("asl-bin-{}-nitrogen.redb", std::process::id()));
    let base_argon =
        std::env::temp_dir().join(format!("asl-bin-{}-argon.redb", std::process::id()));
    let _ = std::fs::remove_file(&base_nitrogen);
    let _ = std::fs::remove_file(&base_argon);
    let thierry = Identifiant::depuis_entropie(Genre::Utilisateur, [0x11; 16]);
    let iphone = Identifiant::depuis_entropie(Genre::Appareil, [0x22; 16]);
    let grenier = Identifiant::depuis_entropie(Genre::Machine, [0x33; 16]);
    let secrete_iphone =
        asl_cle::CleSecreteAppareil::depuis_entropie([0x44; 32]).expect("un scalaire valide");
    let secrete_grenier = CleSecrete::depuis_entropie([0x55; 32]);
    {
        // Sous l'identité de `nitrogen`, comme le binaire le fera.
        let entrepot = Entrepot::ouvrir(&base_nitrogen, identifiant_de_racine(&publique_nitrogen))
            .expect("un entrepôt");
        entrepot
            .creer_compte(
                thierry,
                Provenance::Ici,
                Some(AliasRange::nouveau("thierry").expect("il tient")),
            )
            .expect("1");
        entrepot
            .creer_appareil(
                iphone,
                Provenance::Ici,
                thierry,
                secrete_iphone.publique().octets(),
                asl_registre::Attestation::Aucune,
            )
            .expect("2");
        entrepot
            .creer_machine(
                grenier,
                Provenance::Ici,
                thierry,
                asl_registre::NomRange::nouveau("grenier").expect("il tient"),
                asl_registre::Capacites {
                    annonce: true,
                    lecture: true,
                },
            )
            .expect("3");
        let code = asl_cle::CodeEnrolement::analyser("4K9M2P7R1T")
            .expect("un code")
            .empreinte();
        entrepot
            .emettre_enrolement(&code, Provenance::Ici, grenier, u64::MAX)
            .expect("4");
        let enrolement = entrepot
            .consommer_enrolement(&code)
            .expect("lisible")
            .expect("le code");
        entrepot
            .lier_cle(
                grenier,
                secrete_grenier.publique().octets(),
                code,
                enrolement.estampille,
            )
            .expect("5");
    }

    // `nitrogen` d'abord — l'adresse de son pair ne sert pas encore, et c'est
    // dit : la connexion sortante est la tranche suivante. `argon` ensuite,
    // avec la vraie adresse de `nitrogen`.
    let (mut nitrogen, ou_nitrogen) = lancer_avec(
        &cle_nitrogen,
        &base_nitrogen,
        &[
            "--peer",
            "127.0.0.1:6630",
            "--peer-key",
            pub_argon.to_str().expect("utf-8"),
        ],
    );
    let vers_nitrogen = SocketAddr::from(([127, 0, 0, 1], ou_nitrogen.port()));
    // **LES DEUX POINTENT SUR UN PORT MORT**, et c'est voulu : cet essai éprouve
    // le côté SERVI de la voie avec un FAUX tireur (le harnais `ams-quic-client`
    // ci-dessous). Les vrais tireurs des deux binaires ne doivent donc tirer de
    // personne — sinon `argon` répliquerait l'entrepôt de `nitrogen`, et son
    // instantané ne serait plus vide. Ils rappellent 6630 sans fin, sans effet.
    let (mut argon, ou_argon) = lancer_avec(
        &cle_argon,
        &base_argon,
        &[
            "--peer",
            "127.0.0.1:6630",
            "--peer-key",
            pub_nitrogen.to_str().expect("utf-8"),
        ],
    );
    let vers_argon = SocketAddr::from(([127, 0, 0, 1], ou_argon.port()));

    // ── `argon` TIRE CHEZ `nitrogen` ────────────────────────────────────────
    let mut tireur = ams_quic_client::Client::new(
        asl_loop_tokio::confiance::configuration_cliente_de(&racine_tls)
            .expect("une identité attendue"),
        vers_nitrogen,
    )
    .await;
    poignee(&mut tireur).await;

    // Sans preuve, la voie est fermée.
    ams_quic_client::envoyer_une_requete(&mut tireur, 0, 17, b"/v1/pair/instantane", None, b"")
        .await;
    let _ = ams_quic_client::attendre_la_reponse(&mut tireur, 0).await;
    assert_eq!(statut(&tireur, 0), "401");

    // Premier temps : `argon` prouve sa clé d'identité sous le genre `n`.
    assert_eq!(
        prouver(&mut tireur, n_argon, &secrete_argon, 4).await,
        "204",
        "la racine qui tire prouve sa clé comme une machine"
    );
    // Second temps : `nitrogen` prouve la sienne en retour.
    preuve_de_la_racine(&mut tireur, 12, &publique_nitrogen).await;

    // L'instantané : l'état entier, puis le compteur de coupe, et le flux se
    // ferme. Cinq écritures, mais ce qui sort reconstitue l'état, pas le
    // journal : le compte et sa réclamation, l'appareil, la machine et ses
    // champs et sa clé, le service — il n'y en a pas —, et la fin.
    ams_quic_client::envoyer_une_requete(&mut tireur, 16, 17, b"/v1/pair/instantane", None, b"")
        .await;
    let cadres = lire_les_cadres(&mut tireur, 16, 1, true).await;
    assert_eq!(statut(&tireur, 16), "200");
    let genres: Vec<String> = cadres
        .iter()
        .map(|cadre| match cadre {
            Cadre::Operation { operation, .. } => format!("{:?}", operation.genre()),
            Cadre::Fin { coupe } => format!("Fin({})", coupe.compteur),
        })
        .collect();
    assert_eq!(
        genres,
        [
            "Compte",
            "Alias",
            // Le premier domaine du compte (2026-09-26) : il se déduit, mais
            // l'instantané rend l'état — et un domaine supprimé depuis devrait
            // y figurer avec sa suppression.
            "Domaine",
            "Machine",
            "MachineModifiee",
            "CleMachine",
            "Appareil",
            "Fin(5)",
        ],
        "{cadres:?}"
    );
    let Some(Cadre::Fin { coupe }) = cadres.last() else {
        panic!("le dernier cadre est la fin");
    };
    assert_eq!(coupe.racine, identifiant_de_racine(&publique_nitrogen));

    // Le flux des opérations, depuis le début : les cinq écritures du
    // journal, dans l'ordre — et il ne se termine pas.
    ams_quic_client::envoyer_une_requete(
        &mut tireur,
        20,
        17,
        b"/v1/pair/operations?apres=0",
        None,
        b"",
    )
    .await;
    let cadres = lire_les_cadres(&mut tireur, 20, 5, false).await;
    assert_eq!(statut(&tireur, 20), "200");
    assert_eq!(cadres.len(), 5, "{cadres:?}");
    assert!(!tireur.fin_recue(20), "le flux ne se termine jamais");
    let compteurs: Vec<u64> = cadres
        .iter()
        .map(|cadre| match cadre {
            Cadre::Operation { estampille, .. } => estampille.compteur,
            Cadre::Fin { .. } => panic!("pas de fin sur le flux des opérations"),
        })
        .collect();
    assert_eq!(compteurs, [1, 2, 3, 4, 5]);

    // Un second flux sur la même connexion : conflit.
    ams_quic_client::envoyer_une_requete(
        &mut tireur,
        24,
        17,
        b"/v1/pair/operations?apres=5",
        None,
        b"",
    )
    .await;
    let _ = ams_quic_client::attendre_la_reponse(&mut tireur, 24).await;
    assert_eq!(statut(&tireur, 24), "409");

    // ── UNE ÉCRITURE PENDANT QUE LE FLUX EST OUVERT ─────────────────────────
    //
    // L'appareil de Thierry change l'alias, sur SA connexion ; le flux du
    // tireur reçoit l'opération, sans qu'il ait rien redemandé.
    let mut telephone = ams_quic_client::Client::new(
        asl_loop_tokio::confiance::configuration_cliente_de(&racine_tls)
            .expect("une identité attendue"),
        vers_nitrogen,
    )
    .await;
    poignee(&mut telephone).await;
    {
        let defi = un_defi(&mut telephone, 0).await;
        let signature = secrete_iphone
            .signer(iphone, &defi, &liaison_du_client(&telephone))
            .expect("l'appareil signe");
        let mut preuve = Vec::with_capacity(81);
        preuve.push(Genre::Appareil.prefixe());
        preuve.extend_from_slice(iphone.octets());
        preuve.extend_from_slice(signature.octets());
        ams_quic_client::envoyer_avec_media(
            &mut telephone,
            4,
            20,
            b"/v1/defi",
            None,
            &preuve,
            b"application/octet-stream",
        )
        .await;
        let _ = ams_quic_client::attendre_la_reponse(&mut telephone, 4).await;
        assert_eq!(statut(&telephone, 4), "204");
    }
    ams_quic_client::envoyer_une_requete(
        &mut telephone,
        8,
        21, // `:method: PUT`
        b"/v1/alias",
        None,
        br#"{"alias":"nitrogen"}"#,
    )
    .await;
    let _ = ams_quic_client::attendre_la_reponse(&mut telephone, 8).await;
    assert_eq!(statut(&telephone, 8), "204");

    let cadres = lire_les_cadres(&mut tireur, 20, 6, false).await;
    match cadres.get(5) {
        Some(Cadre::Operation {
            estampille,
            operation: Operation::Alias { compte, alias },
        }) => {
            assert_eq!(estampille.compteur, 6);
            assert_eq!(*compte, thierry);
            assert_eq!(
                alias.as_ref().map(|quoi| quoi.octets().to_vec()),
                Some(b"nitrogen".to_vec())
            );
        }
        autre => panic!("la sixième opération n'est pas l'alias : {autre:?}"),
    }

    // ── UN TIERS AVEC UNE CLÉ DE MACHINE : `401` SUR LES TROIS VERBES ───────
    let mut tiers = ams_quic_client::Client::new(
        asl_loop_tokio::confiance::configuration_cliente_de(&racine_tls)
            .expect("une identité attendue"),
        vers_nitrogen,
    )
    .await;
    poignee(&mut tiers).await;
    assert_eq!(
        prouver(&mut tiers, grenier, &secrete_grenier, 0).await,
        "204"
    );
    for (flux, verbe, cible, corps) in [
        (8_u64, 17_u8, &b"/v1/pair/operations?apres=0"[..], &b""[..]),
        (12, 17, b"/v1/pair/instantane", b""),
        (16, 20, b"/v1/pair/preuve", &[0x5A; 32]),
    ] {
        ams_quic_client::envoyer_avec_media(
            &mut tiers,
            flux,
            verbe,
            cible,
            None,
            corps,
            b"application/octet-stream",
        )
        .await;
        let _ = ams_quic_client::attendre_la_reponse(&mut tiers, flux).await;
        assert_eq!(
            statut(&tiers, flux),
            "401",
            "une clé de machine n'ouvre pas la voie : {}",
            String::from_utf8_lossy(cible)
        );
    }

    // ── UNE RACINE QUI N'EST PAS LE PAIR : REFUSÉE COMME UNE CLÉ INCONNUE ──
    let inconnue = CleSecrete::depuis_entropie([0x66; 32]);
    let mut intruse = ams_quic_client::Client::new(
        asl_loop_tokio::confiance::configuration_cliente_de(&racine_tls)
            .expect("une identité attendue"),
        vers_nitrogen,
    )
    .await;
    poignee(&mut intruse).await;
    assert_eq!(
        prouver(
            &mut intruse,
            identifiant_de_racine(&inconnue.publique()),
            &inconnue,
            0
        )
        .await,
        "401",
        "une seule clé, aucune liste"
    );

    // ── ET DANS L'AUTRE SENS : `nitrogen` TIRE CHEZ `argon` ────────────────
    //
    // Le même code des deux côtés (`replication.md` §2.1) : `argon` reconnaît
    // `nitrogen` par la clé qu'il tient de lui, et prouve la sienne en retour.
    let mut autre_sens = ams_quic_client::Client::new(
        asl_loop_tokio::confiance::configuration_cliente_de(&racine_tls)
            .expect("une identité attendue"),
        vers_argon,
    )
    .await;
    poignee(&mut autre_sens).await;
    assert_eq!(
        prouver(
            &mut autre_sens,
            identifiant_de_racine(&publique_nitrogen),
            &secrete_nitrogen,
            0
        )
        .await,
        "204"
    );
    preuve_de_la_racine(&mut autre_sens, 8, &publique_argon).await;
    // Un entrepôt vide : un instantané qui ne porte que sa fin, à zéro.
    ams_quic_client::envoyer_une_requete(
        &mut autre_sens,
        12,
        17,
        b"/v1/pair/instantane",
        None,
        b"",
    )
    .await;
    let cadres = lire_les_cadres(&mut autre_sens, 12, 1, true).await;
    assert_eq!(cadres.len(), 1, "{cadres:?}");
    assert!(matches!(cadres[0], Cadre::Fin { coupe } if coupe.compteur == 0));

    eteindre(&mut nitrogen);
    eteindre(&mut argon);
    for fichier in [
        &base_nitrogen,
        &base_argon,
        &cle_nitrogen,
        &pub_nitrogen,
        &cle_argon,
        &pub_argon,
    ] {
        let _ = std::fs::remove_file(fichier);
    }
}

#[test]
fn sans_identite_il_refuse_de_demarrer_et_dit_comment_en_frapper_une() {
    // **FIN DE LA TRANSITION** (0.34.0, décision 58) : l'annuaire ne présente
    // que son certificat d'identité ; sans clé, il n'aurait rien à montrer.
    let sortie = Command::new(env!("CARGO_BIN_EXE_asl-server"))
        .args(["--store", "/tmp/x", "--attestation", "optional"])
        .output()
        .expect("le binaire se lance");
    assert!(!sortie.status.success(), "il aurait dû refuser");
    let dit = String::from_utf8_lossy(&sortie.stderr);
    assert!(
        dit.contains("--identity-key") && dit.contains("--new-identity-key"),
        "il doit nommer ce qui manque, et comment le frapper : {dit}"
    );
}

#[test]
fn la_forme_d_hier_est_refusee_et_dit_quoi_faire() {
    // **UNE UNITÉ D'HIER NE DÉMARRE PAS EN CROYANT ENCORE À UNE AUTORITÉ** :
    // `--certificate`, `--key`, `--peer-ca`, `--federation-ca` et `--ca` sont
    // refusés, avec ce qu'il faut faire à la place.
    for (drapeau, conseil) in [
        ("--certificate", "--identity-key"),
        ("--key", "--identity-key"),
        ("--peer-ca", "--peer-key"),
        ("--federation-ca", "<n-…>"),
    ] {
        let sortie = Command::new(env!("CARGO_BIN_EXE_asl-server"))
            .args([
                "--store",
                "/tmp/x",
                "--identity-key",
                "/tmp/y",
                "--attestation",
                "optional",
                drapeau,
                "/tmp/z",
            ])
            .output()
            .expect("le binaire se lance");
        assert!(!sortie.status.success(), "{drapeau} aurait dû être refusé");
        let dit = String::from_utf8_lossy(&sortie.stderr);
        assert!(
            dit.contains(drapeau) && dit.contains("0.34.0") && dit.contains(conseil),
            "{drapeau} : {dit}"
        );
    }
    // Et un geste d'exploitant ne lit pas un `--ca` en silence.
    let sortie = Command::new(env!("CARGO_BIN_EXE_asl-server"))
        .args([
            "--invite",
            "--directory",
            "127.0.0.1:1",
            "--ca",
            "/tmp/racine.crt",
            "--operator-secret",
            "/tmp/k",
        ])
        .output()
        .expect("le binaire se lance");
    assert!(!sortie.status.success(), "--ca aurait dû être refusé");
    let dit = String::from_utf8_lossy(&sortie.stderr);
    assert!(
        dit.contains("--ca") && dit.contains("--directory <locateur>=<n-…>"),
        "{dit}"
    );
}

// ── La réplication, de bout en bout : le TIREUR réel (`replication.md` §3) ───

/// Un client qui parle à cet annuaire, la poignée de main faite.
async fn client_vers(
    vers: SocketAddr,
    racine_tls: &asl_loop_tokio::Confiance,
) -> ams_quic_client::Client {
    let mut client = ams_quic_client::Client::new(
        asl_loop_tokio::confiance::configuration_cliente_de(racine_tls)
            .expect("une identité attendue"),
        vers,
    )
    .await;
    poignee(&mut client).await;
    client
}

/// Prouve la clé d'un appareil (P-256) sur cette connexion, sur ce flux.
async fn prouver_appareil(
    client: &mut ams_quic_client::Client,
    appareil: Identifiant,
    secrete: &asl_cle::CleSecreteAppareil,
    flux: u64,
) {
    let defi = un_defi(client, flux).await;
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
    assert_eq!(statut(client, suivant), "204", "l'appareil s'authentifie");
}

/// Lit `GET /v1/alias/{alias}` chez cet annuaire, et rend son corps si `200`.
async fn alias_chez(
    vers: SocketAddr,
    racine_tls: &asl_loop_tokio::Confiance,
    alias: &str,
) -> Option<String> {
    let mut client = client_vers(vers, racine_tls).await;
    ams_quic_client::envoyer_une_requete(
        &mut client,
        0,
        17,
        format!("/v1/alias/{alias}").as_bytes(),
        None,
        b"",
    )
    .await;
    let corps = ams_quic_client::attendre_la_reponse(&mut client, 0).await;
    (statut(&client, 0) == "200").then(|| String::from_utf8_lossy(&corps).into_owned())
}

/// Lit `GET /v1/replication` chez cet annuaire, depuis cette machine enrôlée,
/// et rend son corps.
async fn replication_chez(
    vers: SocketAddr,
    racine_tls: &asl_loop_tokio::Confiance,
    machine: Identifiant,
    secrete: &CleSecrete,
) -> String {
    let mut client = client_vers(vers, racine_tls).await;
    assert_eq!(prouver(&mut client, machine, secrete, 0).await, "204");
    ams_quic_client::envoyer_une_requete(&mut client, 8, 17, b"/v1/replication", None, b"").await;
    let corps = ams_quic_client::attendre_la_reponse(&mut client, 8).await;
    assert_eq!(
        statut(&client, 8),
        "200",
        "{}",
        String::from_utf8_lossy(&corps)
    );
    String::from_utf8_lossy(&corps).into_owned()
}

/// La valeur d'un champ JSON — texte ou nombre — dans ce corps, sans
/// guillemets.
fn champ_json(corps: &str, nom: &str) -> Option<String> {
    let marque = format!("\"{nom}\":");
    let debut = corps.find(&marque)?.saturating_add(marque.len());
    let reste = corps.get(debut..)?;
    let reste = reste.strip_prefix('"').unwrap_or(reste);
    let fin = reste.find(['"', ',', '}'])?;
    reste.get(..fin).map(str::to_owned)
}

/// Un dossier où `fsync` ne coûte rien, s'il y en a un : garnir des milliers
/// d'enregistrements — une transaction chacun — prend une minute sur un disque,
/// et une seconde en mémoire. Le binaire, lui, ne voit qu'un chemin.
fn dossier_rapide() -> PathBuf {
    let shm = PathBuf::from("/dev/shm");
    if shm.is_dir() {
        shm
    } else {
        std::env::temp_dir()
    }
}

/// Réessaie cette vérification asynchrone jusqu'à ce qu'elle tienne, ou échoue.
///
/// **LA RÉPLICATION EST À MOINS D'UNE SECONDE VOIE OUVERTE**, mais le tireur se
/// connecte en arrière-plan et recule à chaque échec : on lui laisse le temps
/// de s'établir plutôt que de fixer un délai unique.
macro_rules! attendre {
    ($etiquette:expr, $corps:block) => {{
        let depart = std::time::Instant::now();
        loop {
            if $corps {
                break;
            }
            assert!(
                depart.elapsed() < std::time::Duration::from_secs(30),
                "{} n'est pas advenu à temps",
                $etiquette
            );
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    }};
}

#[tokio::test]
async fn la_replication_de_bout_en_bout() {
    // **DEUX BINAIRES, CHACUN `--peer` DE L'AUTRE, ET LE TIREUR QUI TOURNE.**
    // `nitrogen` est garni avant le lancement ; `argon` part vide et s'amorce
    // de lui. On éprouve la chaîne entière : connexion sortante, deux preuves,
    // rattrapage, application, flux vivant, et l'effet d'une révocation.
    let (cle_nitrogen, pub_nitrogen, _sn, publique_nitrogen) = identite("e2e-nitrogen");
    let (cle_argon, pub_argon, _sa, publique_argon) = identite("e2e-argon");
    // **UN CLIENT CROIT CHACUNE PAR SA CLÉ** (décision 58) : l'une ou l'autre,
    // comme un locateur partagé.
    let racine_tls = asl_loop_tokio::Confiance::par_identite(&[publique_nitrogen, publique_argon]);
    let n_nitrogen = identifiant_de_racine(&publique_nitrogen);
    let n_argon = identifiant_de_racine(&publique_argon);

    let base_nitrogen =
        std::env::temp_dir().join(format!("asl-bin-{}-e2e-nitrogen.redb", std::process::id()));
    let base_argon =
        std::env::temp_dir().join(format!("asl-bin-{}-e2e-argon.redb", std::process::id()));
    let _ = std::fs::remove_file(&base_nitrogen);
    let _ = std::fs::remove_file(&base_argon);

    let thierry = Identifiant::depuis_entropie(Genre::Utilisateur, [0x11; 16]);
    let iphone = Identifiant::depuis_entropie(Genre::Appareil, [0x22; 16]);
    let grenier = Identifiant::depuis_entropie(Genre::Machine, [0x33; 16]);
    let secrete_iphone =
        asl_cle::CleSecreteAppareil::depuis_entropie([0x44; 32]).expect("un scalaire valide");
    let secrete_grenier = CleSecrete::depuis_entropie([0x55; 32]);
    {
        let entrepot = Entrepot::ouvrir(&base_nitrogen, identifiant_de_racine(&publique_nitrogen))
            .expect("un entrepôt");
        entrepot
            .creer_compte(
                thierry,
                Provenance::Ici,
                Some(AliasRange::nouveau("thierry").unwrap()),
            )
            .expect("compte");
        entrepot
            .creer_appareil(
                iphone,
                Provenance::Ici,
                thierry,
                secrete_iphone.publique().octets(),
                asl_registre::Attestation::Aucune,
            )
            .expect("appareil");
        entrepot
            .creer_machine(
                grenier,
                Provenance::Ici,
                thierry,
                asl_registre::NomRange::nouveau("grenier").unwrap(),
                asl_registre::Capacites {
                    annonce: true,
                    lecture: true,
                },
            )
            .expect("machine");
        let code = asl_cle::CodeEnrolement::analyser("4K9M2P7R1T")
            .unwrap()
            .empreinte();
        entrepot
            .emettre_enrolement(&code, Provenance::Ici, grenier, u64::MAX)
            .expect("code");
        let enrolement = entrepot.consommer_enrolement(&code).unwrap().unwrap();
        entrepot
            .lier_cle(
                grenier,
                secrete_grenier.publique().octets(),
                code,
                enrolement.estampille,
            )
            .expect("clé");
    }
    // **NITROGEN D'ABORD**, pour connaître son port — c'est chez lui qu'argon
    // tire. Nitrogen part avec une adresse de pair provisoire (son propre
    // tireur vers argon n'importe pas ici : toutes les écritures de l'essai se
    // font chez lui, et c'est argon qui les tire) ; ce qui compte est que sa
    // `--peer-key` soit celle d'argon, pour vérifier argon quand il se présente.
    let (mut nitrogen, ou_nitrogen) = lancer_avec(
        &cle_nitrogen,
        &base_nitrogen,
        &[
            "--peer-key",
            pub_argon.to_str().unwrap(),
            "--peer",
            "127.0.0.1:6630",
        ],
    );
    let vers_nitrogen = SocketAddr::from(([127, 0, 0, 1], ou_nitrogen.port()));
    let (mut argon, ou_argon) = lancer_avec(
        &cle_argon,
        &base_argon,
        &[
            "--peer-key",
            pub_nitrogen.to_str().unwrap(),
            "--peer",
            &vers_nitrogen.to_string(),
        ],
    );
    let vers_argon = SocketAddr::from(([127, 0, 0, 1], ou_argon.port()));

    // ── 1. UN COMPTE CRÉÉ CHEZ NITROGEN EST LU CHEZ ARGON ───────────────────
    attendre!("le compte de nitrogen chez argon", {
        alias_chez(vers_argon, &racine_tls, "thierry")
            .await
            .is_some_and(|corps| corps.contains(thierry.texte().as_str()))
    });

    // ── 2. LA CLÉ DE GRENIER, ENRÔLÉE CHEZ NITROGEN, EST ACCEPTÉE CHEZ ARGON ─
    attendre!("la clé de machine acceptée chez argon", {
        let mut client = client_vers(vers_argon, &racine_tls).await;
        prouver(&mut client, grenier, &secrete_grenier, 0).await == "204"
    });

    // ── 2 bis. `GET /v1/replication`, DEPUIS LA MACHINE ENRÔLÉE ─────────────
    //
    // Chez argon, la voie vers nitrogen est ouverte, et ce qu'il a appliqué
    // rejoint son compteur — il a tout tiré. Chez nitrogen, la voie vers son
    // pair (un port mort) est coupée, et rien n'a été appliqué de lui.
    attendre!("l'état de la voie chez argon", {
        let corps = replication_chez(vers_argon, &racine_tls, grenier, &secrete_grenier).await;
        champ_json(&corps, "voie").as_deref() == Some("ouverte")
            && champ_json(&corps, "pair") == Some(n_nitrogen.texte().as_str().to_owned())
            && champ_json(&corps, "applique") == champ_json(&corps, "compteur")
            && champ_json(&corps, "applique").as_deref() == Some("5")
    });
    {
        let corps = replication_chez(vers_nitrogen, &racine_tls, grenier, &secrete_grenier).await;
        assert_eq!(
            champ_json(&corps, "voie").as_deref(),
            Some("coupée"),
            "{corps}"
        );
        assert_eq!(
            champ_json(&corps, "pair"),
            Some(n_argon.texte().as_str().to_owned())
        );
        assert_eq!(champ_json(&corps, "compteur").as_deref(), Some("5"));
        assert_eq!(champ_json(&corps, "applique").as_deref(), Some("0"));
        // **CE QUE `ecrit` REND CONCLUANT** (`replication.md` §8) : nitrogen a
        // tout écrit lui-même — cinq opérations, aucune reçue —, et le curseur
        // qu'argon tient pour lui vaut exactement cela. C'est la comparaison
        // qui manquait : sans `ecrit`, un lecteur voyait `applique: 5` chez
        // argon et `compteur: 5` chez nitrogen, et ne pouvait pas savoir si les
        // cinq étaient des écritures de nitrogen ou des réceptions.
        assert_eq!(champ_json(&corps, "ecrit").as_deref(), Some("5"), "{corps}");
    }

    // ── 2 ter. LA CONCLUSION : `applique` DE L'UN ÉGALE `ecrit` DE L'AUTRE ───
    //
    // Et l'inverse distingue `ecrit` de l'horloge : argon n'a RIEN écrit de
    // lui-même, son compteur ne dit que ce qu'il a reçu. C'est le cas qui a
    // démenti §8 sur le banc le 2026-09-19, et qui se lit maintenant.
    {
        let chez_argon = replication_chez(vers_argon, &racine_tls, grenier, &secrete_grenier).await;
        let chez_nitrogen =
            replication_chez(vers_nitrogen, &racine_tls, grenier, &secrete_grenier).await;
        assert_eq!(
            champ_json(&chez_argon, "applique"),
            champ_json(&chez_nitrogen, "ecrit"),
            "tout ce que nitrogen a écrit est chez argon\nargon : {chez_argon}\nnitrogen : {chez_nitrogen}"
        );
        assert_eq!(
            champ_json(&chez_argon, "ecrit").as_deref(),
            Some("0"),
            "argon n'a fait que recevoir, si haut que soit son compteur : {chez_argon}"
        );
        assert_eq!(champ_json(&chez_argon, "compteur").as_deref(), Some("5"));
    }

    // ── 3. UN FLUX VIVANT : UN ALIAS POSÉ CHEZ NITROGEN ARRIVE CHEZ ARGON ────
    {
        let mut telephone = client_vers(vers_nitrogen, &racine_tls).await;
        prouver_appareil(&mut telephone, iphone, &secrete_iphone, 0).await;
        ams_quic_client::envoyer_une_requete(
            &mut telephone,
            8,
            21, // PUT
            b"/v1/alias",
            None,
            br#"{"alias":"grenier-hote"}"#,
        )
        .await;
        let _ = ams_quic_client::attendre_la_reponse(&mut telephone, 8).await;
        assert_eq!(
            statut(&telephone, 8),
            "204",
            "l'alias est posé chez nitrogen"
        );
    }
    attendre!("l'alias vivant chez argon", {
        alias_chez(vers_argon, &racine_tls, "grenier-hote")
            .await
            .is_some_and(|corps| corps.contains(thierry.texte().as_str()))
    });
    // Et `applique` rejoint `compteur` après l'écriture : six chez nitrogen,
    // six appliqués chez argon.
    attendre!("`applique` rejoint `compteur` chez argon", {
        let corps = replication_chez(vers_argon, &racine_tls, grenier, &secrete_grenier).await;
        champ_json(&corps, "applique").as_deref() == Some("6")
            && champ_json(&corps, "compteur").as_deref() == Some("6")
    });

    // ── 4. UNE RÉVOCATION CHEZ NITROGEN FERME LA MACHINE TENUE CHEZ ARGON ────
    //
    // Une machine tient une connexion chez argon (clé prouvée). On révoque sa
    // clé chez nitrogen ; la révocation se réplique, argon l'applique, et
    // l'effet vivant ferme la connexion ici (§3.3) — la clé n'ouvre plus rien.
    let mut tenue = client_vers(vers_argon, &racine_tls).await;
    assert_eq!(
        prouver(&mut tenue, grenier, &secrete_grenier, 0).await,
        "204",
        "la machine tient une connexion chez argon"
    );
    {
        let mut telephone = client_vers(vers_nitrogen, &racine_tls).await;
        prouver_appareil(&mut telephone, iphone, &secrete_iphone, 0).await;
        let cible = format!("/v1/machines/{}/cle", grenier.texte());
        ams_quic_client::envoyer_une_requete(
            &mut telephone,
            8,
            16, /* DELETE */
            cible.as_bytes(),
            None,
            b"",
        )
        .await;
        let _ = ams_quic_client::attendre_la_reponse(&mut telephone, 8).await;
        assert_eq!(
            statut(&telephone, 8),
            "204",
            "la clé est révoquée chez nitrogen"
        );
    }
    // La révocation appliquée chez argon : une NOUVELLE preuve de grenier y est
    // désormais refusée.
    attendre!("la clé révoquée refusée chez argon", {
        let mut client = client_vers(vers_argon, &racine_tls).await;
        prouver(&mut client, grenier, &secrete_grenier, 8).await == "401"
    });
    // Et la connexion qu'elle TENAIT chez argon tombe : le transport se ferme.
    attendre!("la connexion tenue tombe chez argon", {
        tenue.parler().await;
        !tenue.ecouter().await
    });

    eteindre(&mut nitrogen);
    eteindre(&mut argon);
    for fichier in [
        &base_nitrogen,
        &base_argon,
        &cle_nitrogen,
        &pub_nitrogen,
        &cle_argon,
        &pub_argon,
    ] {
        let _ = std::fs::remove_file(fichier);
    }
}

// ── Au-delà de la fenêtre d'un flux : les parts (`protocole.md` §3 bis) ──────

/// Garnit cet entrepôt de `combien` comptes, chacun avec un alias `compteN`,
/// et rend ce que son instantané pèse.
fn garnir(base: &Entrepot, combien: u32) -> usize {
    for rang in 0..combien {
        let mut entropie = [0_u8; 16];
        entropie[..4].copy_from_slice(&rang.to_be_bytes());
        base.creer_compte(
            Identifiant::depuis_entropie(Genre::Utilisateur, entropie),
            Provenance::Ici,
            Some(AliasRange::nouveau(&format!("compte{rang}")).expect("un alias")),
        )
        .expect("le compte s'écrit");
    }
    base.instantane()
        .expect("lisible")
        .iter()
        .map(Vec::len)
        .sum()
}

#[tokio::test]
async fn un_entrepot_de_plusieurs_milliers_d_enregistrements_s_amorce() {
    // **L'AMORÇAGE, AU-DELÀ DE SOIXANTE-QUATRE KIBIOCTETS, AVEC LE VRAI
    // TIREUR** : trois mille comptes chez nitrogen, argon part vide et les tire
    // tous — par parts, appliqués par lots —, puis `GET /v1/replication` chez
    // argon dit que tout est appliqué.
    let (cle_nitrogen, pub_nitrogen, _sn, publique_nitrogen) = identite("grand-nitrogen");
    let (cle_argon, pub_argon, _sa, publique_argon) = identite("grand-argon");
    // **UN CLIENT CROIT CHACUNE PAR SA CLÉ** (décision 58) : l'une ou l'autre,
    // comme un locateur partagé.
    let racine_tls = asl_loop_tokio::Confiance::par_identite(&[publique_nitrogen, publique_argon]);
    let base_nitrogen = dossier_rapide().join(format!(
        "asl-bin-{}-grand-nitrogen.redb",
        std::process::id()
    ));
    let base_argon =
        dossier_rapide().join(format!("asl-bin-{}-grand-argon.redb", std::process::id()));
    let _ = std::fs::remove_file(&base_nitrogen);
    let _ = std::fs::remove_file(&base_argon);
    const COMBIEN: u32 = 3_000;
    let grenier = Identifiant::depuis_entropie(Genre::Machine, [0x33; 16]);
    let secrete_grenier = CleSecrete::depuis_entropie([0x55; 32]);
    let (octets, compteur) = {
        let entrepot = Entrepot::ouvrir(&base_nitrogen, identifiant_de_racine(&publique_nitrogen))
            .expect("un entrepôt");
        garnir(&entrepot, COMBIEN);
        // Et une machine enrôlée, pour lire `/v1/replication` chez argon.
        let thierry = Identifiant::depuis_entropie(Genre::Utilisateur, [0x11; 16]);
        entrepot
            .creer_compte(thierry, Provenance::Ici, None)
            .expect("compte");
        entrepot
            .creer_machine(
                grenier,
                Provenance::Ici,
                thierry,
                asl_registre::NomRange::nouveau("grenier").unwrap(),
                asl_registre::Capacites {
                    annonce: false,
                    lecture: false,
                },
            )
            .expect("machine");
        let code = asl_cle::CodeEnrolement::analyser("4K9M2P7R1T")
            .unwrap()
            .empreinte();
        entrepot
            .emettre_enrolement(&code, Provenance::Ici, grenier, u64::MAX)
            .expect("code");
        let enrolement = entrepot.consommer_enrolement(&code).unwrap().unwrap();
        entrepot
            .lier_cle(
                grenier,
                secrete_grenier.publique().octets(),
                code,
                enrolement.estampille,
            )
            .expect("clé");
        let octets: usize = entrepot
            .instantane()
            .expect("lisible")
            .iter()
            .map(Vec::len)
            .sum();
        (octets, entrepot.compteur().expect("lisible"))
    };
    assert!(octets > 64 * 1024, "{octets} octets");
    let (mut nitrogen, ou_nitrogen) = lancer_avec(
        &cle_nitrogen,
        &base_nitrogen,
        &[
            "--peer-key",
            pub_argon.to_str().unwrap(),
            "--peer",
            "127.0.0.1:6630",
        ],
    );
    let vers_nitrogen = SocketAddr::from(([127, 0, 0, 1], ou_nitrogen.port()));
    let (mut argon, ou_argon) = lancer_avec(
        &cle_argon,
        &base_argon,
        &[
            "--peer-key",
            pub_nitrogen.to_str().unwrap(),
            "--peer",
            &vers_nitrogen.to_string(),
        ],
    );
    let vers_argon = SocketAddr::from(([127, 0, 0, 1], ou_argon.port()));

    // Le dernier compte garni est chez argon, et le premier aussi.
    let dernier = format!("compte{}", COMBIEN - 1);
    attendre!("le dernier compte chez argon", {
        alias_chez(vers_argon, &racine_tls, &dernier)
            .await
            .is_some()
    });
    assert!(
        alias_chez(vers_argon, &racine_tls, "compte0")
            .await
            .is_some()
    );
    // Et l'état le dit : voie ouverte vers nitrogen, tout appliqué jusqu'au
    // compteur de nitrogen, que le compteur d'argon a rejoint.
    attendre!("tout appliqué chez argon", {
        let corps = replication_chez(vers_argon, &racine_tls, grenier, &secrete_grenier).await;
        champ_json(&corps, "voie").as_deref() == Some("ouverte")
            && champ_json(&corps, "pair")
                == Some(
                    identifiant_de_racine(&publique_nitrogen)
                        .texte()
                        .as_str()
                        .to_owned(),
                )
            && champ_json(&corps, "applique") == Some(compteur.to_string())
            && champ_json(&corps, "compteur") == Some(compteur.to_string())
    });

    eteindre(&mut nitrogen);
    eteindre(&mut argon);
    for fichier in [
        &base_nitrogen,
        &base_argon,
        &cle_nitrogen,
        &pub_nitrogen,
        &cle_argon,
        &pub_argon,
    ] {
        let _ = std::fs::remove_file(fichier);
    }
}

// ── `--forget` : effacer un compte hors ligne (`modele.md` §2.1) ─────────────

/// Le statut d'un `GET` sans corps sur cette cible, depuis une connexion neuve.
async fn statut_chez(
    vers: SocketAddr,
    racine_tls: &asl_loop_tokio::Confiance,
    cible: &str,
) -> String {
    let mut client = client_vers(vers, racine_tls).await;
    ams_quic_client::envoyer_une_requete(&mut client, 0, 17, cible.as_bytes(), None, b"").await;
    let _ = ams_quic_client::attendre_la_reponse(&mut client, 0).await;
    statut(&client, 0)
}

/// Lance `asl-server --forget` sur ce compte et cet entrepôt, et rend le code
/// de retour et la sortie d'erreur.
fn oublier(compte: &str, base: &Path, en_plus: &[&str]) -> (bool, String) {
    let sortie = Command::new(env!("CARGO_BIN_EXE_asl-server"))
        .arg("--forget")
        .arg(compte)
        .arg("--store")
        .arg(base)
        .args(en_plus)
        .output()
        .expect("le binaire se lance");
    (
        sortie.status.success(),
        String::from_utf8_lossy(&sortie.stderr).into_owned(),
    )
}

#[tokio::test]
async fn forget_efface_un_compte_hors_ligne_et_refuse_si_le_daemon_tient_l_entrepot() {
    let base = std::env::temp_dir().join(format!("asl-bin-{}-forget.redb", std::process::id()));
    let _ = std::fs::remove_file(&base);
    let (cle_identite, pub_identite, _, publique) = identite("forget");
    let racine_tls = asl_loop_tokio::Confiance::par_identite(&[publique]);
    let n = identifiant_de_racine(&publique);

    // Un compte qui a tout : un alias, un appareil, une machine enrôlée — et un
    // voisin qui doit rester.
    let orphelin = Identifiant::depuis_entropie(Genre::Utilisateur, [0x24; 16]);
    let voisin = Identifiant::depuis_entropie(Genre::Utilisateur, [0x25; 16]);
    let appareil = Identifiant::depuis_entropie(Genre::Appareil, [0x24; 16]);
    let machine = Identifiant::depuis_entropie(Genre::Machine, [0x24; 16]);
    let secrete_machine = CleSecrete::depuis_entropie([0x24; 32]);
    let compteur_avant;
    {
        let entrepot = Entrepot::ouvrir(&base, n).expect("un entrepôt");
        entrepot
            .creer_compte(
                orphelin,
                Provenance::Ici,
                Some(AliasRange::nouveau("perdu").unwrap()),
            )
            .expect("compte");
        entrepot
            .creer_compte(
                voisin,
                Provenance::Ici,
                Some(AliasRange::nouveau("voisin").unwrap()),
            )
            .expect("compte");
        entrepot
            .creer_appareil(
                appareil,
                Provenance::Ici,
                orphelin,
                [0x24; 33],
                asl_registre::Attestation::Aucune,
            )
            .expect("appareil");
        entrepot
            .creer_machine(
                machine,
                Provenance::Ici,
                orphelin,
                asl_registre::NomRange::nouveau("perdue").unwrap(),
                asl_registre::Capacites {
                    annonce: true,
                    lecture: true,
                },
            )
            .expect("machine");
        entrepot
            .lier_cle(
                machine,
                secrete_machine.publique().octets(),
                [0; 32],
                asl_registre::Estampille {
                    compteur: 0,
                    racine: n,
                },
            )
            .expect("clé");
        compteur_avant = entrepot.compteur().expect("lisible");
    }
    let texte = orphelin.texte().as_str().to_owned();
    let identite_arg = cle_identite.to_str().unwrap().to_owned();

    // ── LE DAEMON TIENT L'ENTREPÔT : REFUS, ET IL LE DIT ────────────────────
    let (mut serveur, ou) = lancer(&cle_identite, &base);
    let (ok, dit) = oublier(&texte, &base, &["--identity-key", &identite_arg]);
    assert!(!ok, "il aurait dû refuser : {dit}");
    assert!(
        dit.contains("tenu par un autre processus"),
        "il doit dire pourquoi : {dit}"
    );
    let vers = SocketAddr::from(([127, 0, 0, 1], ou.port()));
    assert_eq!(
        statut_chez(vers, &racine_tls, &format!("/v1/utilisateurs/{texte}")).await,
        "200",
        "rien n'a été écrit"
    );
    eteindre(&mut serveur);

    // ── ENTREPÔT ARRÊTÉ : LE COMPTE EST EFFACÉ, ET C'EST DIT ────────────────
    let (ok, dit) = oublier(&texte, &base, &["--identity-key", &identite_arg]);
    assert!(ok, "le geste passe : {dit}");
    assert!(
        dit.contains(&format!("compte {texte} effacé, cause exploitant")),
        "la ligne du journal, avec l'identifiant et la cause : {dit}"
    );
    assert!(
        dit.contains("1 appareil(s), 1 machine(s)") && dit.contains("alias libéré"),
        "et ce qui est parti, en nombres : {dit}"
    );
    {
        let entrepot = Entrepot::ouvrir(&base, n).expect("un entrepôt");
        let marque = entrepot
            .compte(orphelin)
            .expect("lisible")
            .expect("la marque reste");
        assert_eq!(
            marque.efface.map(|quoi| quoi.cause),
            Some(Cause::Exploitant)
        );
        assert_eq!(
            marque.estampille.racine, n,
            "estampillé sous l'identité donnée"
        );
        assert!(entrepot.compte_vivant(orphelin).expect("lisible").is_none());
        assert!(entrepot.compte_vivant(voisin).expect("lisible").is_some());
        assert!(entrepot.appareil(appareil).expect("lisible").is_none());
        assert!(entrepot.machine(machine).expect("lisible").is_none());
        // **L'OPÉRATION EST AU JOURNAL**, pour l'autre racine.
        match entrepot.operations_apres(compteur_avant).expect("lisible") {
            Rattrapage::Operations(cadres) => {
                assert_eq!(cadres.len(), 1);
                let (_, operation, _) = Operation::lire(&cadres[0]).expect("un cadre");
                assert!(
                    matches!(
                        operation,
                        Operation::CompteEfface { compte, cause: Cause::Exploitant, .. } if compte == orphelin
                    ),
                    "{operation:?}"
                );
            }
            autre => panic!("le journal doit porter l'effacement : {autre:?}"),
        }
    }

    // ── DÉJÀ EFFACÉ : DIT TEL, RIEN D'ÉCRIT ; INCONNU : REFUSÉ ──────────────
    let (ok, dit) = oublier(&texte, &base, &[]);
    assert!(ok, "{dit}");
    assert!(dit.contains("déjà effacé"), "{dit}");
    let inconnu = Identifiant::depuis_entropie(Genre::Utilisateur, [0x99; 16]);
    let (ok, dit) = oublier(inconnu.texte().as_str(), &base, &[]);
    assert!(!ok, "un inconnu est refusé : {dit}");
    assert!(dit.contains("inconnu"), "{dit}");
    // Et un identifiant qui n'est pas un compte est refusé avant d'ouvrir quoi
    // que ce soit.
    let (ok, dit) = oublier(machine.texte().as_str(), &base, &[]);
    assert!(!ok, "{dit}");
    assert!(
        dit.contains("--forget attend l'identifiant d'un compte"),
        "{dit}"
    );

    // ── AU REDÉMARRAGE, LE COMPTE EST UN INCONNU ET SA MACHINE NE PASSE PLUS ─
    let (mut serveur, ou) = lancer(&cle_identite, &base);
    let vers = SocketAddr::from(([127, 0, 0, 1], ou.port()));
    assert_eq!(
        statut_chez(vers, &racine_tls, &format!("/v1/utilisateurs/{texte}")).await,
        "404"
    );
    assert_eq!(
        statut_chez(vers, &racine_tls, "/v1/alias/perdu").await,
        "404"
    );
    assert_eq!(
        statut_chez(vers, &racine_tls, "/v1/alias/voisin").await,
        "200"
    );
    let mut client = client_vers(vers, &racine_tls).await;
    assert_eq!(
        prouver(&mut client, machine, &secrete_machine, 0).await,
        "401"
    );
    eteindre(&mut serveur);
    for fichier in [&base, &cle_identite, &pub_identite] {
        let _ = std::fs::remove_file(fichier);
    }
}

// ── L'effacement, de bout en bout, à deux racines (`replication.md` §3.3) ───

#[tokio::test]
async fn l_effacement_d_un_compte_se_replique_de_bout_en_bout() {
    // **DEUX BINAIRES, ET LE TIREUR QUI TOURNE.** Un compte créé chez nitrogen
    // avec une machine enrôlée, effacé chez nitrogen par son appareil ; chez
    // argon, la machine ne peut plus se connecter — celle qui tenait une
    // connexion est fermée —, l'alias est libre, et le compte est un inconnu.
    let (cle_nitrogen, pub_nitrogen, _sn, publique_nitrogen) = identite("efface-nitrogen");
    let (cle_argon, pub_argon, _sa, publique_argon) = identite("efface-argon");
    // **UN CLIENT CROIT CHACUNE PAR SA CLÉ** (décision 58) : l'une ou l'autre,
    // comme un locateur partagé.
    let racine_tls = asl_loop_tokio::Confiance::par_identite(&[publique_nitrogen, publique_argon]);

    let base_nitrogen = std::env::temp_dir().join(format!(
        "asl-bin-{}-efface-nitrogen.redb",
        std::process::id()
    ));
    let base_argon =
        std::env::temp_dir().join(format!("asl-bin-{}-efface-argon.redb", std::process::id()));
    let _ = std::fs::remove_file(&base_nitrogen);
    let _ = std::fs::remove_file(&base_argon);

    let thierry = Identifiant::depuis_entropie(Genre::Utilisateur, [0x61; 16]);
    let iphone = Identifiant::depuis_entropie(Genre::Appareil, [0x62; 16]);
    let grenier = Identifiant::depuis_entropie(Genre::Machine, [0x63; 16]);
    let secrete_iphone =
        asl_cle::CleSecreteAppareil::depuis_entropie([0x64; 32]).expect("un scalaire valide");
    let secrete_grenier = CleSecrete::depuis_entropie([0x65; 32]);
    {
        let entrepot = Entrepot::ouvrir(&base_nitrogen, identifiant_de_racine(&publique_nitrogen))
            .expect("un entrepôt");
        entrepot
            .creer_compte(
                thierry,
                Provenance::Ici,
                Some(AliasRange::nouveau("qui-part").unwrap()),
            )
            .expect("compte");
        entrepot
            .creer_appareil(
                iphone,
                Provenance::Ici,
                thierry,
                secrete_iphone.publique().octets(),
                asl_registre::Attestation::Aucune,
            )
            .expect("appareil");
        entrepot
            .creer_machine(
                grenier,
                Provenance::Ici,
                thierry,
                asl_registre::NomRange::nouveau("grenier").unwrap(),
                asl_registre::Capacites {
                    annonce: true,
                    lecture: true,
                },
            )
            .expect("machine");
        let code = asl_cle::CodeEnrolement::analyser("4K9M2P7R1T")
            .unwrap()
            .empreinte();
        entrepot
            .emettre_enrolement(&code, Provenance::Ici, grenier, u64::MAX)
            .expect("code");
        let enrolement = entrepot.consommer_enrolement(&code).unwrap().unwrap();
        entrepot
            .lier_cle(
                grenier,
                secrete_grenier.publique().octets(),
                code,
                enrolement.estampille,
            )
            .expect("clé");
    }
    let (mut nitrogen, ou_nitrogen) = lancer_avec(
        &cle_nitrogen,
        &base_nitrogen,
        &[
            "--peer-key",
            pub_argon.to_str().unwrap(),
            "--peer",
            "127.0.0.1:6630",
        ],
    );
    let vers_nitrogen = SocketAddr::from(([127, 0, 0, 1], ou_nitrogen.port()));
    let (mut argon, ou_argon) = lancer_avec(
        &cle_argon,
        &base_argon,
        &[
            "--peer-key",
            pub_nitrogen.to_str().unwrap(),
            "--peer",
            &vers_nitrogen.to_string(),
        ],
    );
    let vers_argon = SocketAddr::from(([127, 0, 0, 1], ou_argon.port()));

    // ── 1. LE COMPTE ET SA MACHINE SONT CHEZ ARGON ──────────────────────────
    attendre!("le compte de nitrogen chez argon", {
        alias_chez(vers_argon, &racine_tls, "qui-part")
            .await
            .is_some_and(|corps| corps.contains(thierry.texte().as_str()))
    });
    attendre!("la clé de machine acceptée chez argon", {
        let mut client = client_vers(vers_argon, &racine_tls).await;
        prouver(&mut client, grenier, &secrete_grenier, 0).await == "204"
    });
    // Une machine tient une connexion chez argon : c'est elle qui devra tomber.
    let mut tenue = client_vers(vers_argon, &racine_tls).await;
    assert_eq!(
        prouver(&mut tenue, grenier, &secrete_grenier, 0).await,
        "204",
        "la machine tient une connexion chez argon"
    );

    // ── 2. LE TITULAIRE EFFACE SON COMPTE CHEZ NITROGEN ─────────────────────
    {
        let mut telephone = client_vers(vers_nitrogen, &racine_tls).await;
        prouver_appareil(&mut telephone, iphone, &secrete_iphone, 0).await;
        ams_quic_client::envoyer_une_requete(
            &mut telephone,
            8,
            16, /* DELETE */
            b"/v1/compte",
            None,
            b"",
        )
        .await;
        let _ = ams_quic_client::attendre_la_reponse(&mut telephone, 8).await;
        assert_eq!(
            statut(&telephone, 8),
            "204",
            "le compte est effacé chez nitrogen"
        );
    }
    assert_eq!(
        statut_chez(
            vers_nitrogen,
            &racine_tls,
            &format!("/v1/utilisateurs/{thierry}")
        )
        .await,
        "404"
    );

    // ── 3. CHEZ ARGON : PLUS DE MACHINE, PLUS D'ALIAS, PLUS DE COMPTE ───────
    attendre!("la clé de la machine refusée chez argon", {
        let mut client = client_vers(vers_argon, &racine_tls).await;
        prouver(&mut client, grenier, &secrete_grenier, 8).await == "401"
    });
    attendre!("la connexion tenue tombe chez argon", {
        tenue.parler().await;
        !tenue.ecouter().await
    });
    assert!(
        alias_chez(vers_argon, &racine_tls, "qui-part")
            .await
            .is_none(),
        "l'alias est libre chez argon"
    );
    assert_eq!(
        statut_chez(
            vers_argon,
            &racine_tls,
            &format!("/v1/utilisateurs/{thierry}")
        )
        .await,
        "404",
        "le compte effacé est un inconnu chez argon"
    );
    // Et l'appareil non plus ne passe plus, nulle part.
    for vers in [vers_nitrogen, vers_argon] {
        let mut client = client_vers(vers, &racine_tls).await;
        let defi = un_defi(&mut client, 0).await;
        let signature = secrete_iphone
            .signer(iphone, &defi, &liaison_du_client(&client))
            .expect("l'appareil signe");
        let mut preuve = Vec::with_capacity(81);
        preuve.push(Genre::Appareil.prefixe());
        preuve.extend_from_slice(iphone.octets());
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
        assert_eq!(statut(&client, 4), "401", "chez {vers}");
    }

    eteindre(&mut nitrogen);
    eteindre(&mut argon);
    for fichier in [
        &base_nitrogen,
        &base_argon,
        &cle_nitrogen,
        &pub_nitrogen,
        &cle_argon,
        &pub_argon,
    ] {
        let _ = std::fs::remove_file(fichier);
    }
}

/// Lance le binaire sous la posture `invitation`, avec cette clé d'exploitant.
///
/// **Un lanceur à part plutôt qu'un paramètre de plus** : `lancer_avec` pose
/// `--attestation optional` pour tous les autres essais, et cette posture-ci
/// n'admet personne sans code — les deux ne se mélangent pas.
fn lancer_en_invitation(cle: &Path, base: &Path, cle_publique: &Path) -> (Child, SocketAddr) {
    let mut enfant = Command::new(env!("CARGO_BIN_EXE_asl-server"))
        .arg("--store")
        .arg(base)
        .arg("--identity-key")
        .arg(cle)
        .args(["--port", "0"])
        .args(["--attestation", "invitation"])
        .arg("--operator-key")
        .arg(cle_publique)
        .stderr(Stdio::piped())
        .spawn()
        .expect("le binaire se lance");

    let erreurs = enfant.stderr.take().expect("sa sortie d'erreur");
    let mut lignes = BufReader::new(erreurs).lines();
    let annonce = lignes
        .find_map(|ligne| {
            let ligne = ligne.ok()?;
            let apres = ligne.split("écoute sur ").nth(1)?;
            apres.split(' ').next()?.parse::<SocketAddr>().ok()
        })
        .expect("le serveur annonce son adresse avant de servir");
    let montrer = std::env::var_os("ASL_ESSAI_JOURNAL").is_some();
    std::thread::spawn(move || {
        for ligne in lignes.map_while(Result::ok) {
            if montrer {
                eprintln!("[{}] {ligne}", annonce.port());
            }
        }
    });
    (enfant, annonce)
}

/// Frappe une clé d'exploitant par `--new-operator-key`, et rend les deux
/// chemins.
fn cle_d_exploitant(quoi: &str) -> (PathBuf, PathBuf) {
    let privee = std::env::temp_dir().join(format!("asl-bin-{}-{quoi}.op", std::process::id()));
    let publique = privee.with_extension("op.pub");
    let _ = std::fs::remove_file(&privee);
    let _ = std::fs::remove_file(&publique);
    let sortie = Command::new(env!("CARGO_BIN_EXE_asl-server"))
        .arg("--new-operator-key")
        .arg(&privee)
        .output()
        .expect("le binaire se lance");
    assert!(
        sortie.status.success(),
        "la frappe a échoué : {}",
        String::from_utf8_lossy(&sortie.stderr)
    );
    // **CE QU'IL IMPRIME EST UN MODE D'EMPLOI**, et il nomme les deux racines :
    // une clé d'exploitant qui n'irait que sur l'une laisserait la moitié des
    // invitations inconnues (`protocole.md` §2.2).
    let dit = String::from_utf8_lossy(&sortie.stdout);
    assert!(dit.contains("--operator-key"), "{dit}");
    assert!(dit.contains("DEUX racines"), "{dit}");
    // **PAS DE LIGNE `identifiant`**, que `--new-identity-key` imprime : un
    // exploitant n'est pas une racine, et n'a pas de `n-…` à comparer à l'œil.
    assert!(
        !dit.contains("identifiant"),
        "un exploitant n'a pas d'identifiant de racine : {dit}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let droits = std::fs::metadata(&privee).expect("là").permissions().mode() & 0o777;
        assert_eq!(droits, 0o600, "la clé privée de l'exploitant est en 0600");
    }
    (privee, publique)
}

/// Lance `--invite` contre cet annuaire, et rend `(succès, stdout, stderr)`.
fn inviter(
    annuaire: SocketAddr,
    attendu: &asl_loop_tokio::Confiance,
    secrete: &Path,
) -> (bool, String, String) {
    let sortie = Command::new(env!("CARGO_BIN_EXE_asl-server"))
        .arg("--invite")
        // **`127.0.0.1` ET NON `localhost`** : l'outil résout et prend l'IPv6
        // d'abord (comme tout ce produit), et une machine d'intégration n'a
        // pas toujours de `::1`. Les autres essais de ce fichier visent la
        // boucle locale v4 pour la même raison. **L'IDENTITÉ EST DITE DANS LE
        // LOCATEUR** (`=<n-…>`) : c'est elle, et elle seule, que l'outil croit.
        .args([
            "--directory",
            &format!(
                "127.0.0.1:{}={}",
                annuaire.port(),
                attendu.identites()[0].texte()
            ),
        ])
        .arg("--operator-secret")
        .arg(secrete)
        .output()
        .expect("le binaire se lance");
    (
        sortie.status.success(),
        String::from_utf8_lossy(&sortie.stdout).trim().to_owned(),
        String::from_utf8_lossy(&sortie.stderr).into_owned(),
    )
}

#[tokio::test]
async fn l_exploitant_emet_une_invitation_et_un_compte_s_ouvre_dessus() {
    // **`protocole.md` §2.2, le geste d'émission de bout en bout.** La clé se
    // frappe ici, sa publique va sur le banc, et `--invite` parle à un
    // annuaire QUI TOURNE — rien n'est arrêté, aucun entrepôt n'est ouvert par
    // l'outil. Le code rendu ouvre un compte, une fois, et une seule.
    let (banc_cle, racine) = banc("invite");
    let base = std::env::temp_dir().join(format!("asl-bin-{}-invite.redb", std::process::id()));
    let _ = std::fs::remove_file(&base);
    let (secrete, publique) = cle_d_exploitant("invite");
    let (mut serveur, adresse) = lancer_en_invitation(&banc_cle, &base, &publique);

    // ── 1. L'exploitant émet ────────────────────────────────────────────────
    let (succes, code, dit) = inviter(adresse, &racine, &secrete);
    assert!(succes, "l'émission doit aboutir : {dit}");
    assert_eq!(code.len(), 11, "dix symboles et un tiret : {code}");
    // **LE CODE EST SEUL SUR LA SORTIE STANDARD** — un `| pbcopy` ne doit rien
    // copier d'autre —, et son échéance va sur la sortie d'erreur.
    assert!(
        !code.contains('\n'),
        "le code est seul sur stdout : {code:?}"
    );
    assert!(dit.contains("valable jusqu'à"), "{dit}");
    assert!(
        dit.contains("ne sera pas réaffiché"),
        "l'outil dit que le code ne revient pas : {dit}"
    );
    assert!(
        !dit.contains(&code),
        "le code ne se répète pas ailleurs : {dit}"
    );

    // ── 2. Ce code ouvre un compte, sous la plate-forme 3 ───────────────────
    // L'annonce porte l'adresse d'écoute — la joker `[::]` —, et l'on ne se
    // connecte pas à une joker : on vise la boucle locale sur ce port-là,
    // comme les autres essais de ce fichier.
    let vers = SocketAddr::from(([127, 0, 0, 1], adresse.port()));
    let ouvrir = |code: String, graine: u8| {
        let racine = racine.clone();
        async move {
            let mut client = client_vers(vers, &racine).await;
            let defi = un_defi(&mut client, 0).await;
            let liaison = liaison_du_client(&client);
            let cle = asl_cle::CleSecreteAppareil::depuis_entropie([graine; 32])
                .expect("un scalaire valide");
            let preuve = cle.prouver_la_possession(&defi, &liaison);
            let sans_tiret = code.replace('-', "");
            let objet = asl_api::corps::CreationDeCompte {
                plateforme: asl_api::corps::PlateformeAttestation::Invitation,
                cle: &cle.publique().octets(),
                preuve: preuve.octets(),
                attestation: sans_tiret.as_bytes(),
            };
            let mut tampon = [0_u8; asl_api::corps::COMPTE_CORPS_MAX];
            let n = objet.encoder(&mut tampon).expect("un corps bien formé");
            ams_quic_client::envoyer_avec_media(
                &mut client,
                4,
                20,
                b"/v1/comptes",
                None,
                &tampon[..n],
                b"application/octet-stream",
            )
            .await;
            let corps = ams_quic_client::attendre_la_reponse(&mut client, 4).await;
            (
                statut(&client, 4),
                String::from_utf8_lossy(&corps).into_owned(),
            )
        }
    };

    let (etat, corps) = ouvrir(code.clone(), 0x5C).await;
    assert_eq!(etat, "201", "le compte s'ouvre sur l'invitation : {corps}");
    assert!(corps.contains("\"compte\":\"u-"), "{corps}");

    // ── 3. Le même code ne sert pas deux fois ───────────────────────────────
    let (etat, _) = ouvrir(code, 0x6D).await;
    assert_eq!(etat, "403", "un code consommé ne rouvre pas de compte");

    eteindre(&mut serveur);
    let _ = std::fs::remove_file(&base);
    let _ = std::fs::remove_file(&banc_cle);
}

#[tokio::test]
async fn une_autre_cle_n_emet_rien_et_une_racine_sans_posture_non_plus() {
    // Les deux refus que l'exploitant doit pouvoir distinguer sans rien lire
    // d'autre : « ce n'est pas ma clé » et « cette racine n'invite pas ».
    let (banc_cle, racine) = banc("invite-refus");
    let base =
        std::env::temp_dir().join(format!("asl-bin-{}-invite-refus.redb", std::process::id()));
    let _ = std::fs::remove_file(&base);
    let (_secrete, publique) = cle_d_exploitant("invite-refus");
    let (imposteur, _) = cle_d_exploitant("invite-imposteur");

    // ── Une clé qui n'est pas celle du réglage : `401` ──────────────────────
    let (mut serveur, adresse) = lancer_en_invitation(&banc_cle, &base, &publique);
    let (succes, code, dit) = inviter(adresse, &racine, &imposteur);
    assert!(!succes, "une autre clé n'émet pas");
    assert!(code.is_empty(), "aucun code ne sort : {code:?}");
    assert!(
        dit.contains("la racine a refusé la signature"),
        "le refus dit quoi faire : {dit}"
    );
    eteindre(&mut serveur);

    // ── La même clé, mais une racine en `optional` : `404` ──────────────────
    let base2 = std::env::temp_dir().join(format!(
        "asl-bin-{}-invite-optional.redb",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&base2);
    let (mut serveur, adresse) = lancer(&banc_cle, &base2);
    let (succes, code, dit) = inviter(adresse, &racine, &_secrete);
    assert!(!succes, "une racine en `optional` n'émet pas d'invitations");
    assert!(code.is_empty(), "aucun code ne sort : {code:?}");
    assert!(
        dit.contains("n'émet pas d'invitations"),
        "le refus nomme la posture : {dit}"
    );
    eteindre(&mut serveur);

    let _ = std::fs::remove_file(&base);
    let _ = std::fs::remove_file(&base2);
    let _ = std::fs::remove_file(&banc_cle);
}

// ── L'IDENTITÉ PAR LA CLÉ, SUR DEUX VRAIS BINAIRES (décisions 53, 55, 58) ──

/// Lance le binaire avec ces arguments — `--identity-key` compris —, et rend
/// l'adresse annoncée et son journal, ligne par ligne.
fn lancer_et_lire(
    base: &Path,
    en_plus: &[&str],
) -> (
    Child,
    SocketAddr,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    let mut enfant = Command::new(env!("CARGO_BIN_EXE_asl-server"))
        .arg("--store")
        .arg(base)
        .args(["--port", "0"])
        .args(["--attestation", "optional"])
        .args(en_plus)
        .stderr(Stdio::piped())
        .spawn()
        .expect("le binaire se lance");
    let erreurs = enfant.stderr.take().expect("sa sortie d'erreur");
    let mut lignes = BufReader::new(erreurs).lines();
    let journal = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let annonce = lignes
        .find_map(|ligne| {
            let ligne = ligne.ok()?;
            journal.lock().ok()?.push(ligne.clone());
            let apres = ligne.split("écoute sur ").nth(1)?;
            apres.split(' ').next()?.parse::<SocketAddr>().ok()
        })
        .expect("le serveur annonce son adresse avant de servir");
    let suite = std::sync::Arc::clone(&journal);
    let montrer = std::env::var_os("ASL_ESSAI_JOURNAL").is_some();
    std::thread::spawn(move || {
        for ligne in lignes.map_while(Result::ok) {
            if montrer {
                eprintln!("[{}] {ligne}", annonce.port());
            }
            if let Ok(mut journal) = suite.lock() {
                journal.push(ligne);
            }
        }
    });
    (enfant, annonce, journal)
}

/// Le journal porte-t-il une ligne qui contient tous ces morceaux ?
fn journal_dit(journal: &std::sync::Mutex<Vec<String>>, morceaux: &[&str]) -> bool {
    journal.lock().is_ok_and(|lignes| {
        lignes
            .iter()
            .any(|ligne| morceaux.iter().all(|morceau| ligne.contains(morceau)))
    })
}

#[tokio::test]
async fn deux_racines_se_repliquent_sous_leur_seule_identite() {
    // **NI AUTORITÉ, NI CHAÎNE, NI NOM** (C20) : chaque racine présente le
    // certificat que sa clé d'identité signe, et croit l'autre par `--peer-key`
    // seule. Tout se fait sur 127.0.0.1 : aucun résolveur n'est consulté.
    let (cle_nitrogen, pub_nitrogen, _sn, publique_nitrogen) = identite("cle-nitrogen");
    let (cle_argon, pub_argon, _sa, publique_argon) = identite("cle-argon");
    let (_cle_autre, pub_autre, _so, _po) = identite("cle-intrus");
    let n_nitrogen = identifiant_de_racine(&publique_nitrogen);
    let n_argon = identifiant_de_racine(&publique_argon);

    let chemin = |quoi: &str| {
        std::env::temp_dir().join(format!("asl-bin-{}-{quoi}.redb", std::process::id()))
    };
    let (base_nitrogen, base_argon, base_intrus) = (
        chemin("cle-nitrogen"),
        chemin("cle-argon"),
        chemin("cle-intrus"),
    );
    for base in [&base_nitrogen, &base_argon, &base_intrus] {
        let _ = std::fs::remove_file(base);
    }
    let thierry = Identifiant::depuis_entropie(Genre::Utilisateur, [0x19; 16]);
    {
        let entrepot = Entrepot::ouvrir(&base_nitrogen, n_nitrogen).expect("un entrepôt");
        entrepot
            .creer_compte(
                thierry,
                Provenance::Ici,
                Some(AliasRange::nouveau("thierry").expect("il tient")),
            )
            .expect("le compte");
    }

    let (mut nitrogen, ou_nitrogen, journal_nitrogen) = lancer_et_lire(
        &base_nitrogen,
        &[
            "--identity-key",
            cle_nitrogen.to_str().expect("utf-8"),
            "--peer-key",
            pub_argon.to_str().expect("utf-8"),
            "--peer",
            "127.0.0.1:6630",
        ],
    );
    assert!(
        journal_dit(
            &journal_nitrogen,
            &["TLS", "son certificat d'identité, et lui seul"]
        ),
        "le démarrage dit ce que l'annuaire présente"
    );
    let vers_nitrogen = format!("127.0.0.1:{}", ou_nitrogen.port());
    let (mut argon, _ou_argon, journal_argon) = lancer_et_lire(
        &base_argon,
        &[
            "--identity-key",
            cle_argon.to_str().expect("utf-8"),
            "--peer-key",
            pub_nitrogen.to_str().expect("utf-8"),
            "--peer",
            &vers_nitrogen,
        ],
    );
    // **UN INTRUS** : la clé d'argon, mais une AUTRE clé attendue de nitrogen.
    // Nitrogen présente la sienne ; l'intrus ne doit jamais ouvrir sa voie.
    let (mut intrus, _ou_intrus, journal_intrus) = lancer_et_lire(
        &base_intrus,
        &[
            "--identity-key",
            cle_argon.to_str().expect("utf-8"),
            "--peer-key",
            pub_autre.to_str().expect("utf-8"),
            "--peer",
            &vers_nitrogen,
        ],
    );

    // ── 1. ARGON OUVRE SA VOIE, ET DIT SOUS QUELLE FORME ────────────────────
    let ouverte = [
        vers_nitrogen.as_str(),
        n_nitrogen.texte().as_str(),
        "ouverte, prouvée dans les deux sens",
        "TLS : identité par la clé",
    ]
    .map(str::to_owned);
    attendre!("la voie d'argon, sous la seule identité", {
        journal_dit(
            &journal_argon,
            &ouverte.iter().map(String::as_str).collect::<Vec<_>>(),
        )
    });

    // ── 2. L'INTRUS NE L'OUVRE PAS : LA CLÉ N'EST PAS CELLE QU'IL ATTEND ────
    attendre!("le refus de l'intrus", {
        journal_dit(&journal_intrus, &[vers_nitrogen.as_str(), "pas ouverte"])
    });
    assert!(
        !journal_dit(&journal_intrus, &["ouverte, prouvée dans les deux sens"]),
        "une racine qui ne tient pas la clé attendue ne doit pas être crue"
    );
    eteindre(&mut intrus);

    // ── 3. CE QUE NITROGEN TENAIT EST ARRIVÉ CHEZ ARGON ─────────────────────
    attendre!("l'amorçage d'argon", {
        journal_dit(&journal_nitrogen, &[n_argon.texte().as_str(), "tire"])
    });
    // Le flux applique en moins d'une seconde voie ouverte ; on éteint, puis on
    // relit l'entrepôt d'argon — libéré par son processus.
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    eteindre(&mut argon);
    eteindre(&mut nitrogen);
    let entrepot = Entrepot::ouvrir(&base_argon, n_argon).expect("l'entrepôt d'argon");
    assert_eq!(
        entrepot.compte_par_alias("thierry").expect("lisible"),
        Some(thierry),
        "le compte écrit chez nitrogen est chez argon"
    );
}

// ── LES RACINES ET LES LOCATEURS (décisions 56 et 57) ──────────────────────

/// Un client vers cet annuaire, qui le croit par cette clé d'identité seule.
async fn client_par_cle(vers: SocketAddr, cle: &ClePublique) -> ams_quic_client::Client {
    let configuration = asl_loop_tokio::confiance::configuration_cliente_de(
        &asl_loop_tokio::Confiance::par_identite(std::slice::from_ref(cle)),
    )
    .expect("une configuration");
    let mut client = ams_quic_client::Client::new(configuration, vers).await;
    poignee(&mut client).await;
    client
}

/// Annonce `depot` de cette machine chez cet annuaire, et rend le statut et
/// le corps.
async fn annonce_chez(
    vers: SocketAddr,
    cle: &ClePublique,
    machine: Identifiant,
    secrete: &CleSecrete,
) -> (String, String) {
    let mut client = client_par_cle(vers, cle).await;
    assert_eq!(prouver(&mut client, machine, secrete, 0).await, "204");
    let annonce = format!(
        r#"{{"machine":"{}","service":"depot","points":[{{"protocole":"tcp","port":49152}}]}}"#,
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
    let corps = ams_quic_client::attendre_la_reponse(&mut client, 8).await;
    (
        statut(&client, 8),
        String::from_utf8_lossy(&corps).into_owned(),
    )
}

/// Le `421` rend-il exactement ces adresses, dans cet ordre ?
fn renvoie_vers(reponse: &(String, String), adresses: &[&str]) -> bool {
    let cites: Vec<String> = adresses
        .iter()
        .map(|texte| format!("\"{texte}\""))
        .collect();
    reponse.0 == "421"
        && reponse
            .1
            .contains(&format!("\"adresses\":[{}]", cites.join(",")))
}

#[tokio::test]
async fn un_annuaire_local_publie_ses_locateurs_et_les_racines_les_repliquent() {
    // **TROIS BINAIRES, SOUS LEUR SEULE IDENTITÉ** : deux racines qui se
    // répliquent, et speedy, un annuaire local qui fédère vers nitrogen.
    let (cle_nitrogen, pub_nitrogen, _sn, publique_nitrogen) = identite("loc-nitrogen");
    let (cle_argon, pub_argon, _sa, publique_argon) = identite("loc-argon");
    let (cle_speedy, _ps, _ss, publique_speedy) = identite("loc-speedy");
    let n_nitrogen = identifiant_de_racine(&publique_nitrogen);
    let n_argon = identifiant_de_racine(&publique_argon);
    let n_speedy = identifiant_de_racine(&publique_speedy);

    let chemin = |quoi: &str| {
        std::env::temp_dir().join(format!("asl-bin-{}-{quoi}.redb", std::process::id()))
    };
    let (base_nitrogen, base_argon, base_speedy) = (
        chemin("loc-nitrogen"),
        chemin("loc-argon"),
        chemin("loc-speedy"),
    );
    for base in [&base_nitrogen, &base_argon, &base_speedy] {
        let _ = std::fs::remove_file(base);
    }

    // ── CHEZ NITROGEN : ALICE, SON TÉLÉPHONE, SA MACHINE, SPEEDY ACCEPTÉ ───
    let alice = Identifiant::depuis_entropie(Genre::Utilisateur, [0x61; 16]);
    let iphone = Identifiant::depuis_entropie(Genre::Appareil, [0x62; 16]);
    let grenier = Identifiant::depuis_entropie(Genre::Machine, [0x63; 16]);
    let secrete_iphone =
        asl_cle::CleSecreteAppareil::depuis_entropie([0x64; 32]).expect("un scalaire valide");
    let secrete_grenier = CleSecrete::depuis_entropie([0x65; 32]);
    {
        let entrepot = Entrepot::ouvrir(&base_nitrogen, n_nitrogen).expect("un entrepôt");
        entrepot
            .creer_compte(alice, Provenance::Ici, None)
            .expect("compte");
        entrepot
            .creer_appareil(
                iphone,
                Provenance::Ici,
                alice,
                secrete_iphone.publique().octets(),
                asl_registre::Attestation::Aucune,
            )
            .expect("appareil");
        entrepot
            .creer_machine(
                grenier,
                Provenance::Ici,
                alice,
                asl_registre::NomRange::nouveau("grenier").unwrap(),
                asl_registre::Capacites {
                    annonce: true,
                    lecture: true,
                },
            )
            .expect("machine");
        let code = asl_cle::CodeEnrolement::analyser("4K9M2P7R1T")
            .unwrap()
            .empreinte();
        entrepot
            .emettre_enrolement(&code, Provenance::Ici, grenier, u64::MAX)
            .expect("code");
        let enrolement = entrepot.consommer_enrolement(&code).unwrap().unwrap();
        entrepot
            .lier_cle(
                grenier,
                secrete_grenier.publique().octets(),
                code,
                enrolement.estampille,
            )
            .expect("clé");
        let domaine = asl_registre::premier_domaine(alice);
        assert!(entrepot.rattacher_machine(grenier, Some(domaine)).unwrap());
        let declaree = asl_registre::Adresse::nouvelle("speedy.maison:6630").unwrap();
        entrepot
            .declarer_annuaire(alice, None, declaree, [0x66; 32], u64::MAX)
            .expect("déclaré");
        entrepot
            .presenter_un_code([0x66; 32], n_speedy, publique_speedy.octets(), 0)
            .expect("présenté");
        entrepot
            .decider_d_une_inscription(n_speedy, true, alice)
            .expect("accepté");
        entrepot
            .confier_domaine(domaine, Some(n_speedy), false)
            .expect("confié");
    }

    let (mut nitrogen, ou_nitrogen, _journal_nitrogen) = lancer_et_lire(
        &base_nitrogen,
        &[
            "--identity-key",
            cle_nitrogen.to_str().expect("utf-8"),
            "--peer-key",
            pub_argon.to_str().expect("utf-8"),
            "--peer",
            "127.0.0.1:6630",
        ],
    );
    let vers_nitrogen = format!("127.0.0.1:{}", ou_nitrogen.port());
    let (mut argon, ou_argon, _journal_argon) = lancer_et_lire(
        &base_argon,
        &[
            "--identity-key",
            cle_argon.to_str().expect("utf-8"),
            "--peer-key",
            pub_nitrogen.to_str().expect("utf-8"),
            "--peer",
            &vers_nitrogen,
        ],
    );
    // Le harnais parle depuis 127.0.0.1 : on vise les deux par là.
    let ou_nitrogen = SocketAddr::from(([127, 0, 0, 1], ou_nitrogen.port()));
    let ou_argon = SocketAddr::from(([127, 0, 0, 1], ou_argon.port()));

    // ── 1. LA LISTE DES RACINES, LUE ET VÉRIFIÉE (décision 56) ──────────────
    let apprises = asl_loop_tokio::racines::apprendre_les_racines(
        &vers_nitrogen,
        &asl_loop_tokio::Confiance::par_identite(std::slice::from_ref(&publique_nitrogen)),
    )
    .await
    .expect("la liste se lit sur une connexion vérifiée par clé");
    assert_eq!(apprises.len(), asl_loop_tokio::racines::RACINES.len());
    for (apprise, embarquee) in apprises.iter().zip(asl_loop_tokio::racines::RACINES) {
        assert_eq!(apprise.identifiant.texte().as_str(), embarquee.identifiant);
        assert_eq!(apprise.cle.octets(), embarquee.cle);
        assert_eq!(apprise.locateurs, embarquee.locateurs);
    }
    // Qui attend une autre clé n'apprend rien de ce nitrogen-là.
    assert!(
        asl_loop_tokio::racines::apprendre_les_racines(
            &vers_nitrogen,
            &asl_loop_tokio::Confiance::par_identite(std::slice::from_ref(&publique_argon)),
        )
        .await
        .is_err(),
        "la liste ne vaut que par la connexion qui la porte"
    );

    // ── 2. SPEEDY PUBLIE SES LOCATEURS : LE `421` LES REND, CHEZ LES DEUX ───
    let lancer_speedy = |locateurs: &[&str]| {
        let federation = format!("{vers_nitrogen}={}", n_nitrogen.texte());
        let mut arguments = vec![
            "--identity-key".to_owned(),
            cle_speedy.to_str().expect("utf-8").to_owned(),
            "--federation".to_owned(),
            federation,
        ];
        for locateur in locateurs {
            arguments.push("--locator".to_owned());
            arguments.push((*locateur).to_owned());
        }
        let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
        let (enfant, _, journal) = lancer_et_lire(&base_speedy, &arguments);
        (enfant, journal)
    };
    let premiers = ["[2001:db8::51]:6630", "192.0.2.51:6630"];
    let (mut speedy, _) = lancer_speedy(&premiers);
    for (quelle, ou, cle) in [
        ("nitrogen", ou_nitrogen, &publique_nitrogen),
        ("argon", ou_argon, &publique_argon),
    ] {
        attendre!(
            format!("les locateurs publiés dans le `421` de {quelle}"),
            {
                renvoie_vers(
                    &annonce_chez(ou, cle, grenier, &secrete_grenier).await,
                    &premiers,
                )
            }
        );
    }
    // Et l'application d'alice les lit dans `GET /v1/annuaires`.
    {
        let mut telephone = client_par_cle(ou_nitrogen, &publique_nitrogen).await;
        prouver_appareil(&mut telephone, iphone, &secrete_iphone, 0).await;
        ams_quic_client::envoyer_une_requete(&mut telephone, 8, 17, b"/v1/annuaires", None, b"")
            .await;
        let corps = ams_quic_client::attendre_la_reponse(&mut telephone, 8).await;
        let corps = String::from_utf8_lossy(&corps);
        assert_eq!(statut(&telephone, 8), "200", "{corps}");
        assert!(
            corps.contains(r#""locateurs":["[2001:db8::51]:6630","192.0.2.51:6630"]"#),
            "{corps}"
        );
    }

    // ── 3. SES ADRESSES CHANGENT : IL REDÉMARRE, ET LE DIT ──────────────────
    eteindre(&mut speedy);
    let seconds = ["[2001:db8::52]:6630"];
    let (mut speedy, _) = lancer_speedy(&seconds);
    for (quelle, ou, cle) in [
        ("nitrogen", ou_nitrogen, &publique_nitrogen),
        ("argon", ou_argon, &publique_argon),
    ] {
        attendre!(format!("les nouveaux locateurs chez {quelle}"), {
            renvoie_vers(
                &annonce_chez(ou, cle, grenier, &secrete_grenier).await,
                &seconds,
            )
        });
    }

    // ── 3 BIS. `--locator auto` SANS ADRESSE : RIEN DE FAUX NE PART ─────────
    //
    // (décision 64) Une interface qui n'existe pas — ou un noyau sans
    // `/proc/net/if_inet6` — ne donne aucune adresse : l'absence se dit, la
    // voie s'ouvre, et les racines gardent la dernière publication plutôt
    // qu'un retrait vers l'adresse déclarée.
    eteindre(&mut speedy);
    let (mut speedy, journal) = lancer_speedy(&["auto:asl-essai0"]);
    let dit = |quoi: &str| {
        journal
            .lock()
            .expect("le journal")
            .iter()
            .any(|ligne| ligne.contains(quoi))
    };
    attendre!("l'absence d'adresse dite", {
        dit("localisateur : aucune adresse IPv6 globale stable sur asl-essai0")
    });
    // Les machines arrivent APRÈS la publication des locateurs, dans la même
    // session : la voie a passé l'endroit où elle aurait publié.
    attendre!("la voie de speedy ouverte et servie", {
        dit("machine(s) de nos domaines reçue(s)")
    });
    for (ou, cle) in [
        (ou_nitrogen, &publique_nitrogen),
        (ou_argon, &publique_argon),
    ] {
        assert!(renvoie_vers(
            &annonce_chez(ou, cle, grenier, &secrete_grenier).await,
            &seconds,
        ));
    }

    // ── 4. AUCUN LOCATEUR : L'ADRESSE DÉCLARÉE SERT DE NOUVEAU ──────────────
    eteindre(&mut speedy);
    let (mut speedy, _) = lancer_speedy(&[]);
    for (quelle, ou, cle) in [
        ("nitrogen", ou_nitrogen, &publique_nitrogen),
        ("argon", ou_argon, &publique_argon),
    ] {
        attendre!(format!("le retour à l'adresse déclarée chez {quelle}"), {
            renvoie_vers(
                &annonce_chez(ou, cle, grenier, &secrete_grenier).await,
                &["speedy.maison:6630"],
            )
        });
    }
    eteindre(&mut speedy);
    eteindre(&mut argon);
    eteindre(&mut nitrogen);

    // ── 5. LES DEUX RACINES ONT CONVERGÉ : LE MÊME FAIT, SOUS LA MÊME ───────
    // ── ESTAMPILLE ───────────────────────────────────────────────────────────
    let publie = |base: &Path, racine: Identifiant| {
        let entrepot = Entrepot::ouvrir(base, racine).expect("l'entrepôt");
        let lu = entrepot
            .membre_d_annuaire(n_speedy)
            .expect("lisible")
            .expect("speedy");
        (lu.locateurs, lu.ou_joindre())
    };
    let chez_nitrogen = publie(&base_nitrogen, n_nitrogen);
    let chez_argon = publie(&base_argon, n_argon);
    assert_eq!(
        chez_nitrogen, chez_argon,
        "les deux racines lisent la même chose"
    );
    let (retrait, ou_joindre) = chez_nitrogen;
    assert_eq!(
        retrait.map(|locateurs| locateurs.adresses().count()),
        Some(0),
        "le retrait est un fait, qui garde son estampille"
    );
    assert_eq!(
        ou_joindre
            .iter()
            .map(|adresse| adresse.texte().to_owned())
            .collect::<Vec<_>>(),
        ["speedy.maison:6630"]
    );
    for base in [&base_nitrogen, &base_argon, &base_speedy] {
        let _ = std::fs::remove_file(base);
    }
}

// ── LA MIGRATION DES `s-…` AU DÉMARRAGE (0.37.0, décision 72) ──────────────

/// Attend que le journal porte une ligne qui contient tous ces morceaux.
fn attendre_la_ligne(journal: &std::sync::Mutex<Vec<String>>, morceaux: &[&str]) -> bool {
    for _ in 0..100_u32 {
        if journal_dit(journal, morceaux) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    false
}

#[test]
fn la_migration_des_services_se_dit_au_journal_une_fois() {
    // L'entrepôt de la 0.36.0 (la fixture d'`asl-store` : trois services
    // sous des aléas, un droit sur l'un, un service du pair en attente) est
    // migré au premier démarrage, et le journal le dit avec les nombres ; au
    // second, il n'y a plus rien à dire.
    let (cle, _, _, _) = identite("migration-a1");
    let base =
        std::env::temp_dir().join(format!("asl-bin-{}-migration-a1.redb", std::process::id()));
    let _ = std::fs::remove_file(&base);
    std::fs::copy(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../asl-store/tests/fixtures/entrepot-0.36.0.redb"),
        &base,
    )
    .expect("la fixture se copie");
    let cle_texte = cle.to_str().expect("un chemin UTF-8");

    let (mut serveur, _, journal) = lancer_et_lire(&base, &["--identity-key", cle_texte]);
    assert!(
        attendre_la_ligne(
            &journal,
            &[
                "migration A1 : 3 service(s) ré-identifié(s) sur 3",
                "1 droit(s) les suivent",
                "1 service(s) du pair en attente re-dérivé(s)",
                "format 4",
            ]
        ),
        "la migration se dit : {:?}",
        journal.lock().map(|lignes| lignes.clone())
    );
    eteindre(&mut serveur);

    let (mut serveur, _, journal) = lancer_et_lire(&base, &["--identity-key", cle_texte]);
    assert!(
        attendre_la_ligne(&journal, &["orphelins"]),
        "le serveur a fini de dire son démarrage"
    );
    assert!(
        !journal_dit(&journal, &["migration A1"]),
        "une fois seulement : {:?}",
        journal.lock().map(|lignes| lignes.clone())
    );
    eteindre(&mut serveur);
    let _ = std::fs::remove_file(&base);
    let _ = std::fs::remove_file(&cle);
}

#[test]
fn un_pair_par_identite_veut_des_racines_et_sa_propre_cle() {
    // **DÉCISION 110** : `--peer <n-…>` ne vaut que pour un annuaire LOCAL
    // (l'adresse se demande aux racines), et l'identité dite doit être celle
    // de `--peer-key`. Les deux fautes se disent avant d'ouvrir une base.
    let (cle, _, _, _) = identite("pair-id-moi");
    let (_, pub_autre, _, publique_autre) = identite("pair-id-autre");
    let n_autre = asl_cle::identifiant_de_racine(&publique_autre);
    let n_etranger = asl_id::Identifiant::depuis_entropie(asl_id::Genre::Annuaire, [0x77; 16]);
    let base = std::env::temp_dir().join(format!("asl-bin-{}-pair-id.redb", std::process::id()));
    let lancer = |pair: &str, federation: bool| {
        let mut commande = Command::new(env!("CARGO_BIN_EXE_asl-server"));
        commande
            .arg("--store")
            .arg(&base)
            .arg("--identity-key")
            .arg(&cle)
            .args(["--attestation", "optional", "--port", "0", "--peer", pair])
            .arg("--peer-key")
            .arg(&pub_autre);
        if federation {
            commande.args(["--federation", "[::1]:9=n-0PWT8HZD80QMSPPDZ5CQXXYHQC"]);
        }
        commande.output().expect("le binaire se lance")
    };
    let sans_racines = lancer(n_autre.texte().as_str(), false);
    assert!(!sans_racines.status.success());
    let dit = String::from_utf8_lossy(&sans_racines.stderr);
    assert!(
        dit.contains("--federation") && dit.contains("LOCAL"),
        "{dit}"
    );
    let autre_cle = lancer(n_etranger.texte().as_str(), true);
    assert!(!autre_cle.status.success());
    let dit = String::from_utf8_lossy(&autre_cle.stderr);
    assert!(
        dit.contains(n_etranger.texte().as_str()) && dit.contains(n_autre.texte().as_str()),
        "{dit}"
    );
    let _ = std::fs::remove_file(&base);
}
