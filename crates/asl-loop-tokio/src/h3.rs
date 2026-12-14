//! L'application HTTP/3 : elle relie la boucle QUIC à ce qui décide.
//!
//! # ELLE NE DÉCIDE RIEN, ET C'EST LA TROISIÈME FOIS QU'ON LE DIT
//!
//! `asl-session` décide de la réponse — statut, corps, champs — et le fait
//! **sans entrée-sortie**, sous le régime de couverture. `ams-h3` sait quel flux
//! ouvrir et dans quel ordre. Ce module ne fait que les présenter l'un à
//! l'autre, connexion par connexion.
//!
//! # C'EST ICI QUE LE BESOIN EST SATISFAIT, ET NULLE PART AILLEURS
//!
//! `asl-session` ne lit pas l'entrepôt : elle dit ce qu'il lui faut
//! (`besoin`), et répond quand on le lui apporte (`repondre`). **L'entre-deux
//! est ici**, parce que c'est le seul étage qui a le droit d'attendre.
//!
//! Ce n'est pas un détour : `ams_h3::Service::serve` doit rendre une réponse
//! SYNCHRONE, donc quelqu'un doit tenir les deux bouts. Que ce soit l'étage 3
//! est ce qui garde à l'étage 2 sa propriété — **il ne peut pas attendre, parce
//! qu'il n'a personne à appeler.**
//!
//! # UNE SESSION PAR CONNEXION, ET C'EST LE BAIL QUI L'EXIGE
//!
//! `asl_session::Session` portera la machine authentifiée : la connexion QUIC
//! **est** le bail, et ce qu'une requête a le droit de faire dépend de qui a
//! signé le défi au début de CETTE connexion-là. Une session partagée entre
//! connexions ferait hériter une requête des droits d'une autre — c'est la
//! faille qu'on ne peut pas se permettre.
//!
//! Elle est donc rangée avec le conducteur, sous l'identifiant local de la
//! connexion, et les deux disparaissent ensemble.

mod annuaires;
mod domaines;
mod droits;
mod federation;
mod groupes;

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;

use ams_h3::{Http3, Reponse};
use ams_proto_http::RequestHead;
use ams_proto_quic::StreamId;
use ams_quic_tls::Connection;
use asl_api::corps::PlateformeAttestation;
use asl_cle::{CleAppareil, ClePublique, CleSecrete, Defi};
use asl_id::Identifiant;
use asl_session::{
    Besoin, CleTrouvee, EtatDeLaReplication, Resolution, Session, Trouvaille, VoieVersLePair,
};
use asl_store::{Efface, Entrepot, Rattrapage};
use sha2::{Digest, Sha256};

use crate::sonde::{self, Verdict};
use crate::tireur::EtatDeLaVoie;
use crate::vivier::Vivier;

use crate::pont::Pont;
use crate::quic::{Application, maintenant};

/// Ce qu'on tient pour une connexion vivante.
struct ParConnexion {
    /// Le conducteur HTTP/3 : flux de contrôle, QPACK, cadrage.
    conducteur: Http3,
    /// Ce qui décide des réponses de CETTE connexion.
    session: Session,
    /// Le flux que l'autre racine tient sur cette connexion, s'il y en a un.
    ///
    /// **UN SEUL**, et `asl-session` rend `409` au second : ce qui est poussé
    /// sur une connexion va à SON flux, et deux flux avec deux curseurs y
    /// liraient la même chose.
    flux_pair: Option<FluxPair>,
    /// Ce qu'il reste d'un instantané que cette connexion a commencé à
    /// tirer, part après part (voir [`PART_OCTETS_MAX`]).
    ///
    /// # L'INSTANTANÉ VIT AVEC LA CONNEXION QUI L'A DEMANDÉ
    ///
    /// Il est lu dans UNE transaction, et ses parts doivent venir de cette
    /// lecture-là : en recalculer une entre deux parts glisserait le compteur
    /// de coupe sous des écritures que la première part n'a pas vues. Le reste
    /// est donc tenu ici, et `GET /v1/pair/instantane` sur cette connexion le
    /// continue. La connexion tombe, le reste tombe avec elle, et le tireur
    /// redemande un instantané entier — qui fusionne, sans dommage.
    reste_d_instantane: Option<VecDeque<Vec<u8>>>,
    /// Le compte dont cette connexion écoute les nouvelles
    /// (`GET /v1/nouvelles`), s'il en écoute.
    ///
    /// **UN FLUX PAR CONNEXION** : `asl-session` rend `409` au second. Le
    /// compte est celui de l'appareil au moment où le flux s'ouvre ; une
    /// révocation ferme la connexion, et le flux avec elle.
    nouvelles_de: Option<Identifiant>,
}

/// La ligne qu'une autorisation reçue écrit sur le flux des nouvelles
/// (`protocole.md` §2.2) : le genre, et rien d'autre — l'application relit la
/// liste qui fait foi.
const LIGNE_AUTORISATION: &[u8] = b"{\"quoi\":\"autorisation\"}\n";

/// Ce qu'un flux de la voie porte AU PLUS, en octets de charge `DATA`.
///
/// # LA PILE ANNONCE SEIZE KIBIOCTETS PAR FLUX, ET NE LES RELÈVE JAMAIS
///
/// `ams_quic_tls::FLUX_OCTETS` est la fenêtre de réception qu'un pair annonce
/// pour chaque flux, et la pile n'émet aucun `MAX_STREAM_DATA` : un flux ne
/// porte donc jamais plus de seize kibioctets dans un sens, sur toute sa vie.
/// Au-delà, `write` ne prend plus rien et rien ne le dit — un flux
/// d'opérations « sans fin » s'y taisait au bout de quelques dizaines
/// d'écritures.
///
/// **On coupe donc chaque flux à une PART**, à une frontière de cadre, et le
/// tireur en rouvre un sur la même connexion (`crate::tireur`). Douze
/// kibioctets de charge laissent quatre kibioctets à la section d'en-têtes et
/// aux en-têtes de trame, qui comptent dans la même fenêtre. C'est la borne
/// qui reste ; l'autre est l'instantané entier, tenu en mémoire par
/// connexion, dont la taille est celle de l'entrepôt.
pub const PART_OCTETS_MAX: usize = 12 * 1_024;

/// La fenêtre qu'un flux reçoit, telle que la pile l'annonce — la valeur de
/// `ams_quic_tls::connection::FLUX_OCTETS`, qui n'est pas exportée.
///
/// **Recopiée, donc à tenir d'accord** : le jour où la pile relèvera ses
/// fenêtres, cette constante et la part qu'elle borne deviendront un choix, et
/// non plus une contrainte. L'essai `un_grand_instantane_passe_par_parts…` de
/// `tests/bout_en_bout.rs` éprouve la part contre la vraie pile.
const FENETRE_D_UN_FLUX: usize = 16 * 1_024;

const _: () = assert!(
    PART_OCTETS_MAX + 4 * 1_024 <= FENETRE_D_UN_FLUX,
    "une part et ses en-têtes doivent tenir dans la fenêtre d'un flux"
);

/// Un flux de la voie entre racines, tenu sur une connexion : une part des
/// opérations, ou une part de l'instantané.
///
/// # CE QUI EST EN ATTENTE, ET POURQUOI IL Y A UNE ATTENTE
///
/// `ams_quic_tls::Connection::write` ne prend pas forcément tout : ce qui
/// attend d'être émis est borné (C3), et le reste se réécrit quand la place
/// se libère. `ams_h3::Http3::pousser` ignore ce reste — une poussée de
/// verdict tient dans la place —, mais un rattrapage ou un instantané ne
/// tiennent pas. On cadre donc les trames `DATA` nous-mêmes, une par lot de
/// cadres qui tient dans ce que la part peut encore porter, on écrit ce qui
/// entre, et on garde le reste ici pour le tour suivant. **Tant qu'il reste
/// quelque chose, on ne relit pas le journal** : c'est la contre-pression,
/// et c'est ce qui borne la mémoire à un instantané, jamais plus.
struct FluxPair {
    /// Le flux, tel que la réponse tenue l'a laissé ouvert.
    flux: StreamId,
    /// La trame `DATA` en cours, pas encore prise entière par le transport.
    en_attente: Vec<u8>,
    /// Les cadres pas encore cadrés pour ce flux, dans l'ordre.
    a_venir: VecDeque<Vec<u8>>,
    /// Ce que ce flux a déjà cadré, en octets de charge : la part.
    portes: usize,
    /// Le compteur de la dernière opération relue du journal — `None` pour un
    /// instantané, qui ne suit rien.
    curseur: Option<u64>,
    /// Jusqu'où le journal a été regardé (`Entrepot::derniere_operation`).
    ///
    /// C'est ce que chaque tour compare : tant que rien n'a été journalisé
    /// depuis, il n'y a rien à relire, et le tour ne coûte qu'une lecture
    /// d'entier.
    vu_jusqu_a: u64,
    /// Fermer le flux une fois l'attente vidée : la part est pleine,
    /// l'instantané est entièrement cadré, ou le journal s'est expiré sous le
    /// lecteur.
    a_clore: bool,
    /// L'instantané de ce flux se lit encore hors de la boucle : rien à
    /// cadrer, et surtout rien à clore — un flux vide qui se fermerait
    /// dirait au tireur « instantané tronqué ».
    en_preparation: bool,
}

impl FluxPair {
    /// Cadre la prochaine trame `DATA` depuis ce qui est à venir, dans ce que
    /// la part peut encore porter — et dit s'il faut clore après elle.
    ///
    /// **À UNE FRONTIÈRE DE CADRE, TOUJOURS** : un cadre coupé entre deux flux
    /// serait illisible des deux côtés, et le tireur repart à neuf sur chaque
    /// flux.
    fn cadrer_une_trame(&mut self) {
        if !self.en_attente.is_empty() || self.en_preparation {
            return;
        }
        let budget = PART_OCTETS_MAX.saturating_sub(self.portes);
        let mut pris = Vec::new();
        let mut total = 0_usize;
        while let Some(cadre) = self.a_venir.front() {
            let apres = total.saturating_add(cadre.len());
            if apres > budget {
                break;
            }
            total = apres;
            if let Some(cadre) = self.a_venir.pop_front() {
                pris.push(cadre);
            }
        }
        if !pris.is_empty() {
            self.en_attente = trame_de_donnees(&pris);
            self.portes = self.portes.saturating_add(total);
        }
        // La part est pleine et il reste à porter : ce sera le flux suivant.
        // Ou l'instantané est entièrement cadré : il se ferme derrière sa fin.
        if (!self.a_venir.is_empty() && pris.is_empty())
            || (self.a_venir.is_empty() && self.curseur.is_none())
        {
            self.a_clore = true;
        }
    }

    /// Y a-t-il encore quelque chose à faire sur ce flux, ce tour-ci ?
    fn a_pousser(&self) -> bool {
        !self.en_preparation
            && (!self.en_attente.is_empty() || !self.a_venir.is_empty() || self.a_clore)
    }
}

/// Ce qu'une requête de la voie a préparé, et que la boucle poussera sur le
/// flux de cette requête juste après la réponse.
///
/// `asl_session::Service::serve` ne connaît pas le flux qu'il sert ; la boucle,
/// elle, le connaît (`a_la_lecture`). Le service dépose donc ici, et la boucle
/// ramasse.
struct SuiteAuPair {
    /// Les cadres à écrire, chacun tel que le fil le porte.
    cadres: VecDeque<Vec<u8>>,
    /// Le curseur à partir duquel suivre le journal, ou `None` pour un
    /// instantané qui se ferme après ses cadres.
    curseur: Option<u64>,
    /// Ce que le journal portait quand les cadres ont été lus.
    vu_jusqu_a: u64,
    /// Les cadres ne sont pas encore lus : un instantané se prépare hors de
    /// la boucle (voir [`Preparateur`]), et le flux attend sans se clore.
    en_preparation: bool,
}

/// Ce qui prépare un instantané HORS de la boucle, et par où il revient.
///
/// # POURQUOI L'INSTANTANÉ NE SE LIT PLUS DANS LA BOUCLE (décision 28)
///
/// `Entrepot::instantane` lit tout l'état en une transaction : une dizaine de
/// microsecondes par enregistrement, 29 ms pour six mille cadres mesurées le
/// 2026-09-25, donc des secondes vers le million. Lue ici même, cette lecture
/// tenait la boucle — UNE tâche pour toutes les connexions — et plus personne
/// n'était servi pendant qu'une racine s'amorçait : ni les keepalives, ni les
/// annonces, ni le flux des nouvelles. C'est le défaut que la 0.18.0 a corrigé
/// côté tireur (`crate::tireur`, l'application des lots) ; ceci est l'autre
/// moitié, côté fournisseur.
///
/// La lecture part donc sur un fil bloquant (`spawn_blocking`) avec un clone
/// de l'`Arc<Entrepot>` ; la réponse `200` part tout de suite, le flux reste
/// ouvert et vide, et `Annuaire::au_tour` le remplit quand le résultat
/// revient. **C'est toujours UNE transaction** : la cohérence de §5.4 ne
/// dépend pas du fil qui lit.
struct Preparateur {
    /// L'entrepôt, partagé avec le fil qui lira.
    entrepot: Arc<Entrepot>,
    /// Par où chaque lecture revient à la boucle.
    dire: tokio::sync::mpsc::UnboundedSender<Preparation>,
    /// Ce qui réveille la boucle quand une lecture est revenue
    /// ([`Application::reveil`]) — sans lui, les cadres attendraient qu'un
    /// pair parle.
    reveil: Arc<tokio::sync::Notify>,
    /// Ce que la porte d'essai ajoute à chaque lecture, pour qu'un essai
    /// voie la boucle servir PENDANT une préparation longue.
    #[cfg(feature = "porte-d-essai")]
    lenteur: Option<std::time::Duration>,
    /// Ce que la porte d'essai substitue à la lecture, pour éprouver les deux
    /// issues qu'un entrepôt sain ne donne pas.
    #[cfg(feature = "porte-d-essai")]
    panne: Option<PanneDInstantane>,
}

/// Ce que la porte d'essai fait arriver à une lecture d'instantané, à la place
/// de la lecture.
///
/// **La porte d'essai, et rien d'autre** : ce type n'existe que sous la
/// fonctionnalité `porte-d-essai`.
#[cfg(feature = "porte-d-essai")]
#[derive(Clone, Copy, Debug)]
pub enum PanneDInstantane {
    /// L'entrepôt rend une faute : le flux se ferme vide.
    Faute,
    /// L'entrepôt panique sur le fil qui lit : la panique remonte dans la
    /// boucle, qui tombe comme elle tombait avant la décision 28.
    Panique,
}

/// Une lecture d'instantané revenue du fil bloquant.
struct Preparation {
    /// La connexion qui l'a demandée — elle a pu tomber depuis.
    connexion: Vec<u8>,
    /// Les cadres et ce qu'ils pèsent, la faute de l'entrepôt, ou la panique
    /// du fil — qui remonte telle quelle dans la boucle, comme avant (voir
    /// `au_tour`).
    ///
    /// **Le poids est compté sur le fil qui lit**, pas dans la boucle : pour
    /// un million de cadres, cette seule somme coûtait quelques millisecondes
    /// à toutes les connexions.
    resultat: std::thread::Result<Result<Lu, asl_store::Faute>>,
}

/// Un instantané lu : ses cadres, tels que le fil les porte, et leur poids
/// total en octets.
type Lu = (Vec<Vec<u8>>, usize);

impl Preparateur {
    /// Lance la lecture d'un instantané pour cette connexion, hors de la
    /// boucle.
    ///
    /// **LA PANIQUE EST RATTRAPÉE POUR ÊTRE RENDUE**, pas pour être tue : elle
    /// voyage avec le résultat, et `au_tour` la relance (`resume_unwind`). Une
    /// panique de l'entrepôt arrête donc la boucle comme avant ; sans cela elle
    /// mourrait avec le fil, et le flux attendrait pour toujours.
    fn lancer(&self, connexion: Vec<u8>) {
        let entrepot = Arc::clone(&self.entrepot);
        let dire = self.dire.clone();
        let reveil = Arc::clone(&self.reveil);
        #[cfg(feature = "porte-d-essai")]
        let (lenteur, panne) = (self.lenteur, self.panne);
        tokio::task::spawn_blocking(move || {
            #[cfg(feature = "porte-d-essai")]
            if let Some(lenteur) = lenteur {
                std::thread::sleep(lenteur);
            }
            let resultat = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                #[cfg(feature = "porte-d-essai")]
                match panne {
                    Some(PanneDInstantane::Faute) => return Err(asl_store::Faute::Existe),
                    Some(PanneDInstantane::Panique) => {
                        panic!("panique d'essai pendant la lecture de l'instantané")
                    }
                    None => {}
                }
                entrepot.instantane().map(|cadres| {
                    let octets = cadres.iter().map(Vec::len).sum();
                    (cadres, octets)
                })
            }));
            // La boucle a pu s'arrêter entre-temps : personne n'attend plus.
            let _ = dire.send(Preparation {
                connexion,
                resultat,
            });
            // Déposé AVANT de réveiller : la boucle qui se réveille le trouve.
            reveil.notify_one();
        });
    }
}

/// Ce par quoi le tireur nomme ce qu'il faut fermer ici (`replication.md`
/// §3.3), et qui réveille la boucle en le nommant.
///
/// # POURQUOI CE N'EST PLUS UN SIMPLE `UnboundedSender`
///
/// Jusqu'à la 0.20.0, le tireur déposait dans un canal que `au_tour` drainait
/// — mais `au_tour` ne tourne que lorsque la boucle se réveille : sur une
/// échéance QUIC ou un datagramme. Une connexion dont la clé venait d'être
/// révoquée chez l'autre racine restait donc ouverte ici jusqu'au prochain
/// paquet de n'importe qui — le keepalive du tireur d'en face, dix secondes
/// par défaut. Le dépôt et le réveil sont désormais un seul geste, pour qu'on
/// ne puisse pas faire l'un sans l'autre (décision 28).
#[derive(Clone)]
pub struct Fermetures {
    /// Le canal que `au_tour` draine.
    canal: tokio::sync::mpsc::UnboundedSender<Consigne>,
    /// Le réveil de la boucle ([`Application::reveil`]).
    reveil: Arc<tokio::sync::Notify>,
}

impl Fermetures {
    /// Demande que les connexions de `quoi` tombent ici, et réveille la
    /// boucle pour qu'elle le fasse tout de suite.
    ///
    /// **Déposé AVANT de réveiller** : la boucle qui se réveille le trouve.
    /// Quand le serveur s'éteint, le récepteur est fermé : il n'y a plus
    /// personne pour fermer, et ce n'est pas une faute.
    pub fn fermer(&self, quoi: Identifiant) {
        let _ = self.canal.send(Consigne::Fermer(quoi));
        self.reveil.notify_one();
    }

    /// Demande que la session vivante rangée sous `perdant` passe sous
    /// `gagnant` — le même `(machine, nom)`, dont la réplication vient de
    /// garder l'autre identifiant (0.36.0, décision 69).
    ///
    /// **Par le même canal que les fermetures**, et pour la même raison : le
    /// tireur et les fédérateurs n'ont pas le vivier, la boucle l'a.
    pub fn renommer(&self, perdant: Identifiant, gagnant: Identifiant) {
        let _ = self.canal.send(Consigne::Renommer { perdant, gagnant });
        self.reveil.notify_one();
    }
}

/// Ce que le tireur et les fédérateurs demandent à la boucle.
#[derive(Debug, Clone, Copy)]
enum Consigne {
    /// Fermer les connexions de cette machine ou de cet appareil.
    Fermer(Identifiant),
    /// Déplacer une session vivante d'un `s-…` perdant au gagnant.
    Renommer {
        /// L'identifiant qui a perdu.
        perdant: Identifiant,
        /// Celui qui reste.
        gagnant: Identifiant,
    },
}

/// La voie entre racines, telle que l'exploitant l'a réglée.
///
/// # DEUX CLÉS, CONNUES D'AVANCE, ET AUCUNE LISTE (`replication.md` §2.2)
///
/// Notre clé d'identité signe la preuve de racine que le tireur demande ; la
/// clé de l'autre racine est celle contre laquelle sa preuve se vérifie. L'une
/// sans l'autre a un sens : un annuaire peut avoir une identité et pas de
/// pair — il tourne seul —, et c'est `asl-server` qui refuse un pair sans
/// identité.
#[derive(Clone, Copy)]
pub struct Voie<'a> {
    /// Notre clé d'identité Ed25519, si l'exploitant en a donné une.
    pub identite: Option<&'a CleSecrete>,
    /// La clé d'identité de l'autre racine (`--peer-key`), si elle est réglée.
    pub pair: Option<ClePublique>,
    /// La clé publique de l'exploitant (`--operator-key`), si elle est réglée :
    /// ce contre quoi la signature de `POST /v1/invitations` se vérifie
    /// (`protocole.md` §2.2).
    ///
    /// **Elle vit ici, avec les autres clés que l'exploitant pose dans
    /// `/etc/asl-server/`**, et non dans `Attestations` : elle n'atteste rien,
    /// elle autorise un geste.
    pub exploitant: Option<ClePublique>,
    /// Où dire l'ouverture et la fermeture de chaque sens, un rattrapage avec
    /// son nombre d'opérations, un amorçage avec sa taille — le journal
    /// d'exploitation de `replication.md` §8. **Jamais une opération par
    /// ligne.**
    pub journal: &'a (dyn Fn(&str) + Send + Sync),
    /// L'état de la voie SORTANTE, que le tireur publie et que
    /// `GET /v1/replication` lit — `None` sans tireur.
    pub etat: Option<&'a EtatDeLaVoie>,
}

impl Voie<'static> {
    /// Aucune identité, aucun pair, et rien à dire : un annuaire seul.
    pub const AUCUNE: Self = Self {
        identite: None,
        pair: None,
        exploitant: None,
        journal: &taire,
        etat: None,
    };
}

/// Ne dit rien.
fn taire(_: &str) {}

/// Ce que vit une invitation par défaut, en millisecondes : vingt-quatre
/// heures. Le binaire le règle (`--invitation-ttl`) ; c'est la valeur d'une
/// application montée sans rien dire.
const INVITATION_TTL_DEFAUT_MS: u64 = 24 * 60 * 60 * 1_000;

/// Combien d'échecs d'invitation une adresse peut faire par fenêtre.
const ECHECS_PAR_FENETRE: usize = 5;

/// La fenêtre de la limite de débit, en millisecondes : une minute.
const FENETRE_D_ECHECS_MS: u64 = 60 * 1_000;

/// Les échecs récents de `POST /v1/comptes` sous plate-forme `3`, par adresse.
///
/// # CE QU'ELLE PROTÈGE, ET CE QU'ELLE NE PROTÈGE PAS
///
/// Un code d'invitation fait cinquante bits et vit un jour (`protocole.md`
/// §2.2). Cinquante bits ne se devinent pas — mais c'est la première fois
/// qu'un secret court, SEUL, garde l'entrée du service, et une porte qu'on
/// peut frapper sans fin finit par s'ouvrir. **Cinq échecs par minute et par
/// adresse** : haut pour un humain qui recopie de travers, dérisoire pour qui
/// cherche.
///
/// **Elle ne remplace pas l'entropie du code**, et ne prétend pas le faire :
/// une adresse qui change à chaque essai la contourne, et c'est assumé —
/// cinquante bits tiennent tout seuls contre cela. Elle ferme le cas simple,
/// celui d'une adresse qui martèle.
///
/// **Les succès ne comptent pas** : un code qui marche ne se retente pas.
///
/// Fenêtre glissante, en mémoire. Rien n'est rangé, rien n'est répliqué : voir
/// le champ qui la porte.
struct EchecsParAdresse {
    /// Par adresse, les instants des échecs encore dans la fenêtre.
    vus: std::collections::HashMap<core::net::IpAddr, Vec<u64>>,
}

impl EchecsParAdresse {
    /// Aucun échec connu.
    fn neufs() -> Self {
        Self {
            vus: std::collections::HashMap::new(),
        }
    }

    /// Cette adresse a-t-elle épuisé sa fenêtre ?
    ///
    /// **Elle oublie en même temps qu'elle juge** : ce qui est sorti de la
    /// fenêtre est retiré ici, et une table qui grandirait sans fin n'existe
    /// donc pas.
    fn trop(&mut self, adresse: core::net::IpAddr, maintenant: u64) -> bool {
        let depuis = maintenant.saturating_sub(FENETRE_D_ECHECS_MS);
        let echecs = self.vus.entry(adresse).or_default();
        echecs.retain(|quand| *quand >= depuis);
        if echecs.is_empty() {
            self.vus.remove(&adresse);
            return false;
        }
        echecs.len() >= ECHECS_PAR_FENETRE
    }

    /// Un échec de plus pour cette adresse.
    fn echec(&mut self, adresse: core::net::IpAddr, maintenant: u64) {
        self.vus.entry(adresse).or_default().push(maintenant);
    }
}

/// Le débit des jetons d'écho : **un par seconde et par machine qui
/// demande, dix d'avance** (`protocole.md` §3 quater, « Le jeton »).
///
/// Un seau à la façon de GCRA : pour chaque machine, l'instant théorique où
/// son prochain jeton serait « dû ». Une demande passe si cet instant n'est pas
/// à plus de neuf secondes dans l'avenir — dix jetons d'un coup —, et le
/// repousse d'une seconde. **Par machine qui DEMANDE, jamais par cible** :
/// refuser au nom de la cible dirait qu'elle existe (C9).
///
/// En mémoire, jamais répliqué, oublié au redémarrage — pour la raison de
/// [`EchecsParAdresse`].
struct DebitDeJetons {
    /// Par machine, l'instant théorique du prochain jeton, en millisecondes.
    dus: std::collections::HashMap<Identifiant, u64>,
}

/// Un jeton par seconde.
const JETON_TOUS_LES_MS: u64 = 1_000;

/// Dix d'avance : l'instant dû peut précéder de neuf intervalles.
const JETONS_D_AVANCE: u64 = 10;

/// Au-delà, on oublie les machines dont le seau est plein.
const DEBITS_TENUS_MAX: usize = 4_096;

impl DebitDeJetons {
    /// Aucune machine connue.
    fn neuf() -> Self {
        Self {
            dus: std::collections::HashMap::new(),
        }
    }

    /// Cette machine peut-elle avoir un jeton maintenant ? Si oui, il est
    /// compté.
    fn prendre(&mut self, qui: Identifiant, maintenant: u64) -> bool {
        if self.dus.len() >= DEBITS_TENUS_MAX {
            self.dus.retain(|_, du| *du > maintenant);
        }
        let du = self
            .dus
            .get(&qui)
            .copied()
            .unwrap_or(maintenant)
            .max(maintenant);
        let avance = JETON_TOUS_LES_MS.saturating_mul(JETONS_D_AVANCE.saturating_sub(1));
        if du > maintenant.saturating_add(avance) {
            return false;
        }
        self.dus.insert(qui, du.saturating_add(JETON_TOUS_LES_MS));
        true
    }
}

/// Une trame `DATA` qui porte ces cadres à la suite, sans enveloppe.
///
/// Vide si rien n'est à porter : une trame de zéro octet ne dit rien de plus
/// que son absence.
fn trame_de_donnees(cadres: &[Vec<u8>]) -> Vec<u8> {
    let combien: usize = cadres.iter().map(Vec::len).sum();
    if combien == 0 {
        return Vec::new();
    }
    let mut entete = [0_u8; 16];
    let pose = ams_proto_h3::write_header(
        ams_proto_h3::FrameKind::Data,
        u64::try_from(combien).unwrap_or(u64::MAX),
        &mut entete,
    )
    .unwrap_or(0);
    let mut trame = Vec::with_capacity(pose.saturating_add(combien));
    trame.extend_from_slice(entete.get(..pose).unwrap_or_default());
    for cadre in cadres {
        trame.extend_from_slice(cadre);
    }
    trame
}

/// Le compteur du dernier cadre, tel que son estampille le porte.
///
/// `None` si un cadre ne se relit pas — le journal est corrompu, et le flux se
/// ferme plutôt que de pousser ce qu'on ne sait pas lire.
fn dernier_compteur(cadres: &[Vec<u8>]) -> Option<u64> {
    let dernier = cadres.last()?;
    let (estampille, _, _) = asl_registre::Operation::lire(dernier).ok()?;
    Some(estampille.compteur)
}

/// Ce qui sert une requête : la session décide, l'entrepôt fournit.
///
/// # POURQUOI CE TYPE EXISTE
///
/// `ams_h3::Service` veut un seul objet ; le travail en demande deux. Celui-ci
/// les tient le temps d'une requête, et **c'est lui qui fait le voyage à
/// l'entrepôt** — entre `besoin` et `repondre`, là où l'étage 2 ne peut pas
/// aller.
/// De quoi vérifier une attestation Apple, tel que l'exploitant l'a fourni.
///
/// La racine d'Apple est la même pour tous (`asl_apple::RACINE_APPLE`) ; seuls
/// l'identifiant de l'app et l'environnement viennent du binaire. Absent, aucune
/// attestation Apple ne se vérifie — et un compte qui en déclare une est refusé.
#[derive(Debug, Clone, Copy)]
pub struct ConfigApple<'a> {
    /// L'identifiant de l'app, `<équipe>.<bundle>`.
    pub identifiant_app: &'a str,
    /// L'environnement attendu.
    pub environnement: asl_apple::Environnement,
}

/// De quoi vérifier une attestation de clé Android, tel que l'exploitant l'a
/// fourni (`protocole.md` §2.1, décidé le 2026-09-16 ; C19).
///
/// **Ici, même la racine vient de l'exploitant** : c'est un fichier PEM
/// (`--android-roots`), celle de Google, de GrapheneOS, ou la sienne — aucune
/// n'est dans le binaire. Absent, aucune attestation Android ne se vérifie, et
/// un compte qui en déclare une est refusé.
#[derive(Debug, Clone, Copy)]
pub struct ConfigAndroid<'a> {
    /// Les racines épinglées, en DER, au moins une.
    pub racines: &'a [Vec<u8>],
    /// Le nom de notre paquet, `org.airdesktop.servicelocator`.
    pub paquet: &'a str,
    /// Les empreintes SHA-256 des certificats qui signent nos builds — une au
    /// moins, et **n'importe laquelle suffit** (décision 109).
    ///
    /// Plusieurs, parce qu'une app publiée sur le Play Store est **resignée
    /// par Google** (« Play App Signing ») : la clé de nos builds et celle du
    /// magasin sont deux clés, et les deux sont la nôtre. Chacune reste
    /// épinglée par l'exploitant (`--android-signer`, répétable).
    pub signataires: &'a [[u8; 32]],
}

/// De quoi vérifier les attestations, plate-forme par plate-forme — chacune
/// absente tant que l'exploitant ne l'a pas réglée.
#[derive(Debug, Clone, Copy)]
pub struct Attestations<'a> {
    /// Apple App Attest (`--apple-app`, `--apple-environment`).
    pub apple: Option<ConfigApple<'a>>,
    /// L'attestation de clé d'Android (`--android-roots`, `--android-app`,
    /// `--android-signer`).
    pub android: Option<ConfigAndroid<'a>>,
}

impl Attestations<'static> {
    /// Aucune plate-forme réglée : toute attestation déclarée est refusée.
    pub const AUCUNE: Self = Self {
        apple: None,
        android: None,
    };
}

struct Service<'a> {
    /// Ce qui décide.
    session: &'a mut Session,
    /// Ce que l'annuaire exige d'un appareil qui s'enrôle.
    politique: asl_auth::Politique,
    /// De quoi vérifier les attestations, si l'exploitant l'a fourni.
    attestations: Attestations<'a>,
    /// Le bail qu'on accorde à une annonce servie sur cette requête.
    bail: asl_proto::Bail,
    /// Les pairs qu'une révocation vient de condamner, sur CETTE requête.
    ///
    /// **Ce sont des pairs, pas des connexions** : la requête qui révoque ne
    /// sait pas quelles connexions ce pair tient — c'est `Annuaire` qui les
    /// connaît, et qui traduira. Voir `Annuaire::au_tour`.
    a_fermer: &'a mut Vec<Identifiant>,
    /// Ce que vit une invitation, en millisecondes (`--invitation-ttl`).
    invitation_ttl_ms: u64,
    /// Les échecs récents de `POST /v1/comptes` sous plate-forme `3`, par
    /// adresse (`protocole.md` §2.2).
    echecs_d_invitation: &'a mut EchecsParAdresse,
    /// Le débit des jetons d'écho, par machine qui demande.
    debit_de_jetons: &'a mut DebitDeJetons,
    /// Ce qui se souvient.
    entrepot: &'a Entrepot,
    /// Ce qui vit.
    vivier: &'a mut Vivier,
    /// Ce que les sondes par l'écho ont constaté (décision 92).
    echos: &'a mut crate::sonde::Echos,
    /// L'identifiant local de la connexion, pour attribuer les annonces.
    connexion: Vec<u8>,
    /// De quoi tirer un identifiant de service, si l'annonce en crée un.
    tirer_un_identifiant: &'a (dyn Fn() -> Option<[u8; 16]> + Send + Sync),
    /// Le corps de la requête, pour l'annonce qui doit le décoder.
    corps: Vec<u8>,
    /// Par où les sondes rapportent.
    rapports: tokio::sync::mpsc::UnboundedSender<Verdict>,
    /// Ce qu'une sonde signale après avoir rapporté (décision 28) : sans lui,
    /// le verdict attendrait la prochaine échéance pour être poussé.
    reveil_de_la_boucle: Arc<tokio::sync::Notify>,
    /// Ce que la porte d'essai ajoute avant chaque verdict.
    #[cfg(feature = "porte-d-essai")]
    lenteur_de_sonde: Option<std::time::Duration>,
    /// Où la porte d'essai envoie les sondes par l'écho.
    #[cfg(feature = "porte-d-essai")]
    detour_d_echo: Option<SocketAddr>,
    /// Combien de sondes sont en vol, pour ne pas en lancer sans fin.
    en_vol: &'a mut usize,
    /// D'où l'on VOIT ce pair.
    ///
    /// **C'est le seul fait qu'on ait constaté plutôt qu'entendu**, et c'est ce
    /// qui permet le verdict de NAT : `asl-annuaire` compare cette adresse à
    /// celles que le daemon annonce.
    vu_depuis: asl_proto::VuDepuis,
    /// De quoi tirer un défi, si le noyau en a donné.
    ///
    /// **L'ENTROPIE EST UNE ENTRÉE-SORTIE**, donc elle est ici et pas à
    /// l'étage 2. Le défi est tiré à chaque requête, qu'il serve ou non : le
    /// tirer paresseusement demanderait de savoir d'avance si la session en
    /// aura besoin, ce qui est précisément ce qu'elle seule sait.
    ///
    /// **`None` QUAND LE NOYAU A REFUSÉ**, et surtout pas un défi de repli : un
    /// défi prévisible ne défie personne, et se replier en silence serait pire
    /// que de rendre l'erreur. `asl-session` répond alors `500`.
    defi: Option<Defi>,
    /// La voie entre racines : nos clés, et où dire ce qui s'y passe.
    voie: Voie<'a>,
    /// L'identifiant `n-…` que la clé du pair donne — `None` sans pair.
    pair_attendu: Option<Identifiant>,
    /// Cette connexion tient-elle déjà un flux de la voie ?
    flux_pair_tenu: bool,
    /// Ce que la requête a préparé pour son flux, que la boucle poussera.
    suite: &'a mut Option<SuiteAuPair>,
    /// Ce qu'il reste d'un instantané que cette connexion tire par parts.
    reste_d_instantane: &'a mut Option<VecDeque<Vec<u8>>>,
    /// Ce qui lit un instantané hors de la boucle.
    preparateur: &'a Preparateur,
    /// Le compte dont cette connexion écoute les nouvelles, s'il y en a un.
    nouvelles_de: &'a mut Option<Identifiant>,
    /// Côté racine : l'état que les annuaires locaux rapportent.
    etat_federe: &'a mut crate::federation::EtatFedere,
    /// Combien de temps on le croit, en microsecondes.
    expiration_federee_us: u64,
    /// Les comptes qu'une autorisation écrite sur CETTE requête doit
    /// réveiller. `Annuaire::au_tour` les verse aux flux des nouvelles et au
    /// réveilleur — jamais ici : la boucle ne fait pas d'appel sortant.
    a_reveiller: &'a mut Vec<Identifiant>,
    /// **Cet annuaire est-il LOCAL ?** (décision 62) Alors ce qui relève des
    /// racines — comptes, appareils, domaines, droits… — leur est renvoyé par
    /// `421`, avant toute lecture.
    local: bool,
    /// Côté annuaire local : ce qu'il a conclu de sa paire, pour
    /// `GET /v1/version` (0.36.0, décision 70).
    paire: Option<asl_api::annuaire::EtatDePaire>,
}

impl ams_h3::Service for Service<'_> {
    fn serve<'o>(
        &mut self,
        tete: &RequestHead<'_>,
        corps: &[u8],
        sortie: &'o mut [u8],
    ) -> Reponse<'o> {
        let besoin = if self.local {
            asl_session::besoin_d_un_annuaire_local(self.session, tete, corps)
        } else {
            asl_session::besoin(self.session, tete, corps)
        };
        self.corps = corps.to_vec();
        let trouvaille = self.chercher(&besoin);
        let reponse = asl_session::repondre(self.session, &besoin, &trouvaille, self.defi, sortie);
        // **UNE LIGNE PAR JETON DÉLIVRÉ** (décision 91) : qui, pour quelle
        // machine, jusqu'à quand. La décision est celle de l'étage 2, et
        // c'est sa réponse qui dit si le jeton est sorti.
        if let (Besoin::JetonEcho { machine }, Trouvaille::JetonEcho(quoi)) = (&besoin, &trouvaille)
            && reponse.status() == ams_proto_http::StatusCode::OK
        {
            (self.voie.journal)(&format!(
                "jeton d'écho délivré : {} pour {machine}, jusqu'à {}",
                quoi.jeton.sondeur(),
                quoi.jeton.expire_a()
            ));
        }
        reponse
    }
}

impl Service<'_> {
    /// Va chercher ce que la session a demandé.
    ///
    /// # UNE FAUTE DE L'ENTREPÔT REND `Rien`, ET IL FAUT LE DIRE
    ///
    /// Une base qui refuse et un compte qui n'existe pas donnent la même
    /// réponse : `404`. **Ce n'est pas satisfaisant**, et c'est délibéré tant
    /// qu'il n'y a pas de journal d'exploitation : distinguer les deux dans la
    /// RÉPONSE dirait à un inconnu que notre base a un problème, et c'est
    /// précisément ce qu'on ne veut pas lui apprendre. La distinction ira au
    /// journal, quand il existera.
    fn chercher(&mut self, besoin: &Besoin<'_>) -> Trouvaille {
        match besoin {
            Besoin::Deja(_) | Besoin::DefiATirer => Trouvaille::Rien,

            // **C'EST ICI QUE L'ANNONCE VIT.** Voir `annoncer`.
            // **C'EST LE SEUL BESOIN QUE L'ÉTAGE 3 SATISFAIT SANS RIEN LIRE.**
            // Le fait demandé n'est ni dans l'entrepôt ni dans la requête : il
            // est dans la socket, et seul cet étage la tient.
            Besoin::OuSuisJeVu => Trouvaille::VuDepuis(self.vu_depuis),
            // **LA VERSION DU WORKSPACE, EN LOCKSTEP** : toutes les crates la
            // partagent (`Cargo.toml`), donc celle-ci est celle du binaire, et
            // `scripts/check-version.sh` tient l'égalité.
            // **ET LA POSTURE AVEC ELLE** (2026-09-24) : elle vient du
            // réglage, que seul cet étage tient, et une application doit
            // pouvoir demander un code d'invitation AVANT d'essuyer un refus.
            // **ET LA PAIRE, CHEZ UN MEMBRE** (0.36.0, décision 70) : ce que
            // les fédérateurs ont conclu des racines et de `--peer`.
            Besoin::Version => {
                Trouvaille::Version(env!("CARGO_PKG_VERSION"), self.politique, self.paire)
            }

            // **UNE MACHINE D'UN DOMAINE CONFIÉ S'ANNONCE AILLEURS** (0.28.0) :
            // `421`, avec l'annuaire local et où le joindre. Sa machine est
            // rangée ici — c'est ici qu'elle s'enrôle —, mais ses services
            // vivent chez lui.
            // **LE NOM RÉSERVÉ D'ABORD** (0.38.0, décision 73) : personne
            // n'annonce `asl-directory`, ni ici ni chez un annuaire local.
            // `403`, le refus d'une annonce, et une ligne au journal.
            Besoin::Annoncer | Besoin::AnnoncerEnRepli => {
                if let Some(qui) = self.annonce_reservee() {
                    (self.voie.journal)(&format!(
                        "annonce refusée : {qui} annonce « {} », un nom réservé — les racines \
                         le synthétisent pour chaque annuaire local (décision 73)",
                        asl_proto::NOM_ASL_DIRECTORY
                    ));
                    return Trouvaille::Refus;
                }
                let qui = self.session.machine();
                match qui.and_then(|qui| self.annonce_mal_adressee(qui)) {
                    // **LE REPLI AUX RACINES** (0.52.0, décision 113) : la
                    // machine dit que l'annuaire local ne lui répond pas, et
                    // son domaine le permet — le bail se tient ici, le temps
                    // qu'il revienne. Sinon, le `421`, comme toujours.
                    Some(_)
                        if matches!(besoin, Besoin::AnnoncerEnRepli)
                            && qui.is_some_and(|qui| self.repli_permis(qui)) =>
                    {
                        if let Some(qui) = qui {
                            (self.voie.journal)(&format!(
                                "repli aux racines : {qui} tient son bail ici — l'annuaire local de \
                                 son domaine ne lui répond pas, et le domaine le permet \
                                 (roots_fallback, décision 113)"
                            ));
                        }
                        let Some(corps) = self.annoncer() else {
                            return Trouvaille::Rien;
                        };
                        // **LA MARQUE DU REPLI** : c'est elle, et non la seule
                        // présence au vivier, qui fait lire ce bail ici.
                        let mut tampons = asl_proto::cadrage::TamponsReponse::nouveaux();
                        if let Ok(lue) = asl_proto::Reponse::decoder(&corps, &mut tampons) {
                            self.vivier.marquer_en_repli(lue.service);
                        }
                        Trouvaille::Annoncee(corps)
                    }
                    Some(ailleurs) => Trouvaille::Ailleurs(ailleurs),
                    None => self
                        .annoncer()
                        .map_or(Trouvaille::Rien, Trouvaille::Annoncee),
                }
            }
            // ── LA VOIE DE L'ANNUAIRE LOCAL (0.28.0) ─────────────────────
            Besoin::MachinesFederees { apres } => self.rassembler_les_machines_federees(*apres),
            Besoin::EtatFedere { entrees } => self.ranger_un_etat_federe(entrees),
            Besoin::PublierLocateurs { corps } => self.publier_mes_locateurs(corps),
            Besoin::DeclarerPaire { pair, adresses } => self.declarer_ma_paire(*pair, *adresses),
            // **LA LISTE EMBARQUÉE, TELLE QUELLE** (décision 56) : la clé
            // voyage avec l'identifiant, et c'est la connexion vérifiée par
            // clé qui la signe.
            Besoin::Racines | Besoin::AuxRacines => {
                Trouvaille::Racines(crate::racines::racines_encodees())
            }

            // **LA CLÉ VIENT DE L'ENREGISTREMENT DE LA MACHINE**, et rien
            // d'autre : une machine inconnue, une clé illisible et une
            // signature fausse donnent le même refus, et c'est `asl-session`
            // qui le compose.
            // **DEUX GENRES PROUVENT UNE CLÉ ICI** : une machine, ou un
            // appareil. Le genre de l'identifiant dit dans quelle table
            // chercher, et il vient de la SIGNATURE — `asl-session` l'a lu du
            // corps, mais c'est le message signé qui le rend contraignant.
            Besoin::ClePourPreuve { machine: qui, .. } => match qui.genre() {
                // **L'AUTRE RACINE NE VIENT PAS DE L'ENTREPÔT** : sa clé est
                // celle de `--peer-key`, une seule, et `asl_auth::decider_pair`
                // dit si le `n-…` présenté est le sien. Un autre rend le refus
                // d'une clé inconnue (`protocole.md` §3 bis).
                // **OU UN ANNUAIRE LOCAL ACCEPTÉ** (0.28.0) : sa clé vient des
                // inscriptions, et ce qu'elle ouvre est sa voie à lui, jamais
                // celle entre racines (`CleTrouvee::AnnuaireLocal`).
                asl_id::Genre::Annuaire => match self.voie.pair {
                    Some(cle) if asl_auth::decider_pair(*qui, self.pair_attendu).permet() => {
                        Trouvaille::Cle(CleTrouvee::Racine(cle))
                    }
                    _ => match self.entrepot.membre_d_annuaire(*qui).ok().flatten() {
                        Some(lu) if lu.etat == asl_store::EtatDInscription::Acceptee => {
                            match ClePublique::depuis_octets(lu.cle) {
                                Ok(cle) => Trouvaille::Cle(CleTrouvee::AnnuaireLocal(cle)),
                                Err(_) => Trouvaille::Rien,
                            }
                        }
                        _ => Trouvaille::Rien,
                    },
                },
                // **UN APPAREIL SIGNE EN P-256**, et sa clé rangée fait 33
                // octets. La lire comme un Ed25519 échouerait, et une panne de
                // courbe se lirait comme une clé fausse.
                //
                // **ET IL DOIT ÊTRE VIVANT** : un appareil révoqué, ou
                // `attendue` — apporté sous une posture exigée, pas encore
                // attesté (`protocole.md` §2.2, 2026-09-21) —, n'est pas
                // entré, et sa preuve nue rend le même `401` qu'une clé
                // inconnue. Sa chaîne passe par `POST /v1/attestation`.
                asl_id::Genre::Appareil => match self.entrepot.appareil(*qui).ok().flatten() {
                    Some(appareil)
                        if !appareil.revoque()
                            && appareil.atteste != asl_registre::Attestation::Attendue =>
                    {
                        match CleAppareil::depuis_octets(appareil.cle) {
                            Ok(cle) => Trouvaille::Cle(CleTrouvee::Appareil(cle)),
                            Err(_) => Trouvaille::Rien,
                        }
                    }
                    _ => Trouvaille::Rien,
                },
                // **UNE MACHINE SANS CLÉ NE PROUVE RIEN.** Elle est déclarée et
                // pas encore enrôlée ; c'est `None`, et non trente-deux zéros
                // dont n'importe qui forgerait la signature.
                _ => match self
                    .entrepot
                    .machine(*qui)
                    .ok()
                    .flatten()
                    .and_then(|m| m.cle)
                {
                    Some(liee) => match ClePublique::depuis_octets(liee.cle) {
                        Ok(cle) => Trouvaille::Cle(CleTrouvee::Machine(cle)),
                        Err(_) => Trouvaille::Rien,
                    },
                    None => Trouvaille::Rien,
                },
            },
            // **UN COMPTE EFFACÉ EST UN INCONNU** (`protocole.md` §2.2) : le
            // même `404` qu'un identifiant qui n'a jamais existé.
            Besoin::Compte(qui) => match self.entrepot.compte_vivant(*qui) {
                Ok(Some(compte)) => Trouvaille::Compte {
                    qui: *qui,
                    alias: compte.alias,
                },
                Ok(None) | Err(_) => Trouvaille::Rien,
            },
            // ── LA RÉSOLUTION : QUATRE LECTURES, ET TOUTES OU AUCUNE ──────
            //
            // Décider avec trois sur quatre n'aurait pas de sens : si l'une
            // manque, on rend `Rien`, et `asl-session` répond `404` — le même
            // `404` qu'un refus, pour que rien ne dise à qui essaie ce qui
            // existe.
            Besoin::Ou { machine, service } => self
                .rassembler(*machine, service)
                .map_or(Trouvaille::Rien, Trouvaille::Resolution),
            // **LE JETON D'ÉCHO** (décision 91) : voir `delivrer_un_jeton`.
            Besoin::JetonEcho { machine } => self.delivrer_un_jeton(*machine),
            // **L'`asl-directory`** (0.38.0) : synthétisé de l'inscription,
            // des voies ouvertes et du cercle — voir `rassembler_un_annuaire`.
            Besoin::OuAnnuaire { annuaire } => self.rassembler_un_annuaire(*annuaire),

            // ── LES VERBES DE LISTE ─────────────────────────────────────
            //
            // **ON RASSEMBLE TOUT, ET L'ÉTAGE 2 ÉCARTE.** Filtrer ici mettrait
            // « un service ne se rend qu'à qui y a droit » à deux endroits, et
            // c'est celle qu'on oublie de corriger qui laisse passer.
            Besoin::OuParNom { service } => {
                Trouvaille::Resolutions(self.rassembler_par_nom(service))
            }
            Besoin::ServicesDeMachine { machine } => self.rassembler_les_services(*machine),
            Besoin::MesMachines => self.rassembler_les_machines(),
            Besoin::MesAppareils => self.rassembler_les_appareils(),
            Besoin::MesAutorisations => self.rassembler_les_autorisations(),
            Besoin::MachinesDe { compte } => self.rassembler_les_machines_de(*compte),
            Besoin::Moi => self.qui_je_suis(),
            Besoin::AppareilsDuProprietaire => self.rassembler_les_appareils_du_proprietaire(),
            // **RIEN À CHERCHER** : ouvrir le flux ne dépend d'aucun état, et
            // ce qui s'y écrira ensuite n'est pas une réponse à une requête.
            Besoin::EcouterLesPoussees => Trouvaille::Rien,
            // **LES NOUVELLES, ELLES, RAPPORTENT UN FAIT** : le compte de
            // l'appareil, s'il est encore vivant — c'est lui que le flux
            // écoutera —, et si cette connexion en tient déjà un.
            Besoin::EcouterLesNouvelles => {
                if self.nouvelles_de.is_some() {
                    Trouvaille::Conflit
                } else if let Some(compte) = self.compte_de_la_connexion() {
                    *self.nouvelles_de = Some(compte);
                    Trouvaille::Fait
                } else {
                    Trouvaille::Rien
                }
            }

            // ── CE QUI CRÉE ─────────────────────────────────────────────
            //
            // **TOUT SE PASSE ICI**, et rien à l'étage 2 : créer, c'est écrire,
            // et tirer un identifiant, c'est lire l'entropie du noyau. Ce que
            // `asl-session` a fait avant, elle, est ce qu'elle seule pouvait
            // faire : vérifier une preuve contre le défi de cette connexion.
            Besoin::PreuveRefusee => Trouvaille::Rien,
            Besoin::CreerCompte {
                cle,
                plateforme,
                attestation,
                defi_attestation,
                defi_attestation_de_cle,
            } => self.creer_un_compte(
                cle,
                *plateforme,
                attestation,
                defi_attestation,
                defi_attestation_de_cle,
            ),
            Besoin::CreerAppareil { cle } => self.creer_un_appareil(cle),
            Besoin::AttesterAppareil {
                appareil,
                preuve,
                plateforme,
                attestation,
            } => self.attester_un_appareil(*appareil, preuve, *plateforme, attestation),
            Besoin::CreerMachine { nom, capacites } => self.creer_une_machine(*nom, *capacites),
            Besoin::ModifierMachine {
                machine,
                nom,
                capacites,
            } => self.modifier_une_machine(*machine, *nom, *capacites),
            Besoin::NouveauCode { machine } => self.emettre_un_code(*machine),
            Besoin::EmettreInvitation { defi, signature } => {
                self.emettre_une_invitation(defi, signature)
            }
            Besoin::Enroler { empreinte, cle } => self.enroler(empreinte, cle),
            Besoin::Autoriser {
                a,
                portee,
                etiquette,
            } => self.autoriser(*a, *portee, etiquette),

            // ── CE QUI RETIRE ───────────────────────────────────────────
            Besoin::PoserPointDePoussee {
                appareil,
                point,
                cle,
                secret,
            } => self.poser_un_point(*appareil, point, *cle, *secret),
            Besoin::PoserDescription {
                appareil,
                systeme,
                modele,
            } => self.poser_une_description(*appareil, *systeme, modele),
            Besoin::RevoquerAppareil { appareil } => self.revoquer_un_appareil(*appareil),
            Besoin::RevoquerCleMachine { machine } => self.revoquer_une_cle(*machine),
            Besoin::RevoquerAutorisation { autorisation } => {
                self.revoquer_une_autorisation(*autorisation)
            }
            Besoin::PoserAlias { alias } => self.poser_l_alias(Some(*alias)),
            Besoin::RetirerAlias => self.poser_l_alias(None),
            Besoin::EffacerMonCompte => self.effacer_mon_compte(),

            // ── LES DOMAINES (`h3/domaines.rs`) ─────────────────────────
            Besoin::MesDomaines => self.rassembler_mes_domaines(),
            Besoin::CreerDomaine { alias } => self.creer_un_domaine(*alias),
            Besoin::ChercherDomaines { alias } => self.chercher_des_domaines(alias),
            Besoin::LireDomaine { domaine } => self.lire_un_domaine(*domaine),
            Besoin::SupprimerDomaine { domaine } => self.supprimer_un_domaine(*domaine),
            Besoin::PoserAliasDeDomaine { domaine, alias } => {
                self.poser_l_alias_de_domaine(*domaine, *alias)
            }
            Besoin::RattacherMachine { machine, domaine } => {
                self.rattacher_une_machine(*machine, *domaine)
            }
            Besoin::PoserAliasDeMachine { machine, alias } => {
                self.poser_l_alias_de_machine(*machine, *alias)
            }

            // ── LES GROUPES (`h3/groupes.rs`) ───────────────────────────
            Besoin::MesGroupes => self.rassembler_mes_groupes(),
            Besoin::CreerGroupe { domaine, etiquette } => {
                self.creer_un_groupe(*domaine, *etiquette)
            }
            Besoin::LireGroupe { groupe } => self.lire_un_groupe(*groupe),
            Besoin::EtiqueterGroupe { groupe, etiquette } => {
                self.etiqueter_un_groupe(*groupe, *etiquette)
            }
            Besoin::SupprimerGroupe { groupe } => self.supprimer_un_groupe(*groupe),
            Besoin::AjouterMembre { groupe, compte } => self.ajouter_un_membre(*groupe, *compte),
            Besoin::RetirerMembre { groupe, compte } => self.retirer_un_membre(*groupe, *compte),

            // ── LES DROITS (`h3/droits.rs`) ─────────────────────────────
            Besoin::MesDroits => self.rassembler_mes_droits(),
            Besoin::AccorderDroit {
                groupe,
                element,
                droits,
                etiquette,
            } => self.accorder_un_droit(*groupe, *element, *droits, *etiquette),
            Besoin::RetirerDroit { droit } => self.retirer_un_droit(*droit),
            Besoin::ChangerLesAdministrateurs {
                defi,
                signature,
                compte,
                nomme,
            } => self.changer_les_administrateurs(defi, signature, *compte, *nomme),

            // ── LES ANNUAIRES LOCAUX (`h3/annuaires.rs`, 0.27.0) ────────────
            Besoin::MesAnnuaires => self.rassembler_mes_annuaires(),
            Besoin::DeclarerAnnuaire { annuaire, adresse } => {
                self.declarer_un_annuaire(*annuaire, *adresse)
            }
            Besoin::RetirerAnnuaire { annuaire, membre } => {
                self.retirer_un_annuaire(*annuaire, *membre)
            }
            Besoin::PresenterInscription { empreinte, cle } => {
                self.presenter_une_inscription(*empreinte, cle)
            }
            Besoin::EtatDInscription { cle } => self.lire_l_etat_d_une_inscription(cle),
            Besoin::InscriptionsEnAttente => self.rassembler_les_inscriptions_en_attente(),
            Besoin::DeciderInscription { membre, accepte } => {
                self.decider_d_une_inscription(*membre, *accepte)
            }
            Besoin::ConfierDomaine {
                domaine,
                annuaire,
                repli_aux_racines,
            } => self.confier_un_domaine(*domaine, *annuaire, *repli_aux_racines),

            // ── LA VOIE ENTRE RACINES ───────────────────────────────────
            //
            // **LA CLÉ D'IDENTITÉ VIT ICI, ET C'EST ICI QU'ON SIGNE.** Sous
            // le domaine propre de la preuve de racine, avec la liaison de
            // CETTE connexion — celle que le tireur a dérivée de son côté.
            Besoin::ProuverLaRacine { defi } => match self.voie.identite {
                Some(cle) => {
                    let (racine, signature) = cle.prouver_la_racine(defi, self.session.liaison());
                    Trouvaille::PreuveDeRacine { racine, signature }
                }
                None => Trouvaille::Rien,
            },
            Besoin::LireLesOperations { apres } => self.ouvrir_les_operations(*apres),
            Besoin::LireLInstantane => self.ouvrir_l_instantane(),
            // **L'ÉTAT SE LIT AU MOMENT DE LA REQUÊTE, ET NULLE PART N'EST
            // RECOPIÉ** : le compteur et le curseur viennent de l'entrepôt,
            // le seul fait qu'il ne tient pas — la connexion sortante est-elle
            // ouverte — vient du tireur (`EtatDeLaVoie`). Sans pair, « seule ».
            Besoin::EtatDeLaReplication => match self.entrepot.compteur() {
                Ok(compteur) => Trouvaille::Replication(EtatDeLaReplication {
                    compteur,
                    // Rangé, donc juste après un redémarrage comme après un
                    // amorçage — là où `derniere_operation` ne serait qu'un
                    // majorant.
                    ecrit: self.entrepot.ecrit().unwrap_or(0),
                    voie: self.pair_attendu.map(|pair| VoieVersLePair {
                        pair,
                        ouverte: self.voie.etat.is_some_and(EtatDeLaVoie::ouverte),
                        applique: self.entrepot.curseur(pair).unwrap_or(0),
                        echecs: self.voie.etat.map_or(0, EtatDeLaVoie::echecs),
                    }),
                }),
                Err(_) => Trouvaille::Rien,
            },

            Besoin::CompteParAlias(alias) => match core::str::from_utf8(alias.octets())
                .ok()
                .map(|texte| self.entrepot.compte_par_alias(texte))
                .unwrap_or(Ok(None))
            {
                Ok(Some(qui)) => match self.entrepot.compte(qui) {
                    Ok(Some(compte)) => Trouvaille::Compte {
                        qui,
                        alias: compte.alias,
                    },
                    // **L'INDEX DÉSIGNE UN COMPTE QUI N'EXISTE PAS.** C'est une
                    // incohérence de la base, pas une requête fautive ; on rend
                    // `404` plutôt que d'inventer un compte vide.
                    Ok(None) | Err(_) => Trouvaille::Rien,
                },
                Ok(None) | Err(_) => Trouvaille::Rien,
            },
        }
    }
}

impl Service<'_> {
    /// Le compte au nom duquel cette connexion agit.
    ///
    /// **C'est l'APPAREIL qui a prouvé sa clé qui le désigne**, jamais ce
    /// qu'une requête a nommé. C10 tient par là : aucun verbe d'administration
    /// ne prend un compte en paramètre.
    fn compte_de_la_connexion(&self) -> Option<Identifiant> {
        let appareil = self.session.appareil()?;
        self.entrepot
            .appareil(appareil)
            .ok()
            .flatten()
            // **UN APPAREIL RÉVOQUÉ N'AGIT PLUS**, même sur une connexion qu'il
            // avait authentifiée avant. La connexion est fermée par ailleurs,
            // mais s'en remettre à cette fermeture seule ferait dépendre une
            // règle d'autorisation du bon déroulement d'un tour de boucle.
            .filter(|rangee| !rangee.revoque())
            .map(|rangee| rangee.proprietaire)
    }

    /// Tire un identifiant de ce genre.
    fn un_identifiant(&self, genre: asl_id::Genre) -> Option<Identifiant> {
        Some(Identifiant::depuis_entropie(
            genre,
            (self.tirer_un_identifiant)()?,
        ))
    }

    /// Crée un compte et enrôle l'appareil qui vient de prouver sa clé.
    fn creer_un_compte(
        &mut self,
        cle: &CleAppareil,
        plateforme: PlateformeAttestation,
        attestation: &[u8],
        defi_attestation: &[u8],
        defi_attestation_de_cle: &[u8],
    ) -> Trouvaille {
        // **LA POSTURE `invitation` A SON PROPRE CHEMIN**, parce que la
        // consommation du code et la création du compte sont UNE transaction
        // (`protocole.md` §2.2) : deux appels laisseraient un compte sans
        // porte, ou deux comptes sur un code.
        if plateforme == PlateformeAttestation::Invitation
            || self.politique == asl_auth::Politique::Invitation
        {
            return self.creer_un_compte_sur_invitation(cle, plateforme, attestation);
        }
        // **L'ATTESTATION, D'ABORD.** Elle est ce qui garde ce chemin : il
        // n'exige aucune signature de compte, puisqu'il n'y a pas encore de
        // compte. Un refus ici est `Refus` (403), pas `Rien` (500) : la règle a
        // tranché, ce n'est pas une panne.
        let atteste = match self.verifier_l_attestation(
            plateforme,
            attestation,
            defi_attestation,
            defi_attestation_de_cle,
            cle,
        ) {
            Some(atteste) => atteste,
            None => return Trouvaille::Refus,
        };
        let prouvee = atteste != asl_registre::Attestation::Aucune;
        if asl_auth::decider_attestation(prouvee, self.politique) == asl_auth::Decision::Refuser {
            return Trouvaille::Refus;
        }
        let (Some(compte), Some(appareil)) = (
            self.un_identifiant(asl_id::Genre::Utilisateur),
            self.un_identifiant(asl_id::Genre::Appareil),
        ) else {
            return Trouvaille::Rien;
        };

        if self
            .entrepot
            .creer_compte(compte, asl_registre::Provenance::Ici, None)
            .is_err()
        {
            return Trouvaille::Rien;
        }
        // **CE SOUS QUOI IL EST RÉELLEMENT ENTRÉ**, pour qu'on sache plus tard,
        // compte par compte, qui a été attesté et qui non — le jour où l'on
        // resserre la posture.
        if self
            .entrepot
            .creer_appareil(
                appareil,
                asl_registre::Provenance::Ici,
                compte,
                cle.octets(),
                atteste,
            )
            .is_err()
        {
            return Trouvaille::Rien;
        }
        Trouvaille::CompteCree { compte, appareil }
    }

    /// Ouvre un compte sur une invitation (`protocole.md` §2.2).
    ///
    /// # L'ORDRE, ET IL NE SE NÉGOCIE PAS
    ///
    /// La possession de la clé est déjà prouvée — l'étage 2 l'a faite. Ici :
    /// la limite de débit, puis le code, puis **une transaction** qui crée le
    /// compte, enrôle l'appareil sous `invitation` et supprime l'empreinte.
    ///
    /// **`403` pour un code absent, expiré ou déjà consommé — le même refus
    /// pour les trois.** Distinguer « ce code n'existe pas » de « ce code a
    /// servi » dirait à qui essaie des codes lesquels ont existé.
    ///
    /// Sous une posture qui n'est pas `invitation`, une plate-forme `3` est
    /// refusée : une racine qui n'invite pas n'a pas de code à reconnaître.
    /// Et sous la posture `invitation`, une plate-forme qui n'est pas `3` est
    /// refusée aussi — il n'y a pas d'autre entrée.
    fn creer_un_compte_sur_invitation(
        &mut self,
        cle: &CleAppareil,
        plateforme: PlateformeAttestation,
        code: &[u8],
    ) -> Trouvaille {
        let dire = |cause: &str| {
            (self.voie.journal)(&format!("invitation refusée : {cause}"));
        };
        if self.politique != asl_auth::Politique::Invitation {
            dire("la posture de cette racine n'est pas `invitation`");
            return Trouvaille::Refus;
        }
        if plateforme != PlateformeAttestation::Invitation {
            dire("sous cette posture, seule la plate-forme 3 entre");
            return Trouvaille::Refus;
        }
        // **LA LIMITE DE DÉBIT, AVANT DE REGARDER LE CODE** : elle garde la
        // porte, et regarder d'abord donnerait un oracle à qui martèle.
        let adresse = self.vu_depuis.adresse;
        let maintenant_ms = maintenant().saturating_div(1_000);
        if self.echecs_d_invitation.trop(adresse, maintenant_ms) {
            (self.voie.journal)(&format!(
                "invitation refusée : trop d'essais depuis {adresse}"
            ));
            return Trouvaille::TropDEssais;
        }
        let Ok(texte) = core::str::from_utf8(code) else {
            self.echecs_d_invitation.echec(adresse, maintenant_ms);
            dire(&format!("le code n'est pas lisible, depuis {adresse}"));
            return Trouvaille::Refus;
        };
        let Ok(invitation) = asl_cle::CodeInvitation::analyser(texte) else {
            self.echecs_d_invitation.echec(adresse, maintenant_ms);
            dire(&format!(
                "le code n'a pas la forme attendue, depuis {adresse}"
            ));
            return Trouvaille::Refus;
        };
        let (Some(compte), Some(appareil)) = (
            self.un_identifiant(asl_id::Genre::Utilisateur),
            self.un_identifiant(asl_id::Genre::Appareil),
        ) else {
            return Trouvaille::Rien;
        };
        match self.entrepot.creer_compte_sur_invitation(
            compte,
            appareil,
            cle.octets(),
            &invitation.empreinte(),
            maintenant_ms,
        ) {
            // **LE CODE N'EST JAMAIS DIT AU JOURNAL**, ni son empreinte :
            // l'adresse suffit à l'exploitant (`protocole.md` §2.2).
            Ok(false) => {
                self.echecs_d_invitation.echec(adresse, maintenant_ms);
                dire(&format!(
                    "code inconnu, expiré ou déjà servi, depuis {adresse}"
                ));
                Trouvaille::Refus
            }
            Ok(true) => {
                (self.voie.journal)(&format!(
                    "invitation consommée : compte {compte} ouvert, appareil {appareil}"
                ));
                Trouvaille::CompteCree { compte, appareil }
            }
            Err(_) => Trouvaille::Rien,
        }
    }

    /// Vérifie l'attestation, et rend SOUS QUOI l'appareil est entré.
    ///
    /// `None` est un REFUS — la plate-forme est déclarée mais l'attestation ne
    /// prouve rien : elle ne vérifie pas, ou l'annuaire n'a pas de quoi la
    /// vérifier (pas de configuration pour cette plate-forme), ou c'est une
    /// plate-forme qu'on ne sert pas encore (l'invitation). `Some(Aucune)` est
    /// le cas franc où l'application n'a rien présenté ; c'est alors à
    /// `decider_attestation` de dire si l'annuaire l'accepte.
    ///
    /// **Chaque refus est dit au journal d'exploitation, avec sa cause** — et
    /// sans l'attestation elle-même : la cause suffit à l'exploitant, et une
    /// chaîne de certificats n'a rien à faire dans un journal.
    fn verifier_l_attestation(
        &self,
        plateforme: PlateformeAttestation,
        attestation: &[u8],
        defi_attestation: &[u8],
        defi_attestation_de_cle: &[u8],
        cle: &CleAppareil,
    ) -> Option<asl_registre::Attestation> {
        let dire = |cause: &str| {
            (self.voie.journal)(&format!("attestation refusée : {cause}"));
        };
        match plateforme {
            PlateformeAttestation::Aucune => Some(asl_registre::Attestation::Aucune),
            PlateformeAttestation::Apple => {
                // La clé de l'appareil est SANS emploi dans la vérification
                // elle-même : le défi la porte déjà
                // (`asl_cle::message_d_attestation`), et c'est ce défi
                // qu'`asl_apple` recompose dans le nonce.
                let Some(config) = self.attestations.apple else {
                    dire("Apple, sans --apple-app ni --apple-environment");
                    return None;
                };
                // **`maintenant()` EST EN MICROSECONDES, ET LES VÉRIFICATEURS
                // VEULENT DES SECONDES.** Jusqu'en 0.8.2, la division était par
                // mille : l'instant tombait en l'an 58 000, et toute chaîne
                // d'Apple aurait été refusée « expirée » — ce que le premier
                // iPhone aurait découvert. Corrigé avec Android, qui prend le
                // même instant.
                let attendu = asl_apple::Attendu {
                    racine: asl_apple::RACINE_APPLE,
                    defi: defi_attestation,
                    identifiant_app: config.identifiant_app,
                    environnement: config.environnement,
                    maintenant: maintenant().saturating_div(1_000_000),
                };
                match asl_apple::verifier(attestation, &attendu) {
                    Ok(_) => Some(asl_registre::Attestation::Apple),
                    Err(refus) => {
                        dire(&format!("Apple, {refus}"));
                        None
                    }
                }
            }
            // **L'ATTESTATION DE CLÉ D'ANDROID** (`protocole.md` §2.1, C19) :
            // le défi posé à la génération de la clé est le SHA-256 de
            // `message_d_attestation_de_cle(défi, liaison)` — SANS la clé,
            // qui n'existe pas encore quand le défi est posé ; c'est le
            // certificat qui la porte, et `asl_keystore` compare la feuille à
            // `cle`. Jusqu'en 0.9.0, ce code prenait le message d'App Attest,
            // qui contient la clé : impossible à poser à la génération.
            PlateformeAttestation::Android => {
                let Some(config) = self.attestations.android else {
                    dire("Android, sans --android-roots, --android-app ni --android-signer");
                    return None;
                };
                let racines: Vec<&[u8]> = config.racines.iter().map(Vec::as_slice).collect();
                let defi = Sha256::digest(defi_attestation_de_cle);
                let attendu = asl_keystore::Attendu {
                    racines: &racines,
                    defi: &defi,
                    cle: &cle.octets(),
                    paquet: config.paquet,
                    empreintes: config.signataires,
                    maintenant: maintenant().saturating_div(1_000_000),
                };
                match asl_keystore::verifier(attestation, &attendu) {
                    Ok(_) => Some(asl_registre::Attestation::Android),
                    Err(refus) => {
                        dire(&format!("Android, {refus}"));
                        None
                    }
                }
            }
            // **UNE INVITATION N'ATTESTE PAS UNE CLÉ, ELLE OUVRE UNE PORTE.**
            // Servie depuis 0.14.0, mais seulement à la création d'un compte
            // (`POST /v1/comptes`, qui a son propre chemin) : ici, on juge la
            // chaîne d'un appareil qui REJOINT, et un code d'invitation n'en
            // est pas une. La table des postures le dit — sous `invitation`,
            // un appareil qui rejoint entre `aucune`, parce qu'il est voulu
            // par un appareil du compte, et c'est la seule caution que cette
            // posture connaisse (`protocole.md` §2.2).
            PlateformeAttestation::Invitation => {
                dire("un code d'invitation n'atteste pas un appareil qui rejoint");
                None
            }
        }
    }

    /// Enrôle un appareil de plus sur le compte de cette connexion.
    ///
    /// **SOUS QUOI IL ENTRE DÉPEND DE LA POSTURE** (`protocole.md` §2.2,
    /// « Attester un appareil qui rejoint », 2026-09-21) : `aucune` sous une
    /// posture facultative — une entrée entière, comme avant — ; `attendue`
    /// sous une posture exigée, là où l'on refusait : la clé est apportée,
    /// et l'appareil n'entrera que quand il l'aura prouvée avec sa chaîne,
    /// sur sa propre connexion. Un `201` dans les deux cas — ce que le
    /// nouvel appareil en fait ensuite est à lui.
    fn creer_un_appareil(&self, cle: &CleAppareil) -> Trouvaille {
        let atteste = match asl_auth::decider_attestation(false, self.politique) {
            asl_auth::Decision::Servir => asl_registre::Attestation::Aucune,
            asl_auth::Decision::Refuser => asl_registre::Attestation::Attendue,
        };
        let (Some(compte), Some(appareil)) = (
            self.compte_de_la_connexion(),
            self.un_identifiant(asl_id::Genre::Appareil),
        ) else {
            return Trouvaille::Rien;
        };
        match self.entrepot.creer_appareil(
            appareil,
            asl_registre::Provenance::Ici,
            compte,
            cle.octets(),
            atteste,
        ) {
            Ok(()) => Trouvaille::AppareilCree(appareil),
            Err(_) => Trouvaille::Rien,
        }
    }

    /// Un appareil qui a rejoint prouve sa clé et présente sa chaîne
    /// (`protocole.md` §2.2, « Attester un appareil qui rejoint »).
    ///
    /// # DEUX VÉRIFICATIONS, UNE ÉCRITURE, ET LA TABLE DES POSTURES
    ///
    /// La preuve d'abord — contre la clé RANGÉE, par la session, sur le défi
    /// de cette connexion —, et rien n'est jugé ni écrit si elle ne tient pas.
    /// Puis la chaîne, par `verifier_l_attestation`, exactement comme à la
    /// création d'un compte : même racines, même défi
    /// (`SHA-256(message_d_attestation_de_cle)`), même clé attendue à la
    /// feuille. Puis ce que la posture en fait :
    ///
    /// - facultative : chaîne acceptée, l'appareil passe à `apple`/`android` ;
    ///   refusée, il reste `aucune` et la connexion est authentifiée quand
    ///   même — c'est ce que la posture promet ; le journal dit le refus.
    /// - exigée : acceptée, `attendue` devient prouvé et l'appareil est
    ///   vivant ; refusée, `403`, il reste `attendue`, et cette clé ne
    ///   s'attestera plus — son défi est dépensé.
    ///
    /// Une plate-forme `Aucune` est une preuve nue : servie sous une posture
    /// facultative, `401` sous une posture exigée tant que l'appareil est
    /// `attendue` — la même règle que `POST /v1/defi`.
    ///
    /// **`Rien` est `401`**, pour quatre causes qu'on ne distingue pas —
    /// inconnu, révoqué, compte effacé, signature fausse — et pour une panne
    /// de l'entrepôt, que le journal dit et que la réponse tait.
    fn attester_un_appareil(
        &self,
        appareil: Identifiant,
        preuve: &asl_cle::SignatureAppareil,
        plateforme: PlateformeAttestation,
        attestation: &[u8],
    ) -> Trouvaille {
        let dire = |quoi: &str| {
            (self.voie.journal)(&format!("appareil {appareil} : {quoi}"));
        };
        let Ok(Some(rangee)) = self.entrepot.appareil(appareil) else {
            dire("attestation refusée, appareil inconnu");
            return Trouvaille::Rien;
        };
        if rangee.revoque() {
            dire("attestation refusée, appareil révoqué");
            return Trouvaille::Rien;
        }
        if !matches!(
            self.entrepot.compte_vivant(rangee.proprietaire),
            Ok(Some(_))
        ) {
            dire("attestation refusée, compte effacé");
            return Trouvaille::Rien;
        }
        let Ok(cle) = CleAppareil::depuis_octets(rangee.cle) else {
            dire("attestation refusée, clé rangée illisible");
            return Trouvaille::Rien;
        };
        let Some((defi_attestation, defi_attestation_de_cle)) = self
            .session
            .preuve_d_appareil_et_defis(appareil, &cle, preuve)
        else {
            dire("attestation refusée, preuve fausse ou sans défi");
            return Trouvaille::Rien;
        };

        // **UNE PREUVE NUE SUR CE VERBE VAUT `POST /v1/defi`** : rien à juger,
        // rien à écrire — et un `attendue` n'est pas entré.
        if plateforme == PlateformeAttestation::Aucune {
            return if rangee.atteste == asl_registre::Attestation::Attendue {
                dire("preuve nue, appareil attendu : pas entré");
                Trouvaille::Rien
            } else {
                Trouvaille::AppareilAtteste
            };
        }

        let jugee = self.verifier_l_attestation(
            plateforme,
            attestation,
            &defi_attestation,
            &defi_attestation_de_cle,
            &cle,
        );
        let exigee = self.politique == asl_auth::Politique::AttestationExigee;
        let Some(atteste) = jugee else {
            // `verifier_l_attestation` a déjà dit la cause au journal.
            if exigee {
                dire("chaîne refusée, posture exigée : refusé");
                return Trouvaille::Refus;
            }
            dire("chaîne refusée, posture facultative : reste sans preuve");
            return Trouvaille::AppareilAtteste;
        };
        match self.entrepot.attester_appareil(appareil, atteste) {
            Ok(Some(avant)) => {
                if avant.atteste.prouvee() {
                    dire(&format!(
                        "chaîne acceptée, déjà attesté {}",
                        mot_d_attestation(avant.atteste)
                    ));
                } else {
                    dire(&format!("attesté {}", mot_d_attestation(atteste)));
                }
                Trouvaille::AppareilAtteste
            }
            Ok(None) => {
                dire("attestation refusée, appareil parti entre deux lectures");
                Trouvaille::Rien
            }
            Err(faute) => {
                dire(&format!(
                    "attestation non rangée, l'entrepôt a refusé : {faute}"
                ));
                Trouvaille::Rien
            }
        }
    }

    /// Déclare une machine, et émet son premier code d'enrôlement.
    fn creer_une_machine(
        &self,
        nom: asl_registre::NomRange,
        capacites: asl_api::corps::Capacites,
    ) -> Trouvaille {
        let (Some(compte), Some(machine)) = (
            self.compte_de_la_connexion(),
            self.un_identifiant(asl_id::Genre::Machine),
        ) else {
            return Trouvaille::Rien;
        };
        // **SANS CLÉ**, et c'est l'état d'une machine déclarée : la clé
        // arrivera avec le code, générée sur place.
        if self
            .entrepot
            .creer_machine(
                machine,
                asl_registre::Provenance::Ici,
                compte,
                nom,
                asl_registre::Capacites {
                    annonce: capacites.annonce,
                    lecture: capacites.lecture,
                },
            )
            .is_err()
        {
            return Trouvaille::Rien;
        }
        match self.tirer_un_code(machine) {
            Some((code, expire_a)) => Trouvaille::MachineCreee {
                machine,
                code,
                expire_a,
            },
            None => Trouvaille::Rien,
        }
    }

    /// Change le nom ou les capacités d'une machine qu'on possède.
    ///
    /// # RETIRER LA CAPACITÉ D'ANNONCE FERME LES CONNEXIONS DE CETTE MACHINE
    ///
    /// Sans cette fermeture, le retrait ne retirerait rien : les baux posés
    /// avant vivraient tant que les connexions vivent, et l'annuaire
    /// continuerait de publier les adresses d'une machine à qui l'on vient
    /// d'interdire d'annoncer. **C'est le même geste que la révocation d'une
    /// clé**, pour la même raison, et il partage la même file.
    ///
    /// **Retirer la LECTURE ne ferme rien.** Une machine qui ne peut plus
    /// interroger l'annuaire n'a rien laissé derrière elle : la prochaine
    /// requête sera refusée, et il n'y a pas d'état à défaire.
    fn modifier_une_machine(
        &mut self,
        machine: Identifiant,
        nom: Option<asl_registre::NomRange>,
        capacites: Option<asl_api::corps::Capacites>,
    ) -> Trouvaille {
        let (Some(compte), Ok(Some(rangee))) = (
            self.compte_de_la_connexion(),
            self.entrepot.machine(machine),
        ) else {
            return Trouvaille::Rien;
        };
        // **UNE MACHINE QUI N'EST PAS À NOUS NE SE MODIFIE PAS**, et le refus se
        // cache derrière le `404` des autres : distinguer « elle n'existe pas »
        // de « elle n'est pas à vous » dirait à qui essaie des identifiants au
        // hasard lesquels existent.
        if asl_auth::decider_gestion(compte, rangee.proprietaire) == asl_auth::Decision::Refuser {
            return Trouvaille::Rien;
        }

        let capacites = capacites.map(|demandees| asl_registre::Capacites {
            annonce: demandees.annonce,
            lecture: demandees.lecture,
        });
        let perd_l_annonce = rangee.annonce && capacites.is_some_and(|quoi| !quoi.annonce);

        // **CHAMP PAR CHAMP** : l'entrepôt n'estampille que ce qui est donné,
        // et c'est ce que la règle de conflit compare (`replication.md` §3.2).
        match self.entrepot.modifier_machine(machine, nom, capacites) {
            Ok(Some(_)) => {
                if perd_l_annonce {
                    self.a_fermer.push(machine);
                }
                Trouvaille::Fait
            }
            Ok(None) | Err(_) => Trouvaille::Rien,
        }
    }

    /// Émet un nouveau code pour une machine déjà déclarée.
    fn emettre_un_code(&self, machine: Identifiant) -> Trouvaille {
        let (Some(compte), Ok(Some(rangee))) = (
            self.compte_de_la_connexion(),
            self.entrepot.machine(machine),
        ) else {
            return Trouvaille::Rien;
        };
        // **UNE MACHINE QUI N'EST PAS À NOUS NE SE RÉ-ENRÔLE PAS.** Sans ce
        // refus, quiconque a un compte pourrait émettre un code pour la machine
        // d'un autre, puis y lier sa propre clé.
        if asl_auth::decider_gestion(compte, rangee.proprietaire) == asl_auth::Decision::Refuser {
            return Trouvaille::Refus;
        }
        match self.tirer_un_code(machine) {
            Some((code, expire_a)) => Trouvaille::CodeEmis { code, expire_a },
            None => Trouvaille::Rien,
        }
    }

    /// Tire un code pour cette machine, et le range sous son empreinte.
    fn tirer_un_code(&self, machine: Identifiant) -> Option<(asl_cle::TexteCode, u64)> {
        // Huit octets suffisent : dix symboles n'en portent que cinquante bits.
        // On puise à la même source que les identifiants — c'est le même noyau,
        // et la même exigence.
        let graine = (self.tirer_un_identifiant)()?;
        let mut huit = [0_u8; 8];
        for (place, octet) in huit.iter_mut().zip(graine.iter()) {
            *place = *octet;
        }
        let code = asl_cle::CodeEnrolement::depuis_entropie(huit);
        let expire_a = maintenant()
            .saturating_div(1_000)
            .saturating_add(asl_auth::VALIDITE_CODE_SECONDES.saturating_mul(1_000));

        self.entrepot
            .emettre_enrolement(
                &code.empreinte(),
                asl_registre::Provenance::Ici,
                machine,
                expire_a,
            )
            .ok()?;
        Some((code.texte_groupe(), expire_a))
    }

    /// Émet une invitation, si la signature de l'exploitant tient
    /// (`protocole.md` §2.2).
    ///
    /// # TROIS RÉPONSES, ET LA PREMIÈRE N'EST PAS UN REFUS
    ///
    /// `Rien` — que l'étage 2 rend en `404` — quand la posture n'est pas
    /// `invitation` : la ressource n'existe pas alors, et une racine qui
    /// n'invite pas n'expose pas de porte close. `Rien` aussi sans
    /// `--operator-key`, mais ce cas ne survient pas : `asl-server` refuse de
    /// démarrer sous cette posture sans la clé.
    ///
    /// `Rien` encore si la signature ne tient pas — l'étage 2 en fait `401`.
    /// **Le défi est dépensé de toute façon**, et c'est lui qui borne les
    /// essais : une signature fausse coûte un aller-retour complet.
    fn emettre_une_invitation(&self, defi: &Defi, signature: &asl_cle::Signature) -> Trouvaille {
        if self.politique != asl_auth::Politique::Invitation {
            return Trouvaille::Rien;
        }
        let Some(cle) = self.voie.exploitant else {
            return Trouvaille::Rien;
        };
        // **`Refus` ICI, ET NON `Rien`** : la ressource EXISTE — la posture est
        // `invitation` et la clé est réglée —, c'est la signature qui ne tient
        // pas. L'étage 2 en fait `401` ; `Rien` aurait dit `404`, c'est-à-dire
        // « cette porte n'existe pas », ce qui serait faux.
        if !cle.prouve_l_exploitant(defi, self.session.liaison(), signature) {
            (self.voie.journal)("invitation refusée : la signature de l'exploitant ne tient pas");
            return Trouvaille::Refus;
        }
        match self.tirer_une_invitation() {
            Some((code, expire_a)) => {
                (self.voie.journal)(&format!("invitation émise, valable jusqu'à {expire_a}"));
                Trouvaille::CodeEmis { code, expire_a }
            }
            None => Trouvaille::Rien,
        }
    }

    /// Tire un code d'invitation et le range sous son empreinte.
    fn tirer_une_invitation(&self) -> Option<(asl_cle::TexteCode, u64)> {
        // La graine d'`emettre_un_code`, et la même raison : dix symboles ne
        // portent que cinquante bits, et l'entropie vient du même noyau.
        let graine = (self.tirer_un_identifiant)()?;
        let mut huit = [0_u8; 8];
        for (place, octet) in huit.iter_mut().zip(graine.iter()) {
            *place = *octet;
        }
        let code = asl_cle::CodeInvitation::depuis_entropie(huit);
        let expire_a = maintenant()
            .saturating_div(1_000)
            .saturating_add(self.invitation_ttl_ms);

        self.entrepot
            .emettre_invitation(&code.empreinte(), asl_registre::Provenance::Ici, expire_a)
            .ok()?;
        Some((code.texte_groupe(), expire_a))
    }

    /// Lie cette clé à la machine que ce code désigne.
    fn enroler(
        &self,
        empreinte: &[u8; asl_registre::EMPREINTE_OCTETS],
        cle: &ClePublique,
    ) -> Trouvaille {
        // **LE CODE MEURT ICI, QU'IL SERVE OU NON.** Consommer d'abord et
        // décider ensuite est ce qui rend « à usage unique » vrai : un code
        // expiré qu'on laisserait en place resterait un secret vivant, et deux
        // enrôlements simultanés du même code en verraient tous deux un valide.
        let Ok(trouve) = self.entrepot.consommer_enrolement(empreinte) else {
            return Trouvaille::Rien;
        };
        let etat = match &trouve {
            None => asl_auth::EtatCode::Inconnu,
            Some(enrolement) if enrolement.expire_a < maintenant().saturating_div(1_000) => {
                asl_auth::EtatCode::Expire
            }
            Some(_) => asl_auth::EtatCode::Utilisable,
        };
        if asl_auth::decider_enrolement(etat) == asl_auth::Decision::Refuser {
            return Trouvaille::Refus;
        }
        let Some(enrolement) = trouve else {
            return Trouvaille::Refus;
        };
        // **L'EMPREINTE ET L'ESTAMPILLE D'ÉMISSION PARTENT AVEC LA LIAISON**
        // (`replication.md` §5.2) : l'autre racine retire le code, et sait
        // quel code a lié cette clé — c'est ce que sa règle de conflit compare.
        match self.entrepot.lier_cle(
            enrolement.machine,
            cle.octets(),
            *empreinte,
            enrolement.estampille,
        ) {
            Ok(Some(rangee)) => Trouvaille::Enrolee {
                machine: enrolement.machine,
                proprietaire: rangee.proprietaire,
            },
            Ok(None) | Err(_) => Trouvaille::Rien,
        }
    }

    /// Qui est la machine de cette connexion, et à qui elle appartient.
    fn qui_je_suis(&self) -> Trouvaille {
        let Some(machine) = self.session.machine() else {
            return Trouvaille::Rien;
        };
        match self.entrepot.machine(machine) {
            Ok(Some(rangee)) => Trouvaille::Moi {
                machine,
                proprietaire: rangee.proprietaire,
            },
            _ => Trouvaille::Rien,
        }
    }

    /// Les machines d'un utilisateur, TOUTES, avec de quoi décider pour chacune.
    ///
    /// # ON RASSEMBLE TOUT, ET L'ÉTAGE 2 ÉCARTE
    ///
    /// Le demandeur est le compte de l'appareil, ou le propriétaire de la
    /// machine qui a prouvé sa clé — jamais ce que la requête nomme (C10). Ses
    /// arêtes reçues, révoquées comprises, partent avec ; c'est
    /// `asl_auth::decider_machine_visible` qui les examine, machine par machine.
    ///
    /// # LE MÊME TRAVAIL, QU'IL Y AIT UNE ARÊTE OU NON (C9)
    ///
    /// Les machines de `u` et leurs services se lisent AVANT qu'on sache si le
    /// demandeur en verra une : un tiers sans arête coûte à l'annuaire ce que
    /// coûte un ami, et reçoit la même liste vide après le même délai.
    fn rassembler_les_machines_de(&self, proprietaire: Identifiant) -> Trouvaille {
        let (demandeur, lecture) = if let Some(appareil) = self.session.appareil() {
            let Ok(Some(rangee)) = self.entrepot.appareil(appareil) else {
                return Trouvaille::Rien;
            };
            if rangee.revoque() {
                return Trouvaille::Rien;
            }
            (rangee.proprietaire, true)
        } else if let Some(machine) = self.session.machine() {
            let Ok(Some(rangee)) = self.entrepot.machine(machine) else {
                return Trouvaille::Rien;
            };
            (rangee.proprietaire, rangee.lecture)
        } else {
            return Trouvaille::Rien;
        };

        let Ok(rangees) = self.entrepot.machines_de_compte(proprietaire) else {
            return Trouvaille::Rien;
        };
        let machines = rangees
            .into_iter()
            .filter_map(|(quelle, machine)| {
                let nom = core::str::from_utf8(machine.nom.octets()).ok()?;
                let alias = self.entrepot.alias_de_machine(quelle).ok().flatten();
                let vue = asl_api::corps::MachineVue {
                    machine: quelle,
                    nom,
                    alias: alias.as_ref().map(asl_registre::AliasDeMachine::texte),
                };
                let mut encodee = alloc_reponse();
                let combien = vue.encoder(&mut encodee).ok()?;
                encodee.truncate(combien);
                let services = self
                    .entrepot
                    .services_de_machine(quelle)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(service, _)| service)
                    .collect();
                Some(asl_session::MachineRassemblee {
                    machine: quelle,
                    services,
                    encodee,
                })
            })
            .collect();

        // **CE QUE LE DEMANDEUR PEUT VOIR** (décision 40) : ses droits, ramenés
        // à la forme qu'`asl-auth` juge.
        let autorisations = self.acces_de(demandeur, asl_store::Voulu::Voir);

        Trouvaille::MachinesDe {
            demandeur,
            lecture,
            proprietaire,
            machines,
            autorisations,
        }
    }

    /// Accorde une autorisation à un autre compte.
    fn autoriser(
        &mut self,
        a: Identifiant,
        portee: asl_api::corps::Portee,
        etiquette: &str,
    ) -> Trouvaille {
        let (Some(par), Some(quelle)) = (
            self.compte_de_la_connexion(),
            self.un_identifiant(asl_id::Genre::Autorisation),
        ) else {
            return Trouvaille::Rien;
        };

        // L'étiquette a déjà été bornée par `asl-api` (texte libre, 1 à 64
        // octets) ; `NomRange::nouveau` ne peut donc échouer que sur une
        // longueur, et un `Rien` (500) est le mot juste si l'invariant cassait.
        let Ok(etiquette) = asl_registre::NomRange::nouveau(etiquette) else {
            return Trouvaille::Rien;
        };

        // **LE BÉNÉFICIAIRE DOIT EXISTER — ET NE PAS ÊTRE EFFACÉ.** Une
        // autorisation vers un compte inexistant est MUETTE : elle s'affiche
        // comme accordée et n'ouvre rien. `protocole.md` §2.2 donne
        // `GET /v1/utilisateurs/{u}` pour qu'une faute de frappe se voie ; le
        // vérifier ici est ce qui la rend impossible. Un compte effacé est un
        // inconnu, ici comme là.
        match self.entrepot.compte_vivant(a) {
            Ok(Some(_)) => {}
            Ok(None) => return Trouvaille::Refus,
            Err(_) => return Trouvaille::Rien,
        }

        // **ON N'ACCORDE QUE SUR CE QU'ON POSSÈDE.** Une portée qui nomme la
        // machine d'un autre n'ouvrirait rien — `Autorisation::couvre` vérifie
        // les deux bouts —, mais elle s'afficherait comme accordée. Un droit qui
        // ment sur ce qu'il donne est pire qu'un refus.
        let portee = match portee {
            asl_api::corps::Portee::ToutLeCompte => asl_registre::Portee::ToutLeCompte,
            asl_api::corps::Portee::UneMachine(machine) => {
                let Ok(Some(rangee)) = self.entrepot.machine(machine) else {
                    return Trouvaille::Refus;
                };
                if asl_auth::decider_gestion(par, rangee.proprietaire)
                    == asl_auth::Decision::Refuser
                {
                    return Trouvaille::Refus;
                }
                asl_registre::Portee::UneMachine(machine)
            }
            asl_api::corps::Portee::UnService(service) => {
                let Ok(Some(rangee)) = self.entrepot.service(service) else {
                    return Trouvaille::Refus;
                };
                let Ok(Some(machine)) = self.entrepot.machine(rangee.machine) else {
                    return Trouvaille::Refus;
                };
                if asl_auth::decider_gestion(par, machine.proprietaire)
                    == asl_auth::Decision::Refuser
                {
                    return Trouvaille::Refus;
                }
                asl_registre::Portee::UnService(service)
            }
        };

        // **`Autorisation::nouvelle` REFUSE QU'UN COMPTE S'AUTORISE LUI-MÊME**,
        // et c'est là que ce refus se prend. Le répéter ici en ferait une règle
        // à deux endroits.
        if asl_auth::Autorisation::nouvelle(
            par,
            a,
            match portee {
                asl_registre::Portee::ToutLeCompte => asl_auth::Portee::ToutLeCompte,
                asl_registre::Portee::UneMachine(quoi) => asl_auth::Portee::UneMachine(quoi),
                asl_registre::Portee::UnService(quoi) => asl_auth::Portee::UnService(quoi),
            },
            false,
        )
        .is_err()
        {
            return Trouvaille::Refus;
        }

        match self.entrepot.accorder_autorisation(
            quelle,
            asl_registre::Provenance::Ici,
            par,
            a,
            portee,
            etiquette,
        ) {
            Ok(()) => {
                // **L'ÉCRITURE EST COMMISE : LE BÉNÉFICIAIRE EST À RÉVEILLER**
                // (`protocole.md` §2.2, décision 9). D'ici, et d'ici seulement
                // — l'autre racine appliquera l'autorisation sans réveiller
                // personne. Rien ne part pendant cette requête : `au_tour`
                // verse le compte aux flux et au réveilleur, hors de la boucle.
                self.a_reveiller.push(a);
                Trouvaille::AutorisationCreee(quelle)
            }
            Err(_) => Trouvaille::Rien,
        }
    }

    /// Révoque un appareil du compte de cette connexion.
    fn revoquer_un_appareil(&mut self, vise: Identifiant) -> Trouvaille {
        let (Some(compte), Some(demandeur)) =
            (self.compte_de_la_connexion(), self.session.appareil())
        else {
            return Trouvaille::Rien;
        };
        // **LE REFUS DE SE RÉVOQUER SOI-MÊME SE PREND AVANT LA LECTURE**, parce
        // qu'il ne dépend pas de l'entrepôt — et parce qu'il ne se cache pas :
        // celui qui demande connaît déjà son propre identifiant.
        if asl_auth::decider_revocation_d_appareil(demandeur, vise) == asl_auth::Decision::Refuser {
            return Trouvaille::Refus;
        }
        let Ok(Some(rangee)) = self.entrepot.appareil(vise) else {
            return Trouvaille::Rien;
        };
        // **L'APPAREIL D'UN AUTRE COMPTE REND `Rien`, ET NON UN REFUS** : les
        // deux réponses doivent être la même, sinon un inconnu apprend quels
        // identifiants existent en essayant.
        if asl_auth::decider_gestion(compte, rangee.proprietaire) == asl_auth::Decision::Refuser {
            return Trouvaille::Rien;
        }
        // **LA DATE EST CELLE DE CETTE RACINE**, en millisecondes d'époque, et
        // elle se réplique telle quelle : c'est de là que la règle des
        // orphelins compte, des deux côtés (`modele.md` §2.2).
        match self
            .entrepot
            .revoquer_appareil(vise, maintenant().saturating_div(1_000))
        {
            Ok(Some(_)) => {
                self.a_fermer.push(vise);
                Trouvaille::Fait
            }
            Ok(None) => Trouvaille::Rien,
            Err(_) => Trouvaille::Rien,
        }
    }

    /// Efface le compte de cette connexion — le dernier acte de sa clé.
    ///
    /// # TOUT DANS UNE TRANSACTION, PUIS TOUT SE FERME (`protocole.md` §2.2)
    ///
    /// L'entrepôt retire ce que le compte tient et pose la marque, cause
    /// `titulaire` ; ce qu'il rend à fermer — les machines du compte, ses
    /// appareils, **celui qui demande compris** — rejoint la file des
    /// révocations, et `au_tour` ferme au tour suivant le `204`. Aucune
    /// requête de plus n'est servie entre les deux.
    ///
    /// **`Refus` quand la clé n'est plus celle d'un appareil vivant** — révoqué
    /// entre sa preuve et cette requête, ou d'un compte déjà effacé — et
    /// c'est `401` ; `Rien` quand l'entrepôt refuse, et c'est `500`.
    ///
    /// Et une ligne au journal d'exploitation, avec l'identifiant et la
    /// cause (`replication.md` §8) — rien d'autre : un `u-…` seul n'est pas
    /// une donnée personnelle.
    fn effacer_mon_compte(&mut self) -> Trouvaille {
        let Some(compte) = self.compte_de_la_connexion() else {
            return Trouvaille::Refus;
        };
        match self.entrepot.effacer_compte(
            compte,
            asl_registre::Cause::Titulaire,
            maintenant().saturating_div(1_000),
        ) {
            Ok(Some(Efface::Fait(retrait))) => {
                (self.voie.journal)(&format!(
                    "compte {compte} effacé, cause titulaire — {} appareil(s), {} machine(s), \
                     {} service(s), {} autorisation(s) retirés",
                    retrait.appareils, retrait.machines, retrait.services, retrait.autorisations,
                ));
                self.a_fermer.extend(retrait.a_fermer);
                Trouvaille::Fait
            }
            Ok(Some(Efface::Deja(_)) | None) => Trouvaille::Refus,
            Err(_) => Trouvaille::Rien,
        }
    }

    /// Retire la clé d'une machine du compte de cette connexion.
    fn revoquer_une_cle(&mut self, machine: Identifiant) -> Trouvaille {
        let (Some(compte), Ok(Some(rangee))) = (
            self.compte_de_la_connexion(),
            self.entrepot.machine(machine),
        ) else {
            return Trouvaille::Rien;
        };
        if asl_auth::decider_gestion(compte, rangee.proprietaire) == asl_auth::Decision::Refuser {
            return Trouvaille::Rien;
        }
        // **LA CLÉ S'EFFACE, LA MACHINE RESTE.** Elle garde son nom, ses
        // capacités et ses services ; ce qu'elle perd est le moyen de prouver
        // qu'elle est elle. Un nouveau code la remettra en marche.
        match self.entrepot.revoquer_cle(machine) {
            Ok(Some(_)) => {
                self.a_fermer.push(machine);
                Trouvaille::Fait
            }
            Ok(None) | Err(_) => Trouvaille::Rien,
        }
    }

    /// Dépose le point de poussée de l'appareil de cette connexion —
    /// **pour lui-même seulement** (`protocole.md` §2.2).
    ///
    /// Le point vient du distributeur du téléphone qui le porte, et personne
    /// d'autre ne l'a. Déposer pour un autre appareil détournerait ses
    /// notifications — c'est-à-dire celles d'un compte vers le téléphone de
    /// qui l'a volé.
    ///
    /// **Le refus rend `Rien`, donc `404`.** Dire « ce n'est pas vous » à qui
    /// vise l'identifiant d'un autre confirmerait que cet identifiant existe.
    fn poser_un_point(
        &self,
        vise: Identifiant,
        point: &asl_api::point::UrlDePoussee<'_>,
        cle: Option<[u8; asl_api::point::CLE_RECEPTEUR_OCTETS]>,
        secret: Option<[u8; asl_api::point::SECRET_RECEPTEUR_OCTETS]>,
    ) -> Trouvaille {
        let Some(moi) = self.session.appareil() else {
            return Trouvaille::Rien;
        };
        if moi != vise {
            return Trouvaille::Rien;
        }
        // **UN APPAREIL RÉVOQUÉ NE DÉPOSE PLUS** : sans cette garde, un
        // téléphone déclaré perdu redéposerait son point et continuerait
        // d'être réveillé pour ce compte. L'entrepôt la redit dans sa
        // transaction.
        let Some(_compte) = self.compte_de_la_connexion() else {
            return Trouvaille::Rien;
        };
        // La forme a été tenue par `asl-api`, bornes comprises : une longueur
        // refusée ici serait un invariant cassé, et `Rien` le mot juste.
        let Ok(rangee) = asl_registre::PointRange::nouveau(point.texte()) else {
            return Trouvaille::Rien;
        };
        match self.entrepot.poser_point(vise, rangee, cle, secret) {
            Ok(true) => Trouvaille::Fait,
            Ok(false) | Err(_) => Trouvaille::Rien,
        }
    }

    /// Pose ce qu'un appareil dit de lui-même — **pour lui-même seulement**.
    ///
    /// La même garde que [`Service::poser_un_point`], et pour la même forme :
    /// c'est l'appareil de CETTE connexion qui parle de lui, et viser un autre
    /// rend le `404` de ce qui n'existe pas. Un appareil révoqué ne se décrit
    /// plus non plus — `compte_de_la_connexion` l'écarte —, non qu'il y ait un
    /// droit à protéger, mais parce qu'un téléphone déclaré perdu n'a plus rien
    /// à dire sur ce compte.
    fn poser_une_description(
        &self,
        vise: Identifiant,
        systeme: asl_api::corps::Systeme,
        modele: &str,
    ) -> Trouvaille {
        let Some(moi) = self.session.appareil() else {
            return Trouvaille::Rien;
        };
        if moi != vise {
            return Trouvaille::Rien;
        }
        let Some(_compte) = self.compte_de_la_connexion() else {
            return Trouvaille::Rien;
        };
        let Ok(modele) = asl_registre::NomRange::nouveau(modele) else {
            return Trouvaille::Rien;
        };
        match self.entrepot.poser_description(
            vise,
            asl_registre::Provenance::Ici,
            match systeme {
                asl_api::corps::Systeme::Ios => asl_registre::Systeme::Ios,
                asl_api::corps::Systeme::Android => asl_registre::Systeme::Android,
                asl_api::corps::Systeme::Macos => asl_registre::Systeme::Macos,
            },
            modele,
        ) {
            Ok(()) => Trouvaille::Fait,
            Err(_) => Trouvaille::Rien,
        }
    }

    /// Retire une autorisation que ce compte a accordée.
    fn revoquer_une_autorisation(&self, quelle: Identifiant) -> Trouvaille {
        let (Some(compte), Ok(Some(rangee))) = (
            self.compte_de_la_connexion(),
            self.entrepot.autorisation(quelle),
        ) else {
            return Trouvaille::Rien;
        };
        // **C'EST CELUI QUI A ACCORDÉ QUI RETIRE**, jamais le bénéficiaire :
        // une arête qu'on pourrait retirer soi-même serait une arête qu'un
        // compromis effacerait pour brouiller les pistes.
        if asl_auth::decider_gestion(compte, rangee.par) == asl_auth::Decision::Refuser {
            return Trouvaille::Rien;
        }
        match self.entrepot.revoquer_autorisation(quelle) {
            Ok(Some(_)) => Trouvaille::Fait,
            Ok(None) | Err(_) => Trouvaille::Rien,
        }
    }

    /// Pose ou retire l'alias public du compte de cette connexion.
    ///
    /// # LES DEUX VERBES SONT LA MÊME ÉCRITURE
    ///
    /// `reclamer_alias` tient l'index des réclamations, et le met d'accord avec
    /// le compte qu'on écrit : l'ancienne réclamation part, la neuve entre, et
    /// un alias déjà pris est refusé. Écrire un chemin à part pour le retrait
    /// aurait dédoublé cette mise d'accord — et c'est la copie qu'on oublie qui
    /// laisse un index désignant un compte qui n'a plus cet alias.
    fn poser_l_alias(&self, alias: Option<asl_registre::AliasRange>) -> Trouvaille {
        let (Some(compte),) = (self.compte_de_la_connexion(),) else {
            return Trouvaille::Rien;
        };
        match self.entrepot.reclamer_alias(compte, alias) {
            Ok(true) => Trouvaille::Fait,
            Err(asl_store::Faute::AliasPris) => Trouvaille::Conflit,
            Ok(false) | Err(_) => Trouvaille::Rien,
        }
    }

    /// Ouvre le flux des opérations après ce compteur (`replication.md` §5.3).
    ///
    /// # LE RATTRAPAGE EST LU MAINTENANT, ET POUSSÉ JUSTE APRÈS LA RÉPONSE
    ///
    /// C'est la même lecture qui dit `410` : le journal remonte jusqu'à
    /// `apres`, ou non. Ce qu'il porte après est déposé dans `suite`, et la
    /// boucle l'écrit sur le flux de cette requête dès que la réponse tenue
    /// est partie — puis chaque opération nouvelle, à mesure (`au_tour`).
    ///
    /// # ET ELLE RESTE DANS LA BOUCLE, CONTRAIREMENT À L'INSTANTANÉ
    ///
    /// Deux raisons (décision 28). **Le statut dépend de la lecture** : `410`
    /// ou `200` se décide sur ce qu'elle trouve, et la réponse ne peut pas
    /// partir avant — la différer demanderait de tenir une requête sans
    /// réponse, ce que `ams_h3::Service::serve` ne sait pas faire. **Et elle
    /// est bornée par la coupure, pas par la base** : elle ne porte que ce qui
    /// a été écrit depuis le curseur du tireur, c'est-à-dire pendant que la
    /// voie était fermée ; un journal expiré sous ce curseur rend `410`, et
    /// c'est l'instantané — lu hors de la boucle — qui prend le relais.
    fn ouvrir_les_operations(&mut self, apres: u64) -> Trouvaille {
        if self.flux_pair_tenu {
            return Trouvaille::Conflit;
        }
        // Le tireur passe aux opérations : ce qu'il restait d'un instantané
        // ne l'intéresse plus.
        *self.reste_d_instantane = None;
        // **LA BORNE EST LUE AVANT LE JOURNAL.** Une opération journalisée
        // entre les deux serait relue au tour suivant : le curseur avance
        // sur ce qu'on a poussé, et la borne ne dit que « regarde ».
        let vu_jusqu_a = self.entrepot.derniere_operation();
        match self.entrepot.operations_apres(apres) {
            Ok(Rattrapage::Operations(cadres)) => {
                (self.voie.journal)(&format!(
                    "{} tire les opérations après {apres} : {} en rattrapage",
                    self.session
                        .racine()
                        .map_or_else(String::new, |qui| qui.texte().as_str().to_owned()),
                    cadres.len()
                ));
                let curseur = if cadres.is_empty() {
                    Some(apres)
                } else {
                    dernier_compteur(&cadres)
                };
                // Un journal illisible ne se pousse pas : `500`, et
                // l'exploitant le lit.
                let Some(curseur) = curseur else {
                    (self.voie.journal)("une opération du journal ne se relit pas");
                    return Trouvaille::Rien;
                };
                *self.suite = Some(SuiteAuPair {
                    cadres: cadres.into(),
                    curseur: Some(curseur),
                    vu_jusqu_a,
                    en_preparation: false,
                });
                Trouvaille::FluxOuvert
            }
            Ok(Rattrapage::HorsJournal { retirees_jusqu_a }) => {
                (self.voie.journal)(&format!(
                    "le journal ne remonte plus jusqu'à {apres} (retiré jusqu'à \
                     {retirees_jusqu_a}) : 410, l'autre racine s'amorce par instantané"
                ));
                Trouvaille::HorsJournal
            }
            Err(_) => Trouvaille::Rien,
        }
    }

    /// Ouvre le flux de l'instantané (`replication.md` §5.4) : tout l'état,
    /// lu dans une seule transaction, puis le cadre de fin — par parts, un
    /// flux par part, et le dernier se ferme derrière la fin.
    ///
    /// **Une connexion qui tient le reste d'un instantané le CONTINUE** : la
    /// demande suivante rend la part suivante de la même lecture, et non un
    /// instantané neuf (voir `ParConnexion::reste_d_instantane`).
    ///
    /// **Un instantané neuf se lit HORS de la boucle** (décision 28, voir
    /// [`Preparateur`]) : la réponse part tout de suite, le flux reste ouvert
    /// et vide, et `Annuaire::au_tour` le remplit. Un second `GET` sur la
    /// même connexion pendant la préparation trouve le flux tenu, et c'est le
    /// `409` de toujours.
    fn ouvrir_l_instantane(&mut self) -> Trouvaille {
        if self.flux_pair_tenu {
            return Trouvaille::Conflit;
        }
        if let Some(reste) = self.reste_d_instantane.take() {
            *self.suite = Some(SuiteAuPair {
                cadres: reste,
                curseur: None,
                vu_jusqu_a: 0,
                en_preparation: false,
            });
            return Trouvaille::FluxOuvert;
        }
        self.preparateur.lancer(self.connexion.clone());
        *self.suite = Some(SuiteAuPair {
            cadres: VecDeque::new(),
            curseur: None,
            vu_jusqu_a: 0,
            en_preparation: true,
        });
        Trouvaille::FluxOuvert
    }

    /// Prend une annonce, ouvre sa session vivante, et compose la réponse.
    ///
    /// # POURQUOI TOUT CECI EST À L'ÉTAGE 3
    ///
    /// Une annonce OUVRE de l'état vivant, qui n'existe qu'en mémoire et
    /// n'appartient qu'à cette connexion. Ce qui DÉCIDE reste ailleurs et reste
    /// pur : `asl_auth::decider_annonce` pour la permission,
    /// `asl_annuaire::Session::ouvrir` pour tout le reste — le bail, le verdict
    /// de NAT, les candidats. Cette fonction ne fait que les appeler dans
    /// l'ordre, et ranger ce qu'ils rendent.
    ///
    /// Rend `None` sur un refus ou un message mal formé ; `asl-session` en fait
    /// un `403`.
    fn annoncer(&mut self) -> Option<Vec<u8>> {
        // ── LE DEMANDEUR, ET SA PERMISSION ──────────────────────────────────
        let qui = self.session.machine()?;
        let rangee = self.entrepot.machine(qui).ok().flatten()?;
        let demandeur = asl_auth::Machine::nouvelle(
            qui,
            rangee.proprietaire,
            asl_auth::Capacites {
                annonce: rangee.annonce,
                lecture: rangee.lecture,
            },
        )
        .ok()?;
        if asl_auth::decider_annonce(&demandeur) == asl_auth::Decision::Refuser {
            return None;
        }

        // ── LE MESSAGE ──────────────────────────────────────────────────────
        let mut tampons = asl_proto::cadrage::Tampons::nouveaux();
        let annonce = asl_proto::Annonce::decoder(&self.corps, &mut tampons).ok()?;

        // **UNE MACHINE N'ANNONCE QUE POUR ELLE-MÊME.** Le message porte un
        // identifiant de machine ; s'il n'est pas celui qui a prouvé sa clé sur
        // CETTE connexion, c'est une usurpation, et elle se refuse ici.
        if annonce.machine != qui {
            return None;
        }

        // ── LE SERVICE : CELUI QUI EXISTE, OU UN NEUF ───────────────────────
        //
        // Un daemon n'a pas à déclarer son service avant de l'annoncer : la
        // première annonce d'un nom le crée. L'exiger d'abord obligerait à
        // passer par l'application mobile pour lancer un daemon, ce qu'aucun
        // déploiement automatisé ne peut faire.
        //
        // **SON `s-…` SE CALCULE** (0.37.0, décision 66) : l'entrepôt le
        // dérive de `(machine, nom)`, et tout annuaire — racine ou membre
        // d'une paire — rend le même au même daemon, sans se parler.
        let nom = annonce.service.as_str();
        let service = match self.entrepot.service_par_nom(qui, nom).ok()? {
            Some(deja) => deja,
            None => self
                .entrepot
                .declarer_service(
                    asl_registre::Provenance::Ici,
                    qui,
                    asl_registre::NomRange::nouveau(nom).ok()?,
                )
                .ok()?,
        };

        // ── LA SESSION VIVANTE ──────────────────────────────────────────────
        let (vivante, _ordres) =
            asl_annuaire::Session::ouvrir(service, self.bail, &annonce, self.vu_depuis, instant())
                .ok()?;

        // ── LES SONDES PARTENT, ET LA RÉPONSE N'ATTEND PAS ──────────────────
        //
        // **ON RÉPOND AVANT D'AVOIR MESURÉ**, et c'est ce que
        // `asl_proto::Verdict::EnCours` existe pour dire. Attendre le
        // trois-temps ferait patienter le daemon jusqu'à trois secondes par
        // point, et bloquerait la boucle entière — qui n'a qu'une tâche.
        //
        // Les verdicts reviennent par le canal, et `au_tour` les applique.
        // **UN ÉCHO QUI S'ANNONCE REPART DE ZÉRO** : un redémarrage tire un
        // autre port, et le constat d'avant ne vaut plus pour lui.
        self.echos.constats.remove(&service);
        self.lancer_les_sondes(qui, service, &vivante, &_ordres);

        let mut sortie = alloc_reponse();
        let combien = vivante.reponse().ok()?.encoder(&mut sortie).ok()?;
        sortie.truncate(combien);

        self.vivier.poser(service, &self.connexion, vivante);
        Some(sortie)
    }

    /// Toutes les instances portant ce nom que le demandeur POURRAIT voir.
    ///
    /// # OÙ L'ON CHERCHE, ET POURQUOI PAS PARTOUT
    ///
    /// Un nom de service n'est unique que sur une machine : `depot` existe chez
    /// tout le monde. Chercher « tous les services nommés `depot` » dans
    /// l'annuaire entier reviendrait à balayer une base dont la taille ne dépend
    /// pas de la question posée — et à composer une liste dont l'étage 2
    /// écarterait presque tout.
    ///
    /// On part donc des COMPTES qui peuvent avoir quelque chose à nous montrer :
    /// le nôtre, et ceux qui nous ont accordé une autorisation. C'est un
    /// sur-ensemble de ce qui se rendra — **l'étage 2 décide encore, une par
    /// une** —, mais un sur-ensemble borné par nos propres droits.
    fn rassembler_par_nom(&self, nom: &str) -> Vec<Resolution> {
        let Some(qui) = self.session.machine() else {
            return Vec::new();
        };
        let Ok(Some(rangee)) = self.entrepot.machine(qui) else {
            return Vec::new();
        };

        // Le compte du demandeur, et ceux dont il peut localiser quelque chose.
        let mut comptes = vec![rangee.proprietaire];
        for acces in self
            .entrepot
            .acces(rangee.proprietaire, asl_store::Voulu::Localiser)
            .unwrap_or_default()
        {
            if !comptes.contains(&acces.proprietaire) {
                comptes.push(acces.proprietaire);
            }
        }

        let mut trouvees = Vec::new();
        for compte in comptes {
            let Ok(machines) = self.entrepot.machines_de_compte(compte) else {
                continue;
            };
            // `rassembler` cherche le service ici, puis dans ce que les
            // annuaires locaux rapportent : une machine qui n'a ni l'un ni
            // l'autre ne rend rien.
            for (quelle, _) in machines {
                if let Some(resolution) = self.rassembler(quelle, nom) {
                    trouvees.push(resolution);
                }
            }
        }
        trouvees
    }

    /// Tous les services d'une machine, tels qu'ils sont annoncés.
    ///
    /// **LE DEMANDEUR EST UN COMPTE** : celui de l'appareil — l'application
    /// mobile qui regarde —, ou, depuis la 0.39.0, celui de la machine qui lit
    /// — le client en ligne de commande. On rassemble donc au nom de son
    /// COMPTE, et la décision est la même sur les deux voies.
    ///
    /// **DEUX FORMES, TOUJOURS COMPOSÉES** (0.40.0, décision 104) : l'entière,
    /// pour le propriétaire et qui tient `localiser` sur le domaine de la
    /// machine ; celle sans adresse, pour qui n'y tient que `voir`.
    /// `asl_auth::decider_services_de_machine` choisit à l'étage 2 ; le
    /// travail ici ne dépend pas de ce qu'elle choisira (C9).
    fn rassembler_les_services(&self, machine: Identifiant) -> Trouvaille {
        let Some(demandeur) = self.compte_qui_lit() else {
            return Trouvaille::Rien;
        };
        // **LA MACHINE VISÉE EST LUE MAINTENANT, ET LA DÉCISION SE PREND APRÈS.**
        // C'est notre propre mémoire : la lire ne dit rien à personne. La RENDRE
        // est une décision, et elle se prend à l'étage 2.
        let Ok(Some(visee)) = self.entrepot.machine(machine) else {
            return Trouvaille::Rien;
        };
        let Ok(services) = self.entrepot.services_de_machine(machine) else {
            return Trouvaille::Rien;
        };
        // **CE QUE LE DEMANDEUR PEUT SUR LE DOMAINE DE LA MACHINE** (C10 :
        // depuis lui), la réunion que l'entrepôt calcule.
        let domaine = self
            .entrepot
            .domaine_de_machine(machine)
            .ok()
            .flatten()
            .and_then(|domaine| self.entrepot.droits_sur_domaine(demandeur, domaine).ok())
            .map_or_else(asl_auth::VueDuDomaine::default, |droits| {
                asl_auth::VueDuDomaine {
                    voir: droits.permettent_de_voir(),
                    localiser: droits.permettent_de_localiser(),
                }
            });
        let noms_d_ici: Vec<Vec<u8>> = services
            .iter()
            .map(|(_, enregistre)| enregistre.nom.octets().to_vec())
            .collect();

        // **ON NE FILTRE PLUS LES SERVICES NON VIVANTS.** L'écran veut aussi ceux
        // qui sont partis (`docs/modele.md` §4.2) : un service déclaré dont la
        // connexion est tombée doit apparaître, sans quoi il semblerait n'avoir
        // jamais existé.
        let confiee = self.confiee_a_un_annuaire_local(machine);
        let mut rendus: Vec<(Vec<u8>, Vec<u8>)> = services
            .into_iter()
            .filter_map(|(quel, enregistre)| {
                // Le nom d'un service est une clé (alphabet restreint), donc
                // toujours de l'UTF-8 valide ; un octet corrompu n'affole rien —
                // le service est simplement omis.
                let nom = core::str::from_utf8(enregistre.nom.octets()).ok()?;
                // **LA LIGNE DONNE L'IDENTITÉ, L'ANNUAIRE LOCAL L'ÉTAT**
                // (0.39.2) : une machine confiée ne s'annonce plus ici, et
                // son vivier vide dirait « parti » ce que l'annuaire local
                // voit vivant. Rien de rapporté : parti, motif inconnu.
                // **UN BAIL TENU ICI EN REPLI L'EMPORTE** (décision 113) : le
                // vivier de cette racine le voit vivant, l'état fédéré n'en
                // sait rien.
                if confiee
                    && !self.bail_vivant_ici(quel)
                    && let Some(lue) = self.etat_federe.lire(
                        machine,
                        enregistre.nom.octets(),
                        maintenant(),
                        self.expiration_federee_us,
                    )
                {
                    return self.rendre_un_service_federe(quel, nom, &lue);
                }
                match self.vivier.annonce(quel) {
                    // Dans le vivier, mais peut-être en instance de départ tant
                    // que le balayage ne l'a pas ôtée : on regarde son état.
                    Some(vivante) => match vivante.etat(instant()) {
                        asl_annuaire::Etat::Parti { motif } => {
                            encoder_les_deux(asl_api::corps::ServiceRendu {
                                service: quel,
                                nom,
                                etat: asl_api::corps::ServiceEtat::Parti {
                                    volontaire: Some(matches!(
                                        motif,
                                        asl_annuaire::MotifDeDepart::Volontaire
                                    )),
                                },
                                sonde: None,
                            })
                        }
                        // Vivant : on réémet l'objet d'annonce déjà éprouvé, tel
                        // qu'un daemon le reçoit, plutôt que d'en réécrire un.
                        asl_annuaire::Etat::Annonce | asl_annuaire::Etat::Joignable { .. } => {
                            let mut objet = alloc_reponse();
                            let n = vivante.reponse().ok()?.encoder(&mut objet).ok()?;
                            objet.truncate(n);
                            encoder_les_deux(asl_api::corps::ServiceRendu {
                                service: quel,
                                nom,
                                etat: asl_api::corps::ServiceEtat::Annonce { annonce: &objet },
                                sonde: None,
                            })
                        }
                    },
                    // Déclaré, mais aucune session vivante : parti, motif perdu.
                    None => encoder_les_deux(asl_api::corps::ServiceRendu {
                        service: quel,
                        nom,
                        etat: asl_api::corps::ServiceEtat::Parti { volontaire: None },
                        sonde: None,
                    }),
                }
            })
            .collect();

        // **ET CE QU'EN RAPPORTENT LES ANNUAIRES LOCAUX** (décision 60), pour
        // les noms dont cette racine n'a pas encore la ligne — depuis la
        // 0.40.0, elle la range au premier rapport (décision 100). Un nom
        // déjà rendu d'ici n'est pas rendu deux fois : sa ligne a déjà pris
        // l'état fédéré si la machine est confiée (0.39.2).
        rendus.extend(self.services_federes(machine, &noms_d_ici));
        let (annonces, sans_adresses) = rendus.into_iter().unzip();

        Trouvaille::ServicesDeMachine {
            demandeur,
            proprietaire: visee.proprietaire,
            domaine,
            annonces,
            sans_adresses,
        }
    }

    /// Les services qu'un annuaire local rapporte de cette machine, encodés
    /// comme l'écran les lit — les deux formes —, et dont le nom n'est pas
    /// parmi `deja` : les noms que cette racine tient elle-même.
    ///
    /// **Vivant si un membre le dit, parti s'ils le disent tous, rien pour ce
    /// que plus personne ne confirme** — la règle de [`crate::federation`].
    /// Un service fédéré parti se rend `parti`, sans motif (`volontaire:
    /// null`) : l'annuaire local ne le rapporte pas, et un écran doit voir
    /// qu'il a existé, comme pour un service tenu ici.
    fn services_federes(&self, machine: Identifiant, deja: &[Vec<u8>]) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.etat_federe
            .services_de(machine, maintenant(), self.expiration_federee_us)
            .into_iter()
            .filter(|(nom, _)| !deja.contains(nom))
            .filter_map(|(nom, lue)| {
                let nom = core::str::from_utf8(&nom).ok()?;
                self.rendre_un_service_federe(lue.service, nom, &lue)
            })
            .collect()
    }

    /// Un service tel qu'un annuaire local le rapporte, encodé comme l'écran
    /// le lit — les deux formes —, sous cet identifiant : le sien, ou celui
    /// de la ligne que cette racine tient (0.39.2 : la ligne donne
    /// l'identité, le rapport l'état).
    fn rendre_un_service_federe(
        &self,
        service: Identifiant,
        nom: &str,
        lue: &crate::federation::LueFederee,
    ) -> Option<(Vec<u8>, Vec<u8>)> {
        let sonde = asl_api::corps::SondeFederee {
            par: lue.membre,
            locale: lue
                .reponse
                .as_deref()
                .is_some_and(|reponse| self.sonde_de_l_interieur(lue.membre, reponse)),
        };
        encoder_les_deux(asl_api::corps::ServiceRendu {
            service,
            nom,
            etat: match lue.reponse.as_deref() {
                Some(annonce) => asl_api::corps::ServiceEtat::Annonce { annonce },
                None => asl_api::corps::ServiceEtat::Parti { volontaire: None },
            },
            sonde: Some(sonde),
        })
    }

    /// **Cette racine tient-elle ce service EN REPLI ?** C'est ce qui fait
    /// l'emporter son vivier sur l'état fédéré (décision 113). Une annonce
    /// d'avant la confiance, ou dont la connexion est tombée, n'en dit rien.
    fn bail_vivant_ici(&self, service: Identifiant) -> bool {
        self.vivier.en_repli(service, instant())
    }

    /// Le domaine de cette machine permet-il le repli aux racines
    /// (`roots_fallback`, décision 113) ? Seulement s'il est confié à un
    /// annuaire local qui vaut.
    fn repli_permis(&self, machine: Identifiant) -> bool {
        self.entrepot
            .domaine_de_machine(machine)
            .ok()
            .flatten()
            .and_then(|domaine| self.entrepot.repli_aux_racines(domaine).ok())
            .unwrap_or(false)
    }

    /// Cette machine est-elle rangée dans un domaine confié à un annuaire
    /// local ? Alors ce qui vit d'elle, c'est l'état fédéré qui le dit — même
    /// pour un service dont cette racine tient la ligne (0.39.2).
    fn confiee_a_un_annuaire_local(&self, machine: Identifiant) -> bool {
        self.entrepot
            .domaine_de_machine(machine)
            .ok()
            .flatten()
            .and_then(|domaine| self.entrepot.hebergeur_de_domaine(domaine).ok().flatten())
            .is_some()
    }

    /// **L'état d'écho de cette machine** (décisions 91 et 92), tel que
    /// `GET /v1/machines` et `GET /v1/domaines/{d}` le rendent — `None` sans
    /// `asl-echo` annoncé.
    ///
    /// - **Un écho dont cette racine tient le bail** : le constat de sa
    ///   sonde, ou `en_cours` ; `echo_par` est cette racine, `echo_depuis`
    ///   dit si l'adresse observée est de l'Internet (`exterieur`) ou d'un
    ///   réseau privé, de la boucle locale (`interieur`).
    /// - **Une machine d'un domaine hébergé** : le constat de la sonde du
    ///   dehors de cette racine s'il y en a un (décision 92 : `exterieur`,
    ///   `echo_par` à cette racine) ; sinon, ce que le membre rapporte — le
    ///   verdict du point UDP de l'écho dans son objet d'annonce, sous son
    ///   `n-…`, de l'intérieur ou non selon la règle de `sonde_locale`. **Un
    ///   membre ne rapporte pas `autre_cle`** : son rapport est l'objet
    ///   d'annonce, qui n'a que `injoignable` pour le dire.
    fn etat_d_echo(&self, machine: Identifiant) -> Option<asl_api::corps::EtatDEcho> {
        use asl_api::corps::{DepuisDEcho, EtatDEcho, MotDEcho};
        let ici = self
            .voie
            .identite
            .map(|cle| asl_cle::identifiant_de_racine(&cle.publique()));
        // **UN ÉCHO EN REPLI ICI SE LIT COMME UN ÉCHO DES RACINES** (décision
        // 113) : c'est cette racine qui tient son bail, et le sonde.
        let en_repli = self
            .entrepot
            .service_par_nom(machine, asl_proto::NOM_ASL_ECHO)
            .ok()
            .flatten()
            .is_some_and(|service| self.bail_vivant_ici(service));
        if self.confiee_a_un_annuaire_local(machine) && !en_repli {
            let lue = self.etat_federe.lire(
                machine,
                asl_proto::NOM_ASL_ECHO.as_bytes(),
                maintenant(),
                self.expiration_federee_us,
            )?;
            let reponse = lue.reponse.as_deref()?;
            if let Some(constat) = self
                .echos
                .du_dehors
                .get(&machine)
                .and_then(|dehors| dehors.constat)
            {
                return Some(EtatDEcho {
                    mot: constat.resultat.mot(),
                    a: Some(constat.a),
                    par: ici,
                    depuis: Some(DepuisDEcho::Exterieur),
                    via: constat.via,
                });
            }
            let mut tampons = asl_proto::cadrage::TamponsReponse::nouveaux();
            let lu = asl_proto::Reponse::decoder(reponse, &mut tampons).ok()?;
            let verdict = lu
                .joignabilite
                .iter()
                .find(|entree| entree.point.protocole == asl_proto::Protocole::Udp)?
                .verdict;
            // **PAR OÙ, D'APRÈS LE CANDIDAT QUI A RÉPONDU** : au port du bail,
            // `nat` ou `direct` selon le verdict de NAT ; à un autre port,
            // celui de la passerelle que le membre rapporte.
            let (mot, a, via) = match verdict {
                asl_proto::Verdict::Joignable { a, candidat } => {
                    let via = if candidat.port == lu.vu_depuis.port {
                        via_du_bail(lu.derriere_nat)
                    } else {
                        lue.passerelle
                            .and_then(passerelle_lue)
                            .map_or(asl_api::corps::ViaDEcho::Upnp, |p| via_de_passerelle(p.via))
                    };
                    (MotDEcho::Verifie, a, Some(via))
                }
                asl_proto::Verdict::Injoignable { a } => (MotDEcho::Injoignable, a, None),
                _ => return Some(EtatDEcho::EN_COURS),
            };
            let depuis = if self.sonde_de_l_interieur(lue.membre, reponse) {
                DepuisDEcho::Interieur
            } else {
                DepuisDEcho::Exterieur
            };
            return Some(EtatDEcho {
                mot,
                a: Some(a.millisecondes()),
                par: Some(lue.membre),
                depuis: Some(depuis),
                via,
            });
        }
        let service = self
            .entrepot
            .service_par_nom(machine, asl_proto::NOM_ASL_ECHO)
            .ok()
            .flatten()?;
        let vivante = self.vivier.annonce(service)?;
        if !vivante.est_un_echo() {
            return None;
        }
        Some(match self.echos.constats.get(&service) {
            Some(constat) => EtatDEcho {
                mot: constat.resultat.mot(),
                a: Some(constat.a),
                par: ici,
                depuis: Some(
                    if asl_annuaire::adresse_globale(vivante.vu_depuis().adresse) {
                        DepuisDEcho::Exterieur
                    } else {
                        DepuisDEcho::Interieur
                    },
                ),
                via: constat.via,
            },
            None => EtatDEcho::EN_COURS,
        })
    }

    /// Le membre s'est-il sondé de l'intérieur ? La règle est
    /// [`crate::federation::sonde_de_l_interieur`] ; ici, on lit l'adresse
    /// d'où il a vu venir le daemon, et celles où on le joint.
    fn sonde_de_l_interieur(&self, membre: Identifiant, reponse: &[u8]) -> bool {
        let mut tampons = asl_proto::cadrage::TamponsReponse::nouveaux();
        let Ok(lue) = asl_proto::Reponse::decoder(reponse, &mut tampons) else {
            return false;
        };
        let Ok(Some(lu)) = self.entrepot.membre_d_annuaire(membre) else {
            return false;
        };
        crate::federation::sonde_de_l_interieur(lue.vu_depuis.adresse, &lu.ou_joindre())
    }

    /// Les machines du compte qui demande, pour l'écran qui les liste.
    ///
    /// **LE COMPTE EST CELUI DE L'APPAREIL, ET PERSONNE NE LE NOMME.** On lit
    /// l'appareil de la session pour son propriétaire, comme
    /// [`Self::rassembler_les_autorisations`] ; nommer un compte donnerait à un
    /// appareil le droit de lire les machines d'un autre.
    fn rassembler_les_machines(&self) -> Trouvaille {
        let Some(appareil) = self.session.appareil() else {
            return Trouvaille::Rien;
        };
        let Ok(Some(rangee)) = self.entrepot.appareil(appareil) else {
            return Trouvaille::Rien;
        };
        let Ok(machines) = self.entrepot.machines_de_compte(rangee.proprietaire) else {
            return Trouvaille::Rien;
        };

        let elements = machines
            .into_iter()
            .filter_map(|(quelle, machine)| {
                // Le nom rangé est un texte libre déjà validé UTF-8 à l'entrée
                // (`Lecteur::texte_libre`) ; un octet corrompu ne panique pas —
                // la machine est simplement omise.
                let nom = core::str::from_utf8(machine.nom.octets()).ok()?;
                let alias = self.entrepot.alias_de_machine(quelle).ok().flatten();
                let rendue = asl_api::corps::MachineRendue {
                    machine: quelle,
                    nom,
                    alias: alias.as_ref().map(asl_registre::AliasDeMachine::texte),
                    capacites: asl_api::corps::Capacites {
                        annonce: machine.annonce,
                        lecture: machine.lecture,
                    },
                    enrolee: machine.cle.is_some(),
                    echo: self.etat_d_echo(quelle),
                };
                let mut sortie = alloc_reponse();
                let combien = rendue.encoder(&mut sortie).ok()?;
                sortie.truncate(combien);
                Some(sortie)
            })
            .collect();

        Trouvaille::Machines(elements)
    }

    /// Les appareils du compte qui demande, révoqués compris — voie appareil.
    fn rassembler_les_appareils(&self) -> Trouvaille {
        let Some(appareil) = self.session.appareil() else {
            return Trouvaille::Rien;
        };
        let Ok(Some(rangee)) = self.entrepot.appareil(appareil) else {
            return Trouvaille::Rien;
        };
        self.rassembler_les_appareils_de(rangee.proprietaire)
    }

    /// Les appareils du compte qui possède la machine qui demande, révoqués
    /// compris — voie machine (`protocole.md` §3).
    ///
    /// # LA MÊME LISTE, PAR UN AUTRE CHEMIN
    ///
    /// Un appareil remonte à son compte ; une machine remonte à son
    /// propriétaire. Ce qui suit est [`Self::rassembler_les_appareils_de`],
    /// le même, pour que la voie machine ne puisse pas dériver de l'écran
    /// Compte — un champ ajouté ici l'est là-bas, par construction.
    ///
    /// **Une machine sans clé n'a plus de propriétaire à qui demander.** La
    /// révocation ferme sa connexion au tour suivant ; une requête arrivée
    /// dans l'intervalle trouve une rangée sans clé, et c'est `Rien` — que
    /// l'étage 2 rend `401`, comme toute la voie.
    fn rassembler_les_appareils_du_proprietaire(&self) -> Trouvaille {
        let Some(machine) = self.session.machine() else {
            return Trouvaille::Rien;
        };
        let Ok(Some(rangee)) = self.entrepot.machine(machine) else {
            return Trouvaille::Rien;
        };
        if rangee.cle.is_none() {
            return Trouvaille::Rien;
        }
        self.rassembler_les_appareils_de(rangee.proprietaire)
    }

    /// Les appareils d'un compte, chacun encodé par
    /// `asl_api::corps::AppareilRendu` — l'objet de `GET /v1/appareils`, servi
    /// tel quel sur les deux voies.
    fn rassembler_les_appareils_de(&self, proprietaire: Identifiant) -> Trouvaille {
        let Ok(appareils) = self.entrepot.appareils_de_compte(proprietaire) else {
            return Trouvaille::Rien;
        };

        let elements = appareils
            .into_iter()
            .filter_map(|(quel, enregistre, rangee)| {
                // **UNE DESCRIPTION ILLISIBLE EST OMISE, PAS L'APPAREIL.** Le
                // modèle a été rangé par `NomRange`, donc il est de l'UTF-8
                // valide ; si un jour il ne l'était plus, c'est une étiquette
                // d'affichage qui manquerait, pas l'appareil qu'elle décrit.
                let description = rangee.as_ref().and_then(|quoi| {
                    Some(asl_api::corps::DescriptionAppareil {
                        systeme: match quoi.systeme {
                            asl_registre::Systeme::Ios => asl_api::corps::Systeme::Ios,
                            asl_registre::Systeme::Android => asl_api::corps::Systeme::Android,
                            asl_registre::Systeme::Macos => asl_api::corps::Systeme::Macos,
                        },
                        modele: core::str::from_utf8(quoi.modele.octets()).ok()?,
                    })
                });
                let rendue = asl_api::corps::AppareilRendu {
                    appareil: quel,
                    attestation: match enregistre.atteste {
                        asl_registre::Attestation::Aucune => {
                            asl_api::corps::AttestationRendue::Aucune
                        }
                        asl_registre::Attestation::Apple => {
                            asl_api::corps::AttestationRendue::Apple
                        }
                        asl_registre::Attestation::Android => {
                            asl_api::corps::AttestationRendue::Android
                        }
                        asl_registre::Attestation::Invitation => {
                            asl_api::corps::AttestationRendue::Invitation
                        }
                        asl_registre::Attestation::Attendue => {
                            asl_api::corps::AttestationRendue::Attendue
                        }
                    },
                    revoque: enregistre.revoque(),
                    description,
                };
                let mut sortie = alloc_reponse();
                let combien = rendue.encoder(&mut sortie).ok()?;
                sortie.truncate(combien);
                Some(sortie)
            })
            .collect();

        Trouvaille::Appareils(elements)
    }

    /// **Ce que ce compte peut voir ou localiser de ce que d'autres possèdent**,
    /// dans la forme qu'`asl-auth` juge : le calcul des droits (décision 40),
    /// une arête par accès. Écrit une fois pour les trois chemins qui lisent —
    /// `GET /v1/ou`, la résolution par nom, les machines d'un utilisateur.
    fn acces_de(
        &self,
        compte: Identifiant,
        voulu: asl_store::Voulu,
    ) -> Vec<asl_auth::Autorisation> {
        self.entrepot
            .acces(compte, voulu)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|acces| {
                asl_auth::Autorisation::nouvelle(
                    acces.proprietaire,
                    compte,
                    match acces.portee {
                        asl_registre::Portee::ToutLeCompte => asl_auth::Portee::ToutLeCompte,
                        asl_registre::Portee::UneMachine(quelle) => {
                            asl_auth::Portee::UneMachine(quelle)
                        }
                        asl_registre::Portee::UnService(quel) => asl_auth::Portee::UnService(quel),
                    },
                    false,
                )
                .ok()
            })
            .collect()
    }

    /// Les autorisations d'un compte, dans les deux sens.
    fn rassembler_les_autorisations(&self) -> Trouvaille {
        let Some(appareil) = self.session.appareil() else {
            return Trouvaille::Rien;
        };
        let Ok(Some(rangee)) = self.entrepot.appareil(appareil) else {
            return Trouvaille::Rien;
        };
        let compte = rangee.proprietaire;

        let (Ok(accordees), Ok(recues)) = (
            self.entrepot.autorisations_accordees(compte),
            self.entrepot.autorisations_recues_nommees(compte),
        ) else {
            return Trouvaille::Rien;
        };

        // **UN SEUL TABLEAU POUR LES DEUX SENS.** `par` et `a` disent déjà de
        // quel côté chacune est, et un lecteur qui connaît son identifiant sait
        // lequel il est. Deux tableaux auraient obligé l'application à savoir
        // dans lequel chercher.
        let elements = accordees
            .into_iter()
            .chain(recues)
            .filter_map(|(quelle, quoi)| {
                // L'étiquette rangée est un texte libre déjà validé UTF-8 à
                // l'entrée (`Lecteur::texte_libre`) ; un octet corrompu ne
                // panique pas — l'autorisation est simplement omise.
                let etiquette = core::str::from_utf8(quoi.etiquette.octets()).ok()?;
                let rendue = asl_api::corps::AutorisationRendue {
                    autorisation: quelle,
                    par: quoi.par,
                    a: quoi.a,
                    portee: match quoi.portee {
                        asl_registre::Portee::ToutLeCompte => asl_api::corps::Portee::ToutLeCompte,
                        asl_registre::Portee::UneMachine(q) => {
                            asl_api::corps::Portee::UneMachine(q)
                        }
                        asl_registre::Portee::UnService(q) => asl_api::corps::Portee::UnService(q),
                    },
                    revoquee: quoi.revoquee,
                    etiquette,
                };
                let mut sortie = alloc_reponse();
                let combien = rendue.encoder(&mut sortie).ok()?;
                sortie.truncate(combien);
                Some(sortie)
            })
            .collect();

        Trouvaille::Autorisations(elements)
    }

    /// Lance une sonde par point sondable, et rend la main aussitôt.
    ///
    /// # SEUL LE CANDIDAT RÉFLEXIF EST SONDÉ
    ///
    /// `sonde::sondable` en est le juge, et son en-tête dit pourquoi : sonder
    /// une adresse ANNONCÉE serait inutile — c'est une adresse du réseau du
    /// daemon, pas du nôtre — et ferait de l'annuaire un balayeur de notre
    /// propre réseau, avec notre IP.
    fn lancer_les_sondes(
        &mut self,
        machine: Identifiant,
        service: Identifiant,
        vivante: &asl_annuaire::Session,
        ordres: &asl_annuaire::Ordres,
    ) {
        for point in ordres.a_sonder() {
            if *self.en_vol >= sonde::EN_VOL_MAX {
                // **ON NE SONDE PAS, ET C'EST HONNÊTE** : le verdict reste
                // `en_cours`, ce qui est exactement la vérité.
                break;
            }
            // **L'ÉCHO SE SONDE PAR L'ÉCHO** (décision 92) : un datagramme
            // signé par l'annuaire qui tient le bail, et une réponse signée
            // de la clé de la machine.
            if vivante.est_un_echo() {
                let cle = cle_de_machine(self.entrepot, machine);
                let defi = (self.tirer_un_identifiant)();
                if let (Some(identite), Some(cle), Some(defi)) = (self.voie.identite, cle, defi)
                    && let Some(sonde) = SondeDEcho::du_bail(vivante, machine, point, cle)
                {
                    self.echos
                        .sondes
                        .insert(service, (machine, maintenant().saturating_div(1_000)));
                    lancer_une_sonde_d_echo(
                        sonde,
                        identite,
                        defi,
                        &self.rapports,
                        &self.reveil_de_la_boucle,
                        self.en_vol,
                        self.detour_d_echo(),
                    );
                }
                continue;
            }
            let mut candidats = [asl_proto::Candidat {
                protocole: point.protocole,
                adresse: core::net::IpAddr::V4(core::net::Ipv4Addr::UNSPECIFIED),
                port: point.port,
                origine: asl_proto::Origine::Reflexif,
            }; asl_annuaire::CANDIDATS_MAX];
            let combien = vivante.candidats(point, &mut candidats);

            let Some(ou) = candidats
                .get(..combien)
                .unwrap_or_default()
                .iter()
                .find_map(|candidat| sonde::sondable(*candidat).map(|ou| (ou, *candidat)))
            else {
                continue;
            };

            let (adresse, candidat) = ou;
            let rapports = self.rapports.clone();
            let reveil = Arc::clone(&self.reveil_de_la_boucle);
            #[cfg(feature = "porte-d-essai")]
            let lenteur = self.lenteur_de_sonde;
            *self.en_vol = self.en_vol.saturating_add(1);
            tokio::spawn(async move {
                let aboutie = sonde::aboutit(adresse).await.then_some(candidat);
                #[cfg(feature = "porte-d-essai")]
                if let Some(lenteur) = lenteur {
                    tokio::time::sleep(lenteur).await;
                }
                // Le canal est fermé quand l'annuaire s'éteint : il n'y a alors
                // plus personne pour le verdict, et ce n'est pas une faute.
                let _ = rapports.send(Verdict {
                    service,
                    point,
                    aboutie,
                    quand: asl_proto::Horodatage::depuis_millisecondes(
                        maintenant().saturating_div(1_000),
                    ),
                    maintenant: instant(),
                    echo: None,
                    via: None,
                    dehors: None,
                });
                // **Déposé AVANT de réveiller** : sans ce signal, le verdict
                // attendait le prochain paquet de n'importe qui — le
                // keepalive du daemon, dix secondes par défaut —, et la
                // poussée qui le porte au daemon avec lui.
                reveil.notify_one();
            });
        }
    }

    /// Rassemble ce qu'il faut pour décider d'une résolution.
    ///
    /// # POURQUOI TANT DE LECTURES POUR UNE QUESTION SI SIMPLE
    ///
    /// « Où est ce service ? » se décide sur quatre faits : ce que le demandeur
    /// a le DROIT de faire (ses capacités), à QUI il appartient, à qui appartient
    /// ce qu'il vise, et ce qu'on lui a accordé. Aucun ne se déduit des autres.
    ///
    /// **Un seul manquant, et l'on ne décide pas** : rendre `None` fait répondre
    /// `404`, exactement comme un refus.
    fn rassembler(&self, machine: Identifiant, nom: &str) -> Option<Resolution> {
        // Le demandeur : c'est la machine qui a prouvé sa clé sur CETTE
        // connexion, jamais une machine qu'une requête nommerait.
        let qui = self.session.machine()?;
        let demandeur = self.entrepot.machine(qui).ok().flatten()?;
        let demandeur = asl_auth::Machine::nouvelle(
            qui,
            demandeur.proprietaire,
            asl_auth::Capacites {
                annonce: demandeur.annonce,
                lecture: demandeur.lecture,
            },
        )
        .ok()?;

        let visee = self.entrepot.machine(machine).ok().flatten()?;

        // **LE SERVICE EST ICI, OU CHEZ L'ANNUAIRE LOCAL QUI HÉBERGE SA
        // MACHINE** (0.28.0) : dans le second cas, c'est son rapport — en
        // mémoire — qui dit le service et sa réponse. La décision qui suit est
        // la même : ce qu'on rend d'un service fédéré, on le rend à qui peut
        // le localiser, et à personne d'autre (`annuaires.md` §5.4).
        let (service, annonce) = match self.entrepot.service_par_nom(machine, nom).ok().flatten() {
            // **UNE LIGNE RANGÉE ICI, MAIS UNE MACHINE CONFIÉE À UN ANNUAIRE
            // LOCAL** (0.39.2) : le service est né aux racines, puis son
            // domaine a été confié. La ligne ne dit plus que l'IDENTITÉ ; ce
            // qui vit, et où, c'est l'annuaire local qui le rapporte — le
            // vivier des racines n'en tiendra plus rien (`421`).
            // **SAUF UN BAIL TENU ICI EN REPLI** (décision 113) : alors c'est
            // notre vivier qui le dit, comme pour toute machine.
            Some(service)
                if self.confiee_a_un_annuaire_local(machine) && !self.bail_vivant_ici(service) =>
            {
                (
                    service,
                    self.etat_federe
                        .lire(
                            machine,
                            nom.as_bytes(),
                            maintenant(),
                            self.expiration_federee_us,
                        )
                        .and_then(|lue| lue.reponse),
                )
            }
            // **CE QUI EST ANNONCÉ, LU MAINTENANT ET RÉVÉLÉ PLUS TARD.** C'est
            // notre propre mémoire : la lire ne dit rien à personne. La RENDRE
            // est une décision, et elle se prend à l'étage 2, après
            // l'autorisation.
            Some(service) => (
                service,
                self.vivier.annonce(service).and_then(|vivante| {
                    let mut sortie = alloc_reponse();
                    let combien = vivante.reponse().ok()?.encoder(&mut sortie).ok()?;
                    sortie.truncate(combien);
                    Some(sortie)
                }),
            ),
            None => {
                let lue = self.etat_federe.lire(
                    machine,
                    nom.as_bytes(),
                    maintenant(),
                    self.expiration_federee_us,
                )?;
                (lue.service, lue.reponse)
            }
        };
        let cible = asl_auth::Cible::nouvelle(service, machine, visee.proprietaire).ok()?;

        // **CE QUE LE DEMANDEUR PEUT LOCALISER** (décision 40).
        let autorisations = self.acces_de(demandeur.proprietaire(), asl_store::Voulu::Localiser);

        Some(Resolution {
            demandeur,
            cible,
            autorisations,
            annonce,
        })
    }
}

impl Service<'_> {
    /// Où la porte d'essai envoie les sondes par l'écho, s'il y en a une.
    #[cfg(feature = "porte-d-essai")]
    const fn detour_d_echo(&self) -> Option<SocketAddr> {
        self.detour_d_echo
    }

    /// Sans la porte d'essai : jamais de détour.
    #[cfg(not(feature = "porte-d-essai"))]
    #[expect(
        clippy::unused_self,
        reason = "la même signature que sous la porte d'essai"
    )]
    const fn detour_d_echo(&self) -> Option<SocketAddr> {
        None
    }

    /// Rassemble de quoi décider d'un jeton d'écho, et le signe
    /// (`POST /v1/echo/jetons`, décision 91).
    ///
    /// # LE MÊME TRAVAIL, QUOI QU'ON DÉCIDE (C9)
    ///
    /// La résolution est celle de `GET /v1/ou/{m}/asl-echo` — même lecture,
    /// même décision à l'étage 2 —, et **un jeton est signé dans tous les
    /// cas** : le vrai quand la machine, sa clé et celle du demandeur sont là,
    /// un leurre sinon, signé de la même clé et jamais rendu. « Pas de
    /// machine » ne répond donc pas plus vite que « pas le droit ».
    ///
    /// **Le débit d'abord** — un par seconde et par machine qui demande, dix
    /// d'avance —, avant toute lecture : il ne dépend que du demandeur.
    /// **Sans clé d'identité**, cette racine ne signe rien : `500`, le même
    /// pour toute cible.
    fn delivrer_un_jeton(&mut self, machine: Identifiant) -> Trouvaille {
        let Some(cle_racine) = self.voie.identite else {
            (self.voie.journal)(
                "jeton d'écho refusé : cette racine n'a pas de clé d'identité pour le signer",
            );
            return Trouvaille::Rien;
        };
        let Some(qui) = self.session.machine() else {
            return Trouvaille::Rien;
        };
        let maintenant_ms = maintenant().saturating_div(1_000);
        if !self.debit_de_jetons.prendre(qui, maintenant_ms) {
            (self.voie.journal)(&format!(
                "jeton d'écho refusé : {qui} en demande plus d'un par seconde"
            ));
            return Trouvaille::TropDEssais;
        }
        let resolution = self.rassembler(machine, asl_echo::NOM_SERVICE);
        let cle_de = |m: Identifiant| {
            self.entrepot
                .machine(m)
                .ok()
                .flatten()
                .and_then(|lue| lue.cle)
                .and_then(|liee| ClePublique::depuis_octets(liee.cle).ok())
        };
        let vrai = match (cle_de(machine), cle_de(qui)) {
            (Some(cle_cible), Some(cle_sondeur)) => asl_echo::Jeton::emettre(
                cle_racine,
                machine,
                cle_cible,
                qui,
                cle_sondeur,
                maintenant_ms,
            )
            .ok(),
            _ => None,
        };
        let (resolution, jeton) = match vrai {
            Some(jeton) => (resolution, jeton),
            // **LE LEURRE** : la même signature, sur la clé de cette racine
            // prise pour les deux machines. Il ne sort jamais — sans
            // résolution, l'étage 2 rend `404`.
            None => {
                let leurre = cle_racine.publique();
                match asl_echo::Jeton::emettre(
                    cle_racine,
                    machine,
                    leurre,
                    qui,
                    leurre,
                    maintenant_ms,
                ) {
                    Ok(jeton) => (None, jeton),
                    Err(_) => return Trouvaille::Rien,
                }
            }
        };
        Trouvaille::JetonEcho(Box::new(asl_session::JetonRassemble { resolution, jeton }))
    }
}

/// La clé que l'entrepôt tient pour cette machine — celle qui a authentifié
/// son bail ; chez un annuaire local, celle que `GET /v1/federation/machines`
/// lui a transmise.
fn cle_de_machine(entrepot: &Entrepot, machine: Identifiant) -> Option<ClePublique> {
    entrepot
        .machine(machine)
        .ok()
        .flatten()
        .and_then(|lue| lue.cle)
        .and_then(|liee| ClePublique::depuis_octets(liee.cle).ok())
}

/// Une sonde par l'écho, prête à partir.
struct SondeDEcho {
    /// Le service d'écho — celui du bail, ou celui qu'un membre rapporte.
    service: Identifiant,
    /// Sa machine.
    machine: Identifiant,
    /// Le point UDP de l'écho.
    point: asl_proto::PointEcoute,
    /// **Les candidats, dans l'ordre où ils se sondent** — celui de la
    /// passerelle d'abord, puis celui du bail (décision 97) —, et par où
    /// passerait la preuve venue de chacun (`echo_via`).
    cibles: Vec<(asl_proto::Candidat, asl_api::corps::ViaDEcho)>,
    /// La clé de la machine, contre laquelle la réponse se vérifie.
    cle: ClePublique,
    /// Côté racine, pour une sonde du dehors : la machine.
    dehors: Option<Identifiant>,
}

/// Par où passe une preuve venue du candidat du bail : `direct` si
/// l'adresse observée est une adresse de la machine (pas de NAT), `nat`
/// sinon — l'annuaire ne dit « direct » que ce qu'il a constaté (C6).
const fn via_du_bail(derriere_nat: asl_proto::VerdictNat) -> asl_api::corps::ViaDEcho {
    match derriere_nat {
        asl_proto::VerdictNat::Non => asl_api::corps::ViaDEcho::Direct,
        _ => asl_api::corps::ViaDEcho::Nat,
    }
}

/// Le mot d'`echo_via` pour ce que la passerelle a accordé.
const fn via_de_passerelle(via: asl_proto::ViaPasserelle) -> asl_api::corps::ViaDEcho {
    match via {
        asl_proto::ViaPasserelle::Upnp => asl_api::corps::ViaDEcho::Upnp,
        asl_proto::ViaPasserelle::Pcp => asl_api::corps::ViaDEcho::Pcp,
        asl_proto::ViaPasserelle::Natpmp => asl_api::corps::ViaDEcho::Natpmp,
    }
}

/// La passerelle, telle qu'un annuaire local la rapporte aux racines
/// (`asl_registre::PasserelleRapportee` : `1` UPnP, `2` PCP, `3` NAT-PMP).
fn passerelle_rapportee(passerelle: asl_proto::Passerelle) -> asl_registre::PasserelleRapportee {
    asl_registre::PasserelleRapportee {
        port: passerelle.port.valeur(),
        via: match passerelle.via {
            asl_proto::ViaPasserelle::Upnp => 1,
            asl_proto::ViaPasserelle::Pcp => 2,
            asl_proto::ViaPasserelle::Natpmp => 3,
        },
        externe: passerelle.externe,
    }
}

/// Et dans l'autre sens, côté racine.
fn passerelle_lue(rapportee: asl_registre::PasserelleRapportee) -> Option<asl_proto::Passerelle> {
    Some(asl_proto::Passerelle {
        port: asl_proto::Port::depuis_u16(rapportee.port).ok()?,
        via: match rapportee.via {
            1 => asl_proto::ViaPasserelle::Upnp,
            2 => asl_proto::ViaPasserelle::Pcp,
            _ => asl_proto::ViaPasserelle::Natpmp,
        },
        externe: rapportee.externe,
    })
}

impl SondeDEcho {
    /// La sonde d'un écho dont on tient le bail : **vers les seuls candidats
    /// réflexifs** — la passerelle, à l'adresse observée, puis le bail,
    /// adresse et port observés.
    fn du_bail(
        vivante: &asl_annuaire::Session,
        machine: Identifiant,
        point: asl_proto::PointEcoute,
        cle: ClePublique,
    ) -> Option<Self> {
        let mut candidats = [asl_proto::Candidat {
            protocole: point.protocole,
            adresse: core::net::IpAddr::V4(core::net::Ipv4Addr::UNSPECIFIED),
            port: point.port,
            origine: asl_proto::Origine::Reflexif,
        }; asl_annuaire::CANDIDATS_MAX];
        let combien = vivante.candidats(point, &mut candidats);
        let cibles: Vec<_> = candidats
            .get(..combien)
            .unwrap_or_default()
            .iter()
            .copied()
            .filter(|candidat| sonde::sondable_par_l_echo(*candidat).is_some())
            .map(|candidat| {
                let via = match vivante.passerelle() {
                    Some(passerelle) if passerelle.port == candidat.port => {
                        via_de_passerelle(passerelle.via)
                    }
                    _ => via_du_bail(vivante.derriere_nat()),
                };
                (candidat, via)
            })
            .collect();
        if cibles.is_empty() {
            return None;
        }
        Some(Self {
            service: vivante.service(),
            machine,
            point,
            cibles,
            cle,
            dehors: None,
        })
    }
}

/// Lance une sonde par l'écho : le datagramme signé par la clé d'identité de
/// cet annuaire, et, **candidat par candidat dans l'ordre**, trois envois
/// depuis une socket éphémère — le premier qui prouve arrête ; le verdict
/// part par le canal des rapports.
fn lancer_une_sonde_d_echo(
    sonde: SondeDEcho,
    identite: &CleSecrete,
    defi: [u8; 16],
    rapports: &tokio::sync::mpsc::UnboundedSender<Verdict>,
    reveil: &Arc<tokio::sync::Notify>,
    en_vol: &mut usize,
    detour: Option<SocketAddr>,
) {
    let annuaire = asl_cle::identifiant_de_racine(&identite.publique());
    let defi = asl_echo::DefiEcho::depuis_octets(defi);
    let Ok(datagramme) = asl_echo::SondeAnnuaire::signer(
        defi,
        annuaire,
        sonde.machine,
        maintenant().saturating_div(1_000),
        identite,
    ) else {
        return;
    };
    let octets = datagramme.octets();
    let rapports = rapports.clone();
    let reveil = Arc::clone(reveil);
    *en_vol = en_vol.saturating_add(1);
    tokio::spawn(async move {
        let attendu = sonde::Attendu {
            defi,
            machine: sonde.machine,
            sondeur: annuaire,
            cle: sonde.cle,
        };
        let mut resultat = sonde::ResultatEcho::Injoignable;
        let mut prouve = None;
        for (candidat, via) in &sonde.cibles {
            let Some(cible) = sonde::sondable_par_l_echo(*candidat) else {
                continue;
            };
            match sonde::prouver(detour.unwrap_or(cible), &octets, &attendu).await {
                sonde::ResultatEcho::Verifie => {
                    resultat = sonde::ResultatEcho::Verifie;
                    prouve = Some((*candidat, *via));
                    break;
                }
                sonde::ResultatEcho::AutreCle => resultat = sonde::ResultatEcho::AutreCle,
                sonde::ResultatEcho::Injoignable => {}
            }
        }
        let _ = rapports.send(Verdict {
            service: sonde.service,
            point: sonde.point,
            aboutie: prouve.map(|(candidat, _)| candidat),
            quand: asl_proto::Horodatage::depuis_millisecondes(maintenant().saturating_div(1_000)),
            maintenant: instant(),
            echo: Some(resultat),
            via: prouve.map(|(_, via)| via),
            dehors: sonde.dehors,
        });
        reveil.notify_one();
    });
}

/// Un service encodé sous ses deux formes (décision 104) : l'entière, et
/// celle **sans adresse**, où l'objet d'annonce d'un vivant est vide — `{}`.
/// Les décodeurs déployés (`asl` 0.22, les applications) lisent un objet
/// d'annonce vide comme un service vivant sans point ni diagnostic.
fn encoder_les_deux(rendu: asl_api::corps::ServiceRendu<'_>) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut entiere = alloc_reponse();
    let n = rendu.encoder(&mut entiere).ok()?;
    entiere.truncate(n);
    let reduit = asl_api::corps::ServiceRendu {
        etat: match rendu.etat {
            asl_api::corps::ServiceEtat::Annonce { .. } => {
                asl_api::corps::ServiceEtat::Annonce { annonce: b"{}" }
            }
            parti @ asl_api::corps::ServiceEtat::Parti { .. } => parti,
        },
        ..rendu
    };
    let mut sans_adresse = alloc_reponse();
    let n = reduit.encoder(&mut sans_adresse).ok()?;
    sans_adresse.truncate(n);
    Some((entiere, sans_adresse))
}

/// L'instant courant, comme `asl-annuaire` le compte.
///
/// **EN MILLISECONDES, ET MONOTONE PAR CONVENTION.** `asl_annuaire::Instant` est
/// une horloge de DÉCISION — elle sert à dire « ce bail a-t-il expiré ». On la
/// tire de la même source que le reste de la boucle, en divisant les
/// microsecondes : un bail se compte en dizaines de secondes, et la
/// milliseconde y est déjà une précision de trop.
/// Le mot du journal pour une attestation rangée.
const fn mot_d_attestation(atteste: asl_registre::Attestation) -> &'static str {
    match atteste {
        asl_registre::Attestation::Aucune => "aucune",
        asl_registre::Attestation::Apple => "apple",
        asl_registre::Attestation::Android => "android",
        asl_registre::Attestation::Attendue => "attendue",
        asl_registre::Attestation::Invitation => "invitation",
    }
}

fn instant() -> asl_annuaire::Instant {
    asl_annuaire::Instant::depuis_millisecondes(maintenant().saturating_div(1_000))
}

/// Combien de temps entre deux balayages des codes périmés, en millisecondes.
///
/// Cinq minutes. Un code vaut dix minutes ; il ne survit donc jamais plus de
/// quinze à sa mort, et il est refusé pendant tout ce temps.
const BALAYAGE_DES_CODES_MS: u64 = 5 * 60 * 1_000;

/// Combien de temps entre deux passages de la règle des orphelins, en
/// millisecondes.
///
/// **Une heure, et le premier passage au démarrage.** Le délai se compte en
/// jours (`modele.md` §2.1) : une heure de retard sur trente jours ne change
/// rien à personne, et c'est la cadence de l'expiration du journal. Au
/// démarrage, parce qu'un annuaire qui a été arrêté longtemps doit rattraper
/// ce qu'il aurait effacé — et parce qu'un essai n'attend pas une heure.
pub const BALAYAGE_DES_ORPHELINS_MS: u64 = 60 * 60 * 1_000;

/// Le port qu'on note quand un pair prétend parler depuis le zéro.
const PORT_DE_SECOURS: asl_proto::Port = match asl_proto::Port::depuis_u16(1) {
    Ok(port) => port,
    Err(_) => panic!("un est un port"),
};

/// Un tampon pour une réponse d'annonce.
///
/// `asl_proto::cadrage::MESSAGE_MAX` est la borne du protocole : au-delà, le
/// message ne serait de toute façon pas lisible par un pair.
fn alloc_reponse() -> Vec<u8> {
    vec![0_u8; asl_proto::cadrage::MESSAGE_MAX]
}

/// L'application qui sert l'API de l'annuaire en HTTP/3.
pub struct Annuaire<'a> {
    /// Un conducteur et une session par connexion vivante.
    connexions: HashMap<Vec<u8>, ParConnexion>,
    /// Ce qui se souvient, partagé par toutes les connexions.
    entrepot: &'a Entrepot,
    /// Toutes les annonces vivantes.
    vivier: Vivier,
    /// Ce que les sondes par l'écho ont constaté, et quand elles sont
    /// parties — en mémoire, comme le vivier (décision 92).
    echos: crate::sonde::Echos,
    /// Par où les sondes rapportent.
    rapports: tokio::sync::mpsc::UnboundedSender<Verdict>,
    /// Ce qu'elles rapportent, recueilli à chaque tour.
    verdicts: tokio::sync::mpsc::UnboundedReceiver<Verdict>,
    /// Combien de sondes sont en vol.
    en_vol: usize,
    /// De quoi tirer un identifiant de service.
    tirer_un_identifiant: &'a (dyn Fn() -> Option<[u8; 16]> + Send + Sync),
    /// De quoi tirer un défi.
    ///
    /// `Send + Sync` : l'écoute tourne dans une tâche, et ce qu'elle tient doit
    /// pouvoir y aller avec elle.
    tirer_un_defi: &'a (dyn Fn() -> Option<Defi> + Send + Sync),
    /// Combien de connexions ont parlé HTTP/3.
    servies: u64,
    /// Ce que cet annuaire exige d'un appareil qui s'enrôle.
    ///
    /// **Il n'y a pas de défaut** — voir `asl_auth::Politique`. L'exploitant
    /// dit laquelle il tient, et `asl-server` refuse de démarrer sans.
    politique: asl_auth::Politique,
    /// De quoi vérifier les attestations, si l'exploitant l'a fourni.
    attestations: Attestations<'a>,
    /// Le bail qu'on accorde : la cadence attendue et le délai d'inactivité.
    ///
    /// # POURQUOI IL VIENT DE L'ASSEMBLEUR, ET N'EST PLUS UNE CONSTANTE
    ///
    /// C'était la SEULE politique codée en dur dans cette boucle, alors que
    /// toutes les autres — l'attestation, l'inactivité du transport, le nombre
    /// de connexions — viennent du binaire. Une politique qu'on ne peut pas
    /// choisir est une politique qu'on ne peut pas éprouver : il fallait
    /// attendre trente secondes pour voir un bail expirer.
    ///
    /// **ET SURTOUT, IL DOIT S'ACCORDER AVEC L'INACTIVITÉ DU TRANSPORT.** Deux
    /// constantes dans deux fichiers finissent par diverger ; un paramètre
    /// laisse `asl-server` les dériver l'une de l'autre.
    bail: asl_proto::Bail,
    /// Quand les codes expirés ont été balayés pour la dernière fois.
    dernier_balayage: u64,
    /// Le délai de la règle des orphelins (`--orphans`), en millisecondes —
    /// `None` pour jamais.
    ///
    /// `docs/modele.md` §2.1 : un compte dont TOUS les appareils sont révoqués
    /// est effacé par la racine tant de temps après la révocation du dernier,
    /// cause `orphelin`. Jamais sur le silence (C6). Les deux racines doivent
    /// porter la même valeur — c'est une consigne de déploiement, pas une
    /// vérification.
    orphelins: Option<u64>,
    /// Quand la règle des orphelins est passée pour la dernière fois — zéro
    /// au démarrage, pour qu'elle passe au premier tour.
    dernier_passage_des_orphelins: u64,
    /// Ce que vit une invitation, en millisecondes (`--invitation-ttl`).
    invitation_ttl_ms: u64,
    /// Les échecs récents d'une invitation, par adresse — la limite de débit.
    ///
    /// **EN MÉMOIRE, ET JAMAIS RÉPLIQUÉE.** Une limite de débit qui se
    /// réplique serait un amplificateur : chaque racine porterait les échecs
    /// de l'autre, et un client honnête se ferait refuser pour les tentatives
    /// d'un tiers qu'il ne connaît pas. Elle ne survit pas non plus à un
    /// redémarrage, et c'est voulu — ce n'est pas un état du produit, c'est
    /// une garde du moment.
    echecs_d_invitation: EchecsParAdresse,
    /// Le débit des jetons d'écho (`POST /v1/echo/jetons`), par machine —
    /// en mémoire, comme celui des invitations.
    debit_de_jetons: DebitDeJetons,
    /// Les pairs révoqués dont il reste des connexions à fermer.
    revoques: Vec<Identifiant>,
    /// Ce que le tireur demande de fermer ici : une clé de machine révoquée,
    /// une annonce retirée, un appareil révoqué, appliqués depuis l'AUTRE
    /// racine (`docs/replication.md` §3.3).
    ///
    /// # POURQUOI UN CANAL, ET NON UN APPEL DIRECT
    ///
    /// Le tireur tourne dans SA tâche, et ne tient aucune connexion — c'est
    /// cette boucle qui les tient. Il applique l'opération à l'entrepôt partagé,
    /// puis NOMME ce qu'il faut fermer ; `au_tour` le verse dans [`Self::revoques`],
    /// et la fermeture suit le même chemin qu'une révocation locale.
    fermetures: Option<tokio::sync::mpsc::UnboundedReceiver<Consigne>>,
    /// Le réveil de la boucle ([`Application::reveil`]) : tout ce qui arrive
    /// par canal le signale en arrivant — instantanés lus (décision 28),
    /// verdicts de sonde, fermetures demandées par le tireur. **Un seul pour
    /// tous** : un réveil dit « regarde », et `au_tour` draine tous les canaux
    /// à chaque tour ; plusieurs ne diraient rien de plus.
    reveil_de_la_boucle: Arc<tokio::sync::Notify>,
    /// La connexion dont le datagramme a été lu ce tour-ci, s'il y en a eu un
    /// — posée par `a_la_lecture`, reprise par `apres_la_lecture`.
    ///
    /// **C'EST ELLE QU'ON NE FERME PAS DANS LE MÊME TOUR** : la réponse à la
    /// requête qui l'a condamnée — le `204` d'« Effacer mon compte » — n'est
    /// pas encore partie, et une connexion qu'on ferme n'émet plus un octet de
    /// flux. Elle tombe au tour suivant, comme avant la décision 29.
    lue_ce_tour: Option<Vec<u8>>,
    /// La dernière opération du journal que `suivre_le_journal` a vue.
    ///
    /// Ce qui permet à `apres_la_lecture`, qui passe à CHAQUE datagramme, de
    /// ne parcourir les flux de la voie que si le journal a bougé.
    journal_suivi: u64,
    /// La voie entre racines : nos clés, et où dire ce qui s'y passe.
    voie: Voie<'a>,
    /// L'identifiant `n-…` que la clé du pair donne, calculé une fois.
    pair_attendu: Option<Identifiant>,
    /// Ce que la requête en cours a préparé pour son flux de la voie.
    ///
    /// Vivant le temps d'un `a_la_lecture` : déposé par le service, ramassé
    /// par la boucle juste après, jamais gardé d'un tour à l'autre.
    suite: Option<SuiteAuPair>,
    /// Les comptes qu'une autorisation écrite ICI doit réveiller, en
    /// attendant le prochain tour (`protocole.md` §2.2, décision 9).
    a_reveiller: Vec<Identifiant>,
    /// Par où les comptes à réveiller partent vers le réveilleur
    /// (`crate::reveil`), s'il y en a un — `--push-roots`.
    ///
    /// # UN CANAL, ET RIEN QUI ATTENDE
    ///
    /// L'envoi est un appel sortant — résolution, TCP, TLS, jusqu'à cinq
    /// secondes. La boucle sert TOUTES les connexions (la leçon de la
    /// 0.18.0) : elle pose le compte dans le canal, et c'est une tâche à part
    /// qui résout, se connecte et attend. Sans réveilleur, rien ne part, et
    /// le flux des nouvelles est servi quand même.
    reveil: Option<tokio::sync::mpsc::UnboundedSender<Identifiant>>,
    /// Ce qui lit les instantanés hors de la boucle (décision 28).
    preparateur: Preparateur,
    /// Par où les lectures reviennent, recueillies à chaque tour.
    preparations: tokio::sync::mpsc::UnboundedReceiver<Preparation>,
    /// Ce que la porte d'essai ajoute avant chaque verdict de sonde.
    #[cfg(feature = "porte-d-essai")]
    lenteur_de_sonde: Option<std::time::Duration>,
    /// Où la porte d'essai envoie les sondes par l'écho, à la place du
    /// candidat réflexif — voir [`Annuaire::detourner_l_echo_pour_un_essai`].
    #[cfg(feature = "porte-d-essai")]
    detour_d_echo: Option<SocketAddr>,
    /// L'adresse IPv4 que la porte d'essai fait croire observée chez tout
    /// membre — voir [`Annuaire::habiller_l_ipv4_des_membres_pour_un_essai`].
    #[cfg(feature = "porte-d-essai")]
    ipv4_d_essai: Option<core::net::Ipv4Addr>,
    /// Côté racine : l'état des services que les annuaires locaux
    /// rapportent (0.28.0). **En mémoire, et seulement ici** (C13 amendée) —
    /// ni l'entrepôt ni la voie entre racines ne le voient.
    etat_federe: crate::federation::EtatFedere,
    /// Combien de temps on croit un rapport qu'aucun membre ne confirme, en
    /// microsecondes ([`crate::federation::EXPIRATION_US`] en service).
    expiration_federee_us: u64,
    /// Quand l'état fédéré a été balayé pour la dernière fois.
    dernier_balayage_federe: u64,
    /// Côté annuaire local : où la boucle publie l'état de ses services pour
    /// les fédérateurs — `None` sur une racine.
    publies: Option<Arc<crate::federation::ServicesPublies>>,
    /// Quand la boucle a publié pour la dernière fois.
    derniere_publication: u64,
    /// Côté annuaire local : ce que les fédérateurs concluent de la paire
    /// (décision 70) — `None` sur une racine.
    paire_jugee: Option<Arc<crate::federation::PaireJugee>>,
}

impl<'a> Annuaire<'a> {
    /// Une application neuve, servant depuis cet entrepôt.
    ///
    /// **ELLE NE PREND PLUS DE LIAISON DE CANAL** : celle-ci est propre à chaque
    /// connexion, et s'exporte de sa poignée de main plutôt que de se calculer
    /// une fois pour toutes depuis notre certificat.
    ///
    /// `tirer_un_defi` rend trente-deux octets imprévisibles, ou `None` si le noyau
    /// a refusé — auquel cas la réponse sera `500`, jamais un défi de repli.
    ///
    /// `voie` porte les clés de la voie entre racines, ou [`Voie::AUCUNE`].
    ///
    /// **La règle des orphelins ne passe pas tant qu'on ne l'a pas réglée**
    /// ([`Annuaire::effacer_les_orphelins_apres`]) : une application montée
    /// sans délai n'efface jamais un compte d'elle-même.
    ///
    /// **L'entrepôt arrive dans son `Arc`** (0.20.0) : la boucle le lit par
    /// référence, mais un instantané se lit sur un fil à part, qui doit en
    /// tenir un clone (décision 28).
    #[must_use]
    pub fn new(
        entrepot: &'a Arc<Entrepot>,
        tirer_un_defi: &'a (dyn Fn() -> Option<Defi> + Send + Sync),
        tirer_un_identifiant: &'a (dyn Fn() -> Option<[u8; 16]> + Send + Sync),
        politique: asl_auth::Politique,
        attestations: Attestations<'a>,
        bail: asl_proto::Bail,
        voie: Voie<'a>,
    ) -> Self {
        let (rapports, verdicts) = tokio::sync::mpsc::unbounded_channel();
        let (dire, preparations) = tokio::sync::mpsc::unbounded_channel();
        let pair_attendu = voie.pair.as_ref().map(asl_cle::identifiant_de_racine);
        let reveil_de_la_boucle = Arc::new(tokio::sync::Notify::new());
        Self {
            connexions: HashMap::new(),
            entrepot: entrepot.as_ref(),
            vivier: Vivier::nouveau(),
            echos: crate::sonde::Echos::default(),
            rapports,
            verdicts,
            en_vol: 0,
            tirer_un_identifiant,
            tirer_un_defi,
            servies: 0,
            politique,
            attestations,
            bail,
            dernier_balayage: 0,
            orphelins: None,
            dernier_passage_des_orphelins: 0,
            invitation_ttl_ms: INVITATION_TTL_DEFAUT_MS,
            echecs_d_invitation: EchecsParAdresse::neufs(),
            debit_de_jetons: DebitDeJetons::neuf(),
            revoques: Vec::new(),
            voie,
            pair_attendu,
            suite: None,
            fermetures: None,
            reveil_de_la_boucle: Arc::clone(&reveil_de_la_boucle),
            lue_ce_tour: None,
            journal_suivi: 0,
            a_reveiller: Vec::new(),
            reveil: None,
            preparateur: Preparateur {
                entrepot: Arc::clone(entrepot),
                dire,
                reveil: reveil_de_la_boucle,
                #[cfg(feature = "porte-d-essai")]
                lenteur: None,
                #[cfg(feature = "porte-d-essai")]
                panne: None,
            },
            preparations,
            #[cfg(feature = "porte-d-essai")]
            lenteur_de_sonde: None,
            #[cfg(feature = "porte-d-essai")]
            detour_d_echo: None,
            #[cfg(feature = "porte-d-essai")]
            ipv4_d_essai: None,
            etat_federe: crate::federation::EtatFedere::nouveau(),
            expiration_federee_us: crate::federation::EXPIRATION_US,
            dernier_balayage_federe: 0,
            publies: None,
            paire_jugee: None,
            derniere_publication: 0,
        }
    }

    /// Oublie, au plus une fois par expiration, ce qu'aucun annuaire local ne
    /// confirme plus — la mémoire ne garde pas les maisons disparues.
    fn balayer_l_etat_federe(&mut self) {
        let maintenant = maintenant();
        if maintenant
            < self
                .dernier_balayage_federe
                .saturating_add(self.expiration_federee_us)
        {
            return;
        }
        self.dernier_balayage_federe = maintenant;
        self.etat_federe
            .oublier_les_perimes(maintenant, self.expiration_federee_us);
    }

    /// Côté racine : combien de temps croire un rapport d'annuaire local
    /// qu'aucun membre ne confirme, en microsecondes.
    ///
    /// Trente secondes en service ([`crate::federation::EXPIRATION_US`]) ; un
    /// essai le raccourcit pour voir tomber un service sans attendre.
    pub const fn expirer_l_etat_federe_apres(&mut self, delai_us: u64) {
        self.expiration_federee_us = delai_us;
    }

    /// Côté annuaire local : publie l'état de nos services ici, pour que les
    /// fédérateurs le poussent aux racines (`crate::federation`).
    pub fn publier_l_etat_dans(&mut self, publies: Arc<crate::federation::ServicesPublies>) {
        self.publies = Some(publies);
    }

    /// Côté annuaire local : ce que les fédérateurs concluent de la paire,
    /// que `GET /v1/version` rend (0.36.0, décision 70).
    pub fn dire_la_paire_depuis(&mut self, jugee: Arc<crate::federation::PaireJugee>) {
        self.paire_jugee = Some(jugee);
    }

    /// Publie l'état des services de nos machines fédérées, au plus tous les
    /// dixièmes de seconde.
    ///
    /// **Toutes les machines fédérées, et tous leurs services déclarés** —
    /// vivants avec leur réponse, les autres « partis » : une racine apprend
    /// ainsi qu'un daemon s'en est allé sans attendre que son rapport vieillisse.
    fn publier(&mut self) {
        let Some(publies) = &self.publies else {
            return;
        };
        let maintenant = maintenant();
        if maintenant < self.derniere_publication.saturating_add(100_000) {
            return;
        }
        self.derniere_publication = maintenant;
        let Ok(machines) = self.entrepot.machines_federees() else {
            return;
        };
        let mut liste = Vec::new();
        for (machine, _) in machines {
            let Ok(services) = self.entrepot.services_de_machine(machine) else {
                continue;
            };
            for (service, rangee) in services {
                let reponse = self.vivier.annonce(service).and_then(|vivante| {
                    let mut sortie = alloc_reponse();
                    let combien = vivante.reponse().ok()?.encoder(&mut sortie).ok()?;
                    sortie.truncate(combien);
                    Some(sortie)
                });
                let passerelle = self
                    .vivier
                    .annonce(service)
                    .and_then(asl_annuaire::Session::passerelle)
                    .map(passerelle_rapportee);
                liste.push(crate::federation::ServicePublie {
                    service,
                    machine,
                    nom: rangee.nom,
                    reponse,
                    passerelle,
                });
            }
        }
        publies.publier(liste);
    }

    /// Ralentit chaque lecture d'instantané de ce délai, sur son fil.
    ///
    /// **La porte d'essai, et rien d'autre** : cette méthode n'existe que sous
    /// la fonctionnalité `porte-d-essai`, que seules les dépendances de
    /// développement de cette crate activent. Elle permet à un essai de
    /// montrer que la boucle sert PENDANT une préparation, sans garnir un
    /// entrepôt d'un million d'enregistrements.
    #[cfg(feature = "porte-d-essai")]
    pub const fn ralentir_les_instantanes_pour_un_essai(&mut self, lenteur: std::time::Duration) {
        self.preparateur.lenteur = Some(lenteur);
    }

    /// Remplace chaque lecture d'instantané par cette panne.
    ///
    /// **La porte d'essai, et rien d'autre**, comme la méthode précédente :
    /// une faute de redb et une panique de l'entrepôt ne se provoquent pas
    /// sur un fichier sain, et ce sont les deux issues que la décision 28
    /// promet de traiter.
    #[cfg(feature = "porte-d-essai")]
    pub const fn faire_tomber_les_instantanes_pour_un_essai(&mut self, panne: PanneDInstantane) {
        self.preparateur.panne = Some(panne);
    }

    /// Retarde chaque verdict de sonde de ce délai avant qu'il soit déposé.
    ///
    /// **La porte d'essai, et rien d'autre.** Une sonde vers la boucle locale
    /// aboutit en une milliseconde : son verdict arrive avant même que le
    /// daemon ait acquitté la réponse `en_cours`, et le datagramme de cet
    /// acquittement réveille la boucle — le défaut que le réveil corrige ne se
    /// verrait pas. Retardé, le verdict arrive quand la connexion est
    /// silencieuse, et seul le réveil peut le faire partir.
    #[cfg(feature = "porte-d-essai")]
    pub const fn retarder_les_verdicts_pour_un_essai(&mut self, lenteur: std::time::Duration) {
        self.lenteur_de_sonde = Some(lenteur);
    }

    /// **La porte d'essai de l'écho** : les sondes par l'écho partent vers
    /// cette adresse, et non vers le candidat réflexif. Un essai ne tient pas
    /// la socket de sa connexion QUIC ; il tient un faux écho à côté, qui
    /// répond de la clé de la machine — tout le reste du chemin est le vrai.
    #[cfg(feature = "porte-d-essai")]
    pub const fn detourner_l_echo_pour_un_essai(&mut self, ou: SocketAddr) {
        self.detour_d_echo = Some(ou);
    }

    /// Où la porte d'essai envoie les sondes par l'écho, s'il y en a une.
    #[cfg(feature = "porte-d-essai")]
    const fn detour_d_echo(&self) -> Option<SocketAddr> {
        self.detour_d_echo
    }

    /// Sans la porte d'essai : jamais de détour.
    #[cfg(not(feature = "porte-d-essai"))]
    #[expect(
        clippy::unused_self,
        reason = "la même signature que sous la porte d'essai"
    )]
    const fn detour_d_echo(&self) -> Option<SocketAddr> {
        None
    }

    /// **La porte d'essai de la visite IPv4** (décision 107) : l'adresse
    /// IPv4 qu'on retient d'un membre est celle-ci, et non la boucle locale
    /// d'où l'essai parle — une adresse globale, que la règle de la sonde
    /// du dehors accepte. Tout le reste du chemin est le vrai.
    #[cfg(feature = "porte-d-essai")]
    pub const fn habiller_l_ipv4_des_membres_pour_un_essai(&mut self, ipv4: core::net::Ipv4Addr) {
        self.ipv4_d_essai = Some(ipv4);
    }

    /// L'adresse d'où un membre parle, telle qu'on la retient.
    #[cfg(feature = "porte-d-essai")]
    fn adresse_de_membre(&self, pair: SocketAddr) -> std::net::IpAddr {
        match (self.ipv4_d_essai, pair.ip().to_canonical()) {
            (Some(habit), std::net::IpAddr::V4(_)) => std::net::IpAddr::V4(habit),
            (_, vue) => vue,
        }
    }

    /// Sans la porte d'essai : celle qu'on voit.
    #[cfg(not(feature = "porte-d-essai"))]
    #[expect(
        clippy::unused_self,
        reason = "la même signature que sous la porte d'essai"
    )]
    fn adresse_de_membre(&self, pair: SocketAddr) -> std::net::IpAddr {
        pair.ip()
    }

    /// Recueille les instantanés lus hors de la boucle, et remplit leurs flux.
    ///
    /// # CE QUI REVIENT, ET CE QU'ON EN FAIT
    ///
    /// - **La connexion est tombée** entre-temps, ou son flux n'attend plus :
    ///   la lecture est jetée. Le tireur redemandera un instantané entier, qui
    ///   fusionne sans dommage.
    /// - **Les cadres** : le flux les porte, part après part, comme avant.
    ///   L'amorçage se dit ICI, avec sa taille (§8) — c'est maintenant qu'on
    ///   la connaît.
    /// - **Une faute de l'entrepôt** : la réponse `200` est déjà partie, donc
    ///   le flux se ferme VIDE. Le tireur lit une part sans cadre ni fin,
    ///   `InstantaneTronque`, et sa reprise joue — avec son recul, pas en
    ///   boucle serrée. Avant, la même faute rendait un statut d'erreur :
    ///   l'effet chez le tireur est le même, une reprise.
    /// - **Une panique** : relancée ici, dans la boucle, comme si la lecture
    ///   y avait eu lieu — ce qui était le cas avant.
    fn recueillir_les_instantanes(&mut self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut a_pousser = Vec::new();
        while let Ok(Preparation {
            connexion,
            resultat,
        }) = self.preparations.try_recv()
        {
            let lu = match resultat {
                Ok(lu) => lu,
                Err(panique) => std::panic::resume_unwind(panique),
            };
            let Some(etat) = self.connexions.get_mut(&connexion) else {
                continue;
            };
            let racine = etat
                .session
                .racine()
                .map_or_else(String::new, |qui| qui.texte().as_str().to_owned());
            let Some(flux) = etat.flux_pair.as_mut().filter(|flux| flux.en_preparation) else {
                continue;
            };
            flux.en_preparation = false;
            match lu {
                Ok((cadres, octets)) => {
                    (self.voie.journal)(&format!(
                        "{racine} s'amorce par instantané : {} cadres, {octets} octets, par \
                         parts de {PART_OCTETS_MAX} au plus",
                        cadres.len()
                    ));
                    flux.a_venir = cadres.into();
                }
                Err(quoi) => {
                    (self.voie.journal)(&format!(
                        "l'instantané demandé par {racine} ne se lit pas ({quoi}) : le flux se \
                         ferme vide, le tireur reprendra"
                    ));
                    flux.a_clore = true;
                }
            }
            a_pousser.push((connexion, Vec::new()));
        }
        a_pousser
    }

    /// Branche le réveilleur : chaque autorisation écrite ici lui passera le
    /// compte bénéficiaire (`protocole.md` §2.2).
    ///
    /// **APPELÉ UNE FOIS, AU MONTAGE**, et seulement quand l'exploitant a
    /// donné `--push-roots` : sans lui, rien ne part.
    pub fn reveiller_par(&mut self, reveil: tokio::sync::mpsc::UnboundedSender<Identifiant>) {
        self.reveil = Some(reveil);
    }

    /// Règle ce que vit une invitation, en millisecondes
    /// (`--invitation-ttl`, `protocole.md` §2.2).
    ///
    /// **APPELÉ UNE FOIS, AU MONTAGE**, comme les deux réglages voisins. Sans
    /// cet appel, vingt-quatre heures.
    pub const fn invitations_vivent(&mut self, combien_ms: u64) {
        self.invitation_ttl_ms = combien_ms;
    }

    /// Règle le délai de la règle des orphelins, en millisecondes
    /// (`--orphans`, `docs/modele.md` §2.1).
    ///
    /// **APPELÉ UNE FOIS, AU MONTAGE**, comme [`Annuaire::fermetures`]
    /// — et pas du tout pour `--orphans 0` : sans délai, la racine n'efface
    /// jamais un compte d'elle-même. Le premier passage a lieu au premier
    /// tour, puis toutes les heures.
    pub const fn effacer_les_orphelins_apres(&mut self, delai_ms: u64) {
        self.orphelins = Some(delai_ms);
    }

    /// Ce par quoi le tireur demande de fermer ici (`docs/replication.md`
    /// §3.3).
    ///
    /// **APPELÉ UNE FOIS, AU MONTAGE** : le tireur applique les opérations de
    /// l'autre racine à l'entrepôt, et nomme par ceci les machines et
    /// appareils dont les connexions doivent tomber ici. `au_tour` les verse
    /// dans la file des révocations, et la boucle les ferme comme les siennes.
    /// Un second appel remplace le canal du premier.
    pub fn fermetures(&mut self) -> Fermetures {
        let (canal, entendre) = tokio::sync::mpsc::unbounded_channel();
        self.fermetures = Some(entendre);
        Fermetures {
            canal,
            reveil: Arc::clone(&self.reveil_de_la_boucle),
        }
    }

    /// Écrit ce qui attend sur le flux de la voie, cadre la suite dans la
    /// part, et le ferme s'il est fini.
    ///
    /// Rend `true` quand le flux n'a plus rien à faire ici — fermé, ou
    /// refusé par le transport — et doit être oublié.
    fn vidanger(conducteur: &mut Http3, connexion: &mut Connection, flux: &mut FluxPair) -> bool {
        loop {
            flux.cadrer_une_trame();
            if flux.en_attente.is_empty() {
                break;
            }
            let resultat = connexion.write(flux.flux, &flux.en_attente);
            match resultat {
                // Le transport est plein : la suite au tour suivant.
                Ok(0) => break,
                Ok(pris) => {
                    flux.en_attente.drain(..pris.min(flux.en_attente.len()));
                }
                // Le flux n'émet plus — le pair l'a annulé, ou la connexion
                // se ferme. Ce qui restait est perdu, et le tireur reprendra
                // depuis son curseur : c'est ce que le curseur existe pour
                // permettre.
                Err(_) => return true,
            }
        }
        if flux.en_attente.is_empty() && flux.a_clore {
            let _ = conducteur.clore(&mut Pont(connexion), flux.flux);
            return true;
        }
        false
    }

    /// Oublie le flux de la voie de cette connexion — et garde ce qu'il
    /// restait d'un instantané, pour le flux suivant.
    fn oublier_le_flux(etat: &mut ParConnexion) {
        if let Some(flux) = etat.flux_pair.take()
            && flux.curseur.is_none()
            && !flux.a_venir.is_empty()
        {
            etat.reste_d_instantane = Some(flux.a_venir);
        }
    }

    /// Ce que chaque flux de la voie a de neuf à pousser, ce tour-ci.
    ///
    /// # UNE LECTURE D'ENTIER PAR TOUR, ET LE JOURNAL SEULEMENT S'IL A BOUGÉ
    ///
    /// `Entrepot::derniere_operation` est posé après chaque commit qui
    /// journalise ; tant qu'il n'a pas dépassé ce que le flux a vu, il n'y a
    /// rien à relire. Et tant qu'un flux a de l'attente, il ne relit pas non
    /// plus : c'est la contre-pression de `FluxPair`.
    fn suivre_le_journal(&mut self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let derniere = self.entrepot.derniere_operation();
        self.journal_suivi = derniere;
        let mut a_pousser = Vec::new();
        for (clef, etat) in &mut self.connexions {
            let Some(flux) = &mut etat.flux_pair else {
                continue;
            };
            if flux.en_attente.is_empty()
                && flux.a_venir.is_empty()
                && !flux.a_clore
                && let Some(curseur) = flux.curseur
                && flux.vu_jusqu_a < derniere
            {
                match self.entrepot.operations_apres(curseur) {
                    Ok(Rattrapage::Operations(cadres)) => {
                        flux.vu_jusqu_a = derniere;
                        if !cadres.is_empty() {
                            match dernier_compteur(&cadres) {
                                Some(compteur) => {
                                    flux.curseur = Some(compteur);
                                    flux.a_venir.extend(cadres);
                                }
                                None => {
                                    (self.voie.journal)(
                                        "une opération du journal ne se relit pas : le flux se ferme",
                                    );
                                    flux.a_clore = true;
                                }
                            }
                        }
                    }
                    // Le journal s'est expiré sous le lecteur, ou la base
                    // refuse : on ferme, et le tireur rouvre depuis son
                    // curseur — il recevra le `410`, et s'amorcera.
                    Ok(Rattrapage::HorsJournal { .. }) | Err(_) => {
                        (self.voie.journal)(
                            "le journal ne remonte plus jusqu'au curseur d'un flux ouvert : il se ferme",
                        );
                        flux.a_clore = true;
                    }
                }
            }
            if flux.a_pousser() {
                a_pousser.push((clef.clone(), Vec::new()));
            }
        }
        a_pousser
    }

    /// Combien d'annonces vivent.
    #[must_use]
    pub fn annonces_vivantes(&self) -> usize {
        self.vivier.combien()
    }

    /// Combien de connexions ont parlé HTTP/3.
    #[must_use]
    pub const fn servies(&self) -> u64 {
        self.servies
    }

    /// Traduit les pairs révoqués en connexions à fermer.
    ///
    /// # C'EST ICI QUE « EFFET IMMÉDIAT » DEVIENT VRAI
    ///
    /// Révoquer écrit dans l'entrepôt, ce qui suffit à refuser la PROCHAINE
    /// authentification. Mais une connexion déjà authentifiée porte son pair
    /// avec elle — c'est tout l'intérêt du transport tenu (`protocole.md` §3) —,
    /// et elle continuerait donc de servir. **La connexion EST le bail** : la
    /// fermer fait tomber les annonces du daemon, sans qu'on ait à toucher au
    /// vivier ; `a_la_fermeture` s'en charge, comme pour un départ ordinaire.
    ///
    /// **Une seule traduction par tour, et la liste est vidée.** Un pair qui
    /// ouvrirait une connexion neuve après coup ne s'authentifierait pas : sa
    /// clé n'est plus là. Il n'y a donc rien à retenir.
    /// Verse les comptes à réveiller : une ligne sur chaque flux des
    /// nouvelles qui les écoute, et le compte au réveilleur.
    ///
    /// **RIEN N'ATTEND ICI** : écrire une ligne est une consigne à la boucle,
    /// passer un compte au réveilleur est un envoi sur un canal sans borne.
    /// Ce que le réveilleur fera — résoudre, se connecter, attendre cinq
    /// secondes — se passe dans sa tâche.
    fn reveiller(&mut self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut a_pousser = Vec::new();
        for compte in core::mem::take(&mut self.a_reveiller) {
            for (clef, etat) in &self.connexions {
                if etat.nouvelles_de == Some(compte) {
                    a_pousser.push((clef.clone(), LIGNE_AUTORISATION.to_vec()));
                }
            }
            if let Some(reveil) = &self.reveil {
                // Un réveilleur arrêté ne rend pas l'autorisation fausse : elle
                // est écrite, et l'application la verra à la relecture.
                let _ = reveil.send(compte);
            }
        }
        a_pousser
    }

    fn consignes_de_fermeture(&mut self) -> crate::quic::Consignes {
        self.consignes_de_fermeture_sauf(None)
    }

    /// La même traduction, en épargnant une connexion pour ce tour-ci.
    ///
    /// Le pair révoqué de la connexion épargnée est remis dans
    /// [`Self::revoques`] : elle tombera au tour suivant, et les autres
    /// connexions du même pair tout de suite.
    fn consignes_de_fermeture_sauf(&mut self, epargnee: Option<&[u8]>) -> crate::quic::Consignes {
        if self.revoques.is_empty() {
            return crate::quic::Consignes::default();
        }
        let revoques = core::mem::take(&mut self.revoques);
        let mut a_fermer = Vec::new();
        for (clef, etat) in &self.connexions {
            let Some(pair) = etat.session.pair().filter(|pair| revoques.contains(pair)) else {
                continue;
            };
            if epargnee == Some(clef.as_slice()) {
                if !self.revoques.contains(&pair) {
                    self.revoques.push(pair);
                }
                continue;
            }
            a_fermer.push(clef.clone());
        }
        crate::quic::Consignes {
            a_fermer,
            a_pousser: Vec::new(),
        }
    }

    /// La poussée d'un service, telle qu'elle part sur le fil.
    ///
    /// **ELLE NE PORTE AUCUN IDENTIFIANT DE SERVICE** (`protocole.md` §1.4) : la
    /// connexion le détermine déjà, et l'y remettre serait un champ qui peut
    /// CONTREDIRE la connexion sur laquelle il arrive.
    fn composer_une_poussee(&self, service: Identifiant) -> Option<Vec<u8>> {
        let vivante = self.vivier.annonce(service)?;
        let mut sortie = alloc_reponse();
        let combien = vivante.poussee().ok()?.encoder(&mut sortie).ok()?;
        sortie.truncate(combien);
        Some(sortie)
    }

    /// Efface les codes d'enrôlement périmés, de loin en loin.
    ///
    /// # POURQUOI PAS À CHAQUE TOUR
    ///
    /// C'est un balayage de table, et la boucle en fait des milliers par
    /// seconde. **Il ne change aucune décision** — un code expiré est refusé de
    /// toute façon, `asl_auth::decider_enrolement` le dit —, donc rien n'exige
    /// qu'il soit prompt. Il empêche seulement une table de secrets morts de
    /// grandir sans fin.
    fn balayer_les_codes(&mut self) {
        let maintenant_ms = maintenant().saturating_div(1_000);
        if maintenant_ms.saturating_sub(self.dernier_balayage) < BALAYAGE_DES_CODES_MS {
            return;
        }
        self.dernier_balayage = maintenant_ms;
        // Une base qui refuse ne doit pas arrêter la boucle : le balayage
        // reviendra, et rien ne dépend de lui.
        let _ = self.entrepot.expirer_les_enrolements(maintenant_ms);
        // **ET LES INVITATIONS, AU MÊME BALAYAGE** : une invitation expirée
        // est refusée de toute façon, ceci empêche seulement une table de
        // secrets morts de grandir (`protocole.md` §2.2).
        let _ = self.entrepot.expirer_les_invitations(maintenant_ms);
    }

    /// Efface les comptes orphelins, au démarrage puis de loin en loin
    /// (`docs/modele.md` §2.1, la règle des orphelins).
    ///
    /// # ICI, ET NON DANS UNE TÂCHE À PART
    ///
    /// Comme le balayage des codes : c'est un passage de table, rare, qui ne
    /// change aucune décision de requête. Mais lui a des EFFETS VIVANTS — les
    /// machines et appareils d'un compte effacé doivent voir leurs connexions
    /// tomber ici (`protocole.md` §2.1 quater) —, et c'est cette boucle qui
    /// tient les connexions. Une tâche à part devrait les lui renvoyer par un
    /// canal ; un passage dans `au_tour` les verse dans la file des révocations
    /// directement, comme une révocation locale.
    ///
    /// **Chaque effacement est dit**, avec l'identifiant et la cause
    /// (`replication.md` §8) — et rien d'autre.
    fn effacer_les_orphelins(&mut self) {
        let Some(delai) = self.orphelins else {
            return;
        };
        let maintenant_ms = maintenant().saturating_div(1_000);
        if maintenant_ms.saturating_sub(self.dernier_passage_des_orphelins)
            < BALAYAGE_DES_ORPHELINS_MS
            && self.dernier_passage_des_orphelins != 0
        {
            return;
        }
        self.dernier_passage_des_orphelins = maintenant_ms;
        // Une base qui refuse ne doit pas arrêter la boucle : le passage
        // reviendra, et il est dit.
        match self
            .entrepot
            .effacer_les_orphelins(maintenant_ms.saturating_sub(delai), maintenant_ms)
        {
            Ok(effaces) => {
                for (compte, retrait) in effaces {
                    (self.voie.journal)(&format!(
                        "compte {compte} effacé, cause orphelin — {} appareil(s), {} machine(s), \
                         {} service(s), {} autorisation(s) retirés",
                        retrait.appareils,
                        retrait.machines,
                        retrait.services,
                        retrait.autorisations,
                    ));
                    self.revoques.extend(retrait.a_fermer);
                }
            }
            Err(quoi) => {
                (self.voie.journal)(&format!(
                    "la règle des orphelins n'a pas pu passer : {quoi}"
                ));
            }
        }
    }

    /// Ferme cette connexion sur une faute d'HTTP/3.
    ///
    /// §8.1 : le code applicatif dit au pair ce qu'il a fait de travers. Sans
    /// lui, il attendrait son délai d'inactivité sans savoir pourquoi.
    fn condamner(connexion: &mut Connection, faute: &ams_h3::Error) {
        connexion.close_with(faute.close_code(), crate::quic::horloge_quic());
    }
}

impl Annuaire<'_> {
    /// **Toutes les quinze minutes tant que le bail tient** (décision 92 ;
    /// E9) : un datagramme de 384 octets par écho, pour que « constaté à » ne
    /// vieillisse pas et qu'un pare-feu fermé depuis se voie. Et l'on oublie
    /// ce qu'on retenait des échos partis.
    fn resonder_les_echos(&mut self) {
        let vivants = self.vivier.echos();
        self.echos
            .sondes
            .retain(|service, _| vivants.iter().any(|session| session.service() == *service));
        self.echos
            .constats
            .retain(|service, _| vivants.iter().any(|session| session.service() == *service));
        let Some(identite) = self.voie.identite else {
            return;
        };
        let ms = maintenant().saturating_div(1_000);
        let detour = self.detour_d_echo();
        for session in &vivants {
            let service = session.service();
            let Some(&(machine, derniere)) = self.echos.sondes.get(&service) else {
                continue;
            };
            if ms.saturating_sub(derniere) < asl_annuaire::CADENCE_D_ECHO_MS {
                continue;
            }
            let Some(cle) = cle_de_machine(self.entrepot, machine) else {
                continue;
            };
            for point in session.a_resonder().a_sonder() {
                if self.en_vol >= sonde::EN_VOL_MAX {
                    return;
                }
                let (Some(defi), Some(sonde)) = (
                    (self.tirer_un_identifiant)(),
                    SondeDEcho::du_bail(session, machine, point, cle),
                ) else {
                    continue;
                };
                self.echos.sondes.insert(service, (machine, ms));
                lancer_une_sonde_d_echo(
                    sonde,
                    identite,
                    defi,
                    &self.rapports,
                    &self.reveil_de_la_boucle,
                    &mut self.en_vol,
                    detour,
                );
            }
        }
    }

    /// **Les candidats d'une sonde du dehors, dans l'ordre** : la passerelle
    /// que le membre rapporte d'abord, puis le bail — l'adresse que le membre
    /// a vue, au port observé, **si elle est globale**.
    ///
    /// **La passerelle, à quelle adresse.** Sans adresse externe, ou avec
    /// celle que le membre a vue : l'adresse vue, comme avant (décision 97).
    /// Avec une AUTRE adresse externe — le bail IPv6 chez un annuaire local,
    /// un port redirigé en IPv4 (décision 107) —, l'adresse IPv4 que CETTE
    /// racine a observée chez le membre qui rapporte, **si la box de l'écho
    /// la confirme** ; sinon rien vers elle, et le journal le dit, au
    /// changement.
    fn cibles_du_dehors(
        &mut self,
        machine: Identifiant,
        lue: &crate::federation::LueFederee,
        lu: &asl_proto::Reponse<'_>,
    ) -> Vec<(asl_proto::Candidat, asl_api::corps::ViaDEcho)> {
        let udp = |adresse, port| asl_proto::Candidat {
            protocole: asl_proto::Protocole::Udp,
            adresse,
            port,
            origine: asl_proto::Origine::Reflexif,
        };
        let vue = lu.vu_depuis.adresse;
        let mut cibles = Vec::new();
        match lue.passerelle.and_then(passerelle_lue) {
            Some(passerelle)
                if passerelle
                    .externe
                    .is_some_and(|externe| std::net::IpAddr::V4(externe) != vue.to_canonical()) =>
            {
                let externe = passerelle
                    .externe
                    .unwrap_or(core::net::Ipv4Addr::UNSPECIFIED);
                let observee = self.etat_federe.ipv4_de(
                    lue.membre,
                    maintenant(),
                    crate::federation::IPV4_VUE_US,
                );
                let decision = asl_annuaire::sonder_l_ipv4(externe, observee);
                let dit = match decision {
                    asl_annuaire::SondeIpv4::Sonder(adresse) => format!(
                        "écho de {machine} : la box dit {adresse}, et {} nous parle depuis \
                         elle — sonde du dehors en IPv4, udp {}",
                        lue.membre,
                        passerelle.port.valeur()
                    ),
                    asl_annuaire::SondeIpv4::PasVue => format!(
                        "écho de {machine} : la box dit {externe}, mais l'annuaire local {} ne \
                         nous a pas parlé en IPv4 depuis trente minutes — pas de sonde en IPv4",
                        lue.membre
                    ),
                    asl_annuaire::SondeIpv4::Discordante { observee } => format!(
                        "écho de {machine} : la box dit {externe}, l'annuaire local {} nous \
                         parle depuis {observee} — autre box, ou double NAT — pas de sonde en \
                         IPv4",
                        lue.membre
                    ),
                    asl_annuaire::SondeIpv4::NonGlobale => format!(
                        "écho de {machine} : adresse externe {externe} non globale — pas de \
                         sonde en IPv4"
                    ),
                };
                if self.echos.ipv4_dits.get(&machine) != Some(&dit) {
                    (self.voie.journal)(&dit);
                    self.echos.ipv4_dits.insert(machine, dit);
                }
                if let asl_annuaire::SondeIpv4::Sonder(adresse) = decision {
                    cibles.push((
                        udp(std::net::IpAddr::V4(adresse), passerelle.port),
                        via_de_passerelle(passerelle.via),
                    ));
                }
            }
            Some(passerelle) if passerelle.port != lu.vu_depuis.port => {
                cibles.push((udp(vue, passerelle.port), via_de_passerelle(passerelle.via)))
            }
            _ => {}
        }
        if asl_annuaire::adresse_globale(vue) {
            cibles.push((udp(vue, lu.vu_depuis.port), via_du_bail(lu.derriere_nat)));
        }
        cibles
    }

    /// **Les racines sondent aussi, du dehors, l'écho d'une machine d'un
    /// domaine hébergé** (décision 92 ; E8) : vers l'adresse et le port que
    /// le membre a vus, **si l'adresse est globale**, une fois par
    /// changement et au plus toutes les quinze minutes, dans la borne des
    /// sondes en vol. Chez un annuaire local, rien n'est rapporté : rien ne
    /// part.
    fn sonder_les_echos_du_dehors(&mut self) {
        let federes = self.etat_federe.vivants_du_nom(
            asl_proto::NOM_ASL_ECHO.as_bytes(),
            maintenant(),
            self.expiration_federee_us,
        );
        self.echos
            .du_dehors
            .retain(|machine, _| federes.iter().any(|(quelle, _)| quelle == machine));
        self.echos
            .ipv4_dits
            .retain(|machine, _| federes.iter().any(|(quelle, _)| quelle == machine));
        let Some(identite) = self.voie.identite else {
            return;
        };
        let detour = self.detour_d_echo();
        for (machine, lue) in federes {
            if self.en_vol >= sonde::EN_VOL_MAX {
                return;
            }
            let Some(reponse) = lue.reponse.as_deref() else {
                continue;
            };
            let mut tampons = asl_proto::cadrage::TamponsReponse::nouveaux();
            let Ok(lu) = asl_proto::Reponse::decoder(reponse, &mut tampons) else {
                continue;
            };
            let Some(point) = lu
                .joignabilite
                .iter()
                .map(|entree| entree.point)
                .find(|point| point.protocole == asl_proto::Protocole::Udp)
            else {
                continue;
            };
            let cibles = self.cibles_du_dehors(machine, &lue, &lu);
            let Some((premiere, _)) = cibles.first() else {
                continue;
            };
            let cible = SocketAddr::new(premiere.adresse, premiere.port.valeur());
            let derniere = self
                .echos
                .du_dehors
                .get(&machine)
                .map(|dehors| (dehors.cible, dehors.lancee));
            if !asl_annuaire::sonder_du_dehors(cible, derniere, instant()) {
                continue;
            }
            let (Some(cle), Some(defi)) = (
                cle_de_machine(self.entrepot, machine),
                (self.tirer_un_identifiant)(),
            ) else {
                continue;
            };
            // Une autre adresse : le constat d'avant ne vaut plus pour elle.
            let constat = self
                .echos
                .du_dehors
                .get(&machine)
                .filter(|dehors| dehors.cible == cible)
                .and_then(|dehors| dehors.constat);
            self.echos.du_dehors.insert(
                machine,
                crate::sonde::DuDehors {
                    cible,
                    lancee: instant(),
                    constat,
                },
            );
            lancer_une_sonde_d_echo(
                SondeDEcho {
                    service: lue.service,
                    machine,
                    point,
                    cibles,
                    cle,
                    dehors: Some(machine),
                },
                identite,
                defi,
                &self.rapports,
                &self.reveil_de_la_boucle,
                &mut self.en_vol,
                detour,
            );
        }
    }
}

impl Application for Annuaire<'_> {
    fn au_tour(&mut self, _maintenant: u64) -> crate::quic::Consignes {
        // **LES VERDICTS ARRIVENT ICI, ET NULLE PART AILLEURS.** Une sonde est
        // une tâche à part : elle ne touche pas au vivier, elle rapporte. C'est
        // ce qui permet d'attendre trois secondes un trois-temps sans arrêter
        // la boucle, qui n'a qu'une tâche pour toutes les connexions.
        let mut a_pousser = Vec::new();
        while let Ok(verdict) = self.verdicts.try_recv() {
            self.en_vol = self.en_vol.saturating_sub(1);
            // **UNE SONDE DU DEHORS NE TOUCHE PAS AU VIVIER** (décision 92) :
            // le bail est chez l'annuaire local ; on retient le constat pour
            // l'état de la machine, et c'est tout.
            if let Some(machine) = verdict.dehors {
                if let (Some(resultat), Some(dehors)) =
                    (verdict.echo, self.echos.du_dehors.get_mut(&machine))
                {
                    dehors.constat = Some(crate::sonde::ConstatDEcho {
                        resultat,
                        a: verdict.quand.millisecondes(),
                        via: verdict.via,
                    });
                }
                continue;
            }
            // **LE CONSTAT DE L'ÉCHO** — `autre_cle` compris, que le verdict
            // sur le fil ne dit pas (il y est `injoignable`).
            if let Some(resultat) = verdict.echo
                && self.vivier.annonce(verdict.service).is_some()
            {
                self.echos.constats.insert(
                    verdict.service,
                    crate::sonde::ConstatDEcho {
                        resultat,
                        a: verdict.quand.millisecondes(),
                        via: verdict.via,
                    },
                );
            }
            // **ON NE POUSSE QUE CE QUI A CHANGÉ.** `appliquer` refuse un
            // verdict tardif — le service peut être parti, réannoncé, ou déjà
            // mesuré autrement —, et pousser un état inchangé ferait du bruit
            // sur une connexion qu'un daemon tient pour des mois.
            if !self.vivier.appliquer(&verdict) {
                continue;
            }
            let Some(clef) = self.vivier.connexion_de(verdict.service) else {
                continue;
            };
            let clef = clef.to_vec();
            let Some(octets) = self.composer_une_poussee(verdict.service) else {
                continue;
            };
            a_pousser.push((clef, octets));
        }
        // Et l'on oublie ce qui a expiré — une annonce dont la connexion est
        // tombée sans qu'on l'apprenne n'a personne pour la retirer.
        self.vivier.oublier_les_expirees(instant());
        // **LES ÉCHOS SE RESONDENT TOUTES LES QUINZE MINUTES**, et les racines
        // sondent du dehors ceux des domaines hébergés (décision 92).
        self.resonder_les_echos();
        self.sonder_les_echos_du_dehors();
        // **CÔTÉ ANNUAIRE LOCAL, ON PUBLIE** ; côté racine, on oublie ce
        // qu'aucun membre ne confirme plus (0.28.0).
        self.publier();
        self.balayer_l_etat_federe();
        self.balayer_les_codes();
        self.effacer_les_orphelins();
        // **LA VOIE ENTRE RACINES SUIT LE JOURNAL ICI** : c'est le seul
        // rendez-vous qui n'appartienne à aucune connexion, et une écriture
        // faite sur une connexion se pousse sur une autre.
        a_pousser.extend(self.suivre_le_journal());
        // **CE QUE LE TIREUR A APPLIQUÉ FERME AUSSI ICI** : une clé révoquée ou
        // une annonce retirée par l'autre racine tombe sur cette boucle comme
        // une révocation locale (§3.3).
        if let Some(fermetures) = &mut self.fermetures {
            while let Ok(consigne) = fermetures.try_recv() {
                match consigne {
                    Consigne::Fermer(quoi) => {
                        if !self.revoques.contains(&quoi) {
                            self.revoques.push(quoi);
                        }
                    }
                    // **LA SESSION SUIT LE GAGNANT** (décision 69) : la
                    // publication aux racines et `GET /v1/ou` la cherchent
                    // sous l'identifiant que l'entrepôt tient désormais.
                    Consigne::Renommer { perdant, gagnant } => {
                        self.vivier.renommer(perdant, gagnant);
                    }
                }
            }
        }
        a_pousser.extend(self.reveiller());
        // **LES INSTANTANÉS LUS HORS DE LA BOUCLE REVIENNENT ICI** (décision
        // 28) : c'est le rendez-vous des travaux lancés ailleurs.
        a_pousser.extend(self.recueillir_les_instantanes());
        let mut consignes = self.consignes_de_fermeture();
        consignes.a_pousser = a_pousser;
        consignes
    }

    fn apres_la_lecture(&mut self, _maintenant: u64) -> crate::quic::Consignes {
        // **CE QU'UNE REQUÊTE DÉPOSE, ET RIEN D'AUTRE** (décision 29) : une
        // opération au journal (que le pair tient à suivre), un compte à
        // réveiller (autorisation écrite ici), un pair révoqué (clé retirée,
        // compte effacé, capacité retirée). Ni verdicts ni balayages : ceux-là
        // arrivent par canal ou par l'horloge, et restent à `au_tour`.
        let lue = self.lue_ce_tour.take();
        let journal_a_bouge = self.entrepot.derniere_operation() != self.journal_suivi;
        if !journal_a_bouge && self.a_reveiller.is_empty() && self.revoques.is_empty() {
            return crate::quic::Consignes::default();
        }
        let mut a_pousser = if journal_a_bouge {
            self.suivre_le_journal()
        } else {
            Vec::new()
        };
        a_pousser.extend(self.reveiller());
        let mut consignes = self.consignes_de_fermeture_sauf(lue.as_deref());
        consignes.a_pousser = a_pousser;
        consignes
    }

    fn a_pousser(&mut self, connexion: &mut Connection, octets: &[u8]) {
        // **SUR LES FLUX QUE LE CONDUCTEUR TIENT, ET NULLE PART AILLEURS.** Un
        // daemon en ouvre au plus un — `GET /v1/poussees` —, et celui qui n'en a
        // ouvert aucun ne reçoit rien : il a répondu `en_cours` et n'a pas
        // demandé la suite.
        let clef = connexion.local_id().as_bytes().to_vec();
        let Some(etat) = self.connexions.get_mut(&clef) else {
            return;
        };
        // **UNE CONNEXION DE LA VOIE N'A QU'UN FLUX, ET C'EST LE SIEN.** Ce
        // qui s'y écrit est ce que `suivre_le_journal` y a mis en attente ;
        // la consigne ne porte rien, elle dit « écris ce que tu tiens ».
        if let Some(flux) = &mut etat.flux_pair {
            // **UN FLUX QUI SE FERME NE SE DIT PAS** : il a porté sa part, et
            // le tireur en rouvre un — une ligne par part serait presque une
            // ligne par opération (§8). Ce qui se dit est le sens qui s'ouvre
            // et se ferme, et c'est la connexion.
            if Self::vidanger(&mut etat.conducteur, connexion, flux) {
                Self::oublier_le_flux(etat);
            }
            return;
        }
        let tenus: Vec<StreamId> = etat.conducteur.tenus().to_vec();
        for flux in tenus {
            // **UNE ÉCRITURE QUI ÉCHOUE NE FERME RIEN.** Le pair a peut-être
            // fermé son flux entre-temps ; le verdict est perdu, et le prochain
            // le remplacera — la poussée porte la liste ENTIÈRE, pas un delta.
            let _ = etat.conducteur.pousser(&mut Pont(connexion), flux, octets);
        }
    }

    fn a_l_etablissement(&mut self, connexion: &mut Connection, _pair: SocketAddr) {
        // ── LA LIAISON EST CELLE DE CETTE CONNEXION, ET DE NULLE AUTRE ──────
        //
        // Elle était calculée une fois au démarrage, depuis notre certificat.
        // Elle est désormais EXPORTÉE de la poignée de main qui vient de se
        // terminer (RFC 8446 §7.5) : deux connexions au même serveur en tirent
        // deux valeurs, et c'est ce qui ferme le relais.
        //
        // **`None` NE SE RATTRAPE PAS.** Il faudrait que la poignée de main ne
        // soit pas terminée, alors que ce rendez-vous ne passe qu'après. Une
        // session sans liaison juste ne doit pas exister : on ferme, et le pair
        // recommence.
        let Some(liaison) = crate::liaison_de_la_connexion(connexion) else {
            connexion.close_with(
                ams_quic_tls::generic_close_code(),
                crate::quic::horloge_quic(),
            );
            return;
        };
        let clef = connexion.local_id().as_bytes().to_vec();
        let etat = self.connexions.entry(clef).or_insert_with(|| ParConnexion {
            conducteur: Http3::default(),
            session: Session::new(liaison),
            flux_pair: None,
            reste_d_instantane: None,
            nouvelles_de: None,
        });
        self.servies = self.servies.saturating_add(1);
        // §6.2.1 : notre flux de contrôle et nos réglages, tout de suite — puis
        // les deux flux QPACK de §4.2 de RFC 9204.
        if let Err(faute) = etat.conducteur.on_established(&mut Pont(connexion)) {
            Self::condamner(connexion, &faute);
        }
    }

    /// Un datagramme déchiffré de ce pair : son bail repart.
    ///
    /// # C'EST ICI, ET PLUS DANS `a_la_lecture`
    ///
    /// **LA CONNEXION VIVANTE EST LE KEEPALIVE.** `protocole.md` §1.2 : il n'y a
    /// pas de verbe pour rafraîchir, et cette ligne est ce qui le rend vrai.
    ///
    /// Elle était dans `a_la_lecture`, c'est-à-dire dans « un flux est
    /// lisible ». **Un `PING` de maintien n'ouvre aucun flux** (§10.1.2 de
    /// RFC 9000) : un daemon qui tient sa connexion sans rien demander voyait
    /// donc son annonce expirer sous lui, alors qu'il faisait exactement ce
    /// qu'on lui demande. Le rendez-vous du datagramme, lui, les voit tous.
    fn a_la_reception(&mut self, connexion: &Connection, _pair: SocketAddr) {
        self.vivier
            .keepalive(connexion.local_id().as_bytes(), instant());
    }

    fn a_la_lecture(&mut self, connexion: &mut Connection, flux: StreamId, pair: SocketAddr) {
        // D'où ce pair parle, tel qu'on le retiendrait d'un membre (décision
        // 107) — lu avant d'emprunter l'état de la connexion.
        let adresse = self.adresse_de_membre(pair);
        let clef = connexion.local_id().as_bytes().to_vec();
        self.lue_ce_tour = Some(clef.clone());
        let Some(etat) = self.connexions.get_mut(&clef) else {
            return;
        };
        // **DEUX EMPRUNTS DISJOINTS D'UN MÊME `etat`** : le conducteur pilote le
        // transport, la session sert la requête. Les séparer ici évite de
        // recopier l'un ou l'autre à chaque flux.
        let ParConnexion {
            conducteur,
            session,
            flux_pair,
            reste_d_instantane,
            nouvelles_de,
        } = etat;
        let racine_avant = session.racine();
        let mut service = Service {
            session,
            politique: self.politique,
            attestations: self.attestations,
            invitation_ttl_ms: self.invitation_ttl_ms,
            echecs_d_invitation: &mut self.echecs_d_invitation,
            debit_de_jetons: &mut self.debit_de_jetons,
            a_fermer: &mut self.revoques,
            entrepot: self.entrepot,
            vivier: &mut self.vivier,
            echos: &mut self.echos,
            rapports: self.rapports.clone(),
            reveil_de_la_boucle: Arc::clone(&self.reveil_de_la_boucle),
            #[cfg(feature = "porte-d-essai")]
            lenteur_de_sonde: self.lenteur_de_sonde,
            #[cfg(feature = "porte-d-essai")]
            detour_d_echo: self.detour_d_echo,
            en_vol: &mut self.en_vol,
            connexion: clef.clone(),
            tirer_un_identifiant: self.tirer_un_identifiant,
            bail: self.bail,
            corps: Vec::new(),
            vu_depuis: asl_proto::VuDepuis {
                adresse: pair.ip(),
                // Un pair qui parle depuis le port zéro n'existe pas : une
                // socket connectée en a toujours un.
                port: asl_proto::Port::depuis_u16(pair.port()).unwrap_or(PORT_DE_SECOURS),
            },
            defi: (self.tirer_un_defi)(),
            voie: self.voie,
            pair_attendu: self.pair_attendu,
            flux_pair_tenu: flux_pair.is_some(),
            suite: &mut self.suite,
            reste_d_instantane,
            preparateur: &self.preparateur,
            nouvelles_de,
            a_reveiller: &mut self.a_reveiller,
            etat_federe: &mut self.etat_federe,
            expiration_federee_us: self.expiration_federee_us,
            // **LOCAL SI L'ON PUBLIE UN ÉTAT AUX RACINES** : c'est
            // `publier_l_etat_dans` qui fait d'un annuaire un annuaire local
            // (`--federation`), et rien d'autre ne le fait.
            local: self.publies.is_some(),
            paire: self.paire_jugee.as_ref().and_then(|jugee| jugee.etat()),
        };
        if let Err(faute) = conducteur.on_readable(&mut Pont(connexion), &mut service, flux) {
            Self::condamner(connexion, &faute);
            self.suite = None;
            return;
        }
        // **LE SENS ENTRANT S'OUVRE QUAND L'AUTRE RACINE A PROUVÉ SA CLÉ**, et
        // c'est ce qui se dit (§8) — avec son identifiant.
        if racine_avant.is_none()
            && let Some(racine) = session.racine()
        {
            (self.voie.journal)(&format!(
                "voie depuis {racine} ouverte : l'autre racine a prouvé sa clé — elle tire d'ici"
            ));
        }
        // **L'ADRESSE IPv4 DE LA BOX D'UN MEMBRE, OBSERVÉE** (décision 107) :
        // sa visite, ou sa voie si elle est en IPv4, sa clé prouvée. C'est la
        // seule adresse qu'on sondera en IPv4 pour un écho qu'il rapporte.
        if let Some(membre) = session.annuaire_local()
            && self
                .etat_federe
                .noter_une_ipv4(membre, adresse, maintenant())
        {
            (self.voie.journal)(&format!(
                "fédération : {membre} nous parle en IPv4 depuis {} — l'adresse de sa box",
                adresse.to_canonical()
            ));
        }
        // **CE QUE LA REQUÊTE A PRÉPARÉ PART SUR SON PROPRE FLUX**, tout de
        // suite : la réponse tenue vient d'y être écrite, et les cadres la
        // suivent dans le même tour. Ce qui n'entre pas attend, et
        // `au_tour` fera le reste.
        if let Some(suite) = self.suite.take() {
            let mut neuf = FluxPair {
                flux,
                en_attente: Vec::new(),
                a_venir: suite.cadres,
                portes: 0,
                curseur: suite.curseur,
                vu_jusqu_a: suite.vu_jusqu_a,
                a_clore: false,
                en_preparation: suite.en_preparation,
            };
            if Self::vidanger(conducteur, connexion, &mut neuf) {
                if neuf.curseur.is_none() && !neuf.a_venir.is_empty() {
                    *reste_d_instantane = Some(neuf.a_venir);
                }
            } else {
                *flux_pair = Some(neuf);
            }
        }
    }

    fn a_l_arret(&mut self, connexion: &mut Connection, _pair: SocketAddr) {
        let clef = connexion.local_id().as_bytes().to_vec();
        let Some(etat) = self.connexions.get_mut(&clef) else {
            return;
        };
        // §5.2, premier temps : l'identifiant maximal. Il dit « n'ouvre plus
        // rien » sans condamner une seule requête déjà en vol.
        if let Err(faute) = etat.conducteur.shutdown(&mut Pont(connexion)) {
            Self::condamner(connexion, &faute);
        }
    }

    fn a_l_epuisement(&mut self, connexion: &mut Connection, _pair: SocketAddr) {
        let clef = connexion.local_id().as_bytes().to_vec();
        let Some(etat) = self.connexions.get_mut(&clef) else {
            return;
        };
        // §5.2, second temps : le rang qui suit la dernière requête servie.
        // Au-delà, le client sait que rien n'a été fait et peut rejouer
        // ailleurs.
        if let Err(faute) = etat.conducteur.drain(&mut Pont(connexion)) {
            Self::condamner(connexion, &faute);
        }
    }

    /// §5.2 : « `H3_NO_ERROR` » — on s'en va, et tout s'est bien passé. Fermer
    /// avec autre chose ferait chercher au client une faute qui n'existe pas.
    fn code_de_fermeture(&self) -> u64 {
        ams_h3::NO_ERROR
    }

    /// Ce qui arrive par canal réveille la boucle en arrivant : instantanés
    /// lus, verdicts de sonde, fermetures du tireur (décision 28).
    fn reveil(&self) -> Option<Arc<tokio::sync::Notify>> {
        Some(Arc::clone(&self.reveil_de_la_boucle))
    }

    fn a_la_fermeture(&mut self, connexion: &Connection, _pair: SocketAddr) {
        // **ET C'EST ICI QUE LE BAIL TOMBE.** Tout ce que cette connexion avait
        // annoncé cesse d'exister, immédiatement — c'est le gain le plus net du
        // transport tenu. Avec des annonces périodiques, un daemon arrêté
        // proprement restait faussement présent jusqu'à l'expiration.
        //
        // **`Volontaire`, ET NON `Inactivite`.** La distinction compte pour qui
        // regarde (`protocole.md` §1.3), et l'écoute ne sait pas encore la
        // faire : elle ferme sur signal comme sur délai. Le motif juste viendra
        // avec ce qui distingue les deux — le dire ici plutôt que de laisser
        // croire que c'est déjà fait.
        let partis = self.vivier.retirer(
            connexion.local_id().as_bytes(),
            asl_annuaire::MotifDeDepart::Volontaire,
        );
        let _ = partis;
        let etat = self.connexions.remove(connexion.local_id().as_bytes());
        // **LA VOIE D'UN MEMBRE TOMBE AVEC SA CONNEXION** (0.38.0, décision
        // 86) : l'`asl-directory` cesse d'être vivant tout de suite, sans
        // attendre les trente secondes.
        if let Some(membre) = etat.as_ref().and_then(|etat| etat.session.annuaire_local()) {
            self.etat_federe
                .noter_une_fermeture(membre, connexion.local_id().as_bytes());
        }
        if let Some(etat) = etat
            && let Some(racine) = etat.session.racine()
        {
            // Le sens entrant se ferme avec la connexion de l'autre racine,
            // et c'est ce qui se dit (§8).
            (self.voie.journal)(&format!(
                "voie depuis {racine} fermée : la connexion de l'autre racine est tombée"
            ));
        }
    }
}

#[cfg(test)]
mod debit_de_jetons {
    use super::{DebitDeJetons, JETON_TOUS_LES_MS, JETONS_D_AVANCE};
    use asl_id::{Genre, Identifiant};

    fn machine(graine: u8) -> Identifiant {
        Identifiant::depuis_entropie(Genre::Machine, [graine; 16])
    }

    #[test]
    fn dix_d_avance_puis_un_par_seconde_et_par_machine() {
        let mut debit = DebitDeJetons::neuf();
        let t = 1_789_217_731_000;
        for rang in 0..JETONS_D_AVANCE {
            assert!(debit.prendre(machine(1), t), "le jeton {rang} passe");
        }
        assert!(!debit.prendre(machine(1), t), "le onzième attend");
        // Une autre machine n'est pas touchée : le débit est par demandeur.
        assert!(debit.prendre(machine(2), t));
        // Une seconde plus tard, un de plus — et un seul.
        assert!(debit.prendre(machine(1), t + JETON_TOUS_LES_MS));
        assert!(!debit.prendre(machine(1), t + JETON_TOUS_LES_MS));
        // Après un long silence, le seau est de nouveau plein, pas davantage.
        let plus_tard = t + 3_600_000;
        for _ in 0..JETONS_D_AVANCE {
            assert!(debit.prendre(machine(1), plus_tard));
        }
        assert!(!debit.prendre(machine(1), plus_tard));
    }
}
