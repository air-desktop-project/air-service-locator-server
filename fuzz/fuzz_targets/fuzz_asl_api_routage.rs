//! **Cible : le routage** — des octets de chemin entièrement contrôlés par un
//! inconnu vers une ressource, ou vers un refus.
//!
//! # Pourquoi celle-ci
//!
//! **Un chemin est ce qu'un attaquant contrôle le plus complètement.** C'est la
//! première surface de cette API qu'aucune norme ne décrit, et la quasi-totalité
//! des fautes d'autorisation d'une API vit dans l'écart entre deux écritures
//! d'une même cible.
//!
//! Ce module REFUSE au lieu de normaliser — pas de pourcent-encodage, pas de
//! segment vide, un alphabet étroit — et c'est cette promesse-là qu'il faut
//! vérifier sur des octets qu'on n'a pas choisis.
//!
//! # Les propriétés
//!
//! 1. **Rien ne panique.**
//! 2. **AUCUN SEGMENT ACCEPTÉ N'EST `.`, `..`, VIDE, OU HORS DE L'ASCII
//!    GRAPHIQUE.** Vérifié sur l'ENTRÉE d'un chemin accepté, parce que c'est
//!    d'elle que la promesse parle.
//! 3. **AUCUN POURCENT N'A SURVÉCU.** Le refus le plus structurant du module.
//! 4. **CE QU'ON A COMPRIS, ON SAIT LE RÉÉCRIRE — ET LE RELIRE À L'IDENTIQUE.**
//!    Sans cela, il existerait une cible que le serveur accepte mais ne sait pas
//!    désigner, et ses deux moitiés ne parleraient plus de la même ressource.
//! 5. **`sert` DIT EXACTEMENT CE QUE `verbes` ANNONCE**, et le routage n'échoue
//!    JAMAIS sur le verbe — c'est la propriété de sécurité du module.
//! 6. **L'EXIGENCE NE DÉPEND PAS DU VERBE.** Une ressource exige la même chose
//!    quelle que soit la méthode ; sinon un `GET` ouvrirait ce qu'un `POST`
//!    ferme.
//! 7. **LA CHAÎNE DE REQUÊTE NE CHANGE JAMAIS LA RESSOURCE**, sauf là où elle la
//!    définit (`/v1/ou`, `/v1/pair/operations`).
//! 8. **LA VOIE ENTRE RACINES N'EST OUVERTE QU'À UNE RACINE.** Les trois
//!    ressources sous `/v1/pair` exigent `Racine`, et aucune autre ne l'exige :
//!    une clé de machine ou d'appareil ne doit jamais l'atteindre (C10).

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

use asl_api::{Erreur, Exigence, Methode, Ressource, resoudre, separer_requete};

/// Ce qu'on soumet.
#[derive(Arbitrary, Debug)]
struct Entree<'a> {
    /// La cible, telle qu'elle arriverait du réseau.
    cible: &'a [u8],
    /// La méthode.
    methode: u8,
}

/// La méthode que désigne un octet.
const fn methode(brut: u8) -> Methode {
    match brut % 5 {
        0 => Methode::Get,
        1 => Methode::Post,
        2 => Methode::Put,
        3 => Methode::Patch,
        _ => Methode::Delete,
    }
}

/// Le chemin canonique d'une ressource, recomposé depuis ce qu'on en a compris.
fn chemin_de(ressource: &Ressource<'_>) -> String {
    match ressource {
        Ressource::Annonce => "/v1/annonce".to_owned(),
        Ressource::AnnonceEnRepli => "/v1/annonce?fallback=roots".to_owned(),
        Ressource::Defi => "/v1/defi".to_owned(),
        Ressource::Poussees => "/v1/poussees".to_owned(),
        Ressource::Nouvelles => "/v1/nouvelles".to_owned(),
        Ressource::Vu => "/v1/vu".to_owned(),
        Ressource::Version => "/v1/version".to_owned(),
        Ressource::Comptes => "/v1/comptes".to_owned(),
        Ressource::Compte => "/v1/compte".to_owned(),
        Ressource::Attestation => "/v1/attestation".to_owned(),
        Ressource::Invitations => "/v1/invitations".to_owned(),
        Ressource::Enrolement => "/v1/enrolement".to_owned(),
        Ressource::Utilisateur { compte } => format!("/v1/utilisateurs/{compte}"),
        Ressource::MachinesUtilisateur { compte } => format!("/v1/utilisateurs/{compte}/machines"),
        Ressource::Moi => "/v1/moi".to_owned(),
        Ressource::AppareilsDuProprietaire => "/v1/moi/appareils".to_owned(),
        Ressource::Appareils => "/v1/appareils".to_owned(),
        Ressource::Appareil { appareil } => format!("/v1/appareils/{appareil}"),
        Ressource::PousseeAppareil { appareil } => format!("/v1/appareils/{appareil}/poussee"),
        Ressource::DescriptionAppareil { appareil } => {
            format!("/v1/appareils/{appareil}/description")
        }
        Ressource::Machines => "/v1/machines".to_owned(),
        Ressource::Machine { machine } => format!("/v1/machines/{machine}"),
        Ressource::EnrolementMachine { machine } => format!("/v1/machines/{machine}/enrolement"),
        Ressource::CleMachine { machine } => format!("/v1/machines/{machine}/cle"),
        Ressource::ServicesMachine { machine } => format!("/v1/machines/{machine}/services"),
        Ressource::Autorisations => "/v1/autorisations".to_owned(),
        Ressource::Autorisation { autorisation } => format!("/v1/autorisations/{autorisation}"),
        Ressource::Alias => "/v1/alias".to_owned(),
        Ressource::AliasResolu { alias } => format!("/v1/alias/{}", alias.as_str()),
        Ressource::Expositions => "/v1/expositions".to_owned(),
        Ressource::Exposition { annuaire } => format!("/v1/expositions/{annuaire}"),
        Ressource::Ou { machine, service } => format!("/v1/ou/{machine}/{service}"),
        Ressource::OuAnnuaire { annuaire } => format!("/v1/ou/{annuaire}/asl-directory"),
        Ressource::OuParNom { service } => format!("/v1/ou?service={service}"),
        Ressource::PairPreuve => "/v1/pair/preuve".to_owned(),
        Ressource::PairOperations { apres } => format!("/v1/pair/operations?apres={apres}"),
        Ressource::PairInstantane => "/v1/pair/instantane".to_owned(),
        Ressource::FederationMachines { apres } => format!("/v1/federation/machines?apres={apres}"),
        Ressource::FederationEtat => "/v1/federation/etat".to_owned(),
        Ressource::FederationLocateurs => "/v1/federation/locateurs".to_owned(),
        Ressource::FederationPaire => "/v1/federation/paire".to_owned(),
        Ressource::Replication => "/v1/replication".to_owned(),
        Ressource::Domaines => "/v1/domaines".to_owned(),
        Ressource::RechercheDomaines { alias } => reencoder("/v1/domaines?alias=", alias),
        Ressource::RechercheAlias { alias } => reencoder("/v1/alias?alias=", alias),
        Ressource::Domaine { domaine } => format!("/v1/domaines/{domaine}"),
        Ressource::AliasDomaine { domaine } => format!("/v1/domaines/{domaine}/alias"),
        Ressource::DomaineMachine { machine } => format!("/v1/machines/{machine}/domaine"),
        Ressource::AliasMachine { machine } => format!("/v1/machines/{machine}/alias"),
        Ressource::Groupes => "/v1/groupes".to_owned(),
        Ressource::GroupesDomaine { domaine } => format!("/v1/domaines/{domaine}/groupes"),
        Ressource::Groupe { groupe } => format!("/v1/groupes/{groupe}"),
        Ressource::MembresGroupe { groupe } => format!("/v1/groupes/{groupe}/membres"),
        Ressource::MembreGroupe { groupe, compte } => {
            format!("/v1/groupes/{groupe}/membres/{compte}")
        }
        Ressource::Droits => "/v1/droits".to_owned(),
        Ressource::Droit { droit } => format!("/v1/droits/{droit}"),
        Ressource::Administrateurs => "/v1/administrateurs".to_owned(),
        Ressource::Administrateur { compte } => format!("/v1/administrateurs/{compte}"),
        Ressource::Annuaires => "/v1/annuaires".to_owned(),
        Ressource::InscriptionAnnuaire => "/v1/annuaires/inscription".to_owned(),
        Ressource::EtatAnnuaire => "/v1/annuaires/etat".to_owned(),
        Ressource::Annuaire { annuaire } => format!("/v1/annuaires/{annuaire}"),
        Ressource::MembresAnnuaire { annuaire } => format!("/v1/annuaires/{annuaire}/membres"),
        Ressource::MembreAnnuaire { annuaire, membre } => {
            format!("/v1/annuaires/{annuaire}/membres/{membre}")
        }
        Ressource::Inscriptions => "/v1/inscriptions".to_owned(),
        Ressource::DecisionInscription { membre } => format!("/v1/inscriptions/{membre}/decision"),
        Ressource::HebergeurDomaine { domaine } => format!("/v1/domaines/{domaine}/hebergeur"),
        Ressource::Racines => "/v1/racines".to_owned(),
        Ressource::JetonsEcho => "/v1/echo/jetons".to_owned(),
    }
}

/// Réencode un alias cherché depuis le DÉCODÉ : `%HH` pour tout ce qui n'est
/// pas ASCII graphique permis tel quel.
fn reencoder(prefixe: &str, alias: &asl_api::domaine::AliasCherche<'_>) -> String {
    let mut tampon = [0_u8; asl_api::domaine::ALIAS_BRUT_MAX];
    let mut chemin = prefixe.to_owned();
    for octet in alias.decoder(&mut tampon).bytes() {
        if octet.is_ascii_graphic() && !b"%&+=#".contains(&octet) {
            chemin.push(char::from(octet));
        } else {
            chemin.push_str(&format!("%{octet:02X}"));
        }
    }
    chemin
}

/// Deux ressources désignent la même chose. L'alias cherché garde sa forme
/// encodée, et deux écritures du même texte (`%41` et `A`) cherchent la même
/// chose : on les compare décodées.
fn meme(une: &Ressource<'_>, autre: &Ressource<'_>) -> bool {
    match (une, autre) {
        (Ressource::RechercheDomaines { alias: a }, Ressource::RechercheDomaines { alias: b }) => {
            let mut ta = [0_u8; asl_api::domaine::ALIAS_BRUT_MAX];
            let mut tb = [0_u8; asl_api::domaine::ALIAS_BRUT_MAX];
            a.decoder(&mut ta) == b.decoder(&mut tb)
        }
        (Ressource::RechercheAlias { alias: a }, Ressource::RechercheAlias { alias: b }) => {
            let mut ta = [0_u8; asl_api::domaine::ALIAS_BRUT_MAX];
            let mut tb = [0_u8; asl_api::domaine::ALIAS_BRUT_MAX];
            a.decoder(&mut ta) == b.decoder(&mut tb)
        }
        _ => une == autre,
    }
}

fuzz_target!(|entree: Entree| {
    let methode = methode(entree.methode);

    // PROPRIÉTÉ 7 : la séparation ne perd ni n'invente rien.
    let (chemin, requete) = separer_requete(entree.cible);
    assert!(chemin.len() <= entree.cible.len());
    assert!(requete.len() <= entree.cible.len());
    assert!(!chemin.contains(&b'?'), "un `?` est resté dans le chemin");

    let Ok(resolu) = resoudre(methode, entree.cible) else {
        return;
    };
    let ressource = resolu.ressource;

    // ── PROPRIÉTÉ 5 : le routage ne juge pas le verbe ───────────────────────
    assert_eq!(resolu.methode, methode);
    assert_eq!(resolu.sert, ressource.verbes().contains(&methode));
    assert_eq!(resolu.sert, ressource.sert(methode));

    // ── PROPRIÉTÉ 6 : l'exigence ne dépend pas du verbe ─────────────────────
    assert_eq!(resolu.exigence, ressource.exigence());
    for autre in [
        Methode::Get,
        Methode::Post,
        Methode::Put,
        Methode::Patch,
        Methode::Delete,
    ] {
        let encore =
            resoudre(autre, entree.cible).expect("le chemin se résout quel que soit le verbe");
        assert_eq!(
            encore.ressource, ressource,
            "le verbe a changé la ressource"
        );
        assert_eq!(
            encore.exigence, resolu.exigence,
            "le verbe a changé l'exigence"
        );
    }

    // Le seul effet du verbe : RESSERRER une écriture à un appareil (0.39.0),
    // jamais ouvrir. Il ne touche qu'aux ressources qu'une machine peut lire.
    if ressource.ecriture_reservee_a_un_appareil(methode) {
        assert!(methode.modifie(), "une lecture resserrée : {ressource:?}");
        assert_eq!(resolu.exigence, Exigence::AppareilOuMachineLecture);
    }

    // ── PROPRIÉTÉS 2 et 3 : ce qui a été accepté ────────────────────────────
    assert!(
        !chemin.contains(&b'%'),
        "un pourcent-encodage a été accepté"
    );
    for segment in chemin.split(|octet| *octet == b'/').skip(1) {
        assert!(!segment.is_empty(), "un segment vide a été accepté");
        assert_ne!(segment, b".", "un segment `.` a été accepté");
        assert_ne!(segment, b"..", "un segment `..` a été accepté");
        for octet in segment {
            assert!(
                octet.is_ascii_graphic(),
                "un octet hors ASCII graphique a été accepté : {octet:?}"
            );
        }
    }

    // ── PROPRIÉTÉ 4 : l'aller-retour ────────────────────────────────────────
    //
    // On réécrit le chemin depuis ce qu'on en a COMPRIS, et il doit désigner la
    // même chose. C'est ce qui garantit qu'il n'existe pas de cible que le
    // serveur accepte sans savoir la nommer.
    let refait = chemin_de(&ressource);
    let relu = resoudre(methode, refait.as_bytes())
        .expect("un chemin reconstruit depuis sa ressource se relit");
    assert!(
        meme(&relu.ressource, &ressource),
        "l'aller-retour a changé la ressource : {refait}"
    );
    assert_eq!(relu.exigence, resolu.exigence);
    assert_eq!(relu.sert, resolu.sert);

    // Réécrire deux fois ne change plus rien.
    assert_eq!(chemin_de(&relu.ressource), refait);

    // ── LA LISTE CLOSE DE CE QUI N'EXIGE RIEN ───────────────────────────────
    //
    // Quatorze ressources, et chacune a sa raison écrite sur
    // `Ressource::exigence`. **CETTE ASSERTION A DÉJÀ SERVI CINQ FOIS** : elle
    // a arrêté `/v1/enrolement` le jour de son ajout, puis `/v1/attestation`
    // le sien, puis `/v1/invitations`, puis `/v1/administrateurs`
    // (2026-09-27) — la preuve de l'exploitant est dans le corps, comme pour
    // les invitations —, puis `/v1/annuaires/inscription` et
    // `/v1/annuaires/etat` (0.27.0) — la preuve de possession de l'annuaire
    // local est dans le corps, comme pour l'enrôlement —, puis `/v1/racines`
    // (0.30.0) — la liste que chaque logiciel embarque, portée par une
    // connexion déjà vérifiée par clé. Le verbe était légitime et sa liberté délibérée
    // — mais c'est précisément le point : une ressource ne devient publique
    // que si quelqu'un l'écrit ICI, jamais parce qu'un `_ =>` l'a laissée
    // passer.
    if resolu.exigence == Exigence::Aucune {
        assert!(
            matches!(
                ressource,
                Ressource::Defi
                    | Ressource::Vu
                    | Ressource::Version
                    | Ressource::Racines
                    | Ressource::Comptes
                    | Ressource::Enrolement
                    | Ressource::Attestation
                    | Ressource::Invitations
                    | Ressource::Administrateurs
                    | Ressource::Administrateur { .. }
                    | Ressource::InscriptionAnnuaire
                    | Ressource::EtatAnnuaire
                    | Ressource::AliasResolu { .. }
                    | Ressource::RechercheAlias { .. }
                    | Ressource::Utilisateur { .. }
            ),
            "une ressource inattendue n'exige rien : {ressource:?}"
        );
    }

    // ── PROPRIÉTÉ 8 : la voie entre racines, et rien d'autre ────────────────
    assert_eq!(
        resolu.exigence == Exigence::Racine,
        matches!(
            ressource,
            Ressource::PairPreuve | Ressource::PairOperations { .. } | Ressource::PairInstantane
        ),
        "l'exigence `Racine` et les ressources de la voie ne coïncident pas : {ressource:?}"
    );

    // Et une faute de chemin ne se déguise jamais en autre chose.
    if let Err(faute) = resoudre(methode, entree.cible) {
        assert!(matches!(
            faute,
            Erreur::CibleTropLongue { .. }
                | Erreur::CibleSansRacine
                | Erreur::CibleNonAscii { .. }
                | Erreur::SegmentVide { .. }
                | Erreur::EncodageRefuse { .. }
                | Erreur::RessourceInconnue
                | Erreur::IdentifiantInvalide { .. }
                | Erreur::NomInvalide
                | Erreur::AliasLongueur { .. }
                | Erreur::AliasSymboleInvalide { .. }
                | Erreur::AliasBordInvalide
                | Erreur::AliasRessembleAUnIdentifiant
                | Erreur::RequeteInvalide
        ));
    }
});
