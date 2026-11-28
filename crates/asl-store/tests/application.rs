//! L'application des opérations reçues, et l'invariant de `docs/replication.md`
//! §3.1 : **la règle de chaque cas donne le même résultat dans tous les ordres
//! d'arrivée.**
//!
//! # L'ESSAI QUI COMPTE LE PLUS DE CETTE TRANCHE
//!
//! §3.1 : « un essai qui applique un même jeu d'opérations dans tous ses ordres
//! et compare les deux entrepôts ». C'est ce que fait
//! [`l_invariant_de_convergence`] : un jeu d'opérations conflictuelles — les cas
//! de §3.2 —, appliqué dans un large échantillon de permutations plus les deux
//! ordres extrêmes, sur des entrepôts frais, et l'on compare octet pour octet ce
//! qui se réplique. Une règle qui dépendrait de qui a reçu quoi en premier ferait
//! deux annuaires qui se croient d'accord ; ici, ils le sont vraiment.
//!
//! **La comparaison se fait sur l'INSTANTANÉ** (`Entrepot::instantane`) : c'est,
//! par définition, « ce qui se réplique » — l'état entier en opérations, sous
//! leurs estampilles d'origine. Deux entrepôts qui rendent le même instantané
//! sont identiques sur tout ce qui compte entre racines.

use std::path::PathBuf;

use asl_id::{Genre, Identifiant};
use asl_registre::{
    Appareil, Attestation, Autorisation, Cadre, Capacites, Cause, Compte, Description, Effacement,
    Enrolement, Estampille, JetonPoussee, JetonRange, Machine, NomRange, Operation, Plateforme,
    PointDePoussee, PointRange, Portee, Provenance, Service, Systeme, service_derive,
};
use asl_store::{Applique, Entrepot, MotifDeRefus};

/// La racine LOCALE pour laquelle les essais écrivent.
fn locale() -> Identifiant {
    Identifiant::depuis_entropie(Genre::Annuaire, [0xEE; 16])
}

/// La racine du PAIR — celle dont on tire.
fn pair() -> Identifiant {
    Identifiant::depuis_entropie(Genre::Annuaire, [0xAA; 16])
}

/// Une TROISIÈME racine : les cas de §3.2 opposent deux écritures, et un ordre
/// total sur les estampilles a besoin, à compteur égal, d'un départage par
/// racine. Deux racines distinctes le donnent.
fn autre() -> Identifiant {
    Identifiant::depuis_entropie(Genre::Annuaire, [0xBB; 16])
}

/// Un entrepôt neuf, dans un fichier à nous.
fn entrepot(quoi: &str) -> (Entrepot, PathBuf) {
    let chemin = std::env::temp_dir().join(format!(
        "asl-application-{}-{quoi}.redb",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&chemin);
    let ouvert = Entrepot::ouvrir(&chemin, locale()).expect("un entrepôt neuf");
    (ouvert, chemin)
}

/// Un identifiant de ce genre, reproductible.
fn un(genre: Genre, graine: u8) -> Identifiant {
    Identifiant::depuis_entropie(genre, [graine; 16])
}

/// Une estampille de cette racine, à ce compteur.
fn est(racine: Identifiant, compteur: u64) -> Estampille {
    Estampille { compteur, racine }
}

/// Un nom court.
fn nom(texte: &str) -> NomRange {
    NomRange::nouveau(texte).expect("un nom court se range")
}

/// Une empreinte de code, reproductible. L'entrepôt range l'empreinte toute
/// faite — trente-deux octets — et ne sait pas la calculer ; un essai n'a donc
/// qu'à en fabriquer de distinctes.
fn empreinte(graine: u8) -> [u8; 32] {
    [graine; 32]
}

/// Applique un cadre en mode instantané — la fusion, qui ne barre ni le rejeu
/// ni le recul et n'exerce donc QUE la règle de conflit (`docs/replication.md`
/// §5.4). C'est là que l'ordre d'arrivée doit devenir sans effet.
fn appliquer(base: &Entrepot, estampille: Estampille, operation: Operation) {
    match base
        .appliquer(
            pair(),
            &Cadre::Operation {
                estampille,
                operation,
            },
            true,
        )
        .expect("l'application ne refuse pas la base")
    {
        Applique::Faite { .. } => {}
        autre => panic!("un instantané n'est ni refusé ni une fin : {autre:?}"),
    }
}

// ── Les enregistrements des essais ──────────────────────────────────────────

fn compte(estampille: Estampille, alias: Option<&str>) -> Compte {
    Compte {
        provenance: Provenance::Ici,
        estampille,
        alias: alias.map(|texte| asl_registre::AliasRange::nouveau(texte).expect("un alias")),
        reclamation: estampille,
        efface: None,
    }
}

fn machine(estampille: Estampille, proprietaire: Identifiant, nom_texte: &str) -> Machine {
    Machine {
        provenance: Provenance::Ici,
        estampille,
        proprietaire,
        cle: None,
        annonce: true,
        lecture: true,
        capacites_estampille: estampille,
        nom: nom(nom_texte),
        nom_estampille: estampille,
    }
}

fn appareil(estampille: Estampille, proprietaire: Identifiant) -> Appareil {
    Appareil {
        provenance: Provenance::Ici,
        estampille,
        proprietaire,
        cle: [0x02; 33],
        atteste: Attestation::Aucune,
        revoque_le: None,
    }
}

fn autorisation(estampille: Estampille, par: Identifiant, a: Identifiant) -> Autorisation {
    Autorisation {
        provenance: Provenance::Ici,
        estampille,
        par,
        a,
        portee: Portee::ToutLeCompte,
        revoquee: false,
        etiquette: nom("accès"),
    }
}

fn service(estampille: Estampille, machine: Identifiant, nom_texte: &str) -> Service {
    Service {
        provenance: Provenance::Ici,
        estampille,
        machine,
        nom: nom(nom_texte),
    }
}

fn enrolement(estampille: Estampille, machine: Identifiant) -> Enrolement {
    Enrolement {
        provenance: Provenance::Ici,
        estampille,
        machine,
        expire_a: u64::MAX,
    }
}

// ── Le jeu d'opérations : un prélude commun, puis les conflits ──────────────

/// Le prélude : les enregistrements de base, identiques sur les deux entrepôts.
/// Il s'applique dans le MÊME ordre partout — ce ne sont pas les conflits, ce
/// sont leurs prérequis.
fn prelude() -> Vec<(Estampille, Operation)> {
    let c1 = un(Genre::Utilisateur, 1);
    let c2 = un(Genre::Utilisateur, 2);
    let m1 = un(Genre::Machine, 1);
    let m2 = un(Genre::Machine, 2);
    let m3 = un(Genre::Machine, 3);
    let m4 = un(Genre::Machine, 4);
    let d1 = un(Genre::Appareil, 1);
    let d2 = un(Genre::Appareil, 2);
    let g1 = un(Genre::Autorisation, 1);
    // Le compte que la ligne « effacement » effacera, et ce qu'il tient :
    // un alias que c4 attend en file, une machine, un appareil, une arête
    // reçue de c4.
    let c3 = un(Genre::Utilisateur, 3);
    let c4 = un(Genre::Utilisateur, 4);
    let m5 = un(Genre::Machine, 5);
    let d3 = un(Genre::Appareil, 3);
    let g2 = un(Genre::Autorisation, 2);
    vec![
        (
            est(pair(), 1),
            Operation::Compte {
                compte: c1,
                enregistrement: compte(est(pair(), 1), None),
            },
        ),
        (
            est(pair(), 10),
            Operation::Compte {
                compte: c3,
                enregistrement: compte(est(pair(), 10), Some("trois")),
            },
        ),
        (
            est(pair(), 11),
            Operation::Compte {
                compte: c4,
                enregistrement: compte(est(pair(), 11), None),
            },
        ),
        (
            est(pair(), 12),
            Operation::Machine {
                machine: m5,
                enregistrement: machine(est(pair(), 12), c3, "m5"),
            },
        ),
        (
            est(pair(), 13),
            Operation::Appareil {
                appareil: d3,
                enregistrement: appareil(est(pair(), 13), c3),
            },
        ),
        (
            est(pair(), 14),
            Operation::Autorisation {
                autorisation: g2,
                enregistrement: autorisation(est(pair(), 14), c4, c3),
            },
        ),
        (
            est(pair(), 2),
            Operation::Compte {
                compte: c2,
                enregistrement: compte(est(pair(), 2), None),
            },
        ),
        (
            est(pair(), 3),
            Operation::Machine {
                machine: m1,
                enregistrement: machine(est(pair(), 3), c1, "m1"),
            },
        ),
        (
            est(pair(), 4),
            Operation::Machine {
                machine: m2,
                enregistrement: machine(est(pair(), 4), c1, "m2"),
            },
        ),
        (
            est(pair(), 5),
            Operation::Machine {
                machine: m3,
                enregistrement: machine(est(pair(), 5), c1, "m3"),
            },
        ),
        (
            est(pair(), 6),
            Operation::Machine {
                machine: m4,
                enregistrement: machine(est(pair(), 6), c1, "m4"),
            },
        ),
        (
            est(pair(), 7),
            Operation::Appareil {
                appareil: d1,
                enregistrement: appareil(est(pair(), 7), c1),
            },
        ),
        (
            est(pair(), 8),
            Operation::Appareil {
                appareil: d2,
                enregistrement: appareil(est(pair(), 8), c1),
            },
        ),
        // Un appareil qui reste vivant : celui dont le point se dispute.
        (
            est(pair(), 10),
            Operation::Appareil {
                appareil: un(Genre::Appareil, 4),
                enregistrement: appareil(est(pair(), 10), c1),
            },
        ),
        (
            est(pair(), 9),
            Operation::Autorisation {
                autorisation: g1,
                enregistrement: autorisation(est(pair(), 9), c1, c2),
            },
        ),
        // Le code que le cas 5 (une clé de chaque côté) fera consommer deux fois.
        (
            est(pair(), 50),
            Operation::Enrolement {
                empreinte: empreinte(0x50),
                enregistrement: enrolement(est(pair(), 50), m3),
            },
        ),
        // Les domaines (2026-09-26) : un second domaine pour c1, où m1 est
        // rangée — les deux suppressions concurrentes le viseront avec le
        // premier ; et un domaine de c3, que son effacement emportera, où m2
        // — une machine de c1 — est rangée.
        (
            est(pair(), 60),
            Operation::Domaine {
                domaine: un(Genre::Domaine, 2),
                enregistrement: domaine(est(pair(), 60), c1),
            },
        ),
        (
            est(pair(), 61),
            Operation::MachineDomaine {
                machine: m1,
                enregistrement: rattachement(est(pair(), 61), Some(un(Genre::Domaine, 2))),
            },
        ),
        (
            est(pair(), 62),
            Operation::Domaine {
                domaine: un(Genre::Domaine, 9),
                enregistrement: domaine(est(pair(), 62), c3),
            },
        ),
        (
            est(pair(), 63),
            Operation::MachineDomaine {
                machine: m2,
                enregistrement: rattachement(est(pair(), 63), Some(un(Genre::Domaine, 9))),
            },
        ),
        // Les groupes (2026-09-27) : un groupe de c1 où c2 est entré, un de
        // c2 que deux suppressions viseront, et un du domaine de c3 où c1 est
        // entré — que l'effacement de c3 emportera.
        (
            est(pair(), 70),
            Operation::Groupe {
                groupe: un(Genre::Ensemble, 1),
                enregistrement: groupe(
                    est(pair(), 70),
                    asl_registre::premier_domaine(c1),
                    "Famille",
                ),
            },
        ),
        (
            est(pair(), 71),
            Operation::GroupeMembre {
                groupe: un(Genre::Ensemble, 1),
                compte: c2,
            },
        ),
        (
            est(pair(), 72),
            Operation::Groupe {
                groupe: un(Genre::Ensemble, 2),
                enregistrement: groupe(
                    est(pair(), 72),
                    asl_registre::premier_domaine(c2),
                    "Voisins",
                ),
            },
        ),
        (
            est(pair(), 73),
            Operation::Groupe {
                groupe: un(Genre::Ensemble, 9),
                enregistrement: groupe(est(pair(), 73), un(Genre::Domaine, 9), "Chez trois"),
            },
        ),
        (
            est(pair(), 74),
            Operation::GroupeMembre {
                groupe: un(Genre::Ensemble, 9),
                compte: c1,
            },
        ),
        (
            est(pair(), 75),
            Operation::GroupeMembre {
                groupe: asl_registre::groupe_d_administrateurs(un(Genre::Domaine, 9)),
                compte: c1,
            },
        ),
        // ── Les droits (2026-09-27) ─────────────────────────────────────
        //
        // c1 donne `voir` et `localiser` sur son premier domaine au groupe
        // « Famille », et `localiser` sur m1 au groupe personnel de c2.
        (
            est(pair(), 76),
            Operation::Droit {
                droit: un(Genre::Autorisation, 20),
                enregistrement: droit(
                    est(pair(), 76),
                    c1,
                    un(Genre::Ensemble, 1),
                    asl_registre::premier_domaine(c1),
                    asl_registre::Droits::D_UNE_AUTORISATION,
                ),
            },
        ),
        (
            est(pair(), 77),
            Operation::Droit {
                droit: un(Genre::Autorisation, 21),
                enregistrement: droit(
                    est(pair(), 77),
                    c1,
                    asl_registre::groupe_personnel(c2),
                    m1,
                    asl_registre::Droits::LOCALISER,
                ),
            },
        ),
    ]
}

/// Un droit vivant, sous cette estampille.
fn droit(
    estampille: Estampille,
    par: Identifiant,
    groupe: Identifiant,
    element: Identifiant,
    droits: asl_registre::Droits,
) -> asl_registre::Droit {
    asl_registre::Droit {
        provenance: Provenance::Ici,
        estampille,
        par,
        groupe,
        element,
        droits,
        retire: None,
        etiquette: nom("partage"),
    }
}

/// Un groupe créé dans ce domaine, sous cette estampille.
fn groupe(estampille: Estampille, domaine: Identifiant, etiquette: &str) -> asl_registre::Groupe {
    asl_registre::Groupe {
        provenance: Provenance::Ici,
        estampille,
        sorte: asl_registre::SorteDeGroupe::Domaine,
        rattache: domaine,
        etiquette_estampille: estampille,
        etiquette: nom(etiquette),
    }
}

/// Un domaine né sous cette estampille, à ce propriétaire.
fn domaine(estampille: Estampille, proprietaire: Identifiant) -> asl_registre::Domaine {
    asl_registre::Domaine {
        provenance: Provenance::Ici,
        estampille,
        proprietaire,
        supprime: None,
    }
}

/// Un rattachement sous cette estampille.
fn rattachement(
    estampille: Estampille,
    domaine: Option<Identifiant>,
) -> asl_registre::Rattachement {
    asl_registre::Rattachement {
        provenance: Provenance::Ici,
        estampille,
        domaine,
    }
}

/// Un alias de domaine posé sous cette estampille.
fn alias_de_domaine(estampille: Estampille, texte: &str) -> asl_registre::AliasDeDomaineRange {
    asl_registre::AliasDeDomaineRange {
        provenance: Provenance::Ici,
        estampille,
        alias: Some(asl_registre::AliasDeDomaine::nouveau(texte).expect("un alias")),
    }
}

/// Un alias de machine posé sous cette estampille.
fn alias_de_machine(estampille: Estampille, texte: &str) -> asl_registre::AliasDeMachineRange {
    asl_registre::AliasDeMachineRange {
        provenance: Provenance::Ici,
        estampille,
        alias: Some(asl_registre::AliasDeMachine::nouveau(texte).expect("un alias")),
    }
}

/// Un point de poussée sous cette estampille, vers ce chemin.
fn point(estampille: Estampille, chemin: &str) -> PointDePoussee {
    PointDePoussee {
        provenance: Provenance::Ici,
        estampille,
        point: PointRange::nouveau(&format!("https://ntfy.example.org/{chemin}"))
            .expect("il tient"),
        cle: None,
        secret: None,
    }
}

/// Les conflits — un par ligne de §3.2 qui se résout par une règle
/// indépendante de l'ordre. La ligne « code consommé d'un côté, présenté de
/// l'autre » n'y est pas : c'est une FENÊTRE, pas un conflit réordonnable — la
/// consommation suit toujours l'émission sur une même racine —, et
/// [`une_emission_apres_sa_consommation_reparait_le_temps_du_flux`] la couvre à
/// part.
fn conflits() -> Vec<(Estampille, Operation)> {
    let c1 = un(Genre::Utilisateur, 1);
    let c2 = un(Genre::Utilisateur, 2);
    let c3 = un(Genre::Utilisateur, 3);
    let c4 = un(Genre::Utilisateur, 4);
    let m1 = un(Genre::Machine, 1);
    let m3 = un(Genre::Machine, 3);
    let m4 = un(Genre::Machine, 4);
    let m5 = un(Genre::Machine, 5);
    let m6 = un(Genre::Machine, 6);
    let d1 = un(Genre::Appareil, 1);
    let d2 = un(Genre::Appareil, 2);
    let d3 = un(Genre::Appareil, 3);
    let d5 = un(Genre::Appareil, 5);
    vec![
        // Ligne 1 — révocation d'un côté, écriture de l'autre (appareil).
        (
            est(autre(), 100),
            Operation::AppareilRevoque {
                appareil: d1,
                revoque_le: 1_789_000_000_000,
            },
        ),
        (
            est(pair(), 101),
            Operation::Poussee {
                appareil: d1,
                enregistrement: JetonPoussee {
                    provenance: Provenance::Ici,
                    estampille: est(pair(), 101),
                    plateforme: Plateforme::Apns,
                    jeton: JetonRange::nouveau("un-jeton").expect("un jeton"),
                },
            },
        ),
        // Le point de poussée (décision 27) — sur d1, que l'autre côté
        // révoque : refusé dans un ordre, retiré dans l'autre.
        (
            est(pair(), 140),
            Operation::PointDePoussee {
                appareil: d1,
                enregistrement: point(est(pair(), 140), "d1"),
            },
        ),
        // Sur d4, vivant, déposé des deux côtés : le plus récent gagne.
        (
            est(autre(), 141),
            Operation::PointDePoussee {
                appareil: un(Genre::Appareil, 4),
                enregistrement: point(est(autre(), 141), "ancien"),
            },
        ),
        (
            est(pair(), 142),
            Operation::PointDePoussee {
                appareil: un(Genre::Appareil, 4),
                enregistrement: point(est(pair(), 142), "neuf"),
            },
        ),
        // Sur d3, dont le compte est effacé : jamais posé, ou retiré avec lui.
        (
            est(pair(), 143),
            Operation::PointDePoussee {
                appareil: d3,
                enregistrement: point(est(pair(), 143), "d3"),
            },
        ),
        // Ligne « attesté d'un côté, révoqué de l'autre » (2026-09-21) — d1
        // prouve sa chaîne chez le pair pendant qu'`autre` le révoque : les
        // deux s'appliquent, quel que soit l'ordre, et d1 finit `android,
        // révoqué`. Une seconde attestation, Apple, ne change rien : une clé
        // ne s'atteste qu'une fois, et c'est la première appliquée qui tient
        // — ici la seule que les deux racines aient pu voir, puisqu'elles
        // convergent : Android par les deux estampilles ci-dessous.
        (
            est(pair(), 133),
            Operation::AppareilAtteste {
                appareil: d1,
                atteste: Attestation::Android,
            },
        ),
        (
            est(autre(), 134),
            Operation::AppareilAtteste {
                appareil: d1,
                atteste: Attestation::Android,
            },
        ),
        // Ligne 2 — un alias pris des deux côtés. Le plus ancien tient : c1.
        (
            est(pair(), 102),
            Operation::Alias {
                compte: c1,
                alias: Some(asl_registre::AliasRange::nouveau("depot").expect("un alias")),
            },
        ),
        (
            est(autre(), 103),
            Operation::Alias {
                compte: c2,
                alias: Some(asl_registre::AliasRange::nouveau("depot").expect("un alias")),
            },
        ),
        // Ligne 3 — un PATCH de machine des deux côtés, champ par champ.
        (
            est(pair(), 104),
            Operation::MachineModifiee {
                machine: m1,
                nom: Some(nom("alpha")),
                capacites: None,
            },
        ),
        (
            est(autre(), 105),
            Operation::MachineModifiee {
                machine: m1,
                nom: Some(nom("beta")),
                capacites: None,
            },
        ),
        (
            est(pair(), 106),
            Operation::MachineModifiee {
                machine: m1,
                nom: None,
                capacites: Some(Capacites {
                    annonce: false,
                    lecture: true,
                }),
            },
        ),
        // Ligne 5 — le même code consommé des deux côtés, deux clés pour m3.
        // À code égal, la première consommation (plus petite liaison) gagne :
        // la clé A, sous la liaison 108.
        (
            est(pair(), 108),
            Operation::CleMachine {
                machine: m3,
                cle: [0xA1; 32],
                empreinte: empreinte(0x50),
                code: est(pair(), 50),
            },
        ),
        (
            est(autre(), 109),
            Operation::CleMachine {
                machine: m3,
                cle: [0xB2; 32],
                empreinte: empreinte(0x50),
                code: est(pair(), 50),
            },
        ),
        // Ligne 6 — deux codes émis pour m4. Le plus récent gagne : le second.
        (
            est(pair(), 110),
            Operation::Enrolement {
                empreinte: empreinte(0x61),
                enregistrement: enrolement(est(pair(), 110), m4),
            },
        ),
        (
            est(autre(), 111),
            Operation::Enrolement {
                empreinte: empreinte(0x62),
                enregistrement: enrolement(est(autre(), 111), m4),
            },
        ),
        // Ligne 7 — le même service (m1, "svc") des deux côtés, sous deux
        // aléas (deux pairs d'avant la 0.37.0) : un seul se range, sous le
        // dérivé, avec l'estampille la plus ancienne.
        (
            est(pair(), 112),
            Operation::Service {
                service: un(Genre::Service, 1),
                enregistrement: service(est(pair(), 112), m1, "svc"),
            },
        ),
        (
            est(autre(), 113),
            Operation::Service {
                service: un(Genre::Service, 2),
                enregistrement: service(est(autre(), 113), m1, "svc"),
            },
        ),
        // Ligne 8 — une description déposée des deux côtés sur d2. Le plus
        // récent gagne : « iPad ».
        (
            est(pair(), 114),
            Operation::Description {
                appareil: d2,
                enregistrement: Description {
                    provenance: Provenance::Ici,
                    estampille: est(pair(), 114),
                    systeme: Systeme::Ios,
                    modele: nom("iPhone"),
                },
            },
        ),
        (
            est(autre(), 115),
            Operation::Description {
                appareil: d2,
                enregistrement: Description {
                    provenance: Provenance::Ici,
                    estampille: est(autre(), 115),
                    systeme: Systeme::Ios,
                    modele: nom("iPad"),
                },
            },
        ),
        // Ligne 1 bis — d2 révoqué des deux côtés, à deux dates. La plus
        // ancienne tient : 4 000 — c'est de là que les orphelins comptent.
        (
            est(pair(), 116),
            Operation::AppareilRevoque {
                appareil: d2,
                revoque_le: 5_000,
            },
        ),
        (
            est(autre(), 117),
            Operation::AppareilRevoque {
                appareil: d2,
                revoque_le: 4_000,
            },
        ),
        // Ligne « effacement » (2026-09-18) — c3 effacé d'un côté, écrit de
        // l'autre : un appareil enrôlé, une machine déclarée, un alias
        // réclamé, une arête accordée par lui et une à lui, un service et un
        // code sur sa machine, une description et une révocation sur son
        // appareil, une clé liée. **L'effacement l'emporte toujours** : rien
        // de tout cela ne reste, et c4 obtient l'alias qu'il attendait. Deux
        // effacements — titulaire chez `autre`, orphelin chez le pair —
        // n'en font qu'un, et la marque est celle de la plus petite
        // estampille : 120, titulaire.
        (
            est(autre(), 120),
            Operation::CompteEfface {
                compte: c3,
                efface_le: 7_000,
                cause: Cause::Titulaire,
            },
        ),
        (
            est(pair(), 125),
            Operation::CompteEfface {
                compte: c3,
                efface_le: 8_000,
                cause: Cause::Orphelin,
            },
        ),
        (
            est(pair(), 121),
            Operation::Appareil {
                appareil: d5,
                enregistrement: appareil(est(pair(), 121), c3),
            },
        ),
        (
            est(autre(), 122),
            Operation::Machine {
                machine: m6,
                enregistrement: machine(est(autre(), 122), c3, "m6"),
            },
        ),
        (
            est(pair(), 123),
            Operation::Alias {
                compte: c4,
                alias: Some(asl_registre::AliasRange::nouveau("trois").expect("un alias")),
            },
        ),
        (
            est(pair(), 124),
            Operation::Alias {
                compte: c3,
                alias: Some(asl_registre::AliasRange::nouveau("encore").expect("un alias")),
            },
        ),
        (
            est(autre(), 126),
            Operation::Autorisation {
                autorisation: un(Genre::Autorisation, 3),
                enregistrement: autorisation(est(autre(), 126), c3, c4),
            },
        ),
        (
            est(pair(), 127),
            Operation::Autorisation {
                autorisation: un(Genre::Autorisation, 4),
                enregistrement: autorisation(est(pair(), 127), c1, c3),
            },
        ),
        (
            est(pair(), 128),
            Operation::Service {
                service: un(Genre::Service, 3),
                enregistrement: service(est(pair(), 128), m5, "svc"),
            },
        ),
        (
            est(autre(), 129),
            Operation::Description {
                appareil: d3,
                enregistrement: Description {
                    provenance: Provenance::Ici,
                    estampille: est(autre(), 129),
                    systeme: Systeme::Android,
                    modele: nom("Pixel"),
                },
            },
        ),
        (
            est(pair(), 130),
            Operation::Enrolement {
                empreinte: empreinte(0x30),
                enregistrement: enrolement(est(pair(), 130), m5),
            },
        ),
        (
            est(pair(), 131),
            Operation::AppareilRevoque {
                appareil: d3,
                revoque_le: 6_000,
            },
        ),
        (
            est(autre(), 132),
            Operation::CleMachine {
                machine: m5,
                cle: [0xC5; 32],
                empreinte: empreinte(0x30),
                code: est(pair(), 130),
            },
        ),
        // ── Les domaines (2026-09-26) ───────────────────────────────────
        //
        // Deux suppressions concurrentes des deux domaines de c1 : chacune
        // acceptée là où il en restait deux. **Le plus ancien reste**, dans
        // tous les ordres — le premier, né avec le compte.
        (
            est(pair(), 140),
            Operation::DomaineSupprime {
                domaine: asl_registre::premier_domaine(c1),
            },
        ),
        (
            est(autre(), 141),
            Operation::DomaineSupprime {
                domaine: un(Genre::Domaine, 2),
            },
        ),
        // Et le même domaine supprimé des deux côtés : la marque garde la
        // plus PETITE estampille, dans tous les ordres.
        (
            est(pair(), 146),
            Operation::DomaineSupprime {
                domaine: un(Genre::Domaine, 2),
            },
        ),
        // Un alias posé des deux côtés : le plus récent.
        (
            est(pair(), 142),
            Operation::DomaineAlias {
                domaine: asl_registre::premier_domaine(c2),
                enregistrement: alias_de_domaine(est(pair(), 142), "Maison"),
            },
        ),
        (
            est(autre(), 143),
            Operation::DomaineAlias {
                domaine: asl_registre::premier_domaine(c2),
                enregistrement: alias_de_domaine(est(autre(), 143), "Cave"),
            },
        ),
        // L'alias du DOMAINE RACINE, calculé et sans rangée (décision 43) :
        // posé des deux côtés, le plus récent — et il passe d'une racine à
        // l'autre comme celui d'un domaine rangé.
        (
            est(pair(), 147),
            Operation::DomaineAlias {
                domaine: asl_registre::domaine_racine(),
                enregistrement: alias_de_domaine(est(pair(), 147), "R"),
            },
        ),
        (
            est(autre(), 148),
            Operation::DomaineAlias {
                domaine: asl_registre::domaine_racine(),
                enregistrement: alias_de_domaine(est(autre(), 148), "Racine"),
            },
        ),
        // Une machine rangée d'un côté, sortie de l'autre : le plus récent.
        (
            est(pair(), 144),
            Operation::MachineDomaine {
                machine: m3,
                enregistrement: rattachement(
                    est(pair(), 144),
                    Some(asl_registre::premier_domaine(c2)),
                ),
            },
        ),
        (
            est(autre(), 145),
            Operation::MachineDomaine {
                machine: m3,
                enregistrement: rattachement(est(autre(), 145), None),
            },
        ),
        // L'alias d'une machine posé des deux côtés (0.26.0) : le plus récent,
        // quel que soit l'ordre d'arrivée.
        (
            est(pair(), 146),
            Operation::MachineAlias {
                machine: m3,
                enregistrement: alias_de_machine(est(pair(), 146), "Ancien"),
            },
        ),
        (
            est(autre(), 147),
            Operation::MachineAlias {
                machine: m3,
                enregistrement: alias_de_machine(est(autre(), 147), "Récent"),
            },
        ),
        // ── Les groupes (2026-09-27) ────────────────────────────────────
        //
        // L'étiquette changée des deux côtés : la plus récente.
        (
            est(pair(), 160),
            Operation::GroupeEtiquette {
                groupe: un(Genre::Ensemble, 1),
                etiquette: nom("Bureau"),
            },
        ),
        (
            est(autre(), 161),
            Operation::GroupeEtiquette {
                groupe: un(Genre::Ensemble, 1),
                etiquette: nom("Cave"),
            },
        ),
        // c2 retiré d'un côté pendant qu'on l'y rajoute de l'autre : le
        // retrait ne vise que l'ajout qu'il nomme, et c2 reste membre.
        (
            est(autre(), 162),
            Operation::GroupeMembreRetire {
                groupe: un(Genre::Ensemble, 1),
                compte: c2,
                ajout: est(pair(), 71),
            },
        ),
        (
            est(pair(), 163),
            Operation::GroupeMembre {
                groupe: un(Genre::Ensemble, 1),
                compte: c2,
            },
        ),
        // Un ajout et son retrait, dans les deux ordres : le retrait arrivé
        // AVANT l'ajout le condamne quand même.
        (
            est(pair(), 164),
            Operation::GroupeMembre {
                groupe: asl_registre::groupe_d_administrateurs(asl_registre::premier_domaine(c2)),
                compte: c1,
            },
        ),
        (
            est(autre(), 165),
            Operation::GroupeMembreRetire {
                groupe: asl_registre::groupe_d_administrateurs(asl_registre::premier_domaine(c2)),
                compte: c1,
                ajout: est(pair(), 164),
            },
        ),
        // Un groupe supprimé des deux côtés pendant qu'on y ajoute : la
        // suppression l'emporte, et garde la plus petite marque.
        (
            est(autre(), 166),
            Operation::GroupeSupprime {
                groupe: un(Genre::Ensemble, 2),
            },
        ),
        (
            est(pair(), 167),
            Operation::GroupeMembre {
                groupe: un(Genre::Ensemble, 2),
                compte: c1,
            },
        ),
        (
            est(pair(), 168),
            Operation::GroupeSupprime {
                groupe: un(Genre::Ensemble, 2),
            },
        ),
        // Un administrateur des racines nommé.
        (
            est(pair(), 169),
            Operation::GroupeMembre {
                groupe: asl_registre::groupe_d_administrateurs(asl_registre::domaine_racine()),
                compte: c4,
            },
        ),
        // Le propriétaire qu'on voudrait retirer de son groupe
        // d'administrateurs : refusé, dans tous les ordres.
        (
            est(autre(), 170),
            Operation::GroupeMembreRetire {
                groupe: asl_registre::groupe_d_administrateurs(asl_registre::premier_domaine(c1)),
                compte: c1,
                ajout: est(pair(), 1),
            },
        ),
        // ── Les droits (2026-09-27) ─────────────────────────────────────
        //
        // Le même droit retiré des deux côtés : la plus petite estampille.
        (
            est(pair(), 181),
            Operation::DroitRetire {
                droit: un(Genre::Autorisation, 21),
            },
        ),
        (
            est(autre(), 180),
            Operation::DroitRetire {
                droit: un(Genre::Autorisation, 21),
            },
        ),
        // Un droit au groupe « Voisins », que les deux racines suppriment
        // (166, 168) : arrivé avant, la marque l'emporte ; après, il est
        // refusé.
        (
            est(pair(), 182),
            Operation::Droit {
                droit: un(Genre::Autorisation, 22),
                enregistrement: droit(
                    est(pair(), 182),
                    c2,
                    un(Genre::Ensemble, 2),
                    asl_registre::premier_domaine(c2),
                    asl_registre::Droits::VOIR,
                ),
            },
        ),
        // Un droit au groupe personnel de c3, que les deux racines effacent
        // (120, 125) ; et un droit de c3 lui-même, sur sa machine m5.
        (
            est(pair(), 183),
            Operation::Droit {
                droit: un(Genre::Autorisation, 23),
                enregistrement: droit(
                    est(pair(), 183),
                    un(Genre::Utilisateur, 4),
                    asl_registre::groupe_personnel(un(Genre::Utilisateur, 3)),
                    un(Genre::Machine, 1),
                    asl_registre::Droits::LOCALISER,
                ),
            },
        ),
        (
            est(pair(), 184),
            Operation::Droit {
                droit: un(Genre::Autorisation, 24),
                enregistrement: droit(
                    est(pair(), 184),
                    un(Genre::Utilisateur, 3),
                    asl_registre::groupe_personnel(c1),
                    un(Genre::Machine, 5),
                    asl_registre::Droits::LOCALISER,
                ),
            },
        ),
        // ── LES INSCRIPTIONS DES ANNUAIRES LOCAUX (0.27.0) ────────────────
        //
        // n1 : c1 déclare (E90) ; deux clés présentent le même code sur les
        // deux racines (191, 192) — la plus petite estampille tient, n1 ;
        // accepté d'un côté (193), refusé de l'autre (194) : le refus
        // l'emporte à la lecture.
        (
            est(pair(), 190),
            Operation::Inscription {
                empreinte: empreinte(90),
                enregistrement: declaration(est(pair(), 190), un(Genre::Utilisateur, 1), None),
            },
        ),
        (
            est(pair(), 191),
            Operation::InscriptionPresentee {
                empreinte: empreinte(90),
                enregistrement: presentation(est(pair(), 191), un(Genre::Annuaire, 1)),
            },
        ),
        (
            est(autre(), 192),
            Operation::InscriptionPresentee {
                empreinte: empreinte(90),
                enregistrement: presentation(est(autre(), 192), un(Genre::Annuaire, 9)),
            },
        ),
        (
            est(pair(), 193),
            Operation::InscriptionDecision {
                membre: un(Genre::Annuaire, 1),
                accepte: true,
                par: un(Genre::Utilisateur, 2),
            },
        ),
        (
            est(autre(), 194),
            Operation::InscriptionDecision {
                membre: un(Genre::Annuaire, 1),
                accepte: false,
                par: un(Genre::Utilisateur, 2),
            },
        ),
        // n2 : c2 déclare, présente, est accepté deux fois (197, 196).
        (
            est(autre(), 195),
            Operation::Inscription {
                empreinte: empreinte(91),
                enregistrement: declaration(est(autre(), 195), un(Genre::Utilisateur, 2), None),
            },
        ),
        (
            est(pair(), 196),
            Operation::InscriptionPresentee {
                empreinte: empreinte(91),
                enregistrement: presentation(est(pair(), 196), un(Genre::Annuaire, 2)),
            },
        ),
        (
            est(autre(), 197),
            Operation::InscriptionDecision {
                membre: un(Genre::Annuaire, 2),
                accepte: true,
                par: un(Genre::Utilisateur, 1),
            },
        ),
        (
            est(pair(), 197),
            Operation::InscriptionDecision {
                membre: un(Genre::Annuaire, 2),
                accepte: true,
                par: un(Genre::Utilisateur, 1),
            },
        ),
        // Deux seconds membres de n2 déclarés sur les deux racines (198,
        // 200) : le plus ancien, n3, est le second ; n4 se lit refusé.
        (
            est(pair(), 198),
            Operation::Inscription {
                empreinte: empreinte(92),
                enregistrement: declaration(
                    est(pair(), 198),
                    un(Genre::Utilisateur, 2),
                    Some(un(Genre::Annuaire, 2)),
                ),
            },
        ),
        (
            est(pair(), 199),
            Operation::InscriptionPresentee {
                empreinte: empreinte(92),
                enregistrement: presentation(est(pair(), 199), un(Genre::Annuaire, 3)),
            },
        ),
        (
            est(autre(), 200),
            Operation::Inscription {
                empreinte: empreinte(93),
                enregistrement: declaration(
                    est(autre(), 200),
                    un(Genre::Utilisateur, 2),
                    Some(un(Genre::Annuaire, 2)),
                ),
            },
        ),
        (
            est(autre(), 201),
            Operation::InscriptionPresentee {
                empreinte: empreinte(93),
                enregistrement: presentation(est(autre(), 201), un(Genre::Annuaire, 4)),
            },
        ),
        // n4 retiré deux fois (205, 204) : la marque est la plus petite.
        (
            est(autre(), 205),
            Operation::InscriptionRetiree {
                membre: un(Genre::Annuaire, 4),
                par: un(Genre::Utilisateur, 2),
            },
        ),
        (
            est(pair(), 204),
            Operation::InscriptionRetiree {
                membre: un(Genre::Annuaire, 4),
                par: un(Genre::Utilisateur, 2),
            },
        ),
        // Le premier domaine de c2 confié à n2 (206), rendu aux racines
        // (207), confié de nouveau (208) : le plus récent, n2.
        (
            est(pair(), 206),
            Operation::DomaineHebergeur {
                domaine: asl_registre::premier_domaine(un(Genre::Utilisateur, 2)),
                enregistrement: hebergement(est(pair(), 206), Some(un(Genre::Annuaire, 2))),
            },
        ),
        (
            est(autre(), 207),
            Operation::DomaineHebergeur {
                domaine: asl_registre::premier_domaine(un(Genre::Utilisateur, 2)),
                enregistrement: hebergement(est(autre(), 207), None),
            },
        ),
        (
            est(pair(), 208),
            Operation::DomaineHebergeur {
                domaine: asl_registre::premier_domaine(un(Genre::Utilisateur, 2)),
                enregistrement: hebergement(est(pair(), 208), Some(un(Genre::Annuaire, 2))),
            },
        ),
        // n5 : c3 — effacé plus haut — déclare, présente, est accepté ; il se
        // lit retiré.
        (
            est(pair(), 210),
            Operation::Inscription {
                empreinte: empreinte(94),
                enregistrement: declaration(est(pair(), 210), un(Genre::Utilisateur, 3), None),
            },
        ),
        (
            est(pair(), 211),
            Operation::InscriptionPresentee {
                empreinte: empreinte(94),
                enregistrement: presentation(est(pair(), 211), un(Genre::Annuaire, 5)),
            },
        ),
        (
            est(autre(), 212),
            Operation::InscriptionDecision {
                membre: un(Genre::Annuaire, 5),
                accepte: true,
                par: un(Genre::Utilisateur, 1),
            },
        ),
        // Les locateurs de n2 publiés deux fois (213, 214) : les plus récents.
        // Ceux de n3 publiés (215), puis retirés (216) : le retrait tient, et
        // l'adresse déclarée sert de nouveau.
        (
            est(autre(), 213),
            Operation::InscriptionLocateurs {
                membre: un(Genre::Annuaire, 2),
                enregistrement: locateurs(est(autre(), 213), &["192.0.2.2:6630"]),
            },
        ),
        (
            est(pair(), 214),
            Operation::InscriptionLocateurs {
                membre: un(Genre::Annuaire, 2),
                enregistrement: locateurs(
                    est(pair(), 214),
                    &["[2001:db8::2]:6630", "198.51.100.2:6630"],
                ),
            },
        ),
        (
            est(pair(), 215),
            Operation::InscriptionLocateurs {
                membre: un(Genre::Annuaire, 3),
                enregistrement: locateurs(est(pair(), 215), &["[2001:db8::3]:6630"]),
            },
        ),
        (
            est(autre(), 216),
            Operation::InscriptionLocateurs {
                membre: un(Genre::Annuaire, 3),
                enregistrement: locateurs(est(autre(), 216), &[]),
            },
        ),
    ]
}

/// Des locateurs publiés.
fn locateurs(estampille: Estampille, adresses: &[&str]) -> asl_registre::Locateurs {
    let adresses: Vec<asl_registre::Adresse> = adresses
        .iter()
        .map(|texte| asl_registre::Adresse::nouvelle(texte).expect("une adresse"))
        .collect();
    asl_registre::Locateurs::nouveaux(Provenance::Ici, estampille, &adresses)
        .expect("au plus quatre")
}

/// Une déclaration d'annuaire local.
fn declaration(
    estampille: Estampille,
    proprietaire: Identifiant,
    annuaire: Option<Identifiant>,
) -> asl_registre::Inscription {
    asl_registre::Inscription {
        provenance: Provenance::Ici,
        estampille,
        proprietaire,
        annuaire,
        expire_a: u64::MAX,
        adresse: asl_registre::Adresse::nouvelle("maison.local:6630").expect("une adresse"),
    }
}

/// Une présentation par la clé de ce membre.
fn presentation(estampille: Estampille, membre: Identifiant) -> asl_registre::Presentation {
    asl_registre::Presentation {
        provenance: Provenance::Ici,
        estampille,
        membre,
        cle: [0x33; 32],
    }
}

/// Un hébergement.
fn hebergement(estampille: Estampille, annuaire: Option<Identifiant>) -> asl_registre::Hebergement {
    asl_registre::Hebergement {
        provenance: Provenance::Ici,
        estampille,
        annuaire,
        repli_aux_racines: false,
    }
}

/// Un générateur congruentiel — pas de crate, pas d'aléa du système : un essai
/// doit rejouer EXACTEMENT la même suite de permutations à chaque exécution.
struct Melangeur(u64);

impl Melangeur {
    fn suivant(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0
    }

    /// Un mélange de Fisher-Yates de ces indices.
    fn melanger(&mut self, combien: usize) -> Vec<usize> {
        let mut ordre: Vec<usize> = (0..combien).collect();
        let mut rang = combien;
        while rang > 1 {
            rang = rang.saturating_sub(1);
            let borne = u64::try_from(rang).unwrap_or(0).saturating_add(1);
            let ou = self
                .suivant()
                .checked_rem(borne)
                .and_then(|reste| usize::try_from(reste).ok())
                .unwrap_or(0);
            ordre.swap(rang, ou);
        }
        ordre
    }
}

/// Construit un entrepôt en appliquant le prélude, puis les conflits dans cet
/// ordre, et rend son instantané — « ce qui se réplique ».
fn instantane_dans_l_ordre(quoi: &str, ordre: &[usize]) -> Vec<Vec<u8>> {
    let (base, chemin) = entrepot(quoi);
    for (estampille, operation) in prelude() {
        appliquer(&base, estampille, operation);
    }
    let conflits = conflits();
    for &rang in ordre {
        let (estampille, operation) = conflits[rang];
        appliquer(&base, estampille, operation);
    }
    let instantane = base.instantane().expect("l'instantané se lit");
    let _ = std::fs::remove_file(&chemin);
    instantane
}

/// Ce qui diffère entre deux instantanés, décodé : les cadres de l'un qui ne
/// sont pas dans l'autre, et réciproquement. Un message d'échec qui dit QUEL
/// fait diverge vaut mieux que deux tableaux d'octets.
fn differences(un: &[Vec<u8>], autre: &[Vec<u8>]) -> String {
    let decoder = |octets: &Vec<u8>| format!("{:?}", Cadre::lire(octets).map(|(cadre, _)| cadre));
    let seulement = |a: &[Vec<u8>], b: &[Vec<u8>]| -> Vec<String> {
        a.iter()
            .filter(|cadre| !b.contains(cadre))
            .map(decoder)
            .collect()
    };
    format!(
        "\n  seulement à gauche : {:#?}\n  seulement à droite : {:#?}",
        seulement(un, autre),
        seulement(autre, un)
    )
}

#[test]
fn l_invariant_de_convergence() {
    let combien = conflits().len();

    // La référence : l'ordre naturel.
    let reference = instantane_dans_l_ordre("reference", &(0..combien).collect::<Vec<_>>());

    // Les deux ordres extrêmes : direct et inversé.
    let inverse: Vec<usize> = (0..combien).rev().collect();
    let inverse_rendu = instantane_dans_l_ordre("inverse", &inverse);
    assert!(
        inverse_rendu == reference,
        "l'ordre inversé ne converge pas vers le même entrepôt : {}",
        differences(&inverse_rendu, &reference)
    );

    // Un large échantillon de permutations : chacune doit rendre le MÊME
    // instantané, octet pour octet. Chaque permutation frappe un fichier neuf
    // et le commet opération par opération (`docs/replication.md` §5.3) — c'est
    // ce que le disque coûte —, donc l'échantillon est large sans être immense.
    let mut melangeur = Melangeur(0x5DEECE66D);
    for essai in 0..40 {
        let ordre = melangeur.melanger(combien);
        let instantane = instantane_dans_l_ordre(&format!("melange-{essai}"), &ordre);
        assert_eq!(
            instantane, reference,
            "la permutation {ordre:?} ne converge pas (essai {essai})"
        );
    }

    // Et ce vers quoi ils convergent est bien ce que les règles annoncent : on
    // reconstruit l'état depuis la référence et l'on vérifie quelques faits.
    let (base, chemin) = entrepot("verifie");
    for (estampille, operation) in prelude() {
        appliquer(&base, estampille, operation);
    }
    for (estampille, operation) in conflits() {
        appliquer(&base, estampille, operation);
    }
    // Ligne 2 : le plus ANCIEN tient l'alias.
    assert_eq!(
        base.compte_par_alias("depot").expect("lisible"),
        Some(un(Genre::Utilisateur, 1)),
        "l'alias va à la plus ancienne réclamation"
    );
    // Ligne 1 : l'appareil est révoqué, et son jeton est parti.
    let d1 = base
        .appareil(un(Genre::Appareil, 1))
        .expect("lisible")
        .expect("d1");
    assert!(d1.revoque(), "l'appareil est révoqué");
    assert!(
        base.jeton(un(Genre::Appareil, 1))
            .expect("lisible")
            .is_none(),
        "le jeton déposé pendant la fenêtre est parti avec la révocation"
    );
    // Le point : parti avec la révocation, le plus récent sur un vivant,
    // parti avec l'effacement.
    assert!(
        base.point(un(Genre::Appareil, 1))
            .expect("lisible")
            .is_none(),
        "un point sur un appareil révoqué ne tient pas"
    );
    assert_eq!(
        base.point(un(Genre::Appareil, 4))
            .expect("lisible")
            .expect("un point")
            .point
            .octets(),
        b"https://ntfy.example.org/neuf",
        "le point le plus récent gagne"
    );
    assert!(
        base.point(un(Genre::Appareil, 3))
            .expect("lisible")
            .is_none(),
        "un point sur un appareil effacé ne tient pas"
    );
    // Ligne « attesté, révoqué » : les deux faits tiennent, dans les deux
    // ordres — l'écran d'après une perte montre que la clé était attestée.
    assert_eq!(
        d1.atteste,
        Attestation::Android,
        "l'attestation est posée sur l'appareil révoqué"
    );
    // Ligne 3 : le nom le plus récent, l'annonce retirée.
    let m1 = base
        .machine(un(Genre::Machine, 1))
        .expect("lisible")
        .expect("m1");
    assert_eq!(m1.nom.octets(), b"beta", "le nom le plus récent gagne");
    assert!(!m1.annonce, "l'annonce a été retirée");
    assert!(m1.lecture, "et la lecture, gardée");
    // Ligne 5 : la clé de la première consommation.
    let m3 = base
        .machine(un(Genre::Machine, 3))
        .expect("lisible")
        .expect("m3");
    assert_eq!(
        m3.cle.map(|liee| liee.cle),
        Some([0xA1; 32]),
        "à code égal, la première consommation lie sa clé"
    );
    // Ligne 7 : UN seul service, sous son `s-…` dérivé (0.37.0, décision
    // 72) — les deux aléas du fil ne sont qu'indicatifs —, et l'estampille
    // la plus ancienne.
    let derive = service_derive(un(Genre::Machine, 1), b"svc");
    assert_eq!(
        base.service_par_nom(un(Genre::Machine, 1), "svc")
            .expect("lisible"),
        Some(derive),
        "un seul service, sous le dérivé"
    );
    assert_eq!(
        base.service(derive)
            .expect("lisible")
            .expect("là")
            .estampille,
        est(pair(), 112),
        "l'estampille la plus ancienne reste"
    );
    assert!(
        base.service(un(Genre::Service, 1))
            .expect("lisible")
            .is_none()
    );
    assert!(
        base.service(un(Genre::Service, 2))
            .expect("lisible")
            .is_none()
    );
    // Ligne 8 : la description la plus récente.
    let desc = base
        .description(un(Genre::Appareil, 2))
        .expect("lisible")
        .expect("une description");
    assert_eq!(
        desc.modele.octets(),
        b"iPad",
        "la description la plus récente gagne"
    );
    // Ligne 1 bis : la date de révocation la plus ancienne.
    assert_eq!(
        base.appareil(un(Genre::Appareil, 2))
            .expect("lisible")
            .expect("d2")
            .revoque_le,
        Some(4_000),
        "la plus ancienne des deux dates tient"
    );
    // Ligne « effacement » : c3 n'a plus rien, et reste marqué — de la
    // marque à la plus petite estampille.
    let c3 = un(Genre::Utilisateur, 3);
    let c4 = un(Genre::Utilisateur, 4);
    let marque = base.compte(c3).expect("lisible").expect("la marque reste");
    assert_eq!(
        marque.efface,
        Some(Effacement {
            le: 7_000,
            cause: Cause::Titulaire
        })
    );
    assert_eq!(marque.estampille, est(autre(), 120));
    assert_eq!(marque.alias, None);
    assert!(base.compte_vivant(c3).expect("lisible").is_none());
    assert_eq!(
        base.compte_par_alias("trois").expect("lisible"),
        Some(c4),
        "l'alias libéré va au compte en file"
    );
    assert!(base.compte_par_alias("encore").expect("lisible").is_none());
    assert!(base.appareils_de_compte(c3).expect("lisible").is_empty());
    assert!(base.machines_de_compte(c3).expect("lisible").is_empty());
    for quel in [un(Genre::Appareil, 3), un(Genre::Appareil, 5)] {
        assert!(base.appareil(quel).expect("lisible").is_none(), "{quel}");
        assert!(base.description(quel).expect("lisible").is_none(), "{quel}");
    }
    for quelle in [un(Genre::Machine, 5), un(Genre::Machine, 6)] {
        assert!(base.machine(quelle).expect("lisible").is_none(), "{quelle}");
    }
    assert!(
        base.service(un(Genre::Service, 3))
            .expect("lisible")
            .is_none()
    );
    assert!(
        base.consommer_enrolement(&empreinte(0x30))
            .expect("lisible")
            .is_none()
    );
    for quelle in [
        un(Genre::Autorisation, 2),
        un(Genre::Autorisation, 3),
        un(Genre::Autorisation, 4),
    ] {
        assert!(
            base.autorisation(quelle).expect("lisible").is_none(),
            "{quelle}"
        );
    }
    assert!(base.autorisations_recues(c4).expect("lisible").is_empty());
    assert!(
        base.autorisations_accordees(c4)
            .expect("lisible")
            .is_empty()
    );
    assert!(
        base.autorisations_accordees(un(Genre::Utilisateur, 1))
            .expect("lisible")
            .iter()
            .all(|(quelle, _)| *quelle != un(Genre::Autorisation, 4))
    );
    let _ = std::fs::remove_file(&chemin);
}

// ── Les gardes de l'application ─────────────────────────────────────────────

#[test]
fn le_flux_refuse_ce_qui_recule_et_notre_propre_racine() {
    let (base, chemin) = entrepot("gardes");
    let compte1 = un(Genre::Utilisateur, 9);

    // Une opération du pair, en mode flux : elle passe, et avance le curseur.
    let ok = base
        .appliquer(
            pair(),
            &Cadre::Operation {
                estampille: est(pair(), 5),
                operation: Operation::Compte {
                    compte: compte1,
                    enregistrement: compte(est(pair(), 5), None),
                },
            },
            false,
        )
        .expect("lisible");
    assert!(matches!(ok, Applique::Faite { curseur: 5, .. }));
    assert_eq!(base.curseur(pair()).expect("lisible"), 5);

    // Une relivraison — un compteur qui ne dépasse pas le curseur — est
    // refusée sans bruit : c'est idempotent (§5.3).
    let recule = base
        .appliquer(
            pair(),
            &Cadre::Operation {
                estampille: est(pair(), 5),
                operation: Operation::Compte {
                    compte: compte1,
                    enregistrement: compte(est(pair(), 5), None),
                },
            },
            false,
        )
        .expect("lisible");
    assert!(matches!(recule, Applique::Refusee(MotifDeRefus::Recule)));

    // Une opération qui porte NOTRE propre identifiant de racine est un rejeu.
    let rejeu = base
        .appliquer(
            pair(),
            &Cadre::Operation {
                estampille: est(locale(), 6),
                operation: Operation::Compte {
                    compte: un(Genre::Utilisateur, 10),
                    enregistrement: compte(est(locale(), 6), None),
                },
            },
            false,
        )
        .expect("lisible");
    assert!(matches!(rejeu, Applique::Refusee(MotifDeRefus::Rejeu)));

    let _ = std::fs::remove_file(&chemin);
}

#[test]
fn un_lot_s_applique_en_une_transaction_et_rend_chaque_verdict_a_son_rang() {
    // **UN LOT EST LE GRAIN DE L'ATOMICITÉ** : `n` cadres et le curseur au
    // dernier appliqué, en une transaction. Un cadre refusé ne fait pas
    // échouer le lot ; il est rendu à son rang, et le curseur AVANCE dans le
    // lot — le cadre qui suit un refus se juge contre le curseur que le
    // précédent a posé.
    let (base, chemin) = entrepot("lot");
    let c1 = un(Genre::Utilisateur, 21);
    let c2 = un(Genre::Utilisateur, 22);
    let c3 = un(Genre::Utilisateur, 23);
    let lot = [
        Cadre::Operation {
            estampille: est(pair(), 7),
            operation: Operation::Compte {
                compte: c1,
                enregistrement: compte(est(pair(), 7), None),
            },
        },
        // Un rejeu au milieu : refusé à son rang, sans arrêter le lot.
        Cadre::Operation {
            estampille: est(locale(), 8),
            operation: Operation::Compte {
                compte: c2,
                enregistrement: compte(est(locale(), 8), None),
            },
        },
        // Et un recul CONTRE LE CURSEUR DU LOT : sept vient d'être posé par
        // le premier cadre, dans la même transaction.
        Cadre::Operation {
            estampille: est(pair(), 7),
            operation: Operation::Compte {
                compte: c2,
                enregistrement: compte(est(pair(), 7), None),
            },
        },
        Cadre::Operation {
            estampille: est(pair(), 9),
            operation: Operation::Compte {
                compte: c3,
                enregistrement: compte(est(pair(), 9), None),
            },
        },
    ];
    let verdicts = base
        .appliquer_la_suite(pair(), &lot, false)
        .expect("lisible");
    assert_eq!(verdicts.len(), 4);
    assert!(matches!(verdicts[0], Applique::Faite { curseur: 7, .. }));
    assert!(matches!(
        verdicts[1],
        Applique::Refusee(MotifDeRefus::Rejeu)
    ));
    assert!(matches!(
        verdicts[2],
        Applique::Refusee(MotifDeRefus::Recule)
    ));
    assert!(matches!(verdicts[3], Applique::Faite { curseur: 9, .. }));
    assert_eq!(base.curseur(pair()).expect("lisible"), 9);
    assert!(base.compte(c1).expect("lisible").is_some());
    assert!(
        base.compte(c2).expect("lisible").is_none(),
        "refusé deux fois"
    );
    assert!(base.compte(c3).expect("lisible").is_some());

    // En mode instantané, un lot qui finit par le cadre de fin pose le curseur
    // à la coupe — et seulement là.
    let suite = [
        Cadre::Operation {
            estampille: est(pair(), 3),
            operation: Operation::Compte {
                compte: c2,
                enregistrement: compte(est(pair(), 3), None),
            },
        },
        Cadre::Fin {
            coupe: est(pair(), 12),
        },
    ];
    let verdicts = base
        .appliquer_la_suite(pair(), &suite, true)
        .expect("lisible");
    assert!(matches!(verdicts[0], Applique::Faite { curseur: 0, .. }));
    assert!(matches!(verdicts[1], Applique::Fin { curseur: 12 }));
    assert_eq!(base.curseur(pair()).expect("lisible"), 12);
    assert!(base.compte(c2).expect("lisible").is_some());
    assert!(base.compteur().expect("lisible") >= 12);

    // Un lot vide ne fait rien, et ne rend rien.
    assert!(
        base.appliquer_la_suite(pair(), &[], false)
            .expect("lisible")
            .is_empty()
    );
    let _ = std::fs::remove_file(&chemin);
}

#[test]
fn ce_qui_n_est_pas_de_provenance_locale_est_refuse() {
    // C11 : la voie entre racines ne transporte que des enregistrements de
    // provenance locale (§7).
    let (base, chemin) = entrepot("provenance");
    let ailleurs = Compte {
        provenance: Provenance::Annuaire(un(Genre::Annuaire, 7)),
        estampille: est(pair(), 3),
        alias: None,
        reclamation: est(pair(), 3),
        efface: None,
    };
    let refus = base
        .appliquer(
            pair(),
            &Cadre::Operation {
                estampille: est(pair(), 3),
                operation: Operation::Compte {
                    compte: un(Genre::Utilisateur, 11),
                    enregistrement: ailleurs,
                },
            },
            false,
        )
        .expect("lisible");
    assert!(matches!(
        refus,
        Applique::Refusee(MotifDeRefus::HorsProvenance)
    ));
    let _ = std::fs::remove_file(&chemin);
}

#[test]
fn appliquer_avance_le_compteur_et_ferme_ce_qui_doit_l_etre() {
    let (base, chemin) = entrepot("effets");
    let m = un(Genre::Machine, 5);
    // Une machine avec une clé, appliquée depuis le pair.
    appliquer(
        &base,
        est(pair(), 3),
        Operation::Machine {
            machine: m,
            enregistrement: machine(est(pair(), 3), un(Genre::Utilisateur, 1), "m"),
        },
    );
    appliquer(
        &base,
        est(pair(), 4),
        Operation::CleMachine {
            machine: m,
            cle: [0xC3; 32],
            empreinte: [0; 32],
            code: est(pair(), 2),
        },
    );
    // Le compteur s'est hissé au-dessus de ce qu'on a reçu (§4).
    assert!(base.compteur().expect("lisible") >= 4);

    // Révoquer la clé ferme les connexions de cette machine ici (§3.3).
    let applique = base
        .appliquer(
            pair(),
            &Cadre::Operation {
                estampille: est(pair(), 5),
                operation: Operation::CleMachineRevoquee {
                    machine: m,
                    cle: [0xC3; 32],
                },
            },
            false,
        )
        .expect("lisible");
    match applique {
        Applique::Faite { effets, .. } => {
            assert_eq!(
                effets.a_fermer,
                vec![m],
                "une clé révoquée ferme sa machine ici"
            )
        }
        autre => panic!("attendu appliquée : {autre:?}"),
    }
    // La clé est partie.
    assert!(
        base.machine(m).expect("lisible").expect("m").cle.is_none(),
        "la clé révoquée s'efface"
    );
    let _ = std::fs::remove_file(&chemin);
}

#[test]
fn appliquer_un_effacement_ferme_ce_que_le_compte_tenait_et_marque_un_inconnu() {
    // §3.3 : la racine qui applique `compte-efface` ferme ICI les connexions
    // des machines et appareils du compte — un daemon qui tenait son bail
    // chez elle part par le chemin ordinaire.
    let (base, chemin) = entrepot("efface-effets");
    let c = un(Genre::Utilisateur, 7);
    let m = un(Genre::Machine, 7);
    let d = un(Genre::Appareil, 7);
    appliquer(
        &base,
        est(pair(), 1),
        Operation::Compte {
            compte: c,
            enregistrement: compte(est(pair(), 1), Some("sept")),
        },
    );
    appliquer(
        &base,
        est(pair(), 2),
        Operation::Machine {
            machine: m,
            enregistrement: machine(est(pair(), 2), c, "m"),
        },
    );
    appliquer(
        &base,
        est(pair(), 3),
        Operation::Appareil {
            appareil: d,
            enregistrement: appareil(est(pair(), 3), c),
        },
    );
    let applique = base
        .appliquer(
            pair(),
            &Cadre::Operation {
                estampille: est(pair(), 4),
                operation: Operation::CompteEfface {
                    compte: c,
                    efface_le: 9_000,
                    cause: Cause::Titulaire,
                },
            },
            false,
        )
        .expect("lisible");
    match applique {
        Applique::Faite { effets, .. } => {
            let mut a_fermer = effets.a_fermer;
            a_fermer.sort();
            let mut attendus = vec![m, d];
            attendus.sort();
            assert_eq!(a_fermer, attendus, "la machine et l'appareil du compte");
        }
        autre => panic!("attendu appliquée : {autre:?}"),
    }
    assert!(base.compte_vivant(c).expect("lisible").is_none());
    assert!(base.compte_par_alias("sept").expect("lisible").is_none());
    // Un second effacement du même compte ne ferme plus rien : il n'y a plus
    // rien à retirer.
    let encore = base
        .appliquer(
            pair(),
            &Cadre::Operation {
                estampille: est(pair(), 5),
                operation: Operation::CompteEfface {
                    compte: c,
                    efface_le: 9_500,
                    cause: Cause::Orphelin,
                },
            },
            false,
        )
        .expect("lisible");
    assert!(matches!(encore, Applique::Faite { effets, .. } if effets.a_fermer.is_empty()));
    assert_eq!(
        base.compte(c).expect("lisible").expect("là").efface,
        Some(Effacement {
            le: 9_000,
            cause: Cause::Titulaire
        }),
        "la marque de la plus petite estampille reste"
    );

    // **UN COMPTE INCONNU EST MARQUÉ QUAND MÊME** (§5.2) : son `compte`, qui
    // arrive après, est refusé — sans alias à l'index, sans rien.
    let inconnu = un(Genre::Utilisateur, 8);
    appliquer(
        &base,
        est(pair(), 6),
        Operation::CompteEfface {
            compte: inconnu,
            efface_le: 9_600,
            cause: Cause::Exploitant,
        },
    );
    let marque = base.compte(inconnu).expect("lisible").expect("marqué");
    assert_eq!(
        marque.efface,
        Some(Effacement {
            le: 9_600,
            cause: Cause::Exploitant
        })
    );
    appliquer(
        &base,
        est(pair(), 7),
        Operation::Compte {
            compte: inconnu,
            enregistrement: compte(est(pair(), 7), Some("huit")),
        },
    );
    assert!(base.compte_vivant(inconnu).expect("lisible").is_none());
    assert!(base.compte_par_alias("huit").expect("lisible").is_none());
    let _ = std::fs::remove_file(&chemin);
}

#[test]
fn une_emission_apres_sa_consommation_reparait_le_temps_du_flux() {
    // §3.2, ligne 4 : « un code consommé est supprimé partout dès que la
    // consommation est répliquée ; entre-temps, l'autre racine ne peut pas
    // refuser ce qu'elle ne sait pas ». Ce n'est PAS un conflit réordonnable —
    // sur une même racine la consommation suit l'émission —, et l'ordre
    // d'arrivée entre racines n'est qu'une fenêtre. On le montre plutôt que de
    // le cacher : appliqués dans l'ordre naturel (émission, puis consommation),
    // le code disparaît.
    let (base, chemin) = entrepot("fenetre");
    let m = un(Genre::Machine, 6);
    appliquer(
        &base,
        est(pair(), 3),
        Operation::Machine {
            machine: m,
            enregistrement: machine(est(pair(), 3), un(Genre::Utilisateur, 1), "m"),
        },
    );
    let emp = empreinte(0x70);
    appliquer(
        &base,
        est(pair(), 4),
        Operation::Enrolement {
            empreinte: emp,
            enregistrement: enrolement(est(pair(), 4), m),
        },
    );
    // La consommation retire le code et lie la clé.
    appliquer(
        &base,
        est(pair(), 5),
        Operation::CleMachine {
            machine: m,
            cle: [0xD4; 32],
            empreinte: emp,
            code: est(pair(), 4),
        },
    );
    assert!(
        base.consommer_enrolement(&emp).expect("lisible").is_none(),
        "le code consommé n'est plus là"
    );
    assert_eq!(
        base.machine(m)
            .expect("lisible")
            .expect("m")
            .cle
            .map(|liee| liee.cle),
        Some([0xD4; 32]),
        "la clé est liée"
    );
    let _ = std::fs::remove_file(&chemin);
}

// ── Les invitations (décision 26) ───────────────────────────────────────────

/// L'empreinte d'un code d'invitation, reproductible.
fn code(graine: u8) -> [u8; asl_registre::EMPREINTE_OCTETS] {
    [graine; asl_registre::EMPREINTE_OCTETS]
}

/// Une invitation telle qu'elle voyage : **de provenance locale**, C11 ne
/// laissant passer que cela entre racines (§7). C'est l'entrepôt qui la
/// marquera comme reçue.
fn invitation(estampille: Estampille, expire_a: u64) -> asl_registre::Invitation {
    asl_registre::Invitation {
        provenance: Provenance::Ici,
        estampille,
        expire_a,
    }
}

#[test]
fn une_invitation_consommee_avant_d_etre_connue_ne_ressuscite_pas() {
    // **L'ORDRE D'ARRIVÉE NE DOIT RIEN CHANGER** (`replication.md` §5.4) :
    // `invitation-consommee` peut précéder `invitation` — deux tables, un
    // amorçage, aucun ordre garanti entre elles. Dans les DEUX ordres, le code
    // doit finir absent : un code dépensé ne revit pas.
    let (base, chemin) = entrepot("invitation-hors-ordre");
    let quel = code(0x2E);

    // Ordre « à l'envers » : la consommation d'abord.
    appliquer(
        &base,
        est(pair(), 4),
        Operation::InvitationConsommee { empreinte: quel },
    );
    appliquer(
        &base,
        est(pair(), 3),
        Operation::Invitation {
            empreinte: quel,
            enregistrement: invitation(est(pair(), 3), 10_000),
        },
    );

    // Le code ne doit ouvrir aucun compte : il a été dépensé chez le pair.
    assert!(
        !base
            .creer_compte_sur_invitation(
                un(Genre::Utilisateur, 1),
                un(Genre::Appareil, 1),
                [7; 33],
                &quel,
                1_000,
            )
            .expect("lisible"),
        "une émission arrivée en retard ne ressuscite pas un code consommé"
    );
    let _ = std::fs::remove_file(&chemin);
}

#[test]
fn une_invitation_s_applique_une_fois_et_ne_se_prolonge_pas() {
    // **INSÉRER SI ABSENTE** (§5.2) : une émission rejouée — un amorçage qui
    // repasse — ne doit pas réécrire l'expiration. Sans quoi un instantané
    // prolongerait des codes en vol.
    let (base, chemin) = entrepot("invitation-rejouee");
    let quel = code(0x4E);

    appliquer(
        &base,
        est(pair(), 3),
        Operation::Invitation {
            empreinte: quel,
            enregistrement: invitation(est(pair(), 3), 5_000),
        },
    );
    // La même, rejouée avec une expiration PLUS LOINTAINE : elle ne prend pas.
    appliquer(
        &base,
        est(pair(), 3),
        Operation::Invitation {
            empreinte: quel,
            enregistrement: invitation(est(pair(), 3), 90_000),
        },
    );

    // À 6 000, la première expiration est passée : si le rejeu l'avait
    // prolongée, le compte s'ouvrirait.
    assert!(
        !base
            .creer_compte_sur_invitation(
                un(Genre::Utilisateur, 1),
                un(Genre::Appareil, 1),
                [7; 33],
                &quel,
                6_000,
            )
            .expect("lisible"),
        "un rejeu ne prolonge pas un code en vol"
    );
    let _ = std::fs::remove_file(&chemin);
}

#[test]
fn deux_comptes_sur_un_code_vivent_tous_les_deux() {
    // **DÉCISION 26** : un même code consommé des deux côtés de la fenêtre
    // donne deux comptes, et on ne les départage PAS. Quand la consommation de
    // l'autre racine arrive, le compte ouvert ici reste entier — un effacement
    // automatique déclenché par une course serait une arme.
    let (base, chemin) = entrepot("invitation-deux-comptes");
    let quel = code(0x3E);
    let ici = un(Genre::Utilisateur, 1);
    let appareil = un(Genre::Appareil, 1);

    base.emettre_invitation(&quel, Provenance::Ici, 10_000)
        .expect("émise");
    assert!(
        base.creer_compte_sur_invitation(ici, appareil, [7; 33], &quel, 1_000)
            .expect("lisible"),
        "notre compte s'ouvre"
    );

    appliquer(
        &base,
        est(pair(), 9),
        Operation::InvitationConsommee { empreinte: quel },
    );

    assert!(
        base.compte(ici).expect("lisible").is_some(),
        "aucune règle de conflit n'efface un compte"
    );
    assert_eq!(
        base.appareil(appareil)
            .expect("lisible")
            .expect("là")
            .atteste,
        Attestation::Invitation,
        "et il reste entré sous invitation"
    );
    let _ = std::fs::remove_file(&chemin);
}

#[test]
fn un_instantane_rend_nos_propres_estampilles_et_l_ecrit_les_compte() {
    // ── CE QUE CET ESSAI PROUVE ─────────────────────────────────────────────
    //
    // `replication.md` §5.4 : un instantané rend les estampilles d'origine, **y
    // compris les nôtres** — c'est le seul chemin par lequel nos écritures nous
    // reviennent quand notre journal ne les porte plus. Elles comptent donc pour
    // `ecrit` (§8).
    //
    // Sans cela, une racine amorcée dirait n'avoir jamais rien écrit ; son pair,
    // qui compare son curseur à ce nombre, conclurait qu'il lui manque quelque
    // chose alors qu'il a tout — et l'exploitant chercherait une panne qui
    // n'existe pas.
    let (base, chemin) = entrepot("instantane-ecrit");
    assert_eq!(base.ecrit().expect("lisible"), 0);

    // Ce qui vient du pair ne compte pas pour nous, si haut soit-il.
    let leur = est(pair(), 90);
    appliquer(
        &base,
        leur,
        Operation::Compte {
            compte: un(Genre::Utilisateur, 90),
            enregistrement: compte(leur, None),
        },
    );
    assert_eq!(
        base.ecrit().expect("lisible"),
        0,
        "l'écriture d'un autre n'est pas la nôtre"
    );

    // Une estampille À NOUS, revenue par l'instantané : elle compte.
    let notre = est(locale(), 42);
    appliquer(
        &base,
        notre,
        Operation::Compte {
            compte: un(Genre::Utilisateur, 42),
            enregistrement: compte(notre, None),
        },
    );
    assert_eq!(
        base.ecrit().expect("lisible"),
        42,
        "nos écritures nous reviennent, et restent les nôtres"
    );

    // Une plus ancienne ne le fait pas reculer : c'est un `max`, et un
    // instantané ne promet pas l'ordre.
    let ancienne = est(locale(), 7);
    appliquer(
        &base,
        ancienne,
        Operation::Compte {
            compte: un(Genre::Utilisateur, 7),
            enregistrement: compte(ancienne, None),
        },
    );
    assert_eq!(base.ecrit().expect("lisible"), 42, "il ne recule jamais");

    drop(base);
    let _ = std::fs::remove_file(&chemin);
}

#[test]
fn les_domaines_convergent_vers_ce_que_les_regles_annoncent() {
    let (base, chemin) = entrepot("domaines-verifie");
    for (estampille, operation) in prelude() {
        appliquer(&base, estampille, operation);
    }
    for (estampille, operation) in conflits() {
        appliquer(&base, estampille, operation);
    }
    let c1 = un(Genre::Utilisateur, 1);
    let c2 = un(Genre::Utilisateur, 2);
    let c3 = un(Genre::Utilisateur, 3);
    // Les deux suppressions concurrentes : le premier domaine de c1, le plus
    // ancien, a survécu ; l'autre est supprimé, et m1 en est sortie.
    let vivants: Vec<Identifiant> = base
        .domaines_de_compte(c1)
        .expect("lisible")
        .into_iter()
        .map(|(quel, _)| quel)
        .collect();
    assert_eq!(vivants, vec![asl_registre::premier_domaine(c1)]);
    assert!(
        base.domaine(un(Genre::Domaine, 2))
            .expect("lisible")
            .is_none()
    );
    assert_eq!(
        base.domaine_de_machine(un(Genre::Machine, 1))
            .expect("lisible"),
        None
    );
    // Supprimé deux fois : la marque est la plus ancienne des deux, et c'est
    // sous elle que l'instantané le dit.
    let marques: Vec<Estampille> = base
        .instantane()
        .expect("l'instantané se lit")
        .iter()
        .filter_map(|octets| match Cadre::lire(octets) {
            Ok((
                Cadre::Operation {
                    estampille,
                    operation: Operation::DomaineSupprime { domaine },
                },
                _,
            )) if domaine == un(Genre::Domaine, 2) => Some(estampille),
            _ => None,
        })
        .collect();
    assert_eq!(marques, vec![est(autre(), 141)]);
    // L'alias posé des deux côtés : le plus récent, « Cave » — et la
    // recherche le trouve, sous sa casse et sous elle seule (décision 45).
    let p2 = asl_registre::premier_domaine(c2);
    assert_eq!(
        base.alias_de_domaine(p2)
            .expect("lisible")
            .map(|alias| alias.texte().to_owned()),
        Some("Cave".to_owned())
    );
    let cave = asl_registre::AliasDeDomaine::nouveau("Cave").expect("une clé");
    assert_eq!(base.domaines_par_alias(&cave).expect("lisible"), vec![p2]);
    let majuscules = asl_registre::AliasDeDomaine::nouveau("CAVE").expect("une clé");
    assert!(
        base.domaines_par_alias(&majuscules)
            .expect("lisible")
            .is_empty()
    );
    let maison = asl_registre::AliasDeDomaine::nouveau("Maison").expect("une clé");
    assert!(
        base.domaines_par_alias(&maison)
            .expect("lisible")
            .is_empty()
    );
    // m3 : l'alias le plus récent, « Récent ».
    assert_eq!(
        base.alias_de_machine(un(Genre::Machine, 3))
            .expect("lisible")
            .map(|alias| alias.texte().to_owned()),
        Some("Récent".to_owned())
    );
    // m3, rangée puis sortie : sortie.
    assert_eq!(
        base.domaine_de_machine(un(Genre::Machine, 3))
            .expect("lisible"),
        None
    );
    // c3 effacé : ses domaines sont partis, et m2 — une machine de c1 qui y
    // était rangée — en est sortie, sans être retirée à c1.
    assert!(base.domaines_de_compte(c3).expect("lisible").is_empty());
    assert!(
        base.domaine(un(Genre::Domaine, 9))
            .expect("lisible")
            .is_none()
    );
    assert!(
        base.machine(un(Genre::Machine, 2))
            .expect("lisible")
            .is_some()
    );
    assert_eq!(
        base.domaine_de_machine(un(Genre::Machine, 2))
            .expect("lisible"),
        None
    );
    let _ = std::fs::remove_file(&chemin);
}

#[test]
fn les_inscriptions_convergent_vers_ce_que_les_regles_annoncent() {
    use asl_store::EtatDInscription;

    let (base, chemin) = entrepot("inscriptions-verifie");
    for (estampille, operation) in prelude() {
        appliquer(&base, estampille, operation);
    }
    for (estampille, operation) in conflits() {
        appliquer(&base, estampille, operation);
    }
    let etat = |graine: u8| {
        base.membre_d_annuaire(un(Genre::Annuaire, graine))
            .expect("lisible")
            .map(|lu| lu.etat)
    };
    // n1 a gagné le code ; n9 n'est membre de rien. Refusé : le refus
    // l'emporte sur l'acceptation.
    assert_eq!(etat(1), Some(EtatDInscription::Refusee));
    assert_eq!(etat(9), None);
    // n2 accepté ; n3 son second, en attente ; n4, le rival plus récent, et
    // de toute façon retiré.
    assert_eq!(etat(2), Some(EtatDInscription::Acceptee));
    assert_eq!(etat(3), Some(EtatDInscription::EnAttente));
    assert_eq!(etat(4), Some(EtatDInscription::Retiree));
    let n3 = base
        .membre_d_annuaire(un(Genre::Annuaire, 3))
        .expect("lisible")
        .expect("n3");
    assert_eq!(n3.annuaire, un(Genre::Annuaire, 2));
    assert!(!n3.titulaire());
    // n5 : son propriétaire est effacé.
    assert_eq!(etat(5), Some(EtatDInscription::Retiree));
    // Le premier domaine de c2 : confié à n2, le plus récent.
    let p2 = asl_registre::premier_domaine(un(Genre::Utilisateur, 2));
    assert_eq!(
        base.hebergeur_de_domaine(p2).expect("lisible"),
        Some(un(Genre::Annuaire, 2))
    );
    // Le premier domaine de c1, confié à n2 — l'annuaire d'un autre compte :
    // posé, peut-être par une racine fautive, il ne s'héberge pas là.
    let p1 = asl_registre::premier_domaine(un(Genre::Utilisateur, 1));
    base.confier_domaine(p1, Some(un(Genre::Annuaire, 2)), false)
        .expect("posé");
    assert_eq!(base.hebergeur_de_domaine(p1).expect("lisible"), None);
    // Les en attente, pour les administrateurs : n3 seul.
    let attente: Vec<Identifiant> = base
        .inscriptions_en_attente()
        .expect("lisible")
        .into_iter()
        .map(|lu| lu.membre)
        .collect();
    assert_eq!(attente, vec![un(Genre::Annuaire, 3)]);
    // Les locateurs : les plus récents de n2 ; n3 a retiré les siens, et se
    // joint de nouveau à son adresse déclarée.
    let joindre = |graine: u8| -> Vec<String> {
        base.membre_d_annuaire(un(Genre::Annuaire, graine))
            .expect("lisible")
            .expect("un membre")
            .ou_joindre()
            .iter()
            .map(|adresse| adresse.texte().to_owned())
            .collect()
    };
    assert_eq!(joindre(2), ["[2001:db8::2]:6630", "198.51.100.2:6630"]);
    assert_eq!(joindre(3), ["maison.local:6630"]);
    assert_eq!(joindre(1), ["maison.local:6630"]);
    // Retiré deux fois : la marque est la plus ancienne des deux.
    let retraits: Vec<Estampille> = base
        .instantane()
        .expect("l'instantané se lit")
        .iter()
        .filter_map(|octets| match Cadre::lire(octets) {
            Ok((
                Cadre::Operation {
                    estampille,
                    operation: Operation::InscriptionRetiree { membre, .. },
                },
                _,
            )) if membre == un(Genre::Annuaire, 4) => Some(estampille),
            _ => None,
        })
        .collect();
    assert_eq!(retraits, vec![est(pair(), 204)]);
    let _ = std::fs::remove_file(&chemin);
}

#[test]
fn les_groupes_convergent_vers_ce_que_les_regles_annoncent() {
    let (base, chemin) = entrepot("groupes-verifie");
    for (estampille, operation) in prelude() {
        appliquer(&base, estampille, operation);
    }
    for (estampille, operation) in conflits() {
        appliquer(&base, estampille, operation);
    }
    let c1 = un(Genre::Utilisateur, 1);
    let c2 = un(Genre::Utilisateur, 2);
    let c4 = un(Genre::Utilisateur, 4);
    let e1 = un(Genre::Ensemble, 1);

    // L'étiquette la plus récente ; c2 toujours membre, par son second ajout.
    let (lu, membres) = base
        .groupe_et_membres(e1)
        .expect("lisible")
        .expect("vivant : son domaine a survécu aux suppressions concurrentes");
    assert_eq!(
        lu.etiquette.map(|e| e.octets().to_vec()),
        Some(b"Cave".to_vec())
    );
    assert_eq!(membres, vec![c2]);

    // L'ajout de c1 chez c2, retiré : c2 seul administre son domaine.
    let p2 = asl_registre::premier_domaine(c2);
    let (_, admins) = base
        .groupe_et_membres(asl_registre::groupe_d_administrateurs(p2))
        .expect("lisible")
        .expect("vivant");
    assert_eq!(admins, vec![c2]);
    assert!(!base.administre(c1, p2).expect("lisible"));

    // Le propriétaire est resté dans son groupe d'administrateurs.
    let p1 = asl_registre::premier_domaine(c1);
    assert!(base.administre(c1, p1).expect("lisible"));

    // Le groupe supprimé n'existe plus, n'a rien gardé, et sa marque est la
    // plus ancienne des deux.
    assert!(
        base.groupe(un(Genre::Ensemble, 2))
            .expect("lisible")
            .is_none()
    );
    let instantane = base.instantane().expect("l'instantané se lit");
    let lus: Vec<(Estampille, Operation)> = instantane
        .iter()
        .filter_map(|octets| match Cadre::lire(octets) {
            Ok((
                Cadre::Operation {
                    estampille,
                    operation,
                },
                _,
            )) => Some((estampille, operation)),
            _ => None,
        })
        .collect();
    let marques: Vec<Estampille> = lus
        .iter()
        .filter_map(|(estampille, operation)| match operation {
            Operation::GroupeSupprime { groupe } if *groupe == un(Genre::Ensemble, 2) => {
                Some(*estampille)
            }
            _ => None,
        })
        .collect();
    assert_eq!(marques, vec![est(autre(), 166)]);
    assert!(!lus.iter().any(|(_, operation)| matches!(
        operation,
        Operation::GroupeMembre { groupe, .. } if *groupe == un(Genre::Ensemble, 2)
    )));

    // c3 effacé : le groupe de son domaine, et l'adhésion de c1, partis — ni
    // l'un ni l'autre ne se dit dans l'instantané.
    assert!(
        base.groupe(un(Genre::Ensemble, 9))
            .expect("lisible")
            .is_none()
    );
    assert!(!lus.iter().any(|(_, operation)| match operation {
        Operation::Groupe { groupe, .. } | Operation::GroupeMembre { groupe, .. } =>
            *groupe == un(Genre::Ensemble, 9)
                || *groupe == asl_registre::groupe_d_administrateurs(un(Genre::Domaine, 9)),
        _ => false,
    }));

    // Les groupes déduits ne voyagent pas : l'instantané ne les porte pas.
    assert!(!lus.iter().any(|(_, operation)| matches!(
        operation,
        Operation::Groupe { enregistrement, .. }
            if enregistrement.sorte != asl_registre::SorteDeGroupe::Domaine
    )));

    // c4 administrateur des racines, et propriétaire du domaine racine.
    assert_eq!(
        base.administrateurs_des_racines().expect("lisible"),
        (vec![c4], Some(c4))
    );
    let _ = std::fs::remove_file(&chemin);
}

// ── Les droits (2026-09-27) ─────────────────────────────────────────────────

#[test]
fn les_droits_convergent_vers_ce_que_les_regles_annoncent() {
    let (base, chemin) = entrepot("droits-verifie");
    for (estampille, operation) in prelude() {
        appliquer(&base, estampille, operation);
    }
    for (estampille, operation) in conflits() {
        appliquer(&base, estampille, operation);
    }
    let c1 = un(Genre::Utilisateur, 1);
    let c2 = un(Genre::Utilisateur, 2);

    // Retiré des deux côtés : la plus petite estampille de retrait, et
    // l'octroi garde la sienne.
    let retire = base
        .droit(un(Genre::Autorisation, 21))
        .expect("lisible")
        .expect("il reste, marqué");
    assert_eq!(retire.retire, Some(est(autre(), 180)));
    assert_eq!(retire.estampille, est(pair(), 77));
    // Le groupe supprimé n'a rien gardé ; le groupe personnel d'un compte
    // effacé non plus ; ce qu'un compte effacé avait accordé non plus.
    for quel in [22, 23, 24] {
        assert!(
            base.droit(un(Genre::Autorisation, quel))
                .expect("lisible")
                .is_none(),
            "g{quel}"
        );
    }
    // Le droit sur le domaine de c1, au groupe « Famille » dont c2 est membre.
    let famille = base
        .droit(un(Genre::Autorisation, 20))
        .expect("lisible")
        .expect("vivant");
    assert!(famille.retire.is_none());
    assert!(
        base.droits_recus(c2)
            .expect("lisible")
            .iter()
            .any(|(quel, _)| *quel == un(Genre::Autorisation, 20))
    );
    assert_eq!(
        base.droits_recus_sur(c2, asl_registre::premier_domaine(c1))
            .expect("lisible"),
        asl_registre::Droits::D_UNE_AUTORISATION
    );
    let _ = std::fs::remove_file(&chemin);
}

/// Un compte, créé sous cette estampille par la racine du pair.
fn creer(base: &Entrepot, compte_: Identifiant, compteur: u64) {
    appliquer(
        base,
        est(pair(), compteur),
        Operation::Compte {
            compte: compte_,
            enregistrement: compte(est(pair(), compteur), None),
        },
    );
}

#[test]
fn un_droit_sur_un_domaine_descend_a_ses_machines_et_s_arrete_la() {
    // **`docs/modele.md` §2.13** : un droit sur un domaine vaut pour les
    // machines qui y sont rangées — tant qu'elles y valent rangées —, et
    // `voir` ne donne pas `localiser`.
    let (base, chemin) = entrepot("droits-domaine");
    let proprietaire = un(Genre::Utilisateur, 1);
    let ami = un(Genre::Utilisateur, 2);
    let tiers = un(Genre::Utilisateur, 3);
    for (rang, qui) in [proprietaire, ami, tiers].into_iter().enumerate() {
        creer(&base, qui, u64::try_from(rang).unwrap() + 1);
    }
    let maison = asl_registre::premier_domaine(proprietaire);
    let nas = un(Genre::Machine, 1);
    let hors = un(Genre::Machine, 2);
    for (compteur, quelle) in [(10, nas), (11, hors)] {
        appliquer(
            &base,
            est(pair(), compteur),
            Operation::Machine {
                machine: quelle,
                enregistrement: machine(est(pair(), compteur), proprietaire, "nas"),
            },
        );
    }
    base.rattacher_machine(nas, Some(maison)).expect("rangée");

    // `voir` au groupe personnel de l'ami, sur le domaine.
    base.accorder_droit(
        un(Genre::Autorisation, 1),
        proprietaire,
        asl_registre::groupe_personnel(ami),
        maison,
        asl_registre::Droits::VOIR,
        nom("maison"),
    )
    .expect("écrit");
    let voir = base.acces(ami, asl_store::Voulu::Voir).expect("lisible");
    assert_eq!(
        voir,
        vec![asl_store::Acces {
            proprietaire,
            portee: Portee::UneMachine(nas),
        }],
        "la machine rangée, et elle seule"
    );
    assert!(
        base.acces(ami, asl_store::Voulu::Localiser)
            .expect("lisible")
            .is_empty(),
        "voir n'est pas localiser"
    );
    assert!(
        base.acces(tiers, asl_store::Voulu::Voir)
            .expect("lisible")
            .is_empty()
    );

    // Sortie du domaine, la machine n'est plus couverte.
    base.rattacher_machine(nas, None).expect("sortie");
    assert!(
        base.acces(ami, asl_store::Voulu::Voir)
            .expect("lisible")
            .is_empty()
    );

    // Retiré, le droit ne donne plus rien, et reste — marqué.
    base.rattacher_machine(nas, Some(maison)).expect("rangée");
    let avant = base
        .retirer_droit(un(Genre::Autorisation, 1))
        .expect("lisible")
        .expect("il existait");
    assert!(avant.retire.is_none());
    assert!(
        base.acces(ami, asl_store::Voulu::Voir)
            .expect("lisible")
            .is_empty()
    );
    assert!(
        base.droit(un(Genre::Autorisation, 1))
            .expect("lisible")
            .expect("il reste")
            .retire
            .is_some()
    );
    // Retirer deux fois ne réécrit rien.
    let compteur = base.compteur().expect("lisible");
    base.retirer_droit(un(Genre::Autorisation, 1))
        .expect("lisible");
    assert_eq!(base.compteur().expect("lisible"), compteur);
    assert_eq!(
        base.retirer_droit(un(Genre::Autorisation, 9))
            .expect("lisible"),
        None
    );
    let _ = std::fs::remove_file(&chemin);
}

#[test]
fn administrer_et_rattacher_se_recoivent_par_un_droit() {
    let (base, chemin) = entrepot("droits-administrer");
    let proprietaire = un(Genre::Utilisateur, 1);
    let gerant = un(Genre::Utilisateur, 2);
    let voisin = un(Genre::Utilisateur, 3);
    for (rang, qui) in [proprietaire, gerant, voisin].into_iter().enumerate() {
        creer(&base, qui, u64::try_from(rang).unwrap() + 1);
    }
    let maison = asl_registre::premier_domaine(proprietaire);
    assert!(!base.administre(gerant, maison).expect("lisible"));
    assert!(
        base.droits_sur_domaine(gerant, maison)
            .expect("lisible")
            .est_vide()
    );

    // `administrer` : il administre, et voit le domaine dans les siens.
    base.accorder_droit(
        un(Genre::Autorisation, 1),
        proprietaire,
        asl_registre::groupe_personnel(gerant),
        maison,
        asl_registre::Droits::ADMINISTRER,
        nom("gérance"),
    )
    .expect("écrit");
    assert!(base.administre(gerant, maison).expect("lisible"));
    assert!(
        base.domaines_administres(gerant)
            .expect("lisible")
            .contains(&maison)
    );
    let droits = base.droits_sur_domaine(gerant, maison).expect("lisible");
    assert!(
        droits.contient(asl_registre::Droits::ADMINISTRER.union(asl_registre::Droits::RATTACHER))
    );
    assert!(droits.contient(asl_registre::Droits::VOIR));
    assert!(!droits.contient(asl_registre::Droits::LOCALISER));

    // `rattacher` seul : il range SES machines, sans administrer.
    base.accorder_droit(
        un(Genre::Autorisation, 2),
        proprietaire,
        asl_registre::groupe_personnel(voisin),
        maison,
        asl_registre::Droits::RATTACHER,
        nom("voisin"),
    )
    .expect("écrit");
    assert!(!base.administre(voisin, maison).expect("lisible"));
    assert!(base.peut_ranger(voisin, maison).expect("lisible"));
    let sienne = un(Genre::Machine, 7);
    appliquer(
        &base,
        est(pair(), 20),
        Operation::Machine {
            machine: sienne,
            enregistrement: machine(est(pair(), 20), voisin, "sienne"),
        },
    );
    base.rattacher_machine(sienne, Some(maison))
        .expect("rangée");
    assert_eq!(
        base.domaine_de_machine(sienne).expect("lisible"),
        Some(maison)
    );
    // Retiré, le rattachement ne vaut plus — à la lecture (décision 43).
    base.retirer_droit(un(Genre::Autorisation, 2))
        .expect("retiré");
    assert_eq!(base.domaine_de_machine(sienne).expect("lisible"), None);
    // Le propriétaire voit ce que son gérant voit, et accorde sur la machine
    // de son voisin tant qu'elle est rangée chez lui.
    assert!(
        !base
            .peut_accorder_sur_la_machine(proprietaire, sienne)
            .expect("lisible")
    );
    // Le domaine racine ne se reçoit pas.
    assert!(
        !base
            .peut_ranger(voisin, asl_registre::domaine_racine())
            .expect("lisible")
    );
    assert!(
        base.droits_sur_domaine(voisin, asl_registre::domaine_racine())
            .expect("lisible")
            .est_vide()
    );
    let _ = std::fs::remove_file(&chemin);
}

#[test]
fn un_droit_sur_une_machine_ne_vaut_que_tant_que_son_donneur_en_a_le_pouvoir() {
    // **Décision 44** : l'administrateur d'un domaine partage une machine qui y
    // est rangée ; sortie du domaine, son partage ne vaut plus, et revient si
    // elle y rentre. Ce que le propriétaire a partagé, lui, vaut toujours.
    let (base, chemin) = entrepot("droits-donneur");
    let proprietaire = un(Genre::Utilisateur, 1);
    let admin = un(Genre::Utilisateur, 2);
    let ami = un(Genre::Utilisateur, 3);
    for (rang, qui) in [proprietaire, admin, ami].into_iter().enumerate() {
        creer(&base, qui, u64::try_from(rang).unwrap() + 1);
    }
    let chez_admin = asl_registre::premier_domaine(admin);
    base.accorder_droit(
        un(Genre::Autorisation, 1),
        admin,
        asl_registre::groupe_personnel(proprietaire),
        chez_admin,
        asl_registre::Droits::RATTACHER,
        nom("rangement"),
    )
    .expect("écrit");
    let nas = un(Genre::Machine, 1);
    appliquer(
        &base,
        est(pair(), 10),
        Operation::Machine {
            machine: nas,
            enregistrement: machine(est(pair(), 10), proprietaire, "nas"),
        },
    );
    let depot = service_derive(nas, b"depot");
    appliquer(
        &base,
        est(pair(), 11),
        Operation::Service {
            service: depot,
            enregistrement: service(est(pair(), 11), nas, "depot"),
        },
    );
    base.rattacher_machine(nas, Some(chez_admin))
        .expect("rangée");
    assert!(
        base.peut_accorder_sur_la_machine(admin, nas)
            .expect("lisible")
    );
    assert_eq!(
        base.machine_de_l_element(depot).expect("lisible"),
        Some(nas)
    );
    base.accorder_droit(
        un(Genre::Autorisation, 2),
        admin,
        asl_registre::groupe_personnel(ami),
        depot,
        asl_registre::Droits::LOCALISER,
        nom("par l'admin"),
    )
    .expect("écrit");
    let attendu = vec![asl_store::Acces {
        proprietaire,
        portee: Portee::UnService(depot),
    }];
    assert_eq!(
        base.acces(ami, asl_store::Voulu::Localiser)
            .expect("lisible"),
        attendu
    );

    base.rattacher_machine(nas, None).expect("sortie");
    assert!(
        base.acces(ami, asl_store::Voulu::Localiser)
            .expect("lisible")
            .is_empty()
    );
    base.rattacher_machine(nas, Some(chez_admin))
        .expect("rentrée");
    assert_eq!(
        base.acces(ami, asl_store::Voulu::Localiser)
            .expect("lisible"),
        attendu
    );

    // Et le groupe qui le reçoit porte des droits : ajouter un compte le
    // réveillera.
    assert!(
        base.groupe_porte_des_droits(asl_registre::groupe_personnel(ami))
            .expect("lisible")
    );
    assert!(
        !base
            .groupe_porte_des_droits(asl_registre::groupe_personnel(admin))
            .expect("lisible")
    );
    let _ = std::fs::remove_file(&chemin);
}

#[test]
fn un_droit_n_entre_pas_sans_son_groupe_ni_son_element() {
    let (base, chemin) = entrepot("droits-refus");
    let c1 = un(Genre::Utilisateur, 1);
    creer(&base, c1, 1);
    let accorder = |quel: u8, groupe: Identifiant, element: Identifiant| {
        base.accorder_droit(
            un(Genre::Autorisation, quel),
            c1,
            groupe,
            element,
            asl_registre::Droits::VOIR,
            nom("x"),
        )
        .expect("lisible")
    };
    let personnel = asl_registre::groupe_personnel(c1);
    // Un groupe qui n'existe pas.
    assert_eq!(
        accorder(1, un(Genre::Ensemble, 9), asl_registre::premier_domaine(c1)),
        asl_store::EcritureDeDroit::Absent
    );
    // Des éléments qui n'existent pas, et le domaine racine.
    for (quel, element) in [
        (2, un(Genre::Machine, 9)),
        (3, un(Genre::Service, 9)),
        (4, un(Genre::Domaine, 9)),
        (5, asl_registre::domaine_racine()),
        (6, un(Genre::Utilisateur, 9)),
    ] {
        assert_eq!(
            accorder(quel, personnel, element),
            asl_store::EcritureDeDroit::Absent
        );
    }
    // Un compte existant : l'élément « compte » entre.
    assert_eq!(
        accorder(7, personnel, c1),
        asl_store::EcritureDeDroit::Faite
    );
    assert!(matches!(
        base.accorder_droit(
            un(Genre::Autorisation, 7),
            c1,
            personnel,
            c1,
            asl_registre::Droits::VOIR,
            nom("x"),
        ),
        Err(asl_store::Faute::Existe)
    ));
    let _ = std::fs::remove_file(&chemin);
}

#[test]
fn un_code_d_inscription_expire_ne_sert_qu_une_cle_et_un_annuaire_n_a_qu_un_second() {
    use asl_store::{DeclarationDAnnuaire, EtatDInscription, PresentationDeCode};

    let (base, chemin) = entrepot("inscriptions-codes");
    let alice = un(Genre::Utilisateur, 1);
    creer(&base, alice, 1);
    let adresse = asl_registre::Adresse::nouvelle("speedy.maison:6630").expect("une adresse");
    let (n1, n2, n3) = (
        un(Genre::Annuaire, 1),
        un(Genre::Annuaire, 2),
        un(Genre::Annuaire, 3),
    );

    // Un code présenté après son échéance ne sert plus ; avant, si.
    assert_eq!(
        base.declarer_annuaire(alice, None, adresse, [1; 32], 1_000)
            .expect("posée"),
        DeclarationDAnnuaire::Faite
    );
    assert_eq!(
        base.presenter_un_code([1; 32], n1, [0x11; 32], 1_001)
            .expect("lue"),
        PresentationDeCode::Expire
    );
    assert_eq!(
        base.presenter_un_code([9; 32], n1, [0x11; 32], 0)
            .expect("lue"),
        PresentationDeCode::Inconnu
    );
    assert!(matches!(
        base.presenter_un_code([1; 32], n1, [0x11; 32], 1_000),
        Ok(PresentationDeCode::Faite(lu)) if lu.etat == EtatDInscription::EnAttente
    ));
    // Une clé déjà membre ne devient pas celui d'un autre annuaire.
    base.declarer_annuaire(alice, None, adresse, [2; 32], 1_000)
        .expect("posée");
    assert_eq!(
        base.presenter_un_code([2; 32], n1, [0x11; 32], 0)
            .expect("lue"),
        PresentationDeCode::Deja
    );
    // Un second ne se déclare que pour un titulaire accepté.
    assert_eq!(
        base.declarer_annuaire(alice, Some(n1), adresse, [3; 32], 1_000)
            .expect("lue"),
        DeclarationDAnnuaire::Inconnu
    );
    base.decider_d_une_inscription(n1, true, alice)
        .expect("tranchée");
    // Un second déclaré ; un autre, tant que le premier vaut, de trop.
    assert_eq!(
        base.declarer_annuaire(alice, Some(n1), adresse, [3; 32], 1_000)
            .expect("posée"),
        DeclarationDAnnuaire::Faite
    );
    assert!(matches!(
        base.presenter_un_code([3; 32], n2, [0x22; 32], 0),
        Ok(PresentationDeCode::Faite(lu)) if lu.annuaire == n1 && !lu.titulaire()
    ));
    assert_eq!(
        base.declarer_annuaire(alice, Some(n1), adresse, [4; 32], 1_000)
            .expect("lue"),
        DeclarationDAnnuaire::Complet
    );
    // Un annuaire inconnu, ou un second pour second : rien.
    assert_eq!(
        base.declarer_annuaire(alice, Some(n3), adresse, [5; 32], 1_000)
            .expect("lue"),
        DeclarationDAnnuaire::Inconnu
    );
    let _ = std::fs::remove_file(&chemin);
}

#[test]
fn un_membre_publie_ses_locateurs_et_une_publication_identique_n_ecrit_rien() {
    let (base, chemin) = entrepot("inscriptions-locateurs");
    let alice = un(Genre::Utilisateur, 1);
    creer(&base, alice, 1);
    let adresse = |texte: &str| asl_registre::Adresse::nouvelle(texte).expect("une adresse");
    let declaree = adresse("speedy.maison:6630");
    let n1 = un(Genre::Annuaire, 1);
    let publies = [adresse("[2001:db8::1]:6630"), adresse("192.0.2.1:6630")];
    // L'estampille des locateurs de n1 dans l'instantané, s'il y en a.
    let publiee = || -> Option<Estampille> {
        base.instantane()
            .expect("l'instantané se lit")
            .iter()
            .find_map(|octets| match Cadre::lire(octets) {
                Ok((
                    Cadre::Operation {
                        estampille,
                        operation: Operation::InscriptionLocateurs { membre, .. },
                    },
                    _,
                )) if membre == n1 => Some(estampille),
                _ => None,
            })
    };
    let joindre = || {
        base.membre_d_annuaire(n1)
            .expect("lisible")
            .expect("un membre")
            .ou_joindre()
    };

    // Qui n'est pas membre ne publie rien.
    assert!(!base.publier_locateurs(n1, &publies).expect("lue"));
    base.declarer_annuaire(alice, None, declaree, [1; 32], u64::MAX)
        .expect("posée");
    base.presenter_un_code([1; 32], n1, [0x11; 32], 0)
        .expect("présenté");
    assert_eq!(joindre(), vec![declaree]);

    // Publiés : ils remplacent l'adresse déclarée.
    assert!(base.publier_locateurs(n1, &publies).expect("posés"));
    assert_eq!(joindre(), publies.to_vec());
    let premiere = publiee().expect("publiés");
    // La même publication, au démarrage suivant : rien ne s'écrit.
    assert!(base.publier_locateurs(n1, &publies).expect("lue"));
    assert_eq!(publiee(), Some(premiere));
    // **LE PRÉFIXE A CHANGÉ** (décision 64) : le même membre publie une autre
    // adresse, qui remplace la précédente sous une estampille plus récente.
    let renumerotes = [adresse("[2001:db8:1::1]:6630")];
    assert!(base.publier_locateurs(n1, &renumerotes).expect("remplacés"));
    assert_eq!(joindre(), renumerotes.to_vec());
    let renumerotee = publiee().expect("remplacés");
    assert!(renumerotee > premiere);
    assert!(base.publier_locateurs(n1, &publies).expect("reposés"));
    assert_eq!(joindre(), publies.to_vec());
    let premiere = publiee().expect("reposés");
    assert!(premiere > renumerotee);
    // Retirés : l'adresse déclarée sert de nouveau, et le retrait garde son
    // estampille.
    assert!(base.publier_locateurs(n1, &[]).expect("retirés"));
    assert_eq!(joindre(), vec![declaree]);
    let retrait = publiee().expect("le retrait voyage");
    assert!(retrait > premiere);
    // Un retrait répété n'écrit rien non plus.
    assert!(base.publier_locateurs(n1, &[]).expect("lue"));
    assert_eq!(publiee(), Some(retrait));

    // Retiré de l'inscription, il ne publie plus.
    base.retirer_un_membre(n1, alice).expect("retiré");
    assert!(!base.publier_locateurs(n1, &publies).expect("lue"));
    let _ = std::fs::remove_file(&chemin);
}

// ── Les machines reçues des racines (0.28.0) ────────────────────────────────

#[test]
fn les_machines_federees_se_remplacent_en_bloc_et_portent_les_services_d_une_paire() {
    let (base, fichier) = entrepot("machines-federees");
    let proprietaire = un(Genre::Utilisateur, 1);
    let (m1, m2) = (un(Genre::Machine, 1), un(Genre::Machine, 2));
    let federee = |quelle: Identifiant, texte: &str| asl_registre::MachineFederee {
        machine: quelle,
        enregistrement: machine(est(pair(), 3), proprietaire, texte),
    };

    // Rien n'est à personne ici, et le service d'une machine inconnue ne se
    // range pas.
    let service_de_m1 = |compteur| Cadre::Operation {
        estampille: est(pair(), compteur),
        operation: Operation::Service {
            service: un(Genre::Service, 7),
            enregistrement: service(est(pair(), compteur), m1, "depot"),
        },
    };
    let _ = base.appliquer(pair(), &service_de_m1(10), false);
    assert!(
        base.service(service_derive(m1, b"depot"))
            .expect("une lecture")
            .is_none()
    );

    // Reçues : elles se lisent comme des machines.
    let rangement = base
        .ranger_les_machines_federees(&[federee(m1, "grenier"), federee(m2, "cave")])
        .expect("rangées");
    assert!(rangement.sorties.is_empty());
    // **CHEZ UNE RACINE, RIEN N'ATTENDAIT** : cet entrepôt ne s'est pas dit
    // annuaire local, et le service d'une machine inconnue y est ignoré —
    // sa machine est partie (décision 69).
    assert_eq!(rangement.rejoues, 0);
    assert_eq!(base.services_en_attente().expect("lisible"), 0);
    assert_eq!(
        base.machine(m1).expect("une lecture").map(|lue| lue.nom),
        Some(nom("grenier"))
    );
    assert_eq!(base.machines_federees().expect("les reçues").len(), 2);

    // L'autre membre de la paire rapporte un service de m1 : il se range.
    let _ = base.appliquer(pair(), &service_de_m1(11), false);
    assert!(
        base.service(service_derive(m1, b"depot"))
            .expect("une lecture")
            .is_some()
    );

    // Le remplacement en bloc : m2 sort, et c'est dit ; m1 est mis à jour.
    let rangement = base
        .ranger_les_machines_federees(&[federee(m1, "grenier-2")])
        .expect("rangées");
    assert_eq!(rangement.sorties, vec![m2]);
    assert!(base.machine(m2).expect("une lecture").is_none());
    assert_eq!(
        base.machine(m1).expect("une lecture").map(|lue| lue.nom),
        Some(nom("grenier-2"))
    );

    // **ELLES NE PARTENT PAS DANS L'INSTANTANÉ** : chaque membre tire les
    // siennes des racines.
    assert!(
        base.instantane()
            .expect("un instantané")
            .iter()
            .filter_map(|octets| Cadre::lire(octets).ok())
            .all(|(cadre, _)| !matches!(
                cadre,
                Cadre::Operation {
                    operation: Operation::Machine { .. },
                    ..
                }
            ))
    );
    let _ = std::fs::remove_file(&fichier);
}

/// Applique ce cadre du flux, et rend ce qu'il a donné.
fn appliquer_du_flux(base: &Entrepot, estampille: Estampille, operation: Operation) -> Applique {
    base.appliquer(
        pair(),
        &Cadre::Operation {
            estampille,
            operation,
        },
        false,
    )
    .expect("l'application ne refuse pas la base")
}

#[test]
fn un_service_du_pair_recu_avant_sa_machine_attend_puis_se_range() {
    // **DÉCISION 69, LE DÉFAUT (a)** : un membre tire le journal de son pair
    // AVANT d'avoir reçu ses machines des racines. Jusqu'à la 0.35.3,
    // l'opération était ignorée ET le curseur avançait : perdue pour
    // toujours. Elle attend désormais sa machine, et se range quand elle
    // arrive — le curseur, lui, avance tout de suite, et rien ne se fige
    // derrière elle.
    let (base, fichier) = entrepot("service-avant-machine");
    base.se_savoir_annuaire_local();
    assert!(base.est_annuaire_local());
    let proprietaire = un(Genre::Utilisateur, 1);
    let (m1, m2) = (un(Genre::Machine, 1), un(Genre::Machine, 2));
    let federee = |quelle: Identifiant| asl_registre::MachineFederee {
        machine: quelle,
        enregistrement: machine(est(pair(), 3), proprietaire, "grenier"),
    };
    let (s_ancien, s_recent, s_autre) = (
        un(Genre::Service, 7),
        un(Genre::Service, 8),
        un(Genre::Service, 9),
    );
    let operation =
        |quel: Identifiant, compteur: u64, sur: Identifiant, texte: &str| Operation::Service {
            service: quel,
            enregistrement: service(est(pair(), compteur), sur, texte),
        };

    // Le pair a déclaré `depot` deux fois (s-8 puis s-7, plus ancien — les
    // estampilles ne suivent pas l'ordre du journal quand un instantané a
    // amorcé), et `cave` sur une machine qui ne viendra jamais.
    for (compteur, quel, estampille, sur, texte) in [
        (10, s_recent, 12, m1, "depot"),
        (11, s_ancien, 11, m1, "depot"),
        (13, s_autre, 13, m2, "cave"),
    ] {
        let fait = base
            .appliquer(
                pair(),
                &Cadre::Operation {
                    estampille: est(pair(), compteur),
                    operation: operation(quel, estampille, sur, texte),
                },
                false,
            )
            .expect("appliquée");
        assert!(matches!(fait, Applique::Faite { .. }), "{fait:?}");
    }
    // **LE CURSEUR A AVANCÉ** : l'opération n'est plus dans le flux, elle est
    // gardée — et une relivraison ne la redouble pas.
    assert_eq!(base.curseur(pair()).expect("lisible"), 13);
    assert_eq!(
        appliquer_du_flux(&base, est(pair(), 13), operation(s_autre, 13, m2, "cave")),
        Applique::Refusee(MotifDeRefus::Recule)
    );
    assert!(base.service(s_ancien).expect("lisible").is_none());
    assert!(base.service(s_recent).expect("lisible").is_none());
    // Une par `(machine, nom)` : la plus ancienne.
    assert_eq!(base.services_en_attente().expect("lisible"), 2);

    // La machine arrive des racines : ce qui l'attendait se range, par la
    // règle ordinaire — le plus ancien.
    let rangement = base
        .ranger_les_machines_federees(&[federee(m1)])
        .expect("rangées");
    assert_eq!(rangement.rejoues, 1);
    assert!(rangement.effets.remplaces.is_empty());
    // Sous le DÉRIVÉ (0.37.0) — ni l'un ni l'autre aléa du fil —, avec
    // l'estampille du plus ancien.
    let derive = service_derive(m1, b"depot");
    assert_eq!(
        base.service_par_nom(m1, "depot").expect("lisible"),
        Some(derive)
    );
    assert_eq!(
        base.service(derive)
            .expect("lisible")
            .expect("rangé")
            .estampille,
        est(pair(), 11)
    );
    assert!(base.service(s_ancien).expect("lisible").is_none());
    assert!(base.service(s_recent).expect("lisible").is_none());
    // Celle dont la machine ne vient pas attend encore, sans rien retenir.
    assert_eq!(base.services_en_attente().expect("lisible"), 1);
    // Un second rangement ne rejoue rien de plus.
    assert_eq!(
        base.ranger_les_machines_federees(&[federee(m1)])
            .expect("rangées")
            .rejoues,
        0
    );
    // Et le flux continue derrière elle.
    assert!(matches!(
        appliquer_du_flux(
            &base,
            est(pair(), 14),
            operation(un(Genre::Service, 10), 14, m1, "imap")
        ),
        Applique::Faite { curseur: 14, .. }
    ));
    let _ = std::fs::remove_file(&fichier);
}

#[test]
fn un_service_venu_d_un_pair_d_avant_la_derivation_se_range_sous_le_derive() {
    // **DÉCISION 72** : le `s-…` du fil n'est qu'indicatif. Un pair encore en
    // 0.36.0 porte un aléa ; il se range sous le dérivé — le nôtre —, rien ne
    // se remplace, aucune session n'a à bouger, et l'effet NOMME l'écart pour
    // le journal. Des deux estampilles, la plus petite reste.
    let (base, fichier) = entrepot("service-reidentifie");
    base.se_savoir_annuaire_local();
    let proprietaire = un(Genre::Utilisateur, 1);
    let m1 = un(Genre::Machine, 1);
    let federee = asl_registre::MachineFederee {
        machine: m1,
        enregistrement: machine(est(pair(), 3), proprietaire, "grenier"),
    };
    base.ranger_les_machines_federees(&[federee])
        .expect("rangées");
    // Ce membre a déclaré `depot` lui-même : sa propre estampille.
    let local = base
        .declarer_service(Provenance::Ici, m1, nom("depot"))
        .expect("déclaré");
    assert_eq!(local, service_derive(m1, b"depot"));
    let tenue = base
        .service(local)
        .expect("lisible")
        .expect("déclaré")
        .estampille;
    // Le pair l'avait déclaré avant — une estampille plus petite —, sous un
    // aléa : il tourne encore en 0.36.0.
    let alea = un(Genre::Service, 2);
    let plus_ancienne = Estampille {
        compteur: tenue.compteur,
        racine: Identifiant::depuis_entropie(Genre::Annuaire, [0x00; 16]),
    };
    assert!(plus_ancienne < tenue);
    let fait = base
        .appliquer(
            plus_ancienne.racine,
            &Cadre::Operation {
                estampille: plus_ancienne,
                operation: Operation::Service {
                    service: alea,
                    enregistrement: service(plus_ancienne, m1, "depot"),
                },
            },
            false,
        )
        .expect("appliquée");
    let Applique::Faite { effets, .. } = fait else {
        panic!("appliquée : {fait:?}");
    };
    assert!(effets.remplaces.is_empty(), "rien ne se remplace");
    assert_eq!(effets.reidentifies, vec![(alea, local)]);
    assert_eq!(
        base.service_par_nom(m1, "depot").expect("lisible"),
        Some(local)
    );
    assert_eq!(base.service(alea).expect("lisible"), None);
    assert_eq!(
        base.service(local)
            .expect("lisible")
            .expect("là")
            .estampille,
        plus_ancienne,
        "la plus petite estampille reste"
    );

    // **PAR LE REJEU AUSSI** : m2 était là, `depot` s'y est déclaré ici ; elle
    // sort de nos domaines, le pair rapporte son `depot` — gardé SOUS LE
    // DÉRIVÉ —, et quand elle revient, le rejeu ne remplace rien.
    let m2 = un(Genre::Machine, 2);
    let federee_2 = asl_registre::MachineFederee {
        machine: m2,
        enregistrement: machine(est(pair(), 3), proprietaire, "cave"),
    };
    base.ranger_les_machines_federees(&[federee, federee_2])
        .expect("rangées");
    let local_2 = base
        .declarer_service(Provenance::Ici, m2, nom("depot"))
        .expect("déclaré");
    let rangement = base
        .ranger_les_machines_federees(&[federee])
        .expect("rangées");
    assert_eq!(rangement.sorties, vec![m2]);
    let ancien = un(Genre::Service, 4);
    let fait = base
        .appliquer(
            pair(),
            &Cadre::Operation {
                estampille: est(pair(), 1),
                operation: Operation::Service {
                    service: ancien,
                    enregistrement: service(plus_ancienne, m2, "depot"),
                },
            },
            true,
        )
        .expect("appliquée");
    let Applique::Faite { effets, .. } = fait else {
        panic!("appliquée : {fait:?}");
    };
    assert_eq!(effets.reidentifies, vec![(ancien, local_2)]);
    assert_eq!(base.services_en_attente().expect("lisible"), 1);
    let rangement = base
        .ranger_les_machines_federees(&[federee, federee_2])
        .expect("rangées");
    assert_eq!(rangement.rejoues, 1);
    assert!(rangement.effets.remplaces.is_empty());
    assert!(
        rangement.effets.reidentifies.is_empty(),
        "gardé sous le dérivé, il n'a plus rien à dire"
    );
    assert_eq!(
        base.service_par_nom(m2, "depot").expect("lisible"),
        Some(local_2)
    );
    assert_eq!(
        base.service(local_2)
            .expect("lisible")
            .expect("là")
            .estampille,
        plus_ancienne
    );
    let _ = std::fs::remove_file(&fichier);
}

#[test]
fn l_alias_du_domaine_racine_passe_d_une_racine_a_l_autre() {
    // **VU LE 27/09** : « R » posé sur nitrogen, jamais vu sur argon. Le
    // domaine racine n'a pas de rangée (décision 43), et l'application
    // ignorait tout alias d'un domaine qu'elle ne trouvait pas.
    let (base, chemin) = entrepot("alias-domaine-racine");
    let racine = asl_registre::domaine_racine();
    assert!(
        base.domaine(racine).expect("lisible").is_none(),
        "calculé, sans rangée"
    );
    appliquer(
        &base,
        est(pair(), 7),
        Operation::DomaineAlias {
            domaine: racine,
            enregistrement: alias_de_domaine(est(pair(), 7), "R"),
        },
    );
    assert_eq!(
        base.alias_de_domaine(racine)
            .expect("lisible")
            .map(|quoi| quoi.texte().to_owned()),
        Some("R".to_owned()),
        "l'autre racine a rangé l'alias du domaine racine"
    );
    let cherche = asl_registre::AliasDeDomaine::nouveau("R").expect("un alias");
    assert_eq!(
        base.domaines_par_alias(&cherche).expect("lisible"),
        vec![racine]
    );
    // Un domaine inconnu, lui, reste ignoré : il ne revient pas par son alias.
    let inconnu = un(Genre::Domaine, 0x5E);
    appliquer(
        &base,
        est(pair(), 8),
        Operation::DomaineAlias {
            domaine: inconnu,
            enregistrement: alias_de_domaine(est(pair(), 8), "Fantome"),
        },
    );
    assert!(base.alias_de_domaine(inconnu).expect("lisible").is_none());
    let _ = std::fs::remove_file(&chemin);
}

// ── Des machines dans le domaine racine (décision 88, 0.39.0) ──────────────

/// Déclare cette machine de ce compte, reçue du pair.
fn une_machine(base: &Entrepot, quelle: Identifiant, qui: Identifiant, compteur: u64) {
    appliquer(
        base,
        est(pair(), compteur),
        Operation::Machine {
            machine: quelle,
            enregistrement: machine(est(pair(), compteur), qui, "machine"),
        },
    );
}

#[test]
fn les_administrateurs_du_domaine_racine_y_rangent_leurs_machines() {
    // **Décision 88** : le domaine racine se comporte comme un domaine que ses
    // administrateurs possèdent — ils y tiennent les quatre droits et y
    // rangent LEURS machines ; il n'est pas un ancêtre, et ils ne gagnent
    // rien sur ce qui n'y est pas rangé.
    let (base, chemin) = entrepot("machines-dans-r");
    let racine = asl_registre::domaine_racine();
    let thierry = un(Genre::Utilisateur, 1);
    let bob = un(Genre::Utilisateur, 2);
    let carole = un(Genre::Utilisateur, 3);
    for (rang, qui) in [thierry, bob, carole].into_iter().enumerate() {
        creer(&base, qui, u64::try_from(rang).unwrap() + 1);
    }
    for qui in [thierry, bob] {
        assert_eq!(
            base.nommer_administrateur_des_racines(qui).expect("nommé"),
            asl_store::EcritureDeGroupe::Faite
        );
    }
    let nitrogen = un(Genre::Machine, 1);
    let argon = un(Genre::Machine, 2);
    let console = un(Genre::Machine, 3);
    let portable = un(Genre::Machine, 4);
    for (compteur, quelle, qui) in [
        (10, nitrogen, thierry),
        (11, argon, thierry),
        (12, console, bob),
        (13, portable, carole),
    ] {
        une_machine(&base, quelle, qui, compteur);
    }

    // ── Qui y range ─────────────────────────────────────────────────────────
    assert!(base.peut_ranger(thierry, racine).expect("lisible"));
    assert!(base.peut_ranger(bob, racine).expect("lisible"));
    assert!(!base.peut_ranger(carole, racine).expect("lisible"));
    assert_eq!(
        base.droits_sur_domaine(thierry, racine).expect("lisible"),
        asl_registre::Droits::TOUS,
        "les quatre, comme sur un domaine qu'on possède"
    );
    assert!(
        base.droits_sur_domaine(carole, racine)
            .expect("lisible")
            .est_vide()
    );
    for quelle in [nitrogen, argon] {
        assert!(
            base.rattacher_machine(quelle, Some(racine))
                .expect("rangée")
        );
    }
    assert!(
        base.rattacher_machine(console, Some(racine))
            .expect("rangée")
    );
    assert_eq!(
        base.domaine_de_machine(nitrogen).expect("lisible"),
        Some(racine)
    );
    assert!(
        base.domaine(racine).expect("lisible").is_none(),
        "toujours calculé, sans rangée"
    );
    let mut dans_r = base.machines_du_domaine(racine).expect("lisible");
    dans_r.sort();
    let mut attendues = vec![nitrogen, argon, console];
    attendues.sort();
    assert_eq!(dans_r, attendues);

    // ── Ce qu'un administrateur a sur la machine d'un autre, rangée dans R ──
    // Il la voit, il peut la partager (décision 40) ; et, depuis la 0.40.0
    // (décision 103), il la LOCALISE : il tient `localiser` sur R, et qui
    // tient `localiser` sur un domaine localise tout ce qui y est rangé.
    let console_de_bob = vec![asl_store::Acces {
        proprietaire: bob,
        portee: Portee::UneMachine(console),
    }];
    assert_eq!(
        base.acces(thierry, asl_store::Voulu::Voir)
            .expect("lisible"),
        console_de_bob
    );
    assert_eq!(
        base.acces(thierry, asl_store::Voulu::Localiser)
            .expect("lisible"),
        console_de_bob
    );
    assert!(
        base.peut_accorder_sur_la_machine(thierry, console)
            .expect("lisible")
    );
    assert!(
        base.acces(carole, asl_store::Voulu::Voir)
            .expect("lisible")
            .is_empty(),
        "qui n'administre pas les racines ne voit rien de R"
    );

    // ── Le domaine racine n'est pas un ancêtre ──────────────────────────────
    let chez_carole = asl_registre::premier_domaine(carole);
    let chez_bob = asl_registre::premier_domaine(bob);
    base.rattacher_machine(portable, Some(chez_carole))
        .expect("rangée");
    assert!(
        base.droits_sur_domaine(thierry, chez_carole)
            .expect("lisible")
            .est_vide()
    );
    assert!(!base.peut_ranger(thierry, chez_carole).expect("lisible"));
    assert!(!base.administre(thierry, chez_carole).expect("lisible"));
    assert!(
        !base
            .peut_accorder_sur_la_machine(thierry, portable)
            .expect("lisible")
    );
    // Sortie de R vers un domaine de son propriétaire, la machine de bob
    // n'est plus rien pour thierry.
    base.rattacher_machine(console, Some(chez_bob))
        .expect("rangée");
    assert_eq!(
        base.domaine_de_machine(console).expect("lisible"),
        Some(chez_bob)
    );
    assert!(
        base.acces(thierry, asl_store::Voulu::Voir)
            .expect("lisible")
            .is_empty()
    );
    assert!(
        !base
            .peut_accorder_sur_la_machine(thierry, console)
            .expect("lisible")
    );

    // ── Retirer, changer de domaine ─────────────────────────────────────────
    base.rattacher_machine(argon, None).expect("sortie");
    assert_eq!(base.domaine_de_machine(argon).expect("lisible"), None);
    let chez_thierry = asl_registre::premier_domaine(thierry);
    base.rattacher_machine(nitrogen, Some(chez_thierry))
        .expect("déplacée");
    assert_eq!(
        base.domaine_de_machine(nitrogen).expect("lisible"),
        Some(chez_thierry)
    );
    base.rattacher_machine(nitrogen, Some(racine))
        .expect("revenue");

    // ── Retiré des administrateurs, ses machines se lisent détachées ───────
    base.rattacher_machine(console, Some(racine))
        .expect("revenue");
    assert_eq!(
        base.retirer_administrateur_des_racines(bob)
            .expect("retiré"),
        asl_store::EcritureDeGroupe::Faite
    );
    assert_eq!(base.domaine_de_machine(console).expect("lisible"), None);
    assert_eq!(
        base.machines_du_domaine(racine).expect("lisible"),
        vec![nitrogen]
    );
    assert!(!base.peut_ranger(bob, racine).expect("lisible"));

    // **L'hébergement ne s'y applique pas** : même écrit, le domaine racine
    // se lit aux racines.
    base.confier_domaine(racine, Some(un(Genre::Annuaire, 0x51)), false)
        .expect("écrit");
    assert_eq!(base.hebergeur_de_domaine(racine).expect("lisible"), None);
    let _ = std::fs::remove_file(&chemin);
}

#[test]
fn un_rattachement_au_domaine_racine_passe_d_une_racine_a_l_autre() {
    // **Décision 88, la réplication** : un rattachement vers le domaine racine
    // est une opération `machine-domaine` ordinaire. L'autre racine la range
    // (le domaine visé n'est pas regardé, §5.2) et la lit — par son journal
    // comme par un instantané.
    let racine = asl_registre::domaine_racine();
    let thierry = un(Genre::Utilisateur, 1);
    let nitrogen = un(Genre::Machine, 1);
    let preparer = |base: &Entrepot| {
        creer(base, thierry, 1);
        une_machine(base, nitrogen, thierry, 2);
        appliquer(
            base,
            est(pair(), 3),
            Operation::GroupeMembre {
                groupe: asl_registre::groupe_d_administrateurs(racine),
                compte: thierry,
            },
        );
    };
    let (ici, chemin) = entrepot("machines-dans-r-replication");
    preparer(&ici);
    let apres = ici.derniere_operation();
    assert!(
        ici.rattacher_machine(nitrogen, Some(racine))
            .expect("rangée")
    );
    let cadres = match ici.operations_apres(apres).expect("le journal") {
        asl_store::Rattrapage::Operations(cadres) => cadres,
        asl_store::Rattrapage::HorsJournal { .. } => panic!("rien d'expiré"),
    };
    assert_eq!(cadres.len(), 1, "une opération, et une seule");
    let (cadre, _) = Cadre::lire(&cadres[0]).expect("un cadre");
    assert!(
        matches!(
            cadre,
            Cadre::Operation {
                operation: Operation::MachineDomaine {
                    enregistrement: asl_registre::Rattachement {
                        domaine: Some(vise),
                        ..
                    },
                    ..
                },
                ..
            } if vise == racine
        ),
        "{cadre:?}"
    );

    // L'autre racine l'applique, et la lit.
    let la_bas = Entrepot::en_memoire(autre()).expect("en mémoire");
    preparer(&la_bas);
    let fait = la_bas.appliquer(locale(), &cadre, false).expect("appliqué");
    assert!(matches!(fait, Applique::Faite { .. }), "{fait:?}");
    assert_eq!(
        la_bas.domaine_de_machine(nitrogen).expect("lisible"),
        Some(racine)
    );
    assert_eq!(
        la_bas.machines_du_domaine(racine).expect("lisible"),
        vec![nitrogen]
    );

    // Et un instantané le porte : une racine qu'on amorce le reçoit aussi.
    let amorcee = Entrepot::en_memoire(autre()).expect("en mémoire");
    let suite: Vec<Cadre> = ici
        .instantane()
        .expect("l'instantané")
        .iter()
        .map(|brut| Cadre::lire(brut).expect("un cadre").0)
        .collect();
    amorcee
        .appliquer_la_suite(locale(), &suite, true)
        .expect("appliqué");
    assert_eq!(
        amorcee.domaine_de_machine(nitrogen).expect("lisible"),
        Some(racine)
    );
    let _ = std::fs::remove_file(&chemin);
}

#[test]
fn qui_tient_localiser_sur_un_domaine_localise_les_machines_des_autres_qui_y_sont_rangees() {
    // **Décision 103 (0.40.0)** : le propriétaire d'un domaine tient les
    // quatre droits sur lui ; il localise donc TOUTES les machines qui y sont
    // rangées, celles d'un autre compte comprises — qui les y a rangées a
    // accepté les droits du domaine sur elles. Un droit `localiser` écrit
    // fait de même ; `voir` seul ne localise pas.
    let (base, chemin) = entrepot("localiser-domaine");
    let proprietaire = un(Genre::Utilisateur, 1);
    let invite = un(Genre::Utilisateur, 2);
    let ami = un(Genre::Utilisateur, 3);
    for (rang, qui) in [proprietaire, invite, ami].into_iter().enumerate() {
        creer(&base, qui, u64::try_from(rang).unwrap() + 1);
    }
    let maison = asl_registre::premier_domaine(proprietaire);
    let console = un(Genre::Machine, 7);
    appliquer(
        &base,
        est(pair(), 10),
        Operation::Machine {
            machine: console,
            enregistrement: machine(est(pair(), 10), invite, "console"),
        },
    );
    // L'invité reçoit `rattacher`, et range SA machine chez le propriétaire.
    base.accorder_droit(
        un(Genre::Autorisation, 1),
        proprietaire,
        asl_registre::groupe_personnel(invite),
        maison,
        asl_registre::Droits::RATTACHER,
        nom("ranger"),
    )
    .expect("écrit");
    assert!(base.peut_ranger(invite, maison).expect("lisible"));
    base.rattacher_machine(console, Some(maison))
        .expect("rangée");
    let la_console = vec![asl_store::Acces {
        proprietaire: invite,
        portee: Portee::UneMachine(console),
    }];
    for voulu in [asl_store::Voulu::Voir, asl_store::Voulu::Localiser] {
        assert_eq!(
            base.acces(proprietaire, voulu).expect("lisible"),
            la_console,
            "le propriétaire du domaine, sans droit écrit"
        );
    }
    // Un droit `voir` écrit : il voit, il ne localise pas ; `localiser`, si.
    base.accorder_droit(
        un(Genre::Autorisation, 2),
        proprietaire,
        asl_registre::groupe_personnel(ami),
        maison,
        asl_registre::Droits::VOIR,
        nom("voir"),
    )
    .expect("écrit");
    assert_eq!(
        base.acces(ami, asl_store::Voulu::Voir).expect("lisible"),
        la_console
    );
    assert!(
        base.acces(ami, asl_store::Voulu::Localiser)
            .expect("lisible")
            .is_empty()
    );
    base.accorder_droit(
        un(Genre::Autorisation, 3),
        proprietaire,
        asl_registre::groupe_personnel(ami),
        maison,
        asl_registre::Droits::LOCALISER,
        nom("localiser"),
    )
    .expect("écrit");
    assert_eq!(
        base.acces(ami, asl_store::Voulu::Localiser)
            .expect("lisible"),
        la_console
    );
    // Sortie du domaine par son propriétaire, elle n'est plus à personne.
    base.rattacher_machine(console, None).expect("sortie");
    assert!(
        base.acces(proprietaire, asl_store::Voulu::Localiser)
            .expect("lisible")
            .is_empty()
    );
    let _ = std::fs::remove_file(&chemin);
}
