//! Le routage, chemin par chemin.
//!
//! **Deux propriétés valent plus que les autres**, et elles ont leurs sections :
//! le routage ne juge pas le verbe, et aucun pourcent-encodage n'entre.

use asl_api::{
    ALIAS_MAX, ALIAS_MIN, Alias, CIBLE_MAX, Erreur, Exigence, Methode, Ressource, resoudre,
    separer_requete,
};
use asl_id::{Genre, Identifiant};

/// Un identifiant du genre voulu, écrit.
fn ident(genre: Genre) -> String {
    Identifiant::depuis_entropie(genre, [0x33; 16])
        .texte()
        .as_str()
        .to_owned()
}

fn resoudre_get(cible: &str) -> Result<Ressource<'_>, Erreur> {
    resoudre(Methode::Get, cible.as_bytes()).map(|resolu| resolu.ressource)
}

// ── La table des chemins ────────────────────────────────────────────────────

#[test]
fn chaque_chemin_designe_sa_ressource() {
    let u = ident(Genre::Utilisateur);
    let a = ident(Genre::Appareil);
    let m = ident(Genre::Machine);
    let g = ident(Genre::Autorisation);
    let n = ident(Genre::Annuaire);

    let cas: [(String, Ressource<'_>); 8] = [
        ("/v1/comptes".to_owned(), Ressource::Comptes),
        ("/v1/compte".to_owned(), Ressource::Compte),
        ("/v1/attestation".to_owned(), Ressource::Attestation),
        ("/v1/appareils".to_owned(), Ressource::Appareils),
        ("/v1/machines".to_owned(), Ressource::Machines),
        ("/v1/autorisations".to_owned(), Ressource::Autorisations),
        ("/v1/alias".to_owned(), Ressource::Alias),
        ("/v1/expositions".to_owned(), Ressource::Expositions),
    ];
    for (cible, attendu) in cas {
        assert_eq!(resoudre_get(&cible).unwrap(), attendu, "{cible}");
    }

    // Les chemins qui portent un identifiant, et le GENRE que chacun exige.
    assert!(matches!(
        resoudre_get(&format!("/v1/utilisateurs/{u}")).unwrap(),
        Ressource::Utilisateur { .. }
    ));
    assert!(matches!(
        resoudre_get(&format!("/v1/utilisateurs/{u}/machines")).unwrap(),
        Ressource::MachinesUtilisateur { .. }
    ));
    assert_eq!(resoudre_get("/v1/moi").unwrap(), Ressource::Moi);
    assert_eq!(
        resoudre_get("/v1/moi/appareils").unwrap(),
        Ressource::AppareilsDuProprietaire
    );
    assert!(matches!(
        resoudre_get(&format!("/v1/appareils/{a}")).unwrap(),
        Ressource::Appareil { .. }
    ));
    assert!(matches!(
        resoudre_get(&format!("/v1/appareils/{a}/poussee")).unwrap(),
        Ressource::PousseeAppareil { .. }
    ));
    assert!(matches!(
        resoudre_get(&format!("/v1/appareils/{a}/description")).unwrap(),
        Ressource::DescriptionAppareil { .. }
    ));
    assert!(matches!(
        resoudre_get(&format!("/v1/machines/{m}")).unwrap(),
        Ressource::Machine { .. }
    ));
    assert!(matches!(
        resoudre_get(&format!("/v1/machines/{m}/enrolement")).unwrap(),
        Ressource::EnrolementMachine { .. }
    ));
    assert!(matches!(
        resoudre_get(&format!("/v1/machines/{m}/cle")).unwrap(),
        Ressource::CleMachine { .. }
    ));
    assert!(matches!(
        resoudre_get(&format!("/v1/machines/{m}/services")).unwrap(),
        Ressource::ServicesMachine { .. }
    ));
    assert!(matches!(
        resoudre_get(&format!("/v1/autorisations/{g}")).unwrap(),
        Ressource::Autorisation { .. }
    ));
    assert!(matches!(
        resoudre_get(&format!("/v1/expositions/{n}")).unwrap(),
        Ressource::Exposition { .. }
    ));
    assert!(matches!(
        resoudre_get(&format!("/v1/ou/{m}/depot")).unwrap(),
        Ressource::Ou { .. }
    ));
    assert!(matches!(
        resoudre_get("/v1/ou?service=depot").unwrap(),
        Ressource::OuParNom { .. }
    ));
    assert!(matches!(
        resoudre_get("/v1/alias/thierry").unwrap(),
        Ressource::AliasResolu { .. }
    ));
}

#[test]
fn chaque_segment_exige_le_bon_genre() {
    // Un identifiant de machine là où l'on attend un appareil est REFUSÉ, et non
    // traité comme un appareil inconnu : les deux fautes n'appellent pas la même
    // correction chez qui les lit.
    let m = ident(Genre::Machine);
    for (cible, attendu) in [
        (format!("/v1/utilisateurs/{m}"), Genre::Utilisateur),
        (format!("/v1/appareils/{m}"), Genre::Appareil),
        (format!("/v1/autorisations/{m}"), Genre::Autorisation),
        (format!("/v1/expositions/{m}"), Genre::Annuaire),
    ] {
        assert_eq!(
            resoudre_get(&cible),
            Err(Erreur::IdentifiantInvalide { attendu }),
            "{cible}"
        );
    }

    let u = ident(Genre::Utilisateur);
    assert_eq!(
        resoudre_get(&format!("/v1/machines/{u}/cle")),
        Err(Erreur::IdentifiantInvalide {
            attendu: Genre::Machine
        })
    );
    assert_eq!(
        resoudre_get(&format!("/v1/ou/{u}/depot")),
        Err(Erreur::IdentifiantInvalide {
            attendu: Genre::Machine
        })
    );
}

#[test]
fn un_chemin_inconnu_est_refuse() {
    for cible in [
        "/v1",
        "/v2/comptes",
        "/v1/inconnu",
        "/v1/machines/x/y/z",
        "/v1/a/b/c/d/e/f",
    ] {
        assert_eq!(
            resoudre_get(cible),
            Err(Erreur::RessourceInconnue),
            "{cible}"
        );
    }
}

// ── Le routage ne juge pas le verbe ─────────────────────────────────────────

#[test]
fn le_routage_resout_meme_un_verbe_non_servi() {
    // **PROPRIÉTÉ DE SÉCURITÉ.** Rendre « méthode non permise » depuis ici le
    // rendrait AVANT toute vérification d'autorisation, ce qui distinguerait une
    // ressource qui existe d'un chemin qui n'existe pas.
    let resolu = resoudre(Methode::Delete, b"/v1/comptes").expect("le chemin se résout");
    assert_eq!(resolu.ressource, Ressource::Comptes);
    assert_eq!(resolu.methode, Methode::Delete);
    assert!(!resolu.sert, "`Comptes` ne sert pas DELETE");

    let resolu = resoudre(Methode::Post, b"/v1/comptes").unwrap();
    assert!(resolu.sert);
}

#[test]
fn chaque_ressource_sert_ce_qu_elle_annonce_et_rien_d_autre() {
    let m = ident(Genre::Machine);
    let cibles = [
        "/v1/comptes".to_owned(),
        "/v1/compte".to_owned(),
        "/v1/appareils".to_owned(),
        "/v1/machines".to_owned(),
        "/v1/autorisations".to_owned(),
        "/v1/alias".to_owned(),
        "/v1/expositions".to_owned(),
        format!("/v1/machines/{m}"),
        format!("/v1/machines/{m}/cle"),
        format!("/v1/machines/{m}/services"),
        format!("/v1/machines/{m}/enrolement"),
        "/v1/alias/thierry".to_owned(),
        "/v1/ou?service=depot".to_owned(),
    ];
    let verbes = [
        Methode::Get,
        Methode::Post,
        Methode::Put,
        Methode::Patch,
        Methode::Delete,
    ];

    for cible in cibles {
        for methode in verbes {
            let resolu = resoudre(methode, cible.as_bytes()).unwrap_or_else(|e| {
                panic!("{cible} avec {methode:?} : {e:?}");
            });
            assert_eq!(
                resolu.sert,
                resolu.ressource.verbes().contains(&methode),
                "{cible} / {methode:?}"
            );
            assert_eq!(resolu.exigence, resolu.ressource.exigence());
        }
    }
}

#[test]
fn les_verbes_qui_modifient_sont_ceux_qu_on_croit() {
    assert!(!Methode::Get.modifie());
    for methode in [Methode::Post, Methode::Put, Methode::Patch, Methode::Delete] {
        assert!(methode.modifie(), "{methode:?}");
    }
}

// ── Les exigences ───────────────────────────────────────────────────────────

#[test]
fn trois_ressources_seulement_n_exigent_rien() {
    let u = ident(Genre::Utilisateur);
    for cible in [
        "/v1/comptes".to_owned(),
        "/v1/alias/thierry".to_owned(),
        // **`/v1/vu` NE PARLE QUE DE LA CONNEXION QUI DEMANDE**, et ne rend rien
        // qu'un serveur STUN public ne rendrait. Exiger une clé aurait exclu le
        // cas le plus utile : la machine qu'on installe, qui veut savoir si elle
        // atteint l'annuaire avant même d'avoir un code d'enrôlement.
        "/v1/vu".to_owned(),
        // **`/v1/version` NON PLUS** : ceux qui ont besoin de la lire n'ont pas
        // encore de clé, et un numéro de version de logiciel libre est public.
        "/v1/version".to_owned(),
        // **`/v1/racines` NON PLUS** (0.30.0, décision 56) : la liste que
        // chaque logiciel embarque, portée par une connexion vérifiée par clé.
        "/v1/racines".to_owned(),
        format!("/v1/utilisateurs/{u}"),
        // **`/v1/attestation` EST UNE PREUVE**, comme `/v1/defi` : la
        // signature d'un appareil qui rejoint, avec sa chaîne. Exiger un
        // appareil authentifié serait exiger ce qu'elle produit.
        "/v1/attestation".to_owned(),
    ] {
        assert_eq!(
            resoudre_get(&cible).unwrap().exigence(),
            Exigence::Aucune,
            "{cible}"
        );
    }

    let m = ident(Genre::Machine);
    // La résolution exige une machine porteuse de `lecture`.
    for cible in [
        format!("/v1/ou/{m}/depot"),
        "/v1/ou?service=depot".to_owned(),
    ] {
        assert_eq!(
            resoudre_get(&cible).unwrap().exigence(),
            Exigence::MachineLecture,
            "{cible}"
        );
    }

    // Tout le reste exige un appareil enrôlé — `/v1/compte` compris : un
    // compte se ferme de la même main qu'il s'ouvre, et une machine ne décide
    // pas du compte.
    for cible in [
        "/v1/appareils".to_owned(),
        "/v1/compte".to_owned(),
        "/v1/machines".to_owned(),
        "/v1/autorisations".to_owned(),
        "/v1/alias".to_owned(),
        "/v1/expositions".to_owned(),
    ] {
        assert_eq!(
            resoudre_get(&cible).unwrap().exigence(),
            Exigence::Appareil,
            "{cible}"
        );
    }
}

// ── Aucun pourcent-encodage ─────────────────────────────────────────────────

#[test]
fn tout_pourcent_encodage_est_refuse() {
    // `%75` à la place d'un `u` serait une deuxième écriture de la même cible ;
    // `%2e%2e` serait une traversée. Les deux se ferment d'un coup.
    for cible in [
        "/v1/%63omptes",
        "/v1/comptes%2f",
        "/v1/%2e%2e/comptes",
        "/v1/alias/thier%72y",
        "/%",
    ] {
        assert!(
            matches!(resoudre_get(cible), Err(Erreur::EncodageRefuse { .. })),
            "{cible}"
        );
    }
}

#[test]
fn la_traversee_de_chemin_est_structurellement_impossible() {
    // Il n'y a aucune règle anti-traversée dans ce code : c'est l'alphabet des
    // noms et des identifiants qui la rend inutile. `.` et `..` ne sont ni l'un
    // ni l'autre.
    let m = ident(Genre::Machine);
    for cible in [
        "/v1/../etc/passwd".to_owned(),
        "/v1/machines/../comptes".to_owned(),
        format!("/v1/ou/{m}/.."),
        format!("/v1/ou/{m}/."),
        "/v1/alias/..".to_owned(),
    ] {
        assert!(resoudre_get(&cible).is_err(), "{cible}");
    }
}

#[test]
fn les_octets_hors_ascii_graphique_sont_refuses() {
    for cible in [
        "/v1/comptes\u{0}",
        "/v1/com ptes",
        "/v1/comptés",
        "/v1/\u{7f}",
    ] {
        assert!(
            matches!(
                resoudre_get(cible),
                Err(Erreur::CibleNonAscii { .. } | Erreur::RessourceInconnue)
            ),
            "{cible:?}"
        );
    }
}

// ── La forme de la cible ────────────────────────────────────────────────────

#[test]
fn une_cible_sans_racine_est_refusee() {
    for cible in ["v1/comptes", "", "?service=depot"] {
        assert_eq!(
            resoudre_get(cible),
            Err(Erreur::CibleSansRacine),
            "{cible:?}"
        );
    }
}

#[test]
fn un_segment_vide_est_refuse() {
    // `//` et un `/` final de trop désignent la même ressource dans certaines
    // piles et pas dans d'autres. Ici, ni l'un ni l'autre.
    // `/` seul en fait partie : c'est un chemin dont l'unique segment est vide,
    // et le dire ainsi est plus précis que « ressource inconnue ».
    for (cible, rang) in [
        ("/v1//comptes", 1_usize),
        ("/v1/comptes/", 2),
        ("//", 0),
        ("/", 0),
    ] {
        assert_eq!(
            resoudre_get(cible),
            Err(Erreur::SegmentVide { rang }),
            "{cible}"
        );
    }
}

#[test]
fn une_cible_trop_longue_est_refusee_avant_toute_lecture() {
    let longue = format!("/{}", "a".repeat(CIBLE_MAX));
    assert_eq!(
        resoudre_get(&longue),
        Err(Erreur::CibleTropLongue {
            obtenue: CIBLE_MAX + 1
        })
    );
}

// ── La chaîne de requête ────────────────────────────────────────────────────

#[test]
fn la_requete_se_separe_du_chemin() {
    assert_eq!(separer_requete(b"/v1/ou"), (&b"/v1/ou"[..], &b""[..]));
    assert_eq!(
        separer_requete(b"/v1/ou?service=depot"),
        (&b"/v1/ou"[..], &b"service=depot"[..])
    );
    assert_eq!(separer_requete(b"?x"), (&b""[..], &b"x"[..]));
    // Un second `?` appartient à la requête, pas au chemin.
    assert_eq!(separer_requete(b"/a?b?c"), (&b"/a"[..], &b"b?c"[..]));
}

#[test]
fn seul_le_parametre_service_est_admis() {
    // Ignorer un paramètre inconnu laisserait un client croire qu'il a demandé
    // quelque chose que personne n'a lu.
    for requete in ["", "x=1", "service", "services=depot", "service=depot&x=1"] {
        assert!(
            matches!(
                resoudre_get(&format!("/v1/ou?{requete}")),
                Err(Erreur::RequeteInvalide | Erreur::NomInvalide)
            ),
            "{requete:?}"
        );
    }
    assert!(resoudre_get("/v1/ou?service=depot-de-messages").is_ok());
}

#[test]
fn un_nom_de_service_invalide_est_refuse_dans_les_deux_formes() {
    let m = ident(Genre::Machine);
    assert_eq!(
        resoudre_get(&format!("/v1/ou/{m}/Depot")),
        Err(Erreur::NomInvalide)
    );
    assert_eq!(
        resoudre_get("/v1/ou?service=Depot"),
        Err(Erreur::NomInvalide)
    );
}

// ── L'alias ─────────────────────────────────────────────────────────────────

#[test]
fn un_alias_ordinaire_passe() {
    for texte in [
        "abc",
        "thierry",
        "air.desktop",
        "a_b-c",
        &"a".repeat(ALIAS_MAX),
    ] {
        let alias = Alias::analyser(texte).unwrap_or_else(|e| panic!("{texte} : {e:?}"));
        assert_eq!(alias.as_str(), texte);
    }
}

#[test]
fn un_alias_ne_peut_pas_ressembler_a_un_identifiant() {
    // **La règle qui compte** : dans l'application, un utilisateur tape SOIT un
    // identifiant SOIT un alias, dans le MÊME champ. Si les deux formes
    // pouvaient se confondre, l'application devrait deviner — et se tromperait
    // un jour sur un alias que quelqu'un aurait choisi exprès.
    for texte in ["u-abc", "m-thierry", "x-y", "a-bc"] {
        assert_eq!(
            Alias::analyser(texte),
            Err(Erreur::AliasRessembleAUnIdentifiant),
            "{texte}"
        );
    }
    // Un tiret ailleurs qu'en deuxième position ne gêne pas.
    assert!(Alias::analyser("ab-cd").is_ok());
}

#[test]
fn les_bornes_et_l_alphabet_de_l_alias() {
    for texte in ["", "ab", &"a".repeat(ALIAS_MAX + 1)] {
        assert_eq!(
            Alias::analyser(texte),
            Err(Erreur::AliasLongueur {
                obtenue: texte.len()
            }),
            "{texte:?}"
        );
    }
    assert_eq!(ALIAS_MIN, 3);

    // Décision 46 (0.26.0) : l'alias de compte est sensible à la casse, et
    // la forme du chemin admet les majuscules ASCII.
    assert_eq!(
        Alias::analyser("Thierry").map(|a| a.as_str()),
        Ok("Thierry")
    );
    assert_eq!(
        Alias::analyser("thérèse"),
        Err(Erreur::AliasSymboleInvalide { position: 2 })
    );
    assert_eq!(
        Alias::analyser("thi erry"),
        Err(Erreur::AliasSymboleInvalide { position: 3 })
    );

    for texte in ["-abc", "abc-", ".abc", "abc."] {
        assert_eq!(
            Alias::analyser(texte),
            Err(Erreur::AliasBordInvalide),
            "{texte}"
        );
    }
}

#[test]
fn un_alias_invalide_dans_un_chemin_remonte_tel_quel() {
    assert_eq!(
        resoudre_get("/v1/alias/ab"),
        Err(Erreur::AliasLongueur { obtenue: 2 })
    );
    assert_eq!(
        resoudre_get("/v1/alias/u-abc"),
        Err(Erreur::AliasRessembleAUnIdentifiant)
    );
}

#[test]
fn chaque_route_qui_porte_un_identifiant_verifie_son_genre() {
    // Une route par ligne : ce qui n'est pas éprouvé est du code qu'on croit
    // éprouvé.
    let mauvais = ident(Genre::Utilisateur);
    let m = ident(Genre::Machine);

    let cas: [(String, Genre); 10] = [
        (format!("/v1/utilisateurs/{m}/machines"), Genre::Utilisateur),
        (format!("/v1/appareils/{mauvais}/poussee"), Genre::Appareil),
        (
            format!("/v1/appareils/{mauvais}/description"),
            Genre::Appareil,
        ),
        (format!("/v1/machines/{mauvais}"), Genre::Machine),
        (format!("/v1/machines/{mauvais}/enrolement"), Genre::Machine),
        (format!("/v1/machines/{mauvais}/cle"), Genre::Machine),
        (format!("/v1/machines/{mauvais}/services"), Genre::Machine),
        (format!("/v1/autorisations/{mauvais}"), Genre::Autorisation),
        (format!("/v1/expositions/{mauvais}"), Genre::Annuaire),
        (format!("/v1/ou/{mauvais}/depot"), Genre::Machine),
    ];
    for (cible, attendu) in cas {
        assert_eq!(
            resoudre_get(&cible),
            Err(Erreur::IdentifiantInvalide { attendu }),
            "{cible}"
        );
    }

    // Et un identifiant simplement mal formé est refusé de la même façon : le
    // genre attendu est ce qu'on dit, pas ce qui a été lu.
    assert_eq!(
        resoudre_get("/v1/machines/pas-un-identifiant/cle"),
        Err(Erreur::IdentifiantInvalide {
            attendu: Genre::Machine
        })
    );
    // La route à deux identifiants valides passe, elle.
    assert!(resoudre_get(&format!("/v1/ou/{m}/depot")).is_ok());
}

#[test]
fn une_requete_qui_n_est_pas_de_l_utf8_est_refusee() {
    // La chaîne de requête n'est PAS soumise au contrôle ASCII du chemin : elle
    // arrive telle quelle, et c'est ici qu'elle est refusée.
    let mut cible = b"/v1/ou?service=".to_vec();
    cible.push(0xFF);
    assert_eq!(
        resoudre(Methode::Get, &cible).map(|_| ()),
        Err(Erreur::RequeteInvalide)
    );
}

// ── Le défi ─────────────────────────────────────────────────────────────────

#[test]
fn le_defi_se_route_et_sert_les_deux_verbes() {
    // `GET` tire un défi, `POST` rapporte la signature. Rien d'autre.
    for (methode, sert) in [
        (Methode::Get, true),
        (Methode::Post, true),
        (Methode::Put, false),
        (Methode::Patch, false),
        (Methode::Delete, false),
    ] {
        let resolu = resoudre(methode, b"/v1/defi").expect("la cible se route");
        assert_eq!(resolu.ressource, Ressource::Defi);
        assert_eq!(resolu.sert, sert, "{methode:?}");
    }
}

#[test]
fn le_defi_n_exige_aucune_preuve_et_c_est_le_point() {
    // **C'EST ELLE QUI PRODUIT LA PREUVE.** Si elle en exigeait une, aucune
    // connexion ne pourrait jamais s'authentifier.
    let resolu = resoudre(Methode::Get, b"/v1/defi").expect("la cible se route");
    assert_eq!(resolu.exigence, Exigence::Aucune);
}

// ── L'annonce ───────────────────────────────────────────────────────────────

#[test]
fn l_annonce_n_a_qu_un_verbe() {
    // **PAS DE `DELETE`** : fermer la connexion suffit, et un verbe de retrait
    // ferait deux façons de dire la même chose. Pas de `PUT` non plus : la
    // connexion EST le bail.
    for (methode, sert) in [
        (Methode::Post, true),
        (Methode::Get, false),
        (Methode::Put, false),
        (Methode::Patch, false),
        (Methode::Delete, false),
    ] {
        let resolu = resoudre(methode, b"/v1/annonce").expect("la cible se route");
        assert_eq!(resolu.ressource, Ressource::Annonce);
        assert_eq!(resolu.sert, sert, "{methode:?}");
    }
}

#[test]
fn l_annonce_exige_la_capacite_d_annoncer_et_non_celle_de_lire() {
    // **LES DEUX CAPACITÉS NE SE CONFONDENT PAS** : un daemon qui annonce n'a
    // aucune raison de pouvoir interroger l'annuaire, et réciproquement.
    let annonce = resoudre(Methode::Post, b"/v1/annonce").expect("la cible se route");
    assert_eq!(annonce.exigence, Exigence::MachineAnnonce);

    let lecture = resoudre(Methode::Get, b"/v1/ou?service=imap").expect("la cible se route");
    assert_eq!(lecture.exigence, Exigence::MachineLecture);
}

#[test]
fn l_annonce_en_repli_se_route_comme_l_annonce() {
    // **DÉCISION 113** : `?fallback=roots`, et seulement lui ; toute autre
    // requête est ignorée, comme hier.
    for (methode, sert) in [(Methode::Post, true), (Methode::Get, false)] {
        let resolu = resoudre(methode, b"/v1/annonce?fallback=roots").expect("elle se route");
        assert_eq!(resolu.ressource, Ressource::AnnonceEnRepli);
        assert_eq!(resolu.sert, sert, "{methode:?}");
        assert_eq!(resolu.exigence, Exigence::MachineAnnonce);
    }
    let autre = resoudre(Methode::Post, b"/v1/annonce?fallback=ailleurs").expect("elle se route");
    assert_eq!(autre.ressource, Ressource::Annonce);
}

// ── La route qui manquait ───────────────────────────────────────────────────

#[test]
fn l_enrolement_d_une_machine_se_route_et_n_exige_rien() {
    // **ELLE EST PARLÉE PAR LA MACHINE**, à qui l'annuaire ne connaît encore
    // rien : c'est le code d'enrôlement qui fait justificatif, et lui seul.
    let resolu = resoudre(Methode::Post, b"/v1/enrolement").expect("elle se route");
    assert_eq!(resolu.ressource, Ressource::Enrolement);
    assert!(resolu.sert);
    assert_eq!(resolu.exigence, Exigence::Aucune);
}

#[test]
fn l_enrolement_ne_sert_que_le_post() {
    for methode in [Methode::Get, Methode::Put, Methode::Patch, Methode::Delete] {
        let resolu = resoudre(methode, b"/v1/enrolement").expect("elle se route");
        assert!(!resolu.sert, "{methode:?}");
    }
}

#[test]
fn l_enrolement_d_une_machine_ne_se_confond_pas_avec_l_emission_d_un_code() {
    // Les deux verbes sont aux deux bouts du même geste, et n'ont ni le même
    // public ni la même exigence : celui-ci nomme la machine et exige un
    // appareil, celui-là ne nomme personne et n'exige rien.
    let machine = Identifiant::depuis_entropie(Genre::Machine, [3; 16]);
    let cible = format!("/v1/machines/{}/enrolement", machine.texte());
    let resolu = resoudre(Methode::Post, cible.as_bytes()).expect("elle se route");
    assert_eq!(resolu.ressource, Ressource::EnrolementMachine { machine });
    assert_eq!(resolu.exigence, Exigence::Appareil);
}

// ── Les deux verbes des listes ──────────────────────────────────────────────

#[test]
fn machines_et_appareils_servent_lecture_et_creation() {
    // **`GET` LISTE, `POST` CRÉE.** Les écrans « Machines » et « Compte »
    // (`protocole.md` §2.2) n'avaient aucun verbe pour se remplir tant que ces
    // ressources ne servaient que la création.
    for cible in [&b"/v1/machines"[..], &b"/v1/appareils"[..]] {
        for (methode, sert) in [
            (Methode::Get, true),
            (Methode::Post, true),
            (Methode::Put, false),
            (Methode::Patch, false),
            (Methode::Delete, false),
        ] {
            let resolu = resoudre(methode, cible).expect("la cible se route");
            assert_eq!(
                resolu.sert,
                sert,
                "{} {methode:?}",
                core::str::from_utf8(cible).unwrap()
            );
        }
    }
}

#[test]
fn lister_ses_machines_ou_appareils_exige_un_appareil() {
    // La lecture n'ouvre pas plus que la création : c'est le compte de l'appareil
    // qui demande, et lui seul. Nommer un autre compte n'y donne pas droit.
    for cible in [&b"/v1/machines"[..], &b"/v1/appareils"[..]] {
        let resolu = resoudre(Methode::Get, cible).expect("la cible se route");
        assert_eq!(resolu.exigence, Exigence::Appareil);
    }
}

// ── Les deux verbes « pour soi seulement » ──────────────────────────────────

#[test]
fn la_poussee_et_la_description_ne_servent_que_put_et_exigent_un_appareil() {
    // Les deux ont la même forme : un appareil dépose quelque chose SUR
    // LUI-MÊME. Le jeton vient de son système ; la description est ce qu'il
    // dit de lui. Aucun des deux ne se lit ici — `GET /v1/appareils` les rend.
    let a = ident(Genre::Appareil);
    for cible in [
        format!("/v1/appareils/{a}/poussee"),
        format!("/v1/appareils/{a}/description"),
    ] {
        for (methode, sert) in [
            (Methode::Get, false),
            (Methode::Post, false),
            (Methode::Put, true),
            (Methode::Patch, false),
            (Methode::Delete, false),
        ] {
            let resolu = resoudre(methode, cible.as_bytes()).expect("la cible se route");
            assert_eq!(resolu.sert, sert, "{cible} {methode:?}");
            assert_eq!(resolu.exigence, Exigence::Appareil, "{cible}");
        }
    }
}

// ── La version ──────────────────────────────────────────────────────────────

#[test]
fn la_version_se_lit_et_ne_se_lit_que_par_get() {
    let resolu = resoudre(Methode::Get, b"/v1/version").expect("elle se route");
    assert_eq!(resolu.ressource, Ressource::Version);
    assert!(resolu.sert);
    assert_eq!(resolu.exigence, Exigence::Aucune);
    for methode in [Methode::Post, Methode::Put, Methode::Patch, Methode::Delete] {
        assert!(
            !resoudre(methode, b"/v1/version").unwrap().sert,
            "{methode:?}"
        );
    }
}

// ── Ce qu'une autorisation donne à voir, et qui je suis ─────────────────────

#[test]
fn les_machines_d_un_utilisateur_se_lisent_sur_les_deux_voies() {
    // **UN APPAREIL DU COMPTE, OU UNE MACHINE PORTANT `lecture`** : la liste se
    // calcule depuis les arêtes du demandeur, et les deux voies en ont.
    let u = ident(Genre::Utilisateur);
    let cible = format!("/v1/utilisateurs/{u}/machines");
    let resolu = resoudre(Methode::Get, cible.as_bytes()).expect("elle se route");
    assert_eq!(resolu.exigence, Exigence::AppareilOuMachineLecture);
    assert!(resolu.sert);
    for methode in [Methode::Post, Methode::Put, Methode::Patch, Methode::Delete] {
        assert!(
            !resoudre(methode, cible.as_bytes()).unwrap().sert,
            "{methode:?}"
        );
    }
    // Et le booléen d'existence, lui, n'exige toujours rien.
    assert_eq!(
        resoudre_get(&format!("/v1/utilisateurs/{u}"))
            .unwrap()
            .exigence(),
        Exigence::Aucune
    );
}

#[test]
fn moi_exige_une_machine_quelle_que_soit_sa_capacite() {
    let resolu = resoudre(Methode::Get, b"/v1/moi").expect("elle se route");
    assert_eq!(resolu.ressource, Ressource::Moi);
    assert_eq!(resolu.exigence, Exigence::Machine);
    assert!(resolu.sert);
    for methode in [Methode::Post, Methode::Put, Methode::Patch, Methode::Delete] {
        assert!(!resoudre(methode, b"/v1/moi").unwrap().sert, "{methode:?}");
    }
}

#[test]
fn les_appareils_du_proprietaire_exigent_une_machine_et_ne_se_lisent_que_par_get() {
    // **`protocole.md` §3** : une machine voit les appareils du compte qui la
    // possède — la même liste que `GET /v1/appareils` —, et RIEN à faire
    // dessus : enrôler, révoquer, décrire restent sur la voie appareil. D'où
    // `GET` seul, et l'exigence de `/v1/moi` — une machine, quelle que soit sa
    // capacité, jamais un compte désigné.
    let resolu = resoudre(Methode::Get, b"/v1/moi/appareils").expect("elle se route");
    assert_eq!(resolu.ressource, Ressource::AppareilsDuProprietaire);
    assert_eq!(resolu.exigence, Exigence::Machine);
    assert!(resolu.sert);
    for methode in [Methode::Post, Methode::Put, Methode::Patch, Methode::Delete] {
        assert!(
            !resoudre(methode, b"/v1/moi/appareils").unwrap().sert,
            "{methode:?}"
        );
    }
    // Un segment de plus n'est pas une ressource : `/v1/moi/appareils/{a}`
    // désignerait UN appareil, et la voie machine n'en désigne aucun.
    assert_eq!(
        resoudre(
            Methode::Get,
            b"/v1/moi/appareils/a-0000000000000000000000000000"
        )
        .unwrap_err(),
        Erreur::RessourceInconnue
    );
}

// ── La voie entre racines (`docs/replication.md`, `protocole.md` §3 bis) ────

#[test]
fn les_trois_verbes_de_la_voie_se_routent_et_exigent_une_racine() {
    // **UNE EXIGENCE QUE SEULE UNE CLÉ D'IDENTITÉ DE RACINE SATISFAIT** (C10) :
    // la voie transporte tout, sans que le lecteur choisisse.
    assert_eq!(
        resoudre_get("/v1/pair/preuve").unwrap(),
        Ressource::PairPreuve
    );
    assert_eq!(
        resoudre_get("/v1/pair/operations?apres=4812").unwrap(),
        Ressource::PairOperations { apres: 4_812 }
    );
    assert_eq!(
        resoudre_get("/v1/pair/instantane").unwrap(),
        Ressource::PairInstantane
    );
    for cible in [
        "/v1/pair/preuve",
        "/v1/pair/operations?apres=0",
        "/v1/pair/instantane",
    ] {
        assert_eq!(
            resoudre_get(cible).unwrap().exigence(),
            Exigence::Racine,
            "{cible}"
        );
    }

    // La preuve se POSTE — c'est le tireur qui pose un défi — ; les deux
    // lectures se lisent, et rien d'autre.
    let preuve = resoudre(Methode::Post, b"/v1/pair/preuve").unwrap();
    assert!(preuve.sert);
    assert!(!resoudre(Methode::Get, b"/v1/pair/preuve").unwrap().sert);
    assert!(
        !resoudre(Methode::Post, b"/v1/pair/operations?apres=0")
            .unwrap()
            .sert
    );
    assert!(
        !resoudre(Methode::Post, b"/v1/pair/instantane")
            .unwrap()
            .sert
    );
    assert_eq!(Ressource::PairPreuve.verbes(), &[Methode::Post]);
    assert_eq!(
        Ressource::PairOperations { apres: 0 }.verbes(),
        &[Methode::Get]
    );
    assert_eq!(Ressource::PairInstantane.verbes(), &[Methode::Get]);
}

#[test]
fn le_curseur_des_operations_n_a_qu_une_ecriture() {
    // **UNE SEULE ÉCRITURE PAR NOMBRE**, comme une seule écriture par cible :
    // ce module refuse plutôt que de normaliser.
    for (requete, attendu) in [
        ("apres=0", 0_u64),
        ("apres=7", 7),
        ("apres=18446744073709551615", u64::MAX),
    ] {
        assert_eq!(
            resoudre_get(&format!("/v1/pair/operations?{requete}")).unwrap(),
            Ressource::PairOperations { apres: attendu },
            "{requete}"
        );
    }
    for requete in [
        "",
        "apres=",
        "apres=007",
        "apres=-1",
        "apres=+1",
        "apres=1x",
        "apres=18446744073709551616",
        "apres=100000000000000000000",
        "apres=1&apres=2",
        "service=depot",
        "apres=1&service=depot",
    ] {
        assert_eq!(
            resoudre_get(&format!("/v1/pair/operations?{requete}")),
            Err(Erreur::RequeteInvalide),
            "{requete}"
        );
    }
    // Et la chaîne de requête ne fait rien aux deux autres : elle est hors
    // du chemin, et ces ressources ne la lisent pas.
    assert_eq!(
        resoudre_get("/v1/pair/instantane?apres=1").unwrap(),
        Ressource::PairInstantane
    );
    assert_eq!(
        resoudre_get("/v1/pair/preuve?x=y").unwrap(),
        Ressource::PairPreuve
    );
    // Un quatrième segment, ou un autre mot, n'est rien.
    for cible in ["/v1/pair", "/v1/pair/autre", "/v1/pair/preuve/x"] {
        assert_eq!(
            resoudre_get(cible),
            Err(Erreur::RessourceInconnue),
            "{cible}"
        );
    }
}

#[test]
fn l_etat_de_la_replication_exige_une_machine_et_ne_se_lit_que_par_get() {
    // **`replication.md` §8, décision 20** : sur la voie machine, et non sans
    // exigence — dire à un inconnu que la voie est coupée, c'est lui dire
    // quand une unicité se gagne sur une racine isolée. Une machine quelle que
    // soit sa capacité, comme `/v1/moi`.
    let resolu = resoudre(Methode::Get, b"/v1/replication").expect("elle se route");
    assert_eq!(resolu.ressource, Ressource::Replication);
    assert_eq!(resolu.exigence, Exigence::Machine);
    assert!(resolu.sert);
    for methode in [Methode::Post, Methode::Put, Methode::Patch, Methode::Delete] {
        assert!(
            !resoudre(methode, b"/v1/replication").unwrap().sert,
            "{methode:?}"
        );
    }
}

// ── Les nouvelles (`protocole.md` §2.2, 2026-09-25) ────────────────────────

#[test]
fn les_nouvelles_exigent_un_appareil_et_ne_se_lisent_que_par_get() {
    // Un flux sur la connexion d'un appareil, et rien qui nomme un compte : un
    // appareil n'apprend que ce qui arrive au sien.
    let resolu = resoudre(Methode::Get, b"/v1/nouvelles").expect("elles se routent");
    assert_eq!(resolu.ressource, Ressource::Nouvelles);
    assert_eq!(resolu.exigence, Exigence::Appareil);
    assert!(resolu.sert);
    for methode in [Methode::Post, Methode::Put, Methode::Patch, Methode::Delete] {
        assert!(
            !resoudre(methode, b"/v1/nouvelles").unwrap().sert,
            "{methode:?}"
        );
    }
    assert_eq!(
        resoudre(Methode::Get, b"/v1/nouvelles/u-0"),
        Err(Erreur::RessourceInconnue)
    );
}

// ── Effacer mon compte ──────────────────────────────────────────────────────

#[test]
fn effacer_mon_compte_est_un_delete_sur_v1_compte_et_rien_d_autre() {
    // `/v1/compte`, au singulier : *mon* compte, comme `/v1/alias` est *mon*
    // alias. Un seul verbe, et un appareil exigé.
    let resolu = resoudre(Methode::Delete, b"/v1/compte").expect("il se route");
    assert_eq!(resolu.ressource, Ressource::Compte);
    assert!(resolu.sert, "DELETE est le verbe");
    assert_eq!(resolu.exigence, Exigence::Appareil);
    assert_eq!(Ressource::Compte.verbes(), &[Methode::Delete]);
    for methode in [Methode::Get, Methode::Post, Methode::Put, Methode::Patch] {
        let resolu = resoudre(methode, b"/v1/compte").expect("il se route quand même");
        assert!(!resolu.sert, "{methode:?}");
    }
    // Et `/v1/comptes/{u}` n'existe pas : nommer le compte n'est pas la
    // grammaire de cette voie.
    let u = ident(Genre::Utilisateur);
    assert_eq!(
        resoudre_get(&format!("/v1/comptes/{u}")),
        Err(Erreur::RessourceInconnue)
    );
}

// ── Attester un appareil qui rejoint ────────────────────────────────────────

#[test]
fn attester_est_un_post_sur_v1_attestation_sans_exigence() {
    // `/v1/attestation`, au singulier : *mon* attestation, celle de la clé
    // qui signe. Un seul verbe, et aucune exigence — c'est une preuve, comme
    // `/v1/defi`.
    let resolu = resoudre(Methode::Post, b"/v1/attestation").expect("il se route");
    assert_eq!(resolu.ressource, Ressource::Attestation);
    assert!(resolu.sert, "POST est le verbe");
    assert_eq!(resolu.exigence, Exigence::Aucune);
    assert_eq!(Ressource::Attestation.verbes(), &[Methode::Post]);
    for methode in [Methode::Get, Methode::Delete, Methode::Put, Methode::Patch] {
        let resolu = resoudre(methode, b"/v1/attestation").expect("il se route quand même");
        assert!(!resolu.sert, "{methode:?}");
    }
    // Et `/v1/appareils/{a}/attestation` n'existe pas : une attestation ne se
    // remplace pas, et rien dans le chemin ne nomme l'appareil deux fois.
    let a = ident(Genre::Appareil);
    assert_eq!(
        resoudre_get(&format!("/v1/appareils/{a}/attestation")),
        Err(Erreur::RessourceInconnue)
    );
}

// ── Les domaines (2026-09-26) ───────────────────────────────────────────────

#[test]
fn trois_lectures_s_ouvrent_a_la_voie_machine_et_leurs_ecritures_non() {
    // **0.39.0** : le client en ligne de commande lit un domaine et les
    // services de ses machines avec la clé de sa machine. L'exigence ne
    // dépend pas du verbe ; les écritures sur les mêmes ressources restent à
    // un appareil, par un prédicat qui ne fait que resserrer.
    let d = ident(Genre::Domaine);
    let m = ident(Genre::Machine);
    for cible in [
        "/v1/domaines".to_owned(),
        format!("/v1/domaines/{d}"),
        format!("/v1/machines/{m}/services"),
    ] {
        for methode in [
            Methode::Get,
            Methode::Post,
            Methode::Put,
            Methode::Patch,
            Methode::Delete,
        ] {
            let resolu = resoudre(methode, cible.as_bytes()).expect("elle se route");
            assert_eq!(
                resolu.exigence,
                Exigence::AppareilOuMachineLecture,
                "{cible}"
            );
            assert_eq!(
                resolu.ressource.ecriture_reservee_a_un_appareil(methode),
                methode.modifie(),
                "{methode:?} {cible}"
            );
        }
    }
    // Rien d'autre n'est resserré, et le reste des domaines reste à un appareil.
    for (methode, cible) in [
        (Methode::Put, format!("/v1/domaines/{d}/alias")),
        (Methode::Get, format!("/v1/domaines/{d}/groupes")),
        (Methode::Put, format!("/v1/machines/{m}/domaine")),
    ] {
        let resolu = resoudre(methode, cible.as_bytes()).expect("elle se route");
        assert_eq!(resolu.exigence, Exigence::Appareil, "{methode:?} {cible}");
        assert!(!resolu.ressource.ecriture_reservee_a_un_appareil(methode));
    }
    let u = ident(Genre::Utilisateur);
    assert!(
        !resoudre(
            Methode::Get,
            format!("/v1/utilisateurs/{u}/machines").as_bytes()
        )
        .unwrap()
        .ressource
        .ecriture_reservee_a_un_appareil(Methode::Post)
    );
}

#[test]
fn les_chemins_des_domaines_designent_leurs_ressources() {
    let d = ident(Genre::Domaine);
    let m = ident(Genre::Machine);

    let domaines = resoudre(Methode::Get, b"/v1/domaines").unwrap();
    assert_eq!(domaines.ressource, Ressource::Domaines);
    assert_eq!(domaines.exigence, Exigence::AppareilOuMachineLecture);
    assert!(domaines.sert);
    assert!(
        resoudre(Methode::Post, b"/v1/domaines").unwrap().sert,
        "POST crée"
    );
    assert!(!resoudre(Methode::Delete, b"/v1/domaines").unwrap().sert);

    let chemin = format!("/v1/domaines/{d}");
    let un = resoudre(Methode::Get, chemin.as_bytes()).unwrap();
    assert!(
        matches!(un.ressource, Ressource::Domaine { domaine } if domaine.genre() == Genre::Domaine)
    );
    assert!(un.sert);
    assert!(
        resoudre(Methode::Delete, format!("/v1/domaines/{d}").as_bytes())
            .unwrap()
            .sert
    );
    assert!(
        !resoudre(Methode::Post, format!("/v1/domaines/{d}").as_bytes())
            .unwrap()
            .sert
    );

    for methode in [Methode::Put, Methode::Delete] {
        let chemin_alias = format!("/v1/domaines/{d}/alias");
        let alias = resoudre(methode, chemin_alias.as_bytes()).unwrap();
        assert!(matches!(alias.ressource, Ressource::AliasDomaine { .. }));
        assert!(alias.sert);
        let chemin_machine = format!("/v1/machines/{m}/domaine");
        let rangee = resoudre(methode, chemin_machine.as_bytes()).unwrap();
        assert!(matches!(rangee.ressource, Ressource::DomaineMachine { .. }));
        assert!(rangee.sert);
        assert_eq!(rangee.exigence, Exigence::Appareil);
    }
    assert!(
        !resoudre(Methode::Get, format!("/v1/machines/{m}/domaine").as_bytes())
            .unwrap()
            .sert
    );
    // L'alias d'une machine (0.26.0) : poser, retirer, rien d'autre.
    for methode in [Methode::Put, Methode::Delete] {
        let chemin = format!("/v1/machines/{m}/alias");
        let resolu = resoudre(methode, chemin.as_bytes()).unwrap();
        assert!(
            matches!(resolu.ressource, Ressource::AliasMachine { machine } if machine.genre() == Genre::Machine)
        );
        assert!(resolu.sert);
        assert_eq!(resolu.exigence, Exigence::Appareil);
    }
    assert!(
        !resoudre(Methode::Get, format!("/v1/machines/{m}/alias").as_bytes())
            .unwrap()
            .sert
    );
    // Un alias de compte en UTF-8 se résout par la requête, publiquement ;
    // sans requête, `/v1/alias` reste mon alias.
    let resolution = resoudre(Methode::Get, b"/v1/alias?alias=Th%C3%A9r%C3%A8se").unwrap();
    assert_eq!(resolution.exigence, Exigence::Aucune);
    assert!(resolution.sert);
    let Ressource::RechercheAlias { alias } = resolution.ressource else {
        panic!("une résolution : {:?}", resolution.ressource);
    };
    let mut tampon: asl_api::domaine::TamponDAlias = [0; asl_api::domaine::ALIAS_BRUT_MAX];
    assert_eq!(alias.decoder(&mut tampon), "Thérèse");
    assert!(!resoudre(Methode::Put, b"/v1/alias?alias=a").unwrap().sert);
    assert_eq!(
        resoudre(Methode::Put, b"/v1/alias").unwrap().ressource,
        Ressource::Alias
    );

    // Un identifiant d'un autre genre n'est pas un domaine.
    assert_eq!(
        resoudre_get(&format!("/v1/domaines/{m}/alias")),
        Err(Erreur::IdentifiantInvalide {
            attendu: Genre::Domaine
        })
    );
    assert_eq!(
        resoudre_get(&format!("/v1/machines/{d}/domaine")),
        Err(Erreur::IdentifiantInvalide {
            attendu: Genre::Machine
        })
    );
    assert_eq!(
        resoudre_get(&format!("/v1/domaines/{m}")),
        Err(Erreur::IdentifiantInvalide {
            attendu: Genre::Domaine
        })
    );
}

#[test]
fn la_recherche_par_alias_decode_les_pourcents_et_rien_d_autre() {
    let cherche = resoudre(Methode::Get, b"/v1/domaines?alias=Maison%20%C3%A9t%C3%A9").unwrap();
    assert_eq!(cherche.exigence, Exigence::AppareilOuMachine);
    assert!(cherche.sert);
    assert!(
        !resoudre(Methode::Post, b"/v1/domaines?alias=a")
            .unwrap()
            .sert
    );
    let Ressource::RechercheDomaines { alias } = cherche.ressource else {
        panic!("une recherche : {:?}", cherche.ressource);
    };
    let mut tampon: asl_api::domaine::TamponDAlias = [0; asl_api::domaine::ALIAS_BRUT_MAX];
    assert_eq!(alias.decoder(&mut tampon), "Maison été");
    // Les deux casses de l'hexadécimal.
    let Ressource::RechercheDomaines { alias } =
        resoudre_get("/v1/domaines?alias=%c3%a9%C3%A9x").unwrap()
    else {
        panic!("une recherche");
    };
    assert_eq!(alias.decoder(&mut tampon), "ééx");

    for refusee in [
        "/v1/domaines?alias=",
        "/v1/domaines?nom=Maison",
        "/v1/domaines?alias=a+b",
        "/v1/domaines?alias=a&b",
        "/v1/domaines?alias=a=b",
        "/v1/domaines?alias=a#b",
        "/v1/domaines?alias=%2",
        "/v1/domaines?alias=%zz",
        "/v1/domaines?alias=%C3",
        "/v1/domaines?alias=a%",
    ] {
        assert_eq!(
            resoudre_get(refusee),
            Err(Erreur::RequeteInvalide),
            "{refusee}"
        );
    }
    // Un octet brut non ASCII, ou une espace brute, dans la valeur.
    assert_eq!(
        resoudre(Methode::Get, "/v1/domaines?alias=é".as_bytes()),
        Err(Erreur::RequeteInvalide)
    );
    assert_eq!(
        resoudre(Methode::Get, b"/v1/domaines?alias=a b"),
        Err(Erreur::RequeteInvalide)
    );
    // Au-delà de deux cent cinquante-cinq octets décodés.
    let long = format!("/v1/domaines?alias={}", "a".repeat(256));
    assert_eq!(resoudre_get(&long), Err(Erreur::RequeteInvalide));
    let juste = format!("/v1/domaines?alias={}", "a".repeat(255));
    assert!(matches!(
        resoudre_get(&juste).unwrap(),
        Ressource::RechercheDomaines { .. }
    ));
}

// ── Les groupes (2026-09-27) ────────────────────────────────────────────────

#[test]
fn les_chemins_des_groupes_designent_leurs_ressources() {
    let d = ident(Genre::Domaine);
    let e = ident(Genre::Ensemble);
    let u = ident(Genre::Utilisateur);

    let groupes = resoudre(Methode::Get, b"/v1/groupes").unwrap();
    assert_eq!(groupes.ressource, Ressource::Groupes);
    assert_eq!(groupes.exigence, Exigence::Appareil);
    assert!(groupes.sert);
    assert!(!resoudre(Methode::Post, b"/v1/groupes").unwrap().sert);

    let chemin_creer = format!("/v1/domaines/{d}/groupes");
    let creer = resoudre(Methode::Post, chemin_creer.as_bytes()).unwrap();
    assert!(matches!(creer.ressource, Ressource::GroupesDomaine { .. }));
    assert!(creer.sert);
    assert!(
        !resoudre(Methode::Get, chemin_creer.as_bytes())
            .unwrap()
            .sert
    );

    let chemin_un = format!("/v1/groupes/{e}");
    for methode in [Methode::Get, Methode::Patch, Methode::Delete] {
        let un = resoudre(methode, chemin_un.as_bytes()).unwrap();
        assert!(
            matches!(un.ressource, Ressource::Groupe { groupe } if groupe.genre() == Genre::Ensemble)
        );
        assert!(un.sert, "{methode:?}");
    }
    assert!(!resoudre(Methode::Put, chemin_un.as_bytes()).unwrap().sert);

    let chemin_membres = format!("/v1/groupes/{e}/membres");
    let ajouter = resoudre(Methode::Post, chemin_membres.as_bytes()).unwrap();
    assert!(matches!(ajouter.ressource, Ressource::MembresGroupe { .. }));
    assert!(ajouter.sert);
    let chemin_membre = format!("/v1/groupes/{e}/membres/{u}");
    let retirer = resoudre(Methode::Delete, chemin_membre.as_bytes()).unwrap();
    assert!(matches!(
        retirer.ressource,
        Ressource::MembreGroupe { groupe, compte }
            if groupe.genre() == Genre::Ensemble && compte.texte().as_str() == u
    ));
    assert!(retirer.sert);
    assert_eq!(retirer.exigence, Exigence::Appareil);

    // Un identifiant d'un autre genre n'est pas un groupe, ni un compte.
    assert_eq!(
        resoudre_get(&format!("/v1/groupes/{d}")),
        Err(Erreur::IdentifiantInvalide {
            attendu: Genre::Ensemble
        })
    );
    assert_eq!(
        resoudre_get(&format!("/v1/groupes/{e}/membres/{d}")),
        Err(Erreur::IdentifiantInvalide {
            attendu: Genre::Utilisateur
        })
    );
    for chemin in [
        format!("/v1/groupes/{d}/membres"),
        format!("/v1/groupes/{d}/membres/{u}"),
    ] {
        assert_eq!(
            resoudre_get(&chemin),
            Err(Erreur::IdentifiantInvalide {
                attendu: Genre::Ensemble
            }),
            "{chemin}"
        );
    }
    assert_eq!(
        resoudre_get(&format!("/v1/domaines/{e}/groupes")),
        Err(Erreur::IdentifiantInvalide {
            attendu: Genre::Domaine
        })
    );
}

#[test]
fn les_administrateurs_se_nomment_sous_la_cle_d_exploitant_sans_autre_exigence() {
    let u = ident(Genre::Utilisateur);
    let nommer = resoudre(Methode::Post, b"/v1/administrateurs").unwrap();
    assert_eq!(nommer.ressource, Ressource::Administrateurs);
    assert_eq!(nommer.exigence, Exigence::Aucune);
    assert!(nommer.sert);
    assert!(!resoudre(Methode::Get, b"/v1/administrateurs").unwrap().sert);
    let chemin = format!("/v1/administrateurs/{u}");
    let retirer = resoudre(Methode::Delete, chemin.as_bytes()).unwrap();
    assert!(matches!(
        retirer.ressource,
        Ressource::Administrateur { compte } if compte.texte().as_str() == u
    ));
    assert_eq!(retirer.exigence, Exigence::Aucune);
    assert!(retirer.sert);
    assert_eq!(
        resoudre_get(&format!("/v1/administrateurs/{}", ident(Genre::Machine))),
        Err(Erreur::IdentifiantInvalide {
            attendu: Genre::Utilisateur
        })
    );
}

// ── Les droits (2026-09-27) ─────────────────────────────────────────────────

#[test]
fn les_chemins_des_droits_designent_leurs_ressources() {
    let g = ident(Genre::Autorisation);
    for methode in [Methode::Get, Methode::Post] {
        let droits = resoudre(methode, b"/v1/droits").unwrap();
        assert_eq!(droits.ressource, Ressource::Droits);
        assert_eq!(droits.exigence, Exigence::Appareil);
        assert!(droits.sert);
    }
    assert!(!resoudre(Methode::Delete, b"/v1/droits").unwrap().sert);
    let chemin = format!("/v1/droits/{g}");
    let retirer = resoudre(Methode::Delete, chemin.as_bytes()).unwrap();
    assert!(matches!(
        retirer.ressource,
        Ressource::Droit { droit } if droit.texte().as_str() == g
    ));
    assert_eq!(retirer.exigence, Exigence::Appareil);
    assert!(retirer.sert);
    assert!(!resoudre(Methode::Get, chemin.as_bytes()).unwrap().sert);
    assert_eq!(
        resoudre_get(&format!("/v1/droits/{}", ident(Genre::Ensemble))),
        Err(Erreur::IdentifiantInvalide {
            attendu: Genre::Autorisation
        })
    );
}

#[test]
fn les_ressources_sans_preuve_et_les_flux_disent_leurs_verbes() {
    // Chaque alternative des tables de verbes et d'exigences est prise au
    // moins une fois (C2) : l'émission d'une invitation, le flux des poussées.
    let invitations = resoudre(Methode::Post, b"/v1/invitations").unwrap();
    assert_eq!(invitations.ressource, Ressource::Invitations);
    assert_eq!(invitations.exigence, Exigence::Aucune);
    assert!(invitations.sert);
    assert!(!resoudre(Methode::Get, b"/v1/invitations").unwrap().sert);
    let poussees = resoudre(Methode::Get, b"/v1/poussees").unwrap();
    assert_eq!(poussees.ressource, Ressource::Poussees);
    assert!(poussees.sert);
    assert!(!resoudre(Methode::Post, b"/v1/poussees").unwrap().sert);
    // Un identifiant de machine mal formé, une requête d'alias mal formée :
    // la faute du chemin, jamais une autre ressource.
    assert!(resoudre(Methode::Put, b"/v1/machines/x-1/alias").is_err());
    for refusee in [
        &b"/v1/alias?alias="[..],
        &b"/v1/alias?nom=a"[..],
        &b"/v1/alias?alias=%ZZ"[..],
    ] {
        assert_eq!(
            resoudre(Methode::Get, refusee).map(|r| r.ressource),
            Err(Erreur::RequeteInvalide),
            "{refusee:?}"
        );
    }
}

// ── L'inscription des annuaires locaux (0.27.0) ─────────────────────────────

#[test]
fn les_chemins_des_annuaires_locaux_designent_leurs_ressources() {
    let n = ident(Genre::Annuaire);
    let d = ident(Genre::Domaine);
    let cas: [(Methode, String, Exigence); 11] = [
        (Methode::Get, "/v1/annuaires".to_owned(), Exigence::Appareil),
        (
            Methode::Post,
            "/v1/annuaires".to_owned(),
            Exigence::Appareil,
        ),
        (
            Methode::Delete,
            format!("/v1/annuaires/{n}"),
            Exigence::Appareil,
        ),
        (
            Methode::Post,
            format!("/v1/annuaires/{n}/membres"),
            Exigence::Appareil,
        ),
        (
            Methode::Delete,
            format!("/v1/annuaires/{n}/membres/{n}"),
            Exigence::Appareil,
        ),
        (
            Methode::Post,
            "/v1/annuaires/inscription".to_owned(),
            Exigence::Aucune,
        ),
        (
            Methode::Post,
            "/v1/annuaires/etat".to_owned(),
            Exigence::Aucune,
        ),
        (
            Methode::Get,
            "/v1/inscriptions".to_owned(),
            Exigence::Appareil,
        ),
        (
            Methode::Post,
            format!("/v1/inscriptions/{n}/decision"),
            Exigence::Appareil,
        ),
        (
            Methode::Put,
            format!("/v1/domaines/{d}/hebergeur"),
            Exigence::Appareil,
        ),
        (
            Methode::Delete,
            format!("/v1/domaines/{d}/hebergeur"),
            Exigence::Appareil,
        ),
    ];
    for (methode, chemin, exigence) in cas {
        let resolu = resoudre(methode, chemin.as_bytes()).unwrap();
        assert!(resolu.sert, "{chemin}");
        assert_eq!(resolu.exigence, exigence, "{chemin}");
    }
    assert!(matches!(
        resoudre_get(&format!("/v1/annuaires/{n}/membres/{n}")),
        Ok(Ressource::MembreAnnuaire { annuaire, membre }) if annuaire == membre
    ));
    assert!(matches!(
        resoudre_get(&format!("/v1/inscriptions/{n}/decision")),
        Ok(Ressource::DecisionInscription { .. })
    ));
    assert!(matches!(
        resoudre_get(&format!("/v1/domaines/{d}/hebergeur")),
        Ok(Ressource::HebergeurDomaine { .. })
    ));
    // Un domaine n'est pas un annuaire, ni l'inverse.
    assert!(resoudre_get(&format!("/v1/annuaires/{d}")).is_err());
    assert!(resoudre_get(&format!("/v1/annuaires/{n}/membres")).is_ok());
    assert!(resoudre_get(&format!("/v1/annuaires/{d}/membres")).is_err());
    assert!(resoudre_get(&format!("/v1/annuaires/{n}/membres/{d}")).is_err());
    assert!(resoudre_get(&format!("/v1/annuaires/{d}/membres/{n}")).is_err());
    assert!(resoudre_get(&format!("/v1/inscriptions/{d}/decision")).is_err());
    assert!(resoudre_get(&format!("/v1/domaines/{n}/hebergeur")).is_err());
    // Les verbes non servis se rapportent, sans être jugés ici.
    assert!(
        !resoudre(Methode::Get, b"/v1/annuaires/inscription")
            .unwrap()
            .sert
    );
    assert!(!resoudre(Methode::Post, b"/v1/inscriptions").unwrap().sert);
}

// ── La voie de l'annuaire local (`protocole.md` §3 ter, 0.28.0) ─────────────

#[test]
fn la_voie_de_l_annuaire_local_se_route_et_exige_un_annuaire_local() {
    // **UNE EXIGENCE À PART** : ni celle de la voie entre racines, ni celle
    // d'une machine — ce qu'elle ouvre est borné par les domaines de cet
    // annuaire.
    assert_eq!(
        resoudre_get("/v1/federation/machines?apres=44").unwrap(),
        Ressource::FederationMachines { apres: 44 }
    );
    assert_eq!(
        resoudre(Methode::Post, b"/v1/federation/etat")
            .unwrap()
            .ressource,
        Ressource::FederationEtat
    );
    for (methode, cible) in [
        (Methode::Get, &b"/v1/federation/machines?apres=0"[..]),
        (Methode::Post, b"/v1/federation/etat"),
    ] {
        let resolu = resoudre(methode, cible).unwrap();
        assert!(resolu.sert);
        assert_eq!(resolu.exigence, Exigence::AnnuaireLocal);
        assert_ne!(resolu.exigence, Exigence::Racine);
    }
    assert!(
        !resoudre(Methode::Post, b"/v1/federation/machines?apres=0")
            .unwrap()
            .sert
    );
    assert!(!resoudre(Methode::Get, b"/v1/federation/etat").unwrap().sert);
    assert_eq!(
        Ressource::FederationMachines { apres: 0 }.verbes(),
        &[Methode::Get]
    );
    assert_eq!(Ressource::FederationEtat.verbes(), &[Methode::Post]);
    // **LES LOCATEURS** (décision 57) : un membre pose les siens, sur sa voie.
    let locateurs = resoudre(Methode::Put, b"/v1/federation/locateurs").unwrap();
    assert_eq!(locateurs.ressource, Ressource::FederationLocateurs);
    assert!(locateurs.sert);
    assert_eq!(locateurs.exigence, Exigence::AnnuaireLocal);
    assert!(
        !resoudre(Methode::Get, b"/v1/federation/locateurs")
            .unwrap()
            .sert
    );
    // **LA PAIRE** (décision 70) : un membre dit son `--peer`, sur sa voie.
    let paire = resoudre(Methode::Put, b"/v1/federation/paire").unwrap();
    assert_eq!(paire.ressource, Ressource::FederationPaire);
    assert!(paire.sert);
    assert_eq!(paire.exigence, Exigence::AnnuaireLocal);
    assert!(
        !resoudre(Methode::Get, b"/v1/federation/paire")
            .unwrap()
            .sert
    );
    // **LES RACINES** (décision 56) : publiques, en lecture seule.
    let racines = resoudre(Methode::Get, b"/v1/racines").unwrap();
    assert_eq!(racines.ressource, Ressource::Racines);
    assert!(racines.sert);
    assert!(!resoudre(Methode::Put, b"/v1/racines").unwrap().sert);
    // Le rang a la grammaire du curseur des opérations : une seule écriture.
    for requete in ["", "apres=", "apres=01", "rang=1"] {
        assert_eq!(
            resoudre_get(&format!("/v1/federation/machines?{requete}")),
            Err(Erreur::RequeteInvalide),
            "{requete}"
        );
    }
    for cible in [
        "/v1/federation",
        "/v1/federation/autre",
        "/v1/federation/etat/x",
    ] {
        assert_eq!(
            resoudre_get(cible),
            Err(Erreur::RessourceInconnue),
            "{cible}"
        );
    }
}

// ── L'`asl-directory` sous un `n-…` (décisions 73 et 86, 0.38.0) ────────────

#[test]
fn l_asl_directory_se_route_sous_un_n_et_sous_ce_seul_nom() {
    let n = Identifiant::depuis_entropie(Genre::Annuaire, [0x33; 16]);
    let chemin = format!("/v1/ou/{}/asl-directory", n.texte().as_str());
    let resolu = resoudre(Methode::Get, chemin.as_bytes()).expect("il se route");
    assert_eq!(resolu.ressource, Ressource::OuAnnuaire { annuaire: n });
    assert!(resolu.sert);
    // **LA VOIE MACHINE** (décision 86) : l'exigence de toute résolution.
    assert_eq!(resolu.exigence, Exigence::MachineLecture);
    assert!(!resoudre(Methode::Post, chemin.as_bytes()).unwrap().sert);

    // Un autre nom sous un `n-…` reste la faute d'hier.
    let n = ident(Genre::Annuaire);
    assert_eq!(
        resoudre_get(&format!("/v1/ou/{n}/depot")),
        Err(Erreur::IdentifiantInvalide {
            attendu: Genre::Machine
        })
    );
    // Un `m-…` suivi du nom réservé reste une résolution de machine — que
    // personne ne peut annoncer.
    let m = ident(Genre::Machine);
    assert!(matches!(
        resoudre_get(&format!("/v1/ou/{m}/asl-directory")),
        Ok(Ressource::Ou { .. })
    ));
    // Ni un `u-…`, ni un nom mal écrit : aucun n'ouvre la résolution d'un
    // annuaire.
    let u = ident(Genre::Utilisateur);
    assert_eq!(
        resoudre_get(&format!("/v1/ou/{u}/asl-directory")),
        Err(Erreur::IdentifiantInvalide {
            attendu: Genre::Machine
        })
    );
    assert!(resoudre_get(&format!("/v1/ou/{n}/ASL-directory")).is_err());
    // Et la recherche par nom reste ce qu'elle est : elle ne rend aucun
    // annuaire, faute de service de machine sous ce nom (décision 84).
    assert!(matches!(
        resoudre_get("/v1/ou?service=asl-directory"),
        Ok(Ressource::OuParNom { .. })
    ));
}

#[test]
fn le_jeton_d_echo_se_demande_par_post_sur_la_voie_machine() {
    // **Décision 91** : la décision de `GET /v1/ou`, donc son exigence.
    let jetons = resoudre(Methode::Post, b"/v1/echo/jetons").unwrap();
    assert_eq!(jetons.ressource, Ressource::JetonsEcho);
    assert!(jetons.sert);
    assert_eq!(jetons.exigence, Exigence::MachineLecture);
    assert!(!resoudre(Methode::Get, b"/v1/echo/jetons").unwrap().sert);
    for cible in ["/v1/echo", "/v1/echo/jeton", "/v1/echo/jetons/x"] {
        assert_eq!(
            resoudre_get(cible),
            Err(Erreur::RessourceInconnue),
            "{cible}"
        );
    }
}
