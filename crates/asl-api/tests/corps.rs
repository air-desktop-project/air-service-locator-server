//! Les corps de l'API mobile : ce qu'ils acceptent, et ce qu'ils refusent.

use asl_api::corps::{
    CORPS_MAX, Capacites, DeclarationMachine, DemandeAlias, DemandeAutorisation, DepotPoint,
    ModificationMachine, NOM_MACHINE_MAX, POINT_CORPS_MAX, Portee,
};
use asl_api::point::{
    POINT_MAX, UrlDePoussee, decoder_base64url, encoder_base64url, longueur_base64url,
};
use asl_id::{Genre, Identifiant};
use asl_proto::Erreur;

/// Un identifiant de ce genre, reproductible.
fn un(genre: Genre) -> Identifiant {
    Identifiant::depuis_entropie(genre, [0x2B; 16])
}

// ── Déclarer une machine ────────────────────────────────────────────────────

#[test]
fn une_declaration_se_lit_et_se_reecrit_a_l_identique() {
    let octets = br#"{"nom":"grenier","capacites":["annonce","lecture"]}"#;
    let lue = DeclarationMachine::decoder(octets).expect("elle se lit");
    assert_eq!(lue.nom, "grenier");
    assert!(lue.capacites.annonce && lue.capacites.lecture);

    let mut sortie = [0_u8; CORPS_MAX];
    let combien = lue.encoder(&mut sortie).expect("elle se réécrit");
    assert_eq!(&sortie[..combien], &octets[..]);
}

#[test]
fn les_champs_viennent_dans_n_importe_quel_ordre() {
    let lue = DeclarationMachine::decoder(br#"{"capacites":[],"nom":"portable"}"#)
        .expect("l'ordre est libre");
    assert_eq!(lue.nom, "portable");
    assert_eq!(lue.capacites, Capacites::default());
}

#[test]
fn une_machine_sans_aucune_capacite_est_legitime() {
    // Déclarée, et qui ne peut rien : c'est un état qu'on a le droit de vouloir,
    // et c'est même le défaut que l'application propose.
    let lue = DeclarationMachine::decoder(br#"{"nom":"n","capacites":[]}"#).expect("elle se lit");
    assert!(!lue.capacites.annonce && !lue.capacites.lecture);

    let mut sortie = [0_u8; CORPS_MAX];
    let combien = lue.encoder(&mut sortie).expect("elle se réécrit");
    assert_eq!(&sortie[..combien], br#"{"nom":"n","capacites":[]}"#);
}

#[test]
fn un_nom_porte_les_accents_et_les_ideogrammes() {
    // **C'EST LA DÉCISION DE LA TRANCHE** : un nom d'affichage n'est comparé à
    // rien, donc l'argument d'équivalence Unicode qui interdit le non-ASCII
    // ailleurs ne vaut pas ici.
    for nom in [
        "Mac de Thérèse",
        "屋根裏",
        "grenier 🏠",
        "Ordinateur d'André",
    ] {
        let corps = alloc_corps(nom);
        let lue = DeclarationMachine::decoder(corps.as_bytes())
            .unwrap_or_else(|faute| panic!("{nom} devrait passer : {faute:?}"));
        assert_eq!(lue.nom, nom);
    }
}

/// Le corps d'une déclaration portant ce nom.
fn alloc_corps(nom: &str) -> String {
    format!(r#"{{"nom":"{nom}","capacites":["annonce"]}}"#)
}

#[test]
fn un_nom_qui_ment_sur_ce_qui_l_entoure_est_refuse() {
    // Les forceurs de sens d'écriture ne s'affichent pas eux-mêmes : ils
    // retournent leurs voisins. Un nom de machine se lit dans une liste.
    for (nom, quoi) in [
        ("gre\u{202E}nier", "forceur de sens"),
        ("gre\u{2066}nier", "isolat"),
        ("\u{FEFF}grenier", "marque d'ordre des octets"),
        ("gre\u{0085}nier", "contrôle C1"),
    ] {
        let corps = alloc_corps(nom);
        assert!(
            matches!(
                DeclarationMachine::decoder(corps.as_bytes()),
                Err(Erreur::CaractereInvisibleRefuse { .. })
            ),
            "{quoi} devrait être refusé"
        );
    }
}

#[test]
fn un_nom_avec_un_controle_ou_un_echappement_est_refuse() {
    assert!(matches!(
        DeclarationMachine::decoder(b"{\"nom\":\"gre\x1bnier\",\"capacites\":[]}"),
        Err(Erreur::CaractereBrutRefuse { .. })
    ));
    assert!(matches!(
        DeclarationMachine::decoder(br#"{"nom":"gre\nier","capacites":[]}"#),
        Err(Erreur::EchappementRefuse { .. })
    ));
}

#[test]
fn un_nom_mal_encode_est_refuse() {
    // Une suite d'octets qui n'est pas de l'UTF-8 : elle passerait le filtre des
    // contrôles et ne serait pourtant pas du texte.
    let mut corps = b"{\"nom\":\"".to_vec();
    corps.extend_from_slice(&[0xC3, 0x28]);
    corps.extend_from_slice(b"\",\"capacites\":[]}");
    assert!(matches!(
        DeclarationMachine::decoder(&corps),
        Err(Erreur::TexteMalEncode { .. })
    ));
}

#[test]
fn un_nom_vide_ou_trop_long_est_refuse() {
    assert_eq!(
        DeclarationMachine::decoder(br#"{"nom":"","capacites":[]}"#).map(|_| ()),
        Err(Erreur::NomVide)
    );
    let trop = "a".repeat(NOM_MACHINE_MAX + 1);
    let corps = alloc_corps(&trop);
    assert_eq!(
        DeclarationMachine::decoder(corps.as_bytes()).map(|_| ()),
        Err(Erreur::NomTropLong {
            obtenue: NOM_MACHINE_MAX + 1
        })
    );

    // Et la borne elle-même passe : elle compte des OCTETS.
    let juste = "a".repeat(NOM_MACHINE_MAX);
    let corps = alloc_corps(&juste);
    assert!(DeclarationMachine::decoder(corps.as_bytes()).is_ok());
}

#[test]
fn un_champ_manquant_inconnu_ou_double_est_refuse() {
    assert_eq!(
        DeclarationMachine::decoder(br#"{"nom":"n"}"#).map(|_| ()),
        Err(Erreur::ChampManquant { nom: "capacites" })
    );
    assert_eq!(
        DeclarationMachine::decoder(br#"{"capacites":[]}"#).map(|_| ()),
        Err(Erreur::ChampManquant { nom: "nom" })
    );
    assert!(matches!(
        DeclarationMachine::decoder(br#"{"nom":"n","couleur":"bleu","capacites":[]}"#),
        Err(Erreur::ChampInconnu { .. })
    ));
    assert!(matches!(
        DeclarationMachine::decoder(br#"{"nom":"n","nom":"m","capacites":[]}"#),
        Err(Erreur::ChampEnDouble { .. })
    ));
}

#[test]
fn une_capacite_inconnue_ou_repetee_est_refusee() {
    assert!(matches!(
        DeclarationMachine::decoder(br#"{"nom":"n","capacites":["administrer"]}"#),
        Err(Erreur::ChampInconnu { .. })
    ));
    // **UNE CAPACITÉ EN DOUBLE EST UN CHAMP EN DOUBLE**, et pour la même raison :
    // deux lecteurs qui ne trancheraient pas pareil liraient deux demandes.
    assert!(matches!(
        DeclarationMachine::decoder(br#"{"nom":"n","capacites":["annonce","annonce"]}"#),
        Err(Erreur::ChampInconnu { .. })
    ));
}

#[test]
fn un_cadrage_mal_forme_est_refuse() {
    for octets in [
        &b""[..],
        &b"["[..],
        &br#"{"nom" "n","capacites":[]}"#[..],
        &br#"{"nom":"n","capacites":["annonce"}"#[..],
        &br#"{"nom":"n","capacites":[] "#[..],
        &br#"{"nom":"n","capacites":[]}x"#[..],
        &br#"{"nom":"n","capacites":"annonce"}"#[..],
    ] {
        assert!(
            DeclarationMachine::decoder(octets).is_err(),
            "{:?} devrait être refusé",
            String::from_utf8_lossy(octets)
        );
    }
}

#[test]
fn un_corps_trop_long_est_refuse_avant_toute_analyse() {
    let trop = vec![b'{'; CORPS_MAX + 1];
    assert_eq!(
        DeclarationMachine::decoder(&trop).map(|_| ()),
        Err(Erreur::MessageTropLong {
            obtenue: CORPS_MAX + 1
        })
    );
    assert_eq!(
        DemandeAutorisation::decoder(&trop).map(|_| ()),
        Err(Erreur::MessageTropLong {
            obtenue: CORPS_MAX + 1
        })
    );
}

#[test]
fn un_tampon_trop_petit_se_dit() {
    let lue = DeclarationMachine::decoder(br#"{"nom":"n","capacites":[]}"#).expect("elle se lit");
    let mut sortie = [0_u8; 4];
    assert_eq!(lue.encoder(&mut sortie), Err(Erreur::TamponTropPetit));

    let corps = format!(
        r#"{{"a":"{}","portee":"tout","etiquette":"essai"}}"#,
        un(Genre::Utilisateur).texte()
    );
    let demande = DemandeAutorisation::decoder(corps.as_bytes()).expect("elle se lit");
    assert_eq!(demande.encoder(&mut sortie), Err(Erreur::TamponTropPetit));
}

// ── Modifier une machine ────────────────────────────────────────────────────

#[test]
fn une_modification_se_lit_et_se_reecrit_a_l_identique() {
    for octets in [
        &br#"{"nom":"grenier"}"#[..],
        &br#"{"capacites":["annonce"]}"#[..],
        // **LA LECTURE SEULE**, et non l'annonce : c'est le seul cas où le
        // tableau commence par son second membre, et où la virgule ne doit pas
        // s'écrire.
        &br#"{"capacites":["lecture"]}"#[..],
        &br#"{"capacites":[]}"#[..],
        &br#"{"nom":"grenier","capacites":["annonce","lecture"]}"#[..],
    ] {
        let lue = ModificationMachine::decoder(octets).expect("elle se lit");
        let mut tampon = [0_u8; 128];
        let ecrit = lue.encoder(&mut tampon).expect("elle se réécrit");
        assert_eq!(
            &tampon[..ecrit],
            octets,
            "{}",
            String::from_utf8_lossy(octets)
        );
    }
}

#[test]
fn ce_qui_est_absent_ne_change_pas() {
    // **ET LE TABLEAU VIDE, LUI, RETIRE.** `None` dit « laisse », `Some(rien)`
    // dit « aucune » : sans cette distinction, une machine ne pourrait jamais
    // perdre toutes ses capacités par ce verbe.
    let nom_seul = ModificationMachine::decoder(br#"{"nom":"grenier"}"#).expect("elle se lit");
    assert_eq!(nom_seul.nom, Some("grenier"));
    assert_eq!(nom_seul.capacites, None);

    let vides = ModificationMachine::decoder(br#"{"capacites":[]}"#).expect("elle se lit");
    assert_eq!(vides.nom, None);
    assert_eq!(vides.capacites, Some(Capacites::default()));
}

#[test]
fn une_modification_qui_ne_change_rien_est_refusee() {
    // **`{}` EST DU JSON VALIDE, ET IL EST REFUSÉ QUAND MÊME.** Personne ne
    // l'envoie exprès : ce qui le produit est un champ mal orthographié, ou une
    // variable vide. Rendre `200` laisserait l'humain chercher sa faute partout
    // sauf là où elle est.
    assert_eq!(
        ModificationMachine::decoder(b"{}").map(|_| ()),
        Err(Erreur::RienAChanger)
    );
    assert_eq!(
        ModificationMachine::decoder(b"{ }").map(|_| ()),
        Err(Erreur::RienAChanger)
    );
    // Une déclaration, elle, NOMME celui des deux champs qui manque : elle les
    // veut tous les deux, et le dire aide plus que « rien à changer ».
    assert_eq!(
        DeclarationMachine::decoder(b"{}").map(|_| ()),
        Err(Erreur::ChampManquant { nom: "nom" })
    );
}

#[test]
fn une_modification_refuse_tout_ce_qu_une_declaration_refuse() {
    // La boucle est PARTAGÉE, et cet essai est là pour que ça reste vrai : si
    // quelqu'un réécrivait l'une des deux, ces refus-là seraient les premiers à
    // se perdre.
    for octets in [
        &br#"{"nom":""}"#[..],
        &br#"{"nom":"n","nom":"m"}"#[..],
        &br#"{"couleur":"bleu"}"#[..],
        &br#"{"capacites":["administrer"]}"#[..],
        &br#"{"capacites":["annonce","annonce"]}"#[..],
        &br#"{"nom":"gre
ier"}"#[..],
        &br#"{"nom":"n" "capacites":[]}"#[..],
        &br#"{"nom":"n"}x"#[..],
        // Un objet vide SUIVI de quelque chose : la faute est ce qui suit, et
        // non l'absence de champ — le décodeur doit le dire dans cet ordre.
        &br#"{}x"#[..],
        &b""[..],
    ] {
        assert!(
            ModificationMachine::decoder(octets).is_err(),
            "{:?} devrait être refusé",
            String::from_utf8_lossy(octets)
        );
    }

    let trop = "a".repeat(NOM_MACHINE_MAX + 1);
    let corps = format!(r#"{{"nom":"{trop}"}}"#);
    assert_eq!(
        ModificationMachine::decoder(corps.as_bytes()).map(|_| ()),
        Err(Erreur::NomTropLong {
            obtenue: NOM_MACHINE_MAX + 1
        })
    );

    let long = vec![b'{'; CORPS_MAX + 1];
    assert_eq!(
        ModificationMachine::decoder(&long).map(|_| ()),
        Err(Erreur::MessageTropLong {
            obtenue: CORPS_MAX + 1
        })
    );
}

#[test]
fn une_modification_ne_tient_pas_dans_un_tampon_trop_court() {
    let lue = ModificationMachine::decoder(br#"{"nom":"grenier"}"#).expect("elle se lit");
    let mut tampon = [0_u8; 4];
    assert!(lue.encoder(&mut tampon).is_err());
}

// ── Accorder une autorisation ───────────────────────────────────────────────

#[test]
fn les_trois_portees_se_lisent_et_se_reecrivent() {
    let compte = un(Genre::Utilisateur);
    let machine = un(Genre::Machine);
    let service = un(Genre::Service);

    for (texte, attendue) in [
        ("tout".to_owned(), Portee::ToutLeCompte),
        (
            machine.texte().as_str().to_owned(),
            Portee::UneMachine(machine),
        ),
        (
            service.texte().as_str().to_owned(),
            Portee::UnService(service),
        ),
    ] {
        let corps = format!(
            r#"{{"a":"{}","portee":"{texte}","etiquette":"accès"}}"#,
            compte.texte()
        );
        let lue = DemandeAutorisation::decoder(corps.as_bytes()).expect("elle se lit");
        assert_eq!(lue.a, compte);
        assert_eq!(lue.portee, attendue, "{texte}");
        assert_eq!(lue.etiquette, "accès");

        let mut sortie = [0_u8; CORPS_MAX];
        let combien = lue.encoder(&mut sortie).expect("elle se réécrit");
        assert_eq!(&sortie[..combien], corps.as_bytes(), "{texte}");
    }
}

#[test]
fn une_portee_qui_ne_delimite_rien_est_refusee() {
    // Un compte, un appareil, une autorisation, un annuaire : aucun de ceux-là
    // ne dit jusqu'où une autorisation porte.
    let compte = un(Genre::Utilisateur);
    for genre in [
        Genre::Utilisateur,
        Genre::Appareil,
        Genre::Autorisation,
        Genre::Annuaire,
    ] {
        let corps = format!(
            r#"{{"a":"{}","portee":"{}"}}"#,
            compte.texte(),
            un(genre).texte()
        );
        assert!(
            matches!(
                DemandeAutorisation::decoder(corps.as_bytes()),
                Err(Erreur::IdentifiantInvalide { .. })
            ),
            "{genre:?} ne délimite rien"
        );
    }
    // Ni un mot quelconque.
    let corps = format!(r#"{{"a":"{}","portee":"presque-tout"}}"#, compte.texte());
    assert!(matches!(
        DemandeAutorisation::decoder(corps.as_bytes()),
        Err(Erreur::IdentifiantInvalide { .. })
    ));
}

#[test]
fn un_beneficiaire_qui_n_est_pas_un_compte_est_refuse() {
    let corps = format!(
        r#"{{"a":"{}","portee":"tout"}}"#,
        un(Genre::Machine).texte()
    );
    assert!(matches!(
        DemandeAutorisation::decoder(corps.as_bytes()),
        Err(Erreur::IdentifiantInvalide { .. })
    ));
}

#[test]
fn une_demande_mal_formee_est_refusee() {
    let compte = un(Genre::Utilisateur);
    let juste = format!(
        r#"{{"a":"{}","portee":"tout","etiquette":"essai"}}"#,
        compte.texte()
    );

    assert_eq!(
        DemandeAutorisation::decoder(format!(r#"{{"a":"{}"}}"#, compte.texte()).as_bytes())
            .map(|_| ()),
        Err(Erreur::ChampManquant { nom: "portee" })
    );
    assert_eq!(
        DemandeAutorisation::decoder(br#"{"portee":"tout"}"#).map(|_| ()),
        Err(Erreur::ChampManquant { nom: "a" })
    );
    assert!(matches!(
        DemandeAutorisation::decoder(
            format!(r#"{{"a":"{}","a":"{}"}}"#, compte.texte(), compte.texte()).as_bytes()
        ),
        Err(Erreur::ChampEnDouble { .. })
    ));
    assert!(matches!(
        DemandeAutorisation::decoder(
            format!(r#"{{"a":"{}","quand":"demain"}}"#, compte.texte()).as_bytes()
        ),
        Err(Erreur::ChampInconnu { .. })
    ));
    assert!(DemandeAutorisation::decoder(format!("{juste} ").as_bytes()).is_ok());
    assert!(DemandeAutorisation::decoder(format!("{juste}x").as_bytes()).is_err());
    assert!(DemandeAutorisation::decoder(b"{").is_err());
    assert!(
        DemandeAutorisation::decoder(
            format!(r#"{{"a":"{}" "portee":"tout"}}"#, compte.texte()).as_bytes()
        )
        .is_err()
    );
    assert!(
        DemandeAutorisation::decoder(format!(r#"{{"a" "{}"}}"#, compte.texte()).as_bytes())
            .is_err()
    );
}

#[test]
fn l_etiquette_d_une_autorisation_suit_les_regles_d_un_nom() {
    let compte = un(Genre::Utilisateur);
    let debut = format!(r#"{{"a":"{}","portee":"tout""#, compte.texte());

    // Absente : c'est un champ requis.
    assert_eq!(
        DemandeAutorisation::decoder(format!("{debut}}}").as_bytes()).map(|_| ()),
        Err(Erreur::ChampManquant { nom: "etiquette" })
    );
    // Vide : refusée, comme un nom de machine.
    assert_eq!(
        DemandeAutorisation::decoder(format!(r#"{debut},"etiquette":""}}"#).as_bytes()).map(|_| ()),
        Err(Erreur::NomVide)
    );
    // Trop longue : au-delà de soixante-quatre octets.
    let trop_longue = "x".repeat(NOM_MACHINE_MAX + 1);
    assert_eq!(
        DemandeAutorisation::decoder(
            format!(r#"{debut},"etiquette":"{trop_longue}"}}"#).as_bytes()
        )
        .map(|_| ()),
        Err(Erreur::NomTropLong {
            obtenue: NOM_MACHINE_MAX + 1
        })
    );
    // Un caractère de contrôle : refusé par `texte_libre`.
    assert!(
        DemandeAutorisation::decoder(format!("{debut},\"etiquette\":\"a\u{7}b\"}}").as_bytes())
            .is_err()
    );
    // Soixante-quatre octets exactement : acceptée, et relue à l'identique.
    let juste = "y".repeat(NOM_MACHINE_MAX);
    let corps = format!(r#"{debut},"etiquette":"{juste}"}}"#);
    let lue =
        DemandeAutorisation::decoder(corps.as_bytes()).expect("soixante-quatre octets tiennent");
    assert_eq!(lue.etiquette, juste);
}

#[test]
fn une_chaine_libre_jamais_close_est_refusee() {
    // Le tampon se termine avant le guillemet fermant : il n'y a plus d'octet à
    // regarder, et ce n'est pas une chaîne.
    assert!(matches!(
        DeclarationMachine::decoder(br#"{"nom":"grenier"#),
        Err(Erreur::JsonAttendu { .. })
    ));
}

#[test]
fn chaque_faute_de_texte_libre_se_dit_a_un_humain() {
    // Les fautes se recopient dans un journal : elles doivent nommer ce qui
    // cloche et où.
    let mut corps = b"{\"nom\":\"".to_vec();
    corps.extend_from_slice(&[0xC3, 0x28]);
    corps.extend_from_slice(b"\",\"capacites\":[]}");
    let mal_encode = DeclarationMachine::decoder(&corps).expect_err("mal encodé");
    assert!(
        mal_encode.to_string().contains("mal encodé"),
        "{mal_encode}"
    );

    let invisible = DeclarationMachine::decoder(alloc_corps("gre\u{202E}nier").as_bytes())
        .expect_err("invisible");
    assert!(invisible.to_string().contains("invisible"), "{invisible}");
}

#[test]
fn une_cle_de_champ_qui_n_est_pas_une_chaine_est_refusee() {
    // JSON permet d'écrire `{1:2}` ; ce dialecte, non — une clé est une chaîne.
    assert!(matches!(
        DeclarationMachine::decoder(b"{1:2}"),
        Err(Erreur::JsonAttendu { .. })
    ));
    assert!(matches!(
        DemandeAutorisation::decoder(b"{1:2}"),
        Err(Erreur::JsonAttendu { .. })
    ));
}

#[test]
fn une_capacite_qui_n_est_pas_une_chaine_est_refusee() {
    assert!(matches!(
        DeclarationMachine::decoder(br#"{"nom":"n","capacites":[1]}"#),
        Err(Erreur::JsonAttendu { .. })
    ));
}

#[test]
fn une_demande_qui_ne_commence_pas_par_un_objet_est_refusee() {
    assert!(matches!(
        DemandeAutorisation::decoder(b"[]"),
        Err(Erreur::JsonAttendu { .. })
    ));
}

#[test]
fn une_valeur_d_autorisation_qui_n_est_pas_une_chaine_est_refusee() {
    // Le bénéficiaire, puis la portée : chacun se lit comme une chaîne, et un
    // nombre à la place n'en est pas une.
    assert!(matches!(
        DemandeAutorisation::decoder(br#"{"a":1}"#),
        Err(Erreur::JsonAttendu { .. })
    ));
    let compte = un(Genre::Utilisateur);
    assert!(matches!(
        DemandeAutorisation::decoder(
            format!(r#"{{"a":"{}","portee":1}}"#, compte.texte()).as_bytes()
        ),
        Err(Erreur::JsonAttendu { .. })
    ));
}

#[test]
fn un_nom_qui_n_est_pas_une_chaine_est_refuse() {
    // C'est `texte_libre` qui refuse ici, et non le lecteur de chaînes : le
    // guillemet ouvrant manque.
    assert!(matches!(
        DeclarationMachine::decoder(br#"{"nom":42,"capacites":[]}"#),
        Err(Erreur::JsonAttendu { .. })
    ));
}

#[test]
fn une_machine_de_lecture_seule_se_reecrit_sans_virgule_orpheline() {
    let lue = DeclarationMachine::decoder(br#"{"nom":"n","capacites":["lecture"]}"#)
        .expect("elle se lit");
    let mut sortie = [0_u8; CORPS_MAX];
    let combien = lue.encoder(&mut sortie).expect("elle se réécrit");
    assert_eq!(
        &sortie[..combien],
        br#"{"nom":"n","capacites":["lecture"]}"#
    );
}

// ── Poser un alias ──────────────────────────────────────────────────────────

#[test]
fn un_alias_se_lit_et_se_reecrit_a_l_identique() {
    let octets = br#"{"alias":"thierry"}"#;
    let lue = DemandeAlias::decoder(octets).expect("il se lit");
    assert_eq!(lue.alias, "thierry");

    let mut sortie = [0_u8; CORPS_MAX];
    let combien = lue.encoder(&mut sortie).expect("il se réécrit");
    assert_eq!(&sortie[..combien], &octets[..]);
}

#[test]
fn un_alias_est_du_texte_libre_que_le_registre_normalisera() {
    // **Décision 46 (0.26.0)** : l'alias de compte est de l'UTF-8 sensible à
    // la casse. Ce cadrage ne fait que le lire brut ; sa forme — NFC, trois
    // à trente-deux octets, pas un `u-…` — est vérifiée par `asl-registre`.
    for texte in ["Thérèse", "屋根裏", "THIERRY", "ab"] {
        let corps = format!(r#"{{"alias":"{texte}"}}"#);
        assert_eq!(
            DemandeAlias::decoder(corps.as_bytes()).map(|lue| lue.alias),
            Ok(texte),
            "{texte:?}"
        );
    }
    // Le texte brut a sa borne, et le vide est refusé ici.
    let long = format!(r#"{{"alias":"{}"}}"#, "a".repeat(256));
    assert!(matches!(
        DemandeAlias::decoder(long.as_bytes()),
        Err(Erreur::NomTropLong { obtenue: 256 })
    ));
    assert_eq!(
        DemandeAlias::decoder(br#"{"alias":""}"#),
        Err(Erreur::NomVide)
    );
}

#[test]
fn une_demande_d_alias_mal_formee_est_refusee() {
    for octets in [
        &b""[..],
        &b"["[..],
        &br#"{"alias":"thierry""#[..],
        &br#"{"alias":"thierry"}x"#[..],
        &br#"{"pseudo":"thierry"}"#[..],
        &br#"{"alias":1}"#[..],
        &br#"{"alias" "thierry"}"#[..],
        &br#"{"alias":"thierry","alias":"autre"}"#[..],
        &b"{1:2}"[..],
    ] {
        assert!(
            DemandeAlias::decoder(octets).is_err(),
            "{:?} devrait être refusé",
            String::from_utf8_lossy(octets)
        );
    }
    let trop = vec![b'{'; CORPS_MAX + 1];
    assert_eq!(
        DemandeAlias::decoder(&trop).map(|_| ()),
        Err(Erreur::MessageTropLong {
            obtenue: CORPS_MAX + 1
        })
    );
    let lue = DemandeAlias::decoder(br#"{"alias":"thierry"}"#).expect("il se lit");
    let mut sortie = [0_u8; 4];
    assert_eq!(lue.encoder(&mut sortie), Err(Erreur::TamponTropPetit));
}

// ── Ce qu'une autorisation rend ─────────────────────────────────────────────

use asl_api::corps::AutorisationRendue;

/// Encode, et rend les octets.
fn encoder_rendue(quoi: &AutorisationRendue<'_>) -> Vec<u8> {
    let mut sortie = vec![0_u8; CORPS_MAX];
    let combien = quoi.encoder(&mut sortie).expect("elle s'encode");
    sortie.truncate(combien);
    sortie
}

fn une_rendue(portee: Portee, revoquee: bool) -> AutorisationRendue<'static> {
    AutorisationRendue {
        autorisation: Identifiant::depuis_entropie(Genre::Autorisation, [0x11; 16]),
        par: Identifiant::depuis_entropie(Genre::Utilisateur, [0x22; 16]),
        a: Identifiant::depuis_entropie(Genre::Utilisateur, [0x33; 16]),
        portee,
        revoquee,
        etiquette: "accès partagé",
    }
}

#[test]
fn une_autorisation_rendue_fait_l_aller_et_le_retour() {
    // **L'ENCODEUR A UN DÉCODEUR, ET C'EST POUR CELA.** Un encodeur seul ne se
    // vérifie que par comparaison de chaînes, et une comparaison de chaînes ne
    // dit pas qu'un lecteur saura relire.
    let machine = Identifiant::depuis_entropie(Genre::Machine, [0x44; 16]);
    let service = Identifiant::depuis_entropie(Genre::Service, [0x55; 16]);

    for portee in [
        Portee::ToutLeCompte,
        Portee::UneMachine(machine),
        Portee::UnService(service),
    ] {
        for revoquee in [false, true] {
            let avant = une_rendue(portee, revoquee);
            let octets = encoder_rendue(&avant);
            let apres = AutorisationRendue::decoder(&octets).expect("elle se relit");
            assert_eq!(apres, avant, "{portee:?} révoquée={revoquee}");
        }
    }
}

#[test]
fn elle_porte_son_propre_identifiant() {
    // **C'EST LUI QU'ON PASSE À `DELETE /v1/autorisations/{g}`.** Une liste dont
    // les éléments ne se désignent pas est une liste qu'on ne peut que regarder.
    let rendue = une_rendue(Portee::ToutLeCompte, false);
    let octets = encoder_rendue(&rendue);
    let texte = core::str::from_utf8(&octets).expect("de l'ASCII");
    assert!(
        texte.contains(rendue.autorisation.texte().as_str()),
        "{texte}"
    );
    assert!(texte.starts_with(r#"{"autorisation":"#), "{texte}");
}

#[test]
fn une_revocation_se_lit_dans_la_liste() {
    // **L'ÉCRAN QU'ON REGARDE APRÈS AVOIR RETIRÉ UN ACCÈS DOIT MONTRER CE QU'ON
    // A RETIRÉ.** Taire les révoquées ferait douter d'avoir cliqué.
    let vive = encoder_rendue(&une_rendue(Portee::ToutLeCompte, false));
    let morte = encoder_rendue(&une_rendue(Portee::ToutLeCompte, true));
    assert!(
        core::str::from_utf8(&vive)
            .unwrap()
            .contains(r#""revoquee":false"#)
    );
    assert!(
        core::str::from_utf8(&morte)
            .unwrap()
            .contains(r#""revoquee":true"#)
    );
    assert_ne!(vive, morte);
}

#[test]
fn les_deux_sens_se_distinguent_par_par_et_a() {
    // `protocole.md` §2.2 : « les deux sens ». Deux tableaux séparés auraient
    // obligé l'application à savoir dans lequel chercher.
    let rendue = une_rendue(Portee::ToutLeCompte, false);
    let octets = encoder_rendue(&rendue);
    let relue = AutorisationRendue::decoder(&octets).unwrap();
    assert_ne!(relue.par, relue.a, "un compte ne s'autorise pas lui-même");
}

#[test]
fn un_genre_qui_ne_convient_pas_est_refuse() {
    // Un appareil n'accorde rien, et une machine ne bénéficie de rien : ce sont
    // des COMPTES qui s'autorisent.
    let bon = encoder_rendue(&une_rendue(Portee::ToutLeCompte, false));
    let texte = core::str::from_utf8(&bon).unwrap();
    let machine = Identifiant::depuis_entropie(Genre::Machine, [0x66; 16]);

    let faux = texte.replacen(
        &format!(
            r#""par":"{}""#,
            une_rendue(Portee::ToutLeCompte, false).par.texte().as_str()
        ),
        &format!(r#""par":"{}""#, machine.texte().as_str()),
        1,
    );
    assert!(matches!(
        AutorisationRendue::decoder(faux.as_bytes()),
        Err(Erreur::IdentifiantInvalide { .. })
    ));
}

#[test]
fn un_champ_manquant_est_nomme() {
    for (retire, nom) in [
        (r#""revoquee":false"#, "revoquee"),
        (r#""portee":"tout""#, "portee"),
        (r#""etiquette":"accès partagé""#, "etiquette"),
    ] {
        let bon = encoder_rendue(&une_rendue(Portee::ToutLeCompte, false));
        let texte = core::str::from_utf8(&bon).unwrap();
        let ampute = texte.replacen(&format!(",{retire}"), "", 1);
        assert_eq!(
            AutorisationRendue::decoder(ampute.as_bytes()),
            Err(Erreur::ChampManquant { nom }),
            "{ampute}"
        );
    }
}

#[test]
fn un_champ_en_double_est_refuse_quel_qu_il_soit() {
    // **ET NON UN DERNIER-GAGNE** : deux lecteurs qui choisiraient différemment
    // liraient deux messages dans un seul. La règle vaut pour LES SIX champs, et
    // l'éprouver sur un seul laisserait cinq refus que personne n'a lus.
    let modele = une_rendue(Portee::ToutLeCompte, false);
    let bon = encoder_rendue(&modele);
    let texte = core::str::from_utf8(&bon).unwrap().to_owned();

    let morceaux = [
        format!(
            r#""autorisation":"{}""#,
            modele.autorisation.texte().as_str()
        ),
        format!(r#""par":"{}""#, modele.par.texte().as_str()),
        format!(r#""a":"{}""#, modele.a.texte().as_str()),
        r#""portee":"tout""#.to_owned(),
        r#""revoquee":false"#.to_owned(),
        r#""etiquette":"accès partagé""#.to_owned(),
    ];

    for morceau in morceaux {
        let double = texte.replacen(&morceau, &format!("{morceau},{morceau}"), 1);
        assert!(
            matches!(
                AutorisationRendue::decoder(double.as_bytes()),
                Err(Erreur::ChampEnDouble { .. })
            ),
            "{double}"
        );
    }
}

#[test]
fn ce_qui_n_est_ni_true_ni_false_est_refuse() {
    let bon = encoder_rendue(&une_rendue(Portee::ToutLeCompte, false));
    let texte = core::str::from_utf8(&bon).unwrap();
    for quoi in [
        r#""revoquee":1"#,
        r#""revoquee":"false""#,
        r#""revoquee":null"#,
    ] {
        let faux = texte.replacen(r#""revoquee":false"#, quoi, 1);
        assert!(
            AutorisationRendue::decoder(faux.as_bytes()).is_err(),
            "{faux}"
        );
    }
}

#[test]
fn un_champ_inconnu_est_refuse() {
    let bon = encoder_rendue(&une_rendue(Portee::ToutLeCompte, false));
    let texte = core::str::from_utf8(&bon).unwrap();
    let ajoute = texte.replacen(
        r#""revoquee":false"#,
        r#""couleur":"x","revoquee":false"#,
        1,
    );
    assert!(matches!(
        AutorisationRendue::decoder(ajoute.as_bytes()),
        Err(Erreur::ChampInconnu { .. })
    ));
}

#[test]
fn l_etiquette_rendue_suit_les_regles_d_un_nom() {
    // Le décodeur existe pour les liaisons ; ses bornes sont celles de l'écriture.
    let bon = encoder_rendue(&une_rendue(Portee::ToutLeCompte, false));
    let texte = core::str::from_utf8(&bon).unwrap();

    let vide = texte.replacen(r#""etiquette":"accès partagé""#, r#""etiquette":"""#, 1);
    assert_eq!(
        AutorisationRendue::decoder(vide.as_bytes()).map(|_| ()),
        Err(Erreur::NomVide),
        "{vide}"
    );

    let longue = "x".repeat(NOM_MACHINE_MAX + 1);
    let trop = texte.replacen(
        r#""etiquette":"accès partagé""#,
        &format!(r#""etiquette":"{longue}""#),
        1,
    );
    assert_eq!(
        AutorisationRendue::decoder(trop.as_bytes()).map(|_| ()),
        Err(Erreur::NomTropLong {
            obtenue: NOM_MACHINE_MAX + 1
        })
    );

    // Un caractère de contrôle : refusé par `texte_libre` lui-même.
    let controle = texte.replacen(
        r#""etiquette":"accès partagé""#,
        "\"etiquette\":\"a\u{7}b\"",
        1,
    );
    assert!(
        AutorisationRendue::decoder(controle.as_bytes()).is_err(),
        "{controle}"
    );
}

#[test]
fn ce_qui_n_est_pas_un_objet_est_refuse() {
    for brut in [b"".as_slice(), b"[]", b"{", br#"{"autorisation":}"#] {
        assert!(AutorisationRendue::decoder(brut).is_err(), "{brut:?}");
    }
}

#[test]
fn ce_qui_suit_l_objet_est_refuse() {
    let bon = encoder_rendue(&une_rendue(Portee::ToutLeCompte, false));
    let mut trop = bon.clone();
    trop.extend_from_slice(b" et la suite");
    assert!(AutorisationRendue::decoder(&trop).is_err());
}

#[test]
fn un_tampon_trop_petit_se_dit_pour_une_autorisation_rendue() {
    let mut sortie = [0_u8; 8];
    assert_eq!(
        une_rendue(Portee::ToutLeCompte, false).encoder(&mut sortie),
        Err(Erreur::TamponTropPetit)
    );
}

#[test]
fn chaque_champ_exige_son_genre_et_sa_forme() {
    // **CHAQUE `?` DE CE DÉCODEUR EST UN REFUS QUE QUELQU'UN DÉCLENCHERA.** Les
    // laisser inatteints reviendrait à croire éprouvé ce que personne n'a lu.
    let bon = encoder_rendue(&une_rendue(Portee::ToutLeCompte, false));
    let texte = core::str::from_utf8(&bon).unwrap().to_owned();
    let modele = une_rendue(Portee::ToutLeCompte, false);
    let machine = Identifiant::depuis_entropie(Genre::Machine, [0x66; 16]);

    // Un genre qui ne convient pas, champ par champ.
    for (champ, attendu) in [
        ("autorisation", modele.autorisation),
        ("par", modele.par),
        ("a", modele.a),
    ] {
        let faux = texte.replacen(
            &format!(r#""{champ}":"{}""#, attendu.texte().as_str()),
            &format!(r#""{champ}":"{}""#, machine.texte().as_str()),
            1,
        );
        assert!(
            matches!(
                AutorisationRendue::decoder(faux.as_bytes()),
                Err(Erreur::IdentifiantInvalide { .. })
            ),
            "{champ} : {faux}"
        );
    }

    // Chaque champ, retiré, se nomme.
    for (champ, morceau) in [
        (
            "autorisation",
            format!(
                r#""autorisation":"{}","#,
                modele.autorisation.texte().as_str()
            ),
        ),
        (
            "par",
            format!(r#""par":"{}","#, modele.par.texte().as_str()),
        ),
        ("a", format!(r#""a":"{}","#, modele.a.texte().as_str())),
    ] {
        let ampute = texte.replacen(&morceau, "", 1);
        assert_eq!(
            AutorisationRendue::decoder(ampute.as_bytes()),
            Err(Erreur::ChampManquant { nom: champ }),
            "{ampute}"
        );
    }
}

#[test]
fn une_ponctuation_manquante_est_refusee() {
    let bon = encoder_rendue(&une_rendue(Portee::ToutLeCompte, false));
    let texte = core::str::from_utf8(&bon).unwrap().to_owned();

    // Les deux-points après une clé.
    let sans = texte.replacen(r#""revoquee":"#, r#""revoquee""#, 1);
    assert!(
        AutorisationRendue::decoder(sans.as_bytes()).is_err(),
        "{sans}"
    );

    // L'accolade fermante.
    let ouvert = texte.trim_end_matches('}').to_owned();
    assert!(
        AutorisationRendue::decoder(ouvert.as_bytes()).is_err(),
        "{ouvert}"
    );
}

#[test]
fn une_portee_illisible_est_refusee() {
    let bon = encoder_rendue(&une_rendue(Portee::ToutLeCompte, false));
    let texte = core::str::from_utf8(&bon).unwrap().to_owned();

    // Pas une chaîne.
    let nombre = texte.replacen(r#""portee":"tout""#, r#""portee":7"#, 1);
    assert!(
        AutorisationRendue::decoder(nombre.as_bytes()).is_err(),
        "{nombre}"
    );

    // Un genre qui ne délimite rien : un compte n'est pas une portée.
    let compte = Identifiant::depuis_entropie(Genre::Utilisateur, [0x77; 16]);
    let faux = texte.replacen(
        r#""portee":"tout""#,
        &format!(r#""portee":"{}""#, compte.texte().as_str()),
        1,
    );
    assert!(
        matches!(
            AutorisationRendue::decoder(faux.as_bytes()),
            Err(Erreur::IdentifiantInvalide { .. })
        ),
        "{faux}"
    );
}

// ── Déposer un point de poussée ─────────────────────────────────────────────

/// Une clé de récepteur plausible, en base64url : `0x04` puis soixante-quatre
/// octets.
fn cle_b64() -> String {
    let mut cle = [0x5A_u8; 65];
    cle[0] = 0x04;
    let mut tampon = [0_u8; 88];
    String::from_utf8(encoder_base64url(&cle, &mut tampon).unwrap().to_vec()).unwrap()
}

/// Un secret plausible, en base64url.
fn secret_b64() -> String {
    let mut tampon = [0_u8; 22];
    String::from_utf8(
        encoder_base64url(&[0x11; 16], &mut tampon)
            .unwrap()
            .to_vec(),
    )
    .unwrap()
}

#[test]
fn un_depot_de_point_se_lit_et_se_reecrit_a_l_identique() {
    let cle = cle_b64();
    let secret = secret_b64();
    for corps in [
        r#"{"plateforme":"unifiedpush","point":"https://ntfy.example.org/upAb3kZq9"}"#.to_owned(),
        format!(r#"{{"plateforme":"unifiedpush","point":"https://ntfy.sh/up?x=1","cle":"{cle}"}}"#),
        format!(
            r#"{{"plateforme":"unifiedpush","point":"https://ntfy.sh:443/up","secret":"{secret}"}}"#
        ),
        format!(
            r#"{{"plateforme":"unifiedpush","point":"https://a.b/c","cle":"{cle}","secret":"{secret}"}}"#
        ),
    ] {
        let lu = DepotPoint::decoder(corps.as_bytes()).expect("il se lit");
        let mut tampon = [0_u8; POINT_CORPS_MAX];
        let ecrit = lu.encoder(&mut tampon).expect("il se réécrit");
        assert_eq!(&tampon[..ecrit], corps.as_bytes(), "{corps}");
    }
}

#[test]
fn l_ordre_des_champs_du_point_ne_compte_pas() {
    let corps = format!(
        r#"{{"secret":"{}","point":"https://ntfy.sh/up","plateforme":"unifiedpush"}}"#,
        secret_b64()
    );
    let lu = DepotPoint::decoder(corps.as_bytes()).expect("il se lit");
    assert_eq!(lu.point.hote(), "ntfy.sh");
    assert_eq!(lu.secret, Some([0x11; 16]));
    assert_eq!(lu.cle, None);
}

#[test]
fn apns_et_fcm_sont_refuses_et_rien_d_autre_n_est_une_plateforme() {
    // `protocole.md` §2.2 : acceptés depuis le début, jamais employés.
    for mot in ["apns", "fcm"] {
        let corps = format!(r#"{{"plateforme":"{mot}","point":"https://ntfy.sh/up"}}"#);
        assert!(
            matches!(
                DepotPoint::decoder(corps.as_bytes()),
                Err(Erreur::PointRefuse { .. })
            ),
            "{mot}"
        );
    }
    assert!(matches!(
        DepotPoint::decoder(br#"{"plateforme":"UnifiedPush","point":"https://ntfy.sh/up"}"#),
        Err(Erreur::ChampInconnu { .. })
    ));
}

#[test]
fn un_depot_de_point_incomplet_inconnu_ou_double_est_refuse() {
    assert_eq!(
        DepotPoint::decoder(br#"{"point":"https://ntfy.sh/up"}"#).map(|_| ()),
        Err(Erreur::ChampManquant { nom: "plateforme" })
    );
    assert_eq!(
        DepotPoint::decoder(br#"{"plateforme":"unifiedpush"}"#).map(|_| ()),
        Err(Erreur::ChampManquant { nom: "point" })
    );
    assert!(matches!(
        DepotPoint::decoder(br#"{"plateforme":"unifiedpush","jeton":"x"}"#),
        Err(Erreur::ChampInconnu { .. })
    ));
    assert!(matches!(
        DepotPoint::decoder(
            br#"{"plateforme":"unifiedpush","point":"https://a.b/","point":"https://a.b/"}"#
        ),
        Err(Erreur::ChampEnDouble { .. })
    ));
}

#[test]
fn un_depot_de_point_mal_cadre_est_refuse() {
    for octets in [
        &b""[..],
        &br#"{}"#[..],
        &br#"{"plateforme" "unifiedpush"}"#[..],
        &br#"{"plateforme":"unifiedpush" "point":"https://a.b/"}"#[..],
        &br#"{"plateforme":"unifiedpush","point":"https://a.b/""#[..],
        &br#"{"plateforme":"unifiedpush","point":"https://a.b/"}y"#[..],
        &br#"{"plateforme":"unifiedpush","point":42}"#[..],
        // Un point dont la forme ne tient pas.
        &br#"{"plateforme":"unifiedpush","point":"http://a.b/"}"#[..],
    ] {
        assert!(
            DepotPoint::decoder(octets).is_err(),
            "{:?} devrait être refusé",
            String::from_utf8_lossy(octets)
        );
    }
    let trop = vec![b'{'; POINT_CORPS_MAX + 1];
    assert_eq!(
        DepotPoint::decoder(&trop).map(|_| ()),
        Err(Erreur::MessageTropLong {
            obtenue: POINT_CORPS_MAX + 1
        })
    );
}

#[test]
fn une_cle_ou_un_secret_mal_ecrits_sont_refuses() {
    let mauvais = [
        // Trop court, trop long, un symbole hors de l'alphabet, du remplissage.
        r#""cle":"BAAA""#.to_owned(),
        format!(r#""cle":"{}A""#, cle_b64()),
        format!(r#""cle":"{}""#, cle_b64().replacen('W', "+", 1)),
        format!(r#""secret":"{}==""#, secret_b64()),
        // Une clé qui n'est pas un point non compressé : premier octet 0x02.
        format!(r#""cle":"{}""#, cle_b64().replacen('B', "A", 1)),
        // Les bits de queue d'un secret qui ne valent pas zéro : une seconde
        // écriture des mêmes octets.
        format!(r#""secret":"{}B""#, &secret_b64()[..21]),
    ];
    for champ in mauvais {
        let corps = format!(r#"{{"plateforme":"unifiedpush","point":"https://a.b/",{champ}}}"#);
        assert!(
            matches!(
                DepotPoint::decoder(corps.as_bytes()),
                Err(Erreur::PointRefuse { .. })
            ),
            "{champ}"
        );
    }
}

#[test]
fn un_depot_de_point_ne_tient_pas_dans_un_tampon_trop_court() {
    let corps = format!(
        r#"{{"plateforme":"unifiedpush","point":"https://a.b/","cle":"{}"}}"#,
        cle_b64()
    );
    let lu = DepotPoint::decoder(corps.as_bytes()).expect("il se lit");
    let mut tampon = [0_u8; 8];
    assert_eq!(lu.encoder(&mut tampon), Err(Erreur::TamponTropPetit));
}

// ── La forme d'un point ─────────────────────────────────────────────────────

/// La règle qu'un point enfreint, ou rien.
fn regle(texte: &str) -> Option<&'static str> {
    match UrlDePoussee::analyser(texte) {
        Ok(_) => None,
        Err(Erreur::PointRefuse { regle }) => Some(regle),
        Err(autre) => panic!("{texte} : {autre:?}"),
    }
}

#[test]
fn un_point_bien_forme_se_decoupe_en_hote_et_cible() {
    let point = UrlDePoussee::analyser("https://ntfy.example.org/upAb3kZq9?up=1").unwrap();
    assert_eq!(point.texte(), "https://ntfy.example.org/upAb3kZq9?up=1");
    assert_eq!(point.hote(), "ntfy.example.org");
    assert_eq!(point.cible(), ("", "/upAb3kZq9?up=1"));

    // Le port 443 écrit ne reste pas dans l'hôte.
    let point = UrlDePoussee::analyser("https://ntfy.sh:443/up").unwrap();
    assert_eq!(point.hote(), "ntfy.sh");
    // Sans chemin, la cible est `/` ; une requête sans chemin reçoit le sien.
    assert_eq!(
        UrlDePoussee::analyser("https://ntfy.sh").unwrap().cible(),
        ("/", "")
    );
    assert_eq!(
        UrlDePoussee::analyser("https://ntfy.sh?x").unwrap().cible(),
        ("/", "?x")
    );
    // Un nom d'une seule étiquette est un nom : c'est l'envoi qui jugera où
    // il mène.
    assert_eq!(regle("https://localhost/up"), None);
    // La borne passe, pas un octet de plus.
    let chemin = "a".repeat(POINT_MAX - "https://a.b/".len());
    assert_eq!(regle(&format!("https://a.b/{chemin}")), None);
    assert_eq!(
        regle(&format!("https://a.b/{chemin}a")),
        Some("1024 octets au plus")
    );
}

#[test]
fn chaque_regle_de_forme_refuse_ce_qu_elle_nomme() {
    let cas: &[(&str, &str)] = &[
        ("http://ntfy.sh/up", "https:// et rien d'autre"),
        ("HTTPS://ntfy.sh/up", "https:// et rien d'autre"),
        ("ftp://ntfy.sh/up", "https:// et rien d'autre"),
        ("https://ntfy.sh/u p", "de l'ASCII imprimable, sans espace"),
        ("https://ntfy.sh/é", "de l'ASCII imprimable, sans espace"),
        ("https://ntfy.sh/up#x", "pas de fragment"),
        ("https://moi@ntfy.sh/up", "pas d'identifiants"),
        ("https://moi:secret@ntfy.sh/up", "pas d'identifiants"),
        ("https://ntfy.sh:8443/up", "le port 443, implicite ou écrit"),
        ("https://ntfy.sh:/up", "le port 443, implicite ou écrit"),
        ("https://ntfy.sh:0443/up", "le port 443, implicite ou écrit"),
        ("https://[::1]/up", "un nom DNS, pas une adresse"),
        ("https://127.0.0.1/up", "un nom DNS, pas une adresse"),
        ("https://127.1/up", "un nom DNS, pas une adresse"),
        ("https://2130706433/up", "un nom DNS, pas une adresse"),
        ("https://0x7f000001/up", "un nom DNS, pas une adresse"),
        ("https://0X7F.0.0.1/up", "un nom DNS, pas une adresse"),
        ("https:///up", "un nom DNS de 1 à 253 octets"),
        (
            "https://a..b/up",
            "un nom DNS : lettres, chiffres, tirets, points",
        ),
        (
            "https://-a.b/up",
            "un nom DNS : lettres, chiffres, tirets, points",
        ),
        (
            "https://a-.b/up",
            "un nom DNS : lettres, chiffres, tirets, points",
        ),
        (
            "https://a_b.c/up",
            "un nom DNS : lettres, chiffres, tirets, points",
        ),
        (
            "https://a.b./up",
            "un nom DNS : lettres, chiffres, tirets, points",
        ),
    ];
    for (texte, attendue) in cas {
        assert_eq!(regle(texte), Some(*attendue), "{texte}");
    }
    // Une étiquette de soixante-trois passe, pas de soixante-quatre ; un nom
    // de plus de 253 octets ne passe pas.
    let etiquette = "a".repeat(63);
    assert_eq!(regle(&format!("https://{etiquette}.b/")), None);
    assert_eq!(
        regle(&format!("https://{etiquette}a.b/")),
        Some("un nom DNS : lettres, chiffres, tirets, points")
    );
    let long = [etiquette.as_str(); 4].join(".");
    assert_eq!(
        regle(&format!("https://{long}/")),
        Some("un nom DNS de 1 à 253 octets")
    );
    // `0x` sans chiffres hexadécimaux derrière n'est pas une adresse.
    assert_eq!(regle("https://a.0xg/"), None);
    // Et chaque refus se dit à un humain.
    assert!(
        Erreur::PointRefuse {
            regle: "pas de fragment"
        }
        .to_string()
        .contains("pas de fragment")
    );
}

#[test]
fn base64url_n_admet_qu_une_ecriture_de_chaque_valeur() {
    for longueur in [0_usize, 1, 2, 3, 16, 65] {
        let octets: Vec<u8> = (0..longueur)
            .map(|rang| u8::try_from(rang * 37 % 256).unwrap())
            .collect();
        let mut tampon = [0_u8; 88];
        let texte = encoder_base64url(&octets, &mut tampon).unwrap().to_vec();
        assert_eq!(texte.len(), longueur_base64url(longueur));
        assert!(!texte.contains(&b'='));
        let texte = String::from_utf8(texte).unwrap();
        if longueur == 16 {
            assert_eq!(
                decoder_base64url::<16>(&texte).map(|o| o.to_vec()),
                Some(octets)
            );
        }
    }
    // Une sortie trop courte ne s'écrit pas.
    let mut petit = [0_u8; 2];
    assert_eq!(encoder_base64url(&[1, 2, 3], &mut petit), None);
    // Le vecteur de RFC 4648 §10, sans remplissage, et avec les deux
    // symboles propres à base64url.
    let mut tampon = [0_u8; 8];
    assert_eq!(
        encoder_base64url(b"foob", &mut tampon),
        Some(&b"Zm9vYg"[..])
    );
    assert_eq!(
        encoder_base64url(&[0xFB, 0xFF], &mut tampon),
        Some(&b"-_8"[..])
    );
    assert_eq!(decoder_base64url::<2>("-_8"), Some([0xFB, 0xFF]));
    assert_eq!(
        decoder_base64url::<2>("-_9"),
        None,
        "bits de queue non nuls"
    );
}

// ── Décrire son appareil ────────────────────────────────────────────────────

#[test]
fn une_description_se_lit_et_se_reecrit_a_l_identique() {
    for octets in [
        &br#"{"plateforme":"ios","modele":"iPhone 17"}"#[..],
        &br#"{"plateforme":"android","modele":"Pixel 9"}"#[..],
        &br#"{"plateforme":"macos","modele":"MacBook Pro (2019)"}"#[..],
        // **DU TEXTE LIBRE**, comme le nom d'une machine.
        "{\"plateforme\":\"macos\",\"modele\":\"Mac « du grenier » 🖥\"}".as_bytes(),
    ] {
        let lu = DescriptionAppareil::decoder(octets).expect("elle se lit");
        let mut tampon = [0_u8; 128];
        let ecrit = lu.encoder(&mut tampon).expect("elle se réécrit");
        assert_eq!(
            &tampon[..ecrit],
            octets,
            "{}",
            String::from_utf8_lossy(octets)
        );
    }
}

#[test]
fn l_ordre_des_champs_d_une_description_ne_compte_pas() {
    let lu = DescriptionAppareil::decoder(br#"{"modele":"Pixel 9","plateforme":"android"}"#)
        .expect("elle se lit");
    assert_eq!(lu.systeme, Systeme::Android);
    assert_eq!(lu.modele, "Pixel 9");
}

#[test]
fn les_trois_systemes_et_eux_seuls() {
    // **LA LISTE EST FERMÉE** : les trois applications du produit.
    assert_eq!(Systeme::depuis_le_mot("ios"), Some(Systeme::Ios));
    assert_eq!(Systeme::depuis_le_mot("android"), Some(Systeme::Android));
    assert_eq!(Systeme::depuis_le_mot("macos"), Some(Systeme::Macos));
    for mot in ["iOS", "windows", "", "ios ", "apns"] {
        assert_eq!(Systeme::depuis_le_mot(mot), None, "{mot}");
    }
    for systeme in [Systeme::Ios, Systeme::Android, Systeme::Macos] {
        assert_eq!(Systeme::depuis_le_mot(systeme.mot()), Some(systeme));
    }
    assert!(matches!(
        DescriptionAppareil::decoder(br#"{"plateforme":"windows","modele":"x"}"#),
        Err(Erreur::JsonAttendu {
            attendu: "ios, android ou macos",
            ..
        })
    ));
}

#[test]
fn un_modele_vide_ou_trop_long_est_refuse() {
    assert_eq!(
        DescriptionAppareil::decoder(br#"{"plateforme":"ios","modele":""}"#).map(|_| ()),
        Err(Erreur::NomVide)
    );

    let juste = "m".repeat(NOM_MACHINE_MAX);
    let corps = format!(r#"{{"plateforme":"ios","modele":"{juste}"}}"#);
    assert!(
        DescriptionAppareil::decoder(corps.as_bytes()).is_ok(),
        "la borne passe"
    );

    let trop = "m".repeat(NOM_MACHINE_MAX + 1);
    let corps = format!(r#"{{"plateforme":"ios","modele":"{trop}"}}"#);
    assert_eq!(
        DescriptionAppareil::decoder(corps.as_bytes()).map(|_| ()),
        Err(Erreur::NomTropLong {
            obtenue: NOM_MACHINE_MAX + 1
        })
    );

    // **EN OCTETS**, comme le nom d'une machine : un modèle en idéogrammes y
    // tient trois fois moins de caractères.
    let ideogrammes = "機".repeat(NOM_MACHINE_MAX / 3 + 1);
    let corps = format!(r#"{{"plateforme":"ios","modele":"{ideogrammes}"}}"#);
    assert!(matches!(
        DescriptionAppareil::decoder(corps.as_bytes()),
        Err(Erreur::NomTropLong { .. })
    ));
}

#[test]
fn un_modele_refuse_ce_qu_un_nom_de_machine_refuse() {
    // Les mêmes règles, tenues par le même lecteur : un échappement, un
    // contrôle, un forceur de sens d'écriture.
    for corps in [
        &br#"{"plateforme":"ios","modele":"a\"b"}"#[..],
        &br#"{"plateforme":"ios","modele":"a\\b"}"#[..],
        &b"{\"plateforme\":\"ios\",\"modele\":\"a\tb\"}"[..],
        "{\"plateforme\":\"ios\",\"modele\":\"a\u{202E}b\"}".as_bytes(),
    ] {
        assert!(
            DescriptionAppareil::decoder(corps).is_err(),
            "{:?} devrait être refusé",
            String::from_utf8_lossy(corps)
        );
    }
}

#[test]
fn une_description_incomplete_inconnue_ou_double_est_refusee() {
    assert_eq!(
        DescriptionAppareil::decoder(br#"{"modele":"iPhone 17"}"#).map(|_| ()),
        Err(Erreur::ChampManquant { nom: "plateforme" })
    );
    assert_eq!(
        DescriptionAppareil::decoder(br#"{"plateforme":"ios"}"#).map(|_| ()),
        Err(Erreur::ChampManquant { nom: "modele" })
    );
    assert!(matches!(
        DescriptionAppareil::decoder(br#"{"plateforme":"ios","nom":"iPhone de Thierry"}"#),
        Err(Erreur::ChampInconnu { .. })
    ));
    assert!(matches!(
        DescriptionAppareil::decoder(br#"{"plateforme":"ios","plateforme":"macos","modele":"x"}"#),
        Err(Erreur::ChampEnDouble { .. })
    ));
    assert!(matches!(
        DescriptionAppareil::decoder(br#"{"modele":"x","modele":"y","plateforme":"ios"}"#),
        Err(Erreur::ChampEnDouble { .. })
    ));
}

#[test]
fn une_description_mal_cadree_est_refusee() {
    for octets in [
        &b""[..],
        &b"["[..],
        &br#"{}"#[..],
        &br#"{"plateforme" "ios","modele":"x"}"#[..],
        &br#"{"plateforme":"ios" "modele":"x"}"#[..],
        &br#"{"plateforme":"ios","modele":"x""#[..],
        &br#"{"plateforme":"ios","modele":"x"}y"#[..],
        &br#"{"plateforme":"ios","modele":17}"#[..],
        &br#"{"plateforme":1,"modele":"x"}"#[..],
        &br#"{"plateforme":"ios",}"#[..],
    ] {
        assert!(
            DescriptionAppareil::decoder(octets).is_err(),
            "{:?} devrait être refusé",
            String::from_utf8_lossy(octets)
        );
    }

    let trop = vec![b'{'; CORPS_MAX + 1];
    assert_eq!(
        DescriptionAppareil::decoder(&trop).map(|_| ()),
        Err(Erreur::MessageTropLong {
            obtenue: CORPS_MAX + 1
        })
    );
}

#[test]
fn une_description_ne_tient_pas_dans_un_tampon_trop_court() {
    let lu = DescriptionAppareil::decoder(br#"{"plateforme":"ios","modele":"iPhone 17"}"#)
        .expect("elle se lit");
    let mut tampon = [0_u8; 8];
    assert!(lu.encoder(&mut tampon).is_err());
}

// ── Ce qu'une liste de machines rend ────────────────────────────────────────

use asl_api::corps::{
    AppareilRendu, AttestationRendue, DescriptionAppareil, MachineRendue, Systeme,
};

/// Encode une machine rendue, et rend les octets.
fn encoder_machine(quoi: &MachineRendue) -> Vec<u8> {
    let mut sortie = vec![0_u8; CORPS_MAX];
    let combien = quoi.encoder(&mut sortie).expect("elle s'encode");
    sortie.truncate(combien);
    sortie
}

/// Une machine rendue, reproductible.
fn une_machine_rendue(nom: &str, capacites: Capacites, enrolee: bool) -> MachineRendue<'_> {
    MachineRendue {
        machine: Identifiant::depuis_entropie(Genre::Machine, [0x44; 16]),
        nom,
        alias: None,
        capacites,
        enrolee,
        echo: None,
    }
}

#[test]
fn une_machine_rendue_fait_l_aller_et_le_retour() {
    // **L'ENCODEUR A UN DÉCODEUR, ET C'EST POUR CELA** — comme pour une
    // autorisation rendue. Le nom porte de l'UTF-8, y compris hors ASCII.
    for nom in ["grenier", "salle à manger", "日本語のサーバ"] {
        for capacites in [
            Capacites {
                annonce: false,
                lecture: false,
            },
            Capacites {
                annonce: true,
                lecture: false,
            },
            Capacites {
                annonce: false,
                lecture: true,
            },
            Capacites {
                annonce: true,
                lecture: true,
            },
        ] {
            for enrolee in [false, true] {
                let avant = une_machine_rendue(nom, capacites, enrolee);
                let octets = encoder_machine(&avant);
                let apres = MachineRendue::decoder(&octets).expect("elle se relit");
                assert_eq!(apres, avant, "{nom} {capacites:?} enrolée={enrolee}");
                // L'écriture est canonique : re-encoder rend les mêmes octets.
                assert_eq!(encoder_machine(&apres), octets, "écriture non canonique");
            }
        }
    }
}

#[test]
fn l_alias_d_une_machine_se_rend_quand_il_existe_et_se_relit() {
    // 0.26.0 : un champ de plus, absent quand la machine n'en a pas — un
    // lecteur d'hier lit donc toujours l'objet d'hier.
    let sans = une_machine_rendue("grenier", Capacites::default(), true);
    let octets = encoder_machine(&sans);
    assert!(!core::str::from_utf8(&octets).unwrap().contains("alias"));
    let avec = MachineRendue {
        alias: Some("Le Grenier — NAS.maison"),
        ..sans
    };
    let octets = encoder_machine(&avec);
    let texte = core::str::from_utf8(&octets).unwrap();
    assert!(
        texte.contains(r#","nom":"grenier","alias":"Le Grenier — NAS.maison","capacites""#),
        "{texte}"
    );
    assert_eq!(MachineRendue::decoder(&octets), Ok(avec));

    let vue = MachineVue {
        alias: Some("Salon"),
        ..une_machine_vue("nas")
    };
    let octets = encoder_vue(&vue);
    assert!(
        core::str::from_utf8(&octets)
            .unwrap()
            .ends_with(r#","nom":"nas","alias":"Salon"}"#)
    );
    assert_eq!(MachineVue::decoder(&octets), Ok(vue));
    // Un alias vide, ou plus long qu'un nom complet, ne se relit pas.
    let m = Identifiant::depuis_entropie(Genre::Machine, [0x66; 16]);
    let vide = format!(
        r#"{{"machine":"{}","nom":"n","alias":""}}"#,
        m.texte().as_str()
    );
    assert_eq!(MachineVue::decoder(vide.as_bytes()), Err(Erreur::NomVide));
    let long = format!(
        r#"{{"machine":"{}","nom":"n","alias":"{}"}}"#,
        m.texte().as_str(),
        "a".repeat(254)
    );
    assert_eq!(
        MachineVue::decoder(long.as_bytes()),
        Err(Erreur::NomTropLong { obtenue: 254 })
    );
    // Deux fois le même champ : refusé, dans les deux objets.
    let deux_fois = format!(
        r#"{{"machine":"{}","nom":"n","alias":"a","alias":"b"}}"#,
        m.texte().as_str()
    );
    assert!(MachineVue::decoder(deux_fois.as_bytes()).is_err());
    let rendue_deux_fois = format!(
        r#"{{"machine":"{}","nom":"n","alias":"a","alias":"b","capacites":[],"cle":"attendue"}}"#,
        m.texte().as_str()
    );
    assert!(MachineRendue::decoder(rendue_deux_fois.as_bytes()).is_err());
    // Un alias rendu vide, ou qui porte un échappement : refusé aussi dans
    // l'objet du propriétaire.
    for alias in ["", "a\\\"b"] {
        let rendue = format!(
            r#"{{"machine":"{}","nom":"n","alias":"{alias}","capacites":[],"cle":"attendue"}}"#,
            m.texte().as_str()
        );
        assert!(
            MachineRendue::decoder(rendue.as_bytes()).is_err(),
            "{rendue}"
        );
    }
}

#[test]
fn l_etat_de_cle_se_lit_dans_la_liste() {
    // L'écran affiche « en attente » ou « enrôlée » : les deux mots doivent y
    // être, et se distinguer.
    let attendue = encoder_machine(&une_machine_rendue("m", Capacites::default(), false));
    let enrolee = encoder_machine(&une_machine_rendue("m", Capacites::default(), true));
    assert!(
        core::str::from_utf8(&attendue)
            .unwrap()
            .contains(r#""cle":"attendue""#)
    );
    assert!(
        core::str::from_utf8(&enrolee)
            .unwrap()
            .contains(r#""cle":"enrolee""#)
    );
    assert_ne!(attendue, enrolee);
}

#[test]
fn un_etat_de_cle_inconnu_est_refuse() {
    let bon = encoder_machine(&une_machine_rendue("m", Capacites::default(), true));
    let texte = core::str::from_utf8(&bon).unwrap();
    let faux = texte.replacen(r#""cle":"enrolee""#, r#""cle":"perdue""#, 1);
    assert!(matches!(
        MachineRendue::decoder(faux.as_bytes()),
        Err(Erreur::JsonAttendu { .. })
    ));
}

#[test]
fn un_nom_de_machine_rendue_vide_est_refuse() {
    // La même borne que la déclaration : un nom vide n'existe pas.
    let octets = encoder_machine(&une_machine_rendue("", Capacites::default(), false));
    assert_eq!(MachineRendue::decoder(&octets), Err(Erreur::NomVide));
}

#[test]
fn un_nom_de_machine_rendue_trop_long_est_refuse() {
    let long = "a".repeat(NOM_MACHINE_MAX + 1);
    let octets = encoder_machine(&une_machine_rendue(&long, Capacites::default(), false));
    assert_eq!(
        MachineRendue::decoder(&octets),
        Err(Erreur::NomTropLong {
            obtenue: NOM_MACHINE_MAX + 1
        })
    );
}

#[test]
fn une_machine_rendue_a_ses_champs_manquants_nommes() {
    for (retire, nom) in [
        (r#","cle":"attendue""#, "cle"),
        (r#","capacites":[]"#, "capacites"),
    ] {
        let bon = encoder_machine(&une_machine_rendue("m", Capacites::default(), false));
        let texte = core::str::from_utf8(&bon).unwrap();
        let ampute = texte.replacen(retire, "", 1);
        assert_eq!(
            MachineRendue::decoder(ampute.as_bytes()),
            Err(Erreur::ChampManquant { nom }),
            "{ampute}"
        );
    }
}

#[test]
fn un_champ_de_machine_rendue_en_double_est_refuse() {
    let bon = encoder_machine(&une_machine_rendue("m", Capacites::default(), false));
    let texte = core::str::from_utf8(&bon).unwrap();
    let faux = texte.replacen(r#""nom":"m""#, r#""nom":"m","nom":"m""#, 1);
    assert!(matches!(
        MachineRendue::decoder(faux.as_bytes()),
        Err(Erreur::ChampEnDouble { .. })
    ));
}

#[test]
fn un_champ_de_machine_rendue_inconnu_est_refuse() {
    let bon = encoder_machine(&une_machine_rendue("m", Capacites::default(), false));
    let texte = core::str::from_utf8(&bon).unwrap();
    let faux = texte.replacen(r#"{"machine":"#, r#"{"xyz":"z","machine":"#, 1);
    assert!(matches!(
        MachineRendue::decoder(faux.as_bytes()),
        Err(Erreur::ChampInconnu { .. })
    ));
}

#[test]
fn une_machine_rendue_veut_un_genre_de_machine() {
    let bon = encoder_machine(&une_machine_rendue("m", Capacites::default(), false));
    let texte = core::str::from_utf8(&bon).unwrap();
    let machine = Identifiant::depuis_entropie(Genre::Machine, [0x44; 16]);
    let appareil = Identifiant::depuis_entropie(Genre::Appareil, [0x44; 16]);
    let faux = texte.replacen(machine.texte().as_str(), appareil.texte().as_str(), 1);
    assert!(matches!(
        MachineRendue::decoder(faux.as_bytes()),
        Err(Erreur::IdentifiantInvalide { .. })
    ));
}

#[test]
fn une_machine_rendue_refuse_chaque_forme_cassee() {
    // **CHAQUE `?` DU DÉCODEUR EST UN REFUS QUE QUELQU'UN DÉCLENCHE.** On les
    // parcourt un par un, pour qu'aucun ne se croie éprouvé sans l'être.
    let modele = une_machine_rendue(
        "grenier",
        Capacites {
            annonce: true,
            lecture: true,
        },
        true,
    );
    let bon = encoder_machine(&modele);
    let texte = core::str::from_utf8(&bon).unwrap().to_owned();

    // Pas un objet, nom de champ absent, deux-points manquant.
    for brut in [
        b"".as_slice(),
        b"[]",
        b"{",
        br#"{"machine":}"#,
        br#"{"machine" "x"}"#,
    ] {
        assert!(MachineRendue::decoder(brut).is_err(), "{brut:?}");
    }

    // Une valeur de mauvaise forme, champ par champ.
    for (avant, apres) in [
        (r#""nom":"grenier""#, r#""nom":123"#),
        (r#""cle":"enrolee""#, r#""cle":123"#),
        (
            r#""capacites":["annonce","lecture"]"#,
            r#""capacites":"annonce""#,
        ),
        (r#""capacites":["annonce","lecture"]"#, r#""capacites":[1]"#),
    ] {
        let faux = texte.replacen(avant, apres, 1);
        assert!(MachineRendue::decoder(faux.as_bytes()).is_err(), "{faux}");
    }

    // Ce qui suit l'objet, et un objet mal fermé.
    let mut trop = bon.clone();
    trop.extend_from_slice(b" et la suite");
    assert!(MachineRendue::decoder(&trop).is_err());
    let mal_ferme = texte.replacen(r#""cle":"enrolee"}"#, r#""cle":"enrolee" x"#, 1);
    assert!(
        MachineRendue::decoder(mal_ferme.as_bytes()).is_err(),
        "{mal_ferme}"
    );
}

#[test]
fn chaque_champ_de_machine_rendue_refuse_le_double_et_se_nomme_absent() {
    let modele = une_machine_rendue(
        "grenier",
        Capacites {
            annonce: true,
            lecture: true,
        },
        true,
    );
    let bon = encoder_machine(&modele);
    let texte = core::str::from_utf8(&bon).unwrap().to_owned();

    let morceaux = [
        (
            format!(r#""machine":"{}""#, modele.machine.texte().as_str()),
            "machine",
        ),
        (r#""nom":"grenier""#.to_owned(), "nom"),
        (
            r#""capacites":["annonce","lecture"]"#.to_owned(),
            "capacites",
        ),
        (r#""cle":"enrolee""#.to_owned(), "cle"),
    ];
    for (morceau, nom) in morceaux {
        let double = texte.replacen(&morceau, &format!("{morceau},{morceau}"), 1);
        assert!(
            matches!(
                MachineRendue::decoder(double.as_bytes()),
                Err(Erreur::ChampEnDouble { .. })
            ),
            "{double}"
        );
        let ampute = if texte.contains(&format!(",{morceau}")) {
            texte.replacen(&format!(",{morceau}"), "", 1)
        } else {
            texte.replacen(&format!("{morceau},"), "", 1)
        };
        assert_eq!(
            MachineRendue::decoder(ampute.as_bytes()),
            Err(Erreur::ChampManquant { nom }),
            "{ampute}"
        );
    }
}

#[test]
fn un_tampon_trop_petit_se_dit_pour_une_machine_rendue() {
    let mut sortie = [0_u8; 8];
    assert_eq!(
        une_machine_rendue("grenier", Capacites::default(), true).encoder(&mut sortie),
        Err(Erreur::TamponTropPetit)
    );
}

// ── Ce qu'une autorisation donne à voir : une machine ───────────────────────

use asl_api::corps::MachineVue;

/// Encode une machine vue, et rend les octets.
fn encoder_vue(quoi: &MachineVue<'_>) -> Vec<u8> {
    let mut sortie = vec![0_u8; CORPS_MAX];
    let combien = quoi.encoder(&mut sortie).expect("elle s'encode");
    sortie.truncate(combien);
    sortie
}

/// Une machine vue, reproductible.
fn une_machine_vue(nom: &str) -> MachineVue<'_> {
    MachineVue {
        machine: Identifiant::depuis_entropie(Genre::Machine, [0x66; 16]),
        nom,
        alias: None,
    }
}

#[test]
fn une_machine_vue_fait_l_aller_et_le_retour() {
    for nom in ["grenier", "nas", "Mac « du bureau » 🖥"] {
        let avant = une_machine_vue(nom);
        let octets = encoder_vue(&avant);
        let texte = core::str::from_utf8(&octets).unwrap();
        assert!(
            texte.ends_with(&format!(r#","nom":"{nom}"}}"#))
                && texte.starts_with(r#"{"machine":"m-"#),
            "{texte}"
        );
        // **L'IDENTIFIANT ET LE NOM, ET RIEN D'AUTRE** : ni capacités, ni clé.
        assert!(
            !texte.contains("capacites") && !texte.contains("cle"),
            "{texte}"
        );
        let apres = MachineVue::decoder(&octets).expect("elle se relit");
        assert_eq!(apres, avant, "{nom}");
        assert_eq!(encoder_vue(&apres), octets, "écriture non canonique");
    }
}

#[test]
fn une_machine_vue_refuse_ce_qu_il_faut() {
    let bon = encoder_vue(&une_machine_vue("grenier"));
    let texte = core::str::from_utf8(&bon).unwrap().to_owned();
    let machine = Identifiant::depuis_entropie(Genre::Machine, [0x66; 16]);

    // Champs manquants, nommés.
    assert_eq!(
        MachineVue::decoder(texte.replacen(r#","nom":"grenier""#, "", 1).as_bytes()),
        Err(Erreur::ChampManquant { nom: "nom" })
    );
    assert_eq!(
        MachineVue::decoder(
            texte
                .replacen(
                    &format!(r#""machine":"{}","#, machine.texte().as_str()),
                    "",
                    1
                )
                .as_bytes()
        ),
        Err(Erreur::ChampManquant { nom: "machine" })
    );
    // En double — chacun des deux champs —, inconnu, mauvais genre, nom vide,
    // nom trop long.
    for morceau in [
        format!(r#""machine":"{}""#, machine.texte().as_str()),
        r#""nom":"grenier""#.to_owned(),
    ] {
        let double = texte.replacen(&morceau, &format!("{morceau},{morceau}"), 1);
        assert!(
            matches!(
                MachineVue::decoder(double.as_bytes()),
                Err(Erreur::ChampEnDouble { .. })
            ),
            "{double}"
        );
    }
    assert!(matches!(
        MachineVue::decoder(
            texte
                .replacen(r#"{"machine":"#, r#"{"cle":"x","machine":"#, 1)
                .as_bytes()
        ),
        Err(Erreur::ChampInconnu { .. })
    ));
    let appareil = Identifiant::depuis_entropie(Genre::Appareil, [0x66; 16]);
    assert!(matches!(
        MachineVue::decoder(
            texte
                .replacen(machine.texte().as_str(), appareil.texte().as_str(), 1)
                .as_bytes()
        ),
        Err(Erreur::IdentifiantInvalide { .. })
    ));
    assert_eq!(
        MachineVue::decoder(
            texte
                .replacen(r#""nom":"grenier""#, r#""nom":"""#, 1)
                .as_bytes()
        ),
        Err(Erreur::NomVide)
    );
    let trop = "n".repeat(NOM_MACHINE_MAX + 1);
    assert_eq!(
        MachineVue::decoder(
            texte
                .replacen(r#""nom":"grenier""#, &format!(r#""nom":"{trop}""#), 1)
                .as_bytes()
        ),
        Err(Erreur::NomTropLong {
            obtenue: NOM_MACHINE_MAX + 1
        })
    );
    // Les formes cassées.
    for brut in [
        b"".as_slice(),
        b"[]",
        b"{",
        br#"{"machine":}"#,
        br#"{"machine" "x"}"#,
    ] {
        assert!(MachineVue::decoder(brut).is_err(), "{brut:?}");
    }
    let mut trop = bon.clone();
    trop.extend_from_slice(b"!!!");
    assert!(MachineVue::decoder(&trop).is_err());
    let mal_ferme = texte.replacen(r#""nom":"grenier"}"#, r#""nom":"grenier" x"#, 1);
    assert!(
        MachineVue::decoder(mal_ferme.as_bytes()).is_err(),
        "{mal_ferme}"
    );
    // Un tampon trop petit se dit.
    let mut sortie = [0_u8; 8];
    assert_eq!(
        une_machine_vue("grenier").encoder(&mut sortie),
        Err(Erreur::TamponTropPetit)
    );
}

// ── Ce qu'une liste d'appareils rend ────────────────────────────────────────

/// Encode un appareil rendu, et rend les octets.
fn encoder_appareil(quoi: &AppareilRendu) -> Vec<u8> {
    let mut sortie = vec![0_u8; CORPS_MAX];
    let combien = quoi.encoder(&mut sortie).expect("il s'encode");
    sortie.truncate(combien);
    sortie
}

/// Un appareil rendu, reproductible, qui ne s'est pas décrit.
fn un_appareil_rendu(attestation: AttestationRendue, revoque: bool) -> AppareilRendu<'static> {
    AppareilRendu {
        appareil: Identifiant::depuis_entropie(Genre::Appareil, [0x55; 16]),
        attestation,
        revoque,
        description: None,
    }
}

/// Le même, qui s'est décrit.
fn un_appareil_decrit(systeme: Systeme, modele: &str) -> AppareilRendu<'_> {
    AppareilRendu {
        description: Some(DescriptionAppareil { systeme, modele }),
        ..un_appareil_rendu(AttestationRendue::Apple, false)
    }
}

#[test]
fn un_appareil_rendu_fait_l_aller_et_le_retour() {
    for attestation in [
        AttestationRendue::Aucune,
        AttestationRendue::Apple,
        AttestationRendue::Android,
        AttestationRendue::Invitation,
        AttestationRendue::Attendue,
    ] {
        for revoque in [false, true] {
            let avant = un_appareil_rendu(attestation, revoque);
            let octets = encoder_appareil(&avant);
            let apres = AppareilRendu::decoder(&octets).expect("il se relit");
            assert_eq!(apres, avant, "{attestation:?} révoqué={revoque}");
            assert_eq!(encoder_appareil(&apres), octets, "écriture non canonique");
        }
    }
}

#[test]
fn une_revocation_d_appareil_se_lit_dans_la_liste() {
    // **L'ÉCRAN QU'ON REGARDE APRÈS AVOIR PERDU UN TÉLÉPHONE.** Un appareil
    // révoqué reste rendu, et le dit.
    let vif = encoder_appareil(&un_appareil_rendu(AttestationRendue::Apple, false));
    let mort = encoder_appareil(&un_appareil_rendu(AttestationRendue::Apple, true));
    assert!(
        core::str::from_utf8(&vif)
            .unwrap()
            .contains(r#""revoque":false"#)
    );
    assert!(
        core::str::from_utf8(&mort)
            .unwrap()
            .contains(r#""revoque":true"#)
    );
    assert_ne!(vif, mort);
}

#[test]
fn une_attestation_inconnue_est_refusee() {
    let bon = encoder_appareil(&un_appareil_rendu(AttestationRendue::Apple, false));
    let texte = core::str::from_utf8(&bon).unwrap();
    let faux = texte.replacen(
        r#""attestation":"apple""#,
        r#""attestation":"microsoft""#,
        1,
    );
    assert!(matches!(
        AppareilRendu::decoder(faux.as_bytes()),
        Err(Erreur::JsonAttendu { .. })
    ));
}

#[test]
fn un_appareil_rendu_a_ses_champs_manquants_nommes() {
    for (retire, nom) in [
        (r#","revoque":false"#, "revoque"),
        (r#","attestation":"apple""#, "attestation"),
    ] {
        let bon = encoder_appareil(&un_appareil_rendu(AttestationRendue::Apple, false));
        let texte = core::str::from_utf8(&bon).unwrap();
        let ampute = texte.replacen(retire, "", 1);
        assert_eq!(
            AppareilRendu::decoder(ampute.as_bytes()),
            Err(Erreur::ChampManquant { nom }),
            "{ampute}"
        );
    }
}

#[test]
fn un_champ_d_appareil_rendu_en_double_est_refuse() {
    let bon = encoder_appareil(&un_appareil_rendu(AttestationRendue::Apple, false));
    let texte = core::str::from_utf8(&bon).unwrap();
    let faux = texte.replacen(
        r#""revoque":false"#,
        r#""revoque":false,"revoque":false"#,
        1,
    );
    assert!(matches!(
        AppareilRendu::decoder(faux.as_bytes()),
        Err(Erreur::ChampEnDouble { .. })
    ));
}

#[test]
fn un_champ_d_appareil_rendu_inconnu_est_refuse() {
    let bon = encoder_appareil(&un_appareil_rendu(AttestationRendue::Apple, false));
    let texte = core::str::from_utf8(&bon).unwrap();
    let faux = texte.replacen(r#"{"appareil":"#, r#"{"xyz":"z","appareil":"#, 1);
    assert!(matches!(
        AppareilRendu::decoder(faux.as_bytes()),
        Err(Erreur::ChampInconnu { .. })
    ));
}

#[test]
fn un_appareil_rendu_veut_un_genre_d_appareil() {
    let bon = encoder_appareil(&un_appareil_rendu(AttestationRendue::Apple, false));
    let texte = core::str::from_utf8(&bon).unwrap();
    let appareil = Identifiant::depuis_entropie(Genre::Appareil, [0x55; 16]);
    let machine = Identifiant::depuis_entropie(Genre::Machine, [0x55; 16]);
    let faux = texte.replacen(appareil.texte().as_str(), machine.texte().as_str(), 1);
    assert!(matches!(
        AppareilRendu::decoder(faux.as_bytes()),
        Err(Erreur::IdentifiantInvalide { .. })
    ));
}

#[test]
fn un_appareil_rendu_refuse_chaque_forme_cassee() {
    let modele = un_appareil_rendu(AttestationRendue::Apple, false);
    let bon = encoder_appareil(&modele);
    let texte = core::str::from_utf8(&bon).unwrap().to_owned();

    for brut in [
        b"".as_slice(),
        b"[]",
        b"{",
        br#"{"appareil":}"#,
        br#"{"appareil" "x"}"#,
    ] {
        assert!(AppareilRendu::decoder(brut).is_err(), "{brut:?}");
    }

    for (avant, apres) in [
        (r#""attestation":"apple""#, r#""attestation":123"#),
        (r#""revoque":false"#, r#""revoque":123"#),
    ] {
        let faux = texte.replacen(avant, apres, 1);
        assert!(AppareilRendu::decoder(faux.as_bytes()).is_err(), "{faux}");
    }

    let mut trop = bon.clone();
    trop.extend_from_slice(b"!!!");
    assert!(AppareilRendu::decoder(&trop).is_err());
    let mal_ferme = texte.replacen(r#""revoque":false}"#, r#""revoque":false x"#, 1);
    assert!(
        AppareilRendu::decoder(mal_ferme.as_bytes()).is_err(),
        "{mal_ferme}"
    );
}

#[test]
fn chaque_champ_d_appareil_rendu_refuse_le_double_et_se_nomme_absent() {
    let modele = un_appareil_rendu(AttestationRendue::Apple, false);
    let bon = encoder_appareil(&modele);
    let texte = core::str::from_utf8(&bon).unwrap().to_owned();

    let morceaux = [
        (
            format!(r#""appareil":"{}""#, modele.appareil.texte().as_str()),
            "appareil",
        ),
        (r#""attestation":"apple""#.to_owned(), "attestation"),
        (r#""revoque":false"#.to_owned(), "revoque"),
    ];
    for (morceau, nom) in morceaux {
        let double = texte.replacen(&morceau, &format!("{morceau},{morceau}"), 1);
        assert!(
            matches!(
                AppareilRendu::decoder(double.as_bytes()),
                Err(Erreur::ChampEnDouble { .. })
            ),
            "{double}"
        );
        let ampute = if texte.contains(&format!(",{morceau}")) {
            texte.replacen(&format!(",{morceau}"), "", 1)
        } else {
            texte.replacen(&format!("{morceau},"), "", 1)
        };
        assert_eq!(
            AppareilRendu::decoder(ampute.as_bytes()),
            Err(Erreur::ChampManquant { nom }),
            "{ampute}"
        );
    }
}

#[test]
fn un_tampon_trop_petit_se_dit_pour_un_appareil_rendu() {
    let mut sortie = [0_u8; 8];
    assert_eq!(
        un_appareil_rendu(AttestationRendue::Apple, false).encoder(&mut sortie),
        Err(Erreur::TamponTropPetit)
    );
}

#[test]
fn un_appareil_decrit_rend_sa_plateforme_et_son_modele() {
    // **ABSENTS TANT QU'ILS N'ONT PAS ÉTÉ POSÉS**, présents ensemble après.
    let muet = encoder_appareil(&un_appareil_rendu(AttestationRendue::Apple, false));
    let texte = core::str::from_utf8(&muet).unwrap();
    assert!(
        !texte.contains("plateforme") && !texte.contains("modele"),
        "{texte}"
    );

    for (systeme, modele) in [
        (Systeme::Ios, "iPhone 17"),
        (Systeme::Android, "Pixel 9"),
        (Systeme::Macos, "MacBook Pro (2019)"),
        // Le modèle est du texte libre : les accents et les émoji y passent.
        (Systeme::Macos, "MacBook « été » 📱"),
    ] {
        let avant = un_appareil_decrit(systeme, modele);
        let octets = encoder_appareil(&avant);
        let texte = core::str::from_utf8(&octets).unwrap();
        assert!(
            texte.ends_with(&format!(
                r#","plateforme":"{}","modele":"{modele}"}}"#,
                systeme.mot()
            )),
            "{texte}"
        );
        let apres = AppareilRendu::decoder(&octets).expect("il se relit");
        assert_eq!(apres, avant, "{systeme:?}");
        assert_eq!(encoder_appareil(&apres), octets, "écriture non canonique");
    }
}

#[test]
fn une_description_rendue_va_par_deux() {
    // Une plate-forme sans modèle, ou l'inverse, n'est pas « à moitié décrit » :
    // c'est un objet qu'on ne saurait pas afficher.
    let bon = encoder_appareil(&un_appareil_decrit(Systeme::Ios, "iPhone 17"));
    let texte = core::str::from_utf8(&bon).unwrap();
    assert_eq!(
        AppareilRendu::decoder(texte.replacen(r#","modele":"iPhone 17""#, "", 1).as_bytes()),
        Err(Erreur::ChampManquant { nom: "modele" })
    );
    assert_eq!(
        AppareilRendu::decoder(texte.replacen(r#","plateforme":"ios""#, "", 1).as_bytes()),
        Err(Erreur::ChampManquant { nom: "plateforme" })
    );
    // Et chacun refuse le double.
    for morceau in [r#""plateforme":"ios""#, r#""modele":"iPhone 17""#] {
        let double = texte.replacen(morceau, &format!("{morceau},{morceau}"), 1);
        assert!(
            matches!(
                AppareilRendu::decoder(double.as_bytes()),
                Err(Erreur::ChampEnDouble { .. })
            ),
            "{double}"
        );
    }
}

#[test]
fn une_description_rendue_refuse_ce_que_le_verbe_refuse() {
    let bon = encoder_appareil(&un_appareil_decrit(Systeme::Ios, "iPhone 17"));
    let texte = core::str::from_utf8(&bon).unwrap();
    assert!(matches!(
        AppareilRendu::decoder(
            texte
                .replacen(r#""plateforme":"ios""#, r#""plateforme":"windows""#, 1)
                .as_bytes()
        ),
        Err(Erreur::JsonAttendu {
            attendu: "ios, android ou macos",
            ..
        })
    ));
    assert_eq!(
        AppareilRendu::decoder(
            texte
                .replacen(r#""modele":"iPhone 17""#, r#""modele":"""#, 1)
                .as_bytes()
        ),
        Err(Erreur::NomVide)
    );
    let trop = "m".repeat(NOM_MACHINE_MAX + 1);
    assert_eq!(
        AppareilRendu::decoder(
            texte
                .replacen(
                    r#""modele":"iPhone 17""#,
                    &format!(r#""modele":"{trop}""#),
                    1
                )
                .as_bytes()
        ),
        Err(Erreur::NomTropLong {
            obtenue: NOM_MACHINE_MAX + 1
        })
    );
    // Un modèle n'est pas un nombre, et une plate-forme non plus.
    for (avant, apres) in [
        (r#""modele":"iPhone 17""#, r#""modele":17"#),
        (r#""plateforme":"ios""#, r#""plateforme":1"#),
    ] {
        let faux = texte.replacen(avant, apres, 1);
        assert!(AppareilRendu::decoder(faux.as_bytes()).is_err(), "{faux}");
    }
}

// ── Créer un compte, avec preuve et attestation ─────────────────────────────

mod compte {
    use asl_api::corps::{
        ATTESTATION_MAX, CLE_APPAREIL_OCTETS, COMPTE_CORPS_MAX, COMPTE_PREFIXE_OCTETS,
        CreationDeCompte, PREUVE_APPAREIL_OCTETS, PlateformeAttestation,
    };
    use asl_proto::Erreur;

    /// Un corps : plate-forme, clé, preuve, puis l'attestation.
    fn corps(plateforme: u8, attestation: &[u8]) -> Vec<u8> {
        let mut octets = vec![plateforme];
        octets.extend_from_slice(&[0xC1; CLE_APPAREIL_OCTETS]);
        octets.extend_from_slice(&[0x52; PREUVE_APPAREIL_OCTETS]);
        octets.extend_from_slice(attestation);
        octets
    }

    #[test]
    fn un_corps_avec_attestation_se_lit_et_isole_ses_tranches() {
        let octets = corps(1, &[0xA5, 0x01, 0x02]);
        let lu = CreationDeCompte::decoder(&octets).expect("il se lit");
        assert_eq!(lu.plateforme, PlateformeAttestation::Apple);
        assert_eq!(lu.cle, &[0xC1; CLE_APPAREIL_OCTETS]);
        assert_eq!(lu.preuve, &[0x52; PREUVE_APPAREIL_OCTETS]);
        assert_eq!(lu.attestation, &[0xA5, 0x01, 0x02]);
    }

    #[test]
    fn les_trois_plateformes_se_lisent() {
        assert_eq!(
            CreationDeCompte::decoder(&corps(0, &[]))
                .unwrap()
                .plateforme,
            PlateformeAttestation::Aucune
        );
        assert_eq!(
            CreationDeCompte::decoder(&corps(1, &[9]))
                .unwrap()
                .plateforme,
            PlateformeAttestation::Apple
        );
        assert_eq!(
            CreationDeCompte::decoder(&corps(2, &[9]))
                .unwrap()
                .plateforme,
            PlateformeAttestation::Android
        );
        // **DIX OCTETS POUR L'INVITATION** : c'est un code, et un code a une
        // forme (`protocole.md` §2.2). Les deux autres portent une chaîne de
        // certificats, dont la longueur n'est pas connue.
        assert_eq!(
            CreationDeCompte::decoder(&corps(3, b"4K9M2P7R1T"))
                .unwrap()
                .plateforme,
            PlateformeAttestation::Invitation
        );
    }

    #[test]
    fn une_invitation_fait_exactement_dix_octets() {
        // Trop court, trop long, absent : le corps est mal formé, et c'est un
        // `400` — pas un refus d'autorisation. L'étage 3 ne doit jamais
        // recevoir dix-neuf octets et en lire dix.
        assert!(matches!(
            CreationDeCompte::decoder(&corps(3, b"4K9M2")),
            Err(Erreur::AttestationInattendue { obtenue: 5 })
        ));
        assert!(matches!(
            CreationDeCompte::decoder(&corps(3, b"4K9M2P7R1TZ")),
            Err(Erreur::AttestationInattendue { obtenue: 11 })
        ));
        assert!(matches!(
            CreationDeCompte::decoder(&corps(3, &[])),
            Err(Erreur::AttestationManquante)
        ));
        // Et les autres plates-formes ne sont pas bornées par cette règle :
        // une chaîne d'un octet reste lisible, c'est l'étage 3 qui la juge.
        assert!(CreationDeCompte::decoder(&corps(1, &[9])).is_ok());
        assert!(CreationDeCompte::decoder(&corps(2, &[9])).is_ok());
    }

    #[test]
    fn le_codec_fait_l_aller_retour() {
        for (plateforme, attestation) in [
            (PlateformeAttestation::Aucune, &[][..]),
            (PlateformeAttestation::Apple, &[0xA5, 1, 2, 3][..]),
            (PlateformeAttestation::Android, &[0xFF; 500][..]),
            (PlateformeAttestation::Invitation, &[0x41; 10][..]),
        ] {
            let objet = CreationDeCompte {
                plateforme,
                cle: &[0x07; CLE_APPAREIL_OCTETS],
                preuve: &[0x08; PREUVE_APPAREIL_OCTETS],
                attestation,
            };
            let mut tampon = [0_u8; COMPTE_CORPS_MAX];
            let n = objet.encoder(&mut tampon).expect("il s'écrit");
            assert_eq!(CreationDeCompte::decoder(&tampon[..n]), Ok(objet));
        }
    }

    #[test]
    fn un_corps_plus_court_que_le_prefixe_est_refuse() {
        let court = corps(0, &[]);
        assert_eq!(court.len(), COMPTE_PREFIXE_OCTETS);
        assert_eq!(
            CreationDeCompte::decoder(&court[..COMPTE_PREFIXE_OCTETS - 1]),
            Err(Erreur::CorpsTropCourt {
                obtenue: COMPTE_PREFIXE_OCTETS - 1,
                attendue: COMPTE_PREFIXE_OCTETS
            })
        );
        assert_eq!(
            CreationDeCompte::decoder(&[]),
            Err(Erreur::CorpsTropCourt {
                obtenue: 0,
                attendue: COMPTE_PREFIXE_OCTETS
            })
        );
    }

    #[test]
    fn un_corps_juste_au_prefixe_est_un_compte_sans_attestation() {
        // Exactement le préfixe, plate-forme 0 : c'est un corps valide, et
        // l'attestation est vide.
        let octets = corps(0, &[]);
        let lu = CreationDeCompte::decoder(&octets).expect("valide");
        assert!(lu.attestation.is_empty());
        assert_eq!(lu.plateforme, PlateformeAttestation::Aucune);
    }

    #[test]
    fn un_corps_trop_long_est_refuse_sans_etre_lu() {
        let trop = corps(1, &vec![0xEE; ATTESTATION_MAX + 1]);
        assert_eq!(trop.len(), COMPTE_CORPS_MAX + 1);
        assert_eq!(
            CreationDeCompte::decoder(&trop),
            Err(Erreur::CorpsTropLong {
                obtenue: COMPTE_CORPS_MAX + 1,
                maximum: COMPTE_CORPS_MAX
            })
        );
        // Juste à la borne, il passe.
        let borne = corps(1, &vec![0xEE; ATTESTATION_MAX]);
        assert!(CreationDeCompte::decoder(&borne).is_ok());
    }

    #[test]
    fn une_plateforme_inconnue_est_refusee() {
        for octet in [4_u8, 5, 200, 255] {
            assert_eq!(
                CreationDeCompte::decoder(&corps(octet, &[9])),
                Err(Erreur::PlateformeInconnue { octet })
            );
        }
    }

    #[test]
    fn une_attestation_derriere_aucune_est_refusee() {
        // La place exacte où l'on glisse des octets que personne ne lit.
        assert_eq!(
            CreationDeCompte::decoder(&corps(0, &[0x01])),
            Err(Erreur::AttestationInattendue { obtenue: 1 })
        );
        assert_eq!(
            CreationDeCompte::decoder(&corps(0, &[0xAA; 42])),
            Err(Erreur::AttestationInattendue { obtenue: 42 })
        );
    }

    #[test]
    fn une_plateforme_declaree_sans_attestation_est_refusee() {
        assert_eq!(
            CreationDeCompte::decoder(&corps(1, &[])),
            Err(Erreur::AttestationManquante)
        );
        assert_eq!(
            CreationDeCompte::decoder(&corps(2, &[])),
            Err(Erreur::AttestationManquante)
        );
    }

    #[test]
    fn l_encodeur_refuse_ce_que_le_decodeur_refuserait() {
        // Une clé de mauvaise taille.
        let mauvais = CreationDeCompte {
            plateforme: PlateformeAttestation::Aucune,
            cle: &[0; CLE_APPAREIL_OCTETS - 1],
            preuve: &[0; PREUVE_APPAREIL_OCTETS],
            attestation: &[],
        };
        let mut tampon = [0_u8; COMPTE_CORPS_MAX];
        assert!(matches!(
            mauvais.encoder(&mut tampon),
            Err(Erreur::CorpsTropCourt { .. })
        ));
        // Aucune, mais une attestation quand même.
        let incoherent = CreationDeCompte {
            plateforme: PlateformeAttestation::Aucune,
            cle: &[0; CLE_APPAREIL_OCTETS],
            preuve: &[0; PREUVE_APPAREIL_OCTETS],
            attestation: &[1],
        };
        assert!(matches!(
            incoherent.encoder(&mut tampon),
            Err(Erreur::AttestationInattendue { obtenue: 1 })
        ));
        // Apple, mais rien.
        let vide = CreationDeCompte {
            plateforme: PlateformeAttestation::Apple,
            cle: &[0; CLE_APPAREIL_OCTETS],
            preuve: &[0; PREUVE_APPAREIL_OCTETS],
            attestation: &[],
        };
        assert_eq!(vide.encoder(&mut tampon), Err(Erreur::AttestationManquante));
    }

    #[test]
    fn l_encodeur_refuse_une_attestation_demesuree() {
        // Un objet construit à la main peut porter une attestation plus grande
        // que ce que le fil admet : l'encodeur la refuse avant d'écrire, même
        // dans un tampon assez grand.
        let enorme = vec![0xEE; ATTESTATION_MAX + 1];
        let objet = CreationDeCompte {
            plateforme: PlateformeAttestation::Apple,
            cle: &[0x07; CLE_APPAREIL_OCTETS],
            preuve: &[0x08; PREUVE_APPAREIL_OCTETS],
            attestation: &enorme,
        };
        let mut tampon = vec![0_u8; COMPTE_CORPS_MAX + 64];
        assert_eq!(
            objet.encoder(&mut tampon),
            Err(Erreur::CorpsTropLong {
                obtenue: COMPTE_CORPS_MAX + 1,
                maximum: COMPTE_CORPS_MAX
            })
        );
    }

    #[test]
    fn l_encodeur_refuse_un_tampon_trop_petit() {
        let objet = CreationDeCompte {
            plateforme: PlateformeAttestation::Apple,
            cle: &[0x07; CLE_APPAREIL_OCTETS],
            preuve: &[0x08; PREUVE_APPAREIL_OCTETS],
            attestation: &[0xA5, 1, 2],
        };
        let mut minuscule = [0_u8; 10];
        assert_eq!(objet.encoder(&mut minuscule), Err(Erreur::TamponTropPetit));
    }

    #[test]
    fn chaque_faute_a_sa_phrase() {
        let fautes = [
            Erreur::CorpsTropCourt {
                obtenue: 5,
                attendue: 98,
            },
            Erreur::CorpsTropLong {
                obtenue: 9000,
                maximum: COMPTE_CORPS_MAX,
            },
            Erreur::PlateformeInconnue { octet: 7 },
            Erreur::AttestationInattendue { obtenue: 3 },
            Erreur::AttestationManquante,
            Erreur::PointRefuse {
                regle: "pas de fragment",
            },
        ];
        for faute in fautes {
            assert!(!faute.to_string().is_empty());
        }
    }
}

// ── Ce qu'une liste de services rend ────────────────────────────────────────

use asl_api::corps::{ServiceEtat, ServiceRendu};

/// Encode un service rendu, et rend les octets.
fn encoder_service(quoi: &ServiceRendu) -> Vec<u8> {
    let mut sortie = vec![0_u8; CORPS_MAX];
    let combien = quoi.encoder(&mut sortie).expect("il s'encode");
    sortie.truncate(combien);
    sortie
}

/// L'identifiant de service dont ces tests se servent.
fn un_service() -> Identifiant {
    Identifiant::depuis_entropie(Genre::Service, [0x55; 16])
}

#[test]
fn un_service_vivant_porte_son_objet_d_annonce_verbatim() {
    // L'objet d'annonce est réémis TEL QUEL : c'est le serveur qui l'a produit
    // par `Reponse::encoder`, et le réécrire ici l'aurait dupliqué.
    let annonce = br#"{"service":"s-x","joignabilite":[]}"#;
    let rendu = ServiceRendu {
        service: un_service(),
        nom: "grenier-http",
        etat: ServiceEtat::Annonce { annonce },
        sonde: None,
    };
    let octets = encoder_service(&rendu);
    let texte = core::str::from_utf8(&octets).unwrap();
    assert_eq!(
        texte,
        format!(
            r#"{{"service":"{}","nom":"grenier-http","etat":"annonce","annonce":{{"service":"s-x","joignabilite":[]}}}}"#,
            un_service().texte().as_str(),
        )
    );
}

#[test]
fn un_service_parti_dit_si_le_depart_fut_volontaire() {
    // Volontaire connu (true/false) ou perdu (null) : les trois se rendent, et
    // se distinguent.
    for (volontaire, mot) in [(Some(true), "true"), (Some(false), "false"), (None, "null")] {
        let rendu = ServiceRendu {
            service: un_service(),
            nom: "nas",
            etat: ServiceEtat::Parti { volontaire },
            sonde: None,
        };
        let octets = encoder_service(&rendu);
        let texte = core::str::from_utf8(&octets).unwrap();
        assert_eq!(
            texte,
            format!(
                r#"{{"service":"{}","nom":"nas","etat":"parti","volontaire":{mot}}}"#,
                un_service().texte().as_str(),
            ),
            "volontaire={volontaire:?}"
        );
    }
}

#[test]
fn un_tampon_trop_petit_se_dit_pour_un_service_rendu() {
    let rendu = ServiceRendu {
        service: un_service(),
        nom: "nas",
        etat: ServiceEtat::Parti { volontaire: None },
        sonde: None,
    };
    let mut minuscule = [0_u8; 8];
    assert_eq!(rendu.encoder(&mut minuscule), Err(Erreur::TamponTropPetit));
}

#[test]
fn un_service_federe_dit_d_ou_vient_sa_sonde() {
    use asl_api::corps::SondeFederee;
    let membre = asl_id::Identifiant::depuis_entropie(asl_id::Genre::Annuaire, [7; 16]);
    for locale in [true, false] {
        let rendu = ServiceRendu {
            service: un_service(),
            nom: "depot",
            etat: ServiceEtat::Parti { volontaire: None },
            sonde: Some(SondeFederee {
                par: membre,
                locale,
            }),
        };
        let octets = encoder_service(&rendu);
        let texte = core::str::from_utf8(&octets).unwrap();
        assert!(
            texte.ends_with(&format!(
                ",\"volontaire\":null,\"sonde_par\":\"{}\",\"sonde_locale\":{locale}}}",
                membre.texte().as_str()
            )),
            "{texte}"
        );
    }
}

// ── Attester un appareil qui rejoint ────────────────────────────────────────

mod attestation {
    use asl_api::corps::{
        ATTESTATION_CORPS_MAX, ATTESTATION_MAX, ATTESTATION_PREFIXE_OCTETS, AttestationDAppareil,
        PREUVE_APPAREIL_OCTETS, PlateformeAttestation,
    };
    use asl_id::{Genre, Identifiant};
    use asl_proto::Erreur;

    /// Un corps : genre, entropie, preuve, plate-forme, puis la chaîne.
    fn corps(genre: u8, plateforme: u8, attestation: &[u8]) -> Vec<u8> {
        let mut octets = vec![genre];
        octets.extend_from_slice(&[0x5A; 16]);
        octets.extend_from_slice(&[0x52; PREUVE_APPAREIL_OCTETS]);
        octets.push(plateforme);
        octets.extend_from_slice(attestation);
        octets
    }

    #[test]
    fn un_corps_avec_chaine_se_lit_et_isole_ses_tranches() {
        let octets = corps(b'a', 2, &[0x30, 0x82, 0x01]);
        let lu = AttestationDAppareil::decoder(&octets).expect("il se lit");
        assert_eq!(lu.appareil.genre(), Genre::Appareil);
        assert_eq!(lu.appareil.octets(), &[0x5A; 16]);
        assert_eq!(lu.preuve, &[0x52; PREUVE_APPAREIL_OCTETS]);
        assert_eq!(lu.plateforme, PlateformeAttestation::Android);
        assert_eq!(lu.attestation, &[0x30, 0x82, 0x01]);
    }

    #[test]
    fn le_codec_fait_l_aller_retour() {
        for (plateforme, attestation) in [
            (PlateformeAttestation::Aucune, &[][..]),
            (PlateformeAttestation::Apple, &[0xA5, 1, 2, 3][..]),
            (PlateformeAttestation::Android, &[0xFF; 500][..]),
            (PlateformeAttestation::Invitation, &[0x41; 10][..]),
        ] {
            let objet = AttestationDAppareil {
                appareil: Identifiant::depuis_entropie(Genre::Appareil, [0x11; 16]),
                preuve: &[0x08; PREUVE_APPAREIL_OCTETS],
                plateforme,
                attestation,
            };
            let mut tampon = [0_u8; ATTESTATION_CORPS_MAX];
            let n = objet.encoder(&mut tampon).expect("il s'écrit");
            assert_eq!(AttestationDAppareil::decoder(&tampon[..n]), Ok(objet));
        }
    }

    #[test]
    fn le_genre_est_exige_et_c_est_a() {
        // Une machine, une racine, une majuscule : aucun n'est un appareil.
        for genre in [b'm', b'n', b'A', 0, 0xFF] {
            assert_eq!(
                AttestationDAppareil::decoder(&corps(genre, 0, &[])),
                Err(Erreur::IdentifiantInvalide { position: 0 }),
                "{genre:#x}"
            );
        }
    }

    #[test]
    fn l_encodeur_refuse_un_identifiant_qui_n_est_pas_un_appareil() {
        let objet = AttestationDAppareil {
            appareil: Identifiant::depuis_entropie(Genre::Machine, [0x11; 16]),
            preuve: &[0x08; PREUVE_APPAREIL_OCTETS],
            plateforme: PlateformeAttestation::Aucune,
            attestation: &[],
        };
        let mut tampon = [0_u8; ATTESTATION_CORPS_MAX];
        assert_eq!(
            objet.encoder(&mut tampon),
            Err(Erreur::IdentifiantInvalide { position: 0 })
        );
    }

    #[test]
    fn un_corps_plus_court_que_le_prefixe_est_refuse() {
        let court = corps(b'a', 0, &[]);
        assert_eq!(court.len(), ATTESTATION_PREFIXE_OCTETS);
        assert_eq!(
            AttestationDAppareil::decoder(&court[..ATTESTATION_PREFIXE_OCTETS - 1]),
            Err(Erreur::CorpsTropCourt {
                obtenue: ATTESTATION_PREFIXE_OCTETS - 1,
                attendue: ATTESTATION_PREFIXE_OCTETS
            })
        );
    }

    #[test]
    fn un_corps_trop_long_est_refuse_sans_etre_lu() {
        let trop = corps(b'a', 2, &vec![0xEE; ATTESTATION_MAX + 1]);
        assert_eq!(
            AttestationDAppareil::decoder(&trop),
            Err(Erreur::CorpsTropLong {
                obtenue: ATTESTATION_CORPS_MAX + 1,
                maximum: ATTESTATION_CORPS_MAX
            })
        );
        let borne = corps(b'a', 2, &vec![0xEE; ATTESTATION_MAX]);
        assert!(AttestationDAppareil::decoder(&borne).is_ok());
    }

    #[test]
    fn la_plateforme_et_la_chaine_vont_ensemble() {
        assert_eq!(
            AttestationDAppareil::decoder(&corps(b'a', 9, &[1])),
            Err(Erreur::PlateformeInconnue { octet: 9 })
        );
        assert_eq!(
            AttestationDAppareil::decoder(&corps(b'a', 0, &[1])),
            Err(Erreur::AttestationInattendue { obtenue: 1 })
        );
        for plateforme in [1, 2, 3] {
            assert_eq!(
                AttestationDAppareil::decoder(&corps(b'a', plateforme, &[])),
                Err(Erreur::AttestationManquante)
            );
        }
    }

    #[test]
    fn l_encodeur_refuse_ce_que_le_decodeur_refuserait() {
        let appareil = Identifiant::depuis_entropie(Genre::Appareil, [0x11; 16]);
        let mut tampon = [0_u8; ATTESTATION_CORPS_MAX];
        let courte = AttestationDAppareil {
            appareil,
            preuve: &[0; PREUVE_APPAREIL_OCTETS - 1],
            plateforme: PlateformeAttestation::Aucune,
            attestation: &[],
        };
        assert!(matches!(
            courte.encoder(&mut tampon),
            Err(Erreur::CorpsTropCourt { .. })
        ));
        let incoherent = AttestationDAppareil {
            appareil,
            preuve: &[0; PREUVE_APPAREIL_OCTETS],
            plateforme: PlateformeAttestation::Aucune,
            attestation: &[1],
        };
        assert_eq!(
            incoherent.encoder(&mut tampon),
            Err(Erreur::AttestationInattendue { obtenue: 1 })
        );
        let vide = AttestationDAppareil {
            appareil,
            preuve: &[0; PREUVE_APPAREIL_OCTETS],
            plateforme: PlateformeAttestation::Android,
            attestation: &[],
        };
        assert_eq!(vide.encoder(&mut tampon), Err(Erreur::AttestationManquante));
        let demesuree = AttestationDAppareil {
            appareil,
            preuve: &[0; PREUVE_APPAREIL_OCTETS],
            plateforme: PlateformeAttestation::Android,
            attestation: &[0xEE; ATTESTATION_MAX + 1],
        };
        assert!(matches!(
            demesuree.encoder(&mut tampon),
            Err(Erreur::CorpsTropLong { .. })
        ));
        let juste = AttestationDAppareil {
            appareil,
            preuve: &[0; PREUVE_APPAREIL_OCTETS],
            plateforme: PlateformeAttestation::Android,
            attestation: &[0xEE; 8],
        };
        let mut petit = [0_u8; 10];
        assert_eq!(juste.encoder(&mut petit), Err(Erreur::TamponTropPetit));
    }
}

// ── Les domaines (2026-09-26) ───────────────────────────────────────────────

mod domaines {
    use asl_api::domaine::{
        CreationDeDomaine, DROITS_DU_PROPRIETAIRE, DomaineDetaille, DomaineRendu, DomaineTrouve,
        MachineDeDomaine, PoseDAlias, Rattachement,
    };
    use asl_id::{Genre, Identifiant};
    use asl_proto::Erreur;

    fn un(genre: Genre, graine: u8) -> Identifiant {
        Identifiant::depuis_entropie(genre, [graine; 16])
    }

    #[test]
    fn une_creation_porte_un_alias_ou_rien() {
        assert_eq!(
            CreationDeDomaine::decoder(b""),
            Ok(CreationDeDomaine { alias: None })
        );
        assert_eq!(
            CreationDeDomaine::decoder(b"{}"),
            Ok(CreationDeDomaine { alias: None })
        );
        assert_eq!(
            CreationDeDomaine::decoder(b" { } "),
            Ok(CreationDeDomaine { alias: None })
        );
        assert_eq!(
            CreationDeDomaine::decoder("{\"alias\":\"Maison été\"}".as_bytes()),
            Ok(CreationDeDomaine {
                alias: Some("Maison été")
            })
        );
        assert!(matches!(
            CreationDeDomaine::decoder(b"{\"nom\":\"x\"}"),
            Err(Erreur::ChampInconnu { .. })
        ));
        assert_eq!(
            CreationDeDomaine::decoder(b"{\"alias\":\"\"}"),
            Err(Erreur::NomVide)
        );
        let long = format!("{{\"alias\":\"{}\"}}", "a".repeat(256));
        assert_eq!(
            CreationDeDomaine::decoder(long.as_bytes()),
            Err(Erreur::NomTropLong { obtenue: 256 })
        );
        assert!(CreationDeDomaine::decoder(b"[]").is_err());
        assert!(CreationDeDomaine::decoder(b"{} x").is_err());
        let enorme = vec![b' '; asl_api::corps::CORPS_MAX + 1];
        assert!(matches!(
            CreationDeDomaine::decoder(&enorme),
            Err(Erreur::MessageTropLong { .. })
        ));
    }

    #[test]
    fn une_pose_d_alias_porte_un_alias() {
        assert_eq!(
            PoseDAlias::decoder(b"{\"alias\":\"Maison\"}"),
            Ok(PoseDAlias { alias: "Maison" })
        );
        assert!(matches!(
            PoseDAlias::decoder(b"{\"domaine\":\"Maison\"}"),
            Err(Erreur::ChampInconnu { .. })
        ));
        assert_eq!(
            PoseDAlias::decoder(b"{\"alias\":\"\"}"),
            Err(Erreur::NomVide)
        );
        assert!(PoseDAlias::decoder(b"{}").is_err());
        let enorme = vec![b' '; asl_api::corps::CORPS_MAX + 1];
        assert!(matches!(
            PoseDAlias::decoder(&enorme),
            Err(Erreur::MessageTropLong { .. })
        ));
    }

    #[test]
    fn un_rattachement_porte_un_domaine_et_rien_d_autre() {
        let d = un(Genre::Domaine, 4);
        let corps = format!("{{\"domaine\":\"{}\"}}", d.texte().as_str());
        assert_eq!(
            Rattachement::decoder(corps.as_bytes()),
            Ok(Rattachement { domaine: d })
        );
        let machine = un(Genre::Machine, 4);
        let corps = format!("{{\"domaine\":\"{}\"}}", machine.texte().as_str());
        assert!(matches!(
            Rattachement::decoder(corps.as_bytes()),
            Err(Erreur::IdentifiantInvalide { .. })
        ));
        assert!(matches!(
            Rattachement::decoder(b"{\"machine\":\"x\"}"),
            Err(Erreur::ChampInconnu { .. })
        ));
        let enorme = vec![b' '; asl_api::corps::CORPS_MAX + 1];
        assert!(matches!(
            Rattachement::decoder(&enorme),
            Err(Erreur::MessageTropLong { .. })
        ));
    }

    /// Chaque étape du cadrage refuse ce qui lui manque, pour les trois
    /// corps : ni un deux-points absent, ni une valeur qui n'est pas une
    /// chaîne, ni une virgule de trop, ni un reste après l'objet ne passent.
    #[test]
    fn un_corps_mal_cadre_est_refuse_a_chaque_etape() {
        for corps in [
            &b"{1}"[..],
            b"{\"alias\" x",
            b"{\"alias\":1}",
            b"{\"alias\":\"a\",}",
            b"{\"alias\":\"a\"} x",
        ] {
            assert!(CreationDeDomaine::decoder(corps).is_err(), "{corps:?}");
        }
        for corps in [
            &b"[]"[..],
            b"{\"alias\" x",
            b"{\"alias\":\"a\",}",
            b"{\"alias\":\"a\"} x",
        ] {
            assert!(PoseDAlias::decoder(corps).is_err(), "{corps:?}");
        }
        let d = un(Genre::Domaine, 4);
        let d = d.texte();
        let d = d.as_str();
        for corps in [
            "[]".to_owned(),
            "{1}".to_owned(),
            "{\"domaine\" x".to_owned(),
            "{\"domaine\":1}".to_owned(),
            format!("{{\"domaine\":\"{d}\",}}"),
            format!("{{\"domaine\":\"{d}\"}} x"),
        ] {
            assert!(Rattachement::decoder(corps.as_bytes()).is_err(), "{corps}");
        }
    }

    #[test]
    fn ce_que_l_annuaire_rend_s_ecrit_comme_on_le_lit() {
        let d = un(Genre::Domaine, 1);
        let u = un(Genre::Utilisateur, 2);
        let m = un(Genre::Machine, 3);
        let mut sortie = [0_u8; 1024];

        let rendu = DomaineRendu {
            domaine: d,
            proprietaire: u,
            heberge_par: None,
            alias: Some("Maison"),
            droits: &DROITS_DU_PROPRIETAIRE,
            sorte: None,
            repli_aux_racines: false,
        };
        let combien = rendu.encoder(&mut sortie).unwrap();
        assert_eq!(
            core::str::from_utf8(&sortie[..combien]).unwrap(),
            format!(
                "{{\"domaine\":\"{}\",\"proprietaire\":\"{}\",\"alias\":\"Maison\",\
                 \"heberge_par\":\"racines\",\"droits\":[\"administrer\",\"rattacher\",\
                 \"voir\",\"localiser\"]}}",
                d.texte().as_str(),
                u.texte().as_str()
            )
        );
        // Sans alias, le champ est absent ; sans droit, la liste est vide.
        let combien = DomaineRendu {
            alias: None,
            droits: &[],
            ..rendu
        }
        .encoder(&mut sortie)
        .unwrap();
        let texte = core::str::from_utf8(&sortie[..combien]).unwrap();
        assert!(!texte.contains("alias"), "{texte}");
        assert!(!texte.contains("sorte"), "{texte}");
        assert!(texte.ends_with("\"droits\":[]}"), "{texte}");
        // Le domaine racine dit sa sorte, en dernier (0.39.0, décision 88).
        let combien = DomaineRendu {
            sorte: Some(asl_api::domaine::SORTE_DU_DOMAINE_RACINE),
            ..rendu
        }
        .encoder(&mut sortie)
        .unwrap();
        let texte = core::str::from_utf8(&sortie[..combien]).unwrap();
        assert!(
            texte.ends_with("\"voir\",\"localiser\"],\"sorte\":\"racine\"}"),
            "{texte}"
        );
        // Hébergé par un annuaire local : son `n-…` (0.27.0).
        let n = un(Genre::Annuaire, 4);
        let combien = DomaineRendu {
            heberge_par: Some(n),
            ..rendu
        }
        .encoder(&mut sortie)
        .unwrap();
        let texte = core::str::from_utf8(&sortie[..combien]).unwrap();
        assert!(
            texte.contains(&format!("\"heberge_par\":\"{}\"", n.texte().as_str())),
            "{texte}"
        );
        assert!(!texte.contains("roots_fallback"), "{texte}");
        // **LE REPLI PERMIS** (décision 113) : une chaîne, juste après.
        let combien = DomaineRendu {
            heberge_par: Some(n),
            repli_aux_racines: true,
            ..rendu
        }
        .encoder(&mut sortie)
        .unwrap();
        let texte = core::str::from_utf8(&sortie[..combien]).unwrap();
        assert!(
            texte.contains(&format!(
                "\"heberge_par\":\"{}\",\"roots_fallback\":\"allowed\",\"droits\"",
                n.texte().as_str()
            )),
            "{texte}"
        );

        let machines = [
            MachineDeDomaine {
                machine: m,
                proprietaire: u,
                nom: Some("grenier"),
                alias: Some("Le grenier"),
                echo: Some(asl_api::corps::EtatDEcho {
                    mot: asl_api::corps::MotDEcho::Verifie,
                    a: Some(1_789_217_751_000),
                    par: Some(n),
                    depuis: Some(asl_api::corps::DepuisDEcho::Interieur),
                    via: Some(asl_api::corps::ViaDEcho::Direct),
                }),
            },
            MachineDeDomaine {
                machine: m,
                proprietaire: u,
                nom: None,
                alias: None,
                echo: None,
            },
        ];
        let e = Identifiant::depuis_entropie(Genre::Ensemble, [5; 16]);
        let groupes = [
            asl_api::groupe::GroupeRendu {
                groupe: e,
                domaine: Some(d),
                etiquette: None,
                sorte: "administrateurs",
            },
            asl_api::groupe::GroupeRendu {
                groupe: e,
                domaine: Some(d),
                etiquette: Some("Famille"),
                sorte: "domaine",
            },
        ];
        let combien = DomaineDetaille {
            domaine: rendu,
            groupes: &groupes,
            machines: &machines,
        }
        .encoder(&mut sortie)
        .unwrap();
        let texte = core::str::from_utf8(&sortie[..combien]).unwrap();
        assert!(
            texte.contains(&format!(
                ",\"groupes\":[{{\"groupe\":\"{e}\",\"domaine\":\"{d}\",\"sorte\":\"administrateurs\"}},\
                 {{\"groupe\":\"{e}\",\"domaine\":\"{d}\",\"etiquette\":\"Famille\",\"sorte\":\"domaine\"}}],",
                e = e.texte().as_str(),
                d = d.texte().as_str()
            )),
            "{texte}"
        );
        assert!(
            texte.ends_with(&format!(
                ",\"machines\":[{{\"machine\":\"{m}\",\"proprietaire\":\"{u}\",\"nom\":\"grenier\",\"alias\":\"Le grenier\",\
                 \"echo\":\"verifie\",\"echo_a\":1789217751000,\"echo_par\":\"{n}\",\"echo_depuis\":\"interieur\",\"echo_via\":\"direct\"}},\
                 {{\"machine\":\"{m}\",\"proprietaire\":\"{u}\"}}]}}",
                m = m.texte().as_str(),
                u = u.texte().as_str(),
                n = n.texte().as_str()
            )),
            "{texte}"
        );
        let combien = DomaineDetaille {
            domaine: rendu,
            groupes: &[],
            machines: &[],
        }
        .encoder(&mut sortie)
        .unwrap();
        assert!(
            core::str::from_utf8(&sortie[..combien])
                .unwrap()
                .ends_with(",\"groupes\":[],\"machines\":[]}")
        );

        let combien = DomaineTrouve {
            domaine: d,
            autorite: None,
        }
        .encoder(&mut sortie)
        .unwrap();
        assert_eq!(
            core::str::from_utf8(&sortie[..combien]).unwrap(),
            format!(
                "{{\"domaine\":\"{}\",\"autorite\":\"racines\"}}",
                d.texte().as_str()
            )
        );

        // **CONFIÉ À UN ANNUAIRE LOCAL, C'EST LUI QUI FAIT AUTORITÉ** — et
        // non plus « racines » écrit en dur, comme jusqu'à 0.28.0.
        let local = Identifiant::depuis_entropie(Genre::Annuaire, [0x4E; 16]);
        let combien = DomaineTrouve {
            domaine: d,
            autorite: Some(local),
        }
        .encoder(&mut sortie)
        .unwrap();
        assert_eq!(
            core::str::from_utf8(&sortie[..combien]).unwrap(),
            format!(
                "{{\"domaine\":\"{}\",\"autorite\":\"{}\"}}",
                d.texte().as_str(),
                local.texte().as_str()
            )
        );

        // Un tampon trop court se dit.
        let mut court = [0_u8; 8];
        assert_eq!(rendu.encoder(&mut court), Err(Erreur::TamponTropPetit));
        assert_eq!(
            DomaineDetaille {
                domaine: rendu,
                groupes: &groupes,
                machines: &machines,
            }
            .encoder(&mut court),
            Err(Erreur::TamponTropPetit)
        );
        assert_eq!(
            DomaineTrouve {
                domaine: d,
                autorite: None,
            }
            .encoder(&mut court),
            Err(Erreur::TamponTropPetit)
        );
    }
}

// ── Les groupes (2026-09-27) ────────────────────────────────────────────────

mod groupes {
    use asl_api::groupe::{
        Adhesion, Etiquetage, GroupeRendu, NOMINATION_CORPS_OCTETS, Nomination,
        decoder_une_signature_d_exploitant,
    };
    use asl_id::{Genre, Identifiant};
    use asl_proto::Erreur;

    fn un(genre: Genre, graine: u8) -> Identifiant {
        Identifiant::depuis_entropie(genre, [graine; 16])
    }

    #[test]
    fn une_etiquette_se_lit_comme_un_nom_de_machine() {
        assert_eq!(
            Etiquetage::decoder("{\"etiquette\":\"Famille été\"}".as_bytes()),
            Ok(Etiquetage {
                etiquette: "Famille été"
            })
        );
        assert_eq!(
            Etiquetage::decoder(b"{\"etiquette\":\"\"}"),
            Err(Erreur::NomVide)
        );
        let trop = format!("{{\"etiquette\":\"{}\"}}", "a".repeat(65));
        assert_eq!(
            Etiquetage::decoder(trop.as_bytes()),
            Err(Erreur::NomTropLong { obtenue: 65 })
        );
        assert!(matches!(
            Etiquetage::decoder(b"{\"nom\":\"a\"}"),
            Err(Erreur::ChampInconnu { .. })
        ));
        assert!(Etiquetage::decoder(b"{\"etiquette\":\"a\",}").is_err());
        // Chaque marche du cadrage refuse à son tour : pas d'objet, pas de
        // clé, pas de deux-points, pas de texte.
        for mal in [
            &b"x"[..],
            b"{1",
            b"{\"etiquette\" \"a\"}",
            b"{\"etiquette\":1}",
        ] {
            assert!(Etiquetage::decoder(mal).is_err(), "{mal:?}");
        }
        assert!(Etiquetage::decoder(b"{\"etiquette\":\"a\"} x").is_err());
        let long = vec![b' '; 5_000];
        assert!(matches!(
            Etiquetage::decoder(&long),
            Err(Erreur::MessageTropLong { .. })
        ));
    }

    #[test]
    fn un_ajout_nomme_un_compte_et_rien_d_autre() {
        let u = un(Genre::Utilisateur, 3);
        let corps = format!("{{\"compte\":\"{}\"}}", u.texte().as_str());
        assert_eq!(
            Adhesion::decoder(corps.as_bytes()),
            Ok(Adhesion { compte: u })
        );
        let machine = format!(
            "{{\"compte\":\"{}\"}}",
            un(Genre::Machine, 3).texte().as_str()
        );
        assert!(matches!(
            Adhesion::decoder(machine.as_bytes()),
            Err(Erreur::IdentifiantInvalide { .. })
        ));
        assert!(Adhesion::decoder(b"{\"compte\":\"u-x\"").is_err());
        let sans_fin = format!("{{\"compte\":\"{}\"", u.texte().as_str());
        assert!(Adhesion::decoder(sans_fin.as_bytes()).is_err());
        let avec_reste = format!("{{\"compte\":\"{}\"}} x", u.texte().as_str());
        assert!(Adhesion::decoder(avec_reste.as_bytes()).is_err());
        assert!(Adhesion::decoder(b"{\"compte\":1}").is_err());
        assert!(matches!(
            Adhesion::decoder(b"{\"groupe\":\"u\"}"),
            Err(Erreur::ChampInconnu { .. })
        ));
    }

    #[test]
    fn la_preuve_de_l_exploitant_se_lit_a_la_longueur_exacte() {
        let u = un(Genre::Utilisateur, 4);
        let mut corps = vec![b'o'];
        corps.extend_from_slice(&[0x5A; 64]);
        corps.push(b'u');
        corps.extend_from_slice(u.octets());
        assert_eq!(corps.len(), NOMINATION_CORPS_OCTETS);
        assert_eq!(
            Nomination::decoder(&corps),
            Ok(Nomination {
                signature: [0x5A; 64],
                compte: u,
            })
        );
        // Un autre genre en tête, ou autre chose qu'un compte en queue.
        let mut faux = corps.clone();
        faux[0] = b'a';
        assert_eq!(
            Nomination::decoder(&faux),
            Err(Erreur::IdentifiantInvalide { position: 0 })
        );
        let mut faux = corps.clone();
        faux[65] = b'm';
        assert_eq!(
            Nomination::decoder(&faux),
            Err(Erreur::IdentifiantInvalide { position: 65 })
        );
        // Trop court, trop long.
        assert_eq!(
            Nomination::decoder(&corps[..80]),
            Err(Erreur::JsonInattendu { position: 80 })
        );
        let mut long = corps.clone();
        long.push(0);
        assert_eq!(
            Nomination::decoder(&long),
            Err(Erreur::MessageTropLong { obtenue: 83 })
        );
        // Le retrait : le genre et la signature, sans compte.
        assert_eq!(
            decoder_une_signature_d_exploitant(&corps[..65]),
            Ok([0x5A; 64])
        );
        assert!(decoder_une_signature_d_exploitant(&corps).is_err());
    }

    #[test]
    fn un_groupe_se_rend_avec_ou_sans_ses_membres() {
        let e = un(Genre::Ensemble, 5);
        let d = un(Genre::Domaine, 6);
        let u = un(Genre::Utilisateur, 7);
        let mut sortie = [0_u8; 512];
        let rendu = GroupeRendu {
            groupe: e,
            domaine: Some(d),
            etiquette: Some("Famille"),
            sorte: "domaine",
        };
        let combien = rendu.encoder_dans_la_liste(true, &mut sortie).unwrap();
        assert_eq!(
            core::str::from_utf8(&sortie[..combien]).unwrap(),
            format!(
                "{{\"groupe\":\"{}\",\"domaine\":\"{}\",\"etiquette\":\"Famille\",\"sorte\":\"domaine\",\"membre\":true}}",
                e.texte().as_str(),
                d.texte().as_str()
            )
        );
        let personnel = GroupeRendu {
            groupe: e,
            domaine: None,
            etiquette: None,
            sorte: "personnel",
        };
        let combien = personnel.encoder_dans_la_liste(false, &mut sortie).unwrap();
        assert_eq!(
            core::str::from_utf8(&sortie[..combien]).unwrap(),
            format!(
                "{{\"groupe\":\"{}\",\"domaine\":null,\"sorte\":\"personnel\",\"membre\":false}}",
                e.texte().as_str()
            )
        );
        let combien = rendu
            .encoder_avec_ses_membres(&[u, u], &mut sortie)
            .unwrap();
        assert!(
            core::str::from_utf8(&sortie[..combien])
                .unwrap()
                .ends_with(&format!(
                    ",\"membres\":[\"{u}\",\"{u}\"]}}",
                    u = u.texte().as_str()
                ))
        );
        let combien = rendu.encoder_avec_ses_membres(&[], &mut sortie).unwrap();
        assert!(
            core::str::from_utf8(&sortie[..combien])
                .unwrap()
                .ends_with(",\"membres\":[]}")
        );
        let mut court = [0_u8; 8];
        assert_eq!(
            rendu.encoder_dans_la_liste(true, &mut court),
            Err(Erreur::TamponTropPetit)
        );
        assert_eq!(
            rendu.encoder_avec_ses_membres(&[u], &mut court),
            Err(Erreur::TamponTropPetit)
        );
    }
}

// ── L'inscription des annuaires locaux (0.27.0) ─────────────────────────────

mod annuaires {
    use asl_api::annuaire::{
        DecisionDInscription, DeclarationDAnnuaire, DeclarationDePair, EtatDePaire, EtatDeVoie,
        Hebergeur, InscriptionRendue, LOCATEURS_CORPS_MAX, LOCATEURS_DE_RACINE_MAX, LOCATEURS_MAX,
        ListeDeRacines, MEMBRES_MAX, PaireRendue, PublicationDeLocateurs, RACINES_MAX,
        RacineRendue,
    };
    use asl_id::{Genre, Identifiant};
    use asl_proto::Erreur;

    fn un(genre: Genre, graine: u8) -> Identifiant {
        Identifiant::depuis_entropie(genre, [graine; 16])
    }

    #[test]
    fn une_declaration_porte_une_adresse() {
        assert_eq!(
            DeclarationDAnnuaire::decoder(br#"{"adresse":"[2001:db8::1]:6630"}"#),
            Ok(DeclarationDAnnuaire {
                adresse: "[2001:db8::1]:6630"
            })
        );
        for corps in [
            &br#"{"adr":"x:1"}"#[..],
            br#"{"adresse":1}"#,
            br#"{"adresse":"x:1""#,
            br#"["adresse"]"#,
            br#"{"adresse" "x:1"}"#,
        ] {
            assert!(DeclarationDAnnuaire::decoder(corps).is_err());
        }
        let long = vec![b' '; asl_api::corps::CORPS_MAX + 1];
        assert!(DeclarationDAnnuaire::decoder(&long).is_err());
    }

    #[test]
    fn une_decision_est_vraie_ou_fausse() {
        assert_eq!(
            DecisionDInscription::decoder(br#"{"accepte":true}"#),
            Ok(DecisionDInscription { accepte: true })
        );
        assert_eq!(
            DecisionDInscription::decoder(br#"{"accepte": false}"#),
            Ok(DecisionDInscription { accepte: false })
        );
        for corps in [
            &br#"{"accepte":1}"#[..],
            br#"{"accepte":"true"}"#,
            br#"{"accepte":true"#,
            br#"{"refuse":true}"#,
        ] {
            assert!(DecisionDInscription::decoder(corps).is_err());
        }
    }

    #[test]
    fn un_hebergeur_est_un_annuaire() {
        let n = un(Genre::Annuaire, 3);
        let corps = format!("{{\"annuaire\":\"{}\"}}", n.texte().as_str());
        assert_eq!(
            Hebergeur::decoder(corps.as_bytes()),
            Ok(Hebergeur {
                annuaire: n,
                repli_aux_racines: false
            })
        );
        // **DÉCISION 113** : `roots_fallback`, vrai ou faux.
        for repli in [true, false] {
            let corps = format!(
                "{{\"annuaire\":\"{}\", \"roots_fallback\" : {repli} }}",
                n.texte().as_str()
            );
            assert_eq!(
                Hebergeur::decoder(corps.as_bytes()),
                Ok(Hebergeur {
                    annuaire: n,
                    repli_aux_racines: repli
                })
            );
        }
        assert!(Hebergeur::decoder(br#"{"autre":"x"}"#).is_err());
        for queue in [
            r#","roots_fallback":1}"#,
            r#","autre":true}"#,
            r#","roots_fallback":true x}"#,
            r#"} x"#,
        ] {
            let corps = format!("{{\"annuaire\":\"{}\"{queue}", n.texte().as_str());
            assert!(Hebergeur::decoder(corps.as_bytes()).is_err(), "{corps}");
        }
        let d = un(Genre::Domaine, 3);
        let faux = format!("{{\"annuaire\":\"{}\"}}", d.texte().as_str());
        assert!(Hebergeur::decoder(faux.as_bytes()).is_err());
        assert!(Hebergeur::decoder(br#"{"annuaire":"n-1"} x"#).is_err());
        assert!(Hebergeur::decoder(br#"{"annuaire":1}"#).is_err());
        let traine = format!("{{\"annuaire\":\"{}\",}}", n.texte().as_str());
        assert!(Hebergeur::decoder(traine.as_bytes()).is_err());
    }

    #[test]
    fn une_inscription_rendue_ecrit_ce_qu_elle_porte() {
        let n = un(Genre::Annuaire, 1);
        let t = un(Genre::Annuaire, 2);
        let u = un(Genre::Utilisateur, 3);
        let mut sortie = [0_u8; 512];
        let entiere = InscriptionRendue {
            membre: Some(n),
            annuaire: Some(t),
            proprietaire: Some(u),
            etat: "en attente",
            adresse: "speedy:6630",
            locateurs: &[],
            expire_a: None,
            paire: None,
            voie: None,
        };
        let combien = entiere.encoder(&mut sortie).unwrap();
        assert_eq!(
            core::str::from_utf8(&sortie[..combien]).unwrap(),
            format!(
                "{{\"membre\":\"{}\",\"annuaire\":\"{}\",\"proprietaire\":\"{}\",\
                 \"etat\":\"en attente\",\"adresse\":\"speedy:6630\"}}",
                n.texte().as_str(),
                t.texte().as_str(),
                u.texte().as_str()
            )
        );
        // Une déclaration qui attend : ni membre, ni annuaire, une échéance.
        let attendue = InscriptionRendue {
            membre: None,
            annuaire: None,
            proprietaire: None,
            etat: "attendue",
            adresse: "speedy:6630",
            locateurs: &[],
            expire_a: Some(1_790_000_000_000),
            paire: None,
            voie: None,
        };
        let combien = attendue.encoder(&mut sortie).unwrap();
        assert_eq!(
            core::str::from_utf8(&sortie[..combien]).unwrap(),
            "{\"etat\":\"attendue\",\"adresse\":\"speedy:6630\",\"expire_a\":1790000000000}"
        );
        let zero = InscriptionRendue {
            expire_a: Some(0),
            ..attendue
        };
        let combien = zero.encoder(&mut sortie).unwrap();
        assert!(
            core::str::from_utf8(&sortie[..combien])
                .unwrap()
                .ends_with("\"expire_a\":0}")
        );
        let maximum = InscriptionRendue {
            expire_a: Some(u64::MAX),
            ..attendue
        };
        let combien = maximum.encoder(&mut sortie).unwrap();
        assert!(
            core::str::from_utf8(&sortie[..combien])
                .unwrap()
                .ends_with("\"expire_a\":18446744073709551615}")
        );
        // Un annuaire seul, sans membre : pas de virgule en tête.
        let seul = InscriptionRendue {
            annuaire: Some(t),
            ..attendue
        };
        let combien = seul.encoder(&mut sortie).unwrap();
        assert!(
            core::str::from_utf8(&sortie[..combien])
                .unwrap()
                .starts_with("{\"annuaire\"")
        );
        let mut petit = [0_u8; 4];
        assert!(entiere.encoder(&mut petit).is_err());
    }

    #[test]
    fn une_publication_de_locateurs_porte_de_zero_a_quatre_chaines() {
        let vide = PublicationDeLocateurs::decoder(br#"{"locateurs":[]}"#).unwrap();
        assert!(vide.locateurs().is_empty());
        let deux = PublicationDeLocateurs::decoder(
            br#"{ "locateurs" : [ "[2001:db8::7]:6630" , "192.0.2.7:6630" ] }"#,
        )
        .unwrap();
        assert_eq!(deux.locateurs(), ["[2001:db8::7]:6630", "192.0.2.7:6630"]);
        let quatre = br#"{"locateurs":["a:1","b:2","c:3","d:4"]}"#;
        assert_eq!(
            PublicationDeLocateurs::decoder(quatre)
                .unwrap()
                .locateurs()
                .len(),
            LOCATEURS_MAX
        );
        assert_eq!(
            PublicationDeLocateurs::decoder(br#"{"locateurs":["a:1","b:2","c:3","d:4","e:5"]}"#),
            Err(Erreur::TropDElements { obtenu: 5 })
        );
        for mauvais in [
            &br#"{"locateurs":"a:1"}"#[..],
            br#"{"locateurs":["a:1""b:2"]}"#,
            br#"{"locateurs":["a:1",]}"#,
            br#"{"locateurs":[1]}"#,
            br#"{"locateurs":["a:1"],}"#,
            br#"{"locateurs":["a:1"]"#,
            br#"{"adresse":["a:1"]}"#,
            br#"{"locateurs":["a:1"]} x"#,
        ] {
            assert!(
                PublicationDeLocateurs::decoder(mauvais).is_err(),
                "{}",
                String::from_utf8_lossy(mauvais)
            );
        }
    }

    #[test]
    fn une_inscription_rendue_porte_ses_locateurs_quand_il_y_en_a() {
        let n = un(Genre::Annuaire, 1);
        let mut sortie = [0_u8; 512];
        let rendue = InscriptionRendue {
            membre: Some(n),
            annuaire: Some(n),
            proprietaire: None,
            etat: "acceptée",
            adresse: "speedy:6630",
            locateurs: &["[2001:db8::7]:6630", "192.0.2.7:6630"],
            expire_a: None,
            paire: None,
            voie: None,
        };
        let combien = rendue.encoder(&mut sortie).unwrap();
        assert!(core::str::from_utf8(&sortie[..combien]).unwrap().ends_with(
            "\"adresse\":\"speedy:6630\",\
                     \"locateurs\":[\"[2001:db8::7]:6630\",\"192.0.2.7:6630\"]}"
        ));
    }

    // ── La paire (0.36.0, décision 70) ──────────────────────────────────────

    #[test]
    fn la_paire_se_juge_dans_ses_quatre_cas() {
        let (titulaire, second, etranger) = (
            un(Genre::Annuaire, 1),
            un(Genre::Annuaire, 2),
            un(Genre::Annuaire, 3),
        );
        let paire = [titulaire, second];
        // Le titulaire sans `--peer` alors qu'un second est accepté.
        assert_eq!(
            EtatDePaire::juger(titulaire, None, &paire),
            EtatDePaire::SansPeer
        );
        // Le second sans `--peer` : il apprend qu'il est second.
        assert_eq!(
            EtatDePaire::juger(second, None, &paire),
            EtatDePaire::SansPeer
        );
        // `--peer` qui ne désigne aucun membre accepté — ou soi-même, ou un
        // pair alors qu'on est seul.
        assert_eq!(
            EtatDePaire::juger(titulaire, Some(etranger), &paire),
            EtatDePaire::PeerInconnu
        );
        assert_eq!(
            EtatDePaire::juger(titulaire, Some(titulaire), &paire),
            EtatDePaire::PeerInconnu
        );
        assert_eq!(
            EtatDePaire::juger(titulaire, Some(second), &[titulaire]),
            EtatDePaire::PeerInconnu
        );
        // Réglée, des deux côtés.
        assert_eq!(
            EtatDePaire::juger(titulaire, Some(second), &paire),
            EtatDePaire::Reglee
        );
        assert_eq!(
            EtatDePaire::juger(second, Some(titulaire), &paire),
            EtatDePaire::Reglee
        );
        // Seul, et rien à redire.
        assert_eq!(
            EtatDePaire::juger(titulaire, None, &[titulaire]),
            EtatDePaire::Seul
        );
        for (etat, mot, alerte) in [
            (EtatDePaire::Seul, "seul", false),
            (EtatDePaire::Reglee, "reglee", false),
            (EtatDePaire::SansPeer, "sans-peer", true),
            (EtatDePaire::PeerInconnu, "peer-inconnu", true),
        ] {
            assert_eq!(etat.mot(), mot);
            assert_eq!(etat.alerte(), alerte, "{mot}");
        }
    }

    #[test]
    fn un_membre_declare_son_pair_ou_null() {
        let n = un(Genre::Annuaire, 1);
        let mut sortie = [0_u8; 96];
        for pair in [Some(n), None] {
            for adresses in [false, true] {
                let declaration = DeclarationDePair { pair, adresses };
                let combien = declaration.encoder(&mut sortie).unwrap();
                assert_eq!(
                    DeclarationDePair::decoder(&sortie[..combien]).unwrap(),
                    declaration
                );
                // **SANS LE DRAPEAU, LA FORME D'HIER, À L'OCTET** (décision
                // 110) : une racine d'avant la 0.48.0 la lit toujours.
                assert_eq!(
                    sortie[..combien].windows(8).any(|f| f == b"adresses"),
                    adresses
                );
            }
        }
        assert_eq!(
            DeclarationDePair::decoder(br#"{ "pair" : null }"#).unwrap(),
            DeclarationDePair {
                pair: None,
                adresses: false
            }
        );
        assert_eq!(
            DeclarationDePair::decoder(br#"{"pair":null , "adresses" : true }"#).unwrap(),
            DeclarationDePair {
                pair: None,
                adresses: true
            }
        );
        assert_eq!(
            DeclarationDePair::decoder(br#"{"pair":null,"adresses":false}"#).unwrap(),
            DeclarationDePair {
                pair: None,
                adresses: false
            }
        );
        for mauvais in [
            &br#"{"pair":null,"adresses":1}"#[..],
            br#"{"pair":null,"autre":true}"#,
            br#"{"pair":null,}"#,
        ] {
            assert!(DeclarationDePair::decoder(mauvais).is_err());
        }
        let texte = format!("{{\"pair\":\"{}\"}}", un(Genre::Machine, 1).texte());
        assert!(matches!(
            DeclarationDePair::decoder(texte.as_bytes()),
            Err(Erreur::IdentifiantInvalide { .. })
        ));
        for mauvais in [
            &br#"{"pair":true}"#[..],
            br#"{"autre":null}"#,
            br#"{"pair":null"#,
        ] {
            assert!(DeclarationDePair::decoder(mauvais).is_err());
        }
        let mut petit = [0_u8; 4];
        assert!(
            DeclarationDePair {
                pair: Some(n),
                adresses: false
            }
            .encoder(&mut petit)
            .is_err()
        );
    }

    #[test]
    fn la_paire_adressee_dit_ou_joindre_chaque_membre() {
        // **DÉCISION 110** : la paire, puis deux tableaux de même longueur.
        let (titulaire, second) = (un(Genre::Annuaire, 1), un(Genre::Annuaire, 2));
        let paire = PaireRendue::nouvelle(titulaire, &[titulaire, second]);
        let adresses = [
            ("[2001:db8::1]:6630", titulaire),
            ("[2001:db8::2]:6630", second),
            ("192.0.2.2:6630", second),
        ];
        let mut sortie = [0_u8; asl_api::annuaire::PAIRE_ADRESSEE_CORPS_MAX];
        let combien = paire.encoder_avec(&adresses, &mut sortie).unwrap();
        assert_eq!(
            core::str::from_utf8(&sortie[..combien]).unwrap(),
            format!(
                "{{\"annuaire\":\"{0}\",\"membres\":[\"{0}\",\"{1}\"],\
                 \"adresses\":[\"[2001:db8::1]:6630\",\"[2001:db8::2]:6630\",\"192.0.2.2:6630\"],\
                 \"identites\":[\"{0}\",\"{1}\",\"{1}\"]}}",
                titulaire.texte(),
                second.texte()
            )
        );
        let mut places = [("", None); asl_api::annuaire::ADRESSES_DE_PAIRE_MAX];
        let (lue, nombre) = PaireRendue::decoder_avec(&sortie[..combien], &mut places).unwrap();
        assert_eq!(lue, paire);
        assert_eq!(nombre, 3);
        assert_eq!(places[1], ("[2001:db8::2]:6630", Some(second)));
        assert_eq!(places[2], ("192.0.2.2:6630", Some(second)));
        // **LA FORME D'HIER SE LIT AUSSI** : zéro adresse.
        let mut hier = [0_u8; 256];
        let combien = paire.encoder(&mut hier).unwrap();
        let mut autres = [("", None); asl_api::annuaire::ADRESSES_DE_PAIRE_MAX];
        let (lue, nombre) = PaireRendue::decoder_avec(&hier[..combien], &mut autres).unwrap();
        assert_eq!((lue, nombre), (paire, 0));
        // Des tableaux de longueurs différentes, ou trop d'adresses : refusés.
        let bancal = format!(
            "{{\"annuaire\":\"{0}\",\"membres\":[\"{0}\"],\"adresses\":[\"a:1\",\"b:2\"],\
             \"identites\":[\"{0}\"]}}",
            titulaire.texte()
        );
        assert!(PaireRendue::decoder_avec(bancal.as_bytes(), &mut autres).is_err());
        let trop =
            [("[2001:db8::1]:6630", titulaire); asl_api::annuaire::ADRESSES_DE_PAIRE_MAX + 1];
        let mut tampon = [0_u8; asl_api::annuaire::PAIRE_ADRESSEE_CORPS_MAX];
        assert!(paire.encoder_avec(&trop, &mut tampon).is_err());
        // Une identité qui n'est pas un `n-…`.
        let machine = format!(
            "{{\"annuaire\":\"{0}\",\"membres\":[\"{0}\"],\"adresses\":[\"a:1\"],\
             \"identites\":[\"{1}\"]}}",
            titulaire.texte(),
            un(Genre::Machine, 1).texte()
        );
        assert!(PaireRendue::decoder_avec(machine.as_bytes(), &mut autres).is_err());
        // Chaque faute de la forme adressée, une à une.
        let refuse = |octets: &[u8]| {
            let mut places = [("", None); asl_api::annuaire::ADRESSES_DE_PAIRE_MAX];
            PaireRendue::decoder_avec(octets, &mut places).is_err()
        };
        let tete = format!(
            "{{\"annuaire\":\"{0}\",\"membres\":[\"{0}\"]",
            titulaire.texte()
        );
        for queue in [
            r#","autre":[]}"#,
            r#","adresses":"a:1"}"#,
            r#","adresses":["a:1"]}"#,
            r#","adresses":["a:1"],"autre":[]}"#,
            r#","adresses":["a:1"],"identites":"x"}"#,
            r#","adresses":[],"identites":[]}x"#,
        ] {
            let corps = format!("{tete}{queue}");
            assert!(refuse(corps.as_bytes()), "{corps}");
        }
        let membre_faux = format!(
            "{{\"annuaire\":\"{}\",\"membres\":[\"{}\"]}}",
            titulaire.texte(),
            un(Genre::Machine, 1).texte()
        );
        assert!(refuse(membre_faux.as_bytes()));
        let trop_long = vec![b' '; asl_api::annuaire::PAIRE_ADRESSEE_CORPS_MAX + 1];
        assert!(refuse(&trop_long));
        // Un tampon trop petit pour la paire, puis pour ses adresses.
        assert!(paire.encoder_avec(&adresses, &mut [0_u8; 8]).is_err());
        let mut juste = [0_u8; 256];
        let base = paire.encoder(&mut juste).unwrap();
        assert!(paire.encoder_avec(&adresses, &mut juste[..base]).is_err());
    }

    #[test]
    fn la_paire_rendue_dit_l_annuaire_et_ses_membres() {
        let (titulaire, second) = (un(Genre::Annuaire, 1), un(Genre::Annuaire, 2));
        let mut sortie = [0_u8; 256];
        let paire = PaireRendue::nouvelle(titulaire, &[titulaire, second]);
        let combien = paire.encoder(&mut sortie).unwrap();
        assert_eq!(
            core::str::from_utf8(&sortie[..combien]).unwrap(),
            format!(
                "{{\"annuaire\":\"{0}\",\"membres\":[\"{0}\",\"{1}\"]}}",
                titulaire.texte(),
                second.texte()
            )
        );
        let lue = PaireRendue::decoder(&sortie[..combien]).unwrap();
        assert_eq!(lue, paire);
        assert_eq!(lue.annuaire, titulaire);
        assert_eq!(lue.membres().collect::<Vec<_>>(), vec![titulaire, second]);
        // Au-delà de deux, rien n'est pris ; un seul membre, et aucun, se lisent.
        let trois = PaireRendue::nouvelle(titulaire, &[titulaire, second, un(Genre::Annuaire, 3)]);
        assert_eq!(trois.membres().count(), MEMBRES_MAX);
        let seul = PaireRendue::nouvelle(titulaire, &[titulaire]);
        let combien = seul.encoder(&mut sortie).unwrap();
        assert_eq!(PaireRendue::decoder(&sortie[..combien]).unwrap(), seul);
        let aucun = format!("{{\"annuaire\":\"{}\",\"membres\":[]}}", titulaire.texte());
        assert_eq!(
            PaireRendue::decoder(aucun.as_bytes())
                .unwrap()
                .membres()
                .count(),
            0
        );
        // Ce qui n'est pas un `n-…`, où que ce soit, et un membre de trop.
        let machine = un(Genre::Machine, 1).texte();
        for mauvais in [
            format!("{{\"annuaire\":\"{machine}\",\"membres\":[]}}"),
            format!(
                "{{\"annuaire\":\"{}\",\"membres\":[\"{machine}\"]}}",
                titulaire.texte()
            ),
        ] {
            assert!(matches!(
                PaireRendue::decoder(mauvais.as_bytes()),
                Err(Erreur::IdentifiantInvalide { .. })
            ));
        }
        let t = titulaire.texte();
        let de_trop = format!("{{\"annuaire\":\"{t}\",\"membres\":[\"{t}\",\"{t}\",\"{t}\"]}}");
        assert!(matches!(
            PaireRendue::decoder(de_trop.as_bytes()),
            Err(Erreur::TropDElements { .. })
        ));
        for mauvais in [
            format!("{{\"annuaire\":\"{t}\"}}"),
            format!("{{\"annuaire\":\"{t}\",\"autres\":[]}}"),
            format!("{{\"annuaire\":\"{t}\",\"membres\":[]"),
            "[]".to_owned(),
            "{\"annuaire\":12,\"membres\":[]}".to_owned(),
        ] {
            assert!(
                PaireRendue::decoder(mauvais.as_bytes()).is_err(),
                "{mauvais}"
            );
        }
        let mut petit = [0_u8; 4];
        assert!(paire.encoder(&mut petit).is_err());
    }

    #[test]
    fn une_inscription_rendue_dit_la_paire_de_son_membre() {
        let n = un(Genre::Annuaire, 1);
        let mut sortie = [0_u8; 512];
        let rendue = InscriptionRendue {
            membre: Some(n),
            annuaire: Some(n),
            proprietaire: None,
            etat: "acceptée",
            adresse: "speedy:6630",
            locateurs: &[],
            expire_a: None,
            paire: Some(EtatDePaire::SansPeer),
            voie: None,
        };
        let combien = rendue.encoder(&mut sortie).unwrap();
        assert!(
            core::str::from_utf8(&sortie[..combien])
                .unwrap()
                .ends_with("\"adresse\":\"speedy:6630\",\"paire\":\"sans-peer\"}")
        );
    }

    #[test]
    fn une_inscription_rendue_dit_la_voie_de_son_membre() {
        // **UNE CHAÎNE ASCII, APRÈS `paire`** (décision 86) : les deux mots,
        // et rien quand la racine n'a pas de nouvelles.
        let n = un(Genre::Annuaire, 1);
        let mut sortie = [0_u8; 512];
        let rendue = InscriptionRendue {
            membre: Some(n),
            annuaire: Some(n),
            proprietaire: None,
            etat: "acceptée",
            adresse: "speedy:6630",
            locateurs: &[],
            expire_a: None,
            paire: Some(EtatDePaire::Reglee),
            voie: Some(EtatDeVoie::Ouverte),
        };
        let combien = rendue.encoder(&mut sortie).unwrap();
        assert!(
            core::str::from_utf8(&sortie[..combien])
                .unwrap()
                .ends_with("\"paire\":\"reglee\",\"voie\":\"ouverte\"}")
        );
        let tombee = InscriptionRendue {
            paire: None,
            voie: Some(EtatDeVoie::Tombee),
            ..rendue
        };
        let combien = tombee.encoder(&mut sortie).unwrap();
        assert!(
            core::str::from_utf8(&sortie[..combien])
                .unwrap()
                .ends_with("\"adresse\":\"speedy:6630\",\"voie\":\"tombee\"}")
        );
        let muette = InscriptionRendue {
            voie: None,
            ..tombee
        };
        let combien = muette.encoder(&mut sortie).unwrap();
        assert!(
            !core::str::from_utf8(&sortie[..combien])
                .unwrap()
                .contains("voie")
        );
        for mot in [EtatDeVoie::Ouverte.mot(), EtatDeVoie::Tombee.mot()] {
            assert!(mot.bytes().all(|octet| octet.is_ascii_lowercase()));
        }
    }

    #[test]
    fn une_racine_rendue_dit_son_identite_sa_cle_et_ses_locateurs() {
        let n = un(Genre::Annuaire, 1);
        let mut cle = [0_u8; 32];
        cle[0] = 0x0f;
        cle[31] = 0xa0;
        let racine = RacineRendue {
            annuaire: n,
            cle,
            locateurs: &["[2001:db8::1]:6630", "nitrogen.air-desktop.org:6630"],
        };
        let mut sortie = [0_u8; 512];
        let combien = racine.encoder(&mut sortie).unwrap();
        assert_eq!(
            core::str::from_utf8(&sortie[..combien]).unwrap(),
            format!(
                "{{\"annuaire\":\"{}\",\"cle\":\"0f{}a0\",\
                 \"locateurs\":[\"[2001:db8::1]:6630\",\"nitrogen.air-desktop.org:6630\"]}}",
                n.texte().as_str(),
                "00".repeat(30)
            )
        );
        let sans = RacineRendue {
            locateurs: &[],
            ..racine
        };
        let combien = sans.encoder(&mut sortie).unwrap();
        assert!(
            core::str::from_utf8(&sortie[..combien])
                .unwrap()
                .ends_with("\"locateurs\":[]}")
        );
        let mut petit = [0_u8; 8];
        assert!(racine.encoder(&mut petit).is_err());
    }

    /// Une liste de racines encodée comme l'annuaire la rend.
    fn liste(racines: &[RacineRendue<'_>]) -> Vec<u8> {
        let mut sortie = b"[".to_vec();
        for (rang, racine) in racines.iter().enumerate() {
            if rang > 0 {
                sortie.push(b',');
            }
            let mut tampon = [0_u8; 2048];
            let combien = racine.encoder(&mut tampon).unwrap();
            sortie.extend_from_slice(&tampon[..combien]);
        }
        sortie.push(b']');
        sortie
    }

    #[test]
    fn une_liste_de_racines_se_relit_telle_qu_encodee() {
        let (n1, n2) = (un(Genre::Annuaire, 1), un(Genre::Annuaire, 2));
        let mut cle = [0_u8; 32];
        for (rang, octet) in cle.iter_mut().enumerate() {
            *octet = u8::try_from(rang * 8).unwrap();
        }
        let premiere = RacineRendue {
            annuaire: n1,
            cle,
            locateurs: &["[2001:db8::1]:6630", "192.0.2.1:6630"],
        };
        let seconde = RacineRendue {
            annuaire: n2,
            cle: [0xAB; 32],
            locateurs: &[],
        };
        let octets = liste(&[premiere, seconde]);
        let lue = ListeDeRacines::decoder(&octets).unwrap();
        let racines: Vec<_> = lue.racines().collect();
        assert_eq!(racines.len(), 2);
        assert_eq!(racines[0].annuaire, n1);
        assert_eq!(racines[0].cle, cle);
        assert_eq!(racines[0].locateurs(), premiere.locateurs);
        assert_eq!(racines[1].annuaire, n2);
        assert_eq!(racines[1].cle, [0xAB; 32]);
        assert!(racines[1].locateurs().is_empty());
        // Des blancs, et des majuscules dans la clé.
        let espacee = format!(
            "[ {{ \"annuaire\" : \"{}\" , \"cle\" : \"{}\" , \"locateurs\" : [ \"a:1\" ] }} ]",
            n1.texte().as_str(),
            "AB".repeat(32)
        );
        let lue = ListeDeRacines::decoder(espacee.as_bytes()).unwrap();
        assert_eq!(lue.racines().next().unwrap().cle, [0xAB; 32]);
        // Quatre, oui ; cinq, non.
        let quatre = liste(&[seconde; RACINES_MAX]);
        assert_eq!(
            ListeDeRacines::decoder(&quatre).unwrap().racines().count(),
            RACINES_MAX
        );
        assert_eq!(
            ListeDeRacines::decoder(&liste(&[seconde; RACINES_MAX + 1])),
            Err(Erreur::TropDElements {
                obtenu: RACINES_MAX + 1
            })
        );
        let neuf = ["a:1"; LOCATEURS_DE_RACINE_MAX + 1];
        let trop = RacineRendue {
            locateurs: &neuf,
            ..seconde
        };
        assert!(matches!(
            ListeDeRacines::decoder(&liste(&[trop])),
            Err(Erreur::TropDElements { .. })
        ));
    }

    #[test]
    fn une_liste_de_racines_de_travers_est_refusee() {
        let n = un(Genre::Annuaire, 1).texte();
        let u = un(Genre::Utilisateur, 1).texte();
        let bonne = "ab".repeat(32);
        let racine = |annuaire: &str, cle: &str| {
            format!(r#"{{"annuaire":"{annuaire}","cle":"{cle}","locateurs":[]}}"#)
        };
        let mauvaises = [
            "[]".to_owned(),
            format!("[{}", racine(n.as_str(), &bonne)),
            format!("[{}] x", racine(n.as_str(), &bonne)),
            racine(n.as_str(), &bonne),
            format!("[{}]", racine(u.as_str(), &bonne)),
            format!("[{}]", racine(n.as_str(), &"ab".repeat(31))),
            format!(
                "[{}]",
                racine(n.as_str(), &format!("{}zz", "ab".repeat(31)))
            ),
            format!("[{}]", racine(n.as_str(), &format!("{}a", "ab".repeat(31)))),
            format!(
                r#"[{{"annuaire":"{}" "cle":"{bonne}","locateurs":[]}}]"#,
                n.as_str()
            ),
            format!(
                r#"[{{"annuaire":"{}","clef":"{bonne}","locateurs":[]}}]"#,
                n.as_str()
            ),
            format!(
                r#"[{{"annuaire":"{}","cle":"{bonne}" "locateurs":[]}}]"#,
                n.as_str()
            ),
            format!(
                r#"[{{"annuaire":"{}","cle":"{bonne}","locateurs":[],}}]"#,
                n.as_str()
            ),
            format!(
                r#"[{{"annuaire":"{}","cle":1,"locateurs":[]}}]"#,
                n.as_str()
            ),
            format!(
                r#"[{{"annuair":"{}","cle":"{bonne}","locateurs":[]}}]"#,
                n.as_str()
            ),
            format!(r#"[{{"annuaire":1,"cle":"{bonne}","locateurs":[]}}]"#),
            format!(
                r#"[{{"annuaire":"{}","cle":"{bonne}","locateur":[]}}]"#,
                n.as_str()
            ),
            format!("[{}]", racine(n.as_str(), &format!("{}é", "ab".repeat(31)))),
            format!("[{}]{}", racine(n.as_str(), &bonne), " ".repeat(4_096)),
        ];
        for mauvaise in &mauvaises {
            assert!(
                ListeDeRacines::decoder(mauvaise.as_bytes()).is_err(),
                "{mauvaise}"
            );
        }
    }

    #[test]
    fn une_publication_admet_quatre_locateurs_de_la_plus_grande_longueur() {
        let long = format!("{}:6630", "a".repeat(250));
        let corps = format!(r#"{{"locateurs":["{long}","{long}","{long}","{long}"]}}"#);
        assert!(corps.len() <= LOCATEURS_CORPS_MAX);
        assert_eq!(
            PublicationDeLocateurs::decoder(corps.as_bytes())
                .unwrap()
                .locateurs()
                .len(),
            4
        );
        let trop_long = vec![b' '; LOCATEURS_CORPS_MAX + 1];
        assert!(matches!(
            PublicationDeLocateurs::decoder(&trop_long),
            Err(Erreur::MessageTropLong { .. })
        ));
    }
}

// ── L'état d'écho d'une machine (décisions 91 et 92, 0.43.0) ────────────────

#[test]
fn l_etat_d_echo_se_rend_en_chaines_et_en_entiers_et_se_relit() {
    use asl_api::corps::{DepuisDEcho, EtatDEcho, MotDEcho};
    let n = Identifiant::depuis_entropie(Genre::Annuaire, [0x4E; 16]);
    let sans = une_machine_rendue("grenier", Capacites::default(), true);
    assert!(
        !core::str::from_utf8(&encoder_machine(&sans))
            .unwrap()
            .contains("echo")
    );
    for (mot, texte) in [
        (MotDEcho::Verifie, "verifie"),
        (MotDEcho::Injoignable, "injoignable"),
        (MotDEcho::AutreCle, "autre_cle"),
        (MotDEcho::EnCours, "en_cours"),
    ] {
        assert_eq!(mot.mot(), texte);
        assert_eq!(MotDEcho::depuis_mot(texte), Some(mot));
    }
    assert_eq!(MotDEcho::depuis_mot("joignable"), None);
    for (depuis, texte) in [
        (DepuisDEcho::Exterieur, "exterieur"),
        (DepuisDEcho::Interieur, "interieur"),
    ] {
        assert_eq!(depuis.mot(), texte);
        assert_eq!(DepuisDEcho::depuis_mot(texte), Some(depuis));
    }
    assert_eq!(DepuisDEcho::depuis_mot("dehors"), None);

    let mesure = MachineRendue {
        echo: Some(EtatDEcho {
            mot: MotDEcho::AutreCle,
            a: Some(1_789_217_751_000),
            par: Some(n),
            depuis: Some(DepuisDEcho::Exterieur),
            via: None,
        }),
        ..sans
    };
    let octets = encoder_machine(&mesure);
    let texte = core::str::from_utf8(&octets).unwrap();
    assert!(
        texte.ends_with(&format!(
            r#""cle":"enrolee","echo":"autre_cle","echo_a":1789217751000,"echo_par":"{}","echo_depuis":"exterieur"}}"#,
            n.texte().as_str()
        )),
        "{texte}"
    );
    assert_eq!(MachineRendue::decoder(&octets), Ok(mesure));
    let en_cours = MachineRendue {
        echo: Some(EtatDEcho::EN_COURS),
        ..sans
    };
    let octets = encoder_machine(&en_cours);
    assert!(
        core::str::from_utf8(&octets)
            .unwrap()
            .ends_with(r#""echo":"en_cours"}"#)
    );
    assert_eq!(MachineRendue::decoder(&octets), Ok(en_cours));
}

#[test]
fn l_etat_d_echo_refuse_un_mot_inconnu_ou_des_champs_sans_echo() {
    let m = Identifiant::depuis_entropie(Genre::Machine, [0x44; 16]);
    let debut = format!(
        r#"{{"machine":"{}","nom":"grenier","capacites":[],"cle":"enrolee""#,
        m.texte().as_str()
    );
    for (suite, voulu) in [
        (r#","echo":"joignable"}"#, "mot"),
        (r#","echo":"verifie","echo_depuis":"dehors"}"#, "depuis"),
        (r#","echo":"verifie","echo":"verifie"}"#, "double"),
        (r#","echo_a":1}"#, "sans echo"),
        (r#","echo_depuis":"exterieur"}"#, "sans echo"),
        (r#","echo_par":"m-00000000000000000000000000"}"#, "genre"),
        (r#","echo":7}"#, "pas une chaîne"),
        (r#","echo":"verifie","echo_a":"x"}"#, "pas un entier"),
        (r#","echo":"verifie","echo_a":1,"echo_a":2}"#, "double"),
        (r#","echo":"verifie","echo_depuis":7}"#, "pas une chaîne"),
        (
            r#","echo":"verifie","echo_depuis":"interieur","echo_depuis":"interieur"}"#,
            "double",
        ),
    ] {
        let octets = format!("{debut}{suite}");
        assert!(
            MachineRendue::decoder(octets.as_bytes()).is_err(),
            "{voulu} : {octets}"
        );
    }
    let n = Identifiant::depuis_entropie(Genre::Annuaire, [0x4E; 16]);
    let deux_par = format!(
        r#"{debut},"echo":"verifie","echo_par":"{n}","echo_par":"{n}"}}"#,
        n = n.texte().as_str()
    );
    assert!(
        MachineRendue::decoder(deux_par.as_bytes()).is_err(),
        "double"
    );
    let par_seul = format!(r#"{debut},"echo_par":"{}"}}"#, n.texte().as_str());
    assert_eq!(
        MachineRendue::decoder(par_seul.as_bytes()),
        Err(Erreur::ChampManquant { nom: "echo" })
    );
}

#[test]
fn echo_via_dit_par_ou_la_preuve_est_arrivee() {
    use asl_api::corps::{DepuisDEcho, EtatDEcho, MotDEcho, ViaDEcho};
    for (via, texte) in [
        (ViaDEcho::Upnp, "upnp"),
        (ViaDEcho::Pcp, "pcp"),
        (ViaDEcho::Natpmp, "natpmp"),
        (ViaDEcho::Nat, "nat"),
        (ViaDEcho::Direct, "direct"),
    ] {
        assert_eq!(via.mot(), texte);
        assert_eq!(ViaDEcho::depuis_mot(texte), Some(via));
        let n = Identifiant::depuis_entropie(Genre::Annuaire, [0x4E; 16]);
        let machine = MachineRendue {
            echo: Some(EtatDEcho {
                mot: MotDEcho::Verifie,
                a: Some(1),
                par: Some(n),
                depuis: Some(DepuisDEcho::Exterieur),
                via: Some(via),
            }),
            ..une_machine_rendue("grenier", Capacites::default(), true)
        };
        let octets = encoder_machine(&machine);
        let texte_rendu = core::str::from_utf8(&octets).unwrap();
        assert!(
            texte_rendu.ends_with(&format!(r#","echo_via":"{texte}"}}"#)),
            "{texte_rendu}"
        );
        assert_eq!(MachineRendue::decoder(&octets), Ok(machine));
    }
    assert_eq!(ViaDEcho::depuis_mot("box"), None);
    let m = Identifiant::depuis_entropie(Genre::Machine, [0x44; 16]);
    let debut = format!(
        r#"{{"machine":"{}","nom":"grenier","capacites":[],"cle":"enrolee""#,
        m.texte().as_str()
    );
    for suite in [
        r#","echo":"verifie","echo_via":"box"}"#,
        r#","echo":"verifie","echo_via":7}"#,
        r#","echo":"verifie","echo_via":"nat","echo_via":"nat"}"#,
        r#","echo_via":"nat"}"#,
    ] {
        let octets = format!("{debut}{suite}");
        assert!(
            MachineRendue::decoder(octets.as_bytes()).is_err(),
            "{octets}"
        );
    }
}
