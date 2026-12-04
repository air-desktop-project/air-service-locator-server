# air-service-locator-server — consignes de travail

Ce fichier porte ce qui ne se déduit ni du code ni des documents : les règles
que toute contribution suit. Le reste est dans `README.md` (les barrières,
l'installation) et `docs/` (le modèle, le protocole, les contraintes).

## Toolchain Rust commune à Air, AMS et ASL — IMPÉRATIF

**Version : Rust `1.100.1`**, stable, épinglée exactement ([ADR-207 d'Air](https://github.com/air-desktop-project/air/blob/main/docs/adrs/ADR-207-toolchain-rust-stable-epinglee-fr.md)). Les quatre dépôts
— `air`, `air-mail-server`, `air-service-locator-client`, `air-service-locator-server` — épinglent
**la même version**. Aucun nightly, ni daté ni roulant (seule exception nommée : Miri, dans
`docs/EXCEPTIONS.md` d'Air).

**Quand la version change dans UN dépôt, elle change dans les QUATRE, dans la même session**
(décision du BDFL, 2026-12-04) :

1. **Air d'abord** — sa PR porte la preuve sur les deux arches (ADR-207 D5) ;
2. puis **AMS** et les **deux dépôts d'ASL**, chacun par une PR qui cite celle d'Air ;
3. la version se lit dans `rust-toolchain.toml`, **jamais dans un second fichier** : une seconde
   copie de la version serait une seconde occasion de dériver.

Un dépôt laissé en arrière, ce sont deux compilateurs et deux LLVM : des profils de couverture
illisibles de l'un à l'autre, et des défauts de compilateur qu'un seul des projets porte.

**Rien ne compare automatiquement les quatre dépôts entre eux en CI.** Cette consigne est la
seule garantie entre dépôts ; les contrôles ci-dessous ne vérifient chacun que son propre dépôt.

Dans ce dépôt, la version est écrite à ces endroits, qui changent ensemble :

- `rust-toolchain.toml` ;
- `attendu=` dans `scripts/check-toolchain.sh`.

Ce qui le vérifie : `scripts/check-toolchain.sh` (C16) compare `rust-toolchain.toml` à `attendu`,
et, **en local seulement**, à `$HOME/Code/air/rust-toolchain.toml` — encore faut-il que cette
copie d'Air soit à jour : une copie restée sur une ancienne branche fait annoncer une fausse
dérive. En CI, Air est absent et le contrôle le dit (« NON VÉRIFIÉ »). Les deux outils qui
passent une option `-Z` (`check-sans-c.sh`, le fuzz) reçoivent `RUSTC_BOOTSTRAP=1` sur leur
seule commande.

## La version

**Chaque PR change la version semver (`MAJOR.MINOR.PATCH`) de l'application,
dans le commit qui porte le changement ; une PR qui ne change pas la version ne
se merge pas.**

- La version vit à UN endroit : `[workspace.package] version` dans `Cargo.toml`.
  Toutes les crates la partagent (`version.workspace = true`), et les arêtes
  internes de `[workspace.dependencies]` la répètent — en lockstep.
- Le cran est un jugement sur le changement : un ajout compatible est mineur
  (`0.1.0 → 0.2.0`), une correction est un patch, une rupture de protocole ou
  de format d'enregistrement est majeure. La revue le porte ; la barrière ne
  juge que le fait qu'elle ait bougé, et dans le bon sens.
- La règle vaut pour TOUTE PR, documentation comprise : un lecteur qui tient
  une version doit pouvoir retrouver ce qu'elle décrit.
- Après le bump : `cargo update --workspace --offline` dans le dépôt ET dans
  `fuzz/`, pour que les deux verrous suivent — `--locked` le refuserait sinon.
- `scripts/check-version.sh` tient tout cela, et la CI le lance sur chaque
  pull request. `asl-server --version` dit la version et le commit du binaire ;
  `GET /v1/version` la rend à qui interroge l'annuaire.
- **Ce qui est exempté, et c'est tranché (Thierry, 2026-09-14) : les notes de
  coordination.** Elles vont sur `main` en commit direct, sans PR ni bump —
  ici, ce fichier n'en porte pas encore ; côté client, c'est la section « Ce
  que l'autre session attend » de son `CLAUDE.md` et ses réponses. **Tout ce
  qui touche au code, aux spécifications (`docs/`), à la CI ou aux scripts
  passe par PR et change la version.**
