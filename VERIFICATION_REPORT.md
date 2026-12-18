# Rapport de vérification — `Supela-Union-Omega` (`v1.0.0`, `2026-12-18`)

> **Discipline stricte :** `Configuration ≠ Observation ≠ Preuve ≠ Décision` · `0_vide ≠ 0_vert` · `self_certification_forbidden = True` · `independence_attested = False` · `establishes_truth = False` · `human_arbitration_required = True`.

## 1. Empreintes scellées observées

| Élément | Valeur observée |
|---|---|
| `INTERACTION_PRINCIPLES_SEAL` (20 principes) | `2d3990e082b4b1d85f4630464bb3cf890d4b6118685e85337e786160004c27e8` |
| `MANIFEST_UNION.sha256.json` (`bundle_sha256`, 38 fichiers) | `91dab1833ce1b2f13f973dd98bf236ebbf5bcc5ce4a588bd15e6ac15f8385912` |
| `federation/UNION_SNAPSHOT_20261218.json` (`envelope_sha256`) | `d01440feef3919fdf2327249de6433062184958cdfb7a452f725f22241483acf` |
| `unified_mmr_root` (6 dépôts fédérés, dont `WS` = `SONDE_INEXECUTABLE`) | `9930655f0f20865f09c763ca74fae6b7c9def9a6420d77b9d0d0d4fa6d6f2246` |
| `rfc6962_root` | `227ca89c5dda166e60e6b1cbf83c2d9d41e93abe2c183d420d2a5093aa54a6c5` |

## 2. Séparation `état_déclaré` / `état_observé` / `état_prouvé` / `décision`

| Dimension | `état_déclaré` | `état_observé` | `état_prouvé` | `décision` |
|---|---|---|---|---|
| Principes d'interaction (`IP-01`..`IP-20`) | 20 principes verbatim inviolables | Sceau SHA-256 calculé dans `supela_union/interaction_principles.py` | Vérifié par tests unitaires, `BREAK-UNION-12` et mutant `MUT-10` tué | `PROUVE_MECANIQUEMENT` |
| Treillis produit, implication de Heyting & `Π₀` | Fail-closed algébrique, `Π₀² = Π₀`, non-amplification | 75 éléments produits (`5 × 5 × 3`), Python et Rust | Vérification exhaustive Python + Rust (`MUT-03`, `MUT-04`, `MUT-05` tués) | `PROUVE_MECANIQUEMENT` |
| `SupelaGatekeeper` (`P02` & `P04`) | Portée, expiration, anti-rollback, journalisation, non-escalade sans blocage frère | `tests/test_gatekeeper_p02_p04.py` et concurrence multi-threads | Tous scénarios `PASS`, chaîne audit valide, `MUT-11` & `MUT-12` tués | `PROUVE_MECANIQUEMENT` (sur ce module) |
| Non-interférence & audit statique `tools/zero-absolu.ps1` | Receive-only, zéro DNS sortant, sinkhole IPv4+IPv6, fail-closed | UTF-8 BOM + CRLF confirmés ; `I(U; E_out) = 0.0` ; 0 violation statique | `MUT-01` et `MUT-02` tués ; **exécution Windows non réalisée ici** | `PROUVE_MECANIQUEMENT` (statique/modèle uniquement) |
| Hypergraphe Tarjan SCC, double reset & émergence (`CTO-05`/`16`) | Cycles non ancrés bloqués, droits fondamentaux inviolables | Tests unitaires + `BREAK-UNION-01`, `10` | Vérifié, `MUT-09` tué | `PROUVE_MECANIQUEMENT` |
| MMR append-only, RFC 6962 `O(log n)`, témoins, Goldilocks `Fp`, DER RFC 3161 | Preuves vérifiables sans dépendance externe | Tests unitaires + vérificateur Rust FIPS 180-4 | Vérifié, `MUT-08` tué ; pas de TSA réelle ni de ZK-STARK complet | `PROUVE_MECANIQUEMENT` (bornes déclarées) |
| 5 dépôts publics scellés (`K3`, `OMEGA`, `CTO`, `EG`, `AIMS`) | Références en lecture seule | HEAD SHA et `bundle_sha256` lus via `gh api` le `2026-12-18` | Non reclonés/rejoués intégralement dans cette VM | `DECLARATIF` |
| Dépôt privé `supela-k3-workspace` | Dépôt privé mentionné | HTTP `403` (hors projet) | Aucune sonde exécutable (`exit 3`) | `SONDE_INEXECUTABLE` |
| *Document Maître* confidentiel & `Supela_Audit_Preuves_2026-12-14.md` | Cités dans les extraits utilisateur | `NON_OBSERVE_HORS_VM` | Aucun contenu inspecté | `INSUFFICIENT_EVIDENCE` |
| Exécution Windows `zero-absolu.ps1`, OPA CLI & certification ISO/IEC / IEC 62443 | Cible Windows / alignement préparatoire `P01`–`P12` | VM Linux sans PowerShell Windows, sans OPA CLI, sans auditeur externe | Non exécuté / non certifié | `NON_ETABLI` |

## 3. Contrôles automatisés exécutés (`scripts/verify_all.py`)

Exécution locale observée sur VM Linux (`Python 3.12.16`, `rustc 1.100.0`) :
1. Suite `unittest` (unités + `SupelaGatekeeper` P02/P04 + `BREAK-UNION-01..14`) : **38/38 OK** (`0.069s`)
2. Suite de mutation (`scripts/run_mutation_suite.py`) : **12/12 mutants tués (100 %)**
3. Vérification manifeste + registre append-only (`scripts/seal_union_manifest.py --verify`) : **`CONCORDANT` (`files=38`, `registry_entries=2`)**
4. Bijection A12 (`scripts/verify_a12.py`) : **`CONFORME` (`expected=41`, `indexed=41`, `orphans=0`, `missing=0`)**
5. Rust `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --all-targets` (`2/2 OK`) et vérificateur binaire `supela-union-verifier` : **`VERIFIED_OK | files=38 | bundle_sha256=91dab1833ce1b2f13f973dd98bf236ebbf5bcc5ce4a588bd15e6ac15f8385912 | registry_entries=2 | axioms=PASS`**
6. Verdict global : **`[VERIFY_ALL] TOUS LES CONTRÔLES LOCAUX SONT VERTS (EXIT=0)`**.

## 4. Limites honnêtes

- Ce dépôt est un **artefact technique** (`status = "artifact"`), jamais une approbation ni une certification.
- La politique `policies/supela_union_invariants.rego` n'a pas été exécutée localement car `opa` n'est pas installé dans cette VM.
- Les signatures `cosign`, ancres matérielles `tpm2_quote` et certificats TSA RFC 3161 externes ne sont pas générés ici.
- Aucun auditeur externe indépendant (`P12`) n'a encore reproduit ce dépôt.
