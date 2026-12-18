# Supela-Union-Omega (`v1.0.0` — 18 décembre 2026)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![ORCID](https://img.shields.io/badge/ORCID-0009--0001--5361--6795-A6CE39.svg)](https://orcid.org/0009-0001-5361-6795)
[![Python 3.12 stdlib](https://img.shields.io/badge/Python-3.12%20stdlib%20(0%20deps)-3776AB.svg)](supela_union/__init__.py)
[![Rust](https://img.shields.io/badge/Rust-forbid(unsafe__code)%20%7C%200%20deps-orange.svg)](rust/supela-union-verifier/Cargo.toml)

Fédération mathématique exécutable et fail-closed (`0 USD PMU`, zéro dépendance externe) unifiant en **lecture seule** les 5 dépôts publics scellés Supela, la frontière hôte Windows `tools/zero-absolu.ps1` et les contrôles exécutables **`SupelaGatekeeper` (`P02` / `P04`)** — **sans modifier aucun dépôt scellé existant** et **sans altérer un seul principe d'interaction Supela**.

> **Principe directeur :** `Configuration ≠ Observation ≠ Preuve ≠ Décision`.  
> Ce dépôt ne proclame aucune certification ni conformité globale. Il mesure, réfute par mutation et distingue strictement `PROUVE_MECANIQUEMENT`, `DECLARATIF`, `SONDE_INEXECUTABLE`, `INSUFFICIENT_EVIDENCE` et `NON_ETABLI`.

## Architecture unifiée

```mermaid
flowchart LR
    K3["Supela-K3-Omega (RO)<br/>GDS · VR-Fractal-Ω · OPA 13/13"]
    OZ["omega-zero-4d (RO)<br/>Π₀ · Manque · MAT-00..08 · Rust"]
    CTO["supela-cto-kernel (RO)<br/>CTO-01..17 · Anti-AI · EaaS"]
    EG["supela-epistemic-graph (RO)<br/>B-hypergraphe · CE-001/002"]
    AIMS["supela-aims-audit (RO)<br/>AUTH-01/02 · P-256 · RFC 3161"]
    Z0["tools/zero-absolu.ps1<br/>Sinkhole hosts · NRPT · Non-interférence"]
    WS["supela-k3-workspace<br/>SONDE_INEXECUTABLE (exit 3)"]

    U["supela_union (Python 3.12 stdlib)<br/>20 principes scellés · Treillis/Heyting · PID<br/>Tarjan SCC · MMR/RFC 6962 · SupelaGatekeeper"]
    RV["rust/supela-union-verifier<br/>#![forbid(unsafe_code)] · 0 dep<br/>FIPS 180-4 SHA-256 · Manifeste + Registre"]

    K3 --> U
    OZ --> U
    CTO --> U
    EG --> U
    AIMS --> U
    Z0 --> U
    WS -. "0_vide != 0_vert" .-> U
    U --> RV
```

## Principes d'interaction inviolables (`IP-01`..`IP-20`)

Les 20 principes canoniques sont verrouillés verbatim par empreinte SHA-256 (`INTERACTION_PRINCIPLES_SEAL`) dans [supela_union/interaction_principles.py](supela_union/interaction_principles.py) :

- `Source ≠ Vérité ≠ Preuve ≠ Autorité ≠ Action` (`IP-01`)
- `Configuration ≠ Observation ≠ Preuve ≠ Décision` (`IP-02`)
- `INFORMATION (bits) ≠ VÉRITÉ ≠ PREUVE ≠ AUTORITÉ` (`IP-03`)
- `Concept ≠ exécution locale ≠ validation externe` (`IP-04`)
- `Sens humain (H) ≠ Littéral brut (L) ≠ Établi sous preuve (P)` (`IP-05`)
- `0_vide ≠ 0_vert` (`SONDE_INEXECUTABLE = 3`, `DIGEST_DIVERGENT = 1`, `DIGEST_CONCORDANT = 0`) (`IP-06`)
- `Fond scellé ≠ Surface technique` (`IP-07`)
- `Passé conservé ≠ Passé aux commandes` (`IP-08`)
- `Π₀ préserve l'ouverture sans décider la vérité` (`Π₀² = Π₀`) (`IP-12`)
- `Émergence relationnelle ≠ insuffisance individuelle` (`IP-13`, `IP-14`)
- `Droits fondamentaux > Règles EaaS > Permissions opérationnelles` (`IP-15`)
- `Reset(x) = RetraitDuDroitDePreuve(x) ≠ Effacement(x)` ; `Reset épistémique ≠ Reset structurel` (`IP-16`)
- Non-amplification d'autorité (`IP-17`), exclusion dure des IA et anti-blanchiment (`IP-18`), déclencheurs `{EV-FS, EV-GIT, EV-CI, EV-AUDIT}` sans `EV-IA` (`IP-19`), `Zéro Absolu` receive-only (`IP-20`).

## Dépôts fédérés (captures en lecture seule du `2026-12-18`)

| ID | Dépôt | Branche | Commit SHA | Statut sonde |
|---|---|---|---|---|
| `K3` | `gadboisjean1000-arch/Supela-K3-Omega` | `main` | `f186f7d3dcbe12ba329bbad4489d516449e0981c` | `DIGEST_CONCORDANT` (déclaratif) |
| `OMEGA` | `gadboisjean1000-arch/omega-zero-4d` | `main` | `f05342bc15ecde3ff1093e5c82651904d163d951` | `DIGEST_CONCORDANT` (déclaratif) |
| `CTO` | `gadboisjean1000-arch/supela-cto-kernel` | `main` | `0863f568c7cec0ca66308b4ed3343762d2045d51` | `DIGEST_CONCORDANT` (77 fichiers) |
| `EG` | `gadboisjean1000-arch/supela-epistemic-graph` | `main` | `4b9f9ae7d71acd3fecbd6df299694fb16a4a4b2c` | `DIGEST_CONCORDANT` (17 fichiers) |
| `AIMS` | `gadboisjean1000-arch/supela-aims-audit` | `main` | `ef37ca39981ed040cbb28c7e0d3cc7a9ab95f439` | `DIGEST_CONCORDANT` (120 fichiers, `DRAFT_CANDIDATE_UNRATIFIED`) |
| `WS` | `gadboisjean1000-arch/supela-k3-workspace` | `unknown` | `null` | `SONDE_INEXECUTABLE` (exit `3`, HTTP 403) |

## Reproduction locale

```bash
python3 scripts/verify_all.py
```

Pour regénérer le snapshot de fédération, `MANIFEST_UNION.sha256.json` et l'entrée append-only du registre :

```bash
python3 scripts/seal_union_manifest.py --seal
```

## Documents clés

- [VERIFICATION_REPORT.md](VERIFICATION_REPORT.md) : résultats réellement exécutés et limites honnêtes
- [docs/MATRICE_CONFORMITE_P01_P12.md](docs/MATRICE_CONFORMITE_P01_P12.md) & [CSV](docs/MATRICE_CONFORMITE_P01_P12.csv) : matrice préparatoire ISO/IEC 27001 / 42001 / IEC 62443
- [docs/INDEX_CONSTITUTION.md](docs/INDEX_CONSTITUTION.md) : bijection intégrale A12 (`0 orphelin, 0 manquant`)
- [SECURITY.md](SECURITY.md) & [CITATION.cff](CITATION.cff)
