# Index constitutionnel A12 — `Supela-Union-Omega`

Bijection intégrale vérifiée par `scripts/verify_a12.py` (`0 orphelin, 0 manquant`) entre tous les fichiers versionnés du dépôt (hors `.git/`, `target/`, caches Python) et cet index.

<!-- A12_INDEX_START -->
- `.agents/skills/supela-normative-validation/SKILL.md` — Runbook normatif local et règles fail-closed Supela
- `.agents/skills/supela-normative-validation/scripts/verify_candidate.py` — Vérificateur autonome hors-réseau (tests + mutation + Rust + CLI)
- `.github/workflows/ci.yml` — Workflow CI GitHub Actions (Python 3.12 + Rust stable)
- `.gitignore` — Exclusions caches Python, artefacts Rust `target/` et journaux locaux
- `AGENTS.md` — Règle opérationnelle permanente Supela (`fail-closed`, `0$ PMU`, hors-réseau, `BIP-VAL-UNICODE-01`)
- `CITATION.cff` — Métadonnées de citation académique CFF 1.2.0 (`ORCID 0009-0001-5361-6795`)
- `LICENSE` — Licence Apache-2.0
- `MANIFEST_UNION.sha256.json` — Manifeste SHA-256 des fichiers scellés (`bundle_sha256`)
- `README.md` — Présentation de l'architecture unifiée, des principes et de la reproduction
- `SECURITY.md` — Politique de divulgation privée et limites honnêtes
- `VERIFICATION_REPORT.md` — Rapport d'exécution observé et tableau `état_déclaré / état_observé / état_prouvé / décision`
- `docs/AXIOME_UNION_COMPARAISON.md` — Axiome de l'union et de la comparaison (publication documentaire, Jean-François Gadbois)
- `docs/INDEX_CONSTITUTION.md` — Présent registre de bijection A12
- `docs/MATRICE_CONFORMITE_P01_P12.csv` — Matrice préparatoire P01–P12 (ISO/IEC 27001 / 42001 / IEC 62443) au format CSV
- `docs/MATRICE_CONFORMITE_P01_P12.md` — Matrice préparatoire P01–P12 (ISO/IEC 27001 / 42001 / IEC 62443) au format Markdown
- `experiments/BIP-VAL-UNICODE-01.md` — Règle normative `BIP-VAL-UNICODE-01` v1.2.0 (UAX #15 NFC sur copie)
- `experiments/QUARANTINE_CANDIDATE.md` — Spécification de porte de quarantaine conservatrice
- `experiments/bip_val_unicode.py` — Validateur Unicode `BIP-VAL-UNICODE-01` v1.2.0 (`stdlib` uniquement)
- `experiments/quarantine_gate.py` — Porte de quarantaine conservatrice (sans effet de bord externe)
- `federation/UNION_SNAPSHOT_20261218.json` — Enveloppe canonique `supela-union-envelope/v1` capturée le `2026-12-18`
- `policies/supela_union_invariants.rego` — Politique OPA Rego v1 fail-closed (invariants et P02/P04)
- `registry/supela-union-registry.jsonl` — Registre append-only chaîné SHA-256 liant `bundle_sha256` et racine MMR
- `rust/supela-union-verifier/Cargo.lock` — Lockfile Cargo du vérificateur Rust (0 dépendance)
- `rust/supela-union-verifier/Cargo.toml` — Manifeste Cargo du vérificateur Rust (`#![forbid(unsafe_code)]`)
- `rust/supela-union-verifier/src/lattice.rs` — Vérification indépendante Rust du treillis, Π₀, non-amplification, IA et P02/P04
- `rust/supela-union-verifier/src/main.rs` — CLI Rust vérifiant manifeste, registre append-only et axiomes (`0 / 1 / 3`)
- `rust/supela-union-verifier/src/sha256.rs` — Implémentation FIPS 180-4 SHA-256 pure Rust (vecteurs NIST)
- `schemas/supela_union_envelope_v1.schema.json` — JSON Schema Draft 2020-12 strict de l'enveloppe canonique
- `scripts/run_mutation_suite.py` — Suite de mutation ciblée (12/12 mutants tués requis)
- `scripts/seal_union_manifest.py` — Scellement et vérification du snapshot, manifeste et registre append-only
- `scripts/verify_a12.py` — Vérificateur de bijection A12 (`0 orphelin, 0 manquant`)
- `scripts/verify_all.py` — Exécuteur unique bout en bout (tests + mutation + manifeste + A12 + Rust)
- `supela_union/__init__.py` — Exports publics et métadonnées du package `supela_union` (`v1.0.0`)
- `supela_union/canonical.py` — JSON canonique déterministe, SHA-256 et garde Unicode `operateur_q`
- `supela_union/federation.py` — Foncteurs en lecture seule des dépôts scellés et constructeur d'enveloppe
- `supela_union/gatekeeper.py` — `SupelaGatekeeper` exécutable (`P01`, `P02`, `P03`, `P04`, `P06`, `P08`, `P11`, `Π₀`)
- `supela_union/hypergraph.py` — B-hypergraphe épistémique, Tarjan SCC, double reset, émergence et bijection A12
- `supela_union/interaction_principles.py` — 20 principes d'interaction inviolables (`INTERACTION_PRINCIPLES_SEAL`) et `GovernanceRegistry`
- `supela_union/lattice.py` — Treillis produit borné, implication de Heyting, `Π₀`, non-amplification et `VR-Fractal-Ω`
- `supela_union/mmr_crypto.py` — MMR append-only, consistance RFC 6962 `O(log n)`, témoins anti-équivocation, Goldilocks `Fp` et parseur DER RFC 3161
- `supela_union/noninterference.py` — Non-interférence Goguen–Meseguer, audit statique PS1 et PID Williams–Beer exact
- `tests/test_bip_val_unicode_candidate.py` — Tests unitaires et CLI du validateur `BIP-VAL-UNICODE-01` v1.1.1
- `tests/test_break_union.py` — Suite adversariale inter-dépôts `BREAK-UNION-01`..`BREAK-UNION-14`
- `tests/test_gatekeeper_p02_p04.py` — Tests exécutables `SupelaGatekeeper` (`P02`, `P04`, concurrence multi-threads, `Π₀`)
- `tests/test_hypergraph_emergence.py` — Tests Tarjan SCC, ancrage externe, double reset, émergence relationnelle et A12
- `tests/test_interaction_principles.py` — Tests des 20 principes scellés, garde Unicode, anti-IA et anti-Sybil
- `tests/test_lattice_math.py` — Tests exhaustifs treillis, Heyting, `Π₀`, non-amplification et `VR-Fractal-Ω`
- `tests/test_mmr_crypto.py` — Tests MMR, RFC 6962, réseau témoin, Goldilocks `Fp` et DER RFC 3161
- `tests/test_noninterference_pid.py` — Tests non-interférence, audit statique `zero-absolu.ps1` et PID exact
- `tests/test_quarantine_gate_candidate.py` — Tests unitaires de la porte de quarantaine conservatrice
- `tools/zero-absolu.ps1` — Frontière Windows receive-only fail-closed (UTF-8 BOM, CRLF, zéro DNS sortant)
<!-- A12_INDEX_END -->
