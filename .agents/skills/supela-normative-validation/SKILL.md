---
name: supela-normative-validation
description: >-
  Workflow normatif fail-closed et script de vérification 0 USD PMU pour
  Supela-Union-Omega (BIP-VAL-UNICODE-01, tests unitaires, mutation et Rust).
---

# Supela-Union-Omega — Normative Validation Skill

Utiliser ce runbook pour tout développement ou audit dans `supela-union-omega`.

## Règles non négociables

1. **Isolation du canon :** ne jamais modifier `main` ni sceller `MANIFEST_UNION.sha256.json`, `docs/INDEX_CONSTITUTION.md` ou `registry/supela-union-registry.jsonl` pour un candidat non ratifié (`CANDIDATE_UNRATIFIED`).
2. **Règle Unicode (`BIP-VAL-UNICODE-01`) :** conserver les octets bruts (`V1`), normaliser `NFC` uniquement sur une copie (`V2`), refuser `NFKC`/`NFKD` et BiDi/NUL/surrogates, séparer `PASS_IDENTITÉ` / `PASS_NFC` / `DIVERGENT` / `INCONNU` (`V3`) et exiger une attestation sémantique séparée (`V4`).
3. **Zéro dépendance (`0$ PMU`) :** utiliser uniquement la bibliothèque standard Python et le vérificateur Rust `0-dep`.

## Vérification automatisée

Exécuter le script autonome [verify_candidate.py](./scripts/verify_candidate.py) :

```bash
python3 .agents/skills/supela-normative-validation/scripts/verify_candidate.py
```

Il exécute successivement :

- `python3 -m unittest discover -v -s tests -p 'test_*.py'` (`PYTHONPATH=.`)
- `python3 scripts/run_mutation_suite.py` (12/12 mutants tués)
- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --all-targets`
- Vérification CLI JSON de `experiments/bip_val_unicode.py` (`PASS_NFC`, `report_sha256`)
