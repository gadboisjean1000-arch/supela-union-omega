# Règle Supela — Protocole Opérationnel Fail-Closed (`supela-union-omega`)

> « La preuve établit. L'audit vérifie. L'humain homologue. L'autorité décide. »

Tout assistant ou outil opérant dans ce dépôt doit respecter strictement les règles suivantes :

1. **Isolation du canon et intégrité A12**
   - Ne jamais modifier `main` directement ni sceller `MANIFEST_UNION.sha256.json`, `docs/INDEX_CONSTITUTION.md` (`A12`) ou `registry/supela-union-registry.jsonl` pour un candidat non ratifié sans arbitrage humain.
   - Lors de toute promotion validée vers `main`, maintenir `verify_a12.py` (`0` orphelin, `0` manquant) et `scripts/verify_all.py` à **8/8** au vert avant fusion.

2. **Règle probatoire Unicode (`BIP-VAL-UNICODE-01`)**
   - Préserver intégralement les séquences et octets originaux (`V1`).
   - Appliquer `NFC` exclusivement sur une copie de comparaison (`V2`) ; ne jamais appliquer `NFKC`/`NFKD` automatiquement sur contenu probatoire.
   - Distinguer `PASS_IDENTITÉ`, `PASS_NFC`, `DIVERGENT` et `INCONNU` (`V3`), exiger une validation sémantique séparée (`V4`) et une provenance explicite (`V5`), et bloquer BiDi overrides, `NUL` et surrogates.

3. **Zéro coût (`0$ PMU`), hors-réseau & zéro secret**
   - Conserver la posture receive-only / zéro requête sortante dans tout le code d'exécution (`stdlib` Python + Rust `0-dep`) sans divulgation de secret ni contournement de permission (l'infrastructure CI hébergée GitHub Actions pour checkout/toolchains est explicitement exemptée).

4. **Vérification automatique avant tout rapport**
   - Exécuter la commande unique sans doublon `python3 scripts/verify_all.py && python3 .agents/skills/supela-normative-validation/scripts/verify_candidate.py --guards-only` avant toute fusion vers `main`.
