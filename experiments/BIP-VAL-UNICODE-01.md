# BIP-VAL-UNICODE-01 — Règle de validation Unicode (Candidat)

- **Identifiant :** `BIP-VAL-UNICODE-01`
- **Version :** `1.2.0`
- **Statut :** `HUMAN_VALIDATED_OPERATIONAL` (validé et approuvé pour mise opérationnelle par Jean-François Gadbois, Montréal, 2026-12-22)
- **Auteur et origine humaine :** Jean-François Gadbois
- **Source normative externe :** Consortium Unicode · UAX #15 (*Unicode Normalization Forms* — NFC : décomposition canonique suivie d'une recomposition canonique).

> Règle probatoire validée et mise en exploitation opérationnelle dans le périmètre `experiments/` sans modifier [`supela_union/canonical.py`](../supela_union/canonical.py).

## Invariant candidat

> « La normalisation facilite la comparaison sans remplacer l'original ni transformer une équivalence Unicode en identité de sens. »

Trois exigences indissociables :
1. Préservation intégrale de la valeur, des octets et des caractères originaux.
2. Comparaison par normalisation canonique (`NFC`) contrôlée et traçable sur une copie uniquement.
3. Distinction stricte entre identité exacte, équivalence canonique (`NFC`) et identité sémantique démontrée.

## Règle normative candidate

« Toute comparaison Unicode doit préserver la séquence originale, effectuer la normalisation uniquement sur une copie et distinguer explicitement l'identité exacte, l'équivalence canonique et l'équivalence sémantique démontrée. Aucune équivalence technique ne vaut automatiquement validation du sens. »

- **Original :** toujours conservé sans modification (octets bruts + codepoints + empreinte SHA-256).
- **NFC :** autorisée exclusivement sur une copie de comparaison.
- **NFKC / NFKD :** jamais appliquées automatiquement au contenu probatoire (risque d'effacement de distinctions significatives, ex. `²` vs `2`, `ﬁ` vs `fi`).

## Contrôles de validation (V1–V5)

| Contrôle | Condition de réussite |
| :--- | :--- |
| **V1 · Original** | Octets et caractères originaux conservés intactement et vérifiés immuables |
| **V2 · Normalisation** | `NFC` appliquée uniquement à une copie de comparaison ; `NFKC`/`NFKD` refusées |
| **V3 · Identité** | Identité exacte (`a == b` et octets égaux) et équivalence `NFC` distinguées explicitement |
| **V4 · Sémantique** | Sens validé séparément, avec contexte et référence ; jamais inféré d'un `PASS_NFC` |
| **V5 · Provenance** | Transformation, version Unicode (`unidata_version`), et autorité vérificatrice identifiées |

## Verdicts BIP

- `PASS_IDENTITÉ` : séquences originales et octets strictement identiques et contrôles applicables (`V1`, `V2`, `V3`, `V5`) satisfaits.
- `PASS_NFC` : équivalence canonique `NFC` établie sur copie, sans présumer l'identité des octets ni l'identité du sens (`V4` reste non acquis tant qu'une validation sémantique dédiée n'est pas fournie).
- `DIVERGENT` : différence non résolue (ni identité exacte ni équivalence `NFC`), ou tentative de normalisation destructive (`NFKC`/`NFKD`).
- `INCONNU` : informations insuffisantes (provenance manquante/vide, entrée absente ou invalide, ou contexte requis manquant).

## Condition formelle

$$\text{BIP}_{\text{NFC}}(a, b) = \text{PASS} \iff \text{NFC}(a) = \text{NFC}(b) \land P(a, b)$$

où $P(a, b)$ représente les contrôles requis de préservation (`V1`, `V2`, `V3`) et de provenance (`V5`).

**Important :** un verdict `PASS_IDENTITÉ` ou `PASS_NFC` porte uniquement sur l'équivalence Unicode technique. Le passage au canal suivant exige séparément la validation sémantique (`V4`) et les autorisations applicables.

## Clause de transmission

> « Fond intact. Caractères vérifiables. Transmission ouverte. »
> La valeur demeure. La provenance se préserve. La relation se vérifie.
> Chaque génération conserve la liberté de comprendre, de contredire et de faire évoluer.

## Journal des versions

| Version | Date | Portée | Modifications |
| :--- | :--- | :--- | :--- |
| `1.0.0` | `2026-12-22` | Candidat initial | Définition de la règle `BIP-VAL-UNICODE-01`, référence UAX #15 (NFC), contrôles `V1`–`V5`, verdicts (`PASS_IDENTITÉ`, `PASS_NFC`, `DIVERGENT`, `INCONNU`), interdiction de `NFKC`/`NFKD` automatique sur contenu probatoire. |
| `1.1.0` | `2026-12-22` | Ajout normatif et implémentation isolée | Ajout de la clause de transmission normative, formalisation explicite de la séparation entre équivalence technique et passage au canal suivant, et ajout du validateur Python sans dépendance (`experiments/bip_val_unicode.py`) avec tests unitaires dédiés. |
| `1.1.1` | `2026-12-22` | Durcissement industriel | Gestion fail-closed des octets UTF-8 invalides (`validate_raw_bytes_pair`), rejet sécuritaire BiDi/NUL/surrogates sans altération des originaux, borne `MAX_INPUT_BYTES` (1 MiB), sortie JSON déterministe avec `report_sha256`, et interface CLI (`--require-channel`). |
| `1.2.0` | `2026-12-22` | Validation humaine & mise opérationnelle | Validation et approbation de mise opérationnelle par **Jean-François Gadbois** (Montréal, 2026-12-22), avec traçabilité dans les rapports JSON et scellement A12/manifeste. |
