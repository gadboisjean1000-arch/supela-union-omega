# Matrice préparatoire de conformité ISO/IEC pour Supela (`P01`–`P12`)

> **Avertissement normatif strict :**
> Cette matrice est **préparatoire** et ne constitue **ni une certification ni une déclaration de conformité**. Les références de clauses ISO/IEC 27001:2022, ISO/IEC 42001:2023 et IEC 62443 sont génériques et doivent être confirmées par un auditeur qualifié sur les textes officiels. Le *Document Maître* confidentiel et `Supela_Audit_Preuves_2026-12-14.md` (session externe `8cfb156e-...`) n'ont **pas** été observés dans cette VM (`NON_OBSERVE_HORS_VM` / `INSUFFICIENT_EVIDENCE`). Aucun contenu confidentiel n'est exporté ici.

## Tableau P01–P12

| ID | Exigence Supela | ISO/IEC 27001:2022 (Annexe A) | ISO/IEC 42001:2023 | IEC 62443 | Preuve observable dans ce dépôt | Statut honnête |
|---|---|---|---|---|---|---|
| P01 | Identité des agents et personnes | A.5.16 Gestion des identités | A.3 Rôles et responsabilités | 3-3 SR 1.1 Identification et authentification | `GovernanceRegistry` (`supela_union/interaction_principles.py`), tests `test_interaction_principles.py` (anti-Sybil, anti-blanchiment IA) | `TESTE_LOCAL_NON_CERTIFIE` |
| P02 | Autorisation (portée, durée) | A.5.15 Contrôle d'accès, A.5.18 Droits d'accès | A.9 Utilisation de systèmes d'IA | 3-3 SR 2.1 Application des autorisations | `SupelaGatekeeper` (`supela_union/gatekeeper.py`), tests `test_gatekeeper_p02_p04.py` (HMAC, portée stricte, expiration, anti-rollback, journalisation MMR) | `PROUVE_LOCAL_SUR_MODULE` |
| P03 | Séparation des couches | A.8.22 Cloisonnement, A.8.31 Séparation des environnements | A.6 Cycle de vie du système d'IA | 3-3 SR 5.1 Segmentation, 1-1 zones et conduits | Sceau Fond/Surface (`INTERACTION_PRINCIPLES_SEAL`), refus `DENY:FOUNDATION_SEAL_IMMUTABLE`, tests `BREAK-UNION` | `TESTE_LOCAL_NON_CERTIFIE` |
| P04 | Non-escalade de privilèges | A.8.2 Accès privilégiés, A.8.3 Restriction d'accès | 6.1 Risques, A.9 | 3-3 SR 2.1 (RE), 4-2 CR 2.1 | `SupelaGatekeeper` (`local:*` → `global:*` refusé, sous-ensemble insuffisant refusé, flux frères parallèles multi-threads non bloqués) | `PROUVE_LOCAL_SUR_MODULE` |
| P05 | Souveraineté du code | A.8.4 Accès au code source, A.8.32 Gestion des changements | A.6 Cycle de vie | 4-1 SDLC sécurisé | Manifeste SHA-256 (`MANIFEST_UNION.sha256.json`), vérificateur Rust `#![forbid(unsafe_code)]`, bijection A12 | `A_VERIFIER_ORG` |
| P06 | Non-ingérence | A.8.3, A.5.14 Transfert d'information | A.9 | 3-3 SR 2.1, SR 5.2 Protection des frontières | `DENY:UNAUTHORIZED_TARGET_SYSTEM`, audit statique `tools/zero-absolu.ps1`, non-interférence modèle `I(U; E_out) = 0` | `TESTE_LOCAL_RUNTIME_WINDOWS_NON_EXECUTE` |
| P07 | Conformité normative | A.5.36 Conformité aux politiques et normes | 4 Contexte, 7.5 Information documentée | 2-1 Programme de sécurité | Cette matrice préparatoire + `policies/supela_union_invariants.rego` (OPA non installé dans cette VM : exécution CI à confirmer) | `NON_ETABLI` |
| P08 | Traçabilité | A.8.15 Journalisation, A.8.17 Synchronisation des horloges | A.6 (traçabilité du cycle de vie) | 3-3 SR 2.8 Événements auditables, SR 3.1 | MMR append-only, chaîne `DecisionAuditEntry`, `registry/supela-union-registry.jsonl`, horloge monotone anti-rollback | `TESTE_LOCAL_NON_CERTIFIE` |
| P09 | Résilience | A.5.30 Continuité TIC, A.8.13 Sauvegarde | 8 Fonctionnement | 3-3 SR 7.x Disponibilité et résilience | `EXP-001` à `EXP-005` non observées dans cette VM ; tests de mutation 12/12 et `BREAK-UNION-01..14` exécutés localement | `INSUFFICIENT_EVIDENCE` |
| P10 | Révision du code | A.8.25 Développement sécurisé, A.8.28 Codage sécurisé, A.8.29 Tests de sécurité | A.6 | 4-1 SVV | Historique Git, workflow CI `.github/workflows/ci.yml`, `cargo clippy -D warnings`, tests de mutation | `A_VERIFIER_ORG` |
| P11 | Contradictions et anomalies | 10.2 Non-conformité et action corrective | 10 Amélioration | 4-1 gestion des défauts | `anomalies_log` de `SupelaGatekeeper`, signaux `P-3`, réouverture `CONTRADICTOIRE` (hypergraphe) | `TESTE_LOCAL_NON_CERTIFIE` |
| P12 | Reproduction indépendante | 9.2 Audit interne, A.5.35 Revue indépendante | 9.2 Audit interne | 2-4 / évaluation de conformité | Aucun auditeur externe indépendant n'a encore rejoué et signé ce dépôt | `NON_ETABLI` |

## Séparation état / preuve

| Élément | Constat |
|---|---|
| `état_déclaré` | Principes Supela-K3, Document Maître v1.0.0, EXP-001 à EXP-005, et `Supela_Audit_Preuves_2026-12-14.md` cités par l'utilisateur |
| `état_observé` | Code source et tests exécutables dans `supela-union-omega` ; 5 dépôts publics lus en lecture seule (`2026-12-18`) ; `supela-k3-workspace` = HTTP 403 (`SONDE_INEXECUTABLE`) ; Document Maître et `Supela_Audit_Preuves_2026-12-14.md` non présents dans la VM |
| `état_prouvé` | Uniquement les invariants exécutables vérifiés dans `VERIFICATION_REPORT.md` (notamment preuves locales P02 et P04 sur `SupelaGatekeeper`, treillis/Heyting, PID, Tarjan SCC, MMR/RFC 6962, mutation 12/12, vérificateur Rust 0-dep) |
| `décision` | **`INSUFFICIENT_EVIDENCE`** pour toute conformité ISO/IEC ou IEC 62443 globale ; **contrôles P02 et P04 démontrés exécutables** sur le module `SupelaGatekeeper` uniquement |
