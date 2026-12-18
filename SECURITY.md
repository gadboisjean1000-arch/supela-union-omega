# Politique de sécurité — `Supela-Union-Omega`

Ce dépôt est un prototype technique et formel (`0 USD PMU`, zéro dépendance externe). **Il ne proclame aucune certification ISO/IEC 27001, ISO/IEC 42001 ni IEC 62443.**

## Signalement responsable

Signalez toute vulnérabilité de manière privée via **GitHub Security Advisories** sur `gadboisjean1000-arch/supela-union-omega`. Ne publiez aucune clé privée, jeton ou contenu confidentiel dans une issue publique.

## Limites connues & discipline honnête

- `tools/zero-absolu.ps1` est audité statiquement sous Linux ; son exécution réelle sous Windows Administrateur n'a pas été réalisée dans l'environnement de création.
- Les contrôles `P02` et `P04` de `SupelaGatekeeper` sont prouvés localement sur le module Python, avec une clé HMAC fournie à l'instanciation. La gestion de clés matérielles (HSM / TPM / PKI externe) reste hors périmètre.
- Le dépôt privé `gadboisjean1000-arch/supela-k3-workspace`, le *Document Maître* confidentiel et `Supela_Audit_Preuves_2026-12-14.md` ne sont pas présents dans cet environnement (`SONDE_INEXECUTABLE` / `INSUFFICIENT_EVIDENCE`).
- La vérification polynomiale sur Goldilocks $\mathbb{F}_p$ est un contrôle de cohérence de Schwartz–Zippel, pas un ZK-STARK complet à 128 bits.
- Le parseur `TSTInfo` RFC 3161 vérifie la structure ASN.1 DER et l'empreinte SHA-256 ; il ne vérifie pas la chaîne de certificats d'une autorité TSA externe.
