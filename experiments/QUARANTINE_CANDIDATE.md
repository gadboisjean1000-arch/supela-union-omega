# Temporary quarantine gate: experimental candidate

Author/origin of Supela: Jean-François Gadbois. This addition is an assistant-authored candidate submitted for human review; not a modification to Supela's core, invariants, or canon.

- UNKNOWN is not UNSAT or guilt.
- Quarantine denies execution until an explicitly authorized human decision.
- Quarantine does not grant new authority.
- The sample uses an injected boolean authorization **only for local unit testing**. A real deployment requires authenticated human identity, scoped authorization, durable append-only logs, idempotency, fencing across replicas, persistent locks, and adversarial validation.
- No real provider access, publishing, ORCID, Zenodo deposit, or release is performed by this candidate.
- This module is intentionally isolated and must not be imported into production until independent review.
