"""Supela-Union-Omega (v1.0.0) — Fédération mathématique fail-closed.

Unifie Supela-K3-Omega, omega-zero-4d, supela-cto-kernel, supela-epistemic-graph,
supela-aims-audit, SupelaGatekeeper (P02/P04) et la frontière Zéro Absolu
sans modifier aucun dépôt scellé ni altérer les principes d'interaction.
"""

from __future__ import annotations

from .canonical import canonical_json, canonical_sha256, sanitize_and_guard_text
from .federation import SupelaUnionFederator
from .gatekeeper import DecisionAuditEntry, GateDecision, PermissionGrant, SupelaGatekeeper
from .hypergraph import (
    BHyperedge,
    FundamentalRightInviolableError,
    HypergraphNode,
    RelationType,
    UnifiedEpistemicHypergraph,
    verify_a12_bijection,
)
from .interaction_principles import (
    CANONICAL_INTERACTION_PRINCIPLES,
    INTERACTION_PRINCIPLES_SEAL,
    VALID_TRIGGERS,
    EpistemicClaimLevel,
    GovernanceRegistry,
    InteractionPrinciple,
    InteractionPrincipleViolationError,
    ProbeStatus,
    assert_interaction_principles_intact,
    compute_principles_seal,
)
from .lattice import (
    AuthorityLevel,
    EpistemicStatus,
    OperationalGate,
    ProductLatticeState,
    ProofLatticeLevel,
    enforce_non_amplification,
    evaluate_conjunctive_gate,
    evaluate_vr_fractal_omega,
    pi0_project,
    verify_lattice_and_heyting_axioms,
)
from .mmr_crypto import (
    GOLDILOCKS_P,
    CrossRepoWitnessNetwork,
    EquivocationFraudProof,
    LeafReceipt,
    MerkleMountainRange,
    build_consistency_proof,
    merkle_root_rfc6962,
    parse_and_verify_rfc3161_tstinfo_der,
    verify_consistency_proof,
    verify_goldilocks_state_polynomial,
    verify_inclusion_proof,
)
from .noninterference import (
    NonIntrusiveEchoModel,
    audit_zero_absolu_ps1,
    compute_exact_pid,
    verify_zero_absolu_noninterference,
)

__version__ = "1.0.0"
CANONICAL_DATE = "2026-12-18"
AUTHOR_NAME = "Jean-François Gadbois"
AUTHOR_ORCID = "https://orcid.org/0009-0001-5361-6795"

__all__ = [
    "AUTHOR_NAME",
    "AUTHOR_ORCID",
    "CANONICAL_DATE",
    "CANONICAL_INTERACTION_PRINCIPLES",
    "GOLDILOCKS_P",
    "INTERACTION_PRINCIPLES_SEAL",
    "VALID_TRIGGERS",
    "AuthorityLevel",
    "BHyperedge",
    "CrossRepoWitnessNetwork",
    "DecisionAuditEntry",
    "EpistemicClaimLevel",
    "EpistemicStatus",
    "EquivocationFraudProof",
    "FundamentalRightInviolableError",
    "GateDecision",
    "GovernanceRegistry",
    "HypergraphNode",
    "InteractionPrinciple",
    "InteractionPrincipleViolationError",
    "LeafReceipt",
    "MerkleMountainRange",
    "NonIntrusiveEchoModel",
    "OperationalGate",
    "PermissionGrant",
    "ProbeStatus",
    "ProductLatticeState",
    "ProofLatticeLevel",
    "RelationType",
    "SupelaGatekeeper",
    "SupelaUnionFederator",
    "UnifiedEpistemicHypergraph",
    "__version__",
    "assert_interaction_principles_intact",
    "audit_zero_absolu_ps1",
    "build_consistency_proof",
    "canonical_json",
    "canonical_sha256",
    "compute_exact_pid",
    "compute_principles_seal",
    "enforce_non_amplification",
    "evaluate_conjunctive_gate",
    "evaluate_vr_fractal_omega",
    "merkle_root_rfc6962",
    "parse_and_verify_rfc3161_tstinfo_der",
    "pi0_project",
    "sanitize_and_guard_text",
    "verify_a12_bijection",
    "verify_consistency_proof",
    "verify_goldilocks_state_polynomial",
    "verify_inclusion_proof",
    "verify_lattice_and_heyting_axioms",
    "verify_zero_absolu_noninterference",
]
