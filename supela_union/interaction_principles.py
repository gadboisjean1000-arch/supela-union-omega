"""Principes d'interaction canoniques inviolables et registre de gouvernance anti-IA/anti-Sybil."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum, StrEnum
from typing import Any

from .canonical import canonical_sha256


class InteractionPrincipleViolationError(ValueError):
    """Levée lorsqu'une opération tente de modifier ou violer un principe d'interaction scellé."""


class ProbeStatus(IntEnum):
    """Loi 3 (M-SEM-02 / M-ZERO-02) : 0_vide != 0_vert — trois états strictement disjoints."""

    DIGEST_CONCORDANT = 0
    DIGEST_DIVERGENT = 1
    SONDE_INEXECUTABLE = 3


class EpistemicClaimLevel(StrEnum):
    """Statut probatoire honnête d'une affirmation ou d'une brique fédérée."""

    PROUVE_MECANIQUEMENT = "PROUVE_MECANIQUEMENT"
    DECLARATIF = "DECLARATIF"
    NON_ETABLI = "NON_ETABLI"
    SONDE_INEXECUTABLE = "SONDE_INEXECUTABLE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"


VALID_TRIGGERS: frozenset[str] = frozenset({"EV-FS", "EV-GIT", "EV-CI", "EV-AUDIT"})


@dataclass(frozen=True)
class InteractionPrinciple:
    """Principe d'interaction canonique immuable."""

    principle_id: str
    statement: str
    origin_repo: str
    inviolable: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "principle_id": self.principle_id,
            "statement": self.statement,
            "origin_repo": self.origin_repo,
            "inviolable": self.inviolable,
        }


CANONICAL_INTERACTION_PRINCIPLES: tuple[InteractionPrinciple, ...] = (
    InteractionPrinciple(
        "IP-01",
        "Source ≠ Vérité ≠ Preuve ≠ Autorité ≠ Action",
        "supela-cto-kernel",
    ),
    InteractionPrinciple(
        "IP-02",
        "Configuration ≠ Observation ≠ Preuve ≠ Décision (INSUFFICIENT_EVIDENCE / BLOCKED si la preuve manque — Supela-K3)",
        "Supela-K3-Omega",
    ),
    InteractionPrinciple(
        "IP-03",
        "INFORMATION (bits) ≠ VÉRITÉ ≠ PREUVE ≠ AUTORITÉ",
        "supela-cto-kernel:CTO-11",
    ),
    InteractionPrinciple(
        "IP-04",
        "Concept ≠ exécution locale ≠ validation externe",
        "supela-epistemic-graph",
    ),
    InteractionPrinciple(
        "IP-05",
        "Sens humain (H) ≠ Littéral brut (L) ≠ Établi sous preuve (P)",
        "omega-zero-4d:MAT-04-HLP",
    ),
    InteractionPrinciple(
        "IP-06",
        "0_vide ≠ 0_vert (SONDE_INEXECUTABLE = 3, DIGEST_DIVERGENT = 1, DIGEST_CONCORDANT = 0, M-SEM-02/M-ZERO-02)",
        "omega-zero-4d:supela_laws",
    ),
    InteractionPrinciple(
        "IP-07",
        "Fond scellé ≠ Surface technique (l'outillage technique ne modifie jamais les principes directeurs)",
        "Supela-K3-Omega",
    ),
    InteractionPrinciple(
        "IP-08",
        "Passé conservé ≠ Passé aux commandes",
        "supela-cto-kernel",
    ),
    InteractionPrinciple(
        "IP-09",
        "Séparer sans préjuger du résultat",
        "supela-cto-kernel",
    ),
    InteractionPrinciple(
        "IP-10",
        "Ouverture maximale des possibles + Frontière stricte sur l'établi",
        "supela-cto-kernel",
    ),
    InteractionPrinciple(
        "IP-11",
        "L'origine conserve sa provenance, mais elle ne possède pas le devenir",
        "supela-cto-kernel",
    ),
    InteractionPrinciple(
        "IP-12",
        "Π₀ préserve l'ouverture sans décider la vérité (Π₀² = Π₀, idempotent)",
        "omega-zero-4d",
    ),
    InteractionPrinciple(
        "IP-13",
        "Émergence relationnelle ≠ insuffisance individuelle (R(A,B) ⊬ A < B, R(A,B) ⊬ B < A, rejet de E > A + B, critère P(A,B,R|C) \\ (P(A|C) ∪ P(B|C)) ≠ ∅ sous empreinte canonique identique C)",
        "supela-cto-kernel:CTO-05",
    ),
    InteractionPrinciple(
        "IP-14",
        "Le troisième est ce que la relation rend observable sans devenir l'une de ses origines",
        "supela-cto-kernel:CTO-05",
    ),
    InteractionPrinciple(
        "IP-15",
        "Droits fondamentaux > Règles EaaS > Permissions opérationnelles",
        "supela-cto-kernel:CTO-16",
    ),
    InteractionPrinciple(
        "IP-16",
        "Reset(x) = RetraitDuDroitDePreuve(x) ≠ Effacement(x) ; Reset épistémique ≠ Reset structurel",
        "supela-cto-kernel:CTO-16",
    ),
    InteractionPrinciple(
        "IP-17",
        "Non-amplification d'autorité : A(C) <= min_{p ∈ P_req} A(p) et Authority(G) <= Proof(G)",
        "supela-aims-audit:AUTH-01/omega-zero-4d:MAT-01",
    ),
    InteractionPrinciple(
        "IP-18",
        "Exclusion dure des IA sur issuer_id, verifier_id, LIFT_PI0, attested_by, human:ratify, RATIFIEE ; anti-blanchiment permanent (ai_tainted_principals, ai_tainted_fingerprints) ; self_certification_forbidden = True ; independence_attested = False ; establishes_truth = False ; human_arbitration_required = True",
        "supela-cto-kernel:CTO-06/CTO-10",
    ),
    InteractionPrinciple(
        "IP-19",
        "Déclencheurs valides exclusivement {EV-FS, EV-GIT, EV-CI, EV-AUDIT} (EV-IA circulaire rejeté)",
        "supela-cto-kernel:CTO-13",
    ),
    InteractionPrinciple(
        "IP-20",
        "Zéro Absolu receive-only : I(U; E_out) = 0, zéro requête réseau/DNS sortante, fail-closed sur tous les domaines, journalisation locale uniquement",
        "tools/zero-absolu.ps1",
    ),
)


def compute_principles_seal(
    principles: tuple[InteractionPrinciple, ...] | list[InteractionPrinciple],
) -> str:
    """Calcule le sceau SHA-256 canonique de l'ensemble des principes d'interaction."""
    return canonical_sha256(
        {
            "seal_schema": "supela-interaction-principles/v1",
            "count": len(principles),
            "principles": [p.to_dict() for p in principles],
        }
    )


INTERACTION_PRINCIPLES_SEAL: str = compute_principles_seal(CANONICAL_INTERACTION_PRINCIPLES)


def assert_interaction_principles_intact(
    principles: tuple[InteractionPrinciple, ...] | list[InteractionPrinciple],
    expected_seal: str = INTERACTION_PRINCIPLES_SEAL,
) -> str:
    """Vérifie qu'aucun principe d'interaction n'a été altéré, ajouté ou retiré."""
    observed = compute_principles_seal(principles)
    if len(principles) != len(CANONICAL_INTERACTION_PRINCIPLES) or observed != expected_seal:
        raise InteractionPrincipleViolationError(
            f"INTERACTION_PRINCIPLES_SEAL_MISMATCH: expected={expected_seal} observed={observed}"
        )
    if any(not p.inviolable for p in principles):
        raise InteractionPrincipleViolationError("INTERACTION_PRINCIPLE_MARKED_MUTABLE")
    return observed


def validate_trigger(trigger: str) -> str:
    """Valide un déclencheur événementiel SGF-01 (rejette EV-IA circulaire)."""
    if trigger not in VALID_TRIGGERS:
        raise InteractionPrincipleViolationError(
            f"INVALID_TRIGGER_FORBIDDEN: {trigger!r} (valid={sorted(VALID_TRIGGERS)})"
        )
    return trigger


@dataclass(frozen=True)
class PrincipalRecord:
    """Enregistrement d'un principal humain ou IA (P01 / CTO-06)."""

    principal_id: str
    role: str
    key_fingerprint: str
    attested_by: str | None
    active: bool = True
    provider_id: str | None = None
    model_family: str | None = None


class GovernanceRegistry:
    """Registre anti-Sybil et anti-blanchiment IA (CTO-06 / CTO-10 / P01)."""

    def __init__(self, *, require_attested_governance: bool = True) -> None:
        self.require_attested_governance = require_attested_governance
        self.principals: dict[str, PrincipalRecord] = {}
        self.ai_tainted_principals: set[str] = set()
        self.ai_tainted_fingerprints: set[str] = set()
        self.fingerprint_owners: dict[str, set[str]] = {}

    @staticmethod
    def _is_ai_role(role: str) -> bool:
        return role.strip().lower() in {"ai", "llm", "agent", "bot", "model"}

    def is_ai_tainted(self, principal_id: str) -> bool:
        if principal_id in self.ai_tainted_principals:
            return True
        rec = self.principals.get(principal_id)
        if rec is None:
            return False
        return self._is_ai_role(rec.role) or rec.key_fingerprint in self.ai_tainted_fingerprints

    def register_principal(
        self,
        principal_id: str,
        role: str,
        key_fingerprint: str,
        *,
        attested_by: str | None = None,
        provider_id: str | None = None,
        model_family: str | None = None,
    ) -> PrincipalRecord:
        """Enregistre un principal avec verrou permanent anti-blanchiment et anti-Sybil."""
        pid = principal_id.strip()
        fp = key_fingerprint.strip()
        norm_role = role.strip().lower()
        if not pid or not fp or not norm_role:
            raise InteractionPrincipleViolationError("INVALID_PRINCIPAL_FIELDS")

        is_ai = self._is_ai_role(norm_role)

        # Anti-blanchiment permanent (CTO-06)
        if not is_ai and (pid in self.ai_tainted_principals or fp in self.ai_tainted_fingerprints):
            raise InteractionPrincipleViolationError(
                f"AI_ROLE_LAUNDERING_FORBIDDEN: {pid} / {fp}"
            )

        # Anti-collision Sybil de clé entre rôles ou identités distinctes
        existing_owners = self.fingerprint_owners.get(fp, set())
        if existing_owners and existing_owners != {pid}:
            raise InteractionPrincipleViolationError(
                f"SYBIL_KEY_COLLISION: fingerprint {fp} already owned by {sorted(existing_owners)}"
            )

        # Contrôle d'attestation si fournie
        if attested_by is not None:
            if attested_by == pid:
                raise InteractionPrincipleViolationError(
                    f"SELF_ATTESTED_GOVERNANCE_PRINCIPAL: {pid}"
                )
            if self.is_ai_tainted(attested_by):
                raise InteractionPrincipleViolationError(
                    f"AI_ATTESTATION_FORBIDDEN: attester {attested_by} is AI-tainted"
                )
            att_rec = self.principals.get(attested_by)
            if att_rec is None or not att_rec.active:
                raise InteractionPrincipleViolationError(
                    f"INVALID_OR_INACTIVE_ATTESTER: {attested_by}"
                )
            if att_rec.key_fingerprint == fp:
                raise InteractionPrincipleViolationError(
                    f"SYBIL_ATTESTATION_COLLUSION: {pid} and {attested_by} share fingerprint"
                )

        if is_ai:
            self.ai_tainted_principals.add(pid)
            self.ai_tainted_fingerprints.add(fp)

        rec = PrincipalRecord(
            principal_id=pid,
            role=norm_role,
            key_fingerprint=fp,
            attested_by=attested_by,
            active=True,
            provider_id=provider_id,
            model_family=model_family,
        )
        self.principals[pid] = rec
        self.fingerprint_owners.setdefault(fp, set()).add(pid)
        return rec

    def revoke_principal(self, principal_id: str) -> None:
        """Révoque un principal sans effacer sa trace ni son marquage AI éventuel."""
        rec = self.principals.get(principal_id)
        if rec is None:
            raise KeyError(f"Unknown principal: {principal_id}")
        self.principals[principal_id] = PrincipalRecord(
            principal_id=rec.principal_id,
            role=rec.role,
            key_fingerprint=rec.key_fingerprint,
            attested_by=rec.attested_by,
            active=False,
            provider_id=rec.provider_id,
            model_family=rec.model_family,
        )

    def assert_human_governance_role(self, principal_id: str, role_label: str) -> PrincipalRecord:
        """Exige un principal humain actif, non-IA et attesté (en mode strict)."""
        if self.is_ai_tainted(principal_id):
            raise InteractionPrincipleViolationError(
                f"AI_FORBIDDEN_AS_{role_label.upper()}: {principal_id}"
            )
        rec = self.principals.get(principal_id)
        if rec is None:
            raise InteractionPrincipleViolationError(
                f"GOVERNANCE_PRINCIPAL_UNREGISTERED: {principal_id} ({role_label})"
            )
        if not rec.active:
            raise InteractionPrincipleViolationError(
                f"GOVERNANCE_PRINCIPAL_INACTIVE: {principal_id} ({role_label})"
            )
        if self.require_attested_governance and not rec.attested_by:
            raise InteractionPrincipleViolationError(
                f"UNATTESTED_GOVERNANCE_PRINCIPAL: {principal_id} ({role_label})"
            )
        return rec

    def assert_lift_pi0_actors(
        self, actor_id: str, issuer_id: str, verifier_id: str
    ) -> dict[str, str]:
        """Vérifie la levée de Π₀ : 3 rôles humains non-IA, attestés, et vérificateur indépendant."""
        a = self.assert_human_governance_role(actor_id, "PI0_LIFTER")
        i = self.assert_human_governance_role(issuer_id, "AUTHORITY_ISSUER")
        v = self.assert_human_governance_role(verifier_id, "PROOF_VERIFIER")
        if v.principal_id == i.principal_id or v.key_fingerprint == i.key_fingerprint:
            raise InteractionPrincipleViolationError(
                "SELF_CERTIFICATION_FORBIDDEN: verifier must be independent of issuer"
            )
        return {
            "actor_id": a.principal_id,
            "issuer_id": i.principal_id,
            "verifier_id": v.principal_id,
            "self_certification_forbidden": "true",
            "independence_attested": "false",
        }

    def check_adversarial_pair(self, claimant_id: str, challenger_id: str) -> dict[str, Any]:
        """Vérifie l'absence de Sybil entre deux IA et rappelle independence_attested=False."""
        c = self.principals.get(claimant_id)
        h = self.principals.get(challenger_id)
        if c is None or h is None:
            raise InteractionPrincipleViolationError("UNREGISTERED_ADVERSARIAL_PAIR")
        if c.principal_id == h.principal_id or c.key_fingerprint == h.key_fingerprint:
            raise InteractionPrincipleViolationError("SYBIL_ADVERSARIAL_PAIR")
        signals: list[str] = []
        if c.provider_id and h.provider_id and c.provider_id == h.provider_id:
            signals.append("CORRELATED_MODEL_PAIR")
        elif c.model_family and h.model_family and c.model_family == h.model_family:
            signals.append("CORRELATED_MODEL_PAIR")
        return {
            "claimant_id": c.principal_id,
            "challenger_id": h.principal_id,
            "signals": signals,
            "independence_attested": False,
            "human_arbitration_required": True,
            "establishes_truth": False,
        }
