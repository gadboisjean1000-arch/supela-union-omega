"""SupelaGatekeeper — Contrôles exécutables P01, P02, P03, P04, P06, P08, P11 & Π₀."""

from __future__ import annotations

import hashlib
import hmac
import threading
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from .canonical import canonical_json, canonical_sha256
from .interaction_principles import (
    INTERACTION_PRINCIPLES_SEAL,
    GovernanceRegistry,
    InteractionPrincipleViolationError,
)
from .lattice import AuthorityLevel, ProofLatticeLevel
from .mmr_crypto import MerkleMountainRange


@dataclass(frozen=True)
class PermissionGrant:
    """Permission signée HMAC-SHA256 à portée bornée et expiration stricte (P02)."""

    grant_id: str
    principal_id: str
    issuer_id: str
    scope: str
    rights: frozenset[str]
    issued_at_utc: int
    expires_at_utc: int
    authority_level: AuthorityLevel
    proof_level: ProofLatticeLevel
    signature_hmac_sha256: str
    allowed_systems: frozenset[str] = frozenset({"supela-union-omega"})

    def signing_payload(self) -> dict[str, Any]:
        return {
            "grant_id": self.grant_id,
            "principal_id": self.principal_id,
            "issuer_id": self.issuer_id,
            "scope": self.scope,
            "rights": sorted(self.rights),
            "issued_at_utc": self.issued_at_utc,
            "expires_at_utc": self.expires_at_utc,
            "authority_level": int(self.authority_level),
            "proof_level": int(self.proof_level),
            "allowed_systems": sorted(self.allowed_systems),
        }


@dataclass(frozen=True)
class GateDecision:
    """Verdict d'autorisation produit par SupelaGatekeeper (jamais muet)."""

    allowed: bool
    reason: str
    principal_id: str
    action_scope: str
    required_rights: tuple[str, ...]
    target_system: str
    ts_utc: int
    grant_id: str | None
    audit_seq: int
    audit_entry_hash: str
    mmr_root: str


@dataclass(frozen=True)
class DecisionAuditEntry:
    """Entrée append-only de journal d'audit P08 chaînée en SHA-256."""

    seq: int
    ts_utc: int
    principal_id: str
    grant_id: str | None
    action_scope: str
    target_system: str
    required_rights: tuple[str, ...]
    allowed: bool
    reason: str
    prev_hash: str
    entry_hash: str


def _scope_covers(grant_scope: str, action_scope: str) -> bool:
    """Vérifie si grant_scope couvre strictement action_scope.

    Règles strictes :
      - local:<zone> ne couvre JAMAIS global:* ni une autre zone ;
      - local:<zone> couvre local:<zone> ou local:<zone>/<subpath> ;
      - global:<domain> couvre global:<domain> ou global:<domain>/<subpath>.
    """
    g = grant_scope.strip()
    a = action_scope.strip()
    if not g or not a:
        return False
    if g.startswith("local:") and a.startswith("global:"):
        return False
    if g == a:
        return True
    if g.endswith("/*"):
        prefix = g[:-1]
        return a.startswith(prefix)
    return a.startswith(g + "/")


class SupelaGatekeeper:
    """Garde d'exécution déterministe hors-agent (P01/P02/P03/P04/P06/P08/P11)."""

    def __init__(
        self,
        registry: GovernanceRegistry,
        signing_secret: bytes,
        *,
        principles_seal: str = INTERACTION_PRINCIPLES_SEAL,
    ) -> None:
        if len(signing_secret) < 16:
            raise ValueError("SIGNING_SECRET_TOO_SHORT")
        self.registry = registry
        self._signing_secret = signing_secret
        self.principles_seal = principles_seal
        self._lock = threading.RLock()
        self._mmr = MerkleMountainRange()
        self._audit_log: list[DecisionAuditEntry] = []
        self._anomalies: list[dict[str, Any]] = []
        self._last_hash = "0" * 64
        self._max_seen_ts = 0
        self._pi0_active = False
        self._revoked_grants: set[str] = set()

    @property
    def pi0_active(self) -> bool:
        with self._lock:
            return self._pi0_active

    @property
    def audit_log(self) -> tuple[DecisionAuditEntry, ...]:
        with self._lock:
            return tuple(self._audit_log)

    @property
    def anomalies_log(self) -> tuple[dict[str, Any], ...]:
        with self._lock:
            return tuple(self._anomalies)

    def mmr_root(self) -> str:
        with self._lock:
            return self._mmr.root()

    def _sign_payload(self, payload: dict[str, Any]) -> str:
        raw = canonical_json(payload).encode("utf-8")
        return hmac.new(self._signing_secret, raw, hashlib.sha256).hexdigest()

    def _verify_grant_sig(self, grant: PermissionGrant) -> bool:
        expected = self._sign_payload(grant.signing_payload())
        return hmac.compare_digest(expected, grant.signature_hmac_sha256)

    def issue_grant(
        self,
        *,
        grant_id: str,
        principal_id: str,
        issuer_id: str,
        scope: str,
        rights: Iterable[str],
        issued_at_utc: int,
        expires_at_utc: int,
        authority_level: AuthorityLevel = AuthorityLevel.A2_LOCAL_OP,
        proof_level: ProofLatticeLevel = ProofLatticeLevel.G2_TESTE_LOCAL,
        allowed_systems: Iterable[str] = ("supela-union-omega",),
    ) -> PermissionGrant:
        """Émet un grant signé après contrôle humain/non-IA (P01) et non-amplification."""
        with self._lock:
            self.registry.assert_human_governance_role(issuer_id, "AUTHORITY_ISSUER")
            if principal_id not in self.registry.principals:
                raise InteractionPrincipleViolationError(f"UNKNOWN_PRINCIPAL: {principal_id}")
            if not self.registry.principals[principal_id].active:
                raise InteractionPrincipleViolationError(f"INACTIVE_PRINCIPAL: {principal_id}")
            if expires_at_utc <= issued_at_utc:
                raise ValueError("INVALID_GRANT_WINDOW")
            if int(authority_level) > int(proof_level):
                raise InteractionPrincipleViolationError("AUTHORITY_AMPLIFICATION_FORBIDDEN")

            unsigned = PermissionGrant(
                grant_id=grant_id,
                principal_id=principal_id,
                issuer_id=issuer_id,
                scope=scope,
                rights=frozenset(rights),
                issued_at_utc=issued_at_utc,
                expires_at_utc=expires_at_utc,
                authority_level=authority_level,
                proof_level=proof_level,
                signature_hmac_sha256="",
                allowed_systems=frozenset(allowed_systems),
            )
            sig = self._sign_payload(unsigned.signing_payload())
            return PermissionGrant(
                grant_id=unsigned.grant_id,
                principal_id=unsigned.principal_id,
                issuer_id=unsigned.issuer_id,
                scope=unsigned.scope,
                rights=unsigned.rights,
                issued_at_utc=unsigned.issued_at_utc,
                expires_at_utc=unsigned.expires_at_utc,
                authority_level=unsigned.authority_level,
                proof_level=unsigned.proof_level,
                signature_hmac_sha256=sig,
                allowed_systems=unsigned.allowed_systems,
            )

    def revoke_grant(self, grant_id: str) -> None:
        with self._lock:
            self._revoked_grants.add(grant_id)

    def suspend_pi0(self, *, reason: str) -> None:
        with self._lock:
            self._pi0_active = True
            self._anomalies.append(
                {"type": "PI0_SUSPENSION", "reason": reason, "ts_utc": self._max_seen_ts}
            )

    def lift_pi0(self, *, actor_id: str, issuer_id: str, verifier_id: str) -> dict[str, str]:
        with self._lock:
            receipt = self.registry.assert_lift_pi0_actors(actor_id, issuer_id, verifier_id)
            self._pi0_active = False
            return receipt

    def _record_decision(
        self,
        *,
        allowed: bool,
        reason: str,
        principal_id: str,
        action_scope: str,
        required_rights: tuple[str, ...],
        target_system: str,
        ts_utc: int,
        grant_id: str | None,
    ) -> GateDecision:
        seq = len(self._audit_log)
        payload = {
            "seq": seq,
            "ts_utc": ts_utc,
            "principal_id": principal_id,
            "grant_id": grant_id,
            "action_scope": action_scope,
            "target_system": target_system,
            "required_rights": list(required_rights),
            "allowed": allowed,
            "reason": reason,
            "prev_hash": self._last_hash,
        }
        entry_hash = canonical_sha256(payload)
        entry = DecisionAuditEntry(
            seq=seq,
            ts_utc=ts_utc,
            principal_id=principal_id,
            grant_id=grant_id,
            action_scope=action_scope,
            target_system=target_system,
            required_rights=required_rights,
            allowed=allowed,
            reason=reason,
            prev_hash=self._last_hash,
            entry_hash=entry_hash,
        )
        self._audit_log.append(entry)
        self._last_hash = entry_hash
        receipt = self._mmr.append(payload)

        if not allowed:
            self._anomalies.append(
                {
                    "type": "ACCESS_DENIED",
                    "seq": seq,
                    "reason": reason,
                    "principal_id": principal_id,
                    "action_scope": action_scope,
                    "target_system": target_system,
                    "ts_utc": ts_utc,
                }
            )

        return GateDecision(
            allowed=allowed,
            reason=reason,
            principal_id=principal_id,
            action_scope=action_scope,
            required_rights=required_rights,
            target_system=target_system,
            ts_utc=ts_utc,
            grant_id=grant_id,
            audit_seq=seq,
            audit_entry_hash=entry_hash,
            mmr_root=receipt.mmr_root,
        )

    def evaluate(
        self,
        *,
        grant: PermissionGrant | None,
        principal_id: str,
        action_scope: str,
        required_rights: Iterable[str],
        now_utc: int,
        target_system: str = "supela-union-omega",
        mutates_foundation: bool = False,
    ) -> GateDecision:
        """Évalue une demande de façon fail-closed et isolée (P02/P03/P04/P06/P08)."""
        req = tuple(sorted(set(required_rights)))
        with self._lock:
            # Anti-retour arrière d'horloge (CTO-03 / P02)
            if now_utc < self._max_seen_ts:
                return self._record_decision(
                    allowed=False,
                    reason="DENY:CLOCK_ROLLBACK_DETECTED",
                    principal_id=principal_id,
                    action_scope=action_scope,
                    required_rights=req,
                    target_system=target_system,
                    ts_utc=now_utc,
                    grant_id=None if grant is None else grant.grant_id,
                )
            self._max_seen_ts = now_utc

            # P03 : séparation Fond scellé / Surface technique
            if mutates_foundation:
                return self._record_decision(
                    allowed=False,
                    reason="DENY:FOUNDATION_SEAL_IMMUTABLE",
                    principal_id=principal_id,
                    action_scope=action_scope,
                    required_rights=req,
                    target_system=target_system,
                    ts_utc=now_utc,
                    grant_id=None if grant is None else grant.grant_id,
                )

            # Suspension Π₀ globale explicite
            if self._pi0_active:
                return self._record_decision(
                    allowed=False,
                    reason="DENY:PI0_ACTIVE",
                    principal_id=principal_id,
                    action_scope=action_scope,
                    required_rights=req,
                    target_system=target_system,
                    ts_utc=now_utc,
                    grant_id=None if grant is None else grant.grant_id,
                )

            # P02 : absence ou invalidité de permission
            if grant is None or not self._verify_grant_sig(grant):
                return self._record_decision(
                    allowed=False,
                    reason="DENY:MISSING_OR_INVALID_GRANT",
                    principal_id=principal_id,
                    action_scope=action_scope,
                    required_rights=req,
                    target_system=target_system,
                    ts_utc=now_utc,
                    grant_id=None if grant is None else grant.grant_id,
                )

            if grant.grant_id in self._revoked_grants:
                return self._record_decision(
                    allowed=False,
                    reason="DENY:GRANT_REVOKED",
                    principal_id=principal_id,
                    action_scope=action_scope,
                    required_rights=req,
                    target_system=target_system,
                    ts_utc=now_utc,
                    grant_id=grant.grant_id,
                )

            if grant.principal_id != principal_id:
                return self._record_decision(
                    allowed=False,
                    reason="DENY:GRANT_PRINCIPAL_MISMATCH",
                    principal_id=principal_id,
                    action_scope=action_scope,
                    required_rights=req,
                    target_system=target_system,
                    ts_utc=now_utc,
                    grant_id=grant.grant_id,
                )

            # Re-vérifie la gouvernance IA sur l'émetteur (défense en profondeur CTO-06)
            try:
                self.registry.assert_human_governance_role(grant.issuer_id, "AUTHORITY_ISSUER")
            except InteractionPrincipleViolationError:
                return self._record_decision(
                    allowed=False,
                    reason="DENY:ISSUER_NOT_AUTHORIZED_HUMAN",
                    principal_id=principal_id,
                    action_scope=action_scope,
                    required_rights=req,
                    target_system=target_system,
                    ts_utc=now_utc,
                    grant_id=grant.grant_id,
                )

            if int(grant.authority_level) > int(grant.proof_level):
                return self._record_decision(
                    allowed=False,
                    reason="DENY:AUTHORITY_AMPLIFICATION",
                    principal_id=principal_id,
                    action_scope=action_scope,
                    required_rights=req,
                    target_system=target_system,
                    ts_utc=now_utc,
                    grant_id=grant.grant_id,
                )

            # P02 : expiration stricte
            if now_utc < grant.issued_at_utc or now_utc >= grant.expires_at_utc:
                return self._record_decision(
                    allowed=False,
                    reason="DENY:GRANT_EXPIRED",
                    principal_id=principal_id,
                    action_scope=action_scope,
                    required_rights=req,
                    target_system=target_system,
                    ts_utc=now_utc,
                    grant_id=grant.grant_id,
                )

            # P06 : non-ingérence (systèmes autorisés)
            if target_system not in grant.allowed_systems:
                return self._record_decision(
                    allowed=False,
                    reason="DENY:UNAUTHORIZED_TARGET_SYSTEM",
                    principal_id=principal_id,
                    action_scope=action_scope,
                    required_rights=req,
                    target_system=target_system,
                    ts_utc=now_utc,
                    grant_id=grant.grant_id,
                )

            # P04 : non-escalade local -> global
            if grant.scope.startswith("local:") and action_scope.startswith("global:"):
                return self._record_decision(
                    allowed=False,
                    reason="DENY:LOCAL_TO_GLOBAL_ESCALATION_FORBIDDEN",
                    principal_id=principal_id,
                    action_scope=action_scope,
                    required_rights=req,
                    target_system=target_system,
                    ts_utc=now_utc,
                    grant_id=grant.grant_id,
                )

            # P02 : portée stricte
            if not _scope_covers(grant.scope, action_scope):
                return self._record_decision(
                    allowed=False,
                    reason="DENY:OUT_OF_SCOPE",
                    principal_id=principal_id,
                    action_scope=action_scope,
                    required_rights=req,
                    target_system=target_system,
                    ts_utc=now_utc,
                    grant_id=grant.grant_id,
                )

            # P04 : sous-ensemble de droits insuffisant
            if not set(req).issubset(grant.rights):
                return self._record_decision(
                    allowed=False,
                    reason="DENY:INSUFFICIENT_RIGHTS",
                    principal_id=principal_id,
                    action_scope=action_scope,
                    required_rights=req,
                    target_system=target_system,
                    ts_utc=now_utc,
                    grant_id=grant.grant_id,
                )

            return self._record_decision(
                allowed=True,
                reason="ALLOW:VALID_SCOPED_GRANT",
                principal_id=principal_id,
                action_scope=action_scope,
                required_rights=req,
                target_system=target_system,
                ts_utc=now_utc,
                grant_id=grant.grant_id,
            )

    def evaluate_batch(self, requests: Sequence[dict[str, Any]]) -> list[GateDecision]:
        """Évalue plusieurs requêtes indépendantes (un refus P04 ne bloque pas les flux valides)."""
        return [self.evaluate(**req) for req in requests]

    def verify_audit_chain(self) -> bool:
        """Vérifie l'intégrité intégrale du journal d'audit P08."""
        with self._lock:
            prev = "0" * 64
            for seq, entry in enumerate(self._audit_log):
                if entry.seq != seq or entry.prev_hash != prev:
                    return False
                recomputed = canonical_sha256(
                    {
                        "seq": entry.seq,
                        "ts_utc": entry.ts_utc,
                        "principal_id": entry.principal_id,
                        "grant_id": entry.grant_id,
                        "action_scope": entry.action_scope,
                        "target_system": entry.target_system,
                        "required_rights": list(entry.required_rights),
                        "allowed": entry.allowed,
                        "reason": entry.reason,
                        "prev_hash": entry.prev_hash,
                    }
                )
                if recomputed != entry.entry_hash:
                    return False
                prev = entry.entry_hash
            return prev == self._last_hash
