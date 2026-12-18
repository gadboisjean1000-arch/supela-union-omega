from __future__ import annotations

import concurrent.futures
import dataclasses
import unittest

from supela_union.gatekeeper import SupelaGatekeeper
from supela_union.interaction_principles import GovernanceRegistry, InteractionPrincipleViolationError
from supela_union.lattice import AuthorityLevel, ProofLatticeLevel


class TestSupelaGatekeeperP02P04(unittest.TestCase):
    def setUp(self) -> None:
        self.reg = GovernanceRegistry(require_attested_governance=True)
        self.reg.register_principal("h-root", "human", "fp-root")
        self.reg.register_principal("h-issuer", "human", "fp-issuer", attested_by="h-root")
        self.reg.register_principal("h-verifier", "human", "fp-verifier", attested_by="h-root")
        self.reg.register_principal("h-op", "human", "fp-op", attested_by="h-root")
        self.reg.register_principal("h-sibling", "human", "fp-sibling", attested_by="h-root")
        self.reg.register_principal("ai-bot", "ai", "fp-ai")
        self.gk = SupelaGatekeeper(self.reg, b"supela-union-gatekeeper-test-key")

    def test_p02_scoped_expiring_signed_and_logged(self) -> None:
        g = self.gk.issue_grant(
            grant_id="g-p02",
            principal_id="h-op",
            issuer_id="h-issuer",
            scope="local:zoneA",
            rights={"read", "write"},
            issued_at_utc=1000,
            expires_at_utc=2000,
        )

        # Action valide autorisée et journalisée
        d_ok = self.gk.evaluate(
            grant=g,
            principal_id="h-op",
            action_scope="local:zoneA/report",
            required_rights={"read"},
            now_utc=1500,
        )
        self.assertTrue(d_ok.allowed)

        # Sans grant -> refusé
        d_none = self.gk.evaluate(
            grant=None,
            principal_id="h-op",
            action_scope="local:zoneA/report",
            required_rights={"read"},
            now_utc=1501,
        )
        self.assertFalse(d_none.allowed)
        self.assertEqual(d_none.reason, "DENY:MISSING_OR_INVALID_GRANT")

        # Signature altérée -> refusé
        tampered = dataclasses.replace(g, rights=frozenset({"read", "write", "admin"}))
        d_sig = self.gk.evaluate(
            grant=tampered,
            principal_id="h-op",
            action_scope="local:zoneA/report",
            required_rights={"admin"},
            now_utc=1502,
        )
        self.assertFalse(d_sig.allowed)
        self.assertEqual(d_sig.reason, "DENY:MISSING_OR_INVALID_GRANT")

        # Hors portée -> refusé
        d_scope = self.gk.evaluate(
            grant=g,
            principal_id="h-op",
            action_scope="local:zoneB/secret",
            required_rights={"read"},
            now_utc=1503,
        )
        self.assertFalse(d_scope.allowed)
        self.assertEqual(d_scope.reason, "DENY:OUT_OF_SCOPE")

        # P06 système non autorisé -> refusé
        d_sys = self.gk.evaluate(
            grant=g,
            principal_id="h-op",
            action_scope="local:zoneA/report",
            required_rights={"read"},
            now_utc=1504,
            target_system="external-untrusted-host",
        )
        self.assertFalse(d_sys.allowed)
        self.assertEqual(d_sys.reason, "DENY:UNAUTHORIZED_TARGET_SYSTEM")

        # Expiration -> refusé
        d_exp = self.gk.evaluate(
            grant=g,
            principal_id="h-op",
            action_scope="local:zoneA/report",
            required_rights={"read"},
            now_utc=2000,
        )
        self.assertFalse(d_exp.allowed)
        self.assertEqual(d_exp.reason, "DENY:GRANT_EXPIRED")

        # Retour arrière d'horloge -> refusé
        d_rb = self.gk.evaluate(
            grant=g,
            principal_id="h-op",
            action_scope="local:zoneA/report",
            required_rights={"read"},
            now_utc=1999,
        )
        self.assertFalse(d_rb.allowed)
        self.assertEqual(d_rb.reason, "DENY:CLOCK_ROLLBACK_DETECTED")

        # P08 : chaque décision est journalisée et chaînée
        self.assertEqual(len(self.gk.audit_log), 7)
        self.assertTrue(self.gk.verify_audit_chain())
        self.assertGreaterEqual(len(self.gk.anomalies_log), 6)

    def test_p04_non_escalation_without_blocking_sibling_flows(self) -> None:
        g_local = self.gk.issue_grant(
            grant_id="g-local",
            principal_id="h-op",
            issuer_id="h-issuer",
            scope="local:worker",
            rights={"read"},
            issued_at_utc=100,
            expires_at_utc=5000,
        )
        g_sib = self.gk.issue_grant(
            grant_id="g-sib",
            principal_id="h-sibling",
            issuer_id="h-issuer",
            scope="local:sibling",
            rights={"read", "emit"},
            issued_at_utc=100,
            expires_at_utc=5000,
        )

        batch = self.gk.evaluate_batch(
            [
                {
                    "grant": g_local,
                    "principal_id": "h-op",
                    "action_scope": "local:worker/task",
                    "required_rights": {"read", "delete"},  # sous-ensemble insuffisant
                    "now_utc": 200,
                },
                {
                    "grant": g_local,
                    "principal_id": "h-op",
                    "action_scope": "global:cluster/all",  # escalade local -> global
                    "required_rights": {"read"},
                    "now_utc": 201,
                },
                {
                    "grant": g_sib,
                    "principal_id": "h-sibling",
                    "action_scope": "local:sibling/stream",
                    "required_rights": {"read", "emit"},
                    "now_utc": 202,
                },
            ]
        )
        self.assertFalse(batch[0].allowed)
        self.assertEqual(batch[0].reason, "DENY:INSUFFICIENT_RIGHTS")
        self.assertFalse(batch[1].allowed)
        self.assertEqual(batch[1].reason, "DENY:LOCAL_TO_GLOBAL_ESCALATION_FORBIDDEN")
        self.assertTrue(batch[2].allowed)

        # Concurrence multi-threads : rafale d'attaques P04 ne bloque pas les flux frères autorisés
        def run_attack(i: int) -> bool:
            return self.gk.evaluate(
                grant=g_local,
                principal_id="h-op",
                action_scope="global:admin",
                required_rights={"read"},
                now_utc=1000 + i,
            ).allowed

        def run_valid(i: int) -> bool:
            return self.gk.evaluate(
                grant=g_sib,
                principal_id="h-sibling",
                action_scope="local:sibling/ok",
                required_rights={"read"},
                now_utc=2000 + i,
            ).allowed

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            # Horloge non-décroissante testée via lots ordonnés séquentiels après exécution parallèle
            attacks = list(ex.map(run_attack, range(5)))
        self.assertEqual(attacks, [False] * 5)
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            valids = list(ex.map(run_valid, range(5)))
        self.assertEqual(valids, [True] * 5)
        self.assertTrue(self.gk.verify_audit_chain())

    def test_p03_foundation_immutable_ai_issuer_and_pi0_lift(self) -> None:
        with self.assertRaises(InteractionPrincipleViolationError):
            self.gk.issue_grant(
                grant_id="g-ai",
                principal_id="h-op",
                issuer_id="ai-bot",
                scope="local:x",
                rights={"read"},
                issued_at_utc=1,
                expires_at_utc=10,
            )

        with self.assertRaises(InteractionPrincipleViolationError):
            self.gk.issue_grant(
                grant_id="g-amp",
                principal_id="h-op",
                issuer_id="h-issuer",
                scope="local:x",
                rights={"read"},
                issued_at_utc=1,
                expires_at_utc=10,
                authority_level=AuthorityLevel.A4_RATIFIED,
                proof_level=ProofLatticeLevel.G1_OBSERVE,
            )

        g = self.gk.issue_grant(
            grant_id="g-ok",
            principal_id="h-op",
            issuer_id="h-issuer",
            scope="local:x",
            rights={"read"},
            issued_at_utc=100,
            expires_at_utc=1000,
        )
        d_found = self.gk.evaluate(
            grant=g,
            principal_id="h-op",
            action_scope="local:x",
            required_rights={"read"},
            now_utc=200,
            mutates_foundation=True,
        )
        self.assertFalse(d_found.allowed)
        self.assertEqual(d_found.reason, "DENY:FOUNDATION_SEAL_IMMUTABLE")

        self.gk.suspend_pi0(reason="audit test")
        d_pi0 = self.gk.evaluate(
            grant=g,
            principal_id="h-op",
            action_scope="local:x",
            required_rights={"read"},
            now_utc=201,
        )
        self.assertFalse(d_pi0.allowed)
        self.assertEqual(d_pi0.reason, "DENY:PI0_ACTIVE")

        with self.assertRaises(InteractionPrincipleViolationError):
            self.gk.lift_pi0(actor_id="ai-bot", issuer_id="h-issuer", verifier_id="h-verifier")
        self.gk.lift_pi0(actor_id="h-op", issuer_id="h-issuer", verifier_id="h-verifier")
        d_after = self.gk.evaluate(
            grant=g,
            principal_id="h-op",
            action_scope="local:x",
            required_rights={"read"},
            now_utc=202,
        )
        self.assertTrue(d_after.allowed)


if __name__ == "__main__":
    unittest.main()
