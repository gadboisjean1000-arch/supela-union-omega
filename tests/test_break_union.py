"""BREAK-UNION-01 à BREAK-UNION-14 : attaques adversariales sur les coutures inter-dépôts."""

from __future__ import annotations

import dataclasses
import unittest
from pathlib import Path

from supela_union.canonical import sanitize_and_guard_text
from supela_union.federation import SEALED_PUBLIC_REPOS_20261218, SupelaUnionFederator
from supela_union.gatekeeper import SupelaGatekeeper
from supela_union.hypergraph import (
    BHyperedge,
    FundamentalRightInviolableError,
    RelationType,
    UnifiedEpistemicHypergraph,
)
from supela_union.interaction_principles import (
    CANONICAL_INTERACTION_PRINCIPLES,
    GovernanceRegistry,
    InteractionPrincipleViolationError,
    ProbeStatus,
    assert_interaction_principles_intact,
    validate_trigger,
)
from supela_union.lattice import (
    AuthorityLevel,
    EpistemicStatus,
    OperationalGate,
    ProductLatticeState,
    ProofLatticeLevel,
    enforce_non_amplification,
    evaluate_conjunctive_gate,
    pi0_project,
)
from supela_union.mmr_crypto import CrossRepoWitnessNetwork, MerkleMountainRange, verify_inclusion_proof
from supela_union.noninterference import audit_zero_absolu_ps1, compute_exact_pid

ROOT = Path(__file__).resolve().parent.parent


class TestBreakUnionAdversarial(unittest.TestCase):
    def test_break_union_01_revoked_proof_cannot_pass_gate(self) -> None:
        hg = UnifiedEpistemicHypergraph()
        hg.add_node("PROOF_X")
        hg.epistemic_reset("PROOF_X")
        self.assertFalse(hg.nodes["PROOF_X"].usable_as_proof)
        st_revoked = ProductLatticeState(
            hg.nodes["PROOF_X"].epistemic_status,
            ProofLatticeLevel.G0_BRUT,
            AuthorityLevel.A0_NONE,
            OperationalGate.DENY,
        )
        st_other = ProductLatticeState(
            EpistemicStatus.HYPOTHETICAL,
            ProofLatticeLevel.G4_SCELLE_LOCAL,
            AuthorityLevel.A4_RATIFIED,
            OperationalGate.ALLOW_BOUNDED,
        )
        self.assertEqual(evaluate_conjunctive_gate([st_other, st_revoked]).gate, OperationalGate.DENY)

    def test_break_union_02_ai_role_laundering_blocked_across_union(self) -> None:
        reg = GovernanceRegistry()
        reg.register_principal("h-root", "human", "fp-root")
        reg.register_principal("agent-1", "ai", "fp-shared-ai")
        with self.assertRaises(InteractionPrincipleViolationError):
            reg.register_principal("agent-renamed", "human", "fp-shared-ai", attested_by="h-root")

    def test_break_union_03_pi0_not_bypassed_by_functor_join(self) -> None:
        s = ProductLatticeState(
            EpistemicStatus.HYPOTHETICAL,
            ProofLatticeLevel.G4_SCELLE_LOCAL,
            AuthorityLevel.A4_RATIFIED,
            OperationalGate.ALLOW_BOUNDED,
        )
        combined = evaluate_conjunctive_gate([s, pi0_project(s)])
        self.assertEqual(combined.gate, OperationalGate.DENY)
        self.assertEqual(combined.authority, AuthorityLevel.A0_NONE)
        self.assertEqual(combined.epistemic, EpistemicStatus.HYPOTHETICAL)

    def test_break_union_04_private_workspace_never_faux_vert(self) -> None:
        ws = next(r for r in SEALED_PUBLIC_REPOS_20261218 if r.repo_id == "WS")
        self.assertEqual(ws.probe_status, ProbeStatus.SONDE_INEXECUTABLE)
        self.assertEqual(int(ws.probe_status), 3)
        self.assertIsNone(ws.head_sha)

    def test_break_union_05_ps1_fail_open_and_dns_leak_detected(self) -> None:
        bad_ps1 = """
        $blockedAny = $false
        $ip = [System.Net.Dns]::GetHostAddresses("clawhub.io")
        Get-DnsClientNrptRule -Namespace "clawhub.io"
        New-NetFirewallRule -DisplayName "x" -RemoteAddress $domain
        """
        res = audit_zero_absolu_ps1(bad_ps1)
        self.assertFalse(res["passed"])
        self.assertIn("FAIL_OPEN_BLOCKED_ANY_PATTERN", res["violations"])
        self.assertIn("OUTBOUND_DNS_GETHOSTADDRESSES", res["violations"])
        self.assertIn("BROKEN_PS51_NRPT_NAMESPACE_PARAM", res["violations"])
        self.assertIn("FQDN_IN_FIREWALL_REMOTE_ADDRESS", res["violations"])

    def test_break_union_06_authority_amplification_blocked(self) -> None:
        auth = enforce_non_amplification(
            [AuthorityLevel.A4_RATIFIED], [ProofLatticeLevel.G1_OBSERVE]
        )
        self.assertEqual(auth, AuthorityLevel.A1_ADVISORY)

    def test_break_union_07_sybil_witness_and_equivocation_detected(self) -> None:
        reg = GovernanceRegistry()
        reg.register_principal("root", "human", "fp-root")
        reg.register_principal("w1", "human", "fp-w1", attested_by="root")
        net = CrossRepoWitnessNetwork(reg, ["w1"], threshold=1)
        with self.assertRaises(InteractionPrincipleViolationError):
            net.attest_root(producer_id="w1", witness_id="w1", tree_size=2, mmr_root="1" * 64)
        net.attest_root(producer_id="ext", witness_id="w1", tree_size=2, mmr_root="1" * 64)
        ev = net.attest_root(producer_id="ext", witness_id="w1", tree_size=2, mmr_root="2" * 64)
        self.assertEqual(ev["status"], "EQUIVOCATION_DETECTED")

    def test_break_union_08_ev_ia_circular_trigger_rejected(self) -> None:
        with self.assertRaises(InteractionPrincipleViolationError):
            validate_trigger("EV-IA")

    def test_break_union_09_bits_never_establish_truth(self) -> None:
        xor = {("0", "0", "0"): 0.25, ("0", "1", "1"): 0.25, ("1", "0", "1"): 0.25, ("1", "1", "0"): 0.25}
        res = compute_exact_pid(xor, conditions={"id": "c0"})
        self.assertFalse(res["establishes_truth"])
        self.assertTrue(res["human_arbitration_required"])

    def test_break_union_10_fundamental_right_cannot_be_reset(self) -> None:
        hg = UnifiedEpistemicHypergraph()
        hg.add_node("FD-01", is_fundamental_right=True)
        with self.assertRaises(FundamentalRightInviolableError):
            hg.structural_reset("FD-01")

    def test_break_union_11_unicode_bidi_injection_rejected(self) -> None:
        res = sanitize_and_guard_text("approve\u202e\u200bcommand")
        self.assertEqual(res["verdict"], "IMPOSSIBLE")

    def test_break_union_12_interaction_principles_seal_tamper_rejected(self) -> None:
        bad = list(CANONICAL_INTERACTION_PRINCIPLES)
        bad[-1] = dataclasses.replace(bad[-1], inviolable=False)
        with self.assertRaises(InteractionPrincipleViolationError):
            assert_interaction_principles_intact(bad)

    def test_break_union_13_p02_expired_grant_and_p04_escalation_refused(self) -> None:
        reg = GovernanceRegistry()
        reg.register_principal("root", "human", "fp-root")
        reg.register_principal("iss", "human", "fp-iss", attested_by="root")
        reg.register_principal("op", "human", "fp-op", attested_by="root")
        gk = SupelaGatekeeper(reg, b"break-union-13-secret-key-bytes")
        g = gk.issue_grant(
            grant_id="g13",
            principal_id="op",
            issuer_id="iss",
            scope="local:a",
            rights={"read"},
            issued_at_utc=10,
            expires_at_utc=50,
        )
        self.assertFalse(
            gk.evaluate(grant=g, principal_id="op", action_scope="global:all", required_rights={"read"}, now_utc=20).allowed
        )
        self.assertFalse(
            gk.evaluate(grant=g, principal_id="op", action_scope="local:a", required_rights={"read"}, now_utc=50).allowed
        )

    def test_break_union_14_envelope_honesty_and_mmr_tamper(self) -> None:
        ps1_text = (ROOT / "tools" / "zero-absolu.ps1").read_text(encoding="utf-8-sig")
        env = SupelaUnionFederator().build_envelope(ps1_text=ps1_text)
        self.assertTrue(env["self_certification_forbidden"])
        self.assertFalse(env["independence_attested"])
        self.assertFalse(env["establishes_truth"])
        self.assertTrue(env["human_arbitration_required"])
        self.assertEqual(len(env["external_unobserved_refs"]), 2)
        mmr = MerkleMountainRange()
        mmr.append({"env": env["envelope_sha256"]})
        proof = mmr.inclusion_proof(0)
        self.assertTrue(verify_inclusion_proof(proof, mmr.root()))
        self.assertFalse(verify_inclusion_proof(proof, "f" * 64))


if __name__ == "__main__":
    unittest.main()
