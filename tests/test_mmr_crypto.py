from __future__ import annotations

import unittest

from supela_union.interaction_principles import GovernanceRegistry, InteractionPrincipleViolationError
from supela_union.mmr_crypto import (
    CrossRepoWitnessNetwork,
    MerkleMountainRange,
    build_consistency_proof,
    build_synthetic_tstinfo_der_for_test,
    merkle_root_rfc6962,
    parse_and_verify_rfc3161_tstinfo_der,
    verify_consistency_proof,
    verify_goldilocks_state_polynomial,
    verify_inclusion_proof,
)


class TestMMRCrypto(unittest.TestCase):
    def test_mmr_inclusion_proofs_for_multiple_sizes(self) -> None:
        for count in (1, 2, 3, 5, 7, 13):
            mmr = MerkleMountainRange()
            for i in range(count):
                mmr.append({"index": i, "payload": f"leaf-{i}"})
            root = mmr.root()
            for i in range(count):
                proof = mmr.inclusion_proof(i)
                self.assertTrue(verify_inclusion_proof(proof, root))
                tampered = dict(proof)
                tampered["leaf_hash"] = ("a" if proof["leaf_hash"][0] != "a" else "b") + proof[
                    "leaf_hash"
                ][1:]
                self.assertFalse(verify_inclusion_proof(tampered, root))

    def test_rfc6962_consistency_proofs_all_pairs_small_n(self) -> None:
        leaves = [f"entry-{i}".encode("utf-8") for i in range(10)]
        for n in range(1, len(leaves) + 1):
            root_n = merkle_root_rfc6962(leaves[:n])
            for m in range(1, n + 1):
                root_m = merkle_root_rfc6962(leaves[:m])
                proof = build_consistency_proof(leaves[:n], m)
                self.assertTrue(verify_consistency_proof(m, n, root_m, root_n, proof))
                if m < n:
                    bad_root = ("0" if root_m[0] != "0" else "1") + root_m[1:]
                    self.assertFalse(verify_consistency_proof(m, n, bad_root, root_n, proof))

    def test_witness_network_equivocation_and_self_cert_forbidden(self) -> None:
        reg = GovernanceRegistry(require_attested_governance=True)
        reg.register_principal("root", "human", "fp-root")
        reg.register_principal("w1", "human", "fp-w1", attested_by="root")
        reg.register_principal("w2", "human", "fp-w2", attested_by="root")
        reg.register_principal("ai-w", "ai", "fp-ai")

        with self.assertRaises(InteractionPrincipleViolationError):
            CrossRepoWitnessNetwork(reg, ["w1", "ai-w"], threshold=1)

        net = CrossRepoWitnessNetwork(reg, ["w1", "w2"], threshold=2)
        with self.assertRaises(InteractionPrincipleViolationError):
            net.attest_root(producer_id="w1", witness_id="w1", tree_size=4, mmr_root="a" * 64)

        r1 = net.attest_root(producer_id="repo-x", witness_id="w1", tree_size=4, mmr_root="a" * 64)
        self.assertEqual(r1["status"], "ATTESTED")
        eq = net.attest_root(producer_id="repo-x", witness_id="w1", tree_size=4, mmr_root="b" * 64)
        self.assertEqual(eq["status"], "EQUIVOCATION_DETECTED")
        net.attest_root(producer_id="repo-x", witness_id="w2", tree_size=4, mmr_root="a" * 64)
        q = net.check_quorum(4, "a" * 64)
        self.assertTrue(q["quorum_reached"])
        self.assertTrue(q["self_certification_forbidden"])

    def test_goldilocks_polynomial_and_rfc3161_der_parser(self) -> None:
        g = verify_goldilocks_state_polynomial([11, 22, 33, 44, 55], num_queries=6)
        self.assertTrue(g["evaluations_consistent"])
        self.assertEqual(g["degree"], 4)

        expected_digest = "ab" * 32
        der = build_synthetic_tstinfo_der_for_test(expected_digest)
        parsed = parse_and_verify_rfc3161_tstinfo_der(der, expected_digest)
        self.assertTrue(parsed["valid_structure"])
        self.assertTrue(parsed["imprint_matches"])
        self.assertFalse(parsed["tsa_signature_verified"])

        wrong = parse_and_verify_rfc3161_tstinfo_der(der, "cd" * 32)
        self.assertFalse(wrong["imprint_matches"])


if __name__ == "__main__":
    unittest.main()
