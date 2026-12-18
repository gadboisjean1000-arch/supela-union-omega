from __future__ import annotations

import unittest

from supela_union.hypergraph import (
    BHyperedge,
    FundamentalRightInviolableError,
    RelationType,
    UnifiedEpistemicHypergraph,
    verify_a12_bijection,
)
from supela_union.interaction_principles import GovernanceRegistry
from supela_union.lattice import EpistemicStatus


class TestHypergraphEmergence(unittest.TestCase):
    def test_tarjan_scc_blocks_unanchored_cycle_and_rejects_dependent_anchor(self) -> None:
        reg = GovernanceRegistry(require_attested_governance=True)
        reg.register_principal("root", "human", "fp-root")
        reg.register_principal("ver", "human", "fp-ver", attested_by="root")
        hg = UnifiedEpistemicHypergraph(registry=reg)
        hg.add_node("C1", origin_ids=("o1",))
        hg.add_node("C2", origin_ids=("o2",))
        hg.add_edge(BHyperedge("e1", RelationType.JUSTIFICATION, ("C1",), "C2"))
        hg.add_edge(BHyperedge("e2", RelationType.JUSTIFICATION, ("C2",), "C1"))

        res = hg.evaluate_eaas_cycles_and_invalidations()
        self.assertEqual(res["cyclic_sccs"], [["C1", "C2"]])
        self.assertEqual(res["unanchored_nodes"], ["C1", "C2"])
        self.assertFalse(hg.nodes["C1"].usable_as_proof)

        # Anchor depending on cycle member rejected
        with self.assertRaisesRegex(ValueError, "ANCHOR_NOT_INDEPENDENT_OF_CYCLE"):
            hg.verify_external_anchor(
                "C1",
                verifier_id="ver",
                source_active=True,
                proof_valid_unexpired=True,
                pi0_active=False,
                anchor_origin_ids=("C2",),
            )

        # Truly independent external human anchor succeeds
        hg.verify_external_anchor(
            "C1",
            verifier_id="ver",
            source_active=True,
            proof_valid_unexpired=True,
            pi0_active=False,
            anchor_origin_ids=("ext-src-99",),
        )
        self.assertTrue(hg.nodes["C1"].usable_as_proof)
        self.assertEqual(hg.nodes["C1"].epistemic_status, EpistemicStatus.ESTABLISHED)
        self.assertTrue(hg.verify_history_chain())

    def test_dual_resets_and_fundamental_right_protection(self) -> None:
        hg = UnifiedEpistemicHypergraph()
        hg.add_node("ROOT_R")
        hg.add_node("CHILD_R")
        hg.add_node("RIGHT_0", is_fundamental_right=True)
        hg.add_edge(BHyperedge("dep1", RelationType.DEPENDENCY, ("ROOT_R",), "CHILD_R"))

        hg.epistemic_reset("ROOT_R")
        self.assertFalse(hg.nodes["ROOT_R"].usable_as_proof)
        self.assertTrue(hg.nodes["ROOT_R"].structurally_available)
        self.assertTrue(hg.nodes["CHILD_R"].structurally_available)

        affected = hg.structural_reset("ROOT_R")
        self.assertEqual(affected, ["ROOT_R", "CHILD_R"])
        self.assertFalse(hg.nodes["CHILD_R"].structurally_available)
        self.assertTrue(hg.verify_history_chain())

        with self.assertRaises(FundamentalRightInviolableError):
            hg.epistemic_reset("RIGHT_0")
        with self.assertRaises(FundamentalRightInviolableError):
            hg.structural_reset("RIGHT_0")

    def test_relational_emergence_and_conditions_mismatch(self) -> None:
        hg = UnifiedEpistemicHypergraph()
        hg.add_node("A", origin_ids=("sa",))
        hg.add_node("B", origin_ids=("sb",))
        res = hg.evaluate_relational_emergence(
            "A",
            "B",
            "REL_1",
            obs_a=("x",),
            obs_b=("y",),
            obs_ab=("x", "y", "t"),
            conditions_a={"k": 1},
            conditions_b={"k": 1},
            conditions_r={"k": 1},
        )
        self.assertEqual(res["status"], "WITNESSED")
        self.assertEqual(res["witnesses"], ["t"])
        self.assertFalse(res["diminishes_a"])
        self.assertFalse(res["diminishes_b"])
        self.assertEqual(res["max_promoted_status"], "EMERGENT")
        self.assertFalse(res["establishes_truth"])

        with self.assertRaisesRegex(ValueError, "CONDITIONS_MISMATCH"):
            hg.evaluate_relational_emergence(
                "A",
                "B",
                "REL_2",
                obs_a=("x",),
                obs_b=("y",),
                obs_ab=("t",),
                conditions_a={"k": 1},
                conditions_b={"k": 2},
                conditions_r={"k": 1},
            )

    def test_a12_bijection(self) -> None:
        ok = verify_a12_bijection(["a.py", "b.md"], ["b.md", "a.py"])
        self.assertTrue(ok["conforme"])
        bad = verify_a12_bijection(["a.py", "c.py"], ["a.py", "d.py"])
        self.assertFalse(bad["conforme"])
        self.assertEqual(bad["orphans"], ["c.py"])
        self.assertEqual(bad["missing"], ["d.py"])


if __name__ == "__main__":
    unittest.main()
