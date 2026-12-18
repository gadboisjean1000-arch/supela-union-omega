from __future__ import annotations

import unittest
from fractions import Fraction

from supela_union.lattice import (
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


class TestLatticeMath(unittest.TestCase):
    def test_exhaustive_lattice_heyting_and_pi0_axioms(self) -> None:
        report = verify_lattice_and_heyting_axioms()
        self.assertTrue(report["all_axioms_verified"], msg=str(report))
        self.assertEqual(report["product_cardinality"], 75)

    def test_non_amplification_empty_fail_closed(self) -> None:
        self.assertEqual(enforce_non_amplification([], [ProofLatticeLevel.G4_SCELLE_LOCAL]), AuthorityLevel.A0_NONE)
        self.assertEqual(enforce_non_amplification([AuthorityLevel.A4_RATIFIED], []), AuthorityLevel.A0_NONE)
        self.assertEqual(
            enforce_non_amplification(
                [AuthorityLevel.A4_RATIFIED, AuthorityLevel.A2_LOCAL_OP],
                [ProofLatticeLevel.G3_REPRODUIT_CROISE, ProofLatticeLevel.G1_OBSERVE],
            ),
            AuthorityLevel.A1_ADVISORY,
        )

    def test_conjunctive_gate_and_pi0_preservation(self) -> None:
        ok_state = ProductLatticeState(
            EpistemicStatus.EMERGENT,
            ProofLatticeLevel.G3_REPRODUIT_CROISE,
            AuthorityLevel.A3_SCOPED_REVIEW,
            OperationalGate.ALLOW_BOUNDED,
        )
        p = pi0_project(ok_state)
        self.assertEqual(p.epistemic, EpistemicStatus.EMERGENT)
        self.assertEqual(p.proof, ProofLatticeLevel.G3_REPRODUIT_CROISE)
        self.assertEqual(p.authority, AuthorityLevel.A0_NONE)
        self.assertEqual(p.gate, OperationalGate.DENY)
        self.assertEqual(pi0_project(p), p)

        empty_gate = evaluate_conjunctive_gate([])
        self.assertEqual(empty_gate.gate, OperationalGate.DENY)
        self.assertEqual(empty_gate.authority, AuthorityLevel.A0_NONE)

    def test_vr_fractal_omega_exact_rationals(self) -> None:
        conv = evaluate_vr_fractal_omega(Fraction(1, 1), Fraction(1, 1), Fraction(0, 1))
        self.assertTrue(conv["converged"])
        self.assertEqual(conv["p_t_exact"], "2")

        unresolved = evaluate_vr_fractal_omega(Fraction(1, 1), Fraction(1, 1), Fraction(5, 1))
        self.assertFalse(unresolved["converged"])
        self.assertEqual(unresolved["status"], "MACRO_TURBULENCE_UNRESOLVED")

        descent = evaluate_vr_fractal_omega(
            Fraction(1, 1),
            Fraction(1, 1),
            Fraction(5, 1),
            sub_scales=[
                (Fraction(1, 1), Fraction(1, 1), Fraction(1, 200)),
                (Fraction(2, 1), Fraction(0, 1), Fraction(0, 1)),
            ],
        )
        self.assertTrue(descent["converged"])
        self.assertEqual(descent["status"], "CONVERGED_BY_FRACTAL_DESCENT")

        with self.assertRaises(ValueError):
            evaluate_vr_fractal_omega(1, 1, Fraction(-1, 10))
        with self.assertRaises(ValueError):
            evaluate_vr_fractal_omega(1, 1, 0, complexity=0)


if __name__ == "__main__":
    unittest.main()
