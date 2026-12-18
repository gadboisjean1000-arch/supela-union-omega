from __future__ import annotations

import dataclasses
import unittest

from supela_union.canonical import canonical_json, canonical_sha256, sanitize_and_guard_text
from supela_union.interaction_principles import (
    CANONICAL_INTERACTION_PRINCIPLES,
    INTERACTION_PRINCIPLES_SEAL,
    VALID_TRIGGERS,
    GovernanceRegistry,
    InteractionPrincipleViolationError,
    ProbeStatus,
    assert_interaction_principles_intact,
    validate_trigger,
)


class TestInteractionPrinciples(unittest.TestCase):
    def test_twenty_inviolable_principles_intact(self) -> None:
        self.assertEqual(len(CANONICAL_INTERACTION_PRINCIPLES), 20)
        seal = assert_interaction_principles_intact(CANONICAL_INTERACTION_PRINCIPLES)
        self.assertEqual(seal, INTERACTION_PRINCIPLES_SEAL)
        self.assertTrue(all(p.inviolable for p in CANONICAL_INTERACTION_PRINCIPLES))

    def test_principle_tampering_rejected(self) -> None:
        altered = list(CANONICAL_INTERACTION_PRINCIPLES)
        altered[0] = dataclasses.replace(altered[0], statement="Source == Vérité")
        with self.assertRaises(InteractionPrincipleViolationError):
            assert_interaction_principles_intact(altered)

    def test_probe_status_zero_vide_ne_zero_vert(self) -> None:
        self.assertEqual(int(ProbeStatus.DIGEST_CONCORDANT), 0)
        self.assertEqual(int(ProbeStatus.DIGEST_DIVERGENT), 1)
        self.assertEqual(int(ProbeStatus.SONDE_INEXECUTABLE), 3)
        self.assertNotEqual(ProbeStatus.SONDE_INEXECUTABLE, ProbeStatus.DIGEST_CONCORDANT)

    def test_valid_triggers_and_ev_ia_rejected(self) -> None:
        self.assertEqual(VALID_TRIGGERS, frozenset({"EV-FS", "EV-GIT", "EV-CI", "EV-AUDIT"}))
        for trig in VALID_TRIGGERS:
            self.assertEqual(validate_trigger(trig), trig)
        with self.assertRaises(InteractionPrincipleViolationError):
            validate_trigger("EV-IA")

    def test_canonical_json_and_unicode_guard(self) -> None:
        self.assertEqual(canonical_json({"b": 1, "a": 2}), '{"a":2,"b":1}')
        self.assertEqual(canonical_sha256({"a": 2, "b": 1}), canonical_sha256({"b": 1, "a": 2}))
        with self.assertRaises(ValueError):
            canonical_json({"x": float("nan")})

        ok = sanitize_and_guard_text("Supela-Union-Omega 2026")
        self.assertTrue(ok["accepted"])
        bidi = sanitize_and_guard_text("abc\u202edef")
        self.assertEqual(bidi["verdict"], "IMPOSSIBLE")
        self.assertIn("BIDI_OVERRIDE_DETECTED", bidi["reasons"])
        mixed = sanitize_and_guard_text("аdmin")  # cyrillic 'а' + latin 'dmin'
        self.assertEqual(mixed["verdict"], "IMPOSSIBLE")
        self.assertIn("MIXED_SCRIPT_CONFUSABLE", mixed["reasons"])

    def test_governance_registry_anti_ai_and_anti_sybil(self) -> None:
        reg = GovernanceRegistry(require_attested_governance=True)
        reg.register_principal("h-root", "human", "fp-root")
        reg.register_principal("h-1", "human", "fp-1", attested_by="h-root")
        reg.register_principal("h-2", "human", "fp-2", attested_by="h-root")
        reg.register_principal("ai-a", "ai", "fp-ai-a", provider_id="p1", model_family="m1")
        reg.register_principal("ai-b", "llm", "fp-ai-b", provider_id="p1", model_family="m2")

        # Anti-blanchiment permanent par id et par empreinte
        with self.assertRaises(InteractionPrincipleViolationError):
            reg.register_principal("ai-a", "human", "fp-ai-a")
        with self.assertRaises(InteractionPrincipleViolationError):
            reg.register_principal("alias-human", "human", "fp-ai-a")

        # Anti-Sybil clé partagée
        with self.assertRaises(InteractionPrincipleViolationError):
            reg.register_principal("h-sybil", "human", "fp-1", attested_by="h-root")

        # Auto-attestation et attestation IA interdites
        with self.assertRaises(InteractionPrincipleViolationError):
            reg.register_principal("h-self", "human", "fp-self", attested_by="h-self")
        with self.assertRaises(InteractionPrincipleViolationError):
            reg.register_principal("h-ai-att", "human", "fp-ai-att", attested_by="ai-a")

        # Levée Π₀ exige 3 acteurs humains attestés et issuer != verifier
        with self.assertRaises(InteractionPrincipleViolationError):
            reg.assert_lift_pi0_actors("h-1", "h-1", "h-1")
        with self.assertRaises(InteractionPrincipleViolationError):
            reg.assert_lift_pi0_actors("ai-a", "h-1", "h-2")
        receipt = reg.assert_lift_pi0_actors("h-1", "h-1", "h-2")
        self.assertEqual(receipt["self_certification_forbidden"], "true")
        self.assertEqual(receipt["independence_attested"], "false")

        # Paire adversariale corrélée
        pair = reg.check_adversarial_pair("ai-a", "ai-b")
        self.assertIn("CORRELATED_MODEL_PAIR", pair["signals"])
        self.assertFalse(pair["independence_attested"])
        self.assertTrue(pair["human_arbitration_required"])
        self.assertFalse(pair["establishes_truth"])


if __name__ == "__main__":
    unittest.main()
