"""Standalone candidate tests for BIP-VAL-UNICODE-01 v1.1.0.

Run with:
    python3 -m unittest discover -s tests -p 'test_bip_val_unicode_candidate.py'
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "experiments"))

from bip_val_unicode import (
    ProvenanceRecord,
    SemanticAttestation,
    UnicodeArtifact,
    Verdict,
    validate_unicode_pair,
)


class BipValUnicodeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.prov = ProvenanceRecord(
            authority="audit-humain-supela",
            context="validation-comparative-unicode",
        )

    def test_v1_exact_identity_preserves_originals_and_passes(self) -> None:
        a = UnicodeArtifact.from_text("résumé")
        b = UnicodeArtifact.from_text("résumé")
        report = validate_unicode_pair(a, b, provenance=self.prov)

        self.assertEqual(report.verdict, Verdict.PASS_IDENTITE)
        self.assertTrue(report.v1_original_preserved)
        self.assertTrue(report.exact_identity)
        self.assertTrue(report.nfc_equivalent)
        self.assertEqual(a.raw_bytes, "résumé".encode("utf-8"))
        self.assertEqual(report.original_a_sha256, report.original_b_sha256)
        # Sans V4 séparé, le passage au canal suivant reste bloqué
        self.assertFalse(report.v4_semantic_validated)
        self.assertFalse(report.can_advance_channel)

    def test_v2_v3_nfc_equivalence_distinct_from_exact_identity(self) -> None:
        # 'é' précomposé (U+00E9) vs 'e' + accent aigu combinant (U+0065 U+0301)
        precomposed = UnicodeArtifact.from_text("\u00e9")
        decomposed = UnicodeArtifact.from_text("e\u0301")

        report = validate_unicode_pair(precomposed, decomposed, provenance=self.prov)

        self.assertEqual(report.verdict, Verdict.PASS_NFC)
        self.assertTrue(report.v1_original_preserved)
        self.assertTrue(report.v2_nfc_copy_only)
        self.assertTrue(report.v3_identity_distinguished)
        self.assertFalse(report.exact_identity)
        self.assertTrue(report.nfc_equivalent)
        # Les séquences et octets originaux n'ont pas été altérés
        self.assertEqual(precomposed.text, "\u00e9")
        self.assertEqual(decomposed.text, "e\u0301")
        self.assertNotEqual(report.original_a_sha256, report.original_b_sha256)

    def test_nfkc_for_probative_content_is_rejected_and_distinct_meanings_diverge(self) -> None:
        # 'x²' vs 'x2' : NFKC les fusionnerait, NFC les distingue légitimement
        sup = UnicodeArtifact.from_text("x\u00b2")
        plain = UnicodeArtifact.from_text("x2")

        report_nfc = validate_unicode_pair(sup, plain, provenance=self.prov)
        self.assertEqual(report_nfc.verdict, Verdict.DIVERGENT)
        self.assertFalse(report_nfc.nfc_equivalent)

        # Tentative explicite de demander NFKC sur contenu probatoire -> refusé
        report_nfkc = validate_unicode_pair(
            sup, plain, provenance=self.prov, normalization_form="NFKC"
        )
        self.assertEqual(report_nfkc.verdict, Verdict.DIVERGENT)
        self.assertFalse(report_nfkc.v2_nfc_copy_only)
        self.assertFalse(report_nfkc.can_advance_channel)

    def test_v4_semantic_channel_requires_explicit_separate_attestation(self) -> None:
        a = UnicodeArtifact.from_text("\u00e9")
        b = UnicodeArtifact.from_text("e\u0301")

        # Sans attestation sémantique, can_advance_channel doit rester False
        without_sem = validate_unicode_pair(a, b, provenance=self.prov)
        self.assertEqual(without_sem.verdict, Verdict.PASS_NFC)
        self.assertFalse(without_sem.can_advance_channel)

        # Avec attestation sémantique séparée, le passage devient autorisé
        sem = SemanticAttestation(
            validated=True,
            reference="REF-SEM-01",
            authority="validateur-semantique-humain",
        )
        with_sem = validate_unicode_pair(a, b, provenance=self.prov, semantic=sem)
        self.assertEqual(with_sem.verdict, Verdict.PASS_NFC)
        self.assertTrue(with_sem.v4_semantic_validated)
        self.assertTrue(with_sem.can_advance_channel)

    def test_v5_missing_provenance_fails_closed_to_inconnu(self) -> None:
        a = UnicodeArtifact.from_text("supela")
        b = UnicodeArtifact.from_text("supela")

        report_none = validate_unicode_pair(a, b, provenance=None)
        self.assertEqual(report_none.verdict, Verdict.INCONNU)
        self.assertFalse(report_none.v5_provenance_verified)
        self.assertFalse(report_none.can_advance_channel)

        incomplete_prov = ProvenanceRecord(authority=" ", context="ctx")
        report_empty = validate_unicode_pair(a, b, provenance=incomplete_prov)
        self.assertEqual(report_empty.verdict, Verdict.INCONNU)
        self.assertFalse(report_empty.v5_provenance_verified)

    def test_missing_artifact_fails_closed_to_inconnu(self) -> None:
        a = UnicodeArtifact.from_text("supela")
        report = validate_unicode_pair(a, None, provenance=self.prov)
        self.assertEqual(report.verdict, Verdict.INCONNU)
        self.assertFalse(report.v1_original_preserved)
        self.assertFalse(report.can_advance_channel)


if __name__ == "__main__":
    unittest.main()
