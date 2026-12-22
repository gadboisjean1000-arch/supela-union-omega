"""Standalone candidate tests for BIP-VAL-UNICODE-01 v1.1.1.

Run with:
    python3 -m unittest discover -s tests -p 'test_bip_val_unicode_candidate.py'
"""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "experiments"))

from bip_val_unicode import (
    ProvenanceRecord,
    SemanticAttestation,
    UnicodeArtifact,
    Verdict,
    validate_raw_bytes_pair,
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
        self.assertFalse(report.v4_semantic_validated)
        self.assertFalse(report.can_advance_channel)

    def test_v2_v3_nfc_equivalence_distinct_from_exact_identity(self) -> None:
        precomposed = UnicodeArtifact.from_text("\u00e9")
        decomposed = UnicodeArtifact.from_text("e\u0301")

        report = validate_unicode_pair(precomposed, decomposed, provenance=self.prov)

        self.assertEqual(report.verdict, Verdict.PASS_NFC)
        self.assertTrue(report.v1_original_preserved)
        self.assertTrue(report.v2_nfc_copy_only)
        self.assertTrue(report.v3_identity_distinguished)
        self.assertFalse(report.exact_identity)
        self.assertTrue(report.nfc_equivalent)
        self.assertEqual(precomposed.text, "\u00e9")
        self.assertEqual(decomposed.text, "e\u0301")
        self.assertNotEqual(report.original_a_sha256, report.original_b_sha256)

    def test_nfkc_and_nfkd_for_probative_content_are_rejected(self) -> None:
        sup = UnicodeArtifact.from_text("x\u00b2")
        plain = UnicodeArtifact.from_text("x2")

        report_nfc = validate_unicode_pair(sup, plain, provenance=self.prov)
        self.assertEqual(report_nfc.verdict, Verdict.DIVERGENT)
        self.assertFalse(report_nfc.nfc_equivalent)

        for forbidden in ("NFKC", "NFKD"):
            rep = validate_unicode_pair(
                sup, plain, provenance=self.prov, normalization_form=forbidden
            )
            self.assertEqual(rep.verdict, Verdict.DIVERGENT)
            self.assertFalse(rep.v2_nfc_copy_only)
            self.assertFalse(rep.can_advance_channel)
            self.assertIn("FORBIDDEN_NORMALIZATION_FORM", rep.security_flags)

    def test_v4_semantic_channel_requires_explicit_separate_attestation(self) -> None:
        a = UnicodeArtifact.from_text("\u00e9")
        b = UnicodeArtifact.from_text("e\u0301")

        without_sem = validate_unicode_pair(a, b, provenance=self.prov)
        self.assertEqual(without_sem.verdict, Verdict.PASS_NFC)
        self.assertFalse(without_sem.can_advance_channel)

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

    def test_missing_artifact_and_invalid_utf8_bytes_fail_closed_to_inconnu(self) -> None:
        a = UnicodeArtifact.from_text("supela")
        report = validate_unicode_pair(a, None, provenance=self.prov)
        self.assertEqual(report.verdict, Verdict.INCONNU)
        self.assertFalse(report.v1_original_preserved)

        invalid_report = validate_raw_bytes_pair(
            b"\xff\xfe", b"supela", provenance=self.prov
        )
        self.assertEqual(invalid_report.verdict, Verdict.INCONNU)
        self.assertIn("RAW_INPUT_DECODE_OR_BOUND_ERROR", invalid_report.security_flags)
        self.assertFalse(invalid_report.can_advance_channel)

    def test_security_guard_rejects_bidi_override_and_nul_without_mutating_original(self) -> None:
        bidi = UnicodeArtifact.from_text("abc\u202edef")
        clean = UnicodeArtifact.from_text("abcdef")
        rep_bidi = validate_unicode_pair(bidi, clean, provenance=self.prov)
        self.assertEqual(rep_bidi.verdict, Verdict.DIVERGENT)
        self.assertTrue(any("BIDI_OVERRIDE_U+202E" in f for f in rep_bidi.security_flags))
        self.assertEqual(bidi.text, "abc\u202edef")

        nul = UnicodeArtifact.from_text("abc\x00def")
        rep_nul = validate_unicode_pair(nul, clean, provenance=self.prov)
        self.assertEqual(rep_nul.verdict, Verdict.DIVERGENT)
        self.assertTrue(any("NUL_BYTE_U+0000" in f for f in rep_nul.security_flags))

    def test_cli_json_deterministic_report_and_require_channel_exit_code(self) -> None:
        script = str(ROOT / "experiments" / "bip_val_unicode.py")
        proc = subprocess.run(
            [
                sys.executable,
                script,
                "--a-hex",
                "c3a9",  # U+00E9 in UTF-8
                "--b-hex",
                "65cc81",  # U+0065 U+0301 in UTF-8
                "--authority",
                "audit-ci",
                "--context",
                "test-cli",
                "--require-channel",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        # PASS_NFC sans V4 -> verdict PASS_NFC mais exit code 2 avec --require-channel
        self.assertEqual(proc.returncode, 2)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["verdict"], "PASS_NFC")
        self.assertEqual(payload["status"], "HUMAN_VALIDATED_OPERATIONAL")
        self.assertEqual(payload["human_ratification"]["author"], "Jean-François Gadbois")
        self.assertTrue(payload["human_ratification"]["operational_approved"])
        self.assertFalse(payload["can_advance_channel"])
        self.assertEqual(len(payload["report_sha256"]), 64)


if __name__ == "__main__":
    unittest.main()
