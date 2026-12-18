from __future__ import annotations

import unittest
from pathlib import Path

from supela_union.noninterference import (
    audit_zero_absolu_ps1,
    compute_exact_pid,
    jensen_shannon_divergence,
    kl_divergence,
    shannon_entropy,
    verify_zero_absolu_noninterference,
)

ROOT = Path(__file__).resolve().parent.parent


class TestNonInterferenceAndPID(unittest.TestCase):
    def test_echo_model_strict_non_interference(self) -> None:
        res = verify_zero_absolu_noninterference(
            payloads=["msg-1", "msg-2"],
            contexts=[
                {"UserId": "JF-LOCAL", "SystemTag": "SUPELA-K3-OMEGA"},
                {"UserId": "ALT-LOCAL", "SystemTag": "TEST-NODE"},
            ],
            timestamps=["2026-12-18T00:00:00Z", "2027-01-01T12:34:56Z"],
        )
        self.assertTrue(res["non_interference_holds"])
        self.assertEqual(res["mutual_information_u_eout_bits"], 0.0)
        self.assertFalse(res["establishes_truth"])

    def test_real_zero_absolu_ps1_passes_static_audit(self) -> None:
        ps1_path = ROOT / "tools" / "zero-absolu.ps1"
        raw = ps1_path.read_bytes()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"), "UTF-8 BOM required for PowerShell 5.1")
        self.assertIn(b"\r\n", raw)
        res = audit_zero_absolu_ps1(raw.decode("utf-8-sig"))
        self.assertTrue(res["passed"], msg=str(res))
        self.assertTrue(res["zero_outbound_static_ok"])
        self.assertTrue(res["fail_closed_static_ok"])
        self.assertFalse(res["establishes_windows_runtime_execution"])

    def test_shannon_kl_jsd_and_exact_pid(self) -> None:
        self.assertAlmostEqual(shannon_entropy({"0": 0.5, "1": 0.5}), 1.0, places=9)
        self.assertAlmostEqual(kl_divergence({"0": 0.5, "1": 0.5}, {"0": 0.5, "1": 0.5}), 0.0, places=9)
        self.assertAlmostEqual(jensen_shannon_divergence({"0": 1.0, "1": 0.0}, {"0": 0.0, "1": 1.0}), 1.0, places=9)
        with self.assertRaises(ValueError):
            kl_divergence({"0": 1.0}, {"1": 1.0})

        xor_dist = {
            ("0", "0", "0"): 0.25,
            ("0", "1", "1"): 0.25,
            ("1", "0", "1"): 0.25,
            ("1", "1", "0"): 0.25,
        }
        pid = compute_exact_pid(xor_dist, conditions={"ctx": "same"})
        self.assertAlmostEqual(pid["i_a_y_bits"], 0.0, places=9)
        self.assertAlmostEqual(pid["i_b_y_bits"], 0.0, places=9)
        self.assertAlmostEqual(pid["i_ab_y_bits"], 1.0, places=9)
        self.assertAlmostEqual(pid["synergy_bits"], 1.0, places=9)
        self.assertFalse(pid["establishes_truth"])

        # Redundant copy triggers P-3 ZERO_MARGINAL_INFORMATION_GAIN
        copy_dist = {("0", "0", "0"): 0.5, ("1", "1", "1"): 0.5}
        pid_copy = compute_exact_pid(copy_dist, conditions={"ctx": "same"})
        self.assertAlmostEqual(pid_copy["redundancy_imin_bits"], 1.0, places=9)
        self.assertIn("ZERO_MARGINAL_INFORMATION_GAIN", pid_copy["signals_p3"])
        self.assertFalse(pid_copy["establishes_truth"])

        # CONDITIONS_MISMATCH rejected
        with self.assertRaisesRegex(ValueError, "CONDITIONS_MISMATCH"):
            compute_exact_pid(xor_dist, conditions={"ctx": "c1"}, conditions_a={"ctx": "c2"})


if __name__ == "__main__":
    unittest.main()
