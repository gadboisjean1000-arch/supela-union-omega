"""Vérificateur automatisé (0 USD PMU) pour la branche candidate supela-union-omega."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
CARGO_TOML = ROOT / "rust" / "supela-union-verifier" / "Cargo.toml"


def run_step(label: str, cmd: list[str], *, env: dict[str, str] | None = None, allow_codes: tuple[int, ...] = (0,)) -> subprocess.CompletedProcess[str]:
    print(f"\n=== {label} ===")
    proc = subprocess.run(cmd, cwd=str(ROOT), env=env, capture_output=True, text=True)
    if proc.stdout:
        print(proc.stdout.strip())
    if proc.stderr:
        print(proc.stderr.strip(), file=sys.stderr if proc.returncode not in allow_codes else sys.stdout)
    if proc.returncode not in allow_codes:
        raise RuntimeError(f"{label} failed with exit code {proc.returncode}")
    return proc


def main() -> int:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT)

    run_step(
        "1. Python Unit & Candidate Tests",
        [sys.executable, "-m", "unittest", "discover", "-v", "-s", "tests", "-p", "test_*.py"],
        env=env,
    )
    run_step(
        "2. Mutation Suite (12/12 mutants)",
        [sys.executable, "scripts/run_mutation_suite.py"],
        env=env,
    )
    run_step(
        "3. Rust Format Check",
        ["cargo", "fmt", "--manifest-path", str(CARGO_TOML), "--check"],
    )
    run_step(
        "4. Rust Clippy (-D warnings)",
        ["cargo", "clippy", "--manifest-path", str(CARGO_TOML), "--all-targets", "--", "-D", "warnings"],
    )
    run_step(
        "5. Rust Unit Tests",
        ["cargo", "test", "--manifest-path", str(CARGO_TOML), "--all-targets"],
    )

    cli_proc = run_step(
        "6. BIP-VAL-UNICODE-01 CLI Smoke Verification",
        [
            sys.executable,
            "experiments/bip_val_unicode.py",
            "--a-hex",
            "c3a9",
            "--b-hex",
            "65cc81",
            "--authority",
            "supela-skill-runner",
            "--context",
            "automated-smoke",
            "--require-channel",
        ],
        allow_codes=(2,),
    )
    payload = json.loads(cli_proc.stdout)
    assert payload["verdict"] == "PASS_NFC"
    assert payload["can_advance_channel"] is False
    assert len(payload["report_sha256"]) == 64
    print(f"[SKILL] OK | report_sha256={payload['report_sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
