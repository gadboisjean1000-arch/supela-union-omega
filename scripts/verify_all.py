"""Exécuteur unique de bout en bout pour Supela-Union-Omega (Python + Mutation + Manifeste + A12 + Rust)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUST_DIR = ROOT / "rust" / "supela-union-verifier"


def run_step(label: str, cmd: list[str], cwd: Path = ROOT) -> None:
    print(f"\n=== {label} ===")
    proc = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True)
    if proc.stdout:
        print(proc.stdout.strip())
    if proc.stderr:
        print(proc.stderr.strip(), file=sys.stderr if proc.returncode != 0 else sys.stdout)
    if proc.returncode != 0:
        raise RuntimeError(f"{label} failed with exit code {proc.returncode}")


def main() -> int:
    run_step(
        "1. Python Unit, P02/P04 & BREAK-UNION-01..14 Tests",
        [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py", "-v"],
    )
    run_step(
        "2. Mutation Suite (12/12 mutants)",
        [sys.executable, "scripts/run_mutation_suite.py"],
    )
    run_step(
        "3. Manifest & Append-Only Registry Verification",
        [sys.executable, "scripts/seal_union_manifest.py", "--verify"],
    )
    run_step(
        "4. A12 Bijection Check (0 orphans, 0 missing)",
        [sys.executable, "scripts/verify_a12.py"],
    )
    run_step(
        "5. Rust Format Check",
        ["cargo", "fmt", "--check"],
        cwd=RUST_DIR,
    )
    run_step(
        "6. Rust Clippy (-D warnings)",
        ["cargo", "clippy", "--all-targets", "--", "-D", "warnings"],
        cwd=RUST_DIR,
    )
    run_step(
        "7. Rust Unit Tests",
        ["cargo", "test", "--all-targets"],
        cwd=RUST_DIR,
    )
    run_step(
        "8. Independent Rust Verifier on Sealed Manifest & Registry",
        [
            "cargo",
            "run",
            "--quiet",
            "--",
            "--manifest",
            str(ROOT / "MANIFEST_UNION.sha256.json"),
            "--registry",
            str(ROOT / "registry" / "supela-union-registry.jsonl"),
            "--root",
            str(ROOT),
        ],
        cwd=RUST_DIR,
    )
    print("\n[VERIFY_ALL] TOUS LES CONTRÔLES LOCAUX SONT VERTS (EXIT=0)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
