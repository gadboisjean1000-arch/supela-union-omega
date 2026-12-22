"""Vérificateur automatisé (0 USD PMU, hors-réseau, sans secret) pour supela-union-omega."""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
CARGO_TOML = ROOT / "rust" / "supela-union-verifier" / "Cargo.toml"

ALLOWED_STDLIB_IMPORTS = frozenset(
    {
        "__future__",
        "argparse",
        "ast",
        "dataclasses",
        "enum",
        "hashlib",
        "json",
        "os",
        "pathlib",
        "re",
        "subprocess",
        "sys",
        "typing",
        "unicodedata",
        "unittest",
        "bip_val_unicode",
    }
)
FORBIDDEN_NET_OR_SECRET_RE = re.compile(
    r"(urllib|requests|httpx|aiohttp|socket|http\.client|ghp_|github_pat_|AKIA|AIza|"
    r"BEGIN [A-Z ]*PRIVATE KEY|api_key|secret_key|bearer\s+[A-Za-z0-9._-]+|https?://)",
    re.IGNORECASE,
)


def check_offline_and_no_secrets() -> None:
    """Vérifie par AST et regex que les fichiers candidats restent strictement hors-réseau et sans secret."""
    print("\n=== 0. Offline AST & Zero-Secret Audit ===")
    py_targets = (
        ROOT / "experiments" / "bip_val_unicode.py",
        ROOT / "tests" / "test_bip_val_unicode_candidate.py",
        Path(__file__).resolve(),
    )
    doc_targets = (
        ROOT / "experiments" / "BIP-VAL-UNICODE-01.md",
        Path(__file__).resolve().parents[1] / "SKILL.md",
    )
    for path in py_targets:
        text = path.read_text(encoding="utf-8")
        if path != Path(__file__).resolve() and FORBIDDEN_NET_OR_SECRET_RE.search(text):
            raise RuntimeError(f"Forbidden network or secret pattern in {path}")
        tree = ast.parse(text)
        mods: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                mods.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                mods.add(node.module)
        extra = mods - ALLOWED_STDLIB_IMPORTS
        if extra:
            raise RuntimeError(f"Disallowed imports in {path}: {sorted(extra)}")
    for path in doc_targets:
        text = path.read_text(encoding="utf-8")
        if FORBIDDEN_NET_OR_SECRET_RE.search(text):
            raise RuntimeError(f"Forbidden network or secret pattern in {path}")
    print("[GUARD] OFFLINE_STDLIB_ONLY & ZERO_SECRET_LEAK OK")


def run_step(
    label: str,
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    allow_codes: tuple[int, ...] = (0,),
) -> subprocess.CompletedProcess[str]:
    print(f"\n=== {label} ===")
    proc = subprocess.run(cmd, cwd=str(ROOT), env=env, capture_output=True, text=True)
    if proc.stdout:
        print(proc.stdout.strip())
    if proc.stderr:
        print(proc.stderr.strip(), file=sys.stderr if proc.returncode not in allow_codes else sys.stdout)
    if proc.returncode not in allow_codes:
        raise RuntimeError(f"{label} failed with exit code {proc.returncode}")
    return proc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Vérificateur candidat supela-union-omega")
    parser.add_argument(
        "--guards-only",
        action="store_true",
        help="Exécute uniquement l'audit AST hors-réseau/zéro-secret et le smoke test CLI Unicode",
    )
    args = parser.parse_args(argv)

    check_offline_and_no_secrets()

    if not args.guards_only:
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
    assert payload["status"] == "HUMAN_VALIDATED_OPERATIONAL"
    assert payload["can_advance_channel"] is False
    assert len(payload["report_sha256"]) == 64
    print(f"[SKILL] OK | report_sha256={payload['report_sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
