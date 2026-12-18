"""Vérificateur de bijection A12 (zéro fichier orphelin, zéro lien cassé dans docs/INDEX_CONSTITUTION.md)."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from supela_union.hypergraph import verify_a12_bijection  # noqa: E402
from supela_union.interaction_principles import ProbeStatus  # noqa: E402

EXCLUDED_DIRS = frozenset({".git", "target", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"})
INDEX_PATH = ROOT / "docs" / "INDEX_CONSTITUTION.md"


def collect_expected_files(root: Path) -> list[str]:
    files: list[str] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(root).parts
        if any(part in EXCLUDED_DIRS for part in rel_parts):
            continue
        if p.suffix == ".pyc":
            continue
        files.append(p.relative_to(root).as_posix())
    return sorted(files)


def parse_indexed_paths(index_text: str) -> list[str]:
    match = re.search(
        r"<!--\s*A12_INDEX_START\s*-->(.*?)<!--\s*A12_INDEX_END\s*-->",
        index_text,
        flags=re.DOTALL,
    )
    if not match:
        raise ValueError("A12_MARKERS_MISSING")
    section = match.group(1)
    # Extrait uniquement le chemin en début de puce (`- `chemin``)
    found = re.findall(r"^\s*-\s+`([^`]+)`", section, flags=re.MULTILINE)
    return [p.strip() for p in found if p.strip()]


def main() -> int:
    if not INDEX_PATH.exists():
        print(f"[A12] SONDE_INEXECUTABLE: {INDEX_PATH} absent", file=sys.stderr)
        return int(ProbeStatus.SONDE_INEXECUTABLE)

    expected = collect_expected_files(ROOT)
    indexed = parse_indexed_paths(INDEX_PATH.read_text(encoding="utf-8"))
    report = verify_a12_bijection(expected, indexed)
    if not report["conforme"]:
        print(
            f"[A12] NON_CONFORME | expected={report['expected_count']} | "
            f"indexed={report['indexed_count']} | orphans={report['orphans']} | "
            f"missing={report['missing']}",
            file=sys.stderr,
        )
        return int(ProbeStatus.DIGEST_DIVERGENT)

    print(
        f"[A12] CONFORME | expected={report['expected_count']} | "
        f"indexed={report['indexed_count']} | orphans=0 | missing=0"
    )
    return int(ProbeStatus.DIGEST_CONCORDANT)


if __name__ == "__main__":
    raise SystemExit(main())
