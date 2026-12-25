"""Génère et vérifie le snapshot de fédération, MANIFEST_UNION.sha256.json et le registre append-only."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from supela_union.canonical import canonical_json, sha256_bytes  # noqa: E402
from supela_union.federation import SupelaUnionFederator  # noqa: E402
from supela_union.interaction_principles import INTERACTION_PRINCIPLES_SEAL, ProbeStatus  # noqa: E402

SNAPSHOT_REL = "federation/UNION_SNAPSHOT_20261218.json"
MANIFEST_REL = "MANIFEST_UNION.sha256.json"
REGISTRY_REL = "registry/supela-union-registry.jsonl"
PS1_REL = "tools/zero-absolu.ps1"

EXCLUDED_FILES = frozenset(
    {
        MANIFEST_REL,
        REGISTRY_REL,
        "VERIFICATION_REPORT.md",
    }
)
EXCLUDED_DIRS = frozenset({".git", "target", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"})


def collect_repo_files(root: Path) -> list[str]:
    paths: list[str] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(root).parts
        if any(part in EXCLUDED_DIRS for part in rel_parts):
            continue
        if p.suffix == ".pyc":
            continue
        rel = p.relative_to(root).as_posix()
        if rel in EXCLUDED_FILES:
            continue
        paths.append(rel)
    return sorted(paths)


def compute_manifest_dict(root: Path) -> dict[str, object]:
    files_map: dict[str, str] = {}
    for rel in collect_repo_files(root):
        files_map[rel] = sha256_bytes((root / rel).read_bytes())
    bundle_sha256 = sha256_bytes(canonical_json(files_map).encode("utf-8"))
    return {
        "schema": "supela-union-manifest/1.0",
        "manifest_id": "SUPELA-UNION-OMEGA-v1.0.0",
        "version": "1.0.0",
        "canonical_date": "2026-12-18",
        "interaction_principles_seal": INTERACTION_PRINCIPLES_SEAL,
        "file_count": len(files_map),
        "files": files_map,
        "bundle_sha256": bundle_sha256,
    }


def _read_registry_lines(reg_path: Path) -> list[dict[str, object]]:
    if not reg_path.exists():
        return []
    entries: list[dict[str, object]] = []
    for line in reg_path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if s:
            entries.append(json.loads(s))
    return entries


def verify_registry_chain(reg_path: Path) -> tuple[bool, str, int]:
    if not reg_path.exists():
        return False, "REGISTRE_ABSENT", 0
    entries = _read_registry_lines(reg_path)
    if not entries:
        return False, "REGISTRE_VIDE", 0
    prev = "0" * 64
    for idx, entry in enumerate(entries):
        eprev = str(entry.get("prev_entry_sha256", ""))
        bundle = str(entry.get("bundle_sha256", ""))
        mmr = str(entry.get("unified_mmr_root", ""))
        claimed = str(entry.get("entry_sha256", ""))
        if eprev != prev:
            return False, f"CHAIN_BREAK_AT_{idx}", idx
        recomputed = hashlib.sha256(f"{eprev}|{bundle}|{mmr}".encode("utf-8")).hexdigest()
        if recomputed != claimed:
            return False, f"ENTRY_HASH_MISMATCH_AT_{idx}", idx
        prev = claimed
    return True, prev, len(entries)


def seal(root: Path) -> int:
    ps1_path = root / PS1_REL
    if not ps1_path.exists():
        print(f"[SEAL] SONDE_INEXECUTABLE: {PS1_REL} absent", file=sys.stderr)
        return int(ProbeStatus.SONDE_INEXECUTABLE)

    ps1_text = ps1_path.read_text(encoding="utf-8-sig")
    now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    snapshot = SupelaUnionFederator().build_envelope(
        ps1_text=ps1_text, generated_utc="2026-12-18T00:00:00Z"
    )
    snap_path = root / SNAPSHOT_REL
    snap_path.parent.mkdir(parents=True, exist_ok=True)
    snap_path.write_text(
        json.dumps(snapshot, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )

    manifest = compute_manifest_dict(root)
    manifest_path = root / MANIFEST_REL
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )

    bundle_sha256 = str(manifest["bundle_sha256"])
    mmr_root = str(snapshot["verification_summary"]["unified_mmr_root"])
    reg_path = root / REGISTRY_REL
    reg_path.parent.mkdir(parents=True, exist_ok=True)
    existing = _read_registry_lines(reg_path)
    if existing:
        ok, last_hash, _ = verify_registry_chain(reg_path)
        if not ok:
            print(f"[SEAL] DIGEST_DIVERGENT: registre existant altéré ({last_hash})", file=sys.stderr)
            return int(ProbeStatus.DIGEST_DIVERGENT)
        last = existing[-1]
        if last.get("bundle_sha256") == bundle_sha256 and last.get("unified_mmr_root") == mmr_root:
            print(
                f"[SEAL] IDEMPOTENT OK | files={manifest['file_count']} | "
                f"bundle_sha256={bundle_sha256} | mmr_root={mmr_root}"
            )
            return int(ProbeStatus.DIGEST_CONCORDANT)
        prev_hash = last_hash
    else:
        prev_hash = "0" * 64

    entry_hash = hashlib.sha256(f"{prev_hash}|{bundle_sha256}|{mmr_root}".encode("utf-8")).hexdigest()
    entry = {
        "schema": "supela-union-registry-entry/v1",
        "norme": "SUPELA-UNION-OMEGA-V1",
        "auteur_canonique": "Jean-François Gadbois",
        "doctrine": "0 USD PMU",
        "generated_utc": now_iso,
        "canonical_date": "2026-12-18",
        "interaction_principles_seal": INTERACTION_PRINCIPLES_SEAL,
        "bundle_sha256": bundle_sha256,
        "unified_mmr_root": mmr_root,
        "prev_entry_sha256": prev_hash,
        "entry_sha256": entry_hash,
        "status": "artifact",
        "human_arbitration_required": True,
        "self_certification_forbidden": True,
    }
    with reg_path.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(canonical_json(entry) + "\n")

    print(
        f"[SEAL] OK | files={manifest['file_count']} | bundle_sha256={bundle_sha256} | "
        f"mmr_root={mmr_root} | registry_entries={len(existing) + 1}"
    )
    return int(ProbeStatus.DIGEST_CONCORDANT)


def verify(root: Path) -> int:
    manifest_path = root / MANIFEST_REL
    reg_path = root / REGISTRY_REL
    if not manifest_path.exists():
        print(f"[VERIFY] SONDE_INEXECUTABLE: {MANIFEST_REL} absent", file=sys.stderr)
        return int(ProbeStatus.SONDE_INEXECUTABLE)

    recorded = json.loads(manifest_path.read_text(encoding="utf-8"))
    rec_files = recorded.get("files")
    if not isinstance(rec_files, dict) or not rec_files:
        print("[VERIFY] SONDE_INEXECUTABLE: manifeste vide", file=sys.stderr)
        return int(ProbeStatus.SONDE_INEXECUTABLE)

    actual_manifest = compute_manifest_dict(root)
    if rec_files != actual_manifest["files"]:
        rec_keys = set(rec_files)
        act_keys = set(actual_manifest["files"])  # type: ignore[arg-type]
        print(
            f"[VERIFY] DIGEST_DIVERGENT | added={sorted(act_keys - rec_keys)} "
            f"removed={sorted(rec_keys - act_keys)}",
            file=sys.stderr,
        )
        for k in sorted(rec_keys & act_keys):
            if rec_files[k] != actual_manifest["files"][k]:  # type: ignore[index]
                print(f"  modified: {k}", file=sys.stderr)
        return int(ProbeStatus.DIGEST_DIVERGENT)

    if recorded.get("bundle_sha256") != actual_manifest["bundle_sha256"]:
        print("[VERIFY] DIGEST_DIVERGENT: bundle_sha256 mismatch", file=sys.stderr)
        return int(ProbeStatus.DIGEST_DIVERGENT)

    ok, detail, count = verify_registry_chain(reg_path)
    if not ok:
        code = ProbeStatus.SONDE_INEXECUTABLE if detail in {"REGISTRE_ABSENT", "REGISTRE_VIDE"} else ProbeStatus.DIGEST_DIVERGENT
        print(f"[VERIFY] REGISTRY {detail}", file=sys.stderr)
        return int(code)

    latest_entry = _read_registry_lines(reg_path)[-1]
    if latest_entry.get("bundle_sha256") != recorded.get("bundle_sha256"):
        print(
            "[VERIFY] DIGEST_DIVERGENT: latest registry entry bundle_sha256 does not match manifest",
            file=sys.stderr,
        )
        return int(ProbeStatus.DIGEST_DIVERGENT)

    print(
        f"[VERIFY] CONCORDANT | files={len(rec_files)} | "
        f"bundle_sha256={recorded['bundle_sha256']} | registry_entries={count}"
    )
    return int(ProbeStatus.DIGEST_CONCORDANT)


def main() -> int:
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--seal", action="store_true")
    group.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    return seal(ROOT) if args.seal else verify(ROOT)


if __name__ == "__main__":
    raise SystemExit(main())
