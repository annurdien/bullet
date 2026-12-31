#!/usr/bin/env python3
"""Synchronize shared assets and helper modules across Bullet skills.

Usage:
    python3 scripts/sync_skills.py          # copy canonical sources to all targets
    python3 scripts/sync_skills.py --check  # exit 1 if any target copy drifted
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
from typing import List, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent

SEMGREP_FILES = (
    "android.yaml",
    "ios.yaml",
    "flutter.yaml",
    "react-native-capacitor.yaml",
)

SYNC_PAIRS: List[Tuple[str, str]] = [
    (
        "skills/bullet-audit/scripts/_bullet_security.py",
        "skills/bullet-resolve/scripts/_bullet_security.py",
    ),
    (
        "skills/bullet-audit/scripts/_bullet_security.py",
        "skills/bullet-report/scripts/_bullet_security.py",
    ),
    (
        "skills/bullet-audit/scripts/_bullet_security.py",
        "skills/bullet-setup/scripts/_bullet_security.py",
    ),
    (
        "skills/bullet-audit/assets/bullet-findings.schema.json",
        "skills/bullet-resolve/assets/bullet-findings.schema.json",
    ),
    (
        "skills/bullet-audit/assets/bullet-findings.schema.json",
        "skills/bullet-report/assets/bullet-findings.schema.json",
    ),
    (
        "docker-compose.mobsf.yml",
        "skills/bullet-setup/assets/docker-compose.mobsf.yml",
    ),
    (
        "assets/bullet-logo.svg",
        "skills/bullet-report/assets/bullet-logo.svg",
    ),
    (
        "assets/bullet-logo-without-word.png",
        "skills/bullet-report/assets/bullet-logo-without-word.png",
    ),
]

for _fname in SEMGREP_FILES:
    SYNC_PAIRS.append(
        (
            f"skills/bullet-audit/assets/semgrep/{_fname}",
            f"skills/bullet-resolve/assets/semgrep/{_fname}",
        )
    )


def sync_all(check: bool = False, repo_root: Path = REPO_ROOT) -> int:
    drifted: List[str] = []
    missing: List[str] = []
    updated: List[str] = []

    for src_rel, dst_rel in SYNC_PAIRS:
        src = repo_root / src_rel
        dst = repo_root / dst_rel
        if not src.is_file():
            missing.append(src_rel)
            continue
        src_bytes = src.read_bytes()
        if dst.is_file() and dst.read_bytes() == src_bytes:
            continue
        if check:
            drifted.append(f"{dst_rel} (out of sync with {src_rel})")
        else:
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(src_bytes)
            updated.append(f"{dst_rel} <- {src_rel}")

    if missing:
        for item in missing:
            print(f"MISSING SOURCE: {item}", file=sys.stderr)
        return 1

    if check:
        if drifted:
            for item in drifted:
                print(f"DRIFT: {item}", file=sys.stderr)
            print("Run `python3 scripts/sync_skills.py` to synchronize.", file=sys.stderr)
            return 1
        print(f"OK: {len(SYNC_PAIRS)} synced copies verified.")
        return 0

    for item in updated:
        print(f"SYNCED: {item}")
    print(f"OK: {len(updated)} updated, {len(SYNC_PAIRS) - len(updated)} already in sync.")
    return 0


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Sync shared Bullet security helpers, schemas, rules, compose, and logos."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify copies match without writing; exit non-zero on drift.",
    )
    args = parser.parse_args(argv)
    return sync_all(check=args.check)


if __name__ == "__main__":
    raise SystemExit(main())
