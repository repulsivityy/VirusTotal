#!/usr/bin/env python3
"""Run local pytest/safety gate and automatically upsert validated bundle into Firestore."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.firestore_store import FirestoreStore
from scripts.validate_bundle import validate_bundle_file


def run_pytest_gate(bundle_path: Path) -> int:
    cmd = [
        sys.executable,
        "-m",
        "pytest",
        str(REPO_ROOT / "tests" / "test_bundle_gate.py"),
        f"--bundle={bundle_path}",
        "-q",
    ]
    print(f"[gate] Running: {' '.join(cmd)}")
    proc = subprocess.run(cmd, cwd=str(REPO_ROOT))
    return proc.returncode


def main() -> int:
    load_dotenv(REPO_ROOT / ".env", override=False)

    parser = argparse.ArgumentParser(
        description="Validate and publish a DWPT persona investigation bundle to Firestore."
    )
    parser.add_argument("--bundle", required=True, help="Path to local JSON bundle.")
    parser.add_argument("--project", default=None, help="Override GCP_PROJECT_ID (from GCP_PROJECT_ID in .env).")
    parser.add_argument("--database", default=None, help="Override FIRESTORE_DATABASE (from .env or default: dw-persona-tracker).")
    parser.add_argument("--dry-run", action="store_true", help="Run gate & compute diff without writing to Firestore.")
    args = parser.parse_args()

    bundle_path = Path(args.bundle).resolve()

    # 1. Direct validator check
    ok, errors, bundle = validate_bundle_file(bundle_path)
    if not ok or bundle is None:
        print("[gate] FAILED pre-publish validation:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    # 2. Mandatory local pytest unit-test gate
    rc = run_pytest_gate(bundle_path)
    if rc != 0:
        print("[gate] FAILED pytest gate. Aborting Firestore write.", file=sys.stderr)
        return rc

    # 3. Upsert to Firestore (or dry-run diff)
    store = FirestoreStore(project_id=args.project, database=args.database)
    revision, diff = store.upsert_bundle(bundle, dry_run=args.dry_run)

    mode_label = "DRY-RUN" if args.dry_run else "PUBLISHED"
    print(
        f"[{mode_label}] Persona={bundle.persona.display_name} ({bundle.persona.id}) | "
        f"Project={store.project_id} DB={store.database} | Revision={revision.id}"
    )
    print(json.dumps(diff, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
