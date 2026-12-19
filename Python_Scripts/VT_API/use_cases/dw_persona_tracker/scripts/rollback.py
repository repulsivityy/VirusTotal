#!/usr/bin/env python3
"""Revert a persona in Firestore to an immutable historical revision snapshot."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.firestore_store import FirestoreStore


def main() -> int:
    load_dotenv(REPO_ROOT / ".env", override=False)

    parser = argparse.ArgumentParser(description="Rollback a persona to a previous Firestore revision.")
    parser.add_argument("--persona", required=True, help="Persona ID or slug (e.g., phantom-broker-99).")
    parser.add_argument("--revision", required=True, help="Target revision ID (e.g., rev--phantom-broker-99--0001).")
    parser.add_argument("--project", default=None, help="Override GCP_PROJECT_ID (from GCP_PROJECT_ID in .env).")
    parser.add_argument("--database", default=None, help="Override FIRESTORE_DATABASE (from .env or default: dw-persona-tracker).")
    args = parser.parse_args()

    store = FirestoreStore(project_id=args.project, database=args.database)
    new_rev = store.rollback_persona(args.persona, args.revision)
    print(
        f"[ROLLBACK COMPLETE] Persona={new_rev.persona_slug} restored from {args.revision} -> new revision {new_rev.id}"
    )
    print(json.dumps(new_rev.diff, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
