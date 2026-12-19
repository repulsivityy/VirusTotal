#!/usr/bin/env python3
"""Validate a local InvestigationBundle JSON file (Pydantic v2 + PII/defang + STIX 2.1 parse)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pydantic import ValidationError

from core.models import InvestigationBundle
from core.sanitizer import check_bundle_safety
from core.stix_exporter import export_investigation_bundle_to_stix


def validate_bundle_file(bundle_path: Path) -> Tuple[bool, list[str], InvestigationBundle | None]:
    errors: list[str] = []
    if not bundle_path.exists():
        return False, [f"Bundle file not found: {bundle_path}"], None

    try:
        with bundle_path.open("r", encoding="utf-8") as f:
            raw = json.load(f)
    except json.JSONDecodeError as exc:
        return False, [f"Invalid JSON: {exc}"], None

    try:
        bundle = InvestigationBundle.model_validate(raw)
    except ValidationError as exc:
        for err in exc.errors():
            loc = ".".join(str(part) for part in err["loc"])
            errors.append(f"Schema error at {loc}: {err['msg']}")
        return False, errors, None

    safety_issues = check_bundle_safety(bundle)
    if safety_issues:
        errors.extend(safety_issues)

    # Verify STIX 2.1 export compiles and parses strictly under both modes
    for min_conf, inc_op in ((70, False), (0, True)):
        try:
            export_investigation_bundle_to_stix(
                bundle,
                min_confidence=min_conf,
                include_opinions=inc_op,
                validate=True,
            )
        except Exception as exc:
            errors.append(
                f"STIX 2.1 export validation failed (min_confidence={min_conf}, include_opinions={inc_op}): {exc}"
            )

    return len(errors) == 0, errors, bundle


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate a DWPT investigation bundle JSON.")
    parser.add_argument("--bundle", required=True, help="Path to investigation JSON file.")
    args = parser.parse_args()

    ok, errors, bundle = validate_bundle_file(Path(args.bundle))
    if not ok:
        print(f"VALIDATION FAILED for {args.bundle}:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    assert bundle is not None
    print(
        f"VALIDATION PASSED: {bundle.persona.display_name} ({bundle.persona.id}) | "
        f"{len(bundle.claims)} claims, {len(bundle.identifiers)} identifiers, "
        f"{len(bundle.edges)} STIX edges, {len(bundle.opinions)} opinions, {len(bundle.events)} events."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
