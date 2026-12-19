#!/usr/bin/env python3
"""Export a persona, ecosystem, or local investigation bundle to a validated STIX 2.1 JSON file."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.firestore_store import get_read_store
from core.models import InvestigationBundle
from core.stix_exporter import compile_stix_bundle, export_investigation_bundle_to_stix


def main() -> int:
    load_dotenv(REPO_ROOT / ".env", override=False)

    parser = argparse.ArgumentParser(description="Export DWPT data as an OASIS STIX 2.1 JSON bundle.")
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--bundle", help="Export directly from a local investigation JSON file.")
    src.add_argument("--persona", help="Persona ID or slug to export from Firestore / DWPT_LOCAL_DATA_DIR.")
    src.add_argument("--all", action="store_true", help="Export all personas and relationships from store.")

    parser.add_argument("--min-confidence", type=int, default=70, help="Minimum STIX confidence (0-100, default: 70).")
    parser.add_argument("--include-opinions", action="store_true", help="Include disambiguated false-positive STIX opinions.")
    parser.add_argument("--out", required=True, help="Output file path (e.g., data/exports/phantom-broker-99.stix.json).")
    args = parser.parse_args()

    if args.bundle:
        with Path(args.bundle).open("r", encoding="utf-8") as f:
            bundle = InvestigationBundle.model_validate(json.load(f))
        stix_bundle = export_investigation_bundle_to_stix(
            bundle,
            min_confidence=args.min_confidence,
            include_opinions=args.include_opinions,
            validate=True,
        )
    else:
        store = get_read_store()
        if args.all:
            personas = store.list_personas()
            ecosystems = store.list_ecosystems()
            platforms = store.list_platforms()
            identifiers = store.list_identifiers()
            claims = store.list_claims()
            edges = store.list_edges()
            opinions = store.list_opinions()
            events = store.list_events()
        else:
            p = store.get_persona(args.persona)
            if not p:
                print(f"Persona not found: {args.persona}", file=sys.stderr)
                return 1
            personas = [p]
            ecosystems = [e for e in store.list_ecosystems() if e.id in p.ecosystem_ids]
            identifiers = [i for i in store.list_identifiers() if p.id in i.linked_persona_ids]
            claims = [c for c in store.list_claims() if p.id in c.linked_persona_ids]
            claim_ids = {c.id for c in claims}
            edges = [
                e
                for e in store.list_edges()
                if e.source_ref == p.id or e.target_ref == p.id or e.source_ref in claim_ids or e.target_ref in claim_ids
            ]
            opinions = [o for o in store.list_opinions() if p.id in o.object_refs]
            events = [ev for ev in store.list_events() if p.id in ev.persona_ids]
            used_plat_ids = {ev.platform_id for ev in events}
            platforms = [pl for pl in store.list_platforms() if pl.id in used_plat_ids]

        stix_bundle = compile_stix_bundle(
            personas=personas,
            ecosystems=ecosystems,
            platforms=platforms,
            identifiers=identifiers,
            claims=claims,
            edges=edges,
            opinions=opinions,
            events=events,
            min_confidence=args.min_confidence,
            include_opinions=args.include_opinions,
            validate=True,
        )

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        json.dump(stix_bundle, f, indent=2)

    print(
        f"Exported valid STIX 2.1 bundle ({len(stix_bundle['objects'])} objects, "
        f"min_confidence={args.min_confidence}, include_opinions={args.include_opinions}) -> {out_path}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
