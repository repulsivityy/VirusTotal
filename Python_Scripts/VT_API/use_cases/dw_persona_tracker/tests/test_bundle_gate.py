"""Pre-publish automated bundle gate invoked by scripts/ingest.py."""

from __future__ import annotations

from pathlib import Path

from scripts.validate_bundle import validate_bundle_file


def test_candidate_bundle_passes_full_pre_publish_gate(candidate_bundle_path: Path) -> None:
    ok, errors, bundle = validate_bundle_file(candidate_bundle_path)
    assert ok, f"Pre-publish gate failed for {candidate_bundle_path}:\n" + "\n".join(errors)
    assert bundle is not None
    assert len(bundle.persona.display_name) > 0
