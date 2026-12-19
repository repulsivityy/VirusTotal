"""Unit tests for OASIS STIX 2.1 bundle compilation, validation, and false-positive isolation."""

from __future__ import annotations

import stix2

from core.models import InvestigationBundle
from core.stix_exporter import export_investigation_bundle_to_stix
from core.stix_ids import DWPT_CLAIM_EXTENSION_ID


def test_stix_export_default_excludes_false_positive_opinions(synthetic_bundle_dict: dict) -> None:
    bundle = InvestigationBundle.model_validate(synthetic_bundle_dict)
    stix_doc = export_investigation_bundle_to_stix(
        bundle, min_confidence=70, include_opinions=False, validate=True
    )
    parsed = stix2.parse(stix_doc, allow_custom=True)
    assert parsed.type == "bundle"

    types = {obj["type"] for obj in stix_doc["objects"]}
    ids = {obj["id"] for obj in stix_doc["objects"]}

    assert "threat-actor" in types
    assert "incident" in types
    assert "identity" in types
    assert "extension-definition" in types
    assert "user-account" in types
    assert "relationship" in types
    assert "note" in types
    assert "report" in types
    fp_domain_id = synthetic_bundle_dict["identifiers"][1]["id"]
    # False-positive opinion and its quarantined domain MUST NOT leak into default IOC export
    assert "opinion" not in types
    assert fp_domain_id not in ids

    incidents = [o for o in stix_doc["objects"] if o["type"] == "incident"]
    assert len(incidents) == 1
    ext = incidents[0]["extensions"][DWPT_CLAIM_EXTENSION_ID]
    assert ext["claim_type"] == "data_breach_sale"
    assert ext["credibility_verdict"] == "Verified"


def test_stix_export_can_include_opinions_for_analyst_review(synthetic_bundle_dict: dict) -> None:
    bundle = InvestigationBundle.model_validate(synthetic_bundle_dict)
    stix_doc = export_investigation_bundle_to_stix(
        bundle, min_confidence=0, include_opinions=True, validate=True
    )
    stix2.parse(stix_doc, allow_custom=True)
    opinions = [o for o in stix_doc["objects"] if o["type"] == "opinion"]
    assert len(opinions) == 1
    assert opinions[0]["opinion"] == "strongly-disagree"
    fp_domain_id = synthetic_bundle_dict["identifiers"][1]["id"]
    assert fp_domain_id in {
        o["id"] for o in stix_doc["objects"]
    }
