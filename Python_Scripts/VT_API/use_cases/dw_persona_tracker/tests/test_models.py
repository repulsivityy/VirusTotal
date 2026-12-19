"""Unit tests for STIX 2.1 UUIDv5 generation, OASIS WEP mapping, and schema integrity."""

from __future__ import annotations

import copy
import pytest
from pydantic import ValidationError

from core.models import InvestigationBundle, WEPLabel, confidence_to_wep
from core.stix_ids import is_valid_stix_id, make_claim_key, stix_uuid5


def test_stix_uuid5_is_deterministic() -> None:
    a = stix_uuid5("threat-actor", "persona:phantom-broker-99")
    b = stix_uuid5("threat-actor", "persona:phantom-broker-99")
    assert a == b
    assert is_valid_stix_id(a, "threat-actor")
    assert not is_valid_stix_id(a, "intrusion-set")


def test_claim_key_deduplication_normalization() -> None:
    k1 = make_claim_key("data_breach_sale", "2026-12-06", victim_org="Acme Logistics")
    k2 = make_claim_key("DATA_BREACH_SALE", "2026-12-16", victim_org="acme  logistics!")
    assert k1 == k2 == "acme-logistics:data_breach_sale:2026-12"


def test_confidence_to_wep_oasis_appendix_a() -> None:
    assert confidence_to_wep(100) == WEPLabel.CERTAIN
    assert confidence_to_wep(90) == WEPLabel.HIGHLY_LIKELY
    assert confidence_to_wep(70) == WEPLabel.LIKELY
    assert confidence_to_wep(50) == WEPLabel.EVEN_CHANCE
    assert confidence_to_wep(30) == WEPLabel.UNLIKELY
    assert confidence_to_wep(10) == WEPLabel.HIGHLY_UNLIKELY
    assert confidence_to_wep(0) == WEPLabel.IMPOSSIBLE
    assert confidence_to_wep(None) == WEPLabel.UNDETERMINED


def test_synthetic_bundle_validates(synthetic_bundle_dict: dict) -> None:
    bundle = InvestigationBundle.model_validate(synthetic_bundle_dict)
    assert bundle.persona.slug == "phantom-broker-99"
    assert len(bundle.claims) == 1
    assert len(bundle.edges) == 2


def test_mismatched_wep_and_confidence_rejected(synthetic_bundle_dict: dict) -> None:
    bad = copy.deepcopy(synthetic_bundle_dict)
    bad["persona"]["confidence"] = 30
    bad["persona"]["overall_credibility_wep"] = "Highly_Likely"
    with pytest.raises(ValidationError, match="OASIS STIX WEP band"):
        InvestigationBundle.model_validate(bad)


def test_dangling_edge_ref_rejected(synthetic_bundle_dict: dict) -> None:
    bad = copy.deepcopy(synthetic_bundle_dict)
    bad["edges"][0]["target_ref"] = stix_uuid5("user-account", "does-not-exist")
    with pytest.raises(ValidationError, match="unknown target_ref"):
        InvestigationBundle.model_validate(bad)


def test_high_confidence_edge_requires_evidence_ref(synthetic_bundle_dict: dict) -> None:
    bad = copy.deepcopy(synthetic_bundle_dict)
    bad["edges"][0]["external_references"] = []
    with pytest.raises(ValidationError, match="requires at least one external_reference"):
        InvestigationBundle.model_validate(bad)


def test_firestore_store_requires_gcp_project_id(monkeypatch: pytest.MonkeyPatch) -> None:
    from core.firestore_store import FirestoreStore

    monkeypatch.delenv("GCP_PROJECT_ID", raising=False)
    with pytest.raises(ValueError, match="GCP_PROJECT_ID must be set"):
        FirestoreStore()

    monkeypatch.setenv("GCP_PROJECT_ID", "your-gcp-project-id")
    with pytest.raises(ValueError, match="GCP_PROJECT_ID must be set"):
        FirestoreStore()
