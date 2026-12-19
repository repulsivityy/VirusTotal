"""Integration tests for the strictly read-only FastAPI backend and STIX 2.1 export endpoint."""

from __future__ import annotations

from pathlib import Path

import pytest
import stix2
from fastapi.testclient import TestClient

from backend.main import create_app


@pytest.fixture
def api_client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    fixtures_dir = Path(__file__).resolve().parent / "fixtures"
    monkeypatch.setenv("DWPT_LOCAL_DATA_DIR", str(fixtures_dir))
    app = create_app()
    return TestClient(app)


def test_healthz_and_read_only_enforcement(api_client: TestClient) -> None:
    resp = api_client.get("/healthz")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"
    assert resp.headers["x-content-type-options"] == "nosniff"

    # Confirm zero write surface exists
    assert api_client.post("/api/personas", json={}).status_code == 405
    assert api_client.delete("/api/personas/phantom-broker-99").status_code == 405


def test_overview_dossier_claims_graph_timeline(api_client: TestClient) -> None:
    ov = api_client.get("/api/overview").json()
    assert ov["kpis"]["personas_count"] == 1
    assert ov["kpis"]["claims_count"] == 1
    assert ov["kpis"]["false_positives_quarantined"] == 1

    dossier = api_client.get("/api/personas/phantom-broker-99").json()
    assert dossier["persona"]["display_name"] == "PhantomBroker99"
    assert len(dossier["disambiguated_identifiers"]) == 1
    assert len(dossier["claims"]) == 1

    claims = api_client.get("/api/claims?credibility_verdict=Verified").json()
    assert len(claims) == 1
    assert claims[0]["claim_slug"] == "claim--acme-logistics-202612-data-breach-sale"

    # Default graph excludes false-positive opinion node; toggling include_opinions adds it
    g_clean = api_client.get("/api/graph?include_claims=true&include_opinions=false").json()
    assert not any(n["data"]["kind"] == "false_positive" for n in g_clean["nodes"])
    assert any(n["data"]["kind"] == "claim" for n in g_clean["nodes"])
    assert any(n["data"]["kind"] == "victim" for n in g_clean["nodes"])

    g_fp = api_client.get("/api/graph?include_claims=true&include_opinions=true").json()
    assert any(n["data"]["kind"] == "false_positive" for n in g_fp["nodes"])

    # Scoped multi-persona query & lazy claims omission
    g_scoped = api_client.get(
        "/api/graph?persona_ids=phantom-broker-99&include_claims=false&include_opinions=false"
    ).json()
    assert g_scoped["stats"]["persona_count"] == 1
    assert not any(n["data"]["kind"] in ("claim", "victim") for n in g_scoped["nodes"])
    assert api_client.get("/api/graph?persona_ids=nonexistent-slug").status_code == 404

    tl = api_client.get("/api/timeline?persona_ids=phantom-broker-99&claim_type=data_breach_sale").json()
    assert tl["total"] == 1
    assert tl["events"][0]["claim_summary"]["credibility_verdict"] == "Verified"


def test_live_stix_export_endpoint(api_client: TestClient) -> None:
    r_default = api_client.get("/api/personas/phantom-broker-99/export.stix.json")
    assert r_default.status_code == 200
    body = r_default.json()
    stix2.parse(body, allow_custom=True)
    assert "opinion" not in {o["type"] for o in body["objects"]}

    r_full = api_client.get(
        "/api/personas/phantom-broker-99/export.stix.json?min_confidence=0&include_opinions=true"
    )
    assert r_full.status_code == 200
    body_full = r_full.json()
    stix2.parse(body_full, allow_custom=True)
    assert "opinion" in {o["type"] for o in body_full["objects"]}
