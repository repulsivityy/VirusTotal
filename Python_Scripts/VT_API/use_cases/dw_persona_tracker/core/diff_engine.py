"""Structured revision diff engine for tracking persona & claim evolution over time."""

from __future__ import annotations

from typing import Any, Dict, List, Optional


def compute_persona_diff(
    previous_snapshot: Optional[Dict[str, Any]],
    new_snapshot: Dict[str, Any],
) -> Dict[str, Any]:
    """Compute a structured human-readable diff between two persona snapshots."""
    if not previous_snapshot:
        return {
            "change_type": "created",
            "added_aliases": new_snapshot.get("persona", {}).get("known_aliases", []),
            "added_identifiers": [
                i["id"] for i in new_snapshot.get("identifiers", [])
            ],
            "added_claims": [
                c["claim_slug"] for c in new_snapshot.get("claims", [])
            ],
            "updated_claims": [],
            "added_edges": [e["id"] for e in new_snapshot.get("edges", [])],
            "added_events": [ev["id"] for ev in new_snapshot.get("events", [])],
            "added_opinions": [o["id"] for o in new_snapshot.get("opinions", [])],
            "modified_persona_fields": [],
        }

    prev_p = previous_snapshot.get("persona", {})
    new_p = new_snapshot.get("persona", {})

    prev_aliases = set(prev_p.get("known_aliases", []))
    new_aliases = set(new_p.get("known_aliases", []))

    prev_ident_ids = {i["id"] for i in previous_snapshot.get("identifiers", [])}
    new_ident_ids = {i["id"] for i in new_snapshot.get("identifiers", [])}

    prev_claims = {c["id"]: c for c in previous_snapshot.get("claims", [])}
    new_claims = {c["id"]: c for c in new_snapshot.get("claims", [])}

    added_claims: List[str] = []
    updated_claims: List[Dict[str, Any]] = []
    for cid, cobj in new_claims.items():
        if cid not in prev_claims:
            added_claims.append(cobj.get("claim_slug", cid))
        else:
            old_c = prev_claims[cid]
            changes: Dict[str, Any] = {}
            for field in ("credibility_verdict", "lifecycle_status", "attribution_confidence"):
                if old_c.get(field) != cobj.get(field):
                    changes[field] = {"from": old_c.get(field), "to": cobj.get(field)}
            if len(cobj.get("supporting_event_ids", [])) > len(old_c.get("supporting_event_ids", [])):
                changes["supporting_events_count"] = {
                    "from": len(old_c.get("supporting_event_ids", [])),
                    "to": len(cobj.get("supporting_event_ids", [])),
                }
            if changes:
                updated_claims.append({"claim_slug": cobj.get("claim_slug", cid), "changes": changes})

    prev_edge_ids = {e["id"] for e in previous_snapshot.get("edges", [])}
    new_edge_ids = {e["id"] for e in new_snapshot.get("edges", [])}

    prev_event_ids = {ev["id"] for ev in previous_snapshot.get("events", [])}
    new_event_ids = {ev["id"] for ev in new_snapshot.get("events", [])}

    prev_op_ids = {o["id"] for o in previous_snapshot.get("opinions", [])}
    new_op_ids = {o["id"] for o in new_snapshot.get("opinions", [])}

    modified_fields: List[str] = []
    for key in ("status", "summary", "overall_credibility_wep", "confidence", "last_seen"):
        if prev_p.get(key) != new_p.get(key):
            modified_fields.append(key)

    return {
        "change_type": "updated",
        "added_aliases": sorted(new_aliases - prev_aliases),
        "added_identifiers": sorted(new_ident_ids - prev_ident_ids),
        "added_claims": sorted(added_claims),
        "updated_claims": updated_claims,
        "added_edges": sorted(new_edge_ids - prev_edge_ids),
        "added_events": sorted(new_event_ids - prev_event_ids),
        "added_opinions": sorted(new_op_ids - prev_op_ids),
        "modified_persona_fields": modified_fields,
    }
