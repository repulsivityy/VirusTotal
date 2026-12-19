"""Lossless OASIS STIX 2.1 Bundle compiler and validator (`cti-python-stix2`)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

import stix2

from core.models import (
    Claim,
    Ecosystem,
    Edge,
    Event,
    ExternalReference,
    Identifier,
    IdentifierStixType,
    InvestigationBundle,
    InvestigationMeta,
    Opinion,
    Persona,
    Platform,
)
from core.stix_ids import (
    DWPT_CLAIM_EXTENSION_ID,
    DWPT_PRODUCER_IDENTITY_ID,
    slugify,
    stix_uuid5,
)

NOW_FALLBACK = "2026-01-01T00:00:00Z"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _stix_ts(ts: Optional[str]) -> str:
    if not ts:
        return NOW_FALLBACK
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _export_ext_refs(refs: List[ExternalReference]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for r in refs:
        item: Dict[str, Any] = {"source_name": r.source_name}
        if r.description:
            item["description"] = r.description
        if r.url:
            item["url"] = r.url
        if r.external_id:
            item["external_id"] = r.external_id
        out.append(item)
    return out


def _producer_identity() -> Dict[str, Any]:
    return {
        "type": "identity",
        "spec_version": "2.1",
        "id": DWPT_PRODUCER_IDENTITY_ID,
        "created": NOW_FALLBACK,
        "modified": NOW_FALLBACK,
        "name": "Dark Web Persona Tracker (DWPT)",
        "identity_class": "system",
    }


def _claim_extension_definition() -> Dict[str, Any]:
    return {
        "type": "extension-definition",
        "spec_version": "2.1",
        "id": DWPT_CLAIM_EXTENSION_ID,
        "created_by_ref": DWPT_PRODUCER_IDENTITY_ID,
        "created": NOW_FALLBACK,
        "modified": NOW_FALLBACK,
        "name": "DWPT Underground Claim Extension",
        "description": "Structured underground claim taxonomy, GTIG credibility verdict, monetization history, and schema-only scope.",
        "schema": "https://virustotal.com/schemas/dwpt-claim-extension-v1.json",
        "version": "1.0.0",
        "extension_types": ["property-extension"],
    }


def _persona_to_stix(persona: Persona) -> Dict[str, Any]:
    created = _stix_ts(persona.first_seen)
    modified = _stix_ts(persona.updated_at or persona.last_seen or persona.first_seen)
    obj: Dict[str, Any] = {
        "type": "threat-actor",
        "spec_version": "2.1",
        "id": persona.id,
        "created_by_ref": DWPT_PRODUCER_IDENTITY_ID,
        "created": created,
        "modified": modified,
        "name": persona.display_name,
        "description": persona.summary,
        "threat_actor_types": ["criminal"],
        "aliases": sorted(set(persona.known_aliases or [persona.display_name])),
        "x_dwpt_slug": persona.slug,
        "x_dwpt_status": persona.status.value,
        "x_dwpt_targeted_sectors": persona.targeted_sectors,
        "x_dwpt_targeted_regions": persona.targeted_regions,
        "x_dwpt_primary_languages": persona.primary_languages,
        "x_dwpt_wep_label": persona.overall_credibility_wep.value,
    }
    if persona.first_seen:
        obj["first_seen"] = _stix_ts(persona.first_seen)
    if persona.last_seen:
        obj["last_seen"] = _stix_ts(persona.last_seen)
    if persona.confidence is not None:
        obj["confidence"] = persona.confidence
    if persona.motivations:
        obj["primary_motivation"] = (
            "personal-gain"
            if any("financial" in m.lower() for m in persona.motivations)
            else "unpredictable"
        )
        obj["x_dwpt_motivations"] = persona.motivations
    ext_refs = _export_ext_refs(persona.gti_references + persona.open_web_references)
    if ext_refs:
        obj["external_references"] = ext_refs
    return obj


def _ecosystem_to_stix(eco: Ecosystem) -> Dict[str, Any]:
    created = _stix_ts(eco.first_seen)
    modified = _stix_ts(eco.last_seen or eco.first_seen)
    obj: Dict[str, Any] = {
        "type": "intrusion-set",
        "spec_version": "2.1",
        "id": eco.id,
        "created_by_ref": DWPT_PRODUCER_IDENTITY_ID,
        "created": created,
        "modified": modified,
        "name": eco.name,
        "description": eco.summary,
        "x_dwpt_slug": eco.slug,
        "x_dwpt_ecosystem_type": eco.ecosystem_type.value,
    }
    if eco.first_seen:
        obj["first_seen"] = _stix_ts(eco.first_seen)
    if eco.last_seen:
        obj["last_seen"] = _stix_ts(eco.last_seen)
    if eco.gti_collection_id:
        obj["external_references"] = [
            {
                "source_name": "Google Threat Intelligence Collection",
                "external_id": eco.gti_collection_id,
                "url": f"https://www.virustotal.com/gui/collection/{eco.gti_collection_id}",
            }
        ]
    return obj


def _platform_to_stix(plat: Platform) -> Dict[str, Any]:
    return {
        "type": "infrastructure",
        "spec_version": "2.1",
        "id": plat.id,
        "created_by_ref": DWPT_PRODUCER_IDENTITY_ID,
        "created": NOW_FALLBACK,
        "modified": NOW_FALLBACK,
        "name": plat.name,
        "infrastructure_types": [plat.platform_type.value.replace("_", "-")],
        "x_dwpt_slug": plat.slug,
        "x_dwpt_domain_defanged": plat.domain_defanged,
    }


def _identifier_to_stix(ident: Identifier) -> Dict[str, Any]:
    if ident.stix_type == IdentifierStixType.USER_ACCOUNT:
        obj: Dict[str, Any] = {
            "type": "user-account",
            "spec_version": "2.1",
            "id": ident.id,
            "user_id": ident.value_normalized,
            "account_login": ident.value_normalized,
            "display_name": ident.value_display,
            "account_type": ident.stix_account_type or ident.identifier_type.value,
            "x_dwpt_identifier_type": ident.identifier_type.value,
        }
        if ident.platform:
            obj["x_dwpt_platform"] = ident.platform
        if ident.notes:
            obj["x_dwpt_notes"] = ident.notes
        return obj
    if ident.stix_type == IdentifierStixType.EMAIL_ADDR:
        return {
            "type": "email-addr",
            "spec_version": "2.1",
            "id": ident.id,
            "value": ident.value_normalized,
            "display_name": ident.value_display,
            "x_dwpt_identifier_type": ident.identifier_type.value,
        }
    if ident.stix_type == IdentifierStixType.DOMAIN_NAME:
        return {
            "type": "domain-name",
            "spec_version": "2.1",
            "id": ident.id,
            "value": ident.value_normalized,
            "x_dwpt_value_defanged": ident.value_display,
            "x_dwpt_identifier_type": ident.identifier_type.value,
        }
    return {
        "type": "file",
        "spec_version": "2.1",
        "id": ident.id,
        "hashes": {"SHA-256": ident.value_normalized},
        "x_dwpt_identifier_type": ident.identifier_type.value,
        "x_dwpt_notes": ident.notes or "",
    }


def _claim_to_stix(claim: Claim) -> List[Dict[str, Any]]:
    """Convert a Claim into a STIX incident SDO + optional victim identity & targets SRO."""
    created = _stix_ts(claim.first_seen)
    modified = _stix_ts(claim.last_seen or claim.first_seen)
    objects: List[Dict[str, Any]] = []

    incident: Dict[str, Any] = {
        "type": "incident",
        "spec_version": "2.1",
        "id": claim.id,
        "created_by_ref": DWPT_PRODUCER_IDENTITY_ID,
        "created": created,
        "modified": modified,
        "name": claim.title,
        "description": claim.summary,
        "extensions": {
            DWPT_CLAIM_EXTENSION_ID: {
                "extension_type": "property-extension",
                "claim_slug": claim.claim_slug,
                "claim_type": claim.claim_type.value,
                "credibility_verdict": claim.credibility_verdict.value,
                "attribution_wep": claim.attribution_wep.value,
                "lifecycle_status": claim.lifecycle_status.value,
                "claimed_scope": claim.claimed_scope.model_dump(mode="json"),
                "monetization": claim.monetization.model_dump(mode="json"),
                "proof_artifacts_observed": [p.value for p in claim.proof_artifacts_observed],
                "victim_acknowledged": claim.external_corroboration.victim_acknowledged,
                "gtig_report_id": claim.external_corroboration.gtig_report_id,
            }
        },
    }
    if claim.attribution_confidence is not None:
        incident["confidence"] = claim.attribution_confidence
    ext_refs = _export_ext_refs(claim.external_corroboration.corroborating_refs)
    if ext_refs:
        incident["external_references"] = ext_refs
    objects.append(incident)

    if claim.claimed_victim:
        victim_id = stix_uuid5("identity", f"victim:{slugify(claim.claimed_victim.org_name)}")
        victim_obj: Dict[str, Any] = {
            "type": "identity",
            "spec_version": "2.1",
            "id": victim_id,
            "created_by_ref": DWPT_PRODUCER_IDENTITY_ID,
            "created": created,
            "modified": modified,
            "name": claim.claimed_victim.org_name,
            "identity_class": "organization",
        }
        if claim.claimed_victim.sector:
            victim_obj["sectors"] = [slugify(claim.claimed_victim.sector)]
        if claim.claimed_victim.domain_defanged:
            victim_obj["x_dwpt_domain_defanged"] = claim.claimed_victim.domain_defanged
        if claim.claimed_victim.region_iso2:
            victim_obj["x_dwpt_region_iso2"] = claim.claimed_victim.region_iso2
        objects.append(victim_obj)

        rel_id = stix_uuid5("relationship", f"{claim.id}:targets:{victim_id}")
        targets_rel: Dict[str, Any] = {
            "type": "relationship",
            "spec_version": "2.1",
            "id": rel_id,
            "created_by_ref": DWPT_PRODUCER_IDENTITY_ID,
            "created": created,
            "modified": modified,
            "relationship_type": "targets",
            "source_ref": claim.id,
            "target_ref": victim_id,
        }
        if claim.attribution_confidence is not None:
            targets_rel["confidence"] = claim.attribution_confidence
        objects.append(targets_rel)

    return objects


def _edge_to_stix(edge: Edge) -> Dict[str, Any]:
    created = _stix_ts(edge.start_time)
    modified = _stix_ts(edge.stop_time or edge.start_time)
    obj: Dict[str, Any] = {
        "type": "relationship",
        "spec_version": "2.1",
        "id": edge.id,
        "created_by_ref": DWPT_PRODUCER_IDENTITY_ID,
        "created": created,
        "modified": modified,
        "relationship_type": edge.relationship_type.value,
        "source_ref": edge.source_ref,
        "target_ref": edge.target_ref,
        "description": edge.rationale,
        "x_dwpt_wep_label": edge.wep_label.value,
        "x_dwpt_pivot_hop": edge.pivot_hop,
    }
    if edge.confidence is not None:
        obj["confidence"] = edge.confidence
    if edge.start_time:
        obj["start_time"] = _stix_ts(edge.start_time)
    if edge.stop_time:
        stop_iso = _stix_ts(edge.stop_time)
        if not edge.start_time or stop_iso > _stix_ts(edge.start_time):
            obj["stop_time"] = stop_iso
    ext_refs = _export_ext_refs(edge.external_references)
    if ext_refs:
        obj["external_references"] = ext_refs
    return obj


def _event_to_stix_note(event: Event, valid_object_ids: Set[str]) -> Optional[Dict[str, Any]]:
    """Export chronological sightings as STIX 2.1 `note` SDOs anchored to exported entities."""
    refs: List[str] = [pid for pid in event.persona_ids if pid in valid_object_ids]
    if event.claim_id and event.claim_id in valid_object_ids:
        refs.append(event.claim_id)
    for iid in event.extracted_identifier_ids:
        if iid in valid_object_ids:
            refs.append(iid)
    if not refs:
        return None
    ts = _stix_ts(event.timestamp)
    note_id = stix_uuid5("note", f"sighting:{event.id}")
    obj: Dict[str, Any] = {
        "type": "note",
        "spec_version": "2.1",
        "id": note_id,
        "created_by_ref": DWPT_PRODUCER_IDENTITY_ID,
        "created": ts,
        "modified": ts,
        "abstract": event.title,
        "content": event.summary,
        "object_refs": sorted(set(refs)),
        "x_dwpt_event_id": event.id,
        "x_dwpt_source_channel_type": event.source_channel_type.value,
        "x_dwpt_event_type": event.event_type.value,
        "x_dwpt_wep_label": event.wep_label.value,
    }
    if event.confidence is not None:
        obj["confidence"] = event.confidence
    ext_refs = _export_ext_refs(event.external_references)
    if ext_refs:
        obj["external_references"] = ext_refs
    return obj


def _opinion_to_stix(op: Opinion, valid_object_ids: Set[str]) -> Optional[Dict[str, Any]]:
    refs = [r for r in op.object_refs if r in valid_object_ids]
    if not refs:
        return None
    obj: Dict[str, Any] = {
        "type": "opinion",
        "spec_version": "2.1",
        "id": op.id,
        "created_by_ref": DWPT_PRODUCER_IDENTITY_ID,
        "created": NOW_FALLBACK,
        "modified": NOW_FALLBACK,
        "opinion": op.opinion.value,
        "explanation": op.explanation,
        "object_refs": refs,
    }
    ext_refs = _export_ext_refs(op.external_references)
    if ext_refs:
        obj["external_references"] = ext_refs
    return obj


def compile_stix_bundle(
    personas: List[Persona],
    ecosystems: List[Ecosystem],
    platforms: List[Platform],
    identifiers: List[Identifier],
    claims: List[Claim],
    edges: List[Edge],
    opinions: List[Opinion],
    events: List[Event],
    investigation_meta: Optional[InvestigationMeta] = None,
    min_confidence: int = 70,
    include_opinions: bool = False,
    validate: bool = True,
) -> Dict[str, Any]:
    """Compile domain records into a strictly validated OASIS STIX 2.1 Bundle dict."""
    # Identify false-positive-only identifiers quarantined in `opinions`
    opinion_target_ids: Set[str] = set()
    for op in opinions:
        if op.opinion.value in ("strongly-disagree", "disagree"):
            for ref in op.object_refs:
                if not ref.startswith("threat-actor--"):
                    opinion_target_ids.add(ref)

    objects_by_id: Dict[str, Dict[str, Any]] = {}

    def _add(obj: Dict[str, Any]) -> None:
        objects_by_id[obj["id"]] = obj

    _add(_producer_identity())
    _add(_claim_extension_definition())

    for p in personas:
        _add(_persona_to_stix(p))
    for eco in ecosystems:
        _add(_ecosystem_to_stix(eco))
    for plat in platforms:
        _add(_platform_to_stix(plat))

    # Filter edges by min_confidence
    passing_edges: List[Edge] = [
        e for e in edges if (e.confidence is not None and e.confidence >= min_confidence)
    ]
    edge_referenced_ids: Set[str] = set()
    for e in passing_edges:
        edge_referenced_ids.add(e.source_ref)
        edge_referenced_ids.add(e.target_ref)

    for ident in identifiers:
        if not include_opinions and ident.id in opinion_target_ids and ident.id not in edge_referenced_ids:
            continue
        _add(_identifier_to_stix(ident))

    for claim in claims:
        if claim.attribution_confidence is not None and claim.attribution_confidence < min_confidence:
            continue
        for stix_obj in _claim_to_stix(claim):
            _add(stix_obj)

    valid_ids = set(objects_by_id.keys())
    for edge in passing_edges:
        if edge.source_ref in valid_ids and edge.target_ref in valid_ids:
            _add(_edge_to_stix(edge))

    valid_ids = set(objects_by_id.keys())
    for ev in events:
        if ev.confidence is not None and ev.confidence < min_confidence:
            continue
        note = _event_to_stix_note(ev, valid_ids)
        if note:
            _add(note)

    if include_opinions:
        valid_ids = set(objects_by_id.keys())
        for op in opinions:
            op_obj = _opinion_to_stix(op, valid_ids)
            if op_obj:
                _add(op_obj)

    if investigation_meta:
        content_refs = [
            oid
            for oid in objects_by_id
            if oid not in (DWPT_PRODUCER_IDENTITY_ID, DWPT_CLAIM_EXTENSION_ID)
        ]
        if content_refs:
            pub = _stix_ts(investigation_meta.investigated_at)
            _add(
                {
                    "type": "report",
                    "spec_version": "2.1",
                    "id": investigation_meta.id,
                    "created_by_ref": DWPT_PRODUCER_IDENTITY_ID,
                    "created": pub,
                    "modified": pub,
                    "name": f"DWPT Persona Investigation Report ({', '.join(p.display_name for p in personas)})",
                    "report_types": ["threat-actor"],
                    "published": pub,
                    "object_refs": sorted(content_refs),
                    "x_dwpt_harness": investigation_meta.harness,
                    "x_dwpt_model": investigation_meta.model,
                    "x_dwpt_skills_used": investigation_meta.skills_used,
                }
            )

    bundle_key = ":".join(sorted(p.id for p in personas)) + f":min{min_confidence}:op{int(include_opinions)}"
    bundle: Dict[str, Any] = {
        "type": "bundle",
        "id": stix_uuid5("bundle", bundle_key or _utc_now()),
        "objects": list(objects_by_id.values()),
    }

    if validate:
        # Strict validation using official OASIS cti-python-stix2 parser
        stix2.parse(bundle, allow_custom=True)

    return bundle


def export_investigation_bundle_to_stix(
    bundle: InvestigationBundle,
    min_confidence: int = 70,
    include_opinions: bool = False,
    validate: bool = True,
) -> Dict[str, Any]:
    """Convenience wrapper compiling a single InvestigationBundle into STIX 2.1 JSON."""
    return compile_stix_bundle(
        personas=[bundle.persona],
        ecosystems=bundle.ecosystems,
        platforms=bundle.platforms,
        identifiers=bundle.identifiers,
        claims=bundle.claims,
        edges=bundle.edges,
        opinions=bundle.opinions,
        events=bundle.events,
        investigation_meta=bundle.investigation_meta,
        min_confidence=min_confidence,
        include_opinions=include_opinions,
        validate=validate,
    )
