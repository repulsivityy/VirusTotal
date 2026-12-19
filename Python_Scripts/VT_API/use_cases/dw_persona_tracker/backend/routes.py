"""Strictly read-only GET endpoints for DWPT living dashboard and STIX 2.1 export."""

from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List, Optional, Set

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import JSONResponse

from core.firestore_store import ReadStore, get_read_store
from core.stix_exporter import compile_stix_bundle
from core.stix_ids import slugify, stix_uuid5

router = APIRouter()


def get_store() -> ReadStore:
    return get_read_store()


@router.get("/healthz")
def healthz(store: ReadStore = Depends(get_store)) -> Dict[str, Any]:
    return store.health_check()


@router.get("/api/overview")
def get_overview(store: ReadStore = Depends(get_store)) -> Dict[str, Any]:
    personas = store.list_personas()
    ecosystems = store.list_ecosystems()
    identifiers = store.list_identifiers()
    claims = store.list_claims()
    events = store.list_events()
    opinions = store.list_opinions()
    investigations = store.list_investigations()

    opinion_fp_ids: Set[str] = set()
    for op in opinions:
        if op.opinion.value in ("strongly-disagree", "disagree"):
            for ref in op.object_refs:
                if not ref.startswith("threat-actor--"):
                    opinion_fp_ids.add(ref)

    verdict_counts = Counter(c.credibility_verdict.value for c in claims)
    watchlist: List[Dict[str, Any]] = []

    for p in personas:
        p_claims = [c for c in claims if p.id in c.linked_persona_ids]
        p_idents = [
            i
            for i in identifiers
            if p.id in i.linked_persona_ids and i.id not in opinion_fp_ids
        ]
        p_events = [ev for ev in events if p.id in ev.persona_ids]
        verified_cnt = sum(1 for c in p_claims if c.credibility_verdict.value == "Verified")
        hyperbolic_cnt = sum(
            1
            for c in p_claims
            if c.credibility_verdict.value in ("Unlikely_Hyperbolic", "Debunked_Hoax")
        )
        # Prioritize Tier-1 crypto/unique identifiers for watchlist pills
        tier1_order = {"tox_id": 0, "session_id": 1, "telegram_channel_id": 2, "telegram_handle": 3, "forum_account": 4}
        top_idents = sorted(p_idents, key=lambda i: tier1_order.get(i.identifier_type.value, 9))[:4]
        watchlist.append(
            {
                "id": p.id,
                "slug": p.slug,
                "display_name": p.display_name,
                "known_aliases": p.known_aliases,
                "status": p.status.value,
                "summary": p.summary,
                "confidence": p.confidence,
                "overall_credibility_wep": p.overall_credibility_wep.value,
                "targeted_sectors": p.targeted_sectors,
                "targeted_regions": p.targeted_regions,
                "first_seen": p.first_seen,
                "last_seen": p.last_seen,
                "ecosystem_ids": p.ecosystem_ids,
                "updated_at": p.updated_at,
                "metrics": {
                    "aliases_count": len(p.known_aliases),
                    "identifiers_count": len(p_idents),
                    "claims_count": len(p_claims),
                    "verified_claims_count": verified_cnt,
                    "hyperbolic_claims_count": hyperbolic_cnt,
                    "events_count": len(p_events),
                },
                "top_identifiers": [
                    {
                        "id": i.id,
                        "identifier_type": i.identifier_type.value,
                        "value_display": i.value_display,
                    }
                    for i in top_idents
                ],
            }
        )

    return {
        "kpis": {
            "personas_count": len(personas),
            "ecosystems_count": len(ecosystems),
            "identifiers_count": len([i for i in identifiers if i.id not in opinion_fp_ids]),
            "claims_count": len(claims),
            "claims_by_verdict": dict(verdict_counts),
            "events_count": len(events),
            "false_positives_quarantined": len(opinions),
            "latest_investigation_at": investigations[0].investigated_at if investigations else None,
        },
        "watchlist": watchlist,
        "ecosystems": [e.model_dump(mode="json") for e in ecosystems],
    }


@router.get("/api/personas")
def list_personas(store: ReadStore = Depends(get_store)) -> List[Dict[str, Any]]:
    return get_overview(store)["watchlist"]


@router.get("/api/personas/{id_or_slug}")
def get_persona_dossier(id_or_slug: str, store: ReadStore = Depends(get_store)) -> Dict[str, Any]:
    persona = store.get_persona(id_or_slug)
    if not persona:
        raise HTTPException(status_code=404, detail=f"Persona not found: {id_or_slug}")

    all_ecosystems = store.list_ecosystems()
    all_identifiers = store.list_identifiers()
    all_claims = store.list_claims()
    all_edges = store.list_edges()
    all_opinions = store.list_opinions()
    all_events = store.list_events()
    all_platforms = {pl.id: pl.model_dump(mode="json") for pl in store.list_platforms()}

    p_opinions = [o for o in all_opinions if persona.id in o.object_refs]
    fp_ids: Set[str] = set()
    for op in p_opinions:
        if op.opinion.value in ("strongly-disagree", "disagree"):
            for ref in op.object_refs:
                if ref != persona.id:
                    fp_ids.add(ref)

    p_claims = [c for c in all_claims if persona.id in c.linked_persona_ids]
    claim_ids = {c.id for c in p_claims}
    p_edges = [
        e
        for e in all_edges
        if e.source_ref == persona.id
        or e.target_ref == persona.id
        or e.source_ref in claim_ids
        or e.target_ref in claim_ids
    ]
    edge_target_ids = {e.target_ref for e in p_edges} | {e.source_ref for e in p_edges}

    p_identifiers = [
        i for i in all_identifiers if persona.id in i.linked_persona_ids or i.id in edge_target_ids
    ]
    active_identifiers = [i for i in p_identifiers if i.id not in fp_ids]
    fp_identifiers = [i for i in p_identifiers if i.id in fp_ids]

    p_ecosystems = [e for e in all_ecosystems if e.id in persona.ecosystem_ids or e.id in edge_target_ids]
    p_events = [ev for ev in all_events if persona.id in ev.persona_ids]
    revisions = store.list_revisions(persona.id)

    return {
        "persona": persona.model_dump(mode="json"),
        "ecosystems": [e.model_dump(mode="json") for e in p_ecosystems],
        "identifiers": [i.model_dump(mode="json") for i in active_identifiers],
        "disambiguated_identifiers": [i.model_dump(mode="json") for i in fp_identifiers],
        "claims": [c.model_dump(mode="json") for c in p_claims],
        "edges": [e.model_dump(mode="json") for e in p_edges],
        "opinions": [o.model_dump(mode="json") for o in p_opinions],
        "events": [ev.model_dump(mode="json") for ev in p_events],
        "platforms": all_platforms,
        "revisions": [r.model_dump(mode="json") for r in revisions],
    }


@router.get("/api/personas/{id_or_slug}/revisions")
def get_persona_revisions(id_or_slug: str, store: ReadStore = Depends(get_store)) -> List[Dict[str, Any]]:
    persona = store.get_persona(id_or_slug)
    if not persona:
        raise HTTPException(status_code=404, detail=f"Persona not found: {id_or_slug}")
    return [r.model_dump(mode="json") for r in store.list_revisions(persona.id)]


@router.get("/api/personas/{id_or_slug}/export.stix.json")
def export_persona_stix(
    id_or_slug: str,
    min_confidence: int = Query(default=70, ge=0, le=100),
    include_opinions: bool = Query(default=False),
    store: ReadStore = Depends(get_store),
) -> JSONResponse:
    persona = store.get_persona(id_or_slug)
    if not persona:
        raise HTTPException(status_code=404, detail=f"Persona not found: {id_or_slug}")

    ecosystems = [e for e in store.list_ecosystems() if e.id in persona.ecosystem_ids]
    identifiers = [i for i in store.list_identifiers() if persona.id in i.linked_persona_ids]
    claims = [c for c in store.list_claims() if persona.id in c.linked_persona_ids]
    claim_ids = {c.id for c in claims}
    edges = [
        e
        for e in store.list_edges()
        if e.source_ref == persona.id
        or e.target_ref == persona.id
        or e.source_ref in claim_ids
        or e.target_ref in claim_ids
    ]
    opinions = [o for o in store.list_opinions() if persona.id in o.object_refs]
    events = [ev for ev in store.list_events() if persona.id in ev.persona_ids]
    used_plat_ids = {ev.platform_id for ev in events}
    platforms = [pl for pl in store.list_platforms() if pl.id in used_plat_ids]

    stix_bundle = compile_stix_bundle(
        personas=[persona],
        ecosystems=ecosystems,
        platforms=platforms,
        identifiers=identifiers,
        claims=claims,
        edges=edges,
        opinions=opinions,
        events=events,
        min_confidence=min_confidence,
        include_opinions=include_opinions,
        validate=True,
    )
    return JSONResponse(
        content=stix_bundle,
        headers={
            "Content-Disposition": f'attachment; filename="{persona.slug}.stix.json"',
            "Content-Type": "application/stix+json; version=2.1",
        },
    )


@router.get("/api/ecosystems")
def list_ecosystems(store: ReadStore = Depends(get_store)) -> List[Dict[str, Any]]:
    return [e.model_dump(mode="json") for e in store.list_ecosystems()]


@router.get("/api/ecosystems/{id_or_slug}")
def get_ecosystem(id_or_slug: str, store: ReadStore = Depends(get_store)) -> Dict[str, Any]:
    eco = store.get_ecosystem(id_or_slug)
    if not eco:
        raise HTTPException(status_code=404, detail=f"Ecosystem not found: {id_or_slug}")
    edges = [e for e in store.list_edges() if e.source_ref == eco.id or e.target_ref == eco.id]
    linked_ids = {e.source_ref for e in edges} | {e.target_ref for e in edges} | set(eco.member_persona_ids)
    personas = [p.model_dump(mode="json") for p in store.list_personas() if p.id in linked_ids]
    return {
        "ecosystem": eco.model_dump(mode="json"),
        "linked_personas": personas,
        "edges": [e.model_dump(mode="json") for e in edges],
    }


@router.get("/api/claims")
def list_claims(
    persona_id: Optional[str] = None,
    claim_type: Optional[str] = None,
    credibility_verdict: Optional[str] = None,
    lifecycle_status: Optional[str] = None,
    sector: Optional[str] = None,
    region: Optional[str] = None,
    q: Optional[str] = None,
    store: ReadStore = Depends(get_store),
) -> List[Dict[str, Any]]:
    personas_by_id = {p.id: p for p in store.list_personas()}
    resolved_pid: Optional[str] = None
    if persona_id:
        p = store.get_persona(persona_id)
        resolved_pid = p.id if p else persona_id

    out: List[Dict[str, Any]] = []
    q_low = q.lower().strip() if q else None
    for c in store.list_claims():
        if resolved_pid and resolved_pid not in c.linked_persona_ids:
            continue
        if claim_type and c.claim_type.value != claim_type:
            continue
        if credibility_verdict and c.credibility_verdict.value != credibility_verdict:
            continue
        if lifecycle_status and c.lifecycle_status.value != lifecycle_status:
            continue
        if sector and (not c.claimed_victim or (c.claimed_victim.sector or "").lower() != sector.lower()):
            continue
        if region and (not c.claimed_victim or (c.claimed_victim.region_iso2 or "").upper() != region.upper()):
            continue
        if q_low:
            hay = " ".join(
                [
                    c.title,
                    c.summary,
                    c.claim_slug,
                    c.claimed_victim.org_name if c.claimed_victim else "",
                ]
            ).lower()
            if q_low not in hay:
                continue
        item = c.model_dump(mode="json")
        item["linked_personas"] = [
            {"id": pid, "slug": personas_by_id[pid].slug, "display_name": personas_by_id[pid].display_name}
            for pid in c.linked_persona_ids
            if pid in personas_by_id
        ]
        out.append(item)
    return out


@router.get("/api/claims/{id_or_slug}")
def get_claim_detail(id_or_slug: str, store: ReadStore = Depends(get_store)) -> Dict[str, Any]:
    claim = store.get_claim(id_or_slug)
    if not claim:
        raise HTTPException(status_code=404, detail=f"Claim not found: {id_or_slug}")
    events_by_id = {ev.id: ev.model_dump(mode="json") for ev in store.list_events()}
    personas_by_id = {p.id: p for p in store.list_personas()}
    platforms_by_id = {pl.id: pl.model_dump(mode="json") for pl in store.list_platforms()}
    supporting = [events_by_id[eid] for eid in claim.supporting_event_ids if eid in events_by_id]
    supporting.sort(key=lambda e: e["timestamp"], reverse=True)
    return {
        "claim": claim.model_dump(mode="json"),
        "supporting_events": supporting,
        "linked_personas": [
            {"id": pid, "slug": personas_by_id[pid].slug, "display_name": personas_by_id[pid].display_name}
            for pid in claim.linked_persona_ids
            if pid in personas_by_id
        ],
        "platforms": platforms_by_id,
    }


@router.get("/api/graph")
def get_graph(
    persona_id: Optional[str] = None,
    persona_ids: Optional[str] = None,
    ecosystem_id: Optional[str] = None,
    min_confidence: int = Query(default=0, ge=0, le=100),
    include_claims: bool = Query(default=True),
    include_opinions: bool = Query(default=False),
    store: ReadStore = Depends(get_store),
) -> Dict[str, Any]:
    # Resolve requested persona scope first so single-persona queries skip unused personas/collections
    requested_tokens: List[str] = []
    if persona_ids:
        requested_tokens.extend([tok.strip() for tok in persona_ids.split(",") if tok.strip()])
    if persona_id:
        requested_tokens.append(persona_id.strip())

    edges = store.list_edges()

    if requested_tokens:
        resolved_map: Dict[str, Any] = {}
        for tok in requested_tokens:
            p = store.get_persona(tok)
            if p:
                resolved_map[p.id] = p
        if not resolved_map:
            raise HTTPException(
                status_code=404,
                detail=f"Persona not found: {', '.join(requested_tokens)}",
            )
        selected_personas = list(resolved_map.values())
        target_pids: Set[str] = set(resolved_map.keys())
    elif ecosystem_id:
        eco = store.get_ecosystem(ecosystem_id)
        if not eco:
            raise HTTPException(status_code=404, detail=f"Ecosystem not found: {ecosystem_id}")
        eco_edges = [e for e in edges if e.source_ref == eco.id or e.target_ref == eco.id]
        target_pids = (
            set(eco.member_persona_ids)
            | {e.source_ref for e in eco_edges if e.source_ref.startswith("threat-actor--")}
            | {e.target_ref for e in eco_edges if e.target_ref.startswith("threat-actor--")}
        )
        selected_personas = [p for p in store.list_personas() if p.id in target_pids]
    else:
        selected_personas = store.list_personas()
        target_pids = {p.id for p in selected_personas}

    # Only read claims and opinions when explicitly requested (saves Firestore reads & serialization)
    claims = store.list_claims() if include_claims else []
    opinions = store.list_opinions() if include_opinions else []
    ecosystems = store.list_ecosystems()
    platforms = store.list_platforms()
    identifiers = store.list_identifiers()

    nodes: Dict[str, Dict[str, Any]] = {}
    graph_edges: List[Dict[str, Any]] = []

    def add_node(node_id: str, label: str, kind: str, stix_type: str, meta: Dict[str, Any]) -> None:
        if node_id not in nodes:
            nodes[node_id] = {
                "data": {
                    "id": node_id,
                    "label": label,
                    "kind": kind,
                    "stix_type": stix_type,
                    **meta,
                }
            }

    for p in selected_personas:
        add_node(
            p.id,
            p.display_name,
            "persona",
            "threat-actor",
            {
                "slug": p.slug,
                "status": p.status.value,
                "confidence": p.confidence,
                "wep_label": p.overall_credibility_wep.value,
                "aliases": p.known_aliases,
                "summary": p.summary,
                "owner_persona_ids": [p.id],
                "gti_references": [r.model_dump(mode="json") for r in p.gti_references],
            },
        )

    eco_by_id = {e.id: e for e in ecosystems}
    plat_by_id = {pl.id: pl for pl in platforms}
    ident_by_id = {i.id: i for i in identifiers}
    claim_by_id = {c.id: c for c in claims}

    # Track explicit claim<->persona edges so we only synthesize missing attributed-to edges
    explicit_claim_persona_pairs: Set[tuple[str, str]] = set()
    if include_claims:
        for edge in edges:
            if edge.source_ref in claim_by_id and edge.target_ref in target_pids:
                explicit_claim_persona_pairs.add((edge.source_ref, edge.target_ref))
            elif edge.target_ref in claim_by_id and edge.source_ref in target_pids:
                explicit_claim_persona_pairs.add((edge.target_ref, edge.source_ref))

    # Include Claims & Victims if toggled on
    selected_claim_ids: Set[str] = set()
    if include_claims:
        for c in claims:
            scoped_pids = [pid for pid in c.linked_persona_ids if pid in target_pids]
            if not scoped_pids:
                continue
            if c.attribution_confidence is not None and c.attribution_confidence < min_confidence:
                continue
            selected_claim_ids.add(c.id)
            add_node(
                c.id,
                c.title,
                "claim",
                "incident",
                {
                    "claim_slug": c.claim_slug,
                    "claim_type": c.claim_type.value,
                    "credibility_verdict": c.credibility_verdict.value,
                    "lifecycle_status": c.lifecycle_status.value,
                    "confidence": c.attribution_confidence,
                    "wep_label": c.attribution_wep.value,
                    "summary": c.summary,
                    "monetization": c.monetization.model_dump(mode="json"),
                    "claimed_scope": c.claimed_scope.model_dump(mode="json"),
                    "owner_persona_ids": scoped_pids,
                    "gti_references": [
                        r.model_dump(mode="json") for r in c.external_corroboration.corroborating_refs
                    ],
                },
            )
            for pid in scoped_pids:
                if (c.id, pid) not in explicit_claim_persona_pairs:
                    graph_edges.append(
                        {
                            "data": {
                                "id": f"rel--{c.id}--attributed-to--{pid}",
                                "source": c.id,
                                "target": pid,
                                "relationship_type": "attributed-to",
                                "confidence": c.attribution_confidence,
                                "wep_label": c.attribution_wep.value,
                                "rationale": c.summary,
                                "is_false_positive": False,
                                "external_references": [
                                    r.model_dump(mode="json")
                                    for r in c.external_corroboration.corroborating_refs
                                ],
                            }
                        }
                    )
            if c.claimed_victim:
                vid = stix_uuid5("identity", f"victim:{slugify(c.claimed_victim.org_name)}")
                add_node(
                    vid,
                    c.claimed_victim.org_name,
                    "victim",
                    "identity",
                    {
                        "sector": c.claimed_victim.sector,
                        "region_iso2": c.claimed_victim.region_iso2,
                        "domain_defanged": c.claimed_victim.domain_defanged,
                        "owner_persona_ids": scoped_pids,
                    },
                )
                graph_edges.append(
                    {
                        "data": {
                            "id": f"rel--{c.id}--targets--{vid}",
                            "source": c.id,
                            "target": vid,
                            "relationship_type": "targets",
                            "confidence": c.attribution_confidence,
                            "wep_label": c.attribution_wep.value,
                            "rationale": f"Claimed victim organization in {c.claim_slug}.",
                            "is_false_positive": False,
                            "external_references": [],
                        }
                    }
                )

    # Filter & attach STIX relationship edges
    for edge in edges:
        if edge.confidence is not None and edge.confidence < min_confidence:
            continue
        if not include_claims and (
            edge.source_ref.startswith("incident--") or edge.target_ref.startswith("incident--")
        ):
            continue
        touches_scope = (
            edge.source_ref in target_pids
            or edge.target_ref in target_pids
            or edge.source_ref in selected_claim_ids
            or edge.target_ref in selected_claim_ids
        )
        if not touches_scope:
            continue

        # Ensure endpoints exist in nodes map
        for ref in (edge.source_ref, edge.target_ref):
            if ref in nodes:
                continue
            if ref in ident_by_id:
                ident = ident_by_id[ref]
                add_node(
                    ident.id,
                    ident.value_display[:52] + ("…" if len(ident.value_display) > 52 else ""),
                    "identifier",
                    ident.stix_type.value,
                    {
                        "identifier_type": ident.identifier_type.value,
                        "full_value": ident.value_display,
                        "platform": ident.platform,
                        "notes": ident.notes,
                        "pivot_hop": edge.pivot_hop,
                        "owner_persona_ids": [pid for pid in ident.linked_persona_ids if pid in target_pids],
                        "shared_across_personas": len(ident.linked_persona_ids) > 1,
                    },
                )
            elif ref in eco_by_id:
                eco = eco_by_id[ref]
                add_node(
                    eco.id,
                    eco.name,
                    "ecosystem",
                    "intrusion-set",
                    {
                        "slug": eco.slug,
                        "ecosystem_type": eco.ecosystem_type.value,
                        "summary": eco.summary,
                        "gti_collection_id": eco.gti_collection_id,
                    },
                )
            elif ref in plat_by_id:
                pl = plat_by_id[ref]
                add_node(
                    pl.id,
                    pl.name,
                    "platform",
                    "infrastructure",
                    {
                        "platform_type": pl.platform_type.value,
                        "domain_defanged": pl.domain_defanged,
                    },
                )

        if edge.source_ref in nodes and edge.target_ref in nodes:
            graph_edges.append(
                {
                    "data": {
                        "id": edge.id,
                        "source": edge.source_ref,
                        "target": edge.target_ref,
                        "relationship_type": edge.relationship_type.value,
                        "confidence": edge.confidence,
                        "wep_label": edge.wep_label.value,
                        "rationale": edge.rationale,
                        "pivot_hop": edge.pivot_hop,
                        "start_time": edge.start_time,
                        "stop_time": edge.stop_time,
                        "is_false_positive": False,
                        "external_references": [
                            r.model_dump(mode="json") for r in edge.external_references
                        ],
                    }
                }
            )

    # Optionally render disambiguated false-positive STIX opinions as dashed grey edges
    if include_opinions:
        for op in opinions:
            p_refs = [r for r in op.object_refs if r in target_pids]
            other_refs = [r for r in op.object_refs if r not in target_pids]
            if not p_refs or not other_refs:
                continue
            for other in other_refs:
                if other in ident_by_id:
                    ident = ident_by_id[other]
                    add_node(
                        ident.id,
                        f"[FP] {ident.value_display[:44]}",
                        "false_positive",
                        ident.stix_type.value,
                        {
                            "identifier_type": ident.identifier_type.value,
                            "full_value": ident.value_display,
                            "notes": op.explanation,
                            "is_false_positive": True,
                            "owner_persona_ids": p_refs,
                        },
                    )
                    graph_edges.append(
                        {
                            "data": {
                                "id": f"op--{op.id}--{other}",
                                "source": p_refs[0],
                                "target": other,
                                "relationship_type": f"opinion:{op.opinion.value}",
                                "confidence": 10,
                                "wep_label": "Highly_Unlikely",
                                "rationale": op.explanation,
                                "is_false_positive": True,
                                "external_references": [
                                    r.model_dump(mode="json") for r in op.external_references
                                ],
                            }
                        }
                    )

    return {
        "nodes": list(nodes.values()),
        "edges": graph_edges,
        "stats": {
            "node_count": len(nodes),
            "edge_count": len(graph_edges),
            "persona_count": len(selected_personas),
            "min_confidence": min_confidence,
            "include_claims": include_claims,
            "include_opinions": include_opinions,
        },
    }


@router.get("/api/timeline")
def get_timeline(
    persona_id: Optional[str] = None,
    persona_ids: Optional[str] = None,
    ecosystem_id: Optional[str] = None,
    claim_id: Optional[str] = None,
    claim_type: Optional[str] = None,
    credibility_verdict: Optional[str] = None,
    source_type: Optional[str] = None,
    min_confidence: int = Query(default=0, ge=0, le=100),
    since: Optional[str] = None,
    until: Optional[str] = None,
    q: Optional[str] = None,
    store: ReadStore = Depends(get_store),
) -> Dict[str, Any]:
    personas_by_id = {p.id: p for p in store.list_personas()}
    platforms_by_id = {pl.id: pl for pl in store.list_platforms()}
    claims_by_id = {c.id: c for c in store.list_claims()}
    idents_by_id = {i.id: i for i in store.list_identifiers()}

    allowed_pids: Set[str] = set()
    raw_persona_tokens: List[str] = []
    if persona_ids:
        raw_persona_tokens.extend([tok.strip() for tok in persona_ids.split(",") if tok.strip()])
    if persona_id:
        raw_persona_tokens.append(persona_id.strip())
    for tok in raw_persona_tokens:
        p = store.get_persona(tok)
        allowed_pids.add(p.id if p else tok)

    resolved_eid: Optional[str] = None
    if ecosystem_id:
        e = store.get_ecosystem(ecosystem_id)
        resolved_eid = e.id if e else ecosystem_id

    resolved_cid: Optional[str] = None
    if claim_id:
        c = store.get_claim(claim_id)
        resolved_cid = c.id if c else claim_id

    q_low = q.lower().strip() if q else None
    filtered: List[Dict[str, Any]] = []
    buckets: Counter[str] = Counter()

    for ev in store.list_events():
        if allowed_pids and not any(pid in allowed_pids for pid in ev.persona_ids):
            continue
        if resolved_eid and resolved_eid not in ev.ecosystem_ids:
            continue
        if resolved_cid and ev.claim_id != resolved_cid:
            continue
        if source_type and ev.source_channel_type.value != source_type:
            continue
        if ev.confidence is not None and ev.confidence < min_confidence:
            continue
        if since and ev.timestamp < since:
            continue
        if until and ev.timestamp > until:
            continue

        linked_claim = claims_by_id.get(ev.claim_id) if ev.claim_id else None
        if claim_type and (not linked_claim or linked_claim.claim_type.value != claim_type):
            continue
        if credibility_verdict and (
            not linked_claim or linked_claim.credibility_verdict.value != credibility_verdict
        ):
            continue
        if q_low:
            hay = " ".join(
                [
                    ev.title,
                    ev.summary,
                    linked_claim.title if linked_claim else "",
                    linked_claim.claim_slug if linked_claim else "",
                ]
            ).lower()
            if q_low not in hay:
                continue

        buckets[ev.timestamp[:7]] += 1
        item = ev.model_dump(mode="json")
        pl = platforms_by_id.get(ev.platform_id)
        item["platform_name"] = pl.name if pl else ev.platform_id
        item["personas"] = [
            {"id": pid, "slug": personas_by_id[pid].slug, "display_name": personas_by_id[pid].display_name}
            for pid in ev.persona_ids
            if pid in personas_by_id
        ]
        item["claim_summary"] = (
            {
                "id": linked_claim.id,
                "claim_slug": linked_claim.claim_slug,
                "title": linked_claim.title,
                "claim_type": linked_claim.claim_type.value,
                "credibility_verdict": linked_claim.credibility_verdict.value,
                "lifecycle_status": linked_claim.lifecycle_status.value,
            }
            if linked_claim
            else None
        )
        item["extracted_identifiers"] = [
            {
                "id": iid,
                "identifier_type": idents_by_id[iid].identifier_type.value,
                "value_display": idents_by_id[iid].value_display,
            }
            for iid in ev.extracted_identifier_ids
            if iid in idents_by_id
        ]
        filtered.append(item)

    sparkline = [{"month": m, "count": cnt} for m, cnt in sorted(buckets.items())]
    return {
        "total": len(filtered),
        "sparkline": sparkline,
        "events": filtered,
    }
