"""Firestore Native Mode storage layer (plus opt-in LocalJsonStore for local dev/testing)."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol, Tuple

from core.diff_engine import compute_persona_diff
from core.models import (
    Claim,
    Ecosystem,
    Edge,
    Event,
    Identifier,
    InvestigationBundle,
    InvestigationMeta,
    Opinion,
    Persona,
    Platform,
    RevisionSnapshot,
)

COLLECTIONS = (
    "personas",
    "ecosystems",
    "identifiers",
    "platforms",
    "claims",
    "edges",
    "opinions",
    "events",
    "investigations",
    "revisions",
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _merge_unique_list(existing: List[str], incoming: List[str]) -> List[str]:
    seen = set(existing)
    merged = list(existing)
    for item in incoming:
        if item not in seen:
            merged.append(item)
            seen.add(item)
    return merged


def _merge_refs(existing: List[Dict[str, Any]], incoming: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen = {(r.get("url"), r.get("external_id"), r.get("description")) for r in existing}
    merged = list(existing)
    for r in incoming:
        key = (r.get("url"), r.get("external_id"), r.get("description"))
        if key not in seen:
            merged.append(r)
            seen.add(key)
    return merged


def _min_ts(a: Optional[str], b: Optional[str]) -> Optional[str]:
    vals = [v for v in (a, b) if v]
    return min(vals) if vals else None


def _max_ts(a: Optional[str], b: Optional[str]) -> Optional[str]:
    vals = [v for v in (a, b) if v]
    return max(vals) if vals else None


class ReadStore(Protocol):
    """Read-only interface consumed by the Cloud Run FastAPI backend."""

    def health_check(self) -> Dict[str, Any]: ...
    def list_personas(self) -> List[Persona]: ...
    def get_persona(self, id_or_slug: str) -> Optional[Persona]: ...
    def list_ecosystems(self) -> List[Ecosystem]: ...
    def get_ecosystem(self, id_or_slug: str) -> Optional[Ecosystem]: ...
    def list_platforms(self) -> List[Platform]: ...
    def list_identifiers(self) -> List[Identifier]: ...
    def list_claims(self) -> List[Claim]: ...
    def get_claim(self, id_or_slug: str) -> Optional[Claim]: ...
    def list_edges(self) -> List[Edge]: ...
    def list_opinions(self) -> List[Opinion]: ...
    def list_events(self) -> List[Event]: ...
    def list_investigations(self) -> List[InvestigationMeta]: ...
    def list_revisions(self, persona_id: str) -> List[RevisionSnapshot]: ...


class FirestoreStore:
    """Google Cloud Firestore (Native Mode) store configured via GCP_PROJECT_ID and FIRESTORE_DATABASE."""

    def __init__(
        self,
        project_id: Optional[str] = None,
        database: Optional[str] = None,
    ) -> None:
        resolved_project = (project_id or os.getenv("GCP_PROJECT_ID") or "").strip()
        if not resolved_project or resolved_project == "your-gcp-project-id":
            raise ValueError("GCP_PROJECT_ID must be set in environment or .env")

        from google.cloud import firestore  # Imported lazily so local dev works without ADC

        self.project_id = resolved_project
        self.database = database or os.getenv("FIRESTORE_DATABASE", "dw-persona-tracker")
        self.client = firestore.Client(project=self.project_id, database=self.database)

    def health_check(self) -> Dict[str, Any]:
        # Lightweight collection check
        _ = list(self.client.collection("personas").limit(1).stream())
        return {
            "backend": "firestore",
            "project_id": self.project_id,
            "database": self.database,
            "status": "ok",
        }

    def _stream_dicts(self, collection_name: str) -> List[Dict[str, Any]]:
        return [doc.to_dict() for doc in self.client.collection(collection_name).stream() if doc.to_dict()]

    def list_personas(self) -> List[Persona]:
        items = [Persona.model_validate(d) for d in self._stream_dicts("personas")]
        items.sort(key=lambda p: p.last_seen or "", reverse=True)
        return items

    def get_persona(self, id_or_slug: str) -> Optional[Persona]:
        doc = self.client.collection("personas").document(id_or_slug).get()
        if doc.exists and doc.to_dict():
            return Persona.model_validate(doc.to_dict())
        for p in self.list_personas():
            if p.slug == id_or_slug or p.id == id_or_slug:
                return p
        return None

    def list_ecosystems(self) -> List[Ecosystem]:
        return [Ecosystem.model_validate(d) for d in self._stream_dicts("ecosystems")]

    def get_ecosystem(self, id_or_slug: str) -> Optional[Ecosystem]:
        doc = self.client.collection("ecosystems").document(id_or_slug).get()
        if doc.exists and doc.to_dict():
            return Ecosystem.model_validate(doc.to_dict())
        for e in self.list_ecosystems():
            if e.slug == id_or_slug or e.id == id_or_slug:
                return e
        return None

    def list_platforms(self) -> List[Platform]:
        return [Platform.model_validate(d) for d in self._stream_dicts("platforms")]

    def list_identifiers(self) -> List[Identifier]:
        return [Identifier.model_validate(d) for d in self._stream_dicts("identifiers")]

    def list_claims(self) -> List[Claim]:
        items = [Claim.model_validate(d) for d in self._stream_dicts("claims")]
        items.sort(key=lambda c: c.last_seen or "", reverse=True)
        return items

    def get_claim(self, id_or_slug: str) -> Optional[Claim]:
        doc = self.client.collection("claims").document(id_or_slug).get()
        if doc.exists and doc.to_dict():
            return Claim.model_validate(doc.to_dict())
        for c in self.list_claims():
            if c.claim_slug == id_or_slug or c.id == id_or_slug:
                return c
        return None

    def list_edges(self) -> List[Edge]:
        return [Edge.model_validate(d) for d in self._stream_dicts("edges")]

    def list_opinions(self) -> List[Opinion]:
        return [Opinion.model_validate(d) for d in self._stream_dicts("opinions")]

    def list_events(self) -> List[Event]:
        items = [Event.model_validate(d) for d in self._stream_dicts("events")]
        items.sort(key=lambda ev: ev.timestamp, reverse=True)
        return items

    def list_investigations(self) -> List[InvestigationMeta]:
        items = [InvestigationMeta.model_validate(d) for d in self._stream_dicts("investigations")]
        items.sort(key=lambda inv: inv.investigated_at, reverse=True)
        return items

    def list_revisions(self, persona_id: str) -> List[RevisionSnapshot]:
        snaps = [
            RevisionSnapshot.model_validate(d)
            for d in self._stream_dicts("revisions")
            if d.get("persona_id") == persona_id or d.get("persona_slug") == persona_id
        ]
        snaps.sort(key=lambda r: r.sequence, reverse=True)
        return snaps

    def _build_current_persona_snapshot(self, persona_id: str) -> Optional[Dict[str, Any]]:
        doc = self.client.collection("personas").document(persona_id).get()
        if not doc.exists or not doc.to_dict():
            return None
        p_dict = doc.to_dict()
        identifiers = [
            d for d in self._stream_dicts("identifiers") if persona_id in d.get("linked_persona_ids", [])
        ]
        claims = [
            d for d in self._stream_dicts("claims") if persona_id in d.get("linked_persona_ids", [])
        ]
        edges = [
            d
            for d in self._stream_dicts("edges")
            if d.get("source_ref") == persona_id or d.get("target_ref") == persona_id
        ]
        events = [
            d for d in self._stream_dicts("events") if persona_id in d.get("persona_ids", [])
        ]
        opinions = [
            d for d in self._stream_dicts("opinions") if persona_id in d.get("object_refs", [])
        ]
        return {
            "persona": p_dict,
            "identifiers": identifiers,
            "claims": claims,
            "edges": edges,
            "events": events,
            "opinions": opinions,
        }

    def upsert_bundle(
        self, bundle: InvestigationBundle, dry_run: bool = False
    ) -> Tuple[RevisionSnapshot, Dict[str, Any]]:
        """Idempotently merge a validated InvestigationBundle into Firestore with revisioning."""
        persona_id = bundle.persona.id
        now = _utc_now()

        prev_snapshot = self._build_current_persona_snapshot(persona_id)
        existing_revs = self.list_revisions(persona_id)
        next_seq = (existing_revs[0].sequence + 1) if existing_revs else 1
        rev_id = f"rev--{bundle.persona.slug}--{next_seq:04d}"

        # Prepare merged persona document
        p_data = bundle.persona.model_dump(mode="json")
        if prev_snapshot and prev_snapshot.get("persona"):
            old_p = prev_snapshot["persona"]
            p_data["known_aliases"] = _merge_unique_list(
                old_p.get("known_aliases", []), p_data.get("known_aliases", [])
            )
            p_data["targeted_sectors"] = _merge_unique_list(
                old_p.get("targeted_sectors", []), p_data.get("targeted_sectors", [])
            )
            p_data["targeted_regions"] = _merge_unique_list(
                old_p.get("targeted_regions", []), p_data.get("targeted_regions", [])
            )
            p_data["ecosystem_ids"] = _merge_unique_list(
                old_p.get("ecosystem_ids", []), p_data.get("ecosystem_ids", [])
            )
            p_data["gti_references"] = _merge_refs(
                old_p.get("gti_references", []), p_data.get("gti_references", [])
            )
            p_data["open_web_references"] = _merge_refs(
                old_p.get("open_web_references", []), p_data.get("open_web_references", [])
            )
            p_data["first_seen"] = _min_ts(old_p.get("first_seen"), p_data.get("first_seen"))
            p_data["last_seen"] = _max_ts(old_p.get("last_seen"), p_data.get("last_seen"))
        p_data["current_revision_id"] = rev_id
        p_data["updated_at"] = now

        # Prepare merged identifiers (inverted cross-persona index)
        merged_identifiers: List[Dict[str, Any]] = []
        for ident in bundle.identifiers:
            i_data = ident.model_dump(mode="json")
            i_data["linked_persona_ids"] = _merge_unique_list(
                i_data.get("linked_persona_ids", []), [persona_id]
            )
            existing_doc = self.client.collection("identifiers").document(ident.id).get()
            if existing_doc.exists and existing_doc.to_dict():
                old_i = existing_doc.to_dict()
                i_data["linked_persona_ids"] = _merge_unique_list(
                    old_i.get("linked_persona_ids", []), i_data["linked_persona_ids"]
                )
                i_data["first_seen"] = _min_ts(old_i.get("first_seen"), i_data.get("first_seen"))
                i_data["last_seen"] = _max_ts(old_i.get("last_seen"), i_data.get("last_seen"))
            merged_identifiers.append(i_data)

        # Prepare merged claims (preserving historical price history & sightings)
        merged_claims: List[Dict[str, Any]] = []
        for claim in bundle.claims:
            c_data = claim.model_dump(mode="json")
            c_data["linked_persona_ids"] = _merge_unique_list(
                c_data.get("linked_persona_ids", []), [persona_id]
            )
            existing_doc = self.client.collection("claims").document(claim.id).get()
            if existing_doc.exists and existing_doc.to_dict():
                old_c = existing_doc.to_dict()
                c_data["linked_persona_ids"] = _merge_unique_list(
                    old_c.get("linked_persona_ids", []), c_data["linked_persona_ids"]
                )
                c_data["supporting_event_ids"] = _merge_unique_list(
                    old_c.get("supporting_event_ids", []), c_data.get("supporting_event_ids", [])
                )
                old_hist = (old_c.get("monetization") or {}).get("price_history", [])
                new_hist = (c_data.get("monetization") or {}).get("price_history", [])
                seen_h = {(h.get("date"), h.get("price_usd"), h.get("note")) for h in old_hist}
                combined_hist = list(old_hist)
                for h in new_hist:
                    key = (h.get("date"), h.get("price_usd"), h.get("note"))
                    if key not in seen_h:
                        combined_hist.append(h)
                        seen_h.add(key)
                combined_hist.sort(key=lambda h: h.get("date", ""))
                c_data["monetization"]["price_history"] = combined_hist
                c_data["first_seen"] = _min_ts(old_c.get("first_seen"), c_data.get("first_seen"))
                c_data["last_seen"] = _max_ts(old_c.get("last_seen"), c_data.get("last_seen"))
            merged_claims.append(c_data)

        new_snapshot = {
            "persona": p_data,
            "identifiers": merged_identifiers,
            "claims": merged_claims,
            "edges": [e.model_dump(mode="json") for e in bundle.edges],
            "events": [ev.model_dump(mode="json") for ev in bundle.events],
            "opinions": [o.model_dump(mode="json") for o in bundle.opinions],
        }

        diff = compute_persona_diff(prev_snapshot, new_snapshot)
        revision = RevisionSnapshot(
            id=rev_id,
            persona_id=persona_id,
            persona_slug=bundle.persona.slug,
            sequence=next_seq,
            created_at=now,
            investigation_id=bundle.investigation_meta.id,
            harness=bundle.investigation_meta.harness,
            diff=diff,
            snapshot=new_snapshot,
        )

        if dry_run:
            return revision, diff

        # Commit in batches (Firestore limit 500 ops per batch)
        writes: List[Tuple[str, str, Dict[str, Any]]] = []
        writes.append(("personas", persona_id, p_data))
        for eco in bundle.ecosystems:
            eco_data = eco.model_dump(mode="json")
            existing_eco = self.client.collection("ecosystems").document(eco.id).get()
            if existing_eco.exists and existing_eco.to_dict():
                old_e = existing_eco.to_dict()
                eco_data["member_persona_ids"] = _merge_unique_list(
                    old_e.get("member_persona_ids", []), eco_data.get("member_persona_ids", [])
                )
            writes.append(("ecosystems", eco.id, eco_data))
        for plat in bundle.platforms:
            writes.append(("platforms", plat.id, plat.model_dump(mode="json")))
        for i_data in merged_identifiers:
            writes.append(("identifiers", i_data["id"], i_data))
        for c_data in merged_claims:
            writes.append(("claims", c_data["id"], c_data))
        for edge in bundle.edges:
            writes.append(("edges", edge.id, edge.model_dump(mode="json")))
        for op in bundle.opinions:
            writes.append(("opinions", op.id, op.model_dump(mode="json")))
        for ev in bundle.events:
            writes.append(("events", ev.id, ev.model_dump(mode="json")))
        writes.append(
            ("investigations", bundle.investigation_meta.id, bundle.investigation_meta.model_dump(mode="json"))
        )
        writes.append(("revisions", rev_id, revision.model_dump(mode="json")))

        for idx in range(0, len(writes), 400):
            batch = self.client.batch()
            for col, doc_id, payload in writes[idx : idx + 400]:
                batch.set(self.client.collection(col).document(doc_id), payload)
            batch.commit()

        return revision, diff

    def rollback_persona(self, persona_id_or_slug: str, target_revision_id: str) -> RevisionSnapshot:
        """Restore a persona and its claims/edges/events/opinions from an immutable revision."""
        persona = self.get_persona(persona_id_or_slug)
        if not persona:
            raise ValueError(f"Persona not found: {persona_id_or_slug}")
        rev_doc = self.client.collection("revisions").document(target_revision_id).get()
        if not rev_doc.exists or not rev_doc.to_dict():
            raise ValueError(f"Revision not found: {target_revision_id}")
        target_rev = RevisionSnapshot.model_validate(rev_doc.to_dict())
        if target_rev.persona_id != persona.id:
            raise ValueError(
                f"Revision {target_revision_id} belongs to {target_rev.persona_id}, not {persona.id}"
            )

        existing_revs = self.list_revisions(persona.id)
        next_seq = (existing_revs[0].sequence + 1) if existing_revs else 1
        new_rev_id = f"rev--{persona.slug}--{next_seq:04d}"
        now = _utc_now()

        snap = target_rev.snapshot
        p_data = dict(snap["persona"])
        p_data["current_revision_id"] = new_rev_id
        p_data["updated_at"] = now

        prev_snapshot = self._build_current_persona_snapshot(persona.id)
        diff = compute_persona_diff(prev_snapshot, snap)

        rollback_rev = RevisionSnapshot(
            id=new_rev_id,
            persona_id=persona.id,
            persona_slug=persona.slug,
            sequence=next_seq,
            created_at=now,
            is_rollback=True,
            rollback_from_revision_id=target_revision_id,
            diff=diff,
            snapshot={**snap, "persona": p_data},
        )

        batch = self.client.batch()
        batch.set(self.client.collection("personas").document(persona.id), p_data)
        for col in ("identifiers", "claims", "edges", "events", "opinions"):
            for item in snap.get(col, []):
                batch.set(self.client.collection(col).document(item["id"]), item)
        batch.set(
            self.client.collection("revisions").document(new_rev_id),
            rollback_rev.model_dump(mode="json"),
        )
        batch.commit()
        return rollback_rev


class LocalJsonStore:
    """Opt-in read-only local store loading schema v2.0 bundles from a directory (dev/test only)."""

    def __init__(self, data_dir: str | Path) -> None:
        self.data_dir = Path(data_dir)
        self._personas: Dict[str, Persona] = {}
        self._ecosystems: Dict[str, Ecosystem] = {}
        self._platforms: Dict[str, Platform] = {}
        self._identifiers: Dict[str, Identifier] = {}
        self._claims: Dict[str, Claim] = {}
        self._edges: Dict[str, Edge] = {}
        self._opinions: Dict[str, Opinion] = {}
        self._events: Dict[str, Event] = {}
        self._investigations: Dict[str, InvestigationMeta] = {}
        self._revisions: Dict[str, List[RevisionSnapshot]] = {}
        self._load()

    def _load(self) -> None:
        if not self.data_dir.exists():
            return
        for path in sorted(self.data_dir.glob("*.json")):
            with path.open("r", encoding="utf-8") as f:
                raw = json.load(f)
            bundle = InvestigationBundle.model_validate(raw)
            pid = bundle.persona.id
            rev_id = f"rev--{bundle.persona.slug}--0001"
            persona = bundle.persona.model_copy(
                update={
                    "current_revision_id": rev_id,
                    "updated_at": bundle.investigation_meta.investigated_at,
                }
            )
            self._personas[pid] = persona
            for eco in bundle.ecosystems:
                self._ecosystems[eco.id] = eco
            for plat in bundle.platforms:
                self._platforms[plat.id] = plat
            for ident in bundle.identifiers:
                existing = self._identifiers.get(ident.id)
                linked = _merge_unique_list(
                    existing.linked_persona_ids if existing else [],
                    _merge_unique_list(ident.linked_persona_ids, [pid]),
                )
                self._identifiers[ident.id] = ident.model_copy(
                    update={"linked_persona_ids": linked}
                )
            for claim in bundle.claims:
                existing_c = self._claims.get(claim.id)
                linked = _merge_unique_list(
                    existing_c.linked_persona_ids if existing_c else [],
                    _merge_unique_list(claim.linked_persona_ids, [pid]),
                )
                self._claims[claim.id] = claim.model_copy(
                    update={"linked_persona_ids": linked}
                )
            for edge in bundle.edges:
                self._edges[edge.id] = edge
            for op in bundle.opinions:
                self._opinions[op.id] = op
            for ev in bundle.events:
                self._events[ev.id] = ev
            self._investigations[bundle.investigation_meta.id] = bundle.investigation_meta

            snap = {
                "persona": persona.model_dump(mode="json"),
                "identifiers": [i.model_dump(mode="json") for i in bundle.identifiers],
                "claims": [c.model_dump(mode="json") for c in bundle.claims],
                "edges": [e.model_dump(mode="json") for e in bundle.edges],
                "events": [ev.model_dump(mode="json") for ev in bundle.events],
                "opinions": [o.model_dump(mode="json") for o in bundle.opinions],
            }
            self._revisions[pid] = [
                RevisionSnapshot(
                    id=rev_id,
                    persona_id=pid,
                    persona_slug=persona.slug,
                    sequence=1,
                    created_at=bundle.investigation_meta.investigated_at,
                    investigation_id=bundle.investigation_meta.id,
                    harness=bundle.investigation_meta.harness,
                    diff=compute_persona_diff(None, snap),
                    snapshot=snap,
                )
            ]

    def health_check(self) -> Dict[str, Any]:
        return {
            "backend": "local_json",
            "data_dir": str(self.data_dir),
            "personas_loaded": len(self._personas),
            "status": "ok",
        }

    def list_personas(self) -> List[Persona]:
        return sorted(self._personas.values(), key=lambda p: p.last_seen or "", reverse=True)

    def get_persona(self, id_or_slug: str) -> Optional[Persona]:
        if id_or_slug in self._personas:
            return self._personas[id_or_slug]
        for p in self._personas.values():
            if p.slug == id_or_slug:
                return p
        return None

    def list_ecosystems(self) -> List[Ecosystem]:
        return list(self._ecosystems.values())

    def get_ecosystem(self, id_or_slug: str) -> Optional[Ecosystem]:
        if id_or_slug in self._ecosystems:
            return self._ecosystems[id_or_slug]
        for e in self._ecosystems.values():
            if e.slug == id_or_slug:
                return e
        return None

    def list_platforms(self) -> List[Platform]:
        return list(self._platforms.values())

    def list_identifiers(self) -> List[Identifier]:
        return list(self._identifiers.values())

    def list_claims(self) -> List[Claim]:
        return sorted(self._claims.values(), key=lambda c: c.last_seen or "", reverse=True)

    def get_claim(self, id_or_slug: str) -> Optional[Claim]:
        if id_or_slug in self._claims:
            return self._claims[id_or_slug]
        for c in self._claims.values():
            if c.claim_slug == id_or_slug:
                return c
        return None

    def list_edges(self) -> List[Edge]:
        return list(self._edges.values())

    def list_opinions(self) -> List[Opinion]:
        return list(self._opinions.values())

    def list_events(self) -> List[Event]:
        return sorted(self._events.values(), key=lambda ev: ev.timestamp, reverse=True)

    def list_investigations(self) -> List[InvestigationMeta]:
        return sorted(
            self._investigations.values(), key=lambda i: i.investigated_at, reverse=True
        )

    def list_revisions(self, persona_id: str) -> List[RevisionSnapshot]:
        p = self.get_persona(persona_id)
        if not p:
            return []
        return list(self._revisions.get(p.id, []))


def get_read_store() -> ReadStore:
    """Return LocalJsonStore when DWPT_LOCAL_DATA_DIR is set (dev/test), else FirestoreStore."""
    local_dir = os.getenv("DWPT_LOCAL_DATA_DIR")
    if local_dir:
        return LocalJsonStore(local_dir)
    return FirestoreStore()
