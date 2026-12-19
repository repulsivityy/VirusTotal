"""Pydantic v2 STIX 2.1-aligned domain models for Dark Web Persona Tracker."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from core.stix_ids import is_valid_stix_id


class WEPLabel(str, Enum):
    """OASIS STIX 2.1 Appendix A Words of Estimative Probability (WEP)."""

    CERTAIN = "Certain"
    HIGHLY_LIKELY = "Highly_Likely"
    LIKELY = "Likely"
    EVEN_CHANCE = "Even_Chance"
    UNLIKELY = "Unlikely"
    HIGHLY_UNLIKELY = "Highly_Unlikely"
    IMPOSSIBLE = "Impossible"
    UNDETERMINED = "Undetermined"


WEP_CONFIDENCE_RANGES: Dict[WEPLabel, Optional[tuple[int, int]]] = {
    WEPLabel.CERTAIN: (100, 100),
    WEPLabel.HIGHLY_LIKELY: (80, 99),
    WEPLabel.LIKELY: (60, 79),
    WEPLabel.EVEN_CHANCE: (40, 59),
    WEPLabel.UNLIKELY: (20, 39),
    WEPLabel.HIGHLY_UNLIKELY: (1, 19),
    WEPLabel.IMPOSSIBLE: (0, 0),
    WEPLabel.UNDETERMINED: None,
}

WEP_CANONICAL_CONFIDENCE: Dict[WEPLabel, Optional[int]] = {
    WEPLabel.CERTAIN: 100,
    WEPLabel.HIGHLY_LIKELY: 90,
    WEPLabel.LIKELY: 70,
    WEPLabel.EVEN_CHANCE: 50,
    WEPLabel.UNLIKELY: 30,
    WEPLabel.HIGHLY_UNLIKELY: 10,
    WEPLabel.IMPOSSIBLE: 0,
    WEPLabel.UNDETERMINED: None,
}


def confidence_to_wep(confidence: Optional[int]) -> WEPLabel:
    """Convert a STIX 2.1 0-100 confidence integer into an OASIS WEP label."""
    if confidence is None:
        return WEPLabel.UNDETERMINED
    if confidence == 100:
        return WEPLabel.CERTAIN
    if confidence >= 80:
        return WEPLabel.HIGHLY_LIKELY
    if confidence >= 60:
        return WEPLabel.LIKELY
    if confidence >= 40:
        return WEPLabel.EVEN_CHANCE
    if confidence >= 20:
        return WEPLabel.UNLIKELY
    if confidence >= 1:
        return WEPLabel.HIGHLY_UNLIKELY
    return WEPLabel.IMPOSSIBLE


def _check_wep_confidence_pair(
    confidence: Optional[int], wep_label: WEPLabel, field_prefix: str = ""
) -> None:
    expected_range = WEP_CONFIDENCE_RANGES[wep_label]
    if expected_range is None:
        if confidence is not None:
            raise ValueError(
                f"{field_prefix}confidence must be null when wep_label is Undetermined (got {confidence})"
            )
        return
    if confidence is None:
        raise ValueError(
            f"{field_prefix}confidence is required when wep_label is {wep_label.value}"
        )
    lo, hi = expected_range
    if not (lo <= confidence <= hi):
        raise ValueError(
            f"{field_prefix}confidence={confidence} does not match OASIS STIX WEP band "
            f"{wep_label.value} ({lo}-{hi})"
        )


def _validate_rfc3339(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"Invalid RFC3339 timestamp: {value}") from exc
    return value


class PersonaStatus(str, Enum):
    ACTIVE = "active"
    DORMANT = "dormant"
    DISPUTED = "disputed"
    RETIRED = "retired"


class EcosystemType(str, Enum):
    GROUP = "group"
    COLLECTIVE = "collective"
    CLUSTER = "cluster"
    MARKETPLACE_RING = "marketplace_ring"


class IdentifierType(str, Enum):
    TOX_ID = "tox_id"
    SESSION_ID = "session_id"
    TELEGRAM_HANDLE = "telegram_handle"
    TELEGRAM_CHANNEL_ID = "telegram_channel_id"
    JABBER_XMPP = "jabber_xmpp"
    EMAIL = "email"
    PGP_FINGERPRINT = "pgp_fingerprint"
    BTC_WALLET = "btc_wallet"
    XMR_WALLET = "xmr_wallet"
    ETH_WALLET = "eth_wallet"
    DOMAIN_DEFANGED = "domain_defanged"
    ONION_DOMAIN = "onion_domain"
    FORUM_ACCOUNT = "forum_account"
    AVATAR_SHA256 = "avatar_sha256"


class IdentifierStixType(str, Enum):
    USER_ACCOUNT = "user-account"
    EMAIL_ADDR = "email-addr"
    DOMAIN_NAME = "domain-name"
    FILE = "file"


class PlatformType(str, Enum):
    DARKWEB_FORUM = "darkweb_forum"
    ENCRYPTED_MESSENGER = "encrypted_messenger"
    PASTE_SITE = "paste_site"
    SHOP_MARKETPLACE = "shop_marketplace"
    OPEN_WEB_NEWS = "open_web_news"
    CODE_HOSTING = "code_hosting"


class ClaimType(str, Enum):
    DATA_BREACH_SALE = "data_breach_sale"
    DATA_EXTORTION_RANSOM = "data_extortion_ransom"
    FREE_LEAK_DUMP = "free_leak_dump"
    INITIAL_ACCESS_SALE = "initial_access_sale"
    VIP_AGGREGATOR_SUBSCRIPTION = "vip_aggregator_subscription"
    DDOS_DISRUPTION = "ddos_disruption"
    DEFACEMENT_HACKTIVISM = "defacement_hacktivism"
    COLLABORATION_OR_AFFILIATION_CLAIM = "collaboration_or_affiliation_claim"
    BREACH_PURCHASE_SOLICITATION = "breach_purchase_solicitation"
    SCAM_OR_FAKE_CALLOUT = "scam_or_fake_callout"


class CredibilityVerdict(str, Enum):
    VERIFIED = "Verified"
    PLAUSIBLE = "Plausible"
    DISPUTED_OR_RECYCLED = "Disputed_or_Recycled"
    UNLIKELY_HYPERBOLIC = "Unlikely_Hyperbolic"
    DEBUNKED_HOAX = "Debunked_Hoax"
    JUDGMENT_WITHHELD = "Judgment_Withheld"


class ClaimLifecycleStatus(str, Enum):
    ANNOUNCED = "announced"
    NEGOTIATING = "negotiating"
    PRICE_DROPPED = "price_dropped"
    LEAKED_FREE = "leaked_free"
    VICTIM_CONFIRMED = "victim_confirmed"
    DEBUNKED = "debunked"
    DORMANT = "dormant"


class ProofArtifactType(str, Enum):
    VICTIM_PUBLIC_DISCLOSURE = "victim_public_disclosure"
    GTIG_CORROBORATION = "gtig_corroboration"
    SAMPLE_SCHEMA_POSTED_REDACTED = "sample_schema_posted_redacted"
    SCREENSHOTS_POSTED = "screenshots_posted"
    ARCHIVE_FILE_POSTED = "archive_file_posted"
    NONE = "none"


class RelationshipType(str, Enum):
    USES = "uses"
    OPERATES = "operates"
    ATTRIBUTED_TO = "attributed-to"
    TARGETS = "targets"
    PART_OF = "part-of"
    CLAIMS_AFFILIATION_WITH = "claims-affiliation-with"
    COLLABORATES_WITH = "collaborates-with"
    DUPLICATE_OF = "duplicate-of"
    IMPERSONATES = "impersonates"
    DERIVED_FROM = "derived-from"
    DISPUTES = "disputes"


class SourceChannelType(str, Enum):
    DARKWEB_FORUM = "darkweb_forum"
    TELEGRAM = "telegram"
    PASTE = "paste"
    SHOP_LISTING = "shop_listing"
    GTI_REPORT = "gti_report"
    OPEN_WEB = "open_web"


class EventType(str, Enum):
    CLAIM_ANNOUNCEMENT = "claim_announcement"
    CLAIM_UPDATE = "claim_update"
    CLAIM_CROSSPOST = "claim_crosspost"
    CLAIM_DISPUTE = "claim_dispute"
    IDENTIFIER_DISCLOSURE = "identifier_disclosure"
    AFFILIATION_CLAIM = "affiliation_claim"
    TECHNICAL_TRADECRAFT = "technical_tradecraft"
    MEDIA_REPORTING = "media_reporting"
    ALIAS_PIVOT = "alias_pivot"


class OpinionValue(str, Enum):
    STRONGLY_DISAGREE = "strongly-disagree"
    DISAGREE = "disagree"
    NEUTRAL = "neutral"
    AGREE = "agree"
    STRONGLY_AGREE = "strongly-agree"


class ExternalReference(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_name: str = Field(..., min_length=1, max_length=200)
    description: Optional[str] = Field(default=None, max_length=500)
    url: Optional[str] = Field(default=None, max_length=2048)
    external_id: Optional[str] = Field(default=None, max_length=256)


class Persona(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    slug: str = Field(..., pattern=r"^[a-z0-9][a-z0-9-]{1,63}$")
    display_name: str = Field(..., min_length=1, max_length=120)
    known_aliases: List[str] = Field(default_factory=list)
    status: PersonaStatus = PersonaStatus.ACTIVE
    summary: str = Field(..., min_length=10, max_length=4000)
    motivations: List[str] = Field(default_factory=list)
    primary_languages: List[str] = Field(default_factory=list)
    targeted_sectors: List[str] = Field(default_factory=list)
    targeted_regions: List[str] = Field(default_factory=list)
    ttps: List[str] = Field(default_factory=list)
    confidence: Optional[int] = Field(default=None, ge=0, le=100)
    overall_credibility_wep: WEPLabel = WEPLabel.UNDETERMINED
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    ecosystem_ids: List[str] = Field(default_factory=list)
    gti_references: List[ExternalReference] = Field(default_factory=list)
    open_web_references: List[ExternalReference] = Field(default_factory=list)
    current_revision_id: Optional[str] = None
    updated_at: Optional[str] = None

    @field_validator("id")
    @classmethod
    def validate_id(cls, v: str) -> str:
        if not is_valid_stix_id(v, "threat-actor"):
            raise ValueError(f"Persona id must be a valid STIX threat-actor UUID: {v}")
        return v

    @field_validator("first_seen", "last_seen", "updated_at")
    @classmethod
    def validate_timestamps(cls, v: Optional[str]) -> Optional[str]:
        return _validate_rfc3339(v)

    @model_validator(mode="after")
    def validate_wep(self) -> "Persona":
        _check_wep_confidence_pair(self.confidence, self.overall_credibility_wep, "persona.")
        return self


class Ecosystem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    slug: str = Field(..., pattern=r"^[a-z0-9][a-z0-9-]{1,63}$")
    name: str = Field(..., min_length=1, max_length=160)
    ecosystem_type: EcosystemType = EcosystemType.CLUSTER
    summary: str = Field(..., min_length=10, max_length=3000)
    gti_collection_id: Optional[str] = None
    member_persona_ids: List[str] = Field(default_factory=list)
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None

    @field_validator("id")
    @classmethod
    def validate_id(cls, v: str) -> str:
        if not is_valid_stix_id(v, "intrusion-set"):
            raise ValueError(f"Ecosystem id must be a valid STIX intrusion-set UUID: {v}")
        return v

    @field_validator("first_seen", "last_seen")
    @classmethod
    def validate_timestamps(cls, v: Optional[str]) -> Optional[str]:
        return _validate_rfc3339(v)


class Platform(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    slug: str = Field(..., pattern=r"^[a-z0-9][a-z0-9-]{1,63}$")
    name: str = Field(..., min_length=1, max_length=160)
    platform_type: PlatformType
    domain_defanged: Optional[str] = None

    @field_validator("id")
    @classmethod
    def validate_id(cls, v: str) -> str:
        if not is_valid_stix_id(v, "infrastructure"):
            raise ValueError(f"Platform id must be a valid STIX infrastructure UUID: {v}")
        return v


class Identifier(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    identifier_type: IdentifierType
    stix_type: IdentifierStixType
    stix_account_type: Optional[str] = None
    value_display: str = Field(..., min_length=1, max_length=512)
    value_normalized: str = Field(..., min_length=1, max_length=512)
    platform: Optional[str] = None
    linked_persona_ids: List[str] = Field(default_factory=list)
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    notes: Optional[str] = Field(default=None, max_length=1500)

    @field_validator("first_seen", "last_seen")
    @classmethod
    def validate_timestamps(cls, v: Optional[str]) -> Optional[str]:
        return _validate_rfc3339(v)

    @model_validator(mode="after")
    def validate_stix_id_prefix(self) -> "Identifier":
        if not is_valid_stix_id(self.id, self.stix_type.value):
            raise ValueError(
                f"Identifier id '{self.id}' does not match stix_type '{self.stix_type.value}'"
            )
        return self


class ClaimedVictim(BaseModel):
    model_config = ConfigDict(extra="forbid")

    org_name: str = Field(..., min_length=1, max_length=200)
    domain_defanged: Optional[str] = None
    sector: Optional[str] = None
    region_iso2: Optional[str] = Field(default=None, pattern=r"^[A-Z]{2}$")


class ClaimedScope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    record_count: Optional[int] = Field(default=None, ge=0)
    data_volume_gb: Optional[float] = Field(default=None, ge=0)
    data_fields_schema: List[str] = Field(default_factory=list)


class PriceHistoryEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    date: str = Field(..., pattern=r"^\d{4}-\d{2}-\d{2}$")
    price_usd: float = Field(..., ge=0)
    note: Optional[str] = Field(default=None, max_length=300)


class Monetization(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asking_price_usd_min: Optional[float] = Field(default=None, ge=0)
    asking_price_usd_max: Optional[float] = Field(default=None, ge=0)
    price_history: List[PriceHistoryEntry] = Field(default_factory=list)
    escrow_mentioned: bool = False


class ExternalCorroboration(BaseModel):
    model_config = ConfigDict(extra="forbid")

    victim_acknowledged: bool = False
    gtig_report_id: Optional[str] = None
    corroborating_refs: List[ExternalReference] = Field(default_factory=list)


class Claim(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    claim_slug: str = Field(..., pattern=r"^claim--[a-z0-9][a-z0-9-]{2,100}$")
    title: str = Field(..., min_length=3, max_length=240)
    claim_type: ClaimType
    credibility_verdict: CredibilityVerdict
    attribution_confidence: Optional[int] = Field(default=None, ge=0, le=100)
    attribution_wep: WEPLabel
    lifecycle_status: ClaimLifecycleStatus
    summary: str = Field(..., min_length=10, max_length=3000)
    claimed_victim: Optional[ClaimedVictim] = None
    claimed_scope: ClaimedScope = Field(default_factory=ClaimedScope)
    monetization: Monetization = Field(default_factory=Monetization)
    proof_artifacts_observed: List[ProofArtifactType] = Field(default_factory=list)
    external_corroboration: ExternalCorroboration = Field(
        default_factory=ExternalCorroboration
    )
    linked_persona_ids: List[str] = Field(default_factory=list)
    supporting_event_ids: List[str] = Field(default_factory=list)
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None

    @field_validator("id")
    @classmethod
    def validate_id(cls, v: str) -> str:
        if not is_valid_stix_id(v, "incident"):
            raise ValueError(f"Claim id must be a valid STIX incident UUID: {v}")
        return v

    @field_validator("first_seen", "last_seen")
    @classmethod
    def validate_timestamps(cls, v: Optional[str]) -> Optional[str]:
        return _validate_rfc3339(v)

    @model_validator(mode="after")
    def validate_wep(self) -> "Claim":
        _check_wep_confidence_pair(
            self.attribution_confidence, self.attribution_wep, "claim.attribution_"
        )
        return self


class Edge(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    source_ref: str
    target_ref: str
    relationship_type: RelationshipType
    confidence: Optional[int] = Field(default=None, ge=0, le=100)
    wep_label: WEPLabel
    rationale: str = Field(..., min_length=5, max_length=1500)
    pivot_hop: int = Field(default=0, ge=0, le=5)
    start_time: Optional[str] = None
    stop_time: Optional[str] = None
    external_references: List[ExternalReference] = Field(default_factory=list)

    @field_validator("id")
    @classmethod
    def validate_id(cls, v: str) -> str:
        if not is_valid_stix_id(v, "relationship"):
            raise ValueError(f"Edge id must be a valid STIX relationship UUID: {v}")
        return v

    @field_validator("source_ref", "target_ref")
    @classmethod
    def validate_refs(cls, v: str) -> str:
        if not is_valid_stix_id(v):
            raise ValueError(f"Edge ref must be a valid STIX ID: {v}")
        return v

    @field_validator("start_time", "stop_time")
    @classmethod
    def validate_timestamps(cls, v: Optional[str]) -> Optional[str]:
        return _validate_rfc3339(v)

    @model_validator(mode="after")
    def validate_edge_rules(self) -> "Edge":
        _check_wep_confidence_pair(self.confidence, self.wep_label, "edge.")
        if self.confidence is not None and self.confidence >= 80 and not self.external_references:
            raise ValueError(
                f"High-confidence edge {self.id} (confidence={self.confidence}) requires at least one external_reference"
            )
        return self


class Opinion(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    opinion: OpinionValue
    explanation: str = Field(..., min_length=10, max_length=2000)
    object_refs: List[str] = Field(..., min_length=1)
    external_references: List[ExternalReference] = Field(default_factory=list)

    @field_validator("id")
    @classmethod
    def validate_id(cls, v: str) -> str:
        if not is_valid_stix_id(v, "opinion"):
            raise ValueError(f"Opinion id must be a valid STIX opinion UUID: {v}")
        return v

    @field_validator("object_refs")
    @classmethod
    def validate_object_refs(cls, refs: List[str]) -> List[str]:
        for ref in refs:
            if not is_valid_stix_id(ref):
                raise ValueError(f"Invalid STIX ref in opinion.object_refs: {ref}")
        return refs


class Event(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    timestamp: str
    title: str = Field(..., min_length=3, max_length=240)
    summary: str = Field(..., min_length=10, max_length=2500)
    persona_ids: List[str] = Field(..., min_length=1)
    ecosystem_ids: List[str] = Field(default_factory=list)
    claim_id: Optional[str] = None
    platform_id: str
    source_channel_type: SourceChannelType
    event_type: EventType
    confidence: Optional[int] = Field(default=None, ge=0, le=100)
    wep_label: WEPLabel
    extracted_identifier_ids: List[str] = Field(default_factory=list)
    external_references: List[ExternalReference] = Field(default_factory=list)

    @field_validator("id")
    @classmethod
    def validate_id(cls, v: str) -> str:
        if not (is_valid_stix_id(v, "observed-data") or is_valid_stix_id(v, "note")):
            raise ValueError(f"Event id must be a valid STIX observed-data or note UUID: {v}")
        return v

    @field_validator("timestamp")
    @classmethod
    def validate_ts(cls, v: str) -> str:
        res = _validate_rfc3339(v)
        assert res is not None
        return res

    @model_validator(mode="after")
    def validate_wep(self) -> "Event":
        _check_wep_confidence_pair(self.confidence, self.wep_label, "event.")
        return self


class PivotAttempt(BaseModel):
    model_config = ConfigDict(extra="forbid")

    identifier_type: str
    value: str
    outcome: str


class InvestigationMeta(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    harness: str = Field(..., min_length=1, max_length=64)
    model: str = Field(..., min_length=1, max_length=120)
    skills_used: List[str] = Field(default_factory=list)
    pivots_attempted: List[PivotAttempt] = Field(default_factory=list)
    investigated_at: str

    @field_validator("id")
    @classmethod
    def validate_id(cls, v: str) -> str:
        if not is_valid_stix_id(v, "report"):
            raise ValueError(f"InvestigationMeta id must be a valid STIX report UUID: {v}")
        return v

    @field_validator("investigated_at")
    @classmethod
    def validate_ts(cls, v: str) -> str:
        res = _validate_rfc3339(v)
        assert res is not None
        return res


class InvestigationBundle(BaseModel):
    """Canonical schema v2.0 bundle emitted by portable skills and validated pre-ingest."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(default="2.0", pattern=r"^2\.\d+$")
    stix_spec_version: str = Field(default="2.1", pattern=r"^2\.1$")
    persona: Persona
    ecosystems: List[Ecosystem] = Field(default_factory=list)
    platforms: List[Platform] = Field(default_factory=list)
    identifiers: List[Identifier] = Field(default_factory=list)
    claims: List[Claim] = Field(default_factory=list)
    edges: List[Edge] = Field(default_factory=list)
    opinions: List[Opinion] = Field(default_factory=list)
    events: List[Event] = Field(default_factory=list)
    investigation_meta: InvestigationMeta

    @model_validator(mode="after")
    def validate_referential_integrity(self) -> "InvestigationBundle":
        node_ids: Set[str] = {self.persona.id}
        eco_ids: Set[str] = {e.id for e in self.ecosystems}
        plat_ids: Set[str] = {p.id for p in self.platforms}
        ident_ids: Set[str] = {i.id for i in self.identifiers}
        claim_ids: Set[str] = {c.id for c in self.claims}
        event_ids: Set[str] = {ev.id for ev in self.events}
        node_ids |= eco_ids | plat_ids | ident_ids | claim_ids

        for eco_id in self.persona.ecosystem_ids:
            if eco_id not in eco_ids:
                raise ValueError(f"Persona references missing ecosystem_id: {eco_id}")

        for edge in self.edges:
            if edge.source_ref not in node_ids:
                raise ValueError(f"Edge {edge.id} has unknown source_ref: {edge.source_ref}")
            if edge.target_ref not in node_ids:
                raise ValueError(f"Edge {edge.id} has unknown target_ref: {edge.target_ref}")

        for op in self.opinions:
            for ref in op.object_refs:
                if ref not in node_ids:
                    raise ValueError(f"Opinion {op.id} has unknown object_ref: {ref}")

        for claim in self.claims:
            for ev_id in claim.supporting_event_ids:
                if ev_id not in event_ids:
                    raise ValueError(
                        f"Claim {claim.claim_slug} references missing event_id: {ev_id}"
                    )

        for ev in self.events:
            if ev.platform_id not in plat_ids:
                raise ValueError(f"Event {ev.id} references missing platform_id: {ev.platform_id}")
            if ev.claim_id and ev.claim_id not in claim_ids:
                raise ValueError(f"Event {ev.id} references missing claim_id: {ev.claim_id}")
            for eco_id in ev.ecosystem_ids:
                if eco_id not in eco_ids:
                    raise ValueError(f"Event {ev.id} references missing ecosystem_id: {eco_id}")
            for iid in ev.extracted_identifier_ids:
                if iid not in ident_ids:
                    raise ValueError(
                        f"Event {ev.id} references missing extracted_identifier_id: {iid}"
                    )
        return self


class RevisionSnapshot(BaseModel):
    """Immutable snapshot + structured diff written to Firestore on every publish."""

    model_config = ConfigDict(extra="forbid")

    id: str
    persona_id: str
    persona_slug: str
    sequence: int = Field(..., ge=1)
    created_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    investigation_id: Optional[str] = None
    harness: Optional[str] = None
    is_rollback: bool = False
    rollback_from_revision_id: Optional[str] = None
    diff: Dict[str, Any] = Field(default_factory=dict)
    snapshot: Dict[str, Any] = Field(default_factory=dict)
