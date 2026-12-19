export interface ExternalReference {
  source_name: string;
  description?: string | null;
  url?: string | null;
  external_id?: string | null;
}

export interface PersonaRef {
  id: string;
  slug: string;
  display_name: string;
}

export interface TopIdentifier {
  id: string;
  identifier_type: string;
  value_display: string;
}

export interface WatchlistItem {
  id: string;
  slug: string;
  display_name: string;
  known_aliases: string[];
  status: string;
  summary: string;
  confidence: number | null;
  overall_credibility_wep: string;
  targeted_sectors: string[];
  targeted_regions: string[];
  first_seen: string | null;
  last_seen: string | null;
  ecosystem_ids: string[];
  updated_at: string | null;
  metrics: {
    aliases_count: number;
    identifiers_count: number;
    claims_count: number;
    verified_claims_count: number;
    hyperbolic_claims_count: number;
    events_count: number;
  };
  top_identifiers: TopIdentifier[];
}

export interface Ecosystem {
  id: string;
  slug: string;
  name: string;
  ecosystem_type: string;
  summary: string;
  gti_collection_id?: string | null;
  member_persona_ids: string[];
  first_seen?: string | null;
  last_seen?: string | null;
}

export interface OverviewResponse {
  kpis: {
    personas_count: number;
    ecosystems_count: number;
    identifiers_count: number;
    claims_count: number;
    claims_by_verdict: Record<string, number>;
    events_count: number;
    false_positives_quarantined: number;
    latest_investigation_at: string | null;
  };
  watchlist: WatchlistItem[];
  ecosystems: Ecosystem[];
}

export interface Identifier {
  id: string;
  identifier_type: string;
  stix_type: string;
  stix_account_type?: string | null;
  value_display: string;
  value_normalized: string;
  platform?: string | null;
  linked_persona_ids: string[];
  first_seen?: string | null;
  last_seen?: string | null;
  notes?: string | null;
}

export interface Claim {
  id: string;
  claim_slug: string;
  title: string;
  claim_type: string;
  credibility_verdict: string;
  attribution_confidence: number | null;
  attribution_wep: string;
  lifecycle_status: string;
  summary: string;
  claimed_victim?: {
    org_name: string;
    domain_defanged?: string | null;
    sector?: string | null;
    region_iso2?: string | null;
  } | null;
  claimed_scope: {
    record_count?: number | null;
    data_volume_gb?: number | null;
    data_fields_schema: string[];
  };
  monetization: {
    asking_price_usd_min?: number | null;
    asking_price_usd_max?: number | null;
    price_history: { date: string; price_usd: number; note?: string | null }[];
    escrow_mentioned: boolean;
  };
  proof_artifacts_observed: string[];
  external_corroboration: {
    victim_acknowledged: boolean;
    gtig_report_id?: string | null;
    corroborating_refs: ExternalReference[];
  };
  linked_persona_ids: string[];
  linked_personas?: PersonaRef[];
  supporting_event_ids: string[];
  first_seen?: string | null;
  last_seen?: string | null;
}

export interface StixEdge {
  id: string;
  source_ref: string;
  target_ref: string;
  relationship_type: string;
  confidence: number | null;
  wep_label: string;
  rationale: string;
  pivot_hop: number;
  start_time?: string | null;
  stop_time?: string | null;
  external_references: ExternalReference[];
}

export interface StixOpinion {
  id: string;
  opinion: string;
  explanation: string;
  object_refs: string[];
  external_references: ExternalReference[];
}

export interface TimelineEvent {
  id: string;
  timestamp: string;
  title: string;
  summary: string;
  persona_ids: string[];
  personas?: PersonaRef[];
  ecosystem_ids: string[];
  claim_id?: string | null;
  claim_summary?: {
    id: string;
    claim_slug: string;
    title: string;
    claim_type: string;
    credibility_verdict: string;
    lifecycle_status: string;
  } | null;
  platform_id: string;
  platform_name?: string;
  source_channel_type: string;
  event_type: string;
  confidence: number | null;
  wep_label: string;
  extracted_identifier_ids: string[];
  extracted_identifiers?: TopIdentifier[];
  external_references: ExternalReference[];
}

export interface RevisionSnapshot {
  id: string;
  persona_id: string;
  persona_slug: string;
  sequence: number;
  created_at: string;
  investigation_id?: string | null;
  harness?: string | null;
  is_rollback: boolean;
  rollback_from_revision_id?: string | null;
  diff: {
    change_type?: string;
    added_aliases?: string[];
    added_identifiers?: string[];
    added_claims?: string[];
    updated_claims?: { claim_slug: string; changes: Record<string, { from: unknown; to: unknown }> }[];
    added_edges?: string[];
    added_events?: string[];
    added_opinions?: string[];
    modified_persona_fields?: string[];
  };
}

export interface PersonaDossierResponse {
  persona: {
    id: string;
    slug: string;
    display_name: string;
    known_aliases: string[];
    status: string;
    summary: string;
    motivations: string[];
    primary_languages: string[];
    targeted_sectors: string[];
    targeted_regions: string[];
    ttps: string[];
    confidence: number | null;
    overall_credibility_wep: string;
    first_seen?: string | null;
    last_seen?: string | null;
    ecosystem_ids: string[];
    gti_references: ExternalReference[];
    open_web_references: ExternalReference[];
    current_revision_id?: string | null;
    updated_at?: string | null;
  };
  ecosystems: Ecosystem[];
  identifiers: Identifier[];
  disambiguated_identifiers: Identifier[];
  claims: Claim[];
  edges: StixEdge[];
  opinions: StixOpinion[];
  events: TimelineEvent[];
  platforms: Record<string, { id: string; slug: string; name: string; platform_type: string }>;
  revisions: RevisionSnapshot[];
}

export interface GraphResponse {
  nodes: { data: Record<string, unknown> }[];
  edges: { data: Record<string, unknown> }[];
  stats: {
    node_count: number;
    edge_count: number;
    persona_count?: number;
    min_confidence: number;
    include_claims: boolean;
    include_opinions: boolean;
  };
}

export interface TimelineResponse {
  total: number;
  sparkline: { month: string; count: number }[];
  events: TimelineEvent[];
}

export interface ClaimDetailResponse {
  claim: Claim;
  supporting_events: TimelineEvent[];
  linked_personas: PersonaRef[];
  platforms: Record<string, { id: string; slug: string; name: string; platform_type: string }>;
}
