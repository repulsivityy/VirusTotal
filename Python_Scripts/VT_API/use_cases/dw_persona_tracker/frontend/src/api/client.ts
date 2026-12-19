import type {
  Claim,
  ClaimDetailResponse,
  GraphResponse,
  OverviewResponse,
  PersonaDossierResponse,
  TimelineResponse,
} from "../types/dwpt";

async function fetchJson<T>(url: string): Promise<T> {
  const res = await fetch(url, { headers: { Accept: "application/json" } });
  if (!res.ok) {
    throw new Error(`API error (${res.status}) for ${url}`);
  }
  return res.json() as Promise<T>;
}

export function getOverview(): Promise<OverviewResponse> {
  return fetchJson<OverviewResponse>("/api/overview");
}

export function getPersonaDossier(idOrSlug: string): Promise<PersonaDossierResponse> {
  return fetchJson<PersonaDossierResponse>(`/api/personas/${encodeURIComponent(idOrSlug)}`);
}

export function getClaimDetail(idOrSlug: string): Promise<ClaimDetailResponse> {
  return fetchJson<ClaimDetailResponse>(`/api/claims/${encodeURIComponent(idOrSlug)}`);
}

export function getClaims(params: Record<string, string | undefined>): Promise<Claim[]> {
  const sp = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => {
    if (v) sp.set(k, v);
  });
  const qs = sp.toString();
  return fetchJson<Claim[]>(`/api/claims${qs ? `?${qs}` : ""}`);
}

export function getGraph(params: {
  persona_id?: string;
  persona_ids?: string[];
  ecosystem_id?: string;
  min_confidence: number;
  include_claims: boolean;
  include_opinions: boolean;
}): Promise<GraphResponse> {
  const sp = new URLSearchParams();
  if (params.persona_ids && params.persona_ids.length > 0) {
    sp.set("persona_ids", params.persona_ids.join(","));
  } else if (params.persona_id) {
    sp.set("persona_id", params.persona_id);
  }
  if (params.ecosystem_id) sp.set("ecosystem_id", params.ecosystem_id);
  sp.set("min_confidence", String(params.min_confidence));
  sp.set("include_claims", String(params.include_claims));
  sp.set("include_opinions", String(params.include_opinions));
  return fetchJson<GraphResponse>(`/api/graph?${sp.toString()}`);
}

export function getTimeline(params: Record<string, string | number | undefined>): Promise<TimelineResponse> {
  const sp = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== "") sp.set(k, String(v));
  });
  return fetchJson<TimelineResponse>(`/api/timeline?${sp.toString()}`);
}

export function stixExportUrl(
  slug: string,
  minConfidence = 70,
  includeOpinions = false
): string {
  return `/api/personas/${encodeURIComponent(slug)}/export.stix.json?min_confidence=${minConfidence}&include_opinions=${includeOpinions}`;
}

export function downloadTextFile(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function dossierToMarkdown(dossier: PersonaDossierResponse): string {
  const { persona, identifiers, claims, opinions, events } = dossier;
  const lines: string[] = [
    `# Threat Actor Dossier: ${persona.display_name}`,
    ``,
    `- **STIX 2.1 ID:** \`${persona.id}\``,
    `- **Status:** ${persona.status}`,
    `- **Aliases:** ${persona.known_aliases.join(", ")}`,
    `- **Overall Confidence / WEP:** ${persona.confidence ?? "N/A"} (${persona.overall_credibility_wep})`,
    `- **First Seen / Last Seen:** ${persona.first_seen ?? "N/A"} → ${persona.last_seen ?? "N/A"}`,
    `- **Targeted Sectors:** ${persona.targeted_sectors.join(", ") || "None"}`,
    `- **Targeted Regions:** ${persona.targeted_regions.join(", ") || "None"}`,
    ``,
    `## Executive Summary`,
    persona.summary,
    ``,
    `## Attributable Identifiers (${identifiers.length})`,
    `| Type | Value | Platform | First Seen | Last Seen |`,
    `| :--- | :--- | :--- | :--- | :--- |`,
    ...identifiers.map(
      (i) =>
        `| ${i.identifier_type} | \`${i.value_display}\` | ${i.platform ?? "-"} | ${i.first_seen?.slice(0, 10) ?? "-"} | ${i.last_seen?.slice(0, 10) ?? "-"} |`
    ),
    ``,
    `## Claims Ledger (${claims.length})`,
    `| Claim Slug | Type | Credibility | Attribution | Lifecycle | Summary |`,
    `| :--- | :--- | :--- | :--- | :--- | :--- |`,
    ...claims.map(
      (c) =>
        `| \`${c.claim_slug}\` | ${c.claim_type} | **${c.credibility_verdict}** | ${c.attribution_confidence ?? "N/A"} (${c.attribution_wep}) | ${c.lifecycle_status} | ${c.summary.replace(/\|/g, "/")} |`
    ),
  ];

  if (opinions.length > 0) {
    lines.push(
      ``,
      `## Quarantined False Positives (STIX Opinions)`,
      ...opinions.map((o) => `- **[${o.opinion}]** ${o.explanation}`)
    );
  }

  lines.push(
    ``,
    `## Chronological Sightings (${events.length})`,
    ...events.map((ev) => `- **${ev.timestamp.slice(0, 10)}** — *${ev.title}*: ${ev.summary}`)
  );

  return lines.join("\n");
}
