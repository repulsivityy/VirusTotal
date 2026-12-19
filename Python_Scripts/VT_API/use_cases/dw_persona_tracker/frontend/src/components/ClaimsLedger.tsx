import { useMemo, useState } from "react";
import { ChevronDown, ChevronRight } from "lucide-react";
import type { Claim, TimelineEvent } from "../types/dwpt";
import {
  ConfidenceIndicator,
  CredibilityIndicator,
  ReferenceLinks,
  formatClaimType,
  formatLifecycle,
  formatLocaleDateTime,
  formatNumber,
  formatUsdRange,
} from "./Badges";

interface Props {
  claims: Claim[];
  eventsById: Record<string, TimelineEvent>;
  onJumpToGraph?: (claimId: string) => void;
}

export function ClaimsLedger({ claims, eventsById, onJumpToGraph }: Props) {
  const [verdictFilter, setVerdictFilter] = useState<string>("ALL");
  const [typeFilter, setTypeFilter] = useState<string>("ALL");
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});

  const claimTypes = useMemo(
    () => Array.from(new Set(claims.map((c) => c.claim_type))).sort(),
    [claims]
  );

  const filtered = useMemo(
    () =>
      claims.filter((c) => {
        if (verdictFilter !== "ALL" && c.credibility_verdict !== verdictFilter) return false;
        if (typeFilter !== "ALL" && c.claim_type !== typeFilter) return false;
        return true;
      }),
    [claims, verdictFilter, typeFilter]
  );

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-[13px] text-[#98a6b8] tabular-nums">
          {filtered.length} of {claims.length} deduplicated claims
        </p>

        <div className="flex flex-wrap items-center gap-2">
          <label htmlFor="claim-verdict-filter" className="sr-only">
            Filter by credibility verdict
          </label>
          <select
            id="claim-verdict-filter"
            value={verdictFilter}
            onChange={(e) => setVerdictFilter(e.target.value)}
            className="rounded-md border border-[rgba(196,212,232,0.12)] bg-[#131820] px-2.5 py-1.5 text-xs text-[#e7edf5] hover:border-[rgba(196,212,232,0.24)] focus:border-[#5b93f5] focus:outline-none"
          >
            <option value="ALL">All credibility verdicts</option>
            <option value="Verified">Verified</option>
            <option value="Plausible">Plausible</option>
            <option value="Disputed_or_Recycled">Disputed or recycled</option>
            <option value="Unlikely_Hyperbolic">Unlikely (hyperbolic)</option>
            <option value="Debunked_Hoax">Debunked hoax</option>
            <option value="Judgment_Withheld">Judgment withheld</option>
          </select>

          <label htmlFor="claim-type-filter" className="sr-only">
            Filter by claim type
          </label>
          <select
            id="claim-type-filter"
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
            className="rounded-md border border-[rgba(196,212,232,0.12)] bg-[#131820] px-2.5 py-1.5 text-xs text-[#e7edf5] hover:border-[rgba(196,212,232,0.24)] focus:border-[#5b93f5] focus:outline-none"
          >
            <option value="ALL">All claim types</option>
            {claimTypes.map((ct) => (
              <option key={ct} value={ct}>
                {formatClaimType(ct)}
              </option>
            ))}
          </select>
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="border-t border-[rgba(196,212,232,0.09)] py-10 text-sm text-[#98a6b8]">
          No claims match the active filters.{" "}
          <button
            type="button"
            onClick={() => {
              setVerdictFilter("ALL");
              setTypeFilter("ALL");
            }}
            className="text-[#7aa8f8] hover:underline underline-offset-4 cursor-pointer"
          >
            Reset filters
          </button>
        </div>
      ) : (
        <div className="divide-y divide-[rgba(196,212,232,0.09)] border-t border-[rgba(196,212,232,0.12)]">
          {filtered.map((claim) => {
            const isOpen = !!expanded[claim.id];
            const supporting = claim.supporting_event_ids
              .map((id) => eventsById[id])
              .filter(Boolean);

            const scaleParts: string[] = [];
            if (claim.claimed_scope.record_count) {
              scaleParts.push(`${formatNumber(claim.claimed_scope.record_count)}\u00a0rows`);
            }
            if (claim.claimed_scope.data_volume_gb) {
              scaleParts.push(`${claim.claimed_scope.data_volume_gb}\u00a0GB`);
            }

            return (
              <article key={claim.id} className="py-5">
                <div className="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
                  <div className="flex items-start gap-2.5 min-w-0">
                    <button
                      type="button"
                      aria-expanded={isOpen}
                      aria-label={isOpen ? `Collapse ${claim.title}` : `Expand ${claim.title}`}
                      onClick={() =>
                        setExpanded((prev) => ({ ...prev, [claim.id]: !prev[claim.id] }))
                      }
                      className="mt-0.5 rounded p-1 text-[#98a6b8] hover:bg-[#19202b] hover:text-[#e7edf5] transition-colors cursor-pointer shrink-0"
                    >
                      {isOpen ? (
                        <ChevronDown className="h-4 w-4" aria-hidden="true" />
                      ) : (
                        <ChevronRight className="h-4 w-4" aria-hidden="true" />
                      )}
                    </button>

                    <div className="min-w-0 space-y-1.5">
                      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                        <h3 className="text-[15px] font-semibold text-[#e7edf5]">{claim.title}</h3>
                        <span className="font-mono text-[11px] text-[#6c7a8d]" translate="no">
                          {claim.claim_slug}
                        </span>
                      </div>

                      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-[#98a6b8]">
                        <CredibilityIndicator verdict={claim.credibility_verdict} />
                        <span>{formatClaimType(claim.claim_type)}</span>
                        <span>{formatLifecycle(claim.lifecycle_status)}</span>
                        <ConfidenceIndicator
                          confidence={claim.attribution_confidence}
                          wep={claim.attribution_wep}
                        />
                        {claim.external_corroboration.victim_acknowledged && (
                          <span className="text-[#7ee2a8]">Victim confirmed</span>
                        )}
                      </div>

                      <p className="max-w-[74ch] pt-1 text-[13.5px] leading-[1.6] text-[#c3cedd]">
                        {claim.summary}
                      </p>
                    </div>
                  </div>

                  {/* Compact tabular metadata column */}
                  <div className="flex flex-wrap items-center gap-x-5 gap-y-2 pl-8 text-xs tabular-nums lg:flex-col lg:items-end lg:pl-4 shrink-0">
                    <div className="text-right">
                      <span className="text-[#6c7a8d]">Ask </span>
                      <span className="font-medium text-[#e7edf5]">
                        {formatUsdRange(
                          claim.monetization.asking_price_usd_min,
                          claim.monetization.asking_price_usd_max
                        )}
                      </span>
                    </div>
                    {scaleParts.length > 0 && (
                      <div className="text-[#98a6b8]">{scaleParts.join(" / ")}</div>
                    )}
                    <div className="flex items-center gap-3">
                      <span className="text-[#6c7a8d]">
                        {claim.supporting_event_ids.length} sighting
                        {claim.supporting_event_ids.length === 1 ? "" : "s"}
                      </span>
                      {onJumpToGraph && (
                        <button
                          type="button"
                          onClick={() => onJumpToGraph(claim.id)}
                          className="text-[#7aa8f8] hover:text-[#b2cdfc] hover:underline underline-offset-4 cursor-pointer"
                        >
                          Inspect in graph
                        </button>
                      )}
                    </div>
                  </div>
                </div>

                {claim.claimed_scope.data_fields_schema.length > 0 && (
                  <div className="mt-2.5 pl-8 text-xs text-[#6c7a8d]">
                    <span>Claimed fields: </span>
                    <span className="font-mono text-[#98a6b8]" translate="no">
                      {claim.claimed_scope.data_fields_schema.join(", ")}
                    </span>
                  </div>
                )}

                <div className="pl-8">
                  <ReferenceLinks refs={claim.external_corroboration.corroborating_refs} />
                </div>

                {isOpen && (
                  <div className="mt-4 ml-8 rounded-lg border border-[rgba(196,212,232,0.09)] bg-[#131820] p-4 space-y-4">
                    {claim.monetization.price_history.length > 0 && (
                      <div className="space-y-1.5">
                        <h4 className="text-xs font-semibold text-[#e7edf5]">
                          Price and negotiation history
                        </h4>
                        <div className="space-y-1 text-xs tabular-nums">
                          {claim.monetization.price_history.map((ph, i) => (
                            <div key={i} className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
                              <span className="font-mono text-[#6c7a8d]">{ph.date}</span>
                              <span className="font-medium text-[#e7edf5]">
                                {formatUsdRange(ph.price_usd, ph.price_usd)}
                              </span>
                              <span className="text-[#98a6b8]">{ph.note}</span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    <div className="space-y-2">
                      <h4 className="text-xs font-semibold text-[#e7edf5]">
                        Grouped sightings ({supporting.length})
                      </h4>
                      <div className="divide-y divide-[rgba(196,212,232,0.07)]">
                        {supporting.map((ev) => (
                          <div key={ev.id} className="py-2.5 first:pt-0 last:pb-0 text-xs space-y-1">
                            <div className="flex flex-wrap items-baseline justify-between gap-2">
                              <span className="font-medium text-[#e7edf5]">{ev.title}</span>
                              <span className="font-mono text-[11px] text-[#6c7a8d]">
                                {formatLocaleDateTime(ev.timestamp)}
                              </span>
                            </div>
                            <p className="max-w-[72ch] text-[#98a6b8] leading-relaxed">
                              {ev.summary}
                            </p>
                            <ReferenceLinks refs={ev.external_references} />
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>
                )}
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
