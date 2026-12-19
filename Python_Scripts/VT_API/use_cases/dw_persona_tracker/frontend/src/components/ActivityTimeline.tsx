import { useEffect, useState } from "react";
import { Search, X } from "lucide-react";
import { getClaimDetail, getTimeline } from "../api/client";
import type { ClaimDetailResponse, TimelineResponse, WatchlistItem } from "../types/dwpt";
import {
  ConfidenceIndicator,
  CredibilityIndicator,
  ReferenceLinks,
  formatClaimType,
  formatIdentifierType,
  formatLifecycle,
  formatLocaleDateTime,
  formatNumber,
  formatUsdRange,
} from "./Badges";

interface Props {
  watchlist: WatchlistItem[];
  selectedPersonaIds: string[];
  onChangeSelectedPersonaIds: (ids: string[]) => void;
  onJumpToIdentifier: (personaId: string, identifierId: string) => void;
}

export function ActivityTimeline({
  watchlist,
  selectedPersonaIds,
  onChangeSelectedPersonaIds,
  onJumpToIdentifier,
}: Props) {
  const [sourceType, setSourceType] = useState("");
  const [claimType, setClaimType] = useState("");
  const [credibility, setCredibility] = useState("");
  const [minConfidence, setMinConfidence] = useState(0);
  const [since, setSince] = useState("");
  const [until, setUntil] = useState("");
  const [q, setQ] = useState("");

  const [data, setData] = useState<TimelineResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [claimDrawer, setClaimDrawer] = useState<ClaimDetailResponse | null>(null);

  const selectedKey = selectedPersonaIds.join(",");

  useEffect(() => {
    if (selectedPersonaIds.length === 0) {
      setData({ total: 0, sparkline: [], events: [] });
      setLoading(false);
      return;
    }
    let active = true;
    setLoading(true);
    getTimeline({
      persona_ids:
        selectedPersonaIds.length < watchlist.length ? selectedKey : undefined,
      source_type: sourceType || undefined,
      claim_type: claimType || undefined,
      credibility_verdict: credibility || undefined,
      min_confidence: minConfidence,
      since: since ? `${since}T00:00:00Z` : undefined,
      until: until ? `${until}T23:59:59Z` : undefined,
      q: q || undefined,
    })
      .then((res) => {
        if (active) setData(res);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [selectedKey, selectedPersonaIds.length, watchlist.length, sourceType, claimType, credibility, minConfidence, since, until, q]);

  const openClaimDrawer = (claimId: string) => {
    getClaimDetail(claimId).then(setClaimDrawer).catch(() => {});
  };

  const resetFilters = () => {
    onChangeSelectedPersonaIds(watchlist.map((w) => w.id));
    setSourceType("");
    setClaimType("");
    setCredibility("");
    setMinConfidence(0);
    setSince("");
    setUntil("");
    setQ("");
  };

  const togglePersona = (id: string) => {
    if (selectedPersonaIds.includes(id)) {
      onChangeSelectedPersonaIds(selectedPersonaIds.filter((pid) => pid !== id));
    } else {
      onChangeSelectedPersonaIds([...selectedPersonaIds, id]);
    }
  };

  const maxBucket = Math.max(1, ...(data?.sparkline.map((b) => b.count) ?? [1]));

  return (
    <section aria-labelledby="timeline-heading" className="space-y-6">
      <div className="flex flex-col gap-2 border-b border-[rgba(196,212,232,0.12)] pb-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1
            id="timeline-heading"
            className="text-[24px] font-semibold tracking-[-0.025em] text-[#e7edf5]"
          >
            Activity timeline
          </h1>
          <p className="mt-1 text-[13.5px] text-[#98a6b8]">
            Chronological dark-web and open-web sightings. Select any claim to inspect its full lifecycle and price history.
          </p>
        </div>
        <span className="text-xs text-[#98a6b8] tabular-nums">
          {data ? `${data.total} sightings` : "Loading…"}
        </span>
      </div>

      {/* Filter Bar */}
      <div className="space-y-3 border-b border-[rgba(196,212,232,0.09)] pb-5 text-xs">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
          <span className="text-[#8b9ab0]">Personas</span>
          {watchlist.map((w) => {
            const checked = selectedPersonaIds.includes(w.id);
            return (
              <label
                key={w.id}
                className="inline-flex items-center gap-1.5 text-[#e7edf5] cursor-pointer select-none"
                translate="no"
              >
                <input
                  type="checkbox"
                  checked={checked}
                  onChange={() => togglePersona(w.id)}
                  className="h-3.5 w-3.5 rounded accent-[#5b93f5] cursor-pointer"
                />
                <span>{w.display_name}</span>
              </label>
            );
          })}
          {selectedPersonaIds.length < watchlist.length && (
            <button
              type="button"
              onClick={() => onChangeSelectedPersonaIds(watchlist.map((w) => w.id))}
              className="text-[#7aa8f8] hover:underline underline-offset-4 cursor-pointer"
            >
              All
            </button>
          )}
        </div>

        <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
          <select
            aria-label="Filter by source channel"
            value={sourceType}
            onChange={(e) => setSourceType(e.target.value)}
            className="rounded-md border border-[rgba(196,212,232,0.12)] bg-[#131820] px-2.5 py-1.5 text-[#e7edf5] focus:border-[#5b93f5] focus:outline-none"
          >
            <option value="">All source channels</option>
            <option value="darkweb_forum">Dark-web forum</option>
            <option value="telegram">Telegram</option>
            <option value="open_web">Open web</option>
            <option value="gti_report">GTI report</option>
            <option value="paste">Paste site</option>
            <option value="shop_listing">Shop listing</option>
          </select>

          <select
            aria-label="Filter by claim type"
            value={claimType}
            onChange={(e) => setClaimType(e.target.value)}
            className="rounded-md border border-[rgba(196,212,232,0.12)] bg-[#131820] px-2.5 py-1.5 text-[#e7edf5] focus:border-[#5b93f5] focus:outline-none"
          >
            <option value="">All claim types</option>
            <option value="data_breach_sale">Data breach sale</option>
            <option value="data_extortion_ransom">Data extortion</option>
            <option value="free_leak_dump">Free leak dump</option>
            <option value="vip_aggregator_subscription">VIP subscription</option>
            <option value="collaboration_or_affiliation_claim">Affiliation claim</option>
            <option value="breach_purchase_solicitation">Breach solicitation</option>
            <option value="scam_or_fake_callout">Scam / fake callout</option>
          </select>

          <select
            aria-label="Filter by claim credibility"
            value={credibility}
            onChange={(e) => setCredibility(e.target.value)}
            className="rounded-md border border-[rgba(196,212,232,0.12)] bg-[#131820] px-2.5 py-1.5 text-[#e7edf5] focus:border-[#5b93f5] focus:outline-none"
          >
            <option value="">All credibility verdicts</option>
            <option value="Verified">Verified</option>
            <option value="Plausible">Plausible</option>
            <option value="Disputed_or_Recycled">Disputed or recycled</option>
            <option value="Unlikely_Hyperbolic">Unlikely (hyperbolic)</option>
            <option value="Debunked_Hoax">Debunked hoax</option>
            <option value="Judgment_Withheld">Judgment withheld</option>
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="relative flex-1 min-w-[220px]">
            <label htmlFor="timeline-search" className="sr-only">
              Search sightings
            </label>
            <Search
              className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#6c7a8d]"
              aria-hidden="true"
            />
            <input
              id="timeline-search"
              type="search"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="Search title, summary, or claim…"
              className="w-full rounded-md border border-[rgba(196,212,232,0.12)] bg-[#131820] py-1.5 pl-8 pr-3 text-[#e7edf5] placeholder:text-[#6c7a8d] focus:border-[#5b93f5] focus:outline-none"
            />
          </div>

          <input
            type="date"
            aria-label="From date"
            value={since}
            onChange={(e) => setSince(e.target.value)}
            className="rounded-md border border-[rgba(196,212,232,0.12)] bg-[#131820] px-2.5 py-1.5 text-[#e7edf5]"
          />
          <span className="text-[#6c7a8d]">to</span>
          <input
            type="date"
            aria-label="To date"
            value={until}
            onChange={(e) => setUntil(e.target.value)}
            className="rounded-md border border-[rgba(196,212,232,0.12)] bg-[#131820] px-2.5 py-1.5 text-[#e7edf5]"
          />

          <label className="inline-flex items-center gap-2 text-[#98a6b8]">
            <span>Confidence ≥</span>
            <input
              type="range"
              min={0}
              max={100}
              step={10}
              value={minConfidence}
              onChange={(e) => setMinConfidence(Number(e.target.value))}
              className="w-20 accent-[#5b93f5]"
            />
            <span className="font-mono text-[#e7edf5] w-6 tabular-nums">{minConfidence}</span>
          </label>

          <button
            type="button"
            onClick={resetFilters}
            className="text-[#7aa8f8] hover:underline underline-offset-4 cursor-pointer"
          >
            Reset
          </button>
        </div>
      </div>

      {/* Restrained Monthly Distribution Chart */}
      {data && data.sparkline.length > 0 && (
        <div className="space-y-2">
          <div className="text-xs text-[#8b9ab0]">Sightings by month (UTC)</div>
          <div className="flex items-end gap-3 h-16 border-b border-[rgba(196,212,232,0.09)] pb-2">
            {data.sparkline.map((b) => (
              <div key={b.month} className="flex flex-col items-center gap-1 min-w-[52px]">
                <span className="font-mono text-[10px] text-[#98a6b8] tabular-nums">{b.count}</span>
                <div
                  className="w-7 rounded-t-[3px] bg-[#5b93f5]/75"
                  style={{ height: `${Math.max(4, Math.round((b.count / maxBucket) * 32))}px` }}
                />
                <span className="font-mono text-[10px] text-[#6c7a8d]">{b.month}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Chronological Timeline Spine + Optional Claim Lifecycle Drawer */}
      <div className="grid grid-cols-1 gap-8 lg:grid-cols-12">
        <div className={claimDrawer ? "lg:col-span-7" : "lg:col-span-12"}>
          {loading && <div className="text-xs text-[#98a6b8]">Updating timeline…</div>}
          {!loading && data && data.events.length === 0 && (
            <div className="py-10 text-sm text-[#98a6b8]">
              No sightings match the active filters.{" "}
              <button
                type="button"
                onClick={resetFilters}
                className="text-[#7aa8f8] hover:underline underline-offset-4 cursor-pointer"
              >
                Reset filters
              </button>
            </div>
          )}

          {data && data.events.length > 0 && (
            <ol className="relative ml-2 border-l border-[rgba(196,212,232,0.14)] pl-6 space-y-7 list-none">
              {data.events.map((ev) => (
                <li key={ev.id} className="relative space-y-2">
                  <span
                    className="absolute -left-[29px] top-1.5 h-2 w-2 rounded-full bg-[#5b93f5]"
                    aria-hidden="true"
                  />

                  <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 text-xs">
                    <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                      <time className="font-mono text-[#e7edf5] tabular-nums">
                        {formatLocaleDateTime(ev.timestamp)}
                      </time>
                      {ev.personas?.map((p) => (
                        <span key={p.id} className="font-medium text-[#7aa8f8]" translate="no">
                          {p.display_name}
                        </span>
                      ))}
                      <span className="font-mono text-[11px] text-[#8b9ab0]" translate="no">
                        {ev.platform_name ?? ev.platform_id}
                      </span>
                    </div>
                    <ConfidenceIndicator confidence={ev.confidence} wep={ev.wep_label} />
                  </div>

                  <h2 className="text-[15px] font-semibold text-[#e7edf5]">{ev.title}</h2>
                  <p className="max-w-[72ch] text-[13.5px] leading-[1.6] text-[#c3cedd]">
                    {ev.summary}
                  </p>

                  {ev.claim_summary && (
                    <div className="pt-0.5">
                      <button
                        type="button"
                        onClick={() => openClaimDrawer(ev.claim_summary!.id)}
                        className="inline-flex flex-wrap items-center gap-x-3 gap-y-1 rounded-md border border-[rgba(196,212,232,0.12)] bg-[#131820] px-2.5 py-1.5 text-left text-xs transition-colors hover:border-[#5b93f5] cursor-pointer"
                      >
                        <span className="font-mono text-[#e7edf5]" translate="no">
                          {ev.claim_summary.claim_slug}
                        </span>
                        <CredibilityIndicator verdict={ev.claim_summary.credibility_verdict} />
                        <span className="text-[#8b9ab0]">
                          {formatLifecycle(ev.claim_summary.lifecycle_status)}
                        </span>
                      </button>
                    </div>
                  )}

                  {ev.extracted_identifiers && ev.extracted_identifiers.length > 0 && (
                    <div className="flex flex-wrap gap-x-3 gap-y-1 pt-0.5 text-xs">
                      {ev.extracted_identifiers.map((ident) => (
                        <button
                          key={ident.id}
                          type="button"
                          onClick={() => onJumpToIdentifier(ev.persona_ids[0], ident.id)}
                          className="inline-flex items-baseline gap-1.5 text-[#98a6b8] hover:text-[#e7edf5] cursor-pointer"
                        >
                          <span className="text-[11px] text-[#6c7a8d]">
                            {formatIdentifierType(ident.identifier_type)}:
                          </span>
                          <span
                            className="font-mono text-[11.5px] text-[#c3cedd] hover:text-[#7aa8f8] underline-offset-4 hover:underline max-w-[220px] truncate"
                            translate="no"
                          >
                            {ident.value_display}
                          </span>
                        </button>
                      ))}
                    </div>
                  )}

                  <ReferenceLinks refs={ev.external_references} />
                </li>
              ))}
            </ol>
          )}
        </div>

        {/* Claim Lifecycle Side Drawer */}
        {claimDrawer && (
          <aside
            aria-label="Claim lifecycle details"
            className="lg:col-span-5 rounded-lg border border-[rgba(196,212,232,0.15)] bg-[#131820] p-5 space-y-4 h-fit lg:sticky lg:top-20"
            style={{ boxShadow: "var(--shadow-drawer)" }}
          >
            <div className="flex items-start justify-between gap-2 border-b border-[rgba(196,212,232,0.1)] pb-3">
              <div className="space-y-1">
                <div className="font-mono text-[11px] text-[#7aa8f8]" translate="no">
                  {claimDrawer.claim.claim_slug}
                </div>
                <h2 className="text-[16px] font-semibold text-[#e7edf5]">
                  {claimDrawer.claim.title}
                </h2>
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 pt-1 text-xs text-[#98a6b8]">
                  <CredibilityIndicator verdict={claimDrawer.claim.credibility_verdict} />
                  <span>{formatClaimType(claimDrawer.claim.claim_type)}</span>
                  <span>{formatLifecycle(claimDrawer.claim.lifecycle_status)}</span>
                </div>
              </div>
              <button
                type="button"
                aria-label="Close claim drawer"
                onClick={() => setClaimDrawer(null)}
                className="rounded p-1 text-[#98a6b8] hover:bg-[#19202b] hover:text-[#e7edf5] cursor-pointer shrink-0"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>

            <p className="text-[13px] leading-relaxed text-[#c3cedd]">
              {claimDrawer.claim.summary}
            </p>

            <dl className="grid grid-cols-2 gap-3 border-y border-[rgba(196,212,232,0.09)] py-3 text-xs tabular-nums">
              <div>
                <dt className="text-[#6c7a8d]">Claimed scale</dt>
                <dd className="mt-0.5 text-[#e7edf5]">
                  {formatNumber(claimDrawer.claim.claimed_scope.record_count)}&nbsp;rows
                  {claimDrawer.claim.claimed_scope.data_volume_gb
                    ? ` / ${claimDrawer.claim.claimed_scope.data_volume_gb}\u00a0GB`
                    : ""}
                </dd>
              </div>
              <div>
                <dt className="text-[#6c7a8d]">Asking price</dt>
                <dd className="mt-0.5 text-[#e7edf5]">
                  {formatUsdRange(
                    claimDrawer.claim.monetization.asking_price_usd_min,
                    claimDrawer.claim.monetization.asking_price_usd_max
                  )}
                </dd>
              </div>
            </dl>

            {claimDrawer.claim.monetization.price_history.length > 0 && (
              <div className="space-y-1.5">
                <h3 className="text-xs font-semibold text-[#e7edf5]">Price history</h3>
                <div className="space-y-1 text-xs tabular-nums">
                  {claimDrawer.claim.monetization.price_history.map((ph, i) => (
                    <div key={i} className="flex flex-wrap gap-x-2.5 text-[#c3cedd]">
                      <span className="font-mono text-[#6c7a8d]">{ph.date}</span>
                      <span className="font-medium text-[#e7edf5]">
                        {formatUsdRange(ph.price_usd, ph.price_usd)}
                      </span>
                      <span className="text-[#8b9ab0]">{ph.note}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div className="space-y-2.5">
              <h3 className="text-xs font-semibold text-[#e7edf5]">
                Grouped sightings ({claimDrawer.supporting_events.length})
              </h3>
              <div className="divide-y divide-[rgba(196,212,232,0.08)]">
                {claimDrawer.supporting_events.map((sev) => (
                  <div key={sev.id} className="py-2.5 first:pt-0 last:pb-0 text-xs space-y-1">
                    <div className="font-mono text-[11px] text-[#6c7a8d]">
                      {formatLocaleDateTime(sev.timestamp)}
                    </div>
                    <div className="font-medium text-[#e7edf5]">{sev.title}</div>
                    <p className="text-[#98a6b8] leading-relaxed">{sev.summary}</p>
                    <ReferenceLinks refs={sev.external_references} />
                  </div>
                ))}
              </div>
            </div>
          </aside>
        )}
      </div>
    </section>
  );
}
