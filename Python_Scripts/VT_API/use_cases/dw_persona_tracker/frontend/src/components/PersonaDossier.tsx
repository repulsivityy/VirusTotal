import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Check, Copy, Download } from "lucide-react";
import {
  dossierToMarkdown,
  downloadTextFile,
  getPersonaDossier,
  stixExportUrl,
} from "../api/client";
import type { PersonaDossierResponse, TimelineEvent, WatchlistItem } from "../types/dwpt";
import {
  ConfidenceIndicator,
  ReferenceLinks,
  formatIdentifierType,
  formatLocaleDate,
  formatLocaleDateTime,
} from "./Badges";
import { ClaimsLedger } from "./ClaimsLedger";

interface Props {
  watchlist: WatchlistItem[];
  selectedSlug: string;
  onSelectSlug: (slug: string) => void;
  onBackToOverview: () => void;
  onJumpToGraph: (personaId: string, focusNodeId?: string) => void;
  onJumpToTimeline: (personaId: string) => void;
}

type DossierTab = "overview" | "identifiers" | "claims" | "history";

export function PersonaDossier({
  watchlist,
  selectedSlug,
  onSelectSlug,
  onBackToOverview,
  onJumpToGraph,
  onJumpToTimeline,
}: Props) {
  const [dossier, setDossier] = useState<PersonaDossierResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<DossierTab>("identifiers");
  const [stixMinConf, setStixMinConf] = useState<number>(70);
  const [stixIncOpinions, setStixIncOpinions] = useState<boolean>(false);
  const [exportOpen, setExportOpen] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  useEffect(() => {
    if (!selectedSlug) return;
    let active = true;
    setLoading(true);
    setError(null);
    getPersonaDossier(selectedSlug)
      .then((res) => {
        if (active) setDossier(res);
      })
      .catch((err: unknown) => {
        if (active) setError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [selectedSlug]);

  const eventsById = useMemo(() => {
    const map: Record<string, TimelineEvent> = {};
    if (dossier) {
      for (const ev of dossier.events) map[ev.id] = ev;
    }
    return map;
  }, [dossier]);

  const copyText = (id: string, val: string) => {
    navigator.clipboard.writeText(val);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1600);
  };

  if (loading && !dossier) {
    return (
      <div className="space-y-6 animate-pulse" aria-busy="true">
        <div className="h-4 w-36 rounded bg-[#19202b]" />
        <div className="h-8 w-64 rounded bg-[#19202b]" />
        <div className="h-4 w-full max-w-[70ch] rounded bg-[#131820]" />
      </div>
    );
  }
  if (error) {
    return (
      <div
        role="alert"
        className="rounded-lg border border-[#d96b6b]/40 bg-[#d96b6b]/10 p-4 text-sm text-[#eba0a0]"
      >
        Unable to load dossier ({error}).{" "}
        <button
          type="button"
          onClick={onBackToOverview}
          className="underline underline-offset-4 cursor-pointer"
        >
          Return to personas
        </button>
      </div>
    );
  }
  if (!dossier) return null;

  const {
    persona,
    identifiers,
    disambiguated_identifiers,
    claims,
    opinions,
    ecosystems,
    revisions,
    edges,
  } = dossier;

  const verifiedClaimsCount = claims.filter((c) => c.credibility_verdict === "Verified").length;

  return (
    <div className="space-y-8">
      {/* Breadcrumb */}
      <nav aria-label="Breadcrumb" className="flex items-center gap-2 text-xs text-[#98a6b8]">
        <button
          type="button"
          onClick={onBackToOverview}
          className="hover:text-[#e7edf5] hover:underline underline-offset-4 cursor-pointer"
        >
          Personas
        </button>
        <span aria-hidden="true" className="text-[#6c7a8d]">
          /
        </span>
        <span className="text-[#e7edf5]" translate="no">
          {persona.display_name}
        </span>
      </nav>

      {/* Dossier Header */}
      <header className="space-y-5">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-3">
              <h1
                className="text-[28px] font-semibold leading-tight tracking-[-0.025em] text-[#e7edf5]"
                translate="no"
              >
                {persona.display_name}
              </h1>

              {watchlist.length > 1 && (
                <label className="sr-only" htmlFor="switch-persona">
                  Switch persona
                </label>
              )}
              {watchlist.length > 1 && (
                <select
                  id="switch-persona"
                  value={selectedSlug}
                  onChange={(e) => onSelectSlug(e.target.value)}
                  className="rounded-md border border-[rgba(196,212,232,0.12)] bg-[#131820] px-2.5 py-1 text-xs text-[#98a6b8] hover:border-[rgba(196,212,232,0.24)] hover:text-[#e7edf5] focus:border-[#5b93f5] focus:outline-none"
                >
                  {watchlist.map((w) => (
                    <option key={w.slug} value={w.slug}>
                      {w.display_name}
                    </option>
                  ))}
                </select>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5 text-xs text-[#98a6b8] tabular-nums">
              <ConfidenceIndicator
                confidence={persona.confidence}
                wep={persona.overall_credibility_wep}
              />
              <span>
                Active {formatLocaleDate(persona.first_seen)} to {formatLocaleDate(persona.last_seen)}
              </span>
              <span>
                {verifiedClaimsCount} of {claims.length} claims verified
              </span>
              <span className="font-mono text-[11px] text-[#6c7a8d]" translate="no">
                {persona.id}
              </span>
            </div>
          </div>

          {/* Restrained Action Group */}
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => onJumpToGraph(persona.id)}
              className="rounded-md border border-[rgba(196,212,232,0.14)] bg-[#131820] px-3 py-1.5 text-xs font-medium text-[#e7edf5] transition-colors hover:border-[rgba(196,212,232,0.28)] hover:bg-[#19202b] cursor-pointer"
            >
              View graph
            </button>
            <button
              type="button"
              onClick={() => onJumpToTimeline(persona.id)}
              className="rounded-md border border-[rgba(196,212,232,0.14)] bg-[#131820] px-3 py-1.5 text-xs font-medium text-[#e7edf5] transition-colors hover:border-[rgba(196,212,232,0.28)] hover:bg-[#19202b] cursor-pointer"
            >
              View timeline
            </button>

            <div className="relative">
              <button
                type="button"
                aria-expanded={exportOpen}
                onClick={() => setExportOpen((o) => !o)}
                className="inline-flex items-center gap-1.5 rounded-md bg-[#5b93f5] px-3 py-1.5 text-xs font-medium text-[#0e1217] transition-colors hover:bg-[#7aa8f8] cursor-pointer"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                Export
              </button>

              {exportOpen && (
                <div
                  className="absolute right-0 z-20 mt-2 w-72 rounded-lg border border-[rgba(196,212,232,0.16)] bg-[#19202b] p-3.5 space-y-3"
                  style={{ boxShadow: "var(--shadow-drawer)" }}
                >
                  <div className="space-y-2">
                    <div className="text-xs font-semibold text-[#e7edf5]">
                      STIX 2.1 bundle (.stix.json)
                    </div>
                    <div className="flex items-center justify-between text-xs text-[#98a6b8]">
                      <label htmlFor="stix-conf-select">Minimum confidence</label>
                      <select
                        id="stix-conf-select"
                        value={stixMinConf}
                        onChange={(e) => setStixMinConf(Number(e.target.value))}
                        className="rounded border border-[rgba(196,212,232,0.14)] bg-[#131820] px-2 py-0.5 text-xs text-[#e7edf5]"
                      >
                        <option value={0}>0 (All)</option>
                        <option value={50}>50 (Even chance+)</option>
                        <option value={70}>70 (Likely+)</option>
                        <option value={90}>90 (Highly likely+)</option>
                      </select>
                    </div>
                    <label className="flex items-center gap-2 text-xs text-[#98a6b8] cursor-pointer">
                      <input
                        type="checkbox"
                        checked={stixIncOpinions}
                        onChange={(e) => setStixIncOpinions(e.target.checked)}
                        className="accent-[#5b93f5]"
                      />
                      Include disambiguated false positives
                    </label>
                    <a
                      href={stixExportUrl(persona.slug, stixMinConf, stixIncOpinions)}
                      onClick={() => setExportOpen(false)}
                      className="block w-full rounded-md bg-[#5b93f5] px-3 py-1.5 text-center text-xs font-medium text-[#0e1217] hover:bg-[#7aa8f8]"
                    >
                      Download STIX 2.1 bundle
                    </a>
                  </div>

                  <div className="border-t border-[rgba(196,212,232,0.1)] pt-2.5 flex gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        downloadTextFile(
                          `${persona.slug}-dossier.md`,
                          dossierToMarkdown(dossier),
                          "text/markdown;charset=utf-8"
                        );
                        setExportOpen(false);
                      }}
                      className="flex-1 rounded-md border border-[rgba(196,212,232,0.14)] bg-[#131820] px-2.5 py-1.5 text-xs text-[#e7edf5] hover:bg-[#1e2633] cursor-pointer"
                    >
                      Markdown
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        downloadTextFile(
                          `${persona.slug}-dossier.json`,
                          JSON.stringify(dossier, null, 2),
                          "application/json"
                        );
                        setExportOpen(false);
                      }}
                      className="flex-1 rounded-md border border-[rgba(196,212,232,0.14)] bg-[#131820] px-2.5 py-1.5 text-xs text-[#e7edf5] hover:bg-[#1e2633] cursor-pointer"
                    >
                      Raw JSON
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>

        <p className="max-w-[76ch] text-[14.5px] leading-[1.68] text-[#c3cedd]">
          {persona.summary}
        </p>

        {/* Underline Tabs */}
        <div
          role="tablist"
          aria-label="Persona sections"
          className="flex flex-wrap gap-6 border-b border-[rgba(196,212,232,0.12)]"
        >
          <UnderlineTab
            active={tab === "identifiers"}
            onClick={() => setTab("identifiers")}
            label={`Identifiers (${identifiers.length})`}
          />
          <UnderlineTab
            active={tab === "claims"}
            onClick={() => setTab("claims")}
            label={`Claims (${claims.length})`}
          />
          <UnderlineTab
            active={tab === "overview"}
            onClick={() => setTab("overview")}
            label="Profile and references"
          />
          <UnderlineTab
            active={tab === "history"}
            onClick={() => setTab("history")}
            label={`History (${revisions.length})`}
          />
        </div>
      </header>

      {/* TAB: Identifiers & Disambiguated False Positives */}
      {tab === "identifiers" && (
        <div className="space-y-8">
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-[13px]">
              <thead>
                <tr className="border-b border-[rgba(196,212,232,0.14)] text-xs font-medium text-[#98a6b8]">
                  <th className="py-2.5 pr-4 font-medium">Type</th>
                  <th className="py-2.5 pr-4 font-medium">Value</th>
                  <th className="py-2.5 pr-4 font-medium">Platform</th>
                  <th className="py-2.5 pr-4 font-medium">Relationship</th>
                  <th className="py-2.5 pr-4 font-medium">Observed</th>
                  <th className="py-2.5 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[rgba(196,212,232,0.08)]">
                {identifiers.map((ident) => {
                  const rel = edges.find(
                    (e) => e.target_ref === ident.id || e.source_ref === ident.id
                  );
                  return (
                    <tr key={ident.id} className="hover:bg-[#131820]/80 transition-colors">
                      <td className="py-3.5 pr-4 align-top whitespace-nowrap text-xs font-medium text-[#c3cedd]">
                        {formatIdentifierType(ident.identifier_type)}
                      </td>
                      <td className="py-3.5 pr-4 align-top">
                        <div
                          className="font-mono text-[12px] text-[#e7edf5] break-all max-w-[580px]"
                          translate="no"
                        >
                          {ident.value_display}
                        </div>
                        {ident.notes && (
                          <p className="mt-1 max-w-[56ch] text-xs text-[#8b9ab0] leading-relaxed">
                            {ident.notes}
                          </p>
                        )}
                      </td>
                      <td className="py-3.5 pr-4 align-top text-xs text-[#98a6b8] whitespace-nowrap">
                        {ident.platform ?? "—"}
                      </td>
                      <td className="py-3.5 pr-4 align-top whitespace-nowrap">
                        {rel ? (
                          <div className="space-y-1">
                            <div className="font-mono text-[11.5px] text-[#c3cedd]" translate="no">
                              {rel.relationship_type}
                              <span className="text-[#6c7a8d]"> (hop {rel.pivot_hop})</span>
                            </div>
                            <ConfidenceIndicator confidence={rel.confidence} wep={rel.wep_label} />
                          </div>
                        ) : (
                          <span className="text-xs text-[#6c7a8d]">Observed in sighting</span>
                        )}
                      </td>
                      <td className="py-3.5 pr-4 align-top text-xs text-[#98a6b8] tabular-nums whitespace-nowrap">
                        {formatLocaleDate(ident.first_seen)} – {formatLocaleDate(ident.last_seen)}
                      </td>
                      <td className="py-3.5 align-top text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-3 text-xs">
                          <button
                            type="button"
                            onClick={() => copyText(ident.id, ident.value_normalized)}
                            className="inline-flex items-center gap-1 text-[#98a6b8] hover:text-[#e7edf5] cursor-pointer"
                            aria-label={`Copy ${ident.value_display}`}
                          >
                            {copiedId === ident.id ? (
                              <>
                                <Check className="h-3.5 w-3.5 text-[#7ee2a8]" aria-hidden="true" />
                                <span className="text-[#7ee2a8]">Copied</span>
                              </>
                            ) : (
                              <>
                                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                                <span>Copy</span>
                              </>
                            )}
                          </button>
                          <button
                            type="button"
                            onClick={() => onJumpToGraph(persona.id, ident.id)}
                            className="text-[#7aa8f8] hover:text-[#b2cdfc] hover:underline underline-offset-4 cursor-pointer"
                          >
                            Graph
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {opinions.length > 0 && (
            <section className="border-t border-[rgba(196,212,232,0.12)] pt-6 space-y-3">
              <div>
                <h2 className="text-[15px] font-semibold text-[#e7edf5]">
                  Disambiguated false positives
                </h2>
                <p className="mt-1 max-w-[68ch] text-xs text-[#98a6b8]">
                  Recorded as STIX 2.1 <code translate="no">opinion</code> objects (strongly disagree) and excluded from default STIX IOC exports.
                </p>
              </div>
              <div className="divide-y divide-[rgba(196,212,232,0.08)]">
                {opinions.map((op) => (
                  <div key={op.id} className="py-3 space-y-1.5 text-[13px]">
                    <div className="flex flex-wrap items-baseline gap-3">
                      {disambiguated_identifiers
                        .filter((di) => op.object_refs.includes(di.id))
                        .map((di) => (
                          <span
                            key={di.id}
                            className="font-mono text-[#e7edf5]"
                            translate="no"
                          >
                            {di.value_display}
                          </span>
                        ))}
                      <span className="text-xs text-[#e9c173]">Strongly disagree</span>
                    </div>
                    <p className="max-w-[72ch] text-xs leading-relaxed text-[#98a6b8]">
                      {op.explanation}
                    </p>
                    <ReferenceLinks refs={op.external_references} />
                  </div>
                ))}
              </div>
            </section>
          )}
        </div>
      )}

      {/* TAB: Claims Ledger */}
      {tab === "claims" && (
        <ClaimsLedger
          claims={claims}
          eventsById={eventsById}
          onJumpToGraph={(claimId) => onJumpToGraph(persona.id, claimId)}
        />
      )}

      {/* TAB: Profile, Ecosystems & References */}
      {tab === "overview" && (
        <div className="grid grid-cols-1 gap-10 lg:grid-cols-12">
          <div className="lg:col-span-7 space-y-8">
            <section className="space-y-3">
              <h2 className="text-[15px] font-semibold text-[#e7edf5]">Actor profile</h2>
              <dl className="divide-y divide-[rgba(196,212,232,0.08)] border-t border-[rgba(196,212,232,0.12)] text-[13px]">
                <MetaRow
                  label="Known aliases"
                  value={
                    <span className="font-mono text-xs text-[#e7edf5]" translate="no">
                      {persona.known_aliases.join(", ")}
                    </span>
                  }
                />
                <MetaRow
                  label="Motivations"
                  value={persona.motivations.join(", ") || "—"}
                />
                <MetaRow
                  label="Languages"
                  value={persona.primary_languages.join(", ") || "—"}
                />
                <MetaRow
                  label="Targeted sectors"
                  value={persona.targeted_sectors.join(", ") || "—"}
                />
                <MetaRow
                  label="Targeted regions"
                  value={
                    <span className="font-mono text-xs" translate="no">
                      {persona.targeted_regions.join(", ") || "—"}
                    </span>
                  }
                />
                <MetaRow
                  label="Current revision"
                  value={
                    <span className="font-mono text-xs text-[#98a6b8]" translate="no">
                      {persona.current_revision_id ?? "rev--0001"}
                    </span>
                  }
                />
              </dl>
            </section>

            {ecosystems.length > 0 && (
              <section className="space-y-3">
                <h2 className="text-[15px] font-semibold text-[#e7edf5]">
                  Linked ecosystems and clusters
                </h2>
                <div className="divide-y divide-[rgba(196,212,232,0.08)] border-t border-[rgba(196,212,232,0.12)]">
                  {ecosystems.map((eco) => {
                    const ecoEdge = edges.find(
                      (e) => e.target_ref === eco.id || e.source_ref === eco.id
                    );
                    return (
                      <div key={eco.id} className="py-4 space-y-1.5">
                        <div className="flex flex-wrap items-baseline justify-between gap-2">
                          <h3 className="text-[14px] font-semibold text-[#e7edf5]" translate="no">
                            {eco.name}
                          </h3>
                          {ecoEdge && (
                            <span className="font-mono text-xs text-[#e9c173]" translate="no">
                              {ecoEdge.relationship_type} ({ecoEdge.confidence ?? "—"})
                            </span>
                          )}
                        </div>
                        <p className="max-w-[68ch] text-xs leading-relaxed text-[#c3cedd]">
                          {eco.summary}
                        </p>
                        {ecoEdge && (
                          <p className="max-w-[68ch] text-xs leading-relaxed text-[#8b9ab0]">
                            Assessment: {ecoEdge.rationale}
                          </p>
                        )}
                      </div>
                    );
                  })}
                </div>
              </section>
            )}
          </div>

          <aside className="lg:col-span-5 space-y-6">
            <section className="space-y-2 border-t border-[rgba(196,212,232,0.12)] pt-4">
              <h2 className="text-[14px] font-semibold text-[#e7edf5]">
                Google Threat Intelligence references
              </h2>
              <ReferenceLinks refs={persona.gti_references} />
            </section>

            {persona.open_web_references.length > 0 && (
              <section className="space-y-2 border-t border-[rgba(196,212,232,0.09)] pt-4">
                <h2 className="text-[14px] font-semibold text-[#e7edf5]">
                  Open-web reporting
                </h2>
                <ReferenceLinks refs={persona.open_web_references} />
              </section>
            )}
          </aside>
        </div>
      )}

      {/* TAB: Revision Changelog */}
      {tab === "history" && (
        <ol className="relative border-l border-[rgba(196,212,232,0.14)] ml-2 space-y-6 pl-6 list-none">
          {revisions.map((rev) => (
            <li key={rev.id} className="relative space-y-1.5 text-xs">
              <span
                className="absolute -left-[29px] top-1.5 h-2 w-2 rounded-full bg-[#5b93f5]"
                aria-hidden="true"
              />
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <div className="flex flex-wrap items-baseline gap-2.5">
                  <span className="font-mono font-medium text-[#e7edf5]" translate="no">
                    {rev.id}
                  </span>
                  <span className="text-[#98a6b8]">
                    {rev.is_rollback
                      ? `Rolled back to ${rev.rollback_from_revision_id}`
                      : rev.diff.change_type === "created"
                      ? "Initial dossier"
                      : "Profile updated"}
                  </span>
                  {rev.harness && (
                    <span className="text-[#6c7a8d]">via {rev.harness}</span>
                  )}
                </div>
                <span className="font-mono text-[11px] text-[#6c7a8d]">
                  {formatLocaleDateTime(rev.created_at)}
                </span>
              </div>

              <div className="flex flex-wrap gap-x-4 gap-y-1 text-[#98a6b8] tabular-nums">
                {(rev.diff.added_claims?.length ?? 0) > 0 && (
                  <span>+{rev.diff.added_claims!.length} claims</span>
                )}
                {(rev.diff.added_identifiers?.length ?? 0) > 0 && (
                  <span>+{rev.diff.added_identifiers!.length} identifiers</span>
                )}
                {(rev.diff.added_edges?.length ?? 0) > 0 && (
                  <span>+{rev.diff.added_edges!.length} STIX edges</span>
                )}
                {(rev.diff.added_events?.length ?? 0) > 0 && (
                  <span>+{rev.diff.added_events!.length} sightings</span>
                )}
                {(rev.diff.added_opinions?.length ?? 0) > 0 && (
                  <span>+{rev.diff.added_opinions!.length} false-positive opinions</span>
                )}
              </div>

              {rev.diff.updated_claims && rev.diff.updated_claims.length > 0 && (
                <div className="mt-2 rounded-md border border-[rgba(196,212,232,0.09)] bg-[#131820] p-2.5 font-mono text-[11px] text-[#c3cedd]">
                  {rev.diff.updated_claims.map((uc) => (
                    <div key={uc.claim_slug}>
                      {uc.claim_slug}: {JSON.stringify(uc.changes)}
                    </div>
                  ))}
                </div>
              )}
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}

function UnderlineTab({
  active,
  onClick,
  label,
}: {
  active: boolean;
  onClick: () => void;
  label: string;
}) {
  return (
    <button
      type="button"
      role="tab"
      aria-selected={active}
      onClick={onClick}
      className={`-mb-px border-b-2 pb-2.5 text-[13.5px] font-medium transition-colors cursor-pointer ${
        active
          ? "border-[#5b93f5] text-[#e7edf5]"
          : "border-transparent text-[#98a6b8] hover:text-[#e7edf5]"
      }`}
    >
      {label}
    </button>
  );
}

function MetaRow({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="grid grid-cols-1 gap-1 py-3 sm:grid-cols-[160px_1fr] sm:gap-4">
      <dt className="text-[#8b9ab0]">{label}</dt>
      <dd className="text-[#e7edf5]">{value}</dd>
    </div>
  );
}
