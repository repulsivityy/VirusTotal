import { useMemo, useState } from "react";
import { ChevronRight, Search } from "lucide-react";
import type { OverviewResponse } from "../types/dwpt";

interface Props {
  overview: OverviewResponse;
  trackedPersonaIds: string[];
  onToggleTracked: (personaId: string) => void;
  onSetTracked: (personaIds: string[]) => void;
  onSelectDossier: (slug: string) => void;
  onOpenGraph: (personaIds: string[]) => void;
  onOpenTimeline: (personaIds: string[]) => void;
}

export function OverviewWatchlist({
  overview,
  trackedPersonaIds,
  onToggleTracked,
  onSetTracked,
  onSelectDossier,
  onOpenGraph,
  onOpenTimeline,
}: Props) {
  const [search, setSearch] = useState("");
  const { watchlist } = overview;

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return watchlist;
    return watchlist.filter((item) => {
      const hay = [item.display_name, item.summary, ...item.known_aliases]
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });
  }, [watchlist, search]);

  const allSelected = watchlist.length > 0 && trackedPersonaIds.length === watchlist.length;
  const noneSelected = trackedPersonaIds.length === 0;

  const selectedNames = useMemo(() => {
    const set = new Set(trackedPersonaIds);
    return watchlist.filter((w) => set.has(w.id)).map((w) => w.display_name);
  }, [watchlist, trackedPersonaIds]);

  const toggleAll = () => {
    if (allSelected) {
      onSetTracked([]);
    } else {
      onSetTracked(watchlist.map((w) => w.id));
    }
  };

  return (
    <section aria-labelledby="personas-heading">
      <div className="flex flex-col gap-4 border-b border-[rgba(196,212,232,0.12)] pb-5 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1
            id="personas-heading"
            className="text-[26px] font-semibold leading-tight tracking-[-0.025em] text-[#e7edf5]"
          >
            Tracked personas
          </h1>
          <p className="mt-1.5 text-[14px] text-[#98a6b8]">
            Select checkboxes to scope the graph and timeline, or open a persona to inspect identifiers and claims.
          </p>
        </div>

        <div className="relative w-full sm:w-64 shrink-0">
          <label htmlFor="persona-search" className="sr-only">
            Filter personas or aliases
          </label>
          <Search
            className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#6c7a8d]"
            aria-hidden="true"
          />
          <input
            id="persona-search"
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter personas or aliases…"
            className="w-full rounded-md border border-[rgba(196,212,232,0.12)] bg-[#131820] py-1.5 pl-8 pr-3 text-[13px] text-[#e7edf5] placeholder:text-[#6c7a8d] transition-colors hover:border-[rgba(196,212,232,0.22)] focus:border-[#5b93f5] focus:outline-none"
          />
        </div>
      </div>

      {/* Quiet Selection Scope Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[rgba(196,212,232,0.09)] py-3 text-xs">
        <div className="flex flex-wrap items-center gap-3">
          <label className="inline-flex items-center gap-2.5 text-[#c3cedd] cursor-pointer select-none">
            <input
              type="checkbox"
              checked={allSelected}
              ref={(el) => {
                if (el) el.indeterminate = !allSelected && !noneSelected;
              }}
              onChange={toggleAll}
              className="h-3.5 w-3.5 rounded accent-[#5b93f5] cursor-pointer"
            />
            <span className="tabular-nums">
              {trackedPersonaIds.length} of {watchlist.length} selected
            </span>
          </label>

          {selectedNames.length > 0 && selectedNames.length < watchlist.length && (
            <span className="text-[#8b9ab0]" translate="no">
              {selectedNames.join(", ")}
            </span>
          )}

          {noneSelected && (
            <span className="text-[#8b9ab0]">
              Choose at least one persona to load its graph
            </span>
          )}
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={noneSelected}
            onClick={() => onOpenGraph(trackedPersonaIds)}
            className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
              noneSelected
                ? "border border-[rgba(196,212,232,0.08)] bg-[#131820] text-[#6c7a8d] cursor-not-allowed"
                : "bg-[#5b93f5] text-[#0e1217] hover:bg-[#7aa8f8] cursor-pointer"
            }`}
          >
            Open graph{trackedPersonaIds.length > 0 ? ` (${trackedPersonaIds.length})` : ""}
          </button>
          <button
            type="button"
            disabled={noneSelected}
            onClick={() => onOpenTimeline(trackedPersonaIds)}
            className={`rounded-md border px-3 py-1.5 text-xs font-medium transition-colors ${
              noneSelected
                ? "border-[rgba(196,212,232,0.08)] bg-[#131820] text-[#6c7a8d] cursor-not-allowed"
                : "border-[rgba(196,212,232,0.14)] bg-[#131820] text-[#e7edf5] hover:border-[rgba(196,212,232,0.28)] hover:bg-[#19202b] cursor-pointer"
            }`}
          >
            Open timeline
          </button>
        </div>
      </div>

      {/* Clean casebook directory list */}
      <div className="divide-y divide-[rgba(196,212,232,0.09)]">
        {filtered.map((item) => {
          const isChecked = trackedPersonaIds.includes(item.id);
          const otherAliases = item.known_aliases.filter(
            (a) => a.toLowerCase() !== item.display_name.toLowerCase()
          );

          return (
            <div
              key={item.id}
              className="group -mx-3 flex items-start gap-3 rounded-lg px-3 py-5 transition-colors hover:bg-[#131820]"
            >
              <div className="pt-1.5 shrink-0">
                <input
                  id={`track-${item.slug}`}
                  type="checkbox"
                  checked={isChecked}
                  onChange={() => onToggleTracked(item.id)}
                  aria-label={`Select ${item.display_name} for graph and timeline`}
                  className="h-3.5 w-3.5 rounded accent-[#5b93f5] cursor-pointer"
                />
              </div>

              <button
                type="button"
                onClick={() => onSelectDossier(item.slug)}
                className="grid flex-1 grid-cols-1 items-start gap-3 text-left sm:grid-cols-[240px_1fr_20px] sm:gap-8 cursor-pointer focus-visible:outline-none"
              >
                <div className="space-y-1.5">
                  <h2
                    className="text-[18px] font-semibold tracking-[-0.015em] text-[#e7edf5] transition-colors group-hover:text-[#7aa8f8]"
                    translate="no"
                  >
                    {item.display_name}
                  </h2>
                  {otherAliases.length > 0 && (
                    <p className="text-[12.5px] leading-relaxed text-[#8b9ab0]" translate="no">
                      {otherAliases.join(", ")}
                    </p>
                  )}
                </div>

                <p className="max-w-[70ch] text-[14px] leading-[1.65] text-[#c3cedd] group-hover:text-[#e7edf5] transition-colors">
                  {item.summary}
                </p>

                <ChevronRight
                  className="hidden sm:block mt-1 h-4 w-4 text-[#6c7a8d] opacity-40 transition-all group-hover:opacity-100 group-hover:text-[#7aa8f8]"
                  aria-hidden="true"
                />
              </button>
            </div>
          );
        })}

        {filtered.length === 0 && (
          <div className="py-12 text-sm text-[#98a6b8]">
            No personas match “{search}”.{" "}
            <button
              type="button"
              onClick={() => setSearch("")}
              className="text-[#7aa8f8] hover:underline underline-offset-4 cursor-pointer"
            >
              Clear filter
            </button>
          </div>
        )}
      </div>
    </section>
  );
}
