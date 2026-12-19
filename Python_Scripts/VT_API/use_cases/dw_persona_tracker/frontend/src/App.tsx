import { useEffect, useState } from "react";
import { getOverview } from "./api/client";
import { ActivityTimeline } from "./components/ActivityTimeline";
import { OverviewWatchlist } from "./components/OverviewWatchlist";
import { PersonaDossier } from "./components/PersonaDossier";
import { RelationshipGraph } from "./components/RelationshipGraph";
import type { OverviewResponse } from "./types/dwpt";

type ViewKey = "overview" | "graph" | "timeline" | "dossier";

export function App() {
  const [view, setView] = useState<ViewKey>("overview");
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selectedSlug, setSelectedSlug] = useState<string>("");
  const [trackedPersonaIds, setTrackedPersonaIds] = useState<string[]>([]);
  const [graphFocusNodeId, setGraphFocusNodeId] = useState<string | undefined>(undefined);

  useEffect(() => {
    getOverview()
      .then((res) => {
        setOverview(res);
        if (res.watchlist.length > 0) {
          setSelectedSlug(res.watchlist[0].slug);
          setTrackedPersonaIds(res.watchlist.map((w) => w.id));
        }
      })
      .catch((err: unknown) => {
        setError(err instanceof Error ? err.message : String(err));
      });
  }, []);

  // Keep document <title> accurate to current view & selected persona
  useEffect(() => {
    const base = "Dark Web Persona Tracker";
    if (view === "dossier" && overview && selectedSlug) {
      const match = overview.watchlist.find((w) => w.slug === selectedSlug);
      document.title = match ? `${match.display_name} — ${base}` : base;
    } else if (view === "graph") {
      document.title = `Relationship graph — ${base}`;
    } else if (view === "timeline") {
      document.title = `Activity timeline — ${base}`;
    } else {
      document.title = base;
    }
  }, [view, selectedSlug, overview]);

  const toggleTrackedPersona = (personaId: string) => {
    setTrackedPersonaIds((prev) =>
      prev.includes(personaId) ? prev.filter((id) => id !== personaId) : [...prev, personaId]
    );
  };

  const openDossier = (slug: string) => {
    setSelectedSlug(slug);
    setView("dossier");
    window.scrollTo({ top: 0 });
  };

  const openGraph = (personaIds?: string[], focusNodeId?: string) => {
    if (personaIds !== undefined) {
      setTrackedPersonaIds(personaIds);
    }
    setGraphFocusNodeId(focusNodeId);
    setView("graph");
    window.scrollTo({ top: 0 });
  };

  const openTimeline = (personaIds?: string[]) => {
    if (personaIds !== undefined) {
      setTrackedPersonaIds(personaIds);
    }
    setView("timeline");
    window.scrollTo({ top: 0 });
  };

  const totalPersonas = overview?.watchlist.length ?? 0;
  const isScopedSubset = totalPersonas > 0 && trackedPersonaIds.length < totalPersonas;

  return (
    <div className="min-h-screen bg-[#0e1217] text-[#e7edf5]">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:rounded-md focus:bg-[#5b93f5] focus:px-3 focus:py-1.5 focus:text-xs focus:font-medium focus:text-[#0e1217]"
      >
        Skip to content
      </a>

      {/* Quiet, single-row top navigation */}
      <header className="sticky top-0 z-30 border-b border-[rgba(196,212,232,0.09)] bg-[#0e1217]/95 backdrop-blur-sm">
        <div className="mx-auto flex h-14 max-w-[1200px] items-center justify-between gap-4 px-5 sm:px-8">
          <button
            type="button"
            onClick={() => setView("overview")}
            className="flex items-center gap-2.5 text-left cursor-pointer"
          >
            <span
              className="h-2 w-2 rounded-full bg-[#5b93f5]"
              aria-hidden="true"
            />
            <span className="text-[15px] font-semibold tracking-[-0.015em] text-[#e7edf5]">
              Dark Web Persona Tracker
            </span>
          </button>

          <nav aria-label="Primary navigation" className="flex items-center gap-1">
            <NavLink
              active={view === "overview" || view === "dossier"}
              onClick={() => setView("overview")}
              label="Personas"
            />
            <NavLink
              active={view === "graph"}
              onClick={() => {
                setGraphFocusNodeId(undefined);
                setView("graph");
              }}
              label={
                isScopedSubset
                  ? `Relationship graph (${trackedPersonaIds.length})`
                  : "Relationship graph"
              }
            />
            <NavLink
              active={view === "timeline"}
              onClick={() => setView("timeline")}
              label={
                isScopedSubset ? `Timeline (${trackedPersonaIds.length})` : "Timeline"
              }
            />
          </nav>
        </div>
      </header>

      <main id="main-content" className="mx-auto max-w-[1200px] px-5 py-8 sm:px-8 sm:py-10">
        {error && (
          <div
            role="alert"
            className="rounded-lg border border-[#d96b6b]/40 bg-[#d96b6b]/10 p-4 text-sm text-[#eba0a0]"
          >
            Unable to load dossiers from the read-only API ({error}). Confirm the server is running and Firestore or local data is accessible.
          </div>
        )}

        {!overview && !error && <OverviewSkeleton />}

        {overview && view === "overview" && (
          <OverviewWatchlist
            overview={overview}
            trackedPersonaIds={trackedPersonaIds}
            onToggleTracked={toggleTrackedPersona}
            onSetTracked={setTrackedPersonaIds}
            onSelectDossier={openDossier}
            onOpenGraph={(ids) => openGraph(ids)}
            onOpenTimeline={(ids) => openTimeline(ids)}
          />
        )}
        {overview && view === "graph" && (
          <RelationshipGraph
            watchlist={overview.watchlist}
            selectedPersonaIds={trackedPersonaIds}
            onChangeSelectedPersonaIds={setTrackedPersonaIds}
            focusNodeId={graphFocusNodeId}
            onOpenDossier={openDossier}
          />
        )}
        {overview && view === "timeline" && (
          <ActivityTimeline
            watchlist={overview.watchlist}
            selectedPersonaIds={trackedPersonaIds}
            onChangeSelectedPersonaIds={setTrackedPersonaIds}
            onJumpToIdentifier={(pid, iid) => openGraph([pid], iid)}
          />
        )}
        {overview && view === "dossier" && (
          <PersonaDossier
            watchlist={overview.watchlist}
            selectedSlug={selectedSlug}
            onSelectSlug={setSelectedSlug}
            onBackToOverview={() => setView("overview")}
            onJumpToGraph={(pid, focusId) => openGraph([pid], focusId)}
            onJumpToTimeline={(pid) => openTimeline([pid])}
          />
        )}
      </main>
    </div>
  );
}

function NavLink({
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
      onClick={onClick}
      aria-current={active ? "page" : undefined}
      className={`rounded-md px-3 py-1.5 text-[13px] font-medium transition-colors cursor-pointer ${
        active
          ? "bg-[#19202b] text-[#e7edf5]"
          : "text-[#98a6b8] hover:bg-[#131820] hover:text-[#e7edf5]"
      }`}
    >
      {label}
    </button>
  );
}

function OverviewSkeleton() {
  return (
    <div className="max-w-[920px] space-y-6 animate-pulse" aria-busy="true" aria-label="Loading personas">
      <div className="flex items-end justify-between border-b border-[rgba(196,212,232,0.09)] pb-5">
        <div className="h-7 w-44 rounded bg-[#19202b]" />
        <div className="h-9 w-64 rounded bg-[#19202b]" />
      </div>
      {[0, 1].map((i) => (
        <div key={i} className="border-b border-[rgba(196,212,232,0.09)] pb-6 space-y-3">
          <div className="h-6 w-48 rounded bg-[#19202b]" />
          <div className="h-4 w-72 rounded bg-[#131820]" />
          <div className="h-4 w-full max-w-[64ch] rounded bg-[#131820]" />
          <div className="h-4 w-5/6 max-w-[56ch] rounded bg-[#131820]" />
        </div>
      ))}
    </div>
  );
}

export default App;
