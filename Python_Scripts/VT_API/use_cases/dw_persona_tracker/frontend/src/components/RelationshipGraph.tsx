import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  AtSign,
  Building2,
  Check,
  Copy,
  Crosshair,
  Download,
  EyeOff,
  GitFork,
  Globe,
  KeyRound,
  Layers,
  Link2,
  Mail,
  MessageSquare,
  Minus,
  Network,
  Plus,
  Search,
  Send,
  ShieldAlert,
  ShieldOff,
  Tag,
  Wallet,
  X,
} from "lucide-react";
import { getGraph } from "../api/client";
import type { ExternalReference, GraphResponse, WatchlistItem } from "../types/dwpt";
import {
  ConfidenceIndicator,
  CredibilityIndicator,
  ReferenceLinks,
  formatLocaleDate,
} from "./Badges";
import {
  NODE_VISUALS,
  applyGraphClustering,
  buildCurvedConnector,
  computeGraphLayout,
  formatNodePrimaryLabel,
  formatNodeSubtitle,
  getNodePalette,
  type LayoutMode,
  type Point,
} from "./graphLayout";

interface Props {
  watchlist: WatchlistItem[];
  selectedPersonaIds: string[];
  onChangeSelectedPersonaIds: (ids: string[]) => void;
  focusNodeId?: string;
  onOpenDossier: (slug: string) => void;
}

interface Viewport {
  x: number;
  y: number;
  scale: number;
}

function NodeGlyph({ data, color, size }: { data: Record<string, unknown>; color: string; size: number }) {
  const kind = String(data.kind ?? "");
  const identType = String(data.identifier_type ?? "");
  const props = {
    x: -size / 2,
    y: -size / 2,
    width: size,
    height: size,
    stroke: color,
    strokeWidth: 1.85,
  };

  if (kind === "cluster") {
    const cType = String(data.cluster_type ?? "");
    if (cType === "forums") return <MessageSquare {...props} />;
    if (cType === "forum_site") return <Globe {...props} />;
    if (cType === "telegram") return <Send {...props} />;
    if (cType === "messaging") return <KeyRound {...props} />;
    if (cType === "wallets") return <Wallet {...props} />;
    if (cType === "claims") return <AlertTriangle {...props} />;
    return <Layers {...props} />;
  }
  if (kind === "persona") return <ShieldAlert {...props} />;
  if (kind === "ecosystem") return <Network {...props} />;
  if (kind === "platform") return <Globe {...props} />;
  if (kind === "claim") return <AlertTriangle {...props} />;
  if (kind === "victim") return <Building2 {...props} />;
  if (kind === "false_positive") return <ShieldOff {...props} />;

  if (identType === "tox_id" || identType === "session_id") return <KeyRound {...props} />;
  if (identType === "telegram_channel_id" || identType === "telegram_handle") return <Send {...props} />;
  if (identType === "forum_account") return <AtSign {...props} />;
  if (identType === "email") return <Mail {...props} />;
  if (identType === "crypto_wallet") return <Wallet {...props} />;
  return <Link2 {...props} />;
}

export function RelationshipGraph({
  watchlist,
  selectedPersonaIds,
  onChangeSelectedPersonaIds,
  focusNodeId,
  onOpenDossier,
}: Props) {
  const stageRef = useRef<HTMLDivElement | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);

  const [minConfidence, setMinConfidence] = useState<number>(0);
  const [includeClaims, setIncludeClaims] = useState<boolean>(
    Boolean(focusNodeId && focusNodeId.startsWith("incident--"))
  );
  const [includeOpinions, setIncludeOpinions] = useState<boolean>(true);
  const [layoutMode, setLayoutMode] = useState<LayoutMode>("tree-lr");
  const [clusterNodes, setClusterNodes] = useState<boolean>(true);
  const [showEdgeLabels, setShowEdgeLabels] = useState<boolean>(false);

  const [hiddenKinds, setHiddenKinds] = useState<Record<string, boolean>>({});
  const [hiddenNodeIds, setHiddenNodeIds] = useState<Record<string, boolean>>({});
  const [collapsedNodes, setCollapsedNodes] = useState<Record<string, boolean>>({});
  const [nodeFilterOpen, setNodeFilterOpen] = useState<boolean>(false);
  const [nodeFilterSearch, setNodeFilterSearch] = useState<string>("");

  const [graphData, setGraphData] = useState<GraphResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [selected, setSelected] = useState<{
    elementType: "node" | "edge";
    data: Record<string, unknown>;
  } | null>(null);
  const [hoveredNodeId, setHoveredNodeId] = useState<string | null>(null);
  const [hoveredEdgeId, setHoveredEdgeId] = useState<string | null>(null);
  const [isolatedIds, setIsolatedIds] = useState<Set<string> | null>(null);
  const [copied, setCopied] = useState(false);

  // Interactive camera & dragged node positions
  const [viewport, setViewport] = useState<Viewport>({ x: 180, y: 120, scale: 1 });
  const [renderedPositions, setRenderedPositions] = useState<Record<string, Point>>({});
  const [dragOverrides, setDragOverrides] = useState<Record<string, Point>>({});

  // Pointer interaction state refs (no React re-render per pointer frame unless moving)
  const dragStateRef = useRef<
    | { type: "pan"; startClientX: number; startClientY: number; startX: number; startY: number; moved: boolean }
    | { type: "node"; nodeId: string; startClientX: number; startClientY: number; startNode: Point; moved: boolean }
    | null
  >(null);
  const animFrameRef = useRef<number | null>(null);
  const prevPositionsRef = useRef<Record<string, Point>>({});

  const selectedKey = selectedPersonaIds.join(",");

  useEffect(() => {
    if (focusNodeId && focusNodeId.startsWith("incident--")) {
      setIncludeClaims(true);
    }
  }, [focusNodeId]);

  useEffect(() => {
    if (selectedPersonaIds.length === 0) {
      setGraphData({
        nodes: [],
        edges: [],
        stats: {
          node_count: 0,
          edge_count: 0,
          persona_count: 0,
          min_confidence: minConfidence,
          include_claims: includeClaims,
          include_opinions: includeOpinions,
        },
      });
      setSelected(null);
      setIsolatedIds(null);
      setLoading(false);
      setError(null);
      return;
    }

    let active = true;
    setLoading(true);
    setError(null);
    getGraph({
      persona_ids: selectedPersonaIds,
      min_confidence: minConfidence,
      include_claims: includeClaims,
      include_opinions: includeOpinions,
    })
      .then((res) => {
        if (active) {
          setGraphData(res);
          setDragOverrides({});
          setIsolatedIds(null);
        }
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
  }, [selectedKey, minConfidence, includeClaims, includeOpinions]);

  // Count loaded nodes per kind for the filter bar
  const kindCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    if (!graphData) return counts;
    for (const n of graphData.nodes) {
      const k = String(n.data.kind ?? "");
      counts[k] = (counts[k] ?? 0) + 1;
    }
    return counts;
  }, [graphData]);

  const activeHiddenNodeIds = useMemo(() => {
    if (!graphData) return [];
    const present = new Set(graphData.nodes.map((n) => String(n.data.id)));
    return Object.keys(hiddenNodeIds).filter((id) => hiddenNodeIds[id] && present.has(id));
  }, [graphData, hiddenNodeIds]);

  const watchlistOrder = useMemo(() => watchlist.map((w) => w.id), [watchlist]);

  // First pass: apply kind + individual node filters (before collapse)
  const filteredElements = useMemo(() => {
    if (!graphData) return { nodes: [], edges: [] };

    const baseNodes = graphData.nodes.filter((n) => {
      const id = String(n.data.id);
      const kind = String(n.data.kind);
      return !hiddenKinds[kind] && !hiddenNodeIds[id];
    });
    const baseIds = new Set(baseNodes.map((n) => String(n.data.id)));

    const baseEdges = graphData.edges.filter(
      (e) => baseIds.has(String(e.data.source)) && baseIds.has(String(e.data.target))
    );

    // Hide orphan Victims if their Claim was filtered out
    const connected = new Set<string>();
    for (const e of baseEdges) {
      connected.add(String(e.data.source));
      connected.add(String(e.data.target));
    }
    const nodes = baseNodes.filter(
      (n) => n.data.kind !== "victim" || connected.has(String(n.data.id))
    );
    const finalIds = new Set(nodes.map((n) => String(n.data.id)));
    const edges = baseEdges.filter(
      (e) => finalIds.has(String(e.data.source)) && finalIds.has(String(e.data.target))
    );
    return { nodes, edges };
  }, [graphData, hiddenKinds, hiddenNodeIds]);

  // Apply optional Wiz-style visual clustering projection (Forums -> site -> accounts, Telegram, Messaging, Claims)
  const projectedElements = useMemo(
    () =>
      clusterNodes
        ? applyGraphClustering(filteredElements.nodes, filteredElements.edges)
        : filteredElements,
    [filteredElements, clusterNodes]
  );

  // Full tree hierarchy (used to resolve collapse counts and root-to-leaf path tracing cleanly)
  const fullTree = useMemo(
    () =>
      computeGraphLayout(
        projectedElements.nodes,
        projectedElements.edges,
        watchlistOrder,
        layoutMode,
        clusterNodes
      ),
    [projectedElements, watchlistOrder, layoutMode, clusterNodes]
  );

  // Direct child branch count per node (matches the exact number of outgoing curves on each node)
  const branchCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const [id, kids] of Object.entries(fullTree.childrenMap)) {
      counts[id] = kids.length;
    }
    return counts;
  }, [fullTree]);

  // Second pass: apply branch collapse state
  const visibleElements = useMemo(() => {
    const hiddenByCollapse = new Set<string>();
    const markDescendants = (parentId: string) => {
      for (const kid of fullTree.childrenMap[parentId] ?? []) {
        hiddenByCollapse.add(kid);
        markDescendants(kid);
      }
    };
    for (const [id, isCollapsed] of Object.entries(collapsedNodes)) {
      if (isCollapsed && fullTree.childrenMap[id]) {
        markDescendants(id);
      }
    }

    const nodes = projectedElements.nodes.filter((n) => !hiddenByCollapse.has(String(n.data.id)));
    const visibleIds = new Set(nodes.map((n) => String(n.data.id)));
    const edges = projectedElements.edges.filter(
      (e) => visibleIds.has(String(e.data.source)) && visibleIds.has(String(e.data.target))
    );
    return { nodes, edges };
  }, [projectedElements, fullTree, collapsedNodes]);

  // Target layout positions for visible elements
  const targetLayout = useMemo(
    () =>
      computeGraphLayout(
        visibleElements.nodes,
        visibleElements.edges,
        watchlistOrder,
        layoutMode,
        clusterNodes
      ),
    [visibleElements, watchlistOrder, layoutMode, clusterNodes]
  );

  // Combine layout positions with manual drag overrides
  const targetPositions = useMemo(() => {
    const merged: Record<string, Point> = {};
    for (const n of visibleElements.nodes) {
      const id = String(n.data.id);
      merged[id] = dragOverrides[id] ?? targetLayout.positions[id] ?? { x: 0, y: 0 };
    }
    return merged;
  }, [visibleElements.nodes, targetLayout.positions, dragOverrides]);

  // Smoothly animate nodes and curved paths between layout changes (honoring prefers-reduced-motion)
  useEffect(() => {
    if (animFrameRef.current) {
      cancelAnimationFrame(animFrameRef.current);
      animFrameRef.current = null;
    }

    const prefersReduced =
      typeof window !== "undefined" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const isDragging = dragStateRef.current?.type === "node";
    const startPositions = prevPositionsRef.current;
    const hasStart = Object.keys(startPositions).length > 0;

    if (prefersReduced || isDragging || !hasStart) {
      prevPositionsRef.current = targetPositions;
      setRenderedPositions(targetPositions);
      return;
    }

    const duration = 260;
    const startTime = performance.now();

    const tick = (now: number) => {
      const t = Math.min(1, (now - startTime) / duration);
      // Cubic ease-out
      const ease = 1 - Math.pow(1 - t, 3);
      const next: Record<string, Point> = {};
      for (const [id, dest] of Object.entries(targetPositions)) {
        const src = startPositions[id] ?? dest;
        next[id] = {
          x: src.x + (dest.x - src.x) * ease,
          y: src.y + (dest.y - src.y) * ease,
        };
      }
      prevPositionsRef.current = next;
      setRenderedPositions(next);
      if (t < 1) {
        animFrameRef.current = requestAnimationFrame(tick);
      } else {
        animFrameRef.current = null;
      }
    };

    animFrameRef.current = requestAnimationFrame(tick);
    return () => {
      if (animFrameRef.current) {
        cancelAnimationFrame(animFrameRef.current);
        animFrameRef.current = null;
      }
    };
  }, [targetPositions]);

  // Compute bounding box & smoothly fit graph into stage viewport
  const fitToView = useCallback(
    (subsetIds?: Set<string>) => {
      const el = stageRef.current;
      if (!el) return;
      const rect = el.getBoundingClientRect();
      if (rect.width === 0 || rect.height === 0) return;

      const pts = visibleElements.nodes
        .filter((n) => !subsetIds || subsetIds.has(String(n.data.id)))
        .map((n) => ({
          id: String(n.data.id),
          pt: targetPositions[String(n.data.id)],
        }))
        .filter((item): item is { id: string; pt: Point } => Boolean(item.pt));

      if (pts.length === 0) return;

      let minX = Infinity;
      let maxX = -Infinity;
      let minY = Infinity;
      let maxY = -Infinity;

      for (const { pt } of pts) {
        // Account for circular node radius + centered 2-line label underneath
        minX = Math.min(minX, pt.x - 108);
        maxX = Math.max(maxX, pt.x + 108);
        minY = Math.min(minY, pt.y - 44);
        maxY = Math.max(maxY, pt.y + 68);
      }

      const contentW = Math.max(120, maxX - minX);
      const contentH = Math.max(120, maxY - minY);
      const padLeft = nodeFilterOpen ? 340 : 76;
      const padRight = selected ? 360 : 48;
      const padY = 44;

      const availW = Math.max(240, rect.width - padLeft - padRight);
      const availH = Math.max(220, rect.height - padY * 2);

      const scale = Math.min(1.08, Math.max(0.32, Math.min(availW / contentW, availH / contentH)));
      const cx = (minX + maxX) / 2;
      const cy = (minY + maxY) / 2;
      const targetCenterX = padLeft + availW / 2;
      const targetCenterY = rect.height / 2;

      setViewport({
        scale,
        x: targetCenterX - cx * scale,
        y: targetCenterY - cy * scale,
      });
    },
    [visibleElements.nodes, targetPositions, nodeFilterOpen, selected]
  );

  // Auto-fit when topology or layout changes
  const topologyKey = `${selectedKey}|${layoutMode}|${clusterNodes}|${includeClaims}|${includeOpinions}|${minConfidence}|${visibleElements.nodes.length}|${visibleElements.edges.length}`;
  useEffect(() => {
    if (visibleElements.nodes.length === 0) return;
    const timer = window.setTimeout(() => {
      if (focusNodeId) {
        const match = visibleElements.nodes.find((n) => String(n.data.id) === focusNodeId);
        if (match) {
          const hood = new Set<string>([focusNodeId]);
          for (const e of visibleElements.edges) {
            const s = String(e.data.source);
            const t = String(e.data.target);
            if (s === focusNodeId) hood.add(t);
            if (t === focusNodeId) hood.add(s);
          }
          setSelected({ elementType: "node", data: match.data });
          setIsolatedIds(hood);
          fitToView(hood);
          return;
        }
      }
      fitToView();
    }, 20);
    return () => window.clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [topologyKey, focusNodeId]);

  // Adjacency lookup for instant hover / selection spotlighting
  const adjacencyMap = useMemo(() => {
    const map = new Map<string, Set<string>>();
    for (const n of visibleElements.nodes) map.set(String(n.data.id), new Set());
    for (const e of visibleElements.edges) {
      const s = String(e.data.source);
      const t = String(e.data.target);
      map.get(s)?.add(t);
      map.get(t)?.add(s);
    }
    return map;
  }, [visibleElements]);

  // Active highlight set: hovering a node traces its full lineage back to the Persona root
  // AND its downstream subtree (like Wiz attack-path highlighting)
  const highlightedNodeIds = useMemo(() => {
    if (hoveredNodeId) {
      const set = new Set<string>([hoveredNodeId]);
      // Trace ancestors up to root
      let cur: string | null | undefined = targetLayout.parentMap[hoveredNodeId];
      while (cur) {
        set.add(cur);
        cur = targetLayout.parentMap[cur];
      }
      // Trace direct & nested descendants
      const addKids = (nid: string) => {
        for (const k of targetLayout.childrenMap[nid] ?? []) {
          if (!set.has(k)) {
            set.add(k);
            addKids(k);
          }
        }
      };
      addKids(hoveredNodeId);
      // Include any extra cross-edges touching hovered node
      for (const n of adjacencyMap.get(hoveredNodeId) ?? []) set.add(n);
      return set;
    }
    if (hoveredEdgeId) {
      const edge = visibleElements.edges.find((e) => String(e.data.id) === hoveredEdgeId);
      if (edge) return new Set<string>([String(edge.data.source), String(edge.data.target)]);
    }
    if (isolatedIds) return isolatedIds;
    return null;
  }, [
    hoveredNodeId,
    hoveredEdgeId,
    isolatedIds,
    adjacencyMap,
    visibleElements.edges,
    targetLayout.parentMap,
    targetLayout.childrenMap,
  ]);

  // Grouped node checklist for the Layers / Filter Nodes drawer
  const groupedFilterNodes = useMemo(() => {
    if (!graphData) return [];
    const q = nodeFilterSearch.trim().toLowerCase();
    const groups = new Map<string, { id: string; label: string; kind: string }[]>();

    for (const n of graphData.nodes) {
      const id = String(n.data.id);
      const kind = String(n.data.kind ?? "");
      const label = String(n.data.full_value ?? n.data.label ?? id);
      if (q && !label.toLowerCase().includes(q) && !kind.toLowerCase().includes(q)) {
        continue;
      }
      if (!groups.has(kind)) groups.set(kind, []);
      groups.get(kind)!.push({ id, label, kind });
    }

    return Array.from(groups.entries())
      .sort(([a], [b]) => (NODE_VISUALS[a]?.sortRank ?? 99) - (NODE_VISUALS[b]?.sortRank ?? 99))
      .map(([kind, items]) => ({
        kind,
        title: NODE_VISUALS[kind]?.label ?? kind,
        color: NODE_VISUALS[kind]?.accent ?? "#5b93f5",
        items: items.sort((a, b) => a.label.localeCompare(b.label)),
      }));
  }, [graphData, nodeFilterSearch]);

  // Wheel zoom centered on cursor
  const handleWheel = (e: React.WheelEvent<SVGSVGElement>) => {
    e.preventDefault();
    const rect = stageRef.current?.getBoundingClientRect();
    if (!rect) return;
    const pointerX = e.clientX - rect.left;
    const pointerY = e.clientY - rect.top;
    const factor = e.deltaY < 0 ? 1.12 : 0.89;

    setViewport((prev) => {
      const nextScale = Math.min(2.4, Math.max(0.25, prev.scale * factor));
      const worldX = (pointerX - prev.x) / prev.scale;
      const worldY = (pointerY - prev.y) / prev.scale;
      return {
        scale: nextScale,
        x: pointerX - worldX * nextScale,
        y: pointerY - worldY * nextScale,
      };
    });
  };

  const zoomBy = (factor: number) => {
    const rect = stageRef.current?.getBoundingClientRect();
    if (!rect) return;
    const cx = rect.width / 2;
    const cy = rect.height / 2;
    setViewport((prev) => {
      const nextScale = Math.min(2.4, Math.max(0.25, prev.scale * factor));
      const worldX = (cx - prev.x) / prev.scale;
      const worldY = (cy - prev.y) / prev.scale;
      return {
        scale: nextScale,
        x: cx - worldX * nextScale,
        y: cy - worldY * nextScale,
      };
    });
  };

  const handleCanvasPointerDown = (e: React.PointerEvent<SVGSVGElement>) => {
    if (e.button !== 0) return;
    e.currentTarget.setPointerCapture(e.pointerId);
    dragStateRef.current = {
      type: "pan",
      startClientX: e.clientX,
      startClientY: e.clientY,
      startX: viewport.x,
      startY: viewport.y,
      moved: false,
    };
  };

  const handleNodePointerDown = (e: React.PointerEvent<SVGGElement>, nodeId: string) => {
    e.stopPropagation();
    if (e.button !== 0) return;
    svgRef.current?.setPointerCapture(e.pointerId);
    const cur = renderedPositions[nodeId] ?? targetPositions[nodeId] ?? { x: 0, y: 0 };
    dragStateRef.current = {
      type: "node",
      nodeId,
      startClientX: e.clientX,
      startClientY: e.clientY,
      startNode: cur,
      moved: false,
    };
  };

  const handlePointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    const st = dragStateRef.current;
    if (!st) return;
    const dx = e.clientX - st.startClientX;
    const dy = e.clientY - st.startClientY;
    if (Math.hypot(dx, dy) > 3) st.moved = true;

    if (st.type === "pan") {
      setViewport((prev) => ({
        ...prev,
        x: st.startX + dx,
        y: st.startY + dy,
      }));
    } else if (st.type === "node") {
      const nextPt = {
        x: st.startNode.x + dx / viewport.scale,
        y: st.startNode.y + dy / viewport.scale,
      };
      setDragOverrides((prev) => ({ ...prev, [st.nodeId]: nextPt }));
      prevPositionsRef.current = { ...prevPositionsRef.current, [st.nodeId]: nextPt };
      setRenderedPositions((prev) => ({ ...prev, [st.nodeId]: nextPt }));
    }
  };

  const handlePointerUp = (e: React.PointerEvent<SVGSVGElement>) => {
    const st = dragStateRef.current;
    dragStateRef.current = null;
    if (svgRef.current?.hasPointerCapture(e.pointerId)) {
      svgRef.current.releasePointerCapture(e.pointerId);
    }
    if (st && st.type === "pan" && !st.moved) {
      setSelected(null);
      setIsolatedIds(null);
    }
  };

  const togglePersona = (id: string) => {
    if (selectedPersonaIds.includes(id)) {
      onChangeSelectedPersonaIds(selectedPersonaIds.filter((pid) => pid !== id));
    } else {
      onChangeSelectedPersonaIds([...selectedPersonaIds, id]);
    }
  };

  const selectOnlyPersona = (id: string) => {
    onChangeSelectedPersonaIds([id]);
  };

  const toggleNodeVisibility = (nodeId: string) => {
    setHiddenNodeIds((prev) => {
      const next = { ...prev };
      if (next[nodeId]) delete next[nodeId];
      else next[nodeId] = true;
      return next;
    });
  };

  const toggleCollapseNode = (nodeId: string) => {
    setCollapsedNodes((prev) => ({ ...prev, [nodeId]: !prev[nodeId] }));
  };

  const hideSelectedNode = () => {
    if (!selected || selected.elementType !== "node") return;
    const id = String(selected.data.id);
    if (selected.data.kind === "cluster") {
      // Hiding a cluster hides all real entities inside its subtree
      const toHide: string[] = [];
      const collect = (nid: string) => {
        const nd = projectedElements.nodes.find((n) => String(n.data.id) === nid);
        if (nd && nd.data.kind !== "cluster") toHide.push(nid);
        for (const k of fullTree.childrenMap[nid] ?? []) collect(k);
      };
      collect(id);
      if (toHide.length > 0) {
        setHiddenNodeIds((prev) => {
          const next = { ...prev };
          for (const nid of toHide) next[nid] = true;
          return next;
        });
      }
      setSelected(null);
      return;
    }
    setHiddenNodeIds((prev) => ({ ...prev, [id]: true }));
    setSelected(null);
  };

  const restoreAllNodes = () => {
    setHiddenKinds({});
    setHiddenNodeIds({});
    setCollapsedNodes({});
    setIsolatedIds(null);
  };

  const autoArrange = () => {
    setDragOverrides({});
    setIsolatedIds(null);
    window.setTimeout(() => fitToView(), 30);
  };

  const focusNeighborhood = (hops: 1 | 2) => {
    if (!selected || selected.elementType !== "node") return;
    const rootId = String(selected.data.id);
    const hood = new Set<string>([rootId]);
    let frontier = [rootId];
    for (let step = 0; step < hops; step++) {
      const next: string[] = [];
      for (const cur of frontier) {
        for (const nbr of adjacencyMap.get(cur) ?? []) {
          if (!hood.has(nbr)) {
            hood.add(nbr);
            next.push(nbr);
          }
        }
      }
      frontier = next;
    }
    setIsolatedIds(hood);
    fitToView(hood);
  };

  const resetFocus = () => {
    setIsolatedIds(null);
    fitToView();
  };

  const exportPng = () => {
    const svgEl = svgRef.current;
    if (!svgEl) return;
    const rect = svgEl.getBoundingClientRect();
    const serializer = new XMLSerializer();
    const clone = svgEl.cloneNode(true) as SVGSVGElement;
    clone.setAttribute("width", String(rect.width));
    clone.setAttribute("height", String(rect.height));
    clone.setAttribute("xmlns", "http://www.w3.org/2000/svg");

    const svgStr = serializer.serializeToString(clone);
    const blob = new Blob([svgStr], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const img = new Image();
    img.onload = () => {
      const canvas = document.createElement("canvas");
      const scale = 2;
      canvas.width = rect.width * scale;
      canvas.height = rect.height * scale;
      const ctx = canvas.getContext("2d");
      if (ctx) {
        ctx.fillStyle = "#0b0f16";
        ctx.fillRect(0, 0, canvas.width, canvas.height);
        ctx.scale(scale, scale);
        ctx.drawImage(img, 0, 0);
        const a = document.createElement("a");
        const scopeLabel =
          selectedPersonaIds.length === 1
            ? watchlist.find((w) => w.id === selectedPersonaIds[0])?.slug ?? "scoped"
            : selectedPersonaIds.length === watchlist.length
            ? "all"
            : `${selectedPersonaIds.length}-personas`;
        a.href = canvas.toDataURL("image/png");
        a.download = `security-graph-${scopeLabel}.png`;
        a.click();
      }
      URL.revokeObjectURL(url);
    };
    img.src = url;
  };

  const copyValue = (val: string) => {
    navigator.clipboard.writeText(val);
    setCopied(true);
    setTimeout(() => setCopied(false), 1600);
  };

  const hiddenFilterCount =
    activeHiddenNodeIds.length + Object.values(hiddenKinds).filter(Boolean).length;
  const hasAnyHidden = hiddenFilterCount > 0 || Object.values(collapsedNodes).some(Boolean);

  // Subtle dot-matrix grid pitch synced to camera pan/zoom
  const dotPitch = Math.max(14, Math.min(36, 24 * viewport.scale));
  const dotOffsetX = ((viewport.x % dotPitch) + dotPitch) % dotPitch;
  const dotOffsetY = ((viewport.y % dotPitch) + dotPitch) % dotPitch;

  // Lookup map of node data for fast edge rendering
  const visibleNodeMap = useMemo(() => {
    const map = new Map<string, Record<string, unknown>>();
    for (const n of visibleElements.nodes) map.set(String(n.data.id), n.data);
    return map;
  }, [visibleElements.nodes]);

  return (
    <section aria-labelledby="graph-heading" className="space-y-4">
      <div className="flex flex-col gap-3 border-b border-[rgba(196,212,232,0.12)] pb-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1
            id="graph-heading"
            className="text-[24px] font-semibold tracking-[-0.025em] text-[#e7edf5]"
          >
            Relationship graph
          </h1>
          <p className="mt-1 text-[13.5px] text-[#98a6b8]">
            Drag nodes to rearrange, scroll to zoom, hover paths to trace links, or filter personas and nodes.
          </p>
        </div>

        <div className="flex items-center gap-3 text-xs text-[#8b9ab0] tabular-nums">
          {graphData && (
            <span>
              {visibleElements.nodes.filter((n) => n.data.kind !== "cluster").length} nodes,{" "}
              {visibleElements.edges.filter((e) => !e.data.is_cluster_link).length} STIX edges
            </span>
          )}
          <select
            id="graph-layout"
            aria-label="Graph layout"
            value={layoutMode}
            onChange={(e) => {
              setDragOverrides({});
              setLayoutMode(e.target.value as LayoutMode);
            }}
            className="rounded-md border border-[rgba(196,212,232,0.14)] bg-[#131820] px-2.5 py-1.5 text-xs text-[#e7edf5] focus:border-[#5b93f5] focus:outline-none"
          >
            <option value="tree-lr">Tree (left to right)</option>
            <option value="radial">Radial</option>
          </select>
        </div>
      </div>

      {/* Scoped Persona & Query Controls */}
      <div className="flex flex-wrap items-center gap-x-5 gap-y-2.5 text-xs">
        <div className="flex flex-wrap items-center gap-x-3.5 gap-y-1.5">
          <span className="text-[#8b9ab0]">Personas</span>
          {watchlist.map((w) => {
            const checked = selectedPersonaIds.includes(w.id);
            return (
              <div key={w.id} className="inline-flex items-center gap-1.5">
                <label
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
                {watchlist.length > 1 && !(selectedPersonaIds.length === 1 && checked) && (
                  <button
                    type="button"
                    onClick={() => selectOnlyPersona(w.id)}
                    className="text-[11px] text-[#6c7a8d] hover:text-[#7aa8f8] cursor-pointer"
                    aria-label={`Show only ${w.display_name}`}
                  >
                    only
                  </button>
                )}
              </div>
            );
          })}
          {selectedPersonaIds.length < watchlist.length && (
            <button
              type="button"
              onClick={() => onChangeSelectedPersonaIds(watchlist.map((w) => w.id))}
              className="text-[#7aa8f8] hover:underline underline-offset-4 cursor-pointer"
            >
              Select all
            </button>
          )}
        </div>

        <span className="hidden sm:inline h-3.5 w-px bg-[rgba(196,212,232,0.14)]" aria-hidden="true" />

        <label className="inline-flex items-center gap-2 text-[#98a6b8]">
          <span>Confidence ≥</span>
          <input
            type="range"
            min={0}
            max={100}
            step={10}
            value={minConfidence}
            onChange={(e) => setMinConfidence(Number(e.target.value))}
            aria-label="Minimum STIX confidence"
            className="w-20 accent-[#5b93f5]"
          />
          <span className="font-mono text-[#e7edf5] w-6 tabular-nums">{minConfidence}</span>
        </label>

        <label className="inline-flex items-center gap-1.5 text-[#c3cedd] cursor-pointer select-none">
          <input
            type="checkbox"
            checked={clusterNodes}
            onChange={(e) => {
              setDragOverrides({});
              setCollapsedNodes({});
              setClusterNodes(e.target.checked);
            }}
            className="accent-[#5b93f5]"
          />
          Cluster groups
        </label>

        <label className="inline-flex items-center gap-1.5 text-[#c3cedd] cursor-pointer select-none">
          <input
            type="checkbox"
            checked={includeClaims}
            onChange={(e) => setIncludeClaims(e.target.checked)}
            className="accent-[#5b93f5]"
          />
          Claims and victims
        </label>

        <label className="inline-flex items-center gap-1.5 text-[#c3cedd] cursor-pointer select-none">
          <input
            type="checkbox"
            checked={includeOpinions}
            onChange={(e) => setIncludeOpinions(e.target.checked)}
            className="accent-[#5b93f5]"
          />
          False positives
        </label>

        {hasAnyHidden && (
          <button
            type="button"
            onClick={restoreAllNodes}
            className="ml-auto text-[#7aa8f8] hover:underline underline-offset-4 cursor-pointer"
          >
            Reset hidden
          </button>
        )}
      </div>

      {/* Quiet Node-Kind Filter Row */}
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs">
        {Object.entries(NODE_VISUALS)
          .filter(([kind]) => {
            if ((kind === "claim" || kind === "victim") && !includeClaims) return false;
            if (kind === "false_positive" && !includeOpinions) return false;
            return true;
          })
          .map(([kind, cfg]) => {
            const count = kindCounts[kind] ?? 0;
            const isHidden = !!hiddenKinds[kind];
            return (
              <button
                key={kind}
                type="button"
                aria-pressed={!isHidden}
                onClick={() => setHiddenKinds((prev) => ({ ...prev, [kind]: !prev[kind] }))}
                className={`inline-flex items-center gap-1.5 transition-opacity cursor-pointer ${
                  isHidden
                    ? "opacity-35 line-through text-[#6c7a8d]"
                    : count === 0
                    ? "opacity-45 text-[#8b9ab0]"
                    : "text-[#c3cedd] hover:text-[#e7edf5]"
                }`}
              >
                <span
                  className="h-2 w-2 rounded-full"
                  style={{ backgroundColor: cfg.accent }}
                  aria-hidden="true"
                />
                <span>{cfg.label}</span>
                <span className="font-mono text-[11px] text-[#6c7a8d] tabular-nums">({count})</span>
              </button>
            );
          })}
      </div>

      {/* Interactive Dotted-Grid Security Graph Canvas */}
      <div
        ref={stageRef}
        className="relative rounded-xl border border-[rgba(196,212,232,0.12)] bg-[#0b0f16] overflow-hidden select-none"
        style={{ height: "670px" }}
      >
        {loading && (
          <div className="absolute inset-0 z-20 flex items-center justify-center bg-[#0b0f16]/80 text-xs text-[#98a6b8]">
            Updating security graph…
          </div>
        )}
        {error && (
          <div role="alert" className="p-4 text-sm text-[#eba0a0]">
            Unable to load graph ({error}).
          </div>
        )}
        {!loading && !error && selectedPersonaIds.length === 0 && (
          <div className="absolute inset-0 z-10 flex flex-col items-center justify-center gap-3 p-6 text-center text-sm text-[#98a6b8]">
            <p>No personas selected. Check one or more personas above to load a subgraph.</p>
            <button
              type="button"
              onClick={() => onChangeSelectedPersonaIds(watchlist.map((w) => w.id))}
              className="rounded-md bg-[#5b93f5] px-3 py-1.5 text-xs font-medium text-[#0e1217] hover:bg-[#7aa8f8] cursor-pointer"
            >
              Select all personas
            </button>
          </div>
        )}
        {!loading &&
          !error &&
          selectedPersonaIds.length > 0 &&
          visibleElements.nodes.length === 0 && (
            <div className="absolute inset-0 z-10 flex flex-col items-center justify-center gap-3 p-6 text-center text-sm text-[#98a6b8]">
              <p>All loaded nodes are hidden by active filters.</p>
              <button
                type="button"
                onClick={restoreAllNodes}
                className="text-xs text-[#7aa8f8] hover:underline underline-offset-4 cursor-pointer"
              >
                Show all nodes
              </button>
            </div>
          )}

        {/* Wiz-style Floating Left Vertical Control Rail */}
        <div
          aria-label="Graph controls"
          className="absolute left-3.5 top-1/2 z-20 -translate-y-1/2 flex flex-col items-center gap-2"
        >
          <FloatingToolButton
            label="Auto-arrange tree"
            onClick={autoArrange}
            icon={<GitFork className="h-4 w-4" aria-hidden="true" />}
          />
          <FloatingToolButton
            label="Filter individual nodes"
            active={nodeFilterOpen}
            badgeCount={hiddenFilterCount}
            onClick={() => setNodeFilterOpen((o) => !o)}
            icon={<Layers className="h-4 w-4" aria-hidden="true" />}
          />
          <FloatingToolButton
            label={showEdgeLabels ? "Hide relationship labels" : "Show relationship labels"}
            active={showEdgeLabels}
            onClick={() => setShowEdgeLabels((v) => !v)}
            icon={<Tag className="h-4 w-4" aria-hidden="true" />}
          />
          <FloatingToolButton
            label="Fit graph to view"
            onClick={resetFocus}
            icon={<Crosshair className="h-4 w-4" aria-hidden="true" />}
          />
          <FloatingToolButton
            label="Zoom in"
            onClick={() => zoomBy(1.22)}
            icon={<Plus className="h-4 w-4" aria-hidden="true" />}
          />
          <FloatingToolButton
            label="Zoom out"
            onClick={() => zoomBy(0.82)}
            icon={<Minus className="h-4 w-4" aria-hidden="true" />}
          />
          <FloatingToolButton
            label="Save PNG"
            onClick={exportPng}
            icon={<Download className="h-4 w-4" aria-hidden="true" />}
          />
        </div>

        {/* Interactive SVG Canvas */}
        <svg
          ref={svgRef}
          role="img"
          aria-label="Interactive threat persona relationship graph"
          className="h-full w-full cursor-grab active:cursor-grabbing"
          onWheel={handleWheel}
          onPointerDown={handleCanvasPointerDown}
          onPointerMove={handlePointerMove}
          onPointerUp={handlePointerUp}
          onPointerCancel={handlePointerUp}
        >
          <defs>
            {/* Subtle dot-matrix grid pattern synced with viewport pan/zoom */}
            <pattern
              id="dwpt-dot-grid"
              x={dotOffsetX}
              y={dotOffsetY}
              width={dotPitch}
              height={dotPitch}
              patternUnits="userSpaceOnUse"
            >
              <circle cx="1.2" cy="1.2" r="1.1" fill="rgba(186, 204, 228, 0.14)" />
            </pattern>

            {/* Per-edge source-to-target color gradients */}
            {visibleElements.edges.map((edge) => {
              const id = String(edge.data.id);
              const sId = String(edge.data.source);
              const tId = String(edge.data.target);
              const sPos = renderedPositions[sId] ?? targetPositions[sId];
              const tPos = renderedPositions[tId] ?? targetPositions[tId];
              const sData = visibleNodeMap.get(sId);
              const tData = visibleNodeMap.get(tId);
              if (!sPos || !tPos || !sData || !tData) return null;

              const sVis = getNodePalette(sData);
              const tVis = getNodePalette(tData);
              const conn = buildCurvedConnector(sPos, sVis.radius, tPos, tVis.radius, layoutMode);

              return (
                <linearGradient
                  key={`grad-${id}`}
                  id={`grad-${id}`}
                  gradientUnits="userSpaceOnUse"
                  x1={conn.x1}
                  y1={conn.y1}
                  x2={conn.x2}
                  y2={conn.y2}
                >
                  <stop offset="0%" stopColor={sVis.accent} stopOpacity="0.88" />
                  <stop offset="100%" stopColor={tVis.accent} stopOpacity="0.88" />
                </linearGradient>
              );
            })}
          </defs>

          {/* Background dot-grid fill */}
          <rect width="100%" height="100%" fill="url(#dwpt-dot-grid)" />

          {/* World-space camera group */}
          <g transform={`translate(${viewport.x.toFixed(1)}, ${viewport.y.toFixed(1)}) scale(${viewport.scale.toFixed(4)})`}>
            {/* Layer 1: Silky Curved Connectors */}
            <g>
              {visibleElements.edges.map((edge) => {
                const id = String(edge.data.id);
                const sId = String(edge.data.source);
                const tId = String(edge.data.target);
                const sPos = renderedPositions[sId] ?? targetPositions[sId];
                const tPos = renderedPositions[tId] ?? targetPositions[tId];
                const sData = visibleNodeMap.get(sId);
                const tData = visibleNodeMap.get(tId);
                if (!sPos || !tPos || !sData || !tData) return null;

                const sVis = getNodePalette(sData);
                const tVis = getNodePalette(tData);
                const conn = buildCurvedConnector(sPos, sVis.radius, tPos, tVis.radius, layoutMode);

                const relType = String(edge.data.relationship_type ?? "");
                const isFP = Boolean(edge.data.is_false_positive);
                const isClaimed = relType === "claims-affiliation-with";
                const isSelected = selected?.elementType === "edge" && selected.data.id === id;
                const isHovered = hoveredEdgeId === id;
                const touchesHoverNode =
                  hoveredNodeId !== null && (sId === hoveredNodeId || tId === hoveredNodeId);
                const isHighlighted =
                  !highlightedNodeIds ||
                  (highlightedNodeIds.has(sId) && highlightedNodeIds.has(tId));

                const strokeDasharray = isFP
                  ? "3 4"
                  : isClaimed
                  ? "6 4"
                  : undefined;

                const activeEdge = isSelected || isHovered || touchesHoverNode;
                const isClusterLink = Boolean(edge.data.is_cluster_link);
                const showLabel = !isClusterLink && (showEdgeLabels || activeEdge);

                return (
                  <g
                    key={id}
                    className="cursor-pointer"
                    style={{
                      opacity: isHighlighted ? 1 : 0.16,
                      transition: "opacity 160ms ease",
                    }}
                    onMouseEnter={() => setHoveredEdgeId(id)}
                    onMouseLeave={() => setHoveredEdgeId((cur) => (cur === id ? null : cur))}
                    onClick={(ev) => {
                      ev.stopPropagation();
                      setSelected({ elementType: "edge", data: edge.data });
                    }}
                  >
                    {/* Wide invisible hit target for easy clicking/hovering */}
                    <path d={conn.path} fill="none" stroke="transparent" strokeWidth={14} />

                    {/* Soft glow halo when hovered or selected */}
                    {activeEdge && (
                      <path
                        d={conn.path}
                        fill="none"
                        stroke={`url(#grad-${id})`}
                        strokeWidth={5.5}
                        strokeOpacity={0.22}
                        strokeLinecap="round"
                      />
                    )}

                    {/* Main gradient cubic-bezier curve */}
                    <path
                      d={conn.path}
                      fill="none"
                      stroke={isFP ? "#6c7a8d" : `url(#grad-${id})`}
                      strokeWidth={activeEdge ? 2.4 : 1.65}
                      strokeDasharray={strokeDasharray}
                      strokeLinecap="round"
                    />

                    {/* Subtle endpoint port dots like Wiz connectors */}
                    <circle cx={conn.x1} cy={conn.y1} r={2.3} fill={sVis.accent} opacity={0.9} />
                    <circle cx={conn.x2} cy={conn.y2} r={2.3} fill={tVis.accent} opacity={0.9} />

                    {/* Crisp relationship pill shown on hover, selection, or when Labels toggle is on */}
                    {showLabel && (
                      <g transform={`translate(${conn.midX.toFixed(1)}, ${conn.midY.toFixed(1)})`}>
                        <rect
                          x={-(relType.length * 3.2 + 9)}
                          y={-9.5}
                          width={relType.length * 6.4 + 18}
                          height={19}
                          rx={9.5}
                          fill="#111722"
                          stroke={activeEdge ? "#5b93f5" : "rgba(196,212,232,0.18)"}
                          strokeWidth={1}
                        />
                        <text
                          textAnchor="middle"
                          dominantBaseline="central"
                          fill={activeEdge ? "#e7edf5" : "#98a6b8"}
                          fontSize="9.5"
                          fontFamily="IBM Plex Mono, monospace"
                        >
                          {relType}
                        </text>
                      </g>
                    )}
                  </g>
                );
              })}
            </g>

            {/* Layer 2: Wiz-style Circular Icon Nodes + Dual-Line Centered Labels */}
            <g>
              {visibleElements.nodes.map((node) => {
                const id = String(node.data.id);
                const pos = renderedPositions[id] ?? targetPositions[id];
                if (!pos) return null;

                const vis = getNodePalette(node.data);
                const primary = formatNodePrimaryLabel(node.data);
                const subtitle = formatNodeSubtitle(node.data);

                const isSelected = selected?.elementType === "node" && selected.data.id === id;
                const isHovered = hoveredNodeId === id;
                const isHighlighted = !highlightedNodeIds || highlightedNodeIds.has(id);

                const childCount = branchCounts[id] ?? 0;
                const isCollapsed = !!collapsedNodes[id];
                const showCountBadge = childCount > 0;

                return (
                  <g
                    key={id}
                    transform={`translate(${pos.x.toFixed(1)}, ${pos.y.toFixed(1)})`}
                    className="cursor-pointer"
                    style={{
                      opacity: isHighlighted ? 1 : 0.2,
                      transition: "opacity 160ms ease",
                    }}
                    onPointerDown={(e) => handleNodePointerDown(e, id)}
                    onMouseEnter={() => setHoveredNodeId(id)}
                    onMouseLeave={() => setHoveredNodeId((cur) => (cur === id ? null : cur))}
                    onClick={(ev) => {
                      ev.stopPropagation();
                      if (dragStateRef.current?.moved) return;
                      setSelected({ elementType: "node", data: node.data });
                    }}
                  >
                    <title>{String(node.data.full_value ?? node.data.label ?? id)}</title>

                    {/* Soft ambient halo on hover or selection */}
                    {(isHovered || isSelected) && (
                      <circle
                        r={vis.radius + 7}
                        fill={vis.accent}
                        fillOpacity={isSelected ? 0.2 : 0.12}
                      />
                    )}

                    {/* Outer crisp circular node shell */}
                    <circle
                      r={vis.radius}
                      fill={vis.surface}
                      stroke={isSelected ? "#e7edf5" : isHovered ? vis.ring : vis.accent}
                      strokeWidth={isSelected ? 2.4 : 1.75}
                    />

                    {/* Centered semantic vector icon */}
                    <NodeGlyph
                      data={node.data}
                      color={isSelected || isHovered ? "#eef4fc" : vis.ring}
                      size={node.data.kind === "persona" ? 21 : 17}
                    />

                    {/* Interactive Wiz-style top-right branch count / collapse badge */}
                    {showCountBadge && (
                      <g
                        transform={`translate(${(vis.radius * 0.74).toFixed(1)}, ${(-vis.radius * 0.74).toFixed(1)})`}
                        onPointerDown={(e) => e.stopPropagation()}
                        onClick={(e) => {
                          e.stopPropagation();
                          toggleCollapseNode(id);
                        }}
                      >
                        <title>
                          {isCollapsed
                            ? `Expand ${childCount} linked nodes`
                            : `Collapse ${childCount} linked nodes`}
                        </title>
                        <circle
                          r={9.5}
                          fill={isCollapsed ? vis.accent : "#17202e"}
                          stroke={vis.accent}
                          strokeWidth={1.3}
                        />
                        <text
                          textAnchor="middle"
                          dominantBaseline="central"
                          fill={isCollapsed ? "#0b0f16" : "#e7edf5"}
                          fontSize="9"
                          fontWeight="600"
                          fontFamily="IBM Plex Mono, monospace"
                        >
                          {isCollapsed ? `+${childCount}` : childCount}
                        </text>
                      </g>
                    )}

                    {/* Dual-line centered Wiz label below the node */}
                    <text
                      y={vis.radius + 16}
                      textAnchor="middle"
                      fill="#e7edf5"
                      fontSize={node.data.kind === "persona" ? "13" : "11.5"}
                      fontWeight={node.data.kind === "persona" ? "600" : "500"}
                      fontFamily={
                        primary.mono ? "IBM Plex Mono, monospace" : "IBM Plex Sans, sans-serif"
                      }
                      style={{
                        paintOrder: "stroke",
                        stroke: "#0b0f16",
                        strokeWidth: 4,
                        strokeLinejoin: "round",
                      }}
                    >
                      {primary.text}
                    </text>
                    <text
                      y={vis.radius + 31}
                      textAnchor="middle"
                      fill="#7f90a8"
                      fontSize="10"
                      fontFamily="IBM Plex Sans, sans-serif"
                      style={{
                        paintOrder: "stroke",
                        stroke: "#0b0f16",
                        strokeWidth: 3.5,
                        strokeLinejoin: "round",
                      }}
                    >
                      {subtitle}
                    </text>
                  </g>
                );
              })}
            </g>
          </g>
        </svg>

        {/* Left-docked Granular Node Filter Drawer (opens beside floating control rail) */}
        {nodeFilterOpen && graphData && graphData.nodes.length > 0 && (
          <aside
            aria-label="Filter individual nodes"
            className="absolute top-3 left-14 bottom-3 z-20 flex w-[300px] max-w-[calc(100%-4.5rem)] flex-col rounded-lg border border-[rgba(196,212,232,0.16)] bg-[#131820]/96 p-3.5 backdrop-blur-sm"
            style={{ boxShadow: "var(--shadow-drawer)" }}
          >
            <div className="flex items-center justify-between gap-2 border-b border-[rgba(196,212,232,0.09)] pb-2.5">
              <h2 className="text-xs font-semibold text-[#e7edf5]">Filter nodes</h2>
              <div className="flex items-center gap-2 text-[11px]">
                {hasAnyHidden && (
                  <button
                    type="button"
                    onClick={restoreAllNodes}
                    className="text-[#7aa8f8] hover:underline underline-offset-4 cursor-pointer"
                  >
                    Show all
                  </button>
                )}
                <button
                  type="button"
                  aria-label="Close node filter"
                  onClick={() => setNodeFilterOpen(false)}
                  className="rounded p-1 text-[#98a6b8] hover:bg-[#19202b] hover:text-[#e7edf5] cursor-pointer"
                >
                  <X className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            </div>

            <div className="relative mt-2.5">
              <Search
                className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#6c7a8d]"
                aria-hidden="true"
              />
              <input
                type="search"
                value={nodeFilterSearch}
                onChange={(e) => setNodeFilterSearch(e.target.value)}
                placeholder="Search nodes…"
                aria-label="Search nodes to filter"
                className="w-full rounded border border-[rgba(196,212,232,0.12)] bg-[#0b0f16] py-1 pl-8 pr-2.5 text-xs text-[#e7edf5] placeholder:text-[#6c7a8d] focus:border-[#5b93f5] focus:outline-none"
              />
            </div>

            <div className="mt-3 flex-1 overflow-y-auto space-y-3.5 pr-1">
              {groupedFilterNodes.map((group) => {
                const kindHidden = !!hiddenKinds[group.kind];
                return (
                  <div key={group.kind} className="space-y-1.5">
                    <div className="flex items-center justify-between text-[11px] font-medium text-[#8b9ab0]">
                      <span className="inline-flex items-center gap-1.5">
                        <span
                          className="h-2 w-2 rounded-full"
                          style={{ backgroundColor: group.color }}
                          aria-hidden="true"
                        />
                        {group.title} ({group.items.length})
                      </span>
                      <button
                        type="button"
                        onClick={() =>
                          setHiddenKinds((prev) => ({ ...prev, [group.kind]: !prev[group.kind] }))
                        }
                        className="text-[#7aa8f8] hover:underline underline-offset-4 cursor-pointer"
                      >
                        {kindHidden ? "Show group" : "Hide group"}
                      </button>
                    </div>
                    <ul className="space-y-1 list-none">
                      {group.items.map((item) => {
                        const checked = !kindHidden && !hiddenNodeIds[item.id];
                        return (
                          <li key={item.id}>
                            <label className="flex items-start gap-2 rounded px-1.5 py-1 text-xs text-[#c3cedd] hover:bg-[#19202b] cursor-pointer">
                              <input
                                type="checkbox"
                                checked={checked}
                                disabled={kindHidden}
                                onChange={() => toggleNodeVisibility(item.id)}
                                className="mt-0.5 h-3.5 w-3.5 shrink-0 accent-[#5b93f5] cursor-pointer"
                              />
                              <span
                                className={`break-words [overflow-wrap:anywhere] leading-snug ${
                                  !checked ? "text-[#6c7a8d] line-through" : ""
                                }`}
                                translate="no"
                              >
                                {item.label}
                              </span>
                            </label>
                          </li>
                        );
                      })}
                    </ul>
                  </div>
                );
              })}
            </div>
          </aside>
        )}

        {/* Right-docked Selected Element Inspector Drawer */}
        {selected && (
          <aside
            aria-label="Selected graph element"
            className="absolute top-3 right-3 bottom-3 z-20 w-[340px] max-w-[calc(100%-1.5rem)] rounded-lg border border-[rgba(196,212,232,0.16)] bg-[#131820]/96 p-4 overflow-y-auto space-y-3.5 backdrop-blur-sm"
            style={{ boxShadow: "var(--shadow-drawer)" }}
          >
            <div className="flex items-start justify-between gap-2 border-b border-[rgba(196,212,232,0.09)] pb-3">
              <div className="min-w-0">
                <div className="font-mono text-[11px] text-[#7aa8f8]" translate="no">
                  {selected.elementType === "node"
                    ? String(selected.data.stix_type ?? selected.data.kind)
                    : String(selected.data.relationship_type)}
                </div>
                <h2
                  className="mt-0.5 text-[15px] font-semibold text-[#e7edf5] break-words [overflow-wrap:anywhere]"
                  translate="no"
                >
                  {selected.elementType === "node"
                    ? String(selected.data.full_value ?? selected.data.label)
                    : String(selected.data.relationship_type)}
                </h2>
                <div
                  className="mt-1 font-mono text-[10.5px] text-[#6c7a8d] break-all"
                  translate="no"
                >
                  {String(selected.data.id)}
                </div>
              </div>
              <button
                type="button"
                aria-label="Close inspector"
                onClick={() => setSelected(null)}
                className="rounded p-1 text-[#98a6b8] hover:bg-[#19202b] hover:text-[#e7edf5] cursor-pointer shrink-0"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>

            {selected.elementType === "node" && (
              <div className="flex flex-wrap gap-2 text-xs">
                {selected.data.kind === "cluster" && (
                  <button
                    type="button"
                    onClick={() => toggleCollapseNode(String(selected.data.id))}
                    className="rounded border border-[rgba(196,212,232,0.14)] bg-[#19202b] px-2.5 py-1 text-[#e7edf5] hover:border-[#5b93f5] cursor-pointer"
                  >
                    {collapsedNodes[String(selected.data.id)] ? "Expand branch" : "Collapse branch"}
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => focusNeighborhood(1)}
                  className="rounded border border-[rgba(196,212,232,0.14)] bg-[#19202b] px-2.5 py-1 text-[#e7edf5] hover:border-[#5b93f5] cursor-pointer"
                >
                  1-hop focus
                </button>
                <button
                  type="button"
                  onClick={() => focusNeighborhood(2)}
                  className="rounded border border-[rgba(196,212,232,0.14)] bg-[#19202b] px-2.5 py-1 text-[#e7edf5] hover:border-[#5b93f5] cursor-pointer"
                >
                  2-hop focus
                </button>
                <button
                  type="button"
                  onClick={resetFocus}
                  className="rounded border border-[rgba(196,212,232,0.14)] bg-[#19202b] px-2.5 py-1 text-[#98a6b8] hover:text-[#e7edf5] cursor-pointer"
                >
                  Reset
                </button>
                <button
                  type="button"
                  onClick={hideSelectedNode}
                  className="inline-flex items-center gap-1 rounded border border-[rgba(196,212,232,0.14)] bg-[#19202b] px-2.5 py-1 text-[#c3cedd] hover:border-[#d96b6b] hover:text-[#eba0a0] cursor-pointer"
                >
                  <EyeOff className="h-3 w-3" aria-hidden="true" />
                  {selected.data.kind === "cluster" ? "Hide cluster" : "Hide node"}
                </button>
                {selected.data.full_value ? (
                  <button
                    type="button"
                    onClick={() => copyValue(String(selected.data.full_value))}
                    className="inline-flex items-center gap-1 rounded border border-[rgba(196,212,232,0.14)] bg-[#19202b] px-2.5 py-1 text-[#e7edf5] hover:border-[#5b93f5] cursor-pointer"
                  >
                    {copied ? (
                      <>
                        <Check className="h-3 w-3 text-[#7ee2a8]" aria-hidden="true" /> Copied
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3" aria-hidden="true" /> Copy value
                      </>
                    )}
                  </button>
                ) : null}
                {selected.data.kind === "persona" && selected.data.slug ? (
                  <button
                    type="button"
                    onClick={() => onOpenDossier(String(selected.data.slug))}
                    className="rounded bg-[#5b93f5] px-2.5 py-1 font-medium text-[#0e1217] hover:bg-[#7aa8f8] cursor-pointer"
                  >
                    Open dossier
                  </button>
                ) : null}
              </div>
            )}

            <div className="flex flex-wrap items-center gap-3">
              {selected.data.wep_label ? (
                <ConfidenceIndicator
                  confidence={
                    typeof selected.data.confidence === "number" ? selected.data.confidence : null
                  }
                  wep={String(selected.data.wep_label)}
                />
              ) : null}
              {selected.data.credibility_verdict ? (
                <CredibilityIndicator verdict={String(selected.data.credibility_verdict)} />
              ) : null}
            </div>

            {selected.data.rationale || selected.data.summary || selected.data.notes ? (
              <p className="text-xs leading-relaxed text-[#c3cedd]">
                {String(selected.data.rationale ?? selected.data.summary ?? selected.data.notes)}
              </p>
            ) : null}

            {selected.data.start_time || selected.data.stop_time ? (
              <div className="text-xs text-[#8b9ab0] tabular-nums">
                Observed {formatLocaleDate(String(selected.data.start_time ?? ""))} to{" "}
                {formatLocaleDate(String(selected.data.stop_time ?? ""))}
              </div>
            ) : null}

            <ReferenceLinks
              refs={
                (selected.data.external_references as ExternalReference[]) ??
                (selected.data.gti_references as ExternalReference[]) ??
                []
              }
            />
          </aside>
        )}
      </div>
    </section>
  );
}

function FloatingToolButton({
  label,
  icon,
  active,
  badgeCount,
  onClick,
}: {
  label: string;
  icon: React.ReactNode;
  active?: boolean;
  badgeCount?: number;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      title={label}
      aria-label={label}
      aria-pressed={active}
      onClick={onClick}
      className={`relative flex h-9 w-9 items-center justify-center rounded-full border transition-colors cursor-pointer ${
        active
          ? "border-[#5b93f5] bg-[#1a263a] text-[#e7edf5]"
          : "border-[rgba(196,212,232,0.16)] bg-[#131820]/95 text-[#98a6b8] hover:border-[rgba(196,212,232,0.3)] hover:bg-[#19202b] hover:text-[#e7edf5]"
      }`}
      style={{ boxShadow: "var(--shadow-card)" }}
    >
      {icon}
      {badgeCount && badgeCount > 0 ? (
        <span className="absolute -top-1 -right-1 flex h-4 min-w-[16px] items-center justify-center rounded-full bg-[#5b93f5] px-1 font-mono text-[10px] font-semibold text-[#0b0f16] tabular-nums">
          {badgeCount}
        </span>
      ) : null}
    </button>
  );
}
