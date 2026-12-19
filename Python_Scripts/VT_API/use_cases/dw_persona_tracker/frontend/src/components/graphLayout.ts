export type LayoutMode = "tree-lr" | "radial";

export interface RawGraphNode {
  data: Record<string, unknown>;
}

export interface RawGraphEdge {
  data: Record<string, unknown>;
}

export interface Point {
  x: number;
  y: number;
}

export interface NodeVisualMeta {
  label: string;
  accent: string;
  surface: string;
  ring: string;
  sortRank: number;
  radius: number;
}

// Wiz-inspired dark security graph palette calibrated for #0b0f16 dotted canvas
export const NODE_VISUALS: Record<string, NodeVisualMeta> = {
  persona: {
    label: "Persona",
    accent: "#5b93f5",
    surface: "#142138",
    ring: "#8cb4fa",
    sortRank: 0,
    radius: 25,
  },
  ecosystem: {
    label: "Ecosystem",
    accent: "#8b8cf8",
    surface: "#1c1d38",
    ring: "#b4b5fc",
    sortRank: 1,
    radius: 22,
  },
  platform: {
    label: "Platform",
    accent: "#e5a54b",
    surface: "#292013",
    ring: "#f2c57c",
    sortRank: 2,
    radius: 21,
  },
  identifier: {
    label: "Identifier",
    accent: "#2ec4b6",
    surface: "#11282a",
    ring: "#73e0d6",
    sortRank: 3,
    radius: 21,
  },
  claim: {
    label: "Claim",
    accent: "#3ecf8e",
    surface: "#122921",
    ring: "#7ce3b4",
    sortRank: 4,
    radius: 21,
  },
  victim: {
    label: "Victim",
    accent: "#e86a7c",
    surface: "#2b161c",
    ring: "#f49eab",
    sortRank: 5,
    radius: 21,
  },
  false_positive: {
    label: "False positive",
    accent: "#7b8a9e",
    surface: "#191f28",
    ring: "#a2b0c2",
    sortRank: 6,
    radius: 20,
  },
};

const CLUSTER_VISUALS: Record<string, NodeVisualMeta> = {
  forums: {
    label: "Forums",
    accent: "#e5a54b",
    surface: "#261e12",
    ring: "#f2c57c",
    sortRank: 2,
    radius: 22,
  },
  forum_site: {
    label: "Dark-web forum",
    accent: "#e5a54b",
    surface: "#261e12",
    ring: "#f2c57c",
    sortRank: 2,
    radius: 21,
  },
  telegram: {
    label: "Telegram",
    accent: "#38bdf8",
    surface: "#112433",
    ring: "#7dd3fc",
    sortRank: 3,
    radius: 22,
  },
  messaging: {
    label: "Messaging",
    accent: "#2ec4b6",
    surface: "#11282a",
    ring: "#73e0d6",
    sortRank: 3,
    radius: 22,
  },
  wallets: {
    label: "Crypto wallets",
    accent: "#a78bfa",
    surface: "#1f1a36",
    ring: "#c4b5fd",
    sortRank: 3,
    radius: 22,
  },
  infrastructure: {
    label: "Web & email",
    accent: "#60a5fa",
    surface: "#152338",
    ring: "#93c5fd",
    sortRank: 3,
    radius: 22,
  },
  claims: {
    label: "Claims",
    accent: "#3ecf8e",
    surface: "#122921",
    ring: "#7ce3b4",
    sortRank: 4,
    radius: 22,
  },
};

const IDENTIFIER_RANK: Record<string, number> = {
  tox_id: 0,
  session_id: 1,
  telegram_channel_id: 2,
  telegram_handle: 3,
  forum_account: 4,
  email: 5,
  crypto_wallet: 6,
  domain: 7,
};

const VERDICT_RANK: Record<string, number> = {
  Verified: 0,
  Plausible: 1,
  Disputed_or_Recycled: 2,
  Unlikely_Hyperbolic: 3,
  Debunked_Hoax: 4,
  Judgment_Withheld: 5,
};

export function getNodePalette(data: Record<string, unknown>): NodeVisualMeta {
  const kind = String(data.kind ?? "identifier");
  if (kind === "cluster") {
    const cType = String(data.cluster_type ?? "forums");
    return CLUSTER_VISUALS[cType] ?? CLUSTER_VISUALS.forums;
  }

  const base = NODE_VISUALS[kind] ?? NODE_VISUALS.identifier;
  if (kind === "claim") {
    const verdict = String(data.credibility_verdict ?? "");
    if (verdict === "Unlikely_Hyperbolic" || verdict === "Debunked_Hoax") {
      return {
        ...base,
        accent: "#e86a7c",
        surface: "#2b161c",
        ring: "#f49eab",
      };
    }
    if (verdict === "Disputed_or_Recycled" || verdict === "Plausible") {
      return {
        ...base,
        accent: "#e5a54b",
        surface: "#292013",
        ring: "#f2c57c",
      };
    }
  }
  return base;
}

export function formatNodePrimaryLabel(data: Record<string, unknown>): {
  text: string;
  mono: boolean;
} {
  const kind = String(data.kind ?? "");
  if (kind === "cluster") {
    return { text: String(data.label ?? "Cluster"), mono: false };
  }

  const identType = String(data.identifier_type ?? "");
  const full = String(data.full_value ?? data.label ?? data.id ?? "");

  if (kind === "identifier" && (identType === "tox_id" || identType === "session_id")) {
    if (full.length > 20) {
      return { text: `${full.slice(0, 10)}…${full.slice(-6)}`, mono: true };
    }
    return { text: full, mono: true };
  }

  if (kind === "identifier" && identType === "telegram_channel_id") {
    const match = full.match(/\(([^)]+)\)/);
    if (match) {
      const inner = match[1].replace(/\s*—.*$/, "").trim();
      return { text: inner.length > 28 ? `${inner.slice(0, 27)}…` : inner, mono: false };
    }
  }

  if (kind === "identifier" && identType === "forum_account") {
    const parts = full.split("::");
    if (parts.length === 2) {
      const handle = parts[1].trim();
      return { text: handle.length > 28 ? `${handle.slice(0, 27)}…` : handle, mono: false };
    }
  }

  if (kind === "false_positive") {
    const cleaned = full.replace(/^\[FP\]\s*/i, "");
    return { text: cleaned.length > 28 ? `${cleaned.slice(0, 27)}…` : cleaned, mono: false };
  }

  const trimmed = full.length > 30 ? `${full.slice(0, 29)}…` : full;
  return { text: trimmed, mono: false };
}

export function formatNodeSubtitle(data: Record<string, unknown>): string {
  const kind = String(data.kind ?? "");
  if (kind === "cluster") {
    return String(data.cluster_subtitle ?? "Category cluster");
  }
  if (kind === "persona") return "Threat actor";
  if (kind === "ecosystem") return "Threat cluster";
  if (kind === "platform") {
    const pt = String(data.platform_type ?? "");
    if (pt === "darkweb_forum") return "Dark-web forum";
    if (pt === "encrypted_messenger") return "Encrypted messenger";
    if (pt === "telegram") return "Telegram";
    return "Platform";
  }
  if (kind === "identifier") {
    const it = String(data.identifier_type ?? "");
    const plat = data.platform ? String(data.platform) : "";
    if (it === "tox_id") return "Tox ID";
    if (it === "session_id") return "Session ID";
    if (it === "telegram_channel_id") return "Telegram channel";
    if (it === "telegram_handle") return "Telegram handle";
    if (it === "forum_account") return plat || "Forum account";
    if (it === "email") return "Email";
    if (it === "crypto_wallet") return "Crypto wallet";
    return "Identifier";
  }
  if (kind === "claim") {
    const verdict = String(data.credibility_verdict ?? "");
    const vLabel =
      verdict === "Verified"
        ? "Verified"
        : verdict === "Plausible"
        ? "Plausible"
        : verdict === "Disputed_or_Recycled"
        ? "Disputed"
        : verdict === "Unlikely_Hyperbolic"
        ? "Hyperbolic"
        : verdict === "Debunked_Hoax"
        ? "Debunked"
        : "Claim";
    return `${vLabel} claim`;
  }
  if (kind === "victim") {
    const sector = data.sector ? String(data.sector) : "";
    const region = data.region_iso2 ? String(data.region_iso2) : "";
    if (sector && region) return `${sector} (${region})`;
    return sector || region || "Claimed victim";
  }
  if (kind === "false_positive") return "Disambiguated false positive";
  return kind;
}

function normalizePlatformKey(name: string): string {
  return name.toLowerCase().replace(/\[\.\]/g, ".").replace(/[^a-z0-9.]+/g, "").trim();
}

function extractForumSiteName(nodeData: Record<string, unknown>): string {
  if (nodeData.platform && String(nodeData.platform).trim()) {
    return String(nodeData.platform).trim();
  }
  const full = String(nodeData.full_value ?? nodeData.label ?? "");
  if (full.includes("::")) {
    return full.split("::")[0].trim();
  }
  return "Dark-web forum";
}

/**
 * Pure visual projection layer that organizes flat Persona->Entity edges into hierarchical
 * clusters without mutating the underlying STIX 2.1 data or exports.
 *
 * Examples:
 * - `PhantomBroker99 -> Forums -> example-forum[.]local -> PhantomBroker99 (uid:1001)`
 * - `PhantomBroker99 -> Forums -> alt-forum[.]local -> PB99_Sales (uid:2042)`
 * - `PhantomBroker99 -> Messaging -> 0000000000…000001 (Tox ID)`
 * - `PhantomBroker99 -> Telegram -> t[.]me/pb99_channel, @pb99_sales, …`
 * - `Persona -> Claims -> Claim -> Victim`
 */
export function applyGraphClustering(
  nodes: RawGraphNode[],
  edges: RawGraphEdge[]
): { nodes: RawGraphNode[]; edges: RawGraphEdge[] } {
  const personaIds = new Set(
    nodes.filter((n) => n.data.kind === "persona").map((n) => String(n.data.id))
  );
  if (personaIds.size === 0) return { nodes, edges };

  const nodeById = new Map<string, RawGraphNode>();
  for (const n of nodes) nodeById.set(String(n.data.id), n);

  const outNodes = new Map<string, RawGraphNode>();
  for (const n of nodes) outNodes.set(String(n.data.id), n);

  const outEdges: RawGraphEdge[] = [];
  const addedEdgeIds = new Set<string>();

  const pushEdge = (edge: RawGraphEdge) => {
    const id = String(edge.data.id);
    if (!addedEdgeIds.has(id)) {
      addedEdgeIds.add(id);
      outEdges.push(edge);
    }
  };

  // Index existing explicit Platform nodes per persona so we reuse e.g. `forum[.]exploit[.]in`
  // instead of duplicating it with a synthetic forum-site cluster.
  const personaPlatformByNormKey = new Map<string, Map<string, string>>();
  for (const pid of personaIds) personaPlatformByNormKey.set(pid, new Map());

  for (const e of edges) {
    const s = String(e.data.source);
    const t = String(e.data.target);
    const pid = personaIds.has(s) ? s : personaIds.has(t) ? t : null;
    if (!pid) continue;
    const otherId = pid === s ? t : s;
    const other = nodeById.get(otherId);
    if (other?.data.kind === "platform") {
      const key = normalizePlatformKey(
        String(other.data.domain_defanged ?? other.data.label ?? "")
      );
      if (key) personaPlatformByNormKey.get(pid)!.set(key, otherId);
    }
  }

  // Helper to ensure a category cluster node exists under a Persona
  const ensureCluster = (
    pid: string,
    clusterKey: string,
    label: string,
    clusterType: string,
    subtitle: string,
    memberIds: string[],
    parentId: string = pid,
    relLabel: string = "category"
  ): string => {
    const cid = `cluster--${pid}--${clusterKey}`;
    const existing = outNodes.get(cid);
    if (!existing) {
      outNodes.set(cid, {
        data: {
          id: cid,
          label,
          kind: "cluster",
          stix_type: "x-dwpt-cluster",
          cluster_type: clusterType,
          cluster_subtitle: subtitle,
          summary: `${label} branch grouped for visual triage. Underlying STIX 2.1 edges remain unchanged on leaf links.`,
          member_ids: [...memberIds],
          owner_persona_id: pid,
        },
      });
    } else {
      const cur = (existing.data.member_ids as string[]) ?? [];
      for (const mid of memberIds) {
        if (!cur.includes(mid)) cur.push(mid);
      }
      existing.data.member_ids = cur;
    }

    pushEdge({
      data: {
        id: `rel--${parentId}--${cid}`,
        source: parentId,
        target: cid,
        relationship_type: relLabel,
        is_cluster_link: true,
        is_false_positive: false,
      },
    });
    return cid;
  };

  // Pre-count nodes per category per persona so we know when to group
  for (const e of edges) {
    const s = String(e.data.source);
    const t = String(e.data.target);
    const sIsPersona = personaIds.has(s);
    const tIsPersona = personaIds.has(t);

    // Keep non-persona-incident edges (e.g. Claim -> Victim `targets`) untouched
    if (!sIsPersona && !tIsPersona) {
      pushEdge(e);
      continue;
    }
    if (sIsPersona && tIsPersona) {
      pushEdge(e);
      continue;
    }

    const pid = sIsPersona ? s : t;
    const otherId = sIsPersona ? t : s;
    const other = nodeById.get(otherId);
    if (!other) {
      pushEdge(e);
      continue;
    }

    const kind = String(other.data.kind ?? "");
    const identType = String(other.data.identifier_type ?? "");
    const platType = String(other.data.platform_type ?? "");

    // Keep Ecosystems & False Positives directly connected to Persona with their distinct dashed/dotted styling
    if (kind === "ecosystem" || kind === "false_positive") {
      pushEdge(e);
      continue;
    }

    // 1. Dark-web Forum platforms -> Persona -> Forums -> [Platform]
    if (kind === "platform" && platType === "darkweb_forum") {
      const forumsHub = ensureCluster(
        pid,
        "forums",
        "Forums",
        "forums",
        "Dark-web forums",
        [otherId],
        pid,
        "active-on"
      );
      pushEdge({
        data: {
          ...e.data,
          id: `clustered--${String(e.data.id)}`,
          source: forumsHub,
          target: otherId,
        },
      });
      continue;
    }

    // 2. Forum accounts -> Persona -> Forums -> [Forum Site] -> [Account]
    if (kind === "identifier" && identType === "forum_account") {
      const siteName = extractForumSiteName(other.data);
      const normKey = normalizePlatformKey(siteName);
      const forumsHub = ensureCluster(
        pid,
        "forums",
        "Forums",
        "forums",
        "Dark-web forums",
        [otherId],
        pid,
        "active-on"
      );

      // Reuse an existing STIX Platform node for this forum if present; else synthesize a forum site hub
      const existingPlatformId = personaPlatformByNormKey.get(pid)?.get(normKey);
      let siteNodeId: string;
      if (existingPlatformId) {
        siteNodeId = existingPlatformId;
      } else {
        siteNodeId = ensureCluster(
          pid,
          `forum-site--${normKey || "unknown"}`,
          siteName,
          "forum_site",
          "Dark-web forum",
          [otherId],
          forumsHub,
          "platform"
        );
      }

      pushEdge({
        data: {
          ...e.data,
          id: `clustered--${String(e.data.id)}`,
          source: siteNodeId,
          target: otherId,
        },
      });
      continue;
    }

    // 3. Telegram handles & channels -> Persona -> Telegram -> [Handles & Channels]
    if (
      (kind === "identifier" &&
        (identType === "telegram_channel_id" || identType === "telegram_handle")) ||
      (kind === "platform" && platType === "telegram")
    ) {
      const tgHub = ensureCluster(
        pid,
        "telegram",
        "Telegram",
        "telegram",
        "Channels & handles",
        [otherId],
        pid,
        "operates"
      );
      pushEdge({
        data: {
          ...e.data,
          id: `clustered--${String(e.data.id)}`,
          source: tgHub,
          target: otherId,
        },
      });
      continue;
    }

    // 4. Encrypted Messengers (Tox, Session, etc.) -> Persona -> Messaging -> [IDs]
    if (
      (kind === "identifier" && (identType === "tox_id" || identType === "session_id")) ||
      (kind === "platform" && platType === "encrypted_messenger")
    ) {
      const msgHub = ensureCluster(
        pid,
        "messaging",
        "Messaging",
        "messaging",
        "Encrypted messengers",
        [otherId],
        pid,
        "uses"
      );
      pushEdge({
        data: {
          ...e.data,
          id: `clustered--${String(e.data.id)}`,
          source: msgHub,
          target: otherId,
        },
      });
      continue;
    }

    // 5. Crypto wallets -> Persona -> Crypto wallets
    if (kind === "identifier" && identType === "crypto_wallet") {
      const walletHub = ensureCluster(
        pid,
        "wallets",
        "Crypto wallets",
        "wallets",
        "Payment addresses",
        [otherId],
        pid,
        "uses"
      );
      pushEdge({
        data: {
          ...e.data,
          id: `clustered--${String(e.data.id)}`,
          source: walletHub,
          target: otherId,
        },
      });
      continue;
    }

    // 6. Email / Domain / other identifiers -> Persona -> Web & email
    if (kind === "identifier") {
      const infraHub = ensureCluster(
        pid,
        "infrastructure",
        "Web & email",
        "infrastructure",
        "Identifiers",
        [otherId],
        pid,
        "uses"
      );
      pushEdge({
        data: {
          ...e.data,
          id: `clustered--${String(e.data.id)}`,
          source: infraHub,
          target: otherId,
        },
      });
      continue;
    }

    // 7. Claims -> Persona -> Claims -> [Claim] (-> [Victim])
    if (kind === "claim") {
      const claimsHub = ensureCluster(
        pid,
        "claims",
        "Claims",
        "claims",
        "Attributed claims",
        [otherId],
        pid,
        "claims"
      );
      pushEdge({
        data: {
          ...e.data,
          id: `clustered--${String(e.data.id)}`,
          source: sIsPersona ? claimsHub : otherId,
          target: sIsPersona ? otherId : claimsHub,
        },
      });
      continue;
    }

    pushEdge(e);
  }

  return {
    nodes: Array.from(outNodes.values()),
    edges: outEdges,
  };
}

function compareTreeNodes(a: Record<string, unknown>, b: Record<string, unknown>): number {
  const kindA = String(a.kind ?? "");
  const kindB = String(b.kind ?? "");
  const rankA = getNodePalette(a).sortRank;
  const rankB = getNodePalette(b).sortRank;
  if (rankA !== rankB) return rankA - rankB;

  if (kindA === "cluster" && kindB === "cluster") {
    const order = ["forums", "forum_site", "telegram", "messaging", "wallets", "infrastructure", "claims"];
    const iA = order.indexOf(String(a.cluster_type ?? ""));
    const iB = order.indexOf(String(b.cluster_type ?? ""));
    if (iA !== iB) return (iA === -1 ? 99 : iA) - (iB === -1 ? 99 : iB);
  }

  if (kindA === "identifier") {
    const hopA = typeof a.pivot_hop === "number" ? a.pivot_hop : 99;
    const hopB = typeof b.pivot_hop === "number" ? b.pivot_hop : 99;
    if (hopA !== hopB) return hopA - hopB;
    const typeA = IDENTIFIER_RANK[String(a.identifier_type ?? "")] ?? 99;
    const typeB = IDENTIFIER_RANK[String(b.identifier_type ?? "")] ?? 99;
    if (typeA !== typeB) return typeA - typeB;
  }

  if (kindA === "claim") {
    const vA = VERDICT_RANK[String(a.credibility_verdict ?? "")] ?? 99;
    const vB = VERDICT_RANK[String(b.credibility_verdict ?? "")] ?? 99;
    if (vA !== vB) return vA - vB;
  }

  return String(a.label ?? "").localeCompare(String(b.label ?? ""));
}

export interface ComputedLayout {
  positions: Record<string, Point>;
  childrenMap: Record<string, string[]>;
  parentMap: Record<string, string | null>;
  roots: string[];
}

/**
 * Computes Wiz-style left-to-right hierarchical tree positions with crisp vertical rhythm
 * for circular icon nodes + 2-line centered labels beneath each circle.
 */
export function computeGraphLayout(
  nodes: RawGraphNode[],
  edges: RawGraphEdge[],
  watchlistOrder: string[],
  mode: LayoutMode,
  clustered: boolean
): ComputedLayout {
  const nodeById = new Map<string, Record<string, unknown>>();
  for (const n of nodes) nodeById.set(String(n.data.id), n.data);

  const adj = new Map<string, Set<string>>();
  for (const id of nodeById.keys()) adj.set(id, new Set());
  for (const e of edges) {
    const s = String(e.data.source);
    const t = String(e.data.target);
    if (adj.has(s) && adj.has(t)) {
      adj.get(s)!.add(t);
      adj.get(t)!.add(s);
    }
  }

  const orderIndex = new Map(watchlistOrder.map((id, idx) => [id, idx]));
  const personaRoots = nodes
    .filter((n) => n.data.kind === "persona")
    .map((n) => String(n.data.id))
    .sort((a, b) => (orderIndex.get(a) ?? 999) - (orderIndex.get(b) ?? 999));

  const visited = new Set<string>();
  const childrenMap: Record<string, string[]> = {};
  const parentMap: Record<string, string | null> = {};
  const depthMap = new Map<string, number>();
  const roots: string[] = [];

  const bfsFromRoots = (seedRoots: string[]) => {
    const queue: string[] = [];
    for (const r of seedRoots) {
      if (visited.has(r)) continue;
      visited.add(r);
      depthMap.set(r, 0);
      childrenMap[r] = [];
      parentMap[r] = null;
      roots.push(r);
      queue.push(r);
    }
    while (queue.length > 0) {
      const cur = queue.shift()!;
      const curDepth = depthMap.get(cur) ?? 0;
      const neighbors = Array.from(adj.get(cur) ?? [])
        .filter((nid) => !visited.has(nid))
        .sort((a, b) => compareTreeNodes(nodeById.get(a)!, nodeById.get(b)!));

      for (const nxt of neighbors) {
        if (visited.has(nxt)) continue;
        visited.add(nxt);
        depthMap.set(nxt, curDepth + 1);
        childrenMap[nxt] = [];
        parentMap[nxt] = cur;
        childrenMap[cur].push(nxt);
        queue.push(nxt);
      }
    }
  };

  if (personaRoots.length > 0) {
    bfsFromRoots(personaRoots);
  }

  const remaining = Array.from(nodeById.keys())
    .filter((id) => !visited.has(id))
    .sort((a, b) => {
      const degDiff = (adj.get(b)?.size ?? 0) - (adj.get(a)?.size ?? 0);
      if (degDiff !== 0) return degDiff;
      return compareTreeNodes(nodeById.get(a)!, nodeById.get(b)!);
    });
  for (const r of remaining) {
    if (!visited.has(r)) bfsFromRoots([r]);
  }

  const positions: Record<string, Point> = {};

  if (mode === "radial") {
    const RING_STEP = clustered ? 195 : 235;
    let offsetX = 0;

    const placeRadial = (
      nodeId: string,
      cx: number,
      cy: number,
      startAngle: number,
      endAngle: number,
      depth: number
    ) => {
      const kids = childrenMap[nodeId] ?? [];
      if (kids.length === 0) return;

      const span = endAngle - startAngle;
      const step = span / kids.length;
      const radius = depth * RING_STEP;

      kids.forEach((kidId, idx) => {
        const a0 = startAngle + idx * step;
        const a1 = a0 + step;
        const mid = (a0 + a1) / 2;
        positions[kidId] = {
          x: cx + Math.cos(mid) * radius,
          y: cy + Math.sin(mid) * radius,
        };
        placeRadial(kidId, cx, cy, a0, a1, depth + 1);
      });
    };

    roots.forEach((rootId, idx) => {
      const centerX = offsetX;
      const centerY = 0;
      positions[rootId] = { x: centerX, y: centerY };
      placeRadial(rootId, centerX, centerY, -Math.PI / 2, (3 * Math.PI) / 2, 1);
      offsetX += idx === 0 ? 920 : 900;
    });

    return { positions, childrenMap, parentMap, roots };
  }

  // Default: Wiz-style Left-to-Right Curved Tree
  const COL_GAP = clustered ? 275 : 380;
  const ROW_GAP = 88;
  const GROUP_GAP = 22;
  const SUBTREE_GAP = 88;

  let cursorY = 0;

  const placeSubtree = (nodeId: string): number => {
    const depth = depthMap.get(nodeId) ?? 0;
    const kids = childrenMap[nodeId] ?? [];
    const x = depth * COL_GAP;

    if (kids.length === 0) {
      const y = cursorY;
      cursorY += ROW_GAP;
      positions[nodeId] = { x, y };
      return y;
    }

    const childYs: number[] = [];
    let prevKey: string | null = null;
    for (const kidId of kids) {
      const kd = nodeById.get(kidId);
      const groupKey =
        kd?.kind === "cluster"
          ? `cluster:${String(kd.cluster_type ?? "")}`
          : String(kd?.kind ?? "");
      if (prevKey !== null && groupKey !== prevKey) {
        cursorY += GROUP_GAP;
      }
      childYs.push(placeSubtree(kidId));
      prevKey = groupKey;
    }

    const midY = (childYs[0] + childYs[childYs.length - 1]) / 2;
    positions[nodeId] = { x, y: midY };
    return midY;
  };

  roots.forEach((rootId, idx) => {
    if (idx > 0) cursorY += SUBTREE_GAP;
    placeSubtree(rootId);
  });

  return { positions, childrenMap, parentMap, roots };
}

/**
 * Generates an organic Wiz-style horizontal cubic-bezier S-curve between two circular nodes.
 * Automatically falls back to a smooth quadratic arc if nodes are dragged vertically past each other.
 */
export function buildCurvedConnector(
  source: Point,
  sourceR: number,
  target: Point,
  targetR: number,
  mode: LayoutMode
): { path: string; x1: number; y1: number; x2: number; y2: number; midX: number; midY: number } {
  const dx = target.x - source.x;
  const dy = target.y - source.y;
  const dist = Math.hypot(dx, dy) || 1;

  if (mode === "tree-lr" && Math.abs(dx) > sourceR + targetR + 28) {
    const dir = dx >= 0 ? 1 : -1;
    const x1 = source.x + dir * (sourceR + 3);
    const y1 = source.y;
    const x2 = target.x - dir * (targetR + 3);
    const y2 = target.y;
    const span = Math.abs(x2 - x1);
    const handle = Math.max(48, span * 0.54);
    const cx1 = x1 + dir * handle;
    const cx2 = x2 - dir * handle;

    // Evaluate cubic Bezier at t=0.66 from left node toward right node so fan-out labels
    // sit on each branch's flattened horizontal lane without bunching near the root.
    const lx1 = dir >= 0 ? x1 : x2;
    const ly1 = dir >= 0 ? y1 : y2;
    const lcx1 = dir >= 0 ? cx1 : cx2;
    const lcx2 = dir >= 0 ? cx2 : cx1;
    const lx2 = dir >= 0 ? x2 : x1;
    const ly2 = dir >= 0 ? y2 : y1;
    const t = 0.66;
    const u = 1 - t;
    const midX =
      u * u * u * lx1 + 3 * u * u * t * lcx1 + 3 * u * t * t * lcx2 + t * t * t * lx2;
    const midY =
      u * u * u * ly1 + 3 * u * u * t * ly1 + 3 * u * t * t * ly2 + t * t * t * ly2;

    return {
      path: `M ${x1.toFixed(1)} ${y1.toFixed(1)} C ${cx1.toFixed(1)} ${y1.toFixed(1)}, ${cx2.toFixed(1)} ${y2.toFixed(1)}, ${x2.toFixed(1)} ${y2.toFixed(1)}`,
      x1,
      y1,
      x2,
      y2,
      midX,
      midY,
    };
  }

  // Smooth quadratic arc for radial layout or vertically stacked dragged nodes
  const ux = dx / dist;
  const uy = dy / dist;
  const x1 = source.x + ux * (sourceR + 3);
  const y1 = source.y + uy * (sourceR + 3);
  const x2 = target.x - ux * (targetR + 3);
  const y2 = target.y - uy * (targetR + 3);
  const bend = Math.min(34, dist * 0.12);
  const qx = (x1 + x2) / 2 - uy * bend;
  const qy = (y1 + y2) / 2 + ux * bend;
  const midX = 0.25 * x1 + 0.5 * qx + 0.25 * x2;
  const midY = 0.25 * y1 + 0.5 * qy + 0.25 * y2;
  return {
    path: `M ${x1.toFixed(1)} ${y1.toFixed(1)} Q ${qx.toFixed(1)} ${qy.toFixed(1)}, ${x2.toFixed(1)} ${y2.toFixed(1)}`,
    x1,
    y1,
    x2,
    y2,
    midX,
    midY,
  };
}
