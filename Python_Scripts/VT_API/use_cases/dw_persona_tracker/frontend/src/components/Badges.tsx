import { ArrowUpRight } from "lucide-react";
import type { ExternalReference } from "../types/dwpt";

const VERDICT_META: Record<string, { label: string; dot: string; text: string }> = {
  Verified: { label: "Verified", dot: "bg-[#3fb97a]", text: "text-[#7ee2a8]" },
  Plausible: { label: "Plausible", dot: "bg-[#5b93f5]", text: "text-[#9fc0fa]" },
  Disputed_or_Recycled: { label: "Disputed or recycled", dot: "bg-[#d69e3a]", text: "text-[#e9c173]" },
  Unlikely_Hyperbolic: { label: "Unlikely (hyperbolic)", dot: "bg-[#d96b6b]", text: "text-[#eba0a0]" },
  Debunked_Hoax: { label: "Debunked hoax", dot: "bg-[#d9534f]", text: "text-[#f29592]" },
  Judgment_Withheld: { label: "Judgment withheld", dot: "bg-[#6c7a8d]", text: "text-[#98a6b8]" },
};

const LIFECYCLE_LABELS: Record<string, string> = {
  victim_confirmed: "Victim confirmed",
  leaked_free: "Leaked free",
  price_dropped: "Price dropped",
  debunked: "Debunked",
  announced: "Announced",
  negotiating: "Negotiating",
  dormant: "Dormant",
};

const CLAIM_TYPE_LABELS: Record<string, string> = {
  data_breach_sale: "Data breach sale",
  data_extortion_ransom: "Data extortion",
  free_leak_dump: "Free leak dump",
  initial_access_sale: "Initial access sale",
  vip_aggregator_subscription: "VIP subscription",
  ddos_disruption: "DDoS disruption",
  defacement_hacktivism: "Defacement / hacktivism",
  collaboration_or_affiliation_claim: "Affiliation claim",
  breach_purchase_solicitation: "Breach solicitation",
  scam_or_fake_callout: "Scam / fake callout",
};

const IDENTIFIER_TYPE_LABELS: Record<string, string> = {
  tox_id: "Tox ID",
  session_id: "Session ID",
  telegram_channel_id: "Telegram channel",
  telegram_handle: "Telegram handle",
  forum_account: "Forum account",
  avatar_sha256: "Avatar SHA-256",
  domain_defanged: "Domain",
  onion_domain: "Onion service",
  email: "Email",
  jabber_xmpp: "Jabber / XMPP",
  pgp_fingerprint: "PGP key",
  btc_wallet: "BTC wallet",
  xmr_wallet: "XMR wallet",
  eth_wallet: "ETH wallet",
};

export function formatWepLabel(wep: string): string {
  const map: Record<string, string> = {
    Certain: "Certain",
    Highly_Likely: "Highly likely",
    Likely: "Likely",
    Even_Chance: "Even chance",
    Unlikely: "Unlikely",
    Highly_Unlikely: "Highly unlikely",
    Impossible: "Impossible",
    Undetermined: "Undetermined",
  };
  return map[wep] ?? wep.replace(/_/g, " ");
}

export function formatClaimType(claimType: string): string {
  return CLAIM_TYPE_LABELS[claimType] ?? claimType.replace(/_/g, " ");
}

export function formatLifecycle(status: string): string {
  return LIFECYCLE_LABELS[status] ?? status.replace(/_/g, " ");
}

export function formatIdentifierType(type: string): string {
  return IDENTIFIER_TYPE_LABELS[type] ?? type.replace(/_/g, " ");
}

export function ConfidenceIndicator({
  confidence,
  wep,
}: {
  confidence: number | null;
  wep: string;
}) {
  const c = confidence ?? -1;
  const dot =
    c >= 80
      ? "bg-[#3fb97a]"
      : c >= 60
      ? "bg-[#5b93f5]"
      : c >= 40
      ? "bg-[#d69e3a]"
      : c >= 0
      ? "bg-[#d96b6b]"
      : "bg-[#6c7a8d]";

  return (
    <span className="inline-flex items-center gap-1.5 text-xs text-[#98a6b8] tabular-nums">
      <span className={`h-1.5 w-1.5 rounded-full shrink-0 ${dot}`} aria-hidden="true" />
      <span className="text-[#e7edf5] font-medium">{confidence ?? "—"}</span>
      <span>{formatWepLabel(wep)}</span>
    </span>
  );
}

export function CredibilityIndicator({ verdict }: { verdict: string }) {
  const meta = VERDICT_META[verdict] ?? VERDICT_META.Judgment_Withheld;
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-medium ${meta.text}`}>
      <span className={`h-1.5 w-1.5 rounded-full shrink-0 ${meta.dot}`} aria-hidden="true" />
      <span>{meta.label}</span>
    </span>
  );
}

export function ReferenceLinks({ refs }: { refs: ExternalReference[] }) {
  const safeRefs = refs.filter((r) => r.url && r.url.startsWith("https://"));
  if (safeRefs.length === 0) return null;
  return (
    <ul className="mt-2.5 flex flex-wrap gap-x-4 gap-y-1.5 list-none p-0 m-0">
      {safeRefs.map((ref, idx) => {
        const isGti = ref.url?.includes("virustotal.com/gui/");
        return (
          <li key={`${ref.url}-${idx}`}>
            <a
              href={ref.url ?? "#"}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-xs text-[#7aa8f8] hover:text-[#b2cdfc] hover:underline underline-offset-4 transition-colors"
            >
              <span className="truncate max-w-[300px]">
                {ref.description || ref.source_name}
              </span>
              {isGti && (
                <span className="text-[11px] text-[#6c7a8d]" translate="no">
                  (GTI)
                </span>
              )}
              <ArrowUpRight className="h-3.5 w-3.5 shrink-0 opacity-75" aria-hidden="true" />
            </a>
          </li>
        );
      })}
    </ul>
  );
}

export function formatLocaleDate(iso?: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso.slice(0, 10);
  return new Intl.DateTimeFormat(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    timeZone: "UTC",
  }).format(d);
}

export function formatLocaleDateTime(iso?: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return (
    new Intl.DateTimeFormat(undefined, {
      year: "numeric",
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
      timeZone: "UTC",
    }).format(d) + "\u00a0UTC"
  );
}

export function formatNumber(n?: number | null): string {
  if (n === null || n === undefined) return "—";
  if (n >= 1_000_000_000) return `${(n / 1_000_000_000).toFixed(1)}B`;
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(0)}K`;
  return new Intl.NumberFormat().format(n);
}

export function formatUsdRange(min?: number | null, max?: number | null): string {
  if ((min === null || min === undefined) && (max === null || max === undefined)) return "—";
  const fmt = (v: number) =>
    new Intl.NumberFormat("en-US", {
      style: "currency",
      currency: "USD",
      maximumFractionDigits: 0,
    }).format(v);
  if (min !== null && min !== undefined && max !== null && max !== undefined) {
    if (min === 0 && max === 0) return "Free";
    return min === max ? fmt(min) : `${fmt(min)}–${fmt(max)}`;
  }
  const single = (min ?? max) as number;
  return single === 0 ? "Free" : fmt(single);
}
