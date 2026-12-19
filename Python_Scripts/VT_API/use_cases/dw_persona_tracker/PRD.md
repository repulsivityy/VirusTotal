# Product Requirements Document (PRD)
## Dark Web Persona Tracker (DWPT)

**Owner:** Security Engineering / Threat Intelligence  
**Status:** Implemented (Rev 2 — STIX 2.1 & First-Class Claims Model)  
**Repository Path:** `Python_Scripts/VT_API/use_cases/dw_persona_tracker`  
**Target GCP Project / Region:** `<GCP_PROJECT_ID>` / `<GCP_REGION>` (configured via `.env`)  
**Architecture Model:** Decoupled Agentic Investigation Harness (Write Plane) + STIX 2.1-Aligned Firestore Store + Read-Only Living Threat Dashboard (Read Plane)

---

## 1. Executive Summary & Problem Statement

### 1.1 Problem Statement
Tracking individual cybercriminal personas across underground forums, encrypted messengers (Telegram, Session, Tox, Jabber/XMPP), paste sites, and open-web security reporting breaks down in five recurring ways:

1. **Cross-Platform Alias Fragmentation:** The same operator routinely rotates handles across forums and messaging apps (e.g., multiple forum accounts paired with rotating Telegram channels and direct-message handles). Without pivoting on persistent attributable identifiers (such as a 66-hex Session ID, 76-hex Tox ID, Telegram numeric channel ID, forum UID, PGP fingerprint, or cryptocurrency wallet), analysts see disconnected alerts rather than a unified operator footprint.
2. **Conflating Posts with Claims (No Claim Identity or Credibility Ledger):** A single threat claim routinely spawns dozens of sightings across forums, Telegram mirror channels, peer call-outs, price drops, insider resales, and media reports (e.g., an initial commercial listing for a claimed dataset evolving through negotiation replies, victim confirmation reporting, price reductions, and free re-leaks). Storing only flat timeline events makes it impossible to deduplicate cross-posted ads, track a claim's lifecycle, separate *attribution confidence* from *claim credibility* (`Verified` vs. `Unlikely_Hyperbolic` / `Disputed_or_Recycled`), or detect when two personas resell the same dataset.
3. **Identity Conflation & Naming Collisions:** Naive keyword matching produces high-severity false positives. Querying an underground alias can surface unrelated legitimate security researcher blogs or benign infrastructure sharing a similar name. Similarly, underground brokers frequently co-opt tracked threat-cluster names or claim unverified operational partnerships without forensic corroboration.
4. **Non-Portable Proprietary Schemas:** Bespoke ad-hoc JSON schemas trap persona graphs inside a single web app instead of letting teams export vetted intelligence cleanly into **Google Threat Intelligence (GTI)**, **Google SecOps**, **OpenCTI**, or **MISP** via **OASIS STIX 2.1**.
5. **Cloud Exposure & Quota Risk in Monolithic Dashboards:** Putting live GTI API keys and synchronous AI agent orchestration directly inside a web server creates API quota abuse vectors, 60–180s browser timeouts, and non-deterministic UI state.

### 1.2 System Vision
The **Dark Web Persona Tracker (DWPT)** separates **agentic investigation** from **intelligence presentation** on top of a **STIX 2.1-aligned graph & claims model**:

- **Write Plane (Portable Agentic Harness):** Analysts run codified, portable Agent Skills (`skills/`) inside MCP-compatible AI agent harnesses such as **Gemini CLI**, **Claude Code**, or other MCP-enabled workbenches (using GTI MCP + GTI Agentic). The harness executes dark-web + open-web tracing, pivots on attributable identifiers, extracts & deduplicates distinct **Claims**, maps all entities/edges to **STIX 2.1** semantics and OASIS Appendix A confidence scores (`0–100` / WEP), runs an automated local Pydantic + STIX + sanitization + integrity test suite, and directly upserts validated results into **Google Cloud Firestore** (via GCP ADC or a scoped service account key), creating an immutable revision snapshot on every push.
- **Read Plane (Living Threat Dashboard on Cloud Run):** A strictly **read-only**, organization-scoped (IAP-protected via `<IAP_MEMBER>` configured in `.env`) web workbench on **Google Cloud Run** backed exclusively by **Firestore**. Viewers explore living persona dossiers, a **Claims Ledger** (quantifying signal-to-noise per actor), a custom **interactive SVG security graph** (ready from Day 1 to link individual personas into Groups/Ecosystems and shared Claims), a multi-filter activity timeline, profile evolution diffs, clickable reference links to GTI (`https://www.virustotal.com/gui/dark-web/<uuid>`, `https://www.virustotal.com/gui/collection/<id>`) and open-web reporting, and **one-click STIX 2.1 JSON Bundle export** — with **zero live GTI API keys** and **zero write endpoints** on Cloud Run.

---

## 2. Target Personas & Use Cases

| Persona | Role | Primary Needs | How DWPT Solves It |
| :--- | :--- | :--- | :--- |
| **Threat Intel Architect / Lead Investigator** | Runs investigations & updates profiles via MCP-compatible AI harnesses (Gemini CLI, Claude Code, etc.) | Codified, repeatable GTI + open-web pivoting & claim-tracking workflow portable across ADC workstations and service-account environments, with automatic validation and STIX 2.1 interoperability. | Portable 4-skill suite (`skills/` + `AGENTS.md` + `CLAUDE.md`) + local automated Pydantic/STIX/PII unit-test gate + single-command Firestore upsert, rollback, and STIX export CLI. |
| **Security & Threat Intel Consumer** | Read-only consumers via IAP-protected Cloud Run URL (`<IAP_MEMBER>`) | Visual exploration of active underground personas, attributable pivot chains (Tox/Session/Telegram IDs, forum UIDs, wallets, PGP fingerprints), claim credibility ledgers (`Verified` vs. `Hyperbolic`), chronological dark/open-web activity, direct GTI click-throughs, and clean STIX 2.1 downloads. | Dark-mode CTI workbench with custom interactive SVG security graph (clustered left-to-right tree & radial views, curved gradient connectors, multi-persona scoping, granular node filtering, drag/pan/zoom, PNG export), multi-filter timeline, Claims Ledger, revision diffs, and filtered STIX 2.1 / Markdown / JSON export. |

---

## 3. System Architecture

```mermaid
flowchart TB
    subgraph WP["Write Plane: Portable Agentic Harness (Gemini CLI / Claude Code / MCP-Compatible Harnesses)"]
        A1["Analyst Prompt\n(e.g., Investigate PhantomBroker99)"] --> A2["Portable Skill Suite\n1. persona-investigate\n2. persona-pivot\n3. ecosystem-link\n4. persona-publish"]
        A2 <--> M1["GTI MCP Server\n(DTM Search, Threats, Reports, IoCs)"]
        A2 <--> M2["GTI Agentic MCP\n(Scoped Synthesis & Correlation)"]
        A2 <--> M3["Open-Web Search\n(OSINT & Collision Disambiguation)"]
        A2 --> V1["Local STIX-Aligned JSON Bundle\n(data/investigations/*.json — gitignored)"]
        V1 --> V2["Automated Local Gate\n(Pydantic v2 + STIX 2.1 Parse +\nDefang + No-PII + Integrity pytest)"]
        V2 -- "PASS" --> V3["Publish CLI (scripts/ingest.py)\nGCP ADC or Scoped SA Key\n(roles/datastore.user)"]
        V2 -- "FAIL" --> A2
    end

    subgraph GCP["Google Cloud Platform — Project: <GCP_PROJECT_ID> (<GCP_REGION> via .env)"]
        FS[("Cloud Firestore (Native Mode)\nNamed DB: dw-persona-tracker\nCollections: personas, ecosystems,\nidentifiers, platforms, claims, edges,\nopinions, events, investigations, revisions")]
        V3 -- "Atomic Upsert +\nImmutable Revision Snapshot" --> FS

        IAP["Cloud Run Built-in IAP\n(<IAP_MEMBER> via .env)"]
        CR["Cloud Run Service: dw-persona-tracker\nStrictly Read-Only Container (Port 8080)\nFastAPI Read & STIX Export API + React Interactive SVG Graph SPA\nSA: dw-persona-reader (roles/datastore.viewer)\nZERO GTI Keys • ZERO Write Endpoints"]
        FS -- "Read-Only Queries" --> CR
        IAP --> CR
    end

    U["Authorized Security Consumers"] --> IAP
    CR -. "Outbound Click-Through Links Only" .-> EXT["GTI Dark Web UI / GTI Collections /\nOpen-Web Security Reporting"]
    CR -. "Downloadable STIX 2.1 Bundle" .-> TIP["GTI Collections / Google SecOps /\nOpenCTI / MISP"]
```

### Architectural Invariants
1. **Zero Write Surface on Cloud Run:** Cloud Run runs with a dedicated least-privilege service account (`roles/datastore.viewer` only) and exposes only `GET` endpoints.
2. **Zero GTI API Keys on Cloud Run:** All GTI API / MCP credentials remain strictly inside the analyst's local harness environment.
3. **STIX-Aligned Storage, Lossless STIX 2.1 Export:** Rather than storing deeply fragmented raw STIX objects (which slows Firestore timeline/facet queries), Firestore stores clean normalized documents that **natively adopt STIX 2.1 deterministic UUIDv5 IDs, STIX 2.1 `relationship_type`s, OASIS Appendix A confidence integers (`0–100`), and `external_references`**. A deterministic exporter (`core/stix_exporter.py`) compiles any persona, claim, or ecosystem on the fly into a standards-compliant **STIX 2.1 JSON Bundle** validated with `cti-python-stix2`.
4. **Automated Safety Gate + Reversibility:** `persona-publish` pushes automatically once local schema, STIX, sanitization, and integrity tests pass; every push records an immutable revision snapshot in Firestore reversible via `scripts/rollback.py`.

---

## 4. STIX 2.1-Aligned Graph & First-Class Claims Data Model

Firestore lives in **`<GCP_PROJECT_ID>` (`<GCP_REGION>`)** under a dedicated named database **`dw-persona-tracker`** (configured via `.env`) to isolate collections from other workloads in `(default)`.

### 4.1 Firestore Collections & STIX 2.1 Object Mapping

Every document ID uses deterministic **STIX 2.1 UUIDv5** generation (`uuid.uuid5(STIX_OASIS_NS, canonical_key)`) prefixed by its canonical STIX 2.1 type so re-ingesting the same entity or exporting across environments always produces identical STIX IDs.

| Firestore Collection | Canonical ID Prefix | STIX 2.1 Mapping (Export) | Purpose & Key Fields |
| :--- | :--- | :--- | :--- |
| `personas` | `threat-actor--<uuid5>` | `threat-actor` SDO | Individual actor dossier: `slug`, `display_name`, `known_aliases[]`, `status`, `summary`, `motivations[]`, `primary_languages[]`, `targeted_sectors[]`, `targeted_regions[]`, `ttps[]`, `overall_credibility_wep`, `confidence` (`0–100`), `first_seen`, `last_seen`, `ecosystem_ids[]`, `gti_references[]`, `open_web_references[]`, `current_revision_id`. |
| `ecosystems` | `intrusion-set--<uuid5>` | `intrusion-set` SDO (or `grouping` for loose rings) | First-class Group / Cluster / Collective entity ready from Day 1: `slug`, `name`, `ecosystem_type`, `summary`, `gti_collection_id`, `member_persona_ids[]`, `first_seen`, `last_seen`. |
| `identifiers` | `user-account--<uuid5>` / `email-addr--<uuid5>` / `domain-name--<uuid5>` / `file--<uuid5>` | Native STIX 2.1 SCOs (`user-account`, `email-addr`, `domain-name`, `file`) | Attributable pivot hubs: `identifier_type` (`tox_id`, `session_id`, `telegram_handle`, `telegram_channel_id`, `jabber_xmpp`, `email`, `pgp_fingerprint`, `btc_wallet`, `xmr_wallet`, `eth_wallet`, `domain_defanged`, `onion_domain`, `forum_account`, `avatar_sha256`), `stix_account_type`, `value_display`, `value_normalized`, `platform`, `linked_persona_ids[]` (inverted cross-actor overlap index), `first_seen`, `last_seen`, `notes`. |
| `platforms` | `infrastructure--<uuid5>` | `infrastructure` SDO | Underground & surface venues (`example-forum[.]local`, `Telegram`, `Session Messenger`, `Tox P2P`): `slug`, `name`, `platform_type`, `domain_defanged`. |
| `claims` | `incident--<uuid5>` | `incident` SDO + STIX 2.1 Property Extension (`x_dwpt_claim`) + victim `identity` SDO | **First-class distinct actor claim** (see Section 4.2): deduplicates multi-post / multi-channel sightings of the same breach, extortion, VIP offer, or alliance into one trackable record with credibility verdict, scope, pricing history, and lifecycle status. |
| `edges` | `relationship--<uuid5>` | `relationship` SRO | Typed STIX 2.1 relationships connecting any two nodes (`source_ref`, `target_ref`, `relationship_type`, `confidence` `0–100`, `wep_label`, `rationale`, `pivot_hop`, `start_time`, `stop_time`, `external_references[]`). |
| `opinions` | `opinion--<uuid5>` | `opinion` SDO (`strongly-disagree` / `disagree`) | **Negative disambiguation & false-positive quarantine** (e.g., `phantombroker[.]example` ≠ `PhantomBroker99`). Using STIX `opinion` instead of `related-to` guarantees downstream TIP/SIEM exports never ingest disambiguated false positives as malicious IOCs. |
| `events` | `observed-data--<uuid5>` | `observed-data` / `note` SDO (linked to `claim_id` & `persona_ids`) | Individual chronological sightings powering the **Interactive Multi-Filter Timeline**: `timestamp`, `title`, `summary` (sanitized, zero PII), `persona_ids[]`, `ecosystem_ids[]`, `claim_id` (optional FK to `claims`), `platform_id`, `source_channel_type`, `event_type`, `confidence`, `wep_label`, `extracted_identifier_ids[]`, `external_references[]`. |
| `investigations` | `report--<uuid5>` | `report` SDO (`object_refs[]`) | Audit trail of each harness run (`harness`, `model`, `skills_used[]`, `pivots_attempted[]`, `summary_of_changes`, `revision_id`, `created_at`). |
| `revisions` | `rev--<persona_slug>--<seq>` | Internal versioning (non-STIX) | Immutable point-in-time snapshot + field-level diff powering View 4's Changelog and `scripts/rollback.py`. |

---

### 4.2 First-Class Claim Identification, Taxonomy & Lifecycle (`claims`)

To rigorously distinguish, deduplicate, and evaluate every individual claim made by a threat actor (separating primary breaches from cross-posted echoes, recycled dumps, and hyperbolic bluffs), every claim is modeled as a first-class **`Claim`** (`incident--<uuid5>`) with five mandatory dimensions:

#### 1. Deterministic Claim Identity & Cross-Post Deduplication
- **Canonical Fingerprint:** `claim_key = f"{canonical_victim_slug}:{claim_type}:{YYYY-MM}"` (or `f"{persona_slug}:{claim_type}:{topic_slug}:{YYYY-MM}"` for non-victim claims like VIP subscriptions or alliances).
- **Deterministic ID:** `id = f"incident--{uuid5(STIX_OASIS_NS, claim_key)}"`, paired with a human-readable `claim_slug` (e.g., `claim--acme-logistics-202612-data-breach-sale`, `claim--example-corp-202612-hyperbolic-crm`).
- **Deduplication Rule:** Multiple sightings referencing the same `(canonical_victim, claim_type, timeframe_bucket)` — such as an initial forum sale listing, follow-up encrypted-messenger negotiation replies, victim public disclosure reporting, subsequent price drops/insider resales, or verbatim cross-posts across multiple Telegram channels — **attach to ONE `Claim` document** via `supporting_event_ids[]` and `linked_persona_ids[]`.
- **Cross-Persona Claim Overlap:** When two distinct personas advertise or dispute the same `claim_id`, `linked_persona_ids[]` automatically reveals reseller/broker supply chains in the Relationship Graph.

#### 2. Claim Type Taxonomy (`claim_type`)
Aligned with underground claim classifications and structured cyber threat intelligence standards:

| `claim_type` | Description | Synthetic Example |
| :--- | :--- | :--- |
| `data_breach_sale` | Commercial listing of exfiltrated database/files for sale | `PhantomBroker99` listing an `Acme Logistics` 2M customer database on `example-forum[.]local` |
| `data_extortion_ransom` | Public victim naming / leak pressure to coerce ransom/redemption | Extortion countdown naming a target organization with deadline to pay |
| `free_leak_dump` | Free publication or public re-leak of stolen records | Publishing a previously monetized or older customer database dump for free |
| `initial_access_sale` | Selling active VPN/RDP/cloud/admin network access (IAB) | Selling corporate VPN or SaaS admin session credentials |
| `vip_aggregator_subscription` | Recurring or lifetime paid access to a multi-breach VIP channel | Tiered annual or lifetime VIP Telegram channel membership passes |
| `ddos_disruption` | Claiming DDoS or service-availability disruption | Hacktivist website or API takedown claim |
| `defacement_hacktivism` | Claiming website defacement or ideological hack-and-leak | Ideological website defacement / doxxing claim |
| `collaboration_or_affiliation_claim` | Claiming operational partnership or membership with another actor/cluster | Unverified joint-operation announcement or co-opted cluster branding |
| `breach_purchase_solicitation` | Offering to buy stolen databases/access from other actors | Bilingual forum solicitation seeking finance, crypto, or PII breaches |
| `scam_or_fake_callout` | Calling out another seller for recycled/fake data or scamming | Exposing a repackaged legacy dump or filing a forum ripper dispute |

#### 3. Two Orthogonal Evaluation Axes (Attribution vs. Claim Credibility)
Every `Claim` explicitly separates **who claimed it** from **whether the claim is real**:

- **Axis A — Attribution Confidence (OASIS STIX 2.1 Appendix A WEP ↔ `0–100` Integer):**

| WEP Label (`wep_label`) | STIX `confidence` (Int) | STIX Range | Meaning |
| :--- | :---: | :---: | :--- |
| `Certain` | `100` | `100` | Direct cryptographic or forensic certainty |
| `Highly_Likely` | `90` | `80–99` | Strong multi-point technical corroboration (e.g., exact Session/Tox ID match) |
| `Likely` | `70` | `60–79` | Consistent handle/behavioral evidence across platforms |
| `Even_Chance` | `50` | `40–59` | Plausible self-claim or partial signal lacking independent verification |
| `Unlikely` | `30` | `20–39` | Contradicted, implausible, or unbacked noise |
| `Highly_Unlikely` | `10` | `1–19` | Strongly refuted / naming collision |
| `Impossible` | `0` | `0` | Disproven |
| `Undetermined` | `null` | *omitted* | Insufficient observable data |

- **Axis B — Claim Credibility Verdict (`credibility_verdict`):**
  - `Verified`: Independently corroborated by victim breach confirmation, curated threat-intelligence reporting, or verified novel proof (e.g., synthetic `Acme Logistics` breach confirmed via public victim disclosure).
  - `Plausible`: Coherent technical schema/architecture/samples with no contradictions, awaiting external confirmation.
  - `Disputed_or_Recycled`: Shown to be stale/repackaged from an earlier public leak or actively disputed by peers.
  - `Unlikely_Hyperbolic`: Astronomical record counts, implausible victim/price mismatch, or bare unbacked shopping menus.
  - `Debunked_Hoax`: Proven fabricated or ripper scam.
  - `Judgment_Withheld`: Insufficient data to verify or refute.

#### 4. Structured Claim Metadata & Lifecycle State (Zero Victim PII)
Each `Claim` carries:
- `claimed_victim`: `{org_name, domain_defanged, sector, region_iso2}` (exported as STIX `identity` + `location` SDOs).
- `claimed_scope`: `{record_count, data_volume_gb, data_fields_schema[]}` (column headers only, e.g., `["email", "name", "phone", "address"]` — **never** sample PII rows).
- `monetization`: `{asking_price_usd_min, asking_price_usd_max, price_history[{date, price_usd, note}], escrow_mentioned}`.
- `proof_artifacts_observed[]`: enum list (`victim_public_disclosure`, `gtig_corroboration`, `sample_schema_posted_redacted`, `screenshots_posted`, `archive_file_posted`, `none`).
- `lifecycle_status`: `announced` | `negotiating` | `price_dropped` | `leaked_free` | `victim_confirmed` | `debunked` | `dormant`.
- `external_corroboration`: `{victim_acknowledged: bool, gtig_report_id, corroborating_refs[]}`.
- `supporting_event_ids[]` & `linked_persona_ids[]`.

---

### 4.3 STIX 2.1 Relationship Taxonomy (`edges.relationship_type`)

Firestore edges and interactive SVG graph edges use **STIX 2.1 lowercase hyphenated `relationship_type`s** natively (no translation loss on export):

| `relationship_type` | STIX Core vs. Custom | Source → Target | Usage |
| :--- | :--- | :--- | :--- |
| `uses` | STIX 2.1 Core | `threat-actor` → `user-account` / `infrastructure` / `domain-name` / `file` / `attack-pattern` | Actor uses a Tox ID, Session ID, forum account, Telegram handle, wallet, PGP fingerprint, platform, or TTP. |
| `operates` | Custom SRO | `threat-actor` → `user-account` (channel) / `infrastructure` | Actor operates/administers a Telegram broadcast channel or leak portal. |
| `attributed-to` | STIX 2.1 Core | `incident` (Claim) → `threat-actor` (Persona) | Links a distinct Claim to the actor who advertised/claimed/executed it (weighted by STIX `confidence`). |
| `targets` | STIX 2.1 Core | `incident` (Claim) or `threat-actor` → `identity` (Victim) / `location` | Links a Claim or Persona to targeted victim organization/region. |
| `part-of` | STIX 2.1 Core | `threat-actor` → `intrusion-set` (Ecosystem) | Corroborated membership in a Group / Ecosystem / Threat Cluster. |
| `claims-affiliation-with` | Custom SRO | `threat-actor` → `intrusion-set` (Ecosystem) | Self-claimed partnership or brand co-opting lacking forensic proof (`confidence <= 50`). |
| `collaborates-with` | Custom SRO | `threat-actor` ↔ `threat-actor` | Joint breach listings, cross-channel promotion, or co-selling. |
| `duplicate-of` | STIX 2.1 Core | `threat-actor` ↔ `threat-actor` | High-confidence alias consolidation when merging two previously separate personas. |
| `impersonates` | STIX 2.1 Core | `threat-actor` → `intrusion-set` / `threat-actor` | Confirmed brand-jacking / impersonation of another actor or tracked cluster. |
| `derived-from` | STIX 2.1 Core | `incident` (Claim) → `incident` (Claim) | Links a recycled dump or insider re-sale back to the original breach claim. |
| `disputes` | Custom SRO | `threat-actor` → `incident` (Claim) | Actor publicly calling out another seller's claim as fake/recycled/scam. |
| *(False Positive)* | STIX 2.1 **`opinion`** SDO | `opinion` (`strongly-disagree`) → object/indicator | Quarantines disambiguated naming collisions (e.g., `phantombroker[.]example`) cleanly outside malicious `relationship` edges. |

---

## 5. Detailed Functional Requirements

### 5.1 Write Plane: Portable Cross-Harness Skills (`skills/`)
- **REQ-SKL-01: Cross-Harness Discovery:** Canonical skills live in `skills/<name>/SKILL.md`, referenced by `AGENTS.md` (Gemini CLI & MCP-compatible agent harnesses) and `CLAUDE.md` + `.claude/skills/` symlinks (Claude Code), plus `.mcp.json.example`.
- **REQ-SKL-02: Modular 4-Skill Suite:**
  1. **`persona-investigate`:** Executes structured collection across GTI DTM (`search_digital_threat_monitoring`), GTI curated threats/reports (`search_threats`, `search_threat_reports`, `get_collection_report`), tightly scoped GTI Agentic (`ask_gti_agent`), and open-web search. Extracts **both** chronological sightings (`events`) **and** deduplicated, classified **Claims (`claims`)** with explicit `claim_type`, `credibility_verdict`, `lifecycle_status`, and schema-only scope. Enforces verified DTM date-scoping (avoiding 60s timeouts), bounded `ask_gti_agent` prompts (avoiding 3m timeouts), and canonical GTI permalinks (`https://www.virustotal.com/gui/dark-web/<uuid>`, `https://www.virustotal.com/gui/collection/<id>`).
  2. **`persona-pivot`:** Systematically extracts and pivots (up to 2 bounded hops) on Tier 1 cryptographic/unique IDs (Tox ID 76-hex, Session ID 66-hex `05...`, PGP fingerprints, Telegram numeric IDs, forum `original_id`, avatar SHA-256, crypto wallets) and Tier 2 handles/contacts. Emits STIX 2.1 `relationship` edges with OASIS `confidence` (0–100), checks open web for naming collisions, and records negative disambiguations as STIX `opinion` (`strongly-disagree`) objects.
  3. **`ecosystem-link`:** Links personas via `collaborates-with`, `part-of`, `claims-affiliation-with`, `impersonates`, `duplicate-of`, or shared `incident` (Claim) overlap into Groups/Ecosystems (`intrusion-set`).
  4. **`persona-publish`:** Validates the draft bundle (`data/investigations/<slug>.json`), runs the automated local `pytest` gate (Pydantic v2 + `stix2` export parse check + PII/defang/integrity checks), and automatically upserts to Firestore (`<GCP_PROJECT_ID>` / `<FIRESTORE_DATABASE>` from `.env`) with an immutable revision snapshot when green.

### 5.2 Epistemic Rigor, STIX Export & Pre-Publish Safety Gate
- **REQ-SEC-01: Dual-Axis Attribution + Credibility:** Separate OASIS STIX 2.1 `confidence` (`0–100` / WEP) on relationships from `credibility_verdict` on every Claim.
- **REQ-SEC-02: Zero Raw Victim PII & Credential Blocker (Hard Fail):** Underground forum posts frequently embed raw consumer PII samples. The local test gate **must fail** on bulk victim PII rows, personal consumer emails/phones/addresses in summaries, `email:password` pairs, exploit payloads, or API/GCP secrets. Only column-header schema names (`data_fields_schema`) are allowed.
- **REQ-SEC-03: Automatic IOC Defanging & Safe Reference Allowlist:** Defang all dark-web/malicious domains/URLs in display text and SCOs; restrict clickable UI links to `https://www.virustotal.com/gui/...` and reputable `https://` news/research domains.
- **REQ-SEC-04: Safe STIX 2.1 Export Controls (`core/stix_exporter.py`):**
  - Validate exported bundles against `cti-python-stix2` (`allow_custom=True`) with a formal STIX 2.1 `extension-definition` object for `x_dwpt_claim`.
  - Default export options: `min_confidence=70` (configurable down to `0` for analyst review) and `include_opinions=false` (so false-positive disambiguation opinions never accidentally pollute automated SIEM/TIP blocklists unless explicitly requested).
- **REQ-SEC-05: Prompt Injection Defense:** Sanitize and wrap all untrusted dark-web text in `<<<UNTRUSTED_CONTENT>>>` tags during skill execution.

### 5.3 Read-Only Living Dashboard UX (Cloud Run)
Dark-mode CTI workbench (React + Vite + Tailwind + custom interactive SVG security graph + FastAPI read-only API):

1. **View 1 — Overview & Persona Watchlist:**
   - KPI strip (tracked personas, ecosystems, distinct claims broken down by `Verified` vs. `Plausible` vs. `Unlikely_Hyperbolic`, unique attributable identifiers, total sightings).
   - Searchable watchlist cards displaying aliases, high-signal identifier pills (Tox/Session/Telegram), **Claim Signal-to-Noise Badge** (e.g., `2 Verified / 5 Claims`), targeted sectors/regions, and last-updated timestamp.
2. **View 2 — Full-Screen Interactive SVG Security Graph:**
   - Custom interactive SVG canvas supporting **left-to-right hierarchical clustered tree** and **radial** layouts with **curved gradient connectors**, visual category clustering (`Forums -> site -> accounts`, `Telegram`, `Messaging`, `Crypto wallets`, `Web & email`, `Claims`), and collapsible branch counters.
   - Renders STIX-typed nodes: `threat-actor` (Persona), `intrusion-set` (Ecosystem), `user-account`/`domain-name`/`file` (Identifiers), `infrastructure` (Platforms), and toggleable **`incident` (Claims) + `identity` (Victims)** nodes (exposing cross-persona claim/reseller overlap).
   - Controls: **multi-persona scoping selector**, **STIX Confidence slider (`0–100` / WEP bands)**, **granular node-type & per-node visibility filtering drawer**, **1-hop / 2-hop focus isolation**, **show/hide Disambiguated False Positives (`opinion`) toggle**, node drag / smooth pan & wheel zoom / auto-arrange, **high-DPI PNG export**, and a slide-out inspection drawer with rationale and clickable GTI/open-web links.
3. **View 3 — Interactive Multi-Filter Timeline:**
   - Chronological stream + activity density sparkline across dark web and open web.
   - Filters: **Persona / Multi-Persona / Ecosystem**, **Source Channel Type**, **Claim Type**, **Claim Credibility Verdict**, **STIX Confidence / WEP**, **Date Range**, and **Full-Text Search**.
   - Sightings linked to a Claim display a **Claim pill** (clicking opens the Claim lifecycle drawer showing all related sightings, price history, and corroboration); identifier chips jump directly into the Relationship Graph.
4. **View 4 — Persona Dossier, Claims Ledger & Profile Changelog:**
   - **Overview & TTPs Tab:** Executive assessment, aliases, attributable identifiers table with pivot hop & evidence citations, disambiguated false positives (`opinions`), and GTI/open-web references.
   - **Claims Ledger Tab:** Structured, filterable table of every distinct `Claim` attributed to or disputed by the persona — showing Claim ID, `claim_type`, `credibility_verdict`, attribution `confidence`/WEP, claimed victim/scope/asking price, `lifecycle_status`, corroboration badges, and expandable linked sightings.
   - **Profile Changelog Tab:** Revision-by-revision diffs (`+1 claim`, `+2 identifiers`, `lifecycle: announced → victim_confirmed`).
   - **Export Controls:** One-click client/API export to **STIX 2.1 Bundle (`.stix.json`)** (with confidence threshold toggle), **Markdown**, or **JSON**.

---

## 6. Reference Validation Scenarios (Synthetic Patterns)

Live investigation bundles are stored locally under `data/investigations/` (gitignored) and synced only to private Firestore deployments — never committed to source control. Validation of the schema, pivot workflow, and automated gate covers two canonical synthetic threat-actor archetypes (exemplified by `tests/fixtures/synthetic_persona.json` using `PhantomBroker99` / `Acme Logistics`):

### 6.1 Archetype A — High-Volume Multi-Channel Broker, Encrypted-Messenger Pivoting & Hyperbolic Claims
- **Cryptographic Pivot (`confidence: 90`–`100` / `Highly_Likely`–`Certain`):** Extracting immutable 66-hex Session IDs (`user-account` SCO, `account_type: "session"`), 76-hex Tox IDs (`account_type: "tox"`), Telegram numeric channel IDs, forum UIDs, cryptocurrency wallets, and PGP fingerprints links rotated handles across forums and messaging channels into a single operator graph.
- **Claim Deduplication & Signal-to-Noise Separation:** Consolidating verbatim cross-posts across multiple channels into one `Claim` (`incident--<uuid5>`) while scoring unbacked sensational listings as `Unlikely_Hyperbolic`, coherent technical claims as `Plausible`, and paid channel subscriptions (`vip_aggregator_subscription`) or unverified alliance announcements (`collaboration_or_affiliation_claim`, `claims-affiliation-with` at `confidence: 50`) separately from corroborated breaches.
- **False-Positive Quarantine (`opinion` SDO, `strongly-disagree`):** Disambiguating unrelated benign researcher blogs or domains sharing an alias (e.g., `phantombroker[.]example`) outside malicious relationship edges and default STIX exports.

### 6.2 Archetype B — Commercial Breach Broker, Multi-Stage Claim Lifecycle & Corroboration Tracking
- **Persistent Pivot Verification:** Confirming zero-collision cryptographic pivots (e.g., a 76-hex Tox ID or forum UID) across multiple breach threads and cross-forum accounts while recording verified negative pivots in `investigation_meta.pivots_attempted[]`.
- **End-to-End Claim Lifecycle Tracking:** Deduplicating an initial commercial listing (e.g., `PhantomBroker99`'s synthetic `claim--acme-logistics-202612-data-breach-sale` with asking price `$75,000`), negotiation price reductions (`$50,000`), victim public disclosure (`lifecycle_status: victim_confirmed`, `credibility_verdict: Verified`), and schema-only metadata (`["email", "name", "phone", "shipping_address"]` with zero raw victim PII).
- **Peer Disputes & Recycled-Dump Provenance:** Capturing breach-purchase solicitations (`breach_purchase_solicitation`) and scam/fake call-outs (`scam_or_fake_callout`) linked via STIX `disputes` and `derived-from` edges when repackaged legacy datasets surface.

---

## 7. Non-Functional, Security & Cost Requirements

1. **Access Control:** Cloud Run deployed with `--no-allow-unauthenticated --iap` in `<GCP_PROJECT_ID>` (`<GCP_REGION>`), restricted via `roles/iap.httpsResourceAccessor` to `<IAP_MEMBER>` configured in `.env` (e.g., `domain:<your-org-domain>` or a team Google Group).
2. **Least-Privilege IAM Separation:**
   - Cloud Run runtime SA (`dw-persona-reader`): `roles/datastore.viewer` ONLY.
   - Investigator write identity (ADC or scoped external SA `dw-persona-writer`): `roles/datastore.user`.
3. **Performance:** Read API & STIX export endpoints return in `< 500ms` p95 for up to 500 personas / 5,000 sightings.
4. **Cost Envelope:** Serverless Cloud Run + Firestore Native Mode + Cloud Run built-in IAP targets **<\$5/month** (\$0 idle).

---

## 8. Phased Roadmap

- **Phase 1 (v1 — Shipped):** STIX 2.1-aligned Pydantic v2 schema + first-class `claims` model + `core/stix_exporter.py` (CLI & API) + automated PII/defang/STIX/integrity pytest gate + Firestore `ingest.py` / `rollback.py` + portable 4-skill suite + read-only FastAPI & 4-view React dashboard featuring the custom **interactive SVG security graph** (curved gradient connectors, visual clustering, multi-persona scoping, granular node filtering, drag/pan/zoom, PNG export) + `.env`-configured IAP Cloud Run deployment (`deploy.sh`).
- **Phase 2 (Longitudinal Scale & Optional Web Admin):**
  - Append-only **BigQuery** sink in `ingest.py` for multi-year cross-actor SQL analytics.
  - Optional separate IAP-gated **Admin Gemini Chat** Cloud Run service.
  - Optional direct **GTI Collection push** (`POST /api/v3/collections`) from STIX 2.1 bundles.
