# Implementation & GCP Deployment Plan
## Dark Web Persona Tracker (DWPT)

**Repository Path:** `Python_Scripts/VT_API/use_cases/dw_persona_tracker`  
**Target GCP Project:** `<your-gcp-project-id>` (configured via `.env`)  
**Target GCP Region:** `<your-gcp-region>` (e.g., `asia-southeast1`, configured via `.env`)  
**Firestore Named Database:** `dw-persona-tracker` (Firestore Native Mode)  
**Cloud Run Service:** `dw-persona-tracker` (Read-Only, Built-in IAP for `domain:<your-org-domain>`)  
**Interoperability Standard:** OASIS STIX 2.1 (deterministic UUIDv5 IDs, Appendix A 0–100 confidence, `cti-python-stix2` validated bundles)

---

## 1. Repository Layout (Single Portable Folder)

Everything required to investigate, validate, export STIX 2.1, publish, and deploy lives inside `dw_persona_tracker/`:

```text
dw_persona_tracker/
├── PRD.md                          # Product requirements, STIX 2.1 & Claims model
├── Implementation_Plan.md          # This build & GCP deployment plan
├── README.md                       # Quickstart, portable harness setup & STIX-aligned example JSON
├── AGENTS.md                       # Gemini CLI / MCP-compatible harness instructions pointing to skills/
├── CLAUDE.md                       # Claude Code instructions pointing to skills/
├── .claude/
│   └── skills/                     # Symlinks to ../../skills/* for Claude Code
├── .mcp.json.example               # Template MCP config for GTI + GTI Agentic
├── .env.example                    # Non-secret config template (GCP_PROJECT_ID, DB, IAP_MEMBER, etc.)
├── .gitignore                      # Excludes data/investigations/, SA keys, .env, .mcp.json, caches
├── Dockerfile                      # Multi-stage build (Node/Vite SPA + Python FastAPI)
├── ar-cleanup-policy.json          # Artifact Registry cleanup policy for Cloud Run source builds
├── deploy.sh                       # One-command .env-driven GCP Cloud Run + IAP deployment script
├── pyproject.toml                  # Python deps (fastapi, pydantic, stix2, google-cloud-firestore, pytest)
├── requirements.txt                # Production runtime Python dependencies for Cloud Run container
├── skills/                         # Canonical portable Agent Skills
│   ├── persona-investigate/SKILL.md
│   ├── persona-pivot/SKILL.md
│   ├── ecosystem-link/SKILL.md
│   └── persona-publish/SKILL.md
├── core/                           # Shared Python domain layer (CLI + FastAPI)
│   ├── __init__.py
│   ├── stix_ids.py                 # Deterministic OASIS UUIDv5 generator & STIX type prefixes
│   ├── models.py                   # Pydantic v2 STIX-aligned models (Persona, Ecosystem, Identifier,
│   │                               # Platform, Claim, Edge, Opinion, Event, InvestigationBundle)
│   ├── sanitizer.py                # Defanging, URL allowlist, raw PII / credential / secret detectors
│   ├── stix_exporter.py            # Lossless STIX 2.1 Bundle compiler + extension-definition + stix2 validator
│   ├── diff_engine.py              # Revision snapshot & field-level diff generator (incl. claim lifecycle diffs)
│   └── firestore_store.py          # Firestore Native Mode client (read & write methods, named DB via .env)
├── scripts/                        # Portable CLI tools invoked by skills or analyst
│   ├── validate_bundle.py          # Schema + STIX 2.1 parse + sanitization + referential integrity validator
│   ├── ingest.py                   # Runs local pytest gate -> upserts to Firestore -> writes revision
│   ├── export_stix.py              # Exports any persona/ecosystem/all from Firestore or local JSON to .stix.json
│   └── rollback.py                 # Restores a persona from an immutable Firestore revision snapshot
├── tests/                          # Automated pre-publish unit, API & gate tests
│   ├── conftest.py                 # Pytest fixtures & --bundle CLI option
│   ├── fixtures/
│   │   └── synthetic_persona.json  # Safe synthetic fixture for CI / unit tests
│   ├── test_models.py              # Schema, UUIDv5 determinism & OASIS WEP/confidence mapping tests
│   ├── test_sanitizer.py           # PII blocking, defanging & URL allowlist tests
│   ├── test_stix_exporter.py       # Verifies valid stix2.parse() bundles & false-positive opinion isolation
│   ├── test_api.py                 # Read-only FastAPI integration & STIX export endpoint tests
│   └── test_bundle_gate.py         # Parametrized gate executed against target bundle before push
├── backend/                        # Strictly READ-ONLY FastAPI service for Cloud Run
│   ├── __init__.py
│   ├── main.py                     # App factory, security headers, static SPA mount, /healthz
│   └── routes.py                   # GET-only routes: /api/overview, /api/personas, /api/ecosystems,
│                                   # /api/claims, /api/graph, /api/timeline,
│                                   # /api/personas/{id}/revisions, /api/personas/{id}/export.stix.json
├── frontend/                       # React + Vite + Tailwind + custom interactive SVG security graph SPA
│   ├── package.json
│   ├── vite.config.ts
│   └── src/
│       ├── api/client.ts           # Typed read-only fetch client
│       ├── types/dwpt.ts           # Shared TypeScript API & domain interfaces
│       ├── components/
│       │   ├── Badges.tsx             # Confidence, credibility & external reference link pills
│       │   ├── OverviewWatchlist.tsx  # Watchlist + Claim Signal-to-Noise badges
│       │   ├── graphLayout.ts         # Visual clustering & left-to-right / radial SVG tree layout engine
│       │   ├── RelationshipGraph.tsx  # Custom interactive SVG security graph (curved connectors, multi-persona scoping, granular node filters, PNG export, drawer)
│       │   ├── ActivityTimeline.tsx   # Multi-filter timeline (incl. Claim Type & Credibility) + Claim lifecycle drawer
│       │   ├── ClaimsLedger.tsx       # Filterable Claims Ledger table (Credibility, Scope, Price History, Sightings)
│       │   └── PersonaDossier.tsx     # Dossier, Claims Ledger tab, Changelog diffs, STIX 2.1 / MD / JSON export
│       └── App.tsx
└── data/
    └── investigations/             # GITIGNORED local working directory for live JSON bundles
```

---

## 2. Implementation Milestones (All Phase 1 Milestones Shipped)

### Milestone 1: STIX 2.1-Aligned Schema, Claims Model, Sanitizer & STIX Exporter (`core/`, `tests/`)
**Goal:** Establish a single STIX-aligned Pydantic v2 source of truth shared by the harness CLI and Cloud Run API, a lossless STIX 2.1 bundle exporter, and an unbypassable local safety gate.

- [x] **Task 1.1 — Deterministic STIX UUIDv5 Helper (`core/stix_ids.py`)**
  - Generates deterministic OASIS STIX 2.1 UUIDv5 IDs (`uuid.uuid5(OASIS_STIX_NS, canonical_key)`) for `threat-actor`, `intrusion-set`, `user-account`, `email-addr`, `domain-name`, `file`, `infrastructure`, `incident` (Claim), `identity` (Victim Org), `relationship`, `opinion`, `observed-data`, and `report`.
  - Guarantees idempotent claim fingerprinting: `claim_key = f"{canonical_victim_slug}:{claim_type}:{YYYY-MM}"` (or `f"{persona_slug}:{claim_type}:{topic_slug}:{YYYY-MM}"`).
- [x] **Task 1.2 — Pydantic v2 Models (`core/models.py`)**
  - Defines **OASIS STIX 2.1 Appendix A Confidence ↔ WEP** mapping (`Certain=100`, `Highly_Likely=90`, `Likely=70`, `Even_Chance=50`, `Unlikely=30`, `Highly_Unlikely=10`, `Impossible=0`, `Undetermined=None`) with validator enforcing consistency between `confidence` integer and `wep_label`.
  - Defines **STIX 2.1 `RelationshipType`** enum (`uses`, `operates`, `attributed-to`, `targets`, `part-of`, `claims-affiliation-with`, `collaborates-with`, `duplicate-of`, `impersonates`, `derived-from`, `disputes`).
  - Defines first-class **`Claim` (`incident--<uuid5>`)** model with `claim_slug`, 10-value `ClaimType` enum, `CredibilityVerdict` enum (`Verified`, `Plausible`, `Disputed_or_Recycled`, `Unlikely_Hyperbolic`, `Debunked_Hoax`, `Judgment_Withheld`), `ClaimLifecycleStatus` enum (`announced`, `negotiating`, `price_dropped`, `leaked_free`, `victim_confirmed`, `debunked`, `dormant`), `claimed_victim`, schema-only `claimed_scope`, `monetization` (incl. `price_history[]`), `proof_artifacts_observed[]`, `external_corroboration`, `supporting_event_ids[]`, and `linked_persona_ids[]`.
  - Defines **`Opinion` (`opinion--<uuid5>`)** model for negative false-positive disambiguation (`strongly-disagree`).
- [x] **Task 1.3 — Lossless STIX 2.1 Bundle Compiler (`core/stix_exporter.py`, `scripts/export_stix.py`)**
  - Compiles Firestore or local JSON bundles into a standards-compliant STIX 2.1 `bundle--<uuid>` validated via `stix2.parse(..., allow_custom=True)`.
  - Emits a formal STIX 2.1 `extension-definition` object for `x_dwpt_claim` on `incident` SDOs and emits separate victim `identity` (`identity_class: "organization"`) + `targets` SROs automatically.
  - Supports export safety flags: `min_confidence` (default `70`) and `include_opinions` (default `false`) so false-positive disambiguations never pollute downstream SIEM/TIP blocklists.
- [x] **Task 1.4 — Sanitizer, PII Blocker & Automated Gate (`core/sanitizer.py`, `scripts/validate_bundle.py`, `tests/`)**
  - Auto-defangs dark-web/malicious domains, IPs, and URLs; restricts clickable `external_references[].url` to `https://www.virustotal.com/gui/...` and verified non-darkweb `https://` URLs.
  - Hard-fails on bulk victim PII rows, consumer emails/phones/addresses in summaries or `claimed_scope`, `email:password` dumps, exploit payloads, or API/GCP secrets.
  - Verifies full referential integrity across `edges`, `claims.supporting_event_ids`, `events.claim_id`, `opinions.object_refs`, and verifies `stix_exporter.py` compiles a valid STIX 2.1 bundle with zero errors.

### Milestone 2: Firestore Persistence, Claim Merge, Diffing & Rollback CLI (`core/firestore_store.py`, `scripts/`)
**Goal:** Idempotent upserts into `<your-gcp-project-id>` / `dw-persona-tracker` (configured via `.env`) using ADC or scoped SA key, preserving multi-sighting claim lifecycles and versioned rollbacks.

- [x] **Task 2.1 — Firestore Client (`core/firestore_store.py`)**
  - Manages all 10 collections (`personas`, `ecosystems`, `identifiers`, `platforms`, `claims`, `edges`, `opinions`, `events`, `investigations`, `revisions`) against named DB `FIRESTORE_DATABASE` (`dw-persona-tracker`) in `GCP_PROJECT_ID` (required via environment / `.env`).
  - Supports **ADC** (local developer workstations) and **`GOOGLE_APPLICATION_CREDENTIALS`** (scoped `dw-persona-writer` SA key on external/headless machines).
  - Merges `claims` cleanly on re-investigation: appends new `supporting_event_ids[]`, `linked_persona_ids[]`, and `price_history[]` entries and updates `lifecycle_status` / `credibility_verdict` without losing prior history.
  - Maintains inverted `linked_persona_ids[]` on both `identifiers` and `claims` for instant cross-actor overlap queries.
- [x] **Task 2.2 — Revision Snapshots, Auto-Push & Rollback (`core/diff_engine.py`, `scripts/ingest.py`, `scripts/rollback.py`)**
  - `scripts/ingest.py --bundle <file> [--dry-run]` loads `.env`, executes the full `pytest` + STIX parse + PII gate first; aborts on any failure; computes field/claim/edge diffs; writes immutable `revisions/rev--<slug>--<seq>`; upserts atomically when green.
  - `scripts/rollback.py --persona <id> --revision <rev_id>` restores prior state cleanly.

### Milestone 3: Portable Cross-Harness Skill Suite (`skills/`, `AGENTS.md`, `CLAUDE.md`)
**Goal:** Codify the GTI + open-web investigation, STIX pivoting, claim deduplication, and validated publish workflow identically across Gemini CLI, Claude Code, and other MCP-compatible agent harnesses.

- [x] **Task 3.1 — Author the 4 Canonical Skills**
  - `skills/persona-investigate/SKILL.md`: Structured GTI DTM queries (dark web separated from surface web, explicit `since`/`until` RFC3339 date windows to avoid 60s timeouts), GTI `search_threats` / `search_threat_reports`, tightly scoped `ask_gti_agent` prompts (avoiding 3m timeouts), open-web collision verification, **Claim Extraction & Deduplication Rubric** (assigning `claim_slug`, `claim_type`, `credibility_verdict`, `lifecycle_status`, and schema-only scope), GTI permalink construction (`https://www.virustotal.com/gui/dark-web/<uuid>`), and `<<<UNTRUSTED_CONTENT>>>` injection delimiters.
  - `skills/persona-pivot/SKILL.md`: Tiered attributable identifier pivoting (Tox ID 76-hex, Session ID 66-hex `05...`, Telegram numeric IDs & `@handles`, Jabber/XMPP, emails, wallets, forum `original_id`, avatar hashes), STIX 2.1 `relationship_type` + OASIS 0–100 `confidence` assignment, mirror/forwarder exclusion, and STIX `opinion` (`strongly-disagree`) creation for disambiguated false positives.
  - `skills/ecosystem-link/SKILL.md`: Correlating personas via `collaborates-with`, `part-of`, `claims-affiliation-with`, `impersonates`, `duplicate-of`, OR shared `incident` (Claim) resale overlap (`derived-from` / shared `claim_id`).
  - `skills/persona-publish/SKILL.md`: Automated `validate_bundle.py` → `pytest` gate → `ingest.py` → optional `export_stix.py` check.
- [x] **Task 3.2 — Cross-Harness Adapters**
  - `AGENTS.md`, `CLAUDE.md`, `.claude/skills/` symlinks to `../../skills/*`, and `.mcp.json.example`.

### Milestone 4: Strictly Read-Only FastAPI Backend & STIX Export API (`backend/`)
**Goal:** Fast, read-only JSON & STIX 2.1 API serving Firestore data and compiled React SPA on port `8080`.

- [x] **Task 4.1 — Read-Only Endpoints (`backend/routes.py`)**
  - `GET /healthz` — Container health check.
  - `GET /api/overview` — Aggregate counts (including Claims breakdown by `credibility_verdict`), recent investigations, watchlist cards with Signal-to-Noise metrics.
  - `GET /api/personas` & `GET /api/personas/{persona_id}` — Full living dossier, identifiers, linked claims, ecosystems, opinions, references.
  - `GET /api/personas/{persona_id}/revisions` — Ordered revision changelog & diffs.
  - `GET /api/personas/{persona_id}/export.stix.json` — Live downloadable STIX 2.1 JSON bundle (`?min_confidence=70&include_opinions=false`).
  - `GET /api/ecosystems` & `GET /api/ecosystems/{ecosystem_id}`.
  - `GET /api/claims` & `GET /api/claims/{claim_id}` — Filterable claims ledger (`persona_id`, `claim_type`, `credibility_verdict`, `lifecycle_status`, `sector`, `region`, `q`) + linked sightings.
  - `GET /api/graph` — Interactive SVG security graph payload (`?persona_ids=&persona_id=&ecosystem_id=&min_confidence=0&include_claims=true&include_opinions=false`).
  - `GET /api/timeline` — Filtered sightings (`persona_ids`, `persona_id`, `ecosystem_id`, `claim_id`, `claim_type`, `credibility_verdict`, `source_type`, `min_confidence`, `since`, `until`, `q`) + sparkline counts.
- [x] **Task 4.2 — Hardening (`backend/main.py`)**
  - Enforces `GET`-only routes and strict security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`).

### Milestone 5: Dark-Mode CTI Dashboard Frontend (`frontend/`)
**Goal:** High-contrast dark-mode analyst workbench (React 19, Vite, Tailwind CSS v4, Lucide icons, custom interactive SVG security graph).

- [x] **Task 5.1 — View 1: Overview & Persona Watchlist (`OverviewWatchlist.tsx`)** — KPI strip (incl. `Verified` vs. `Plausible` vs. `Unlikely_Hyperbolic` Claims) and watchlist cards with Signal-to-Noise badges.
- [x] **Task 5.2 — View 2: Interactive SVG Security Graph (`RelationshipGraph.tsx`, `graphLayout.ts`)** — Custom interactive SVG canvas with left-to-right clustered tree & radial layouts, curved gradient connectors, distinct STIX node styles (`threat-actor`, `intrusion-set`, `user-account`/`file`/`domain-name`, `infrastructure`, toggleable `incident` Claims & `identity` Victims), multi-persona scoping, STIX 0–100 confidence slider, granular node/kind filtering drawer, 1-hop/2-hop focus, show/hide Disambiguated False Positives (`opinion`) toggle, drag/pan/zoom, PNG export, and provenance inspection drawer.
- [x] **Task 5.3 — View 3: Interactive Multi-Filter Timeline (`ActivityTimeline.tsx`)** — Filter by Persona(s), Ecosystem, Source Type, **Claim Type**, **Claim Credibility**, STIX Confidence, Date Range, and Search; clicking a Claim pill opens the full Claim Lifecycle Drawer (price history, corroboration, all grouped sightings); clicking an identifier jumps to the Graph.
- [x] **Task 5.4 — View 4: Persona Dossier, Claims Ledger & Profile Changelog (`PersonaDossier.tsx`, `ClaimsLedger.tsx`)** — Dedicated **Claims Ledger** tab, **Overview/Identifiers/False Positives** tab, **Profile Changelog** diffs tab, and one-click **Export STIX 2.1 (`.stix.json`)**, **Markdown**, and **JSON** controls.

### Milestone 6: Containerization & GCP Deployment (`.env`-Configured)
**Goal:** Reproducible, zero-idle-cost, IAP-protected Cloud Run deployment without manual Artifact Registry management.

- [x] **Task 6.1 — Multi-Stage Container & `.env`-Driven Deploy Script (`Dockerfile`, `deploy.sh`, `ar-cleanup-policy.json`)**

---

## 3. GCP Deployment Architecture & Verified `gcloud` Runbook

### 3.1 Key GCP Choices
- **Artifact Registry:** Not needed manually — `gcloud beta run deploy --source .` builds via Cloud Build from `Dockerfile` and uses Cloud Run's auto-managed `cloud-run-source-deploy` Artifact Registry repo in your configured `GCP_REGION`.
- **Firestore Location:** Co-located in **`<your-gcp-project-id>` / `<your-gcp-region>`** under dedicated named database **`dw-persona-tracker`** (zero collision with `(default)`).
- **Organization-Scoped IAP:** Uses Cloud Run native built-in IAP (`gcloud beta run deploy --iap --no-allow-unauthenticated`), avoiding ~$18+/mo Global Load Balancer idle costs.

### 3.2 Step-by-Step GCP Provisioning Commands

Alternatively, configure `.env` (`cp .env.example .env`) and run `./deploy.sh --bootstrap` to execute all 5 steps automatically.

#### Step 1: Set Project & Enable Required APIs
```bash
export GCP_PROJECT_ID="<your-gcp-project-id>"
export GCP_REGION="asia-southeast1"
export FIRESTORE_DATABASE="dw-persona-tracker"
export SERVICE_NAME="dw-persona-tracker"
export IAP_MEMBER="domain:<your-org-domain>"

gcloud config set project "$GCP_PROJECT_ID"

gcloud services enable \
  run.googleapis.com \
  cloudbuild.googleapis.com \
  artifactregistry.googleapis.com \
  firestore.googleapis.com \
  iap.googleapis.com \
  --project="$GCP_PROJECT_ID"
```

#### Step 2: Create Dedicated Firestore Native Database
```bash
gcloud firestore databases create \
  --database="$FIRESTORE_DATABASE" \
  --location="$GCP_REGION" \
  --type=firestore-native \
  --project="$GCP_PROJECT_ID"
```

#### Step 3: Create Least-Privilege Service Accounts (Reader vs. Writer Split)
```bash
# 1. Read-only SA for Cloud Run (zero write capability)
gcloud iam service-accounts create dw-persona-reader \
  --display-name="DW Persona Tracker Read-Only UI" \
  --project="$GCP_PROJECT_ID"

gcloud projects add-iam-policy-binding "$GCP_PROJECT_ID" \
  --member="serviceAccount:dw-persona-reader@${GCP_PROJECT_ID}.iam.gserviceaccount.com" \
  --role="roles/datastore.viewer"

# 2. Writer SA (optional — for external portable harnesses like Claude Code)
gcloud iam service-accounts create dw-persona-writer \
  --display-name="DW Persona Tracker Harness Writer" \
  --project="$GCP_PROJECT_ID"

gcloud projects add-iam-policy-binding "$GCP_PROJECT_ID" \
  --member="serviceAccount:dw-persona-writer@${GCP_PROJECT_ID}.iam.gserviceaccount.com" \
  --role="roles/datastore.user"
```

#### Step 4: Deploy Read-Only Dashboard to Cloud Run with Built-in IAP
```bash
gcloud beta run deploy "$SERVICE_NAME" \
  --source . \
  --region "$GCP_REGION" \
  --project "$GCP_PROJECT_ID" \
  --service-account="dw-persona-reader@${GCP_PROJECT_ID}.iam.gserviceaccount.com" \
  --no-allow-unauthenticated \
  --iap \
  --set-env-vars="GCP_PROJECT_ID=${GCP_PROJECT_ID},FIRESTORE_DATABASE=${FIRESTORE_DATABASE}" \
  --memory=512Mi \
  --cpu=1 \
  --min-instances=0 \
  --max-instances=3 \
  --timeout=60
```

#### Step 5: Grant Organization-Scoped IAP Access
```bash
gcloud beta iap web add-iam-policy-binding \
  --resource-type=cloud-run \
  --service="$SERVICE_NAME" \
  --region="$GCP_REGION" \
  --member="$IAP_MEMBER" \
  --role="roles/iap.httpsResourceAccessor" \
  --project="$GCP_PROJECT_ID"
```

---

## 4. Verification & Acceptance Checklist

1. **Local Gate & STIX 2.1 Unit Tests:** `pytest tests/` passes 100%, confirming:
   - Raw victim PII rows, consumer emails/phones/addresses, credential dumps, undefanged dark-web domains, and dangling claim/edge references are hard-blocked.
   - `core/stix_exporter.py` outputs valid STIX 2.1 JSON verified by `stix2.parse(..., allow_custom=True)` and omits `opinion` false-positive nodes by default (`include_opinions=false`).
   - Multi-post sightings referencing the same victim/timeframe deduplicate cleanly onto a single `Claim` (`incident--<uuid5>`).
2. **Seed Ingestion & STIX Export Drill:** Push a local bundle (e.g., `data/investigations/phantom-broker-99.json`) to `<your-gcp-project-id>` / `dw-persona-tracker`; verify idempotent re-run creates zero duplicates; export STIX 2.1 bundles via `scripts/export_stix.py` and verify clean parse.
3. **Rollback Drill:** Modify a claim lifecycle state, re-ingest, run `scripts/rollback.py`, and confirm Firestore reverts cleanly.
4. **Cloud Run Security Verification:** Unauthenticated requests hit IAP gate (`401`/`302`); authorized users in `<IAP_MEMBER>` load all 4 views + Claims Ledger + STIX 2.1 download; container env has zero GTI/Gemini keys; runtime SA holds only `roles/datastore.viewer`.
5. **Cross-Harness Portability Check:** Open `dw_persona_tracker/` in a fresh Gemini CLI, Claude Code, or other MCP-compatible agent session and confirm skill discovery via `AGENTS.md` / `CLAUDE.md`.
