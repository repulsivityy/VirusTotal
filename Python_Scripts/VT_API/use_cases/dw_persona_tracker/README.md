# Dark Web Persona Tracker (DWPT)

A portable, **STIX 2.1-aligned**, agent-populated dark-web threat actor profiling & claim-tracking system paired with a strictly **read-only** living intelligence dashboard hosted on **Google Cloud Run** and backed by **Google Cloud Firestore** (`<your-gcp-project-id>` / named database `dw-persona-tracker`, configured via `.env`).

---

## Architecture at a Glance

```text
[Analyst + Portable Harness: Gemini CLI / Claude Code / MCP-Compatible Harnesses]
     │  (Uses codified skills/ + GTI MCP + GTI Agentic + Open Web)
     ▼
[Local Validation & Unit-Test Gate]  ──▶  Pydantic v2 + STIX 2.1 Parse + Defang + No-PII pytest
     │  (Auto-push on green tests via GCP ADC or scoped SA key)
     ▼
[Cloud Firestore: <your-gcp-project-id> / dw-persona-tracker]
     │  (STIX UUIDv5 graph nodes/edges, first-class Claims, Opinions, Timeline, Revisions)
     ▼
[Cloud Run: dw-persona-tracker (Read-Only + Built-in IAP for domain:<your-org-domain>)]
     └─ FastAPI Read & STIX 2.1 Export API + React/Vite/Tailwind Custom Interactive SVG Security Graph SPA
        (ZERO live GTI API keys • ZERO write endpoints • One-click STIX 2.1 / GTI refs)
```

### Core Design Principles
1. **Decoupled Write vs. Read Planes:** All GTI MCP / GTI Agentic investigations run in the analyst's portable harness (**Gemini CLI**, **Claude Code**, or other MCP-compatible agent harnesses). Cloud Run is **100% read-only** (`roles/datastore.viewer` only) with zero GTI credentials on the server.
2. **STIX 2.1-Aligned Relationships & Lossless Export:** Entities and relationships natively adopt OASIS STIX 2.1 deterministic UUIDv5 IDs (`threat-actor--`, `intrusion-set--`, `user-account--`, `incident--`, `relationship--`, `opinion--`), STIX 2.1 `relationship_type`s (`uses`, `attributed-to`, `targets`, `part-of`, `derived-from`, `impersonates`, `duplicate-of`), and OASIS Appendix A confidence integers (`0–100` mapped 1-to-1 with WEP) so any persona or ecosystem exports cleanly to **STIX 2.1 JSON** for GTI, Google SecOps, OpenCTI, or MISP.
3. **First-Class Claim Identification & Credibility Ledger:** Distinct threat claims (`claims` / STIX `incident` SDOs) are separated from raw sightings (`events` / `observed-data`) with deterministic deduplication keys, a 10-category `claim_type` taxonomy, credibility verdicts (`Verified`, `Plausible`, `Disputed_or_Recycled`, `Unlikely_Hyperbolic`, `Debunked_Hoax`, `Judgment_Withheld`), lifecycle tracking, and pricing history — separating *who claimed it* from *whether the claim is real*.
4. **Custom Interactive SVG Security Graph:** Visualizes persona footprints with a left-to-right clustered tree and radial layout, curved gradient connectors, visual grouping (`Forums`, `Telegram`, `Messaging`, `Crypto wallets`, `Web & email`, `Claims`), multi-persona scoping, granular node/kind visibility filters, drag/pan/zoom, and high-DPI PNG export.
5. **False-Positive Quarantine (`opinion` SDO):** Naming collisions (such as a legitimate security blog sharing a threat actor's handle) are recorded as STIX `opinion` (`strongly-disagree`) objects rather than `related-to` edges, preventing downstream SIEM/TIP exports from ingesting false positives as IOCs.
6. **Single-Folder Portability & Automated Safety Gate:** Skills (`skills/`), cross-harness adapters (`AGENTS.md`, `CLAUDE.md`, `.claude/skills/`), schemas, tests, and CLIs all live in this directory. Local tests block raw victim PII and credentials before Firestore writes, and immutable revisions support instant rollback.

---

## Documentation Map

- [`PRD.md`](./PRD.md) — Product vision, STIX 2.1 object & relationship mapping, first-class Claims taxonomy & credibility matrix, 4-skill suite specification, PII guardrails, and synthetic validation patterns.
- [`Implementation_Plan.md`](./Implementation_Plan.md) — Folder structure, 6 build milestones, STIX 2.1 exporter architecture, and `.env`-driven GCP provisioning & deployment runbook.

---

## Configuration (`.env`) & Portable Harness Setup

Copy `.env.example` to `.env` (gitignored) and fill in your GCP project, region, Firestore database name, and IAP principal (`domain:<your-org-domain>`, a group, or a user):

```bash
cp .env.example .env
# Edit .env with your GCP_PROJECT_ID, GCP_REGION, FIRESTORE_DATABASE, SERVICE_NAME, and IAP_MEMBER
```

### 1. Local Workstation (Gemini CLI / MCP-Compatible Harness + GCP ADC)
```bash
gcloud auth application-default login
gcloud config set project <your-gcp-project-id>
```
Open this folder in your MCP-compatible AI harness (which reads `AGENTS.md` and `skills/*/SKILL.md`) with `gti` and `gti-agentic` MCP servers enabled, then prompt the agent (e.g., *"Use `persona-investigate` and `persona-pivot` to profile `<Alias>`, then run `persona-publish`"*).

### 2. Service-Account Environment (Claude Code + External Workstation)
1. Copy `.mcp.json.example` to `.mcp.json` (gitignored) and provide `GTI_API_KEY` via environment variable.
2. Copy `.env.example` to `.env` and set `GCP_PROJECT_ID=<your-gcp-project-id>`, `FIRESTORE_DATABASE=dw-persona-tracker`, and `GOOGLE_APPLICATION_CREDENTIALS` pointing to a scoped `dw-persona-writer` service account key stored **outside** this repository (`chmod 600 ~/.config/dw_persona_tracker/sa-key.json`):
   ```bash
   export GCP_PROJECT_ID="<your-gcp-project-id>"
   export FIRESTORE_DATABASE="dw-persona-tracker"
   export GOOGLE_APPLICATION_CREDENTIALS="$HOME/.config/dw_persona_tracker/sa-key.json"
   ```
3. Launch `claude` inside this directory (`CLAUDE.md` and `.claude/skills/` automatically load the same 4 canonical skills).

---

## Example Investigation Bundle Schema (Synthetic, STIX 2.1 + Claims)

Live investigation bundles live in `data/investigations/` (gitignored — never committed to Git). Below is a **synthetic** example showing the STIX 2.1-aligned structure, first-class `claims[]`, `edges[]`, and `opinions[]`:

```json
{
  "schema_version": "2.0",
  "stix_spec_version": "2.1",
  "persona": {
    "id": "threat-actor--16c3b833-bbd6-5ad6-b77b-ada48ddd5f68",
    "slug": "phantom-broker-99",
    "display_name": "PhantomBroker99",
    "known_aliases": ["PhantomBroker99", "PB99_Sales"],
    "status": "active",
    "summary": "Financially motivated data broker advertising logistics and retail customer databases across underground forums and Telegram.",
    "motivations": ["Financial Gain"],
    "primary_languages": ["en", "ru"],
    "targeted_sectors": ["Logistics", "Retail"],
    "targeted_regions": ["AU", "US"],
    "ttps": ["T1530", "T1567"],
    "confidence": 90,
    "overall_credibility_wep": "Highly_Likely",
    "first_seen": "2026-08-01T10:00:00Z",
    "last_seen": "2026-12-10T14:30:00Z",
    "ecosystem_ids": ["intrusion-set--d551b278-b680-5e79-8775-2fa9dd14c331"],
    "gti_references": [
      {
        "source_name": "Google Threat Intelligence Dark Web",
        "description": "GTI Dark Web Listing (Synthetic Example)",
        "url": "https://www.virustotal.com/gui/dark-web/00000000-0000-4000-8000-000000000001",
        "external_id": "00000000-0000-4000-8000-000000000001"
      }
    ],
    "open_web_references": [
      {
        "source_name": "Example Security News",
        "description": "Acme Logistics Breach Reporting",
        "url": "https://example.com/news/acme-logistics-breach"
      }
    ]
  },
  "ecosystems": [
    {
      "id": "intrusion-set--d551b278-b680-5e79-8775-2fa9dd14c331",
      "slug": "example-extortion-ring",
      "name": "Example Extortion Ring",
      "ecosystem_type": "cluster",
      "summary": "Loosely affiliated data-extortion brokers sharing negotiation channels.",
      "gti_collection_id": null,
      "member_persona_ids": ["threat-actor--16c3b833-bbd6-5ad6-b77b-ada48ddd5f68"],
      "first_seen": "2026-08-01T10:00:00Z",
      "last_seen": "2026-12-10T14:30:00Z"
    }
  ],
  "platforms": [
    {
      "id": "infrastructure--216f53fa-4a75-55d5-8859-926bb298ad3a",
      "slug": "example-forum",
      "name": "example-forum[.]local",
      "platform_type": "darkweb_forum",
      "domain_defanged": "example-forum[.]local"
    }
  ],
  "identifiers": [
    {
      "id": "user-account--455303e5-4237-5311-b5d0-9db8669d7bf1",
      "identifier_type": "tox_id",
      "stix_type": "user-account",
      "stix_account_type": "tox",
      "value_display": "0000000000000000000000000000000000000000000000000000000000000000000000000001",
      "value_normalized": "0000000000000000000000000000000000000000000000000000000000000000000000000001",
      "platform": "Tox P2P Messenger",
      "first_seen": "2026-12-01T09:00:00Z",
      "last_seen": "2026-12-10T14:30:00Z",
      "notes": "Disclosed in sales thread; pivoted across DTM with 0 collisions on other handles."
    },
    {
      "id": "domain-name--32763b0c-0957-56ba-92d5-536a1c1a0fed",
      "identifier_type": "domain_defanged",
      "stix_type": "domain-name",
      "stix_account_type": null,
      "value_display": "phantombroker[.]example",
      "value_normalized": "phantombroker.example",
      "platform": "Open Web",
      "first_seen": "2026-11-20T00:00:00Z",
      "last_seen": "2026-12-01T00:00:00Z",
      "notes": "Candidate naming collision; quarantined via STIX opinion (strongly-disagree)."
    }
  ],
  "claims": [
    {
      "id": "incident--3c77f00f-007e-50d0-ac1b-070d6666bba9",
      "claim_slug": "claim--acme-logistics-202612-data-breach-sale",
      "title": "Acme Logistics 2M Customer Database Sale",
      "claim_type": "data_breach_sale",
      "credibility_verdict": "Verified",
      "attribution_confidence": 90,
      "attribution_wep": "Highly_Likely",
      "lifecycle_status": "victim_confirmed",
      "summary": "Advertised a 2M-row customer database allegedly exfiltrated from Acme Logistics; victim publicly confirmed unauthorized access. Schema headers only recorded.",
      "claimed_victim": {
        "org_name": "Acme Logistics",
        "domain_defanged": "acmelogistics[.]example",
        "sector": "Logistics",
        "region_iso2": "AU"
      },
      "claimed_scope": {
        "record_count": 2000000,
        "data_volume_gb": 18.5,
        "data_fields_schema": ["email", "name", "phone", "shipping_address"]
      },
      "monetization": {
        "asking_price_usd_min": 50000,
        "asking_price_usd_max": 75000,
        "price_history": [
          { "date": "2026-12-01", "price_usd": 75000, "note": "Initial forum asking price" },
          { "date": "2026-12-08", "price_usd": 50000, "note": "Negotiation discount via Tox" }
        ],
        "escrow_mentioned": true
      },
      "proof_artifacts_observed": ["sample_schema_posted_redacted", "victim_public_disclosure"],
      "external_corroboration": {
        "victim_acknowledged": true,
        "gtig_report_id": null,
        "corroborating_refs": [
          {
            "source_name": "Example Security News",
            "description": "Acme Logistics confirms breach",
            "url": "https://example.com/news/acme-logistics-breach"
          }
        ]
      },
      "linked_persona_ids": ["threat-actor--16c3b833-bbd6-5ad6-b77b-ada48ddd5f68"],
      "supporting_event_ids": ["observed-data--f452aecf-92c7-5fb9-8739-77a7ccb8c9b1"],
      "first_seen": "2026-12-01T09:00:00Z",
      "last_seen": "2026-12-08T14:30:00Z"
    }
  ],
  "edges": [
    {
      "id": "relationship--b568ec69-023a-54c0-9b8b-4d1cbd5d75c4",
      "source_ref": "threat-actor--16c3b833-bbd6-5ad6-b77b-ada48ddd5f68",
      "target_ref": "user-account--455303e5-4237-5311-b5d0-9db8669d7bf1",
      "relationship_type": "uses",
      "confidence": 100,
      "wep_label": "Certain",
      "rationale": "Disclosed directly by verified forum account in sales thread negotiation replies.",
      "pivot_hop": 0,
      "start_time": "2026-12-01T09:00:00Z",
      "stop_time": "2026-12-10T14:30:00Z",
      "external_references": [
        {
          "source_name": "Google Threat Intelligence Dark Web",
          "description": "GTI Dark Web Thread",
          "url": "https://www.virustotal.com/gui/dark-web/00000000-0000-4000-8000-000000000001",
          "external_id": "00000000-0000-4000-8000-000000000001"
        }
      ]
    },
    {
      "id": "relationship--843304c2-5656-5b31-8802-d120489befd4",
      "source_ref": "incident--3c77f00f-007e-50d0-ac1b-070d6666bba9",
      "target_ref": "threat-actor--16c3b833-bbd6-5ad6-b77b-ada48ddd5f68",
      "relationship_type": "attributed-to",
      "confidence": 90,
      "wep_label": "Highly_Likely",
      "rationale": "Listed directly by PhantomBroker99 with verifiable Tox negotiation handle.",
      "pivot_hop": 0,
      "start_time": "2026-12-01T09:00:00Z",
      "stop_time": "2026-12-08T14:30:00Z",
      "external_references": [
        {
          "source_name": "Google Threat Intelligence Dark Web",
          "description": "GTI Dark Web Thread",
          "url": "https://www.virustotal.com/gui/dark-web/00000000-0000-4000-8000-000000000001",
          "external_id": "00000000-0000-4000-8000-000000000001"
        }
      ]
    }
  ],
  "opinions": [
    {
      "id": "opinion--3d40aa57-1ec7-5351-9df2-6e45b766566c",
      "opinion": "strongly-disagree",
      "explanation": "phantombroker[.]example is an unrelated legitimate security researcher blog; excluded from standard STIX IOC exports.",
      "object_refs": [
        "threat-actor--16c3b833-bbd6-5ad6-b77b-ada48ddd5f68",
        "domain-name--32763b0c-0957-56ba-92d5-536a1c1a0fed"
      ],
      "external_references": []
    }
  ],
  "events": [
    {
      "id": "observed-data--f452aecf-92c7-5fb9-8739-77a7ccb8c9b1",
      "timestamp": "2026-12-01T09:00:00Z",
      "title": "Initial Forum Listing for Acme Logistics Customer Database",
      "summary": "Posted initial sale advertisement for 2M Acme Logistics records ($75,000 asking price) with Tox negotiation handle; no raw PII stored.",
      "persona_ids": ["threat-actor--16c3b833-bbd6-5ad6-b77b-ada48ddd5f68"],
      "ecosystem_ids": [],
      "claim_id": "incident--3c77f00f-007e-50d0-ac1b-070d6666bba9",
      "platform_id": "infrastructure--216f53fa-4a75-55d5-8859-926bb298ad3a",
      "source_channel_type": "darkweb_forum",
      "event_type": "claim_announcement",
      "confidence": 90,
      "wep_label": "Highly_Likely",
      "extracted_identifier_ids": ["user-account--455303e5-4237-5311-b5d0-9db8669d7bf1"],
      "external_references": [
        {
          "source_name": "Google Threat Intelligence Dark Web",
          "description": "GTI Dark Web Post",
          "url": "https://www.virustotal.com/gui/dark-web/00000000-0000-4000-8000-000000000001",
          "external_id": "00000000-0000-4000-8000-000000000001"
        }
      ]
    }
  ],
  "investigation_meta": {
    "id": "report--686b93c2-e349-5ab0-abd4-4169467d424d",
    "harness": "gemini-cli",
    "model": "gemini",
    "skills_used": ["persona-investigate", "persona-pivot", "persona-publish"],
    "pivots_attempted": [
      {
        "identifier_type": "tox_id",
        "value": "0000000000000000000000000000000000000000000000000000000000000000000000000001",
        "outcome": "Confirmed across 2 threads; 0 collisions on other aliases."
      }
    ],
    "investigated_at": "2026-12-18T15:30:00Z"
  }
}
```

---

## Publishing, STIX 2.1 Export & Rollback Workflow

All CLI scripts automatically load `.env` (`GCP_PROJECT_ID`, `FIRESTORE_DATABASE`):

```bash
# 1. Validate local bundle + STIX 2.1 parse + PII/defang/integrity pytest gate
python scripts/validate_bundle.py --bundle data/investigations/phantom-broker-99.json
pytest tests/test_bundle_gate.py --bundle data/investigations/phantom-broker-99.json

# 2. Validate & auto-push to Firestore (<your-gcp-project-id> / dw-persona-tracker)
python scripts/ingest.py --bundle data/investigations/phantom-broker-99.json

# 3. Export a standards-compliant STIX 2.1 bundle (defaults: min_confidence=70, exclude false-positive opinions)
python scripts/export_stix.py --persona phantom-broker-99 --min-confidence 70 --out data/exports/phantom-broker-99.stix.json

# 4. Revert to a prior immutable revision if needed
python scripts/rollback.py --persona phantom-broker-99 --revision rev--phantom-broker-99--0001
```

---

## Deploying to Google Cloud Run (`.env`-Driven)

Full one-time provisioning commands (APIs, named Firestore database `dw-persona-tracker`, least-privilege `dw-persona-reader` / `dw-persona-writer` SAs, and organization-scoped IAP policy) are in [`Implementation_Plan.md`](./Implementation_Plan.md#32-step-by-step-gcp-provisioning-commands) and automated in `deploy.sh`.

Configure `.env` first (`cp .env.example .env`), then run:

```bash
# First-time bootstrap (APIs, Firestore DB, Reader/Writer SAs, Cloud Run deploy, IAP binding)
./deploy.sh --bootstrap

# Subsequent deployments (reads GCP_PROJECT_ID, GCP_REGION, FIRESTORE_DATABASE, SERVICE_NAME from .env)
./deploy.sh
```

Or run `gcloud beta run deploy` manually with your project values:

```bash
gcloud beta run deploy dw-persona-tracker \
  --source . \
  --region asia-southeast1 \
  --project <your-gcp-project-id> \
  --service-account="dw-persona-reader@<your-gcp-project-id>.iam.gserviceaccount.com" \
  --no-allow-unauthenticated \
  --iap \
  --set-env-vars="GCP_PROJECT_ID=<your-gcp-project-id>,FIRESTORE_DATABASE=dw-persona-tracker"
```

---

## Security & Data Governance Guardrails

- **No Live Secrets on Cloud Run:** Neither `GTI_API_KEY` nor `GEMINI_API_KEY` is mounted or referenced in the Cloud Run container.
- **No Raw Victim PII:** `core/sanitizer.py` and `tests/test_bundle_gate.py` block raw consumer PII rows, credential dumps, and secrets before Firestore writes; claims store schema header names only.
- **Safe STIX Exports:** Disambiguated false positives live in STIX `opinion` (`strongly-disagree`) objects and are excluded from default STIX exports so downstream TIP/SIEM tools never ingest false IOCs.
- **Git Hygiene:** `.env`, `data/investigations/`, `data/exports/`, `.mcp.json`, and service account keys are `.gitignore`d.
