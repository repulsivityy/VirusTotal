---
name: persona-publish
description: Runs the local Pydantic v2, STIX 2.1 parse, PII/secret sanitizer, and pytest bundle gate on data/investigations/<slug>.json, then automatically publishes validated persona profiles to Firestore (configured via .env) with an immutable revision snapshot.
---

# Persona Publish Skill

Use this skill to validate and publish any draft investigation JSON bundle to Google Cloud Firestore (`GCP_PROJECT_ID` and `FIRESTORE_DATABASE` loaded from `.env`).

## Automated Gate & Publish Workflow

Run all commands from the repository root (`dw_persona_tracker/`):

### Step 1: Run Standalone Validation (Fast Feedback)
```bash
.venv/bin/python scripts/validate_bundle.py --bundle data/investigations/<slug>.json
```
- If validation reports schema errors, undefanged dark-web domains, clickable dark-web URLs, STIX 2.1 parse issues, or suspected victim PII/secrets: **fix the JSON bundle first** (never weaken or skip the sanitizer!) and re-run Step 1 until it prints `VALIDATION PASSED`.

### Step 2: Run Automated `pytest` Gate + Firestore Upsert
```bash
.venv/bin/python scripts/ingest.py --bundle data/investigations/<slug>.json
```
- `scripts/ingest.py` automatically runs `pytest tests/test_bundle_gate.py --bundle=...` before connecting to Firestore.
- **Authentication:** Uses GCP ADC (`gcloud auth application-default login`) on local workstations, or `GOOGLE_APPLICATION_CREDENTIALS` pointing to an external scoped `dw-persona-writer` service account key in external/headless environments. Ensure `.env` (copied from `.env.example`) defines `GCP_PROJECT_ID` and `FIRESTORE_DATABASE`.
- Pass `--dry-run` if you only want to preview the Firestore diff without writing.

### Step 3: Optional STIX 2.1 Verification Export
```bash
.venv/bin/python scripts/export_stix.py \
  --bundle data/investigations/<slug>.json \
  --min-confidence 70 \
  --out data/exports/<slug>.stix.json
```

### Step 4: Report Summary (and Rollback Reference)
Report to the user:
- Published `Persona` name & STIX ID,
- Assigned immutable `Revision ID` (e.g., `rev--<slug>--0002`),
- Diff summary (`+claims`, `+identifiers`, `+edges`, `+events`, claim lifecycle updates),
- Note that any unintended merge can be reverted in one command via:
  ```bash
  .venv/bin/python scripts/rollback.py --persona <slug> --revision <previous_rev_id>
  ```
