# Dark Web Persona Tracker — Agent Instructions (Gemini CLI / MCP-Compatible Harnesses)

This repository is a portable, STIX 2.1-aligned dark-web threat actor profiling harness paired with a strictly read-only Cloud Run dashboard (`<your-gcp-project-id>` / Firestore DB `dw-persona-tracker`, configured via `.env`).

## Codified Investigation Skills
Always read and follow the canonical skills under `skills/` in order when investigating or updating a persona:
1. `skills/persona-investigate/SKILL.md` — GTI DTM + Threat Reports + scoped GTI Agentic + open-web tracing & Claim deduplication (`incident--<uuid5>`).
2. `skills/persona-pivot/SKILL.md` — Bounded 2-hop attributable identifier pivoting (Tox ID, Session ID, Telegram IDs/handles, Jabber, wallets, forum IDs, avatar hashes) + STIX `opinion` false-positive quarantine.
3. `skills/ecosystem-link/SKILL.md` — Linking personas into collaborators or Groups/Ecosystems (`intrusion-set--<uuid5>`).
4. `skills/persona-publish/SKILL.md` — Local Pydantic/STIX/PII pytest gate + automated Firestore upsert with immutable revision snapshot.

## Non-Negotiable Rules
- Never store raw victim PII (consumer emails, phones, addresses), `email:password` credentials, exploit payloads, or API/GCP secrets in any JSON bundle or Markdown file.
- Never commit `data/investigations/`, `data/exports/`, `.env`, `.mcp.json`, or `*sa-key*.json` to Git.
- Always generate deterministic OASIS STIX 2.1 UUIDv5 IDs using `core/stix_ids.py`.
- Always run `scripts/validate_bundle.py` and `scripts/ingest.py` (which enforces `pytest tests/test_bundle_gate.py`) before claiming a profile update is published.
