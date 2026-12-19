# Dark Web Persona Tracker — Claude Code Instructions

This repository is portable across MCP-compatible AI harnesses (Claude Code, Gemini CLI, etc.). All canonical skills live under `skills/` and are symlinked into `.claude/skills/` for automatic discovery by Claude Code.

## Investigation Workflow
When asked to investigate, pivot on, link, or update a dark-web threat actor persona:
1. Run `persona-investigate` (`.claude/skills/persona-investigate/SKILL.md`) using the configured GTI MCP (`gti`, `gti-agentic`) and web search tools to gather telemetry, deduplicate distinct Claims (`incident--<uuid5>`), and draft `data/investigations/<slug>.json`.
2. Run `persona-pivot` (`.claude/skills/persona-pivot/SKILL.md`) to pivot on Tox IDs, Session IDs, Telegram IDs/handles, Jabber, wallets, forum IDs, and avatar hashes, assigning OASIS STIX 2.1 `relationship_type`s + `0–100` confidence scores and quarantining naming collisions via STIX `opinion` (`strongly-disagree`).
3. Run `ecosystem-link` (`.claude/skills/ecosystem-link/SKILL.md`) if multi-persona or group/cluster relationships are found.
4. Run `persona-publish` (`.claude/skills/persona-publish/SKILL.md`) to execute the local `pytest` + PII/defang/STIX gate and upsert directly to Firestore (`<your-gcp-project-id>` / `dw-persona-tracker` configured via `.env`).

## External / Service-Account Environment Setup
- Configure GTI MCP in local `.mcp.json` (copied from `.mcp.json.example`; gitignored).
- Copy `.env.example` to `.env` (gitignored) and set `GCP_PROJECT_ID=<your-gcp-project-id>`, `FIRESTORE_DATABASE=dw-persona-tracker`, and `GOOGLE_APPLICATION_CREDENTIALS` pointing to a `dw-persona-writer` service account key stored **outside** this repository (`chmod 600`).
- Never write raw victim PII, credentials, or secrets into `data/investigations/*.json` or commit live bundles to Git.
