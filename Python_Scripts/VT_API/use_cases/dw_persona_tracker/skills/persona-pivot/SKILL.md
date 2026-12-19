---
name: persona-pivot
description: Extracts attributable identifiers (Tox IDs, Session IDs, Telegram handles/numeric channel IDs, Jabber/XMPP, PGP fingerprints, emails, wallets, forum IDs, avatar hashes) from an investigation, executes bounded 2-hop pivots across GTI DTM and open web, assigns OASIS STIX 2.1 relationship edges and confidence scores, and quarantines naming collisions as STIX opinions.
---

# Persona Pivot Skill

Use this skill after `persona-investigate` (or whenever a new identifier is discovered) to trace cross-platform aliases and verify attribution with strict anti-conflation discipline.

## Identifier Priority Tiers

### Tier 1 — Cryptographic & Immutable Platform IDs (Highest Attribution Weight: `confidence: 90–100`)
Extract and pivot on every exact match across GTI DTM (`search_digital_threat_monitoring`) and open web:
- **Tox ID:** 76-character hex string (`\b[0-9A-Fa-f]{76}\b`) → STIX `user-account` (`account_type: "tox"`)
- **Session ID:** 66-character hex string prefixed `05` (`\b05[0-9A-Fa-f]{64}\b`) → STIX `user-account` (`account_type: "session"`)
- **Telegram Numeric Channel/User ID:** e.g., `-100...` (`channel.channel_id` / `sender.telegram.user_id`) — persists across channel renames! → STIX `user-account` (`account_type: "telegram"`)
- **Forum Account Original ID:** `<forum_domain>:<author.original_id>:<handle>` → STIX `user-account` (`account_type: "darkweb-forum"`)
- **Avatar File SHA-256:** `author.avatar_file.hashes.sha256` → STIX `file`
- **Cryptocurrency Wallets:** BTC (`bc1...`, `[13]...`), XMR (`4...`), ETH (`0x...`) → STIX `user-account` (`account_type: "cryptocurrency-wallet"`)
- **PGP Fingerprint:** 40-char hex key fingerprint → STIX `user-account` (`account_type: "pgp"`)

### Tier 2 — Handles, Contacts & Infrastructure (Requires Context Corroboration: `confidence: 50–90`)
- **Telegram `@handles`**, **Jabber/XMPP JIDs**, **Actor Email Addresses** (Proton/Tuta/OnionMail), **Clearnet / `.onion` domains**.

## Pivot Execution & Anti-Conflation Rules
1. **Bounded 2-Hop Limit:** Hop 0 = direct seed alias; Hop 1 = exact match on a Tier 1/2 identifier extracted at Hop 0; Hop 2 = secondary channel/handle discovered at Hop 1 (e.g., synchronized posting within minutes + shared buyer contact handle). Stop at Hop 2 unless analyst requests deeper tracing.
2. **Exclude Mirrors & News Forwarders:** Do **not** merge cybersecurity alert/news-aggregator channels or forum bots that merely repost/translate a persona's listing. Require direct authorship, shared negotiation identifier, or synchronized multi-channel posting before creating `operates` or `uses` edges.
3. **Log Negative Pivots:** Even when a Tox ID or Session ID returns **zero** other handles across DTM and open web, record it under `investigation_meta.pivots_attempted[]` as a verified negative pivot.
4. **Quarantine False Positives via STIX `opinion`:** Whenever open-web verification shows a candidate domain/handle is an unrelated benign entity (e.g., a legitimate security blog sharing a handle name):
   - Add the defanged entity to `identifiers[]`,
   - Do **NOT** create a `uses`, `operates`, or `related-to` edge in `edges[]`,
   - Emit an **`Opinion`** (`opinion: "strongly-disagree"`) referencing `[persona.id, candidate_identifier.id]` with clear explanation and evidence citation.
5. **High-Confidence Citation Requirement:** Every `Edge` with `confidence >= 80` MUST include at least one `external_references[]` entry pointing to a verified GTI dark-web/collection permalink or reputable open-web report.

## Output Update
Update `data/investigations/<slug>.json` with deterministic STIX UUIDv5 IDs (`core/stix_ids.py`) for all newly discovered `identifiers[]`, `edges[]`, `opinions[]`, and `investigation_meta.pivots_attempted[]`, then proceed to `ecosystem-link` (if multi-actor links exist) or `persona-publish`.
