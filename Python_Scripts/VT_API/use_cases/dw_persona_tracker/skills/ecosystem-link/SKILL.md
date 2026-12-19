---
name: ecosystem-link
description: Correlates two or more individual threat actor personas into collaborator relationships or higher-order Groups / Ecosystems (STIX 2.1 intrusion-set SDOs) with strict separation between corroborated membership (part-of) and unverified self-claimed affiliation (claims-affiliation-with).
---

# Ecosystem Link Skill

Use this skill when an investigation reveals overlap between multiple individual personas, shared claims/reseller supply chains, or links to a tracked Group / Extortion Collective / GTIG Cluster.

## STIX 2.1 Relationship Selection Rubric

| Evidence Observed | STIX `relationship_type` | Confidence Band | Source → Target |
| :--- | :--- | :---: | :--- |
| Confirmed forensic/GTIG membership in a tracked cluster or crew | `part-of` | `80–100` | `threat-actor` → `intrusion-set` |
| Self-claimed alliance or channel branding without independent forensic proof | `claims-affiliation-with` | `40–59` (`50`) | `threat-actor` → `intrusion-set` |
| Proven brand-jacking / fraudulent impersonation of a known group | `impersonates` | `70–100` | `threat-actor` → `intrusion-set` / `threat-actor` |
| Joint breach listings, cross-channel promotion, or co-selling | `collaborates-with` | `60–90` | `threat-actor` ↔ `threat-actor` |
| Two previously separate persona records proven to be the same operator | `duplicate-of` | `90–100` | `threat-actor` ↔ `threat-actor` |
| Actor B reselling, repackaging, or leaking a dataset originating from Actor A's claim | `derived-from` | `70–100` | `incident` (Claim B) → `incident` (Claim A) |
| Actor publicly exposing another seller's claim as fake/recycled/scam | `disputes` | `70–100` | `threat-actor` → `incident` (Claim) |

## Procedure
1. **Check Existing Store Overlaps First:** Inspect `identifiers[].linked_persona_ids` and `claims[].linked_persona_ids` to identify shared cryptographic identifiers (Tox/Session/wallets) or shared claimed victims across existing personas.
2. **Create or Reuse `Ecosystem` (`intrusion-set--<uuid5>`):**
   - Generate deterministic ID via `stix_uuid5("intrusion-set", f"ecosystem:{slug}")`.
   - If the ecosystem maps to a curated GTI Threat Actor / Cluster (e.g., `threat-actor--...`), populate `gti_collection_id` and link the GTI collection URL in `external_references`.
   - Only add a persona ID to `ecosystem.member_persona_ids` when membership is corroborated (`part-of`, `confidence >= 70`); keep uncorroborated links exclusively in `edges[]` using `claims-affiliation-with` (`confidence: 50`).
3. **Update Bundles & Publish:** Write the updated `ecosystems[]` and `edges[]` into `data/investigations/<slug>.json` and run **`persona-publish`**.
