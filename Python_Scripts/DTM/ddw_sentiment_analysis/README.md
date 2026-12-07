# 🕵️ Contextual Underground Threat & Sentiment Intelligence System (CUTSIS)

A cyber threat intelligence system that ingests dark web and Telegram chatter from the **Google Threat Intelligence (GTI)** DDW API, gathers a **sliding context window ($\pm N$ messages)** and **author cross-channel footprint**, and uses **Gemini 3.8 Flash LLM reasoning** to evaluate threat legitimacy, community peer validation, and supply chain exposure.

---

## 📌 Why Context Matters in Dark Web Chatter

Isolated keyword scrapers often trigger costly false alarms:
* A post claiming *"Selling administrative VPN access to Logistics Firm X"* may be an active intrusion, an unverified repost, or an outright scam.
* In underground communities, the true operational signal lies in the **immediate conversation surrounding the post**:
  - Peer vouches (`"vouch"`, `"verified by admin"`)
  - Negotiation progress (`"dm'ed"`, `"escrow?"`, `"+"`)
  - Scam accusations (`"fake proof"`, `"ripper / scammer"`)
* Short 1-word negotiation and vouch messages are **preserved without noise filtering** to capture transaction progression.

---

## 🗺️ 4-Phase Product Roadmap

```mermaid
graph LR
    subgraph "Phase 1: Standalone Threat & Sentiment Engine (Current)"
        P1["Single Post CLI (main.py)"] --> S1["Sliding Context (+/- N)"]
        P1 --> S2["Thread Root Post (Forums)"]
        P1 --> S3["Words of Estimative Probability (WEP)"]
        P1 --> S4["Supply Chain Target Extraction"]
    end

    subgraph "Phase 2: Author Cross-Correlation & Live Corroboration"
        P2["Time-Framed Querying [T-14d, T]"] --> S5["Cross-Forum & Channel Search"]
        S5 --> S6["GTI Report Live Corroboration"]
        S6 --> S7["Augmented Confidence Verdict"]
    end

    subgraph "Phase 3: Profiling & Reusable Python SDK"
        P3["Persistent Forum & Actor Profiles"] --> SDK["Importable Python Library (ddw_sentiment)"]
    end

    subgraph "Phase 4: Front-End UX & Threat Actor API"
        P4["Analyst Web Dashboard"]
        P4 --> API["Threat Actor REST API"]
    end

    S4 --> P2
    S7 --> P3
    SDK --> P4
```

* **[PRD.md](PRD.md):** Complete Product Requirements Document.
* **[IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md):** Detailed milestone plan across all phases.

---

## 🚀 Phase 1 Features

1. **Sliding Context Window ($\pm N$ messages):** Fast direct retrieval via GTI `/previous_communications` and `/next_communications`.
2. **Thread Root Grounding (Forums):** Automatically retrieves the opening post (post #1) for forum threads (`conversation_thread`) to contextualize replies against the original offering.
3. **Words of Estimative Probability (WEP):** Evaluates truth likelihood on intelligence doctrine standards (`Almost_Certain`, `Highly_Likely`, `Roughly_Even_Chance`, `Unlikely`, `Remote`, `Undetermined_Insufficient_Data`).
4. **Target & Supply Chain Extraction:** Identifies specific affected organizations, software stacks, and industrial sectors.
5. **Epistemic Scope Disclaimer:** Clearly notes that single-post assessments are derived strictly from observable post evidence without premature external assumptions.
6. **Bilingual Analytical Fidelity:** Retains both source language and English translations side-by-side.
7. **Adversarial Prompt Injection Defense:** Wraps all adversarial underground chatter in strict structural delimiters (`<<<UNTRUSTED_CONTENT>>>`).
8. **Observable Structural Signals (`v5.0-minimal-core`, deterministic, public API only):** `context_signals.py` computes compact, language-agnostic mathematical and structural facts over the retrieved bundle — zero multilingual keyword lists and zero heuristic handle-role guessing — and passes them alongside `metrics` JSON and extracted `@handle` records into `analyzer.py`:

   | Signal | Rule (`context_signals.py`) |
   | :--- | :--- |
   | Nested forum quote stripping | Strips verbatim quoted `Post #1` blocks (following `Wrote:` headers when `Post #1` is ≥ 200 chars and ≥ 70% matches) before measuring reply length and window duplicates |
   | Embedded sample / breach date gap | Scans target post and thread root (text + subjects) after stripping GTI `Forward at:` ingestion headers for ISO dates (`YYYY-MM-DD`), Unix epochs (`17XXXXXXXX`), and month/year dates (`MM.YYYY`, `MM/YYYY`, `YYYY.MM`, `YYYY/MM`, conservatively floored to day `28`). Flags gaps `> 60` days (`THREAD_AGE_STALE_DAYS`) and enforces `stale_or_broken_data_warnings = "true"` |
   | 3-tier thread-age staleness | Reply age relative to `Post #1`: `≤ 15d` (`THREAD_AGE_FRESH_DAYS`) → `false`, `15–60d` → `partial`, `> 60d` (`THREAD_AGE_STALE_DAYS`) → `true` |
   | Short target post & history rate | Notes target unquoted posts `≤ 25` chars alongside the author's 14-day short-reply rate (`≤ 25` chars) |
   | Single-author monologue | Only 1 distinct human author across `≥ 3` non-bot messages in the window |
   | Two-account thread | Forum thread (`thread_root` present) with only 2 distinct human authors across `≥ 5` non-bot messages in the window |
   | Multi-vendor megaphone stream | `≥ 6` distinct human senders in the window (signals that handles outside the target post belong to other senders) |
   | Repetition & paired media | Window near-duplicates (`SequenceMatcher ≥ 0.80` on unquoted non-bot texts `≥ 30` chars), author 14-day pairwise template similarity (`SequenceMatcher ≥ 0.75`, emitted at `≥ 50%` or when window duplicates exist), and uncaptioned media drops (`MEDIA_PLACEHOLDER`) followed within `≤ 5 s` |
   | Email-safe `@handle` extraction | Regex excludes email domains, ignores `@everyone` / `@here` / `@all`, and skips immediate (`≤ 15 s`) auto-translator bot repeats. Records neutral facts per handle: `handle`, `is_bot`, `in_target_post`, `in_thread_root`, `is_target_author`, `senders`, and `snippet` |

9. **Streamlined 4-Rule Reasoning & Guardrails (`analyzer.py`, `prompt_version: "5.0-minimal-core"`):**
   - Defaults to `gemini-3.8-flash` (standard public Gemini 4 models enforce input-stage cyber classifiers that return `promptFeedback.blockReason: "OTHER"` on active RCE/initial-access posts). Empty `candidates` responses report `promptFeedback.blockReason` cleanly alongside the raw `prompt_feedback` object.
   - Surfaces `retrieval_errors` directly in the prompt whenever GTI lacks a parent channel/thread or a window fetch fails, so peer reception is explicitly reported as unobserved rather than claiming the thread had zero replies.
   - Surfaces `author_profile.creation_timestamp` (UTC ISO timestamp and account age in days relative to the target post) in the author-history header when present.
   - Normalizes author-history labels as `<service> / <channel>` in `ddw_client.py` and deduplicates `forum_post` entries by `service` for `unique_platforms_count` so two sub-boards on the same forum count as one platform (non-forum messenger channels remain distinct).
   - Grounds `behavioral_commentary` strictly in observed text (no claiming consistent contact routing across rotated channels or standardized terms from truncated snippets) and tags targeted underground/cybercrime forums (or clones) as `Cybercrime Forum` rather than `Technology`.
   - Enforces deterministic post-processing invariants for the 3-tier staleness floor (combining thread age and `> 60d` embedded sample/breach date gaps) and `is_actionable_threat = false` whenever WEP is `Unlikely` / `Remote` / `Undetermined_Insufficient_Data`, posture is `Unlock_Filler`, or intent is `General_Chatter`.

10. **`.env` Autoload:** `main.py` reads `KEY=value` pairs from `./.env`, `standalone_code/.env`, the parent directory `.env`, and `~/.env` (first hit wins, never overriding variables already exported).

---

## 📦 Installation & Setup

### 1. Requirements
Python 3.10+ is required.
```bash
cd standalone_code
pip install -r requirements.txt
```

### 2. Environment Variables
Set your API keys (or place the same `KEY=value` lines in a `.env` file next to `main.py`, in its parent directory, or in `~/.env` — see Phase 1 feature 10):
```bash
# Google Threat Intelligence / VirusTotal API Key (supports GTI_APIKEY, GTI_API_KEY, or VT_APIKEY)
export GTI_APIKEY="your-gti-api-key"

# Gemini LLM API Key (supports GEMINI_API_KEY, GEMINI_APIKEY, or GOOGLE_API_KEY)
export GEMINI_API_KEY="your-gemini-api-key"
```

---

## 💻 CLI Usage

Run commands from the `standalone_code/` directory:

### 1. Contextual Post Evaluation
Evaluates a specific post within a $\pm 10$ message context window (default). `--window` accepts 1–40, but values below **7** are raised to 7 with a console note — the monologue, two-account, megaphone, and duplicate structural signals need at least 7 messages per side:
```bash
python main.py --id "185fa470-ec54-4ee4-97ae-ac5f5c4109b5" --window 10
```

### 2. Contextual Evaluation with Time-Framed Cross-Channel Author Profiling
Includes the author's historical footprint within `[T - 14d, T]` (`--profile-author`, configurable via `--lookback-days`), displaying `<service> / <channel>` locations (deduplicated per forum service for `unique_platforms_count`), copypasta/template rates, and short-reply rate:
```bash
python main.py --id "185fa470-ec54-4ee4-97ae-ac5f5c4109b5" --window 10 --profile-author --lookback-days 14 --author-history-limit 10
```

### 3. Export to Structured JSON
The backward-compatible record contains `service`, `channel` (incl. `thread_root`), `target_post` (incl. `author_profile`), `author_footprint`, `context_insights` (structural commentary lines), `handle_mentions` (neutral records: `handle`, `is_bot`, `in_target_post`, `in_thread_root`, `is_target_author`, `senders`, `snippet`), `context_window` (`window_size_requested` vs. `window_size_configured` + messages), `retrieval_errors`, and `analysis` (with `_metadata.prompt_version = "5.0-minimal-core"`):
```bash
python main.py --id "185fa470-ec54-4ee4-97ae-ac5f5c4109b5" --output analysis_record.json
```

### 4. Dry Run Preview (No LLM Call)
Prints the structural commentary, extracted target/thread-root `@handles`, and the assembled prompt. Combined with `--output` it still writes the record (with `"analysis": null`), so signals can be replayed offline from the JSON alone:
```bash
python main.py --id "185fa470-ec54-4ee4-97ae-ac5f5c4109b5" --dry-run --output context_only.json
```

### 5. Discovery Modes (Author & Channel Search)
```bash
python main.py --author "actor_handle"
python main.py --channel "channel_name"
```

---

## 🧩 Module Layout (`standalone_code/`)

| File | Responsibility |
| :--- | :--- |
| `main.py` | CLI (`--model` defaults to `gemini-3.8-flash`), `.env` autoload, window floor, console rendering (structural commentary + target/root handles), JSON export |
| `ddw_client.py` | Public GTI `/api/v3` calls: target post, ± N window, forum thread root, author footprint (with `<service> / <channel>` naming and per-forum deduplication); attaches `context_insights` / `handle_mentions` from `context_signals` |
| `context_signals.py` | Language-agnostic deterministic signals (no network): nested-quote stripping, ISO / Unix-epoch / `MM.YYYY` sample-date gaps, 3-tier thread-age staleness, monologue / two-account / megaphone counts, template similarity, paired media, email-safe `@handle` extraction |
| `analyzer.py` | `v5.0-minimal-core` 4-rule prompt assembly (incl. `retrieval_errors` and `author_profile.creation_timestamp`), Gemini call with `promptFeedback.blockReason` handling, deterministic staleness floor and non-actionable invariant |
| `tests/test_context_signals.py` | Local offline regression checks for structural signals, date-gap parsing, prompt wiring, and forum platform deduplication (gitignored by parent `test*` rule; run with `python3 tests/test_context_signals.py`) |
| `tests/replay_record.py` | Local offline helper to re-derive structural signals from an exported `--output` JSON record without API calls (gitignored) |

---

## 🛡️ Words of Estimative Probability (WEP) Matrix

| Level | Range | Evidence Criteria | Community Reaction / Notes |
| :--- | :---: | :--- | :--- |
| **Almost Certain** | **> 90%** | Verified current data/access independently confirmed by a third party. | Confirmed verified escrow or independent confirmation. |
| **Highly Likely** | **70% – 89%** | Authentic, current internal schema/records or downloadable sample archives matching the claimed system with `≤ 60d` staleness and zero contradictions. | Clean channel context with active buyer negotiation. |
| **Roughly Even Chance** | **40% – 69%** | Either **(a)** detailed, coherent internal technical architecture (OS/DB stack, privilege level, RCE/panel mechanics, counts) accepting escrow or live verification warranty without inline sample rows; or **(b)** authentic internal sample/table listing whose embedded sample/breach dates exceed `60` days (capped here). | Plausible; `is_actionable_threat = true`, needs verification. |
| **Unlikely** | **20% – 39%** | Any of: peer scam/fake-leak call-out; public B2B directory / technographic / firmographic scraper or masked non-credential sample in a self-bumped thread; bare text shopping menu or astronomical unbacked headline/bump without architecture, samples, or escrow; or DDoS/defacement backed only by transient status links (`check-host.net`). | Non-actionable (`is_actionable_threat = false`). |
| **Remote** | **< 20%** | Proven hoax or confirmed banned ripper. | Non-actionable (`is_actionable_threat = false`). |
| **Undetermined** | **N/A** | Short generic praise/thanks unlock filler (`≤ 25` chars from an account with short-reply history) or messages lacking assertions to evaluate. | `Unlock_Engagement_Only`; `is_actionable_threat = false`. |

---

## 🗄️ Sample CTI Output

```json
{
  "threat_and_supply_chain": {
    "intent_category": "Database_Breach_Leak",
    "estimative_probability": {
      "level": "Almost_Certain",
      "probability_range": "> 90%",
      "criteria_matched": [
        "Verifiable data samples provided AND independently confirmed by third party or official victim advisory"
      ],
      "rationale": "Breach claim of customer records from Target Vendor is corroborated by independent reporting and verified forum listing."
    },
    "is_actionable_threat": true,
    "explicitly_claimed_actor": null,
    "targeted_entities": ["Enterprise Vendor A", "Logistics Partner B", "Automotive Corp C"],
    "targeted_sectors": ["Identity Verification", "Logistics", "Automotive"],
    "targeted_technologies": ["Identity Verification Gateway"]
  },
  "community_sentiment_and_reaction": {
    "post_author_posture": "Offering_Sale_Or_Leak",
    "reaction_status": "Indifferent_Ignored",
    "buyer_interest_detected": false,
    "vouches_detected": false,
    "disputes_or_scam_warnings": false,
    "stale_or_broken_data_warnings": "false",
    "supporting_evidence_quotes": [],
    "reaction_narrative": "Broadcast via automated syndication feed without interactive chat replies."
  },
  "channel_intelligence": {
    "primary_theme": "Database Leaks & Breach Syndication",
    "channel_context_takeaway": "Automated leak aggregation channel reposting breach disclosures from underground forums.",
    "channel_credibility": "Medium"
  },
  "behavioral_commentary": "Single syndication post with no window duplicates, nested-quote replies, or multi-account repetition signals observed.",
  "investigative_recommendation": "Cross-reference internal supplier exposure against affected third-party identity verification integrations.",
  "analytic_scope_disclaimer": "Assessment is based exclusively on the target post and immediate channel context window. External threat intelligence corroboration has not been performed.",
  "executive_summary": "A high-confidence breach leak affecting an enterprise identity verification vendor was syndicated with verifiable data samples, posing downstream supply chain exposure to dependent logistics and automotive partners.",
  "_metadata": {
    "model": "gemini-3.8-flash",
    "analysis_timestamp": "2026-11-20T07:31:00+00:00",
    "prompt_version": "5.0-minimal-core"
  }
}
```

### Structural Commentary — Console Excerpt (synthetic example, forum reply, `--window 7 --dry-run`)

```text
💡 Observable Context Commentary:
   • Two-account thread: only 'buyer_one' and 'example_vendor' post across 11 messages in this window.
   • Sample/breach date gap: newest embedded date (12/2025) is 265.7 days older than the target post timestamp.
   • Thread age: reply posted 3.1 days after Post #1 (staleness tier: false).
----------------------------------------------------------------------
🔗 Extracted @Handles (Target / Thread Root):
   • @example_vendor (target post, thread root, TARGET AUTHOR) — senders: example_vendor
   • @example_vendor_bot [BOT] (thread root) — senders: example_vendor
```

These structural signals, the companion `Metrics JSON`, the window's extracted `@handles`, any `retrieval_errors`, and the author account creation timestamp (when available) are injected into the `v5.0-minimal-core` prompt without pre-assigning keyword-based handle verdicts.
