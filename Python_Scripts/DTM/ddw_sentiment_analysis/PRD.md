# 📄 Product Requirements Document (PRD)
## Contextual Underground Threat & Sentiment Intelligence System (CUTSIS)

**Author:** Google Threat Intelligence (GTI) Pair-Programming Team  
**Status:** Active Draft / Phase 1 Architecture  
**Target Platform:** Google Threat Intelligence (GTI) DDW API + Google Generative AI (Gemini 3.8 Flash) + Google Cloud (BigQuery)  

---

## 1. Executive Summary & Problem Statement

### 1.1 Problem Statement
In underground cybercrime forums and encrypted messenger channels (e.g., Telegram, Discord, darknet boards), isolated communications often trigger false positives or conceal true operational risk:
* **The "Isolated Post" Fallacy:** An initial access broker (IAB) claiming *"Selling administrative VPN access to Global Logistics Firm X for $5,000"* may be an active compromise, a recycled credential dump, or an outright scam. Automated keyword scrapers lack the context to distinguish genuine breaches from fraudulent chatter.
* **The Peer Signal Gap:** In underground communities, the real validation signal exists in the **immediate conversation surrounding the post**. Short messages such as `"vouch"`, `"escrow?"`, `"dm'ed"`, `"fake proof"`, or `"ripper (scammer)"` provide definitive evidence of transaction progression and community consensus.
* **The Longitudinal Actor Blindspot:** Without correlating an actor's handle across multiple underground channels over time, security teams cannot evaluate whether an author is a reputable specialist broker, a serial spam bot, or an emerging threat actor pivoting toward high-value corporate targets.

### 1.2 System Vision
The **Contextual Underground Threat & Sentiment Intelligence System (CUTSIS)** transforms unstructured dark web chatter into validated, actionable cyber threat intelligence. By pairing direct GTI DDW sliding context windows ($\pm N$ messages) and cross-channel actor profiling with Gemini LLM reasoning, CUTSIS automatically determines:
1. **Truth Likelihood & Actionability (WEP):** Evaluates whether a threat claim is credible, actionable, and corroborated by observable evidence using intelligence-standard **Words of Estimative Probability (WEP)** (`Almost_Certain` to `Remote`, plus `Undetermined_Insufficient_Data`).
2. **Community Peer Validation & Actor Context:** Captures peer vouches, active negotiations, and scam disputes in surrounding chatter, paired with explicit-only attribution (Phase 1) and time-framed cross-channel actor correlation (Phase 2).
3. **Target & Supply Chain Risk:** Extracts specific corporate entities, technology stacks, and industrial sectors placed at risk.

---

## 2. Target Personas & Use Cases

| Persona | Primary Needs | How CUTSIS Solves It |
| :--- | :--- | :--- |
| **Cyber Threat Intelligence (CTI) Analyst** | Rapid triage of dark web mentions and threat actor dossiers. | Automates context gathering; provides instantaneous Words of Estimative Probability (WEP) ratings, peer vouches, and intent classification. |
| **Supply Chain & Third-Party Risk Officer** | Early warning when critical suppliers, SaaS vendors, or logistics partners are targeted. | Extracts structured `targeted_entities`, `targeted_sectors`, and `targeted_technologies` when monitored supply chain assets appear. |
| **SOC & Incident Response Lead** | High-fidelity breach verification before declaring an incident. | Verifies whether a claimed leak is corroborated by technical proof, community vouchers, and transaction progression. |

---

## 3. Product Architecture & 4-Phase Roadmap

```mermaid
graph TD
    subgraph "Phase 1: Standalone Threat & Sentiment Engine (Current)"
        P1_A["Single Post CLI (main.py)"] --> P1_B["GTI Sliding Context Window (+/- N, floor 7)"]
        P1_A --> P1_C["Thread Root Grounding (Forums)"]
        P1_B & P1_C --> P1_S["Deterministic Behavioral Signals (context_signals.py)"]
        P1_S --> P1_D["Gemini 3.8 Flash Streamlined Reasoning"]
        P1_D --> P1_E["Structured Threat & Supply Chain Output"]
    end

    subgraph "Phase 2: Cross-Platform Author Correlation"
        P2_A["Author Identity (ID / Handle)"] --> P2_B["Cross-Forum & Channel Search"]
        P2_B --> P2_C["Historical Sentiment & Reputation Analysis"]
        P2_C --> P2_D["Augment Current Post Verdict"]
    end

    subgraph "Phase 3: Forum & Threat Actor Profiling + Python SDK"
        P3_A["Persistent Actor & Forum Profiling"] --> P3_B["Reusable Python Library / SDK Entrypoint"]
        P3_B --> P3_C["Integration into Other DTM / CTI Projects"]
    end

    subgraph "Phase 4: Front-End UX & Threat Actor API"
        P4_A["Analyst Web Dashboard (Context Viewer & Alerts)"]
        P4_B["Public / Internal Threat Actor REST API"]
    end

    P1_E --> P2_A
    P2_D --> P3_A
    P3_B --> P4_A & P4_B
```

---

## 4. Detailed Functional Requirements

### 4.1 Phase 1: Standalone Threat & Sentiment Engine (Core Focus)

* **REQ-P1-01: Direct Sliding Context Window Retrieval**
  - Query GTI DDW `/previous_communications/{id}` and `/next_communications/{id}` for $\pm N$ messages (default: 10, configurable up to 40).
  - **Minimum effective window: 7 per side** (`MIN_CONTEXT_WINDOW`). Smaller `--window` values are raised to 7 with a console notice because the monologue, two-account, megaphone, and duplicate structural signals in REQ-P1-05 are not meaningful below that; both the requested and the configured size are recorded in the export (`window_size_requested`, `window_size_configured`).
  - Preserve all chronological chats, including one-word negotiation/vouch messages (`"dm'ed"`, `"price?"`, `"+"`).
  - Retrieve both original language and English translated text to preserve fidelity.

* **REQ-P1-02: Container & Thread Root Grounding (Public API Only)**
  - Retrieve container service (`/ddw_services/{id}`) and channel/sub-board (`/ddw_communication_channels/{id}`) profiles with in-memory caching.
  - For forum posts, resolve `Post #1` (original post) via bounded pagination on `GET /ddw_conversation_threads/{id}/previous_communications/{comm_id}?limit=40` (`max_hops=15`).

* **REQ-P1-03: Streamlined Threat & Sentiment Synthesis (`v5.0-minimal-core`, Gemini 3.8 Flash)**
  - Model: Default to `gemini-3.8-flash` via Google Generative Language API (`temperature = 0.1`, JSON MIME output). Standard public Gemini 4 models return `promptFeedback.blockReason: "OTHER"` from input-stage cyber classifiers on active RCE/IAB listings; empty `candidates` responses emit a structured error naming `promptFeedback.blockReason` and attaching `prompt_feedback`.
  - Prompt Injection Delimiters: Untrusted adversarial content (window messages, `Post #1`, author history, and extracted `@handles`) is sanitized (`<<<` / `>>>` stripped) and encapsulated in `<<<UNTRUSTED_CONTENT>>>` tags.
  - Prompt applies 4 universal CTI principles over the deterministic structural signals (REQ-P1-05):
    1. **Post Role, Intent & Forum Thread Anchoring:** Identify generic `<= 25`-char unlock replies (`Unlock_Filler` → `Undetermined_Insufficient_Data`), anchor non-unlock mid-thread forum replies on `Post #1` for `threat_and_supply_chain` while recording the reply author's action in `post_author_posture`, never penalize colloquial vulnerability/campaign nicknames, and separate `financial_crime` from `potential_financial_crime`.
    2. **Proof vs. Claim Fidelity:** Calibrate WEP per Section 5.1, distinguishing coherent technical access/breach specifications with escrow or verification warranty (`Roughly_Even_Chance`, actionable) from peer scam call-outs, public B2B/technographic/masked-firmographic scrapes, bare shopping menus or astronomical unbacked bumps, and transient status links (`Unlikely`, non-actionable).
    3. **Staleness & Repost Check:** Pair prompt instructions with a deterministic 3-tier post-processing floor (`false` / `partial` / `true`) combining thread age and embedded sample/breach date gaps (`> 60d` forces `"true"` and caps WEP at `Roughly_Even_Chance`).
    4. **Peer Reception & Incomplete Context:** Disregard single-author monologues, two-account echo/shill threads, and unrelated senders in 6+ sender megaphone chats as independent peer vouches. When `retrieval_errors` are present (e.g., missing parent channel/thread), inject a `RETRIEVAL WARNINGS / INCOMPLETE CONTEXT:` block so the model states that peer reception is unobserved rather than asserting there were zero replies (while keeping `reaction_status` inside the existing enum).
  - Author Account Age: When `author_profile.creation_timestamp` is present and valid, append the UTC creation timestamp and age in days relative to the target post timestamp to the `AUTHOR 14-DAY HISTORY` prompt header.
  - Non-Actionable Invariant: Deterministically enforce `is_actionable_threat = false` whenever WEP is `Unlikely`, `Remote`, or `Undetermined_Insufficient_Data`, `post_author_posture == "Unlock_Filler"`, or `intent_category == "General_Chatter"`.
  - Focus strictly on core structured outputs (backward-compatible schema with `_metadata.prompt_version = "5.0-minimal-core"`):
    1. **Threat & Supply Chain Targeting (`threat_and_supply_chain`):** `intent_category` (including `financial_crime` and `potential_financial_crime` alongside intrusion/leak categories), `estimative_probability` (`level`, `probability_range`, `criteria_matched`, `rationale` anchored on `Post #1` for mid-thread forum replies), `is_actionable_threat`, `explicitly_claimed_actor` (`null` unless explicitly claimed by the seller in target post or `Post #1`), `targeted_entities`, `targeted_sectors` (labeling underground/cybercrime forums or clones as `"Cybercrime Forum"` rather than `"Technology"`), and `targeted_technologies`.
    2. **Community Sentiment & Reaction (`community_sentiment_and_reaction`):** `post_author_posture` (`Offering_Sale_Or_Leak`, `Seeking_To_Buy_Or_Recruit`, `Vouching_Or_Confirming`, `Disputing_Or_Calling_Out_Scam`, `Reporting_Stale_Or_Broken_Data`, `Unlock_Filler`, `Open_Inquiry_Or_Chatter`), `reaction_status` (`Vouched_Confirmed`, `Negotiation_In_Progress`, `Unlock_Engagement_Only`, `Disputed_Stale_Or_Broken`, `Accused_Of_Scam`, `Indifferent_Ignored`), `buyer_interest_detected`, `vouches_detected`, `disputes_or_scam_warnings`, `stale_or_broken_data_warnings` (`"false"`, `"partial"`, `"true"`), `supporting_evidence_quotes`, and `reaction_narrative`.
    3. **Channel Intelligence, Behavioral Commentary & Analyst Action:** `channel_intelligence` (`primary_theme`, `channel_context_takeaway`, `channel_credibility`), `behavioral_commentary` (1–2 sentences strictly grounded in observed text and structural signals — avoiding claims of consistent contact routing across rotated channels such as Telegram/Session/Jabber and avoiding inferring standardized warranty/escrow terms from truncated historical snippets), `investigative_recommendation`, `analytic_scope_disclaimer`, and `executive_summary`.

* **REQ-P1-04: Structured JSON Export**
  - Support `--output <path>` to export a clean, standardized schema ready for downstream ingestion: `service`, `channel` (incl. `thread_root`), `target_post` (incl. `author_profile`), `author_footprint`, `context_insights` (list of structural commentary strings), `handle_mentions` (neutral per-handle records, see REQ-P1-05), `context_window` (requested/configured sizes + messages), `retrieval_errors`, `analysis`.
  - `--dry-run --output` writes the same record with `"analysis": null`, so every deterministic signal can be re-derived offline from the file alone (no API call).

* **REQ-P1-05: Language-Agnostic Structural Signals (`context_signals.py`, public API data only)**
  - All signals are computed locally from the retrieved bundle with zero network calls, zero multilingual keyword lexicons, and zero heuristic handle-role verdicts. Core module constants: `MIN_CONTEXT_WINDOW = 7`, `THREAD_AGE_FRESH_DAYS = 15`, `THREAD_AGE_STALE_DAYS = 60`, `MEDIA_PLACEHOLDER = "[Media/Attachment — no text caption]"`.

    | Signal | Rule / Trigger |
    | :--- | :--- |
    | Nested forum quote stripping | Removes verbatim quoted `Post #1` blocks after `Wrote:` headers when `Post #1` is `≥ 200` chars and `≥ 70%` of the normalized root matches |
    | Sample / breach date gap | Scans target and thread root text/subjects (after stripping `Forward at:` headers) for ISO dates (`YYYY-MM-DD`), Unix epochs (`17XXXXXXXX`), and month/year dates (`MM.YYYY`, `MM/YYYY`, `YYYY.MM`, `YYYY/MM`, day floored conservatively to `28`); emits commentary and enforces `stale_or_broken_data_warnings = "true"` when gap `> 60` days |
    | 3-tier thread-age staleness | Reply timestamp vs. `Post #1`: `≤ 15d` → `"false"`, `15–60d` → `"partial"`, `> 60d` → `"true"` |
    | Short target post rate | Emitted when target unquoted text `≤ 25` chars (without a stripped nested quote), paired with the author's 14-day short-reply rate (`≤ 25` chars) |
    | Single-author monologue | `1` distinct human author across `≥ 3` non-bot messages in the window |
    | Two-account thread | Forum thread (`thread_root` present) with `2` distinct human authors across `≥ 5` non-bot messages |
    | Multi-vendor megaphone stream | `≥ 6` distinct human senders in the window |
    | Repetition & paired media | Window duplicates (`SequenceMatcher ≥ 0.80` on unquoted non-bot messages `≥ 30` chars), author 14-day pairwise snippet similarity (`SequenceMatcher ≥ 0.75`, emitted at `≥ 0.50` or when duplicates `> 0`), and `MEDIA_PLACEHOLDER` items followed within `≤ 5 s` |

  - **Neutral email-safe `@handle` extraction:**
    - Matches `@([a-zA-Z0-9_]{3,32})` while excluding email domain tokens, ignores broadcast pings (`@everyone`, `@here`, `@all`), and skips immediate (`≤ 15 s`) auto-translator bot repeats.
    - Export: each `handle_mentions[]` record carries `handle`, `is_bot`, `in_target_post`, `in_thread_root`, `is_target_author`, `senders`, and `snippet`.

* **REQ-P1-06: Credential Loading**
  - Accept `GTI_APIKEY` / `GTI_API_KEY` / `VT_APIKEY` and `GEMINI_API_KEY` / `GEMINI_APIKEY` / `GOOGLE_API_KEY` from the process environment, CLI flags, or `KEY=value` lines in `./.env`, `standalone_code/.env`, its parent `.env`, or `~/.env` (never overriding an already-set variable).

---

## 4.2 Phase 2: Cross-Platform Author Correlation & Sentiment Augmentation

* **REQ-P2-01: Multi-Tier Author Historical Search**
  - Query GTI DDW by `author.id` (Tier 1) and alias `author.name` (Tier 2 fallback).
  - Resolve both `service` and `communication_channel`, labeling entries `<service> / <channel>` (plus storing `service` separately) when both differ, and deduplicating `forum_post` entries by `service` when computing `unique_platforms_count` so separate sub-boards on one forum are not double-counted as distinct platforms (non-forum messenger channels remain counted individually).

* **REQ-P2-02: Time-Framed Corroboration Bounds**
  - Enforce temporal relevance on historical queries relative to the target post timestamp $T$.
  - Default lookback window: $[T - 14\text{ days}, T]$ (configurable via `--lookback-days <N>`).
  - Prevents conflating stale historical breaches with current threat actor activity, ensuring sentiment and reputation reflect the actor's active posture.

* **REQ-P2-03: Cross-Platform Reputation & Sentiment Extraction**
  - Analyze peer responses on other platforms within the time-framed window (e.g. was the author vouched as a reliable vendor on BreachForums, or banned/disputed on XSS?).

* **REQ-P2-04: Augmented Verdict Synthesis & GTI Live Corroboration**
  - Query GTI Intelligence Reports and DDW search within the temporal window to corroborate claimed victim disclosures.
  - Combine the current post's immediate context with the author's cross-platform reputation and GTI report matches to produce an augmented confidence verdict.

---

## 4.3 Phase 3: Forum & Threat Actor Profiling + Reusable Python Library / SDK

* **REQ-P3-01: Persistent Threat Actor & Forum Profiling**
  - Build aggregated intelligence profiles:
    - Forum/channel credibility baseline, prevalent attack themes, and activity volume.
    - Threat actor dossiers: known handles, historical target industries, copypasta rate, and reputation trajectory.
* **REQ-P3-02: Reusable Python Module / Entrypoint**
  - Package the evaluation engine as an importable Python library/SDK (`ddw_sentiment`) so other internal security tools and scripts can evaluate posts or query actor profiles with 2 lines of code.

---

## 4.4 Phase 4: Front-End Command Center & Threat Actor API

* **REQ-P4-01: Analyst Web Interface**
  - Visual conversation viewer displaying the target post embedded in its surrounding context window.
  - Threat Actor & Forum Explorer showing cross-platform activity and supply chain history.
  - Alert management center with webhook dispatch (Slack, Teams, PagerDuty, SIEM/SOAR).
* **REQ-P4-02: Threat Actor REST API**
  - Expose API endpoints for downstream systems to query actor dossiers, sentiment trends, and associated supply chain incidents.

---

## 5. Intelligence Evaluation Framework

### 5.1 Words of Estimative Probability (WEP) Matrix (Phase 1 Standard)
Following intelligence community standards (ICD 203 / Kent Scale), arbitrary 1–5 severity scores are replaced with **Words of Estimative Probability (WEP)** to evaluate the **truth likelihood** of a threat claim, breach announcement, or exploit trade:

| Estimative Probability Level | Probability Range | Technical & Post Evidence Criteria | Community Reaction & Channel Criteria |
| :--- | :---: | :--- | :--- |
| **Almost Certain** | **> 90%** | Verified current data/access independently confirmed by a third party. | Confirmed verified escrow or independent third-party confirmation. |
| **Highly Likely (Probably True)** | **70% – 89%** | Authentic, current internal schema/records or downloadable sample archives matching the claimed system, with zero contradictions and `≤ 60d` staleness. | Clean channel context with active buyer negotiation. |
| **Roughly Even Chance (Possible)** | **40% – 69%** | **(a)** Detailed, coherent internal technical architecture (OS/DB stack, privilege level, RCE/panel mechanics, specific counts) with escrow or live host verification warranty and no inline rows yet; or **(b)** authentic internal sample or table listing with embedded sample/breach dates `> 60` days older than the post date (staleness cap). | Plausible (`is_actionable_threat = true`); requires verification, including when channel credibility is mixed or thread is unengaged. |
| **Unlikely (Probably False)** | **20% – 39%** | Public B2B directory / technographic / firmographic scraper or masked non-credential placeholders in a self-bumped thread; bare shopping menu or astronomical unbacked claim/bump with no architecture, samples, or escrow; or DDoS/defacement backed only by transient status links (`check-host.net`) or contradicted by pause notices. | Peer scam or fake-leak call-out (`Accused_Of_Scam`), ignored self-bump monologue, or non-independent two-account echo. Non-actionable (`is_actionable_threat = false`). |
| **Remote (Almost Certainly False)** | **< 20%** | Proven hoax or fabricated dump. | Confirmed banned ripper/scammer. Non-actionable (`is_actionable_threat = false`). |
| **Undetermined (Insufficient Data)** | **N/A** | Short generic praise/thanks unlock filler (`≤ 25` chars with short-reply history) or messages lacking verifiable threat assertions. | `Unlock_Engagement_Only` or non-assertive banter. Non-actionable (`is_actionable_threat = false`). |

### 5.2 Attribution Stance & Epistemic Scope (Phase 1)
* **Explicit-Only Attribution:** Underground channels routinely mirror, scrape, or forward content. To prevent hallucination, Phase 1 only records a threat actor or group name if it is **explicitly stated within the message text itself** (otherwise recorded as `null`).
* **Strict Observable Post Grounding:** Analysis is based strictly on observable post content and surrounding channel context. Pre-trained LLM memory is explicitly NOT used to infer validity because static model knowledge may be stale or conflate separate breach events across different time horizons.
* **Corroboration Scope:** External live corroboration (GTI intelligence reports, DDW historical entity searches) is deferred to Phase 2. Evaluations without `--profile-author` carry: *"Assessment is based exclusively on the target post and immediate channel context window. External threat intelligence corroboration has not been performed."* Evaluations with `--profile-author` carry: *"Assessment is based on the target post, immediate channel context window, and bounded cross-channel author history. External threat intelligence report corroboration has not been performed."*

---

## 6. Non-Functional & Security Requirements

1. **Adversarial Prompt Injection Defense:**
   - Dark web text is untrusted. All user-generated content must be sanitized and wrapped in strict structural delimiters (`<<<UNTRUSTED_CONTENT>>>`). The system prompt explicitly instructs the LLM to treat content purely as data and ignore any embedded model override instructions.
2. **Credential Safety:**
   - API keys (`GTI_APIKEY`, `GEMINI_API_KEY`) must never be logged, printed to console, or included in JSON export files.
3. **Execution Latency:**
   - Observed `gemini-3.8-flash` `v5.0-minimal-core` baseline averages ~15–20 seconds per post for LLM synthesis (plus GTI metadata/window round trips); client request timeout defaults to 60 seconds (`ddw_client.py` HTTP timeout: 30 seconds).
