# 🛠️ Implementation Plan: Contextual Underground Threat & Sentiment Intelligence System (CUTSIS)

**Repository Path:** `ddw_sentiment_analysis/standalone_code/`  
**Target Roadmap:** Phase 1 (Standalone Engine) $\to$ Phase 2 (Author Cross-Correlation) $\to$ Phase 3 (Actor Profiling & Python SDK) $\to$ Phase 4 (Analyst UX & Threat Actor API)

---

## Phase 1: Standalone Threat & Sentiment Engine (Current Focus)

### Objective
Deliver a streamlined, high-accuracy standalone CLI tool that gathers sliding context windows, extracts forum thread roots, and synthesizes intelligence into actionable Words of Estimative Probability (WEP), supply chain exposure, and community sentiment pulse without premature attribution.

### Milestone 1.1: GTI DDW Client Enhancements (`ddw_client.py`)
* [x] **Task 1.1.1: Implement Sliding Context Window**
  - Query `/previous_communications/{id}` and `/next_communications/{id}` for $\pm N$ chats.
  - Preserve all chats chronologically with original and translated text.
* [x] **Task 1.1.2: Implement Thread Root (`Post #1`) Retrieval**
  - Walk backward via public `/ddw_conversation_threads/{id}/previous_communications/{comm_id}?limit=40` (up to 15 hops / 600 replies) to extract `Post #1` (`thread_root`), author handle, and bilingual text.
* [x] **Task 1.1.3: Container Profile & Metadata Caching**
  - Resolve and cache both dark web forum/platform (`service` via `/ddw_services/{id}`) and channel/sub-board (`communication_channel` via `/ddw_communication_channels/{id}`) metadata.
* [x] **Task 1.1.4: Attach Deterministic Signals to the Context Bundle**
  - `get_context_window()` calls `context_signals.analyze_context_signals(...)` once per bundle and exposes `context_insights` (commentary strings) and `handle_mentions` (per-handle records). `compute_context_insights()` remains as a thin commentary-only wrapper for callers of the previous API.

---

### Milestone 1.2: Streamlined CTI Prompt & Synthesis (`analyzer.py`, `v5.0-minimal-core`)
* [x] **Task 1.2.1: Integrate Thread Root Grounding in Prompt**
  - Include `THREAD ROOT (Post #1 ...)` when the post belongs to a `conversation_thread`, strip verbatim nested `Post #1` quotes from replies (`> 200` stripped chars), and anchor non-unlock mid-thread forum replies on `Post #1`.
* [x] **Task 1.2.2: Streamlined WEP Output Schema & Deterministic Invariants**
  - Preserve the backward-compatible schema (`threat_and_supply_chain`, `community_sentiment_and_reaction` incl. `post_author_posture` and 3-tier `stale_or_broken_data_warnings`, `channel_intelligence`, `behavioral_commentary`, `investigative_recommendation`, `analytic_scope_disclaimer`, `executive_summary`, `_metadata`).
  - Default to `gemini-3.8-flash` with explicit `promptFeedback.blockReason` error reporting when `candidates` is empty (standard Gemini 4 models block active RCE/IAB prompts at input cyber classifiers).
  - Enforce deterministic post-processing floors for staleness (thread age + `> 60d` embedded sample/breach date gaps) and `is_actionable_threat = false` for `Unlikely` / `Remote` / `Undetermined_Insufficient_Data`, `Unlock_Filler`, or `General_Chatter`.
* [x] **Task 1.2.3: Verify Prompt Delimiting & Injection Resistance**
  - Sanitize `<<<` / `>>>` markers and wrap all untrusted user content (window messages, thread root, author history, and extracted `@handles`) in `<<<UNTRUSTED_CONTENT>>>`.
* [x] **Task 1.2.4: 4-Rule Structural Prompt, Retrieval Warnings & Account Age**
  - Inject structural commentary lines, `Metrics JSON`, neutral extracted `@handles`, `RETRIEVAL WARNINGS / INCOMPLETE CONTEXT` (when `retrieval_errors` is non-empty, preventing "no replies" claims when thread/channel linkage is missing), and `author_profile.creation_timestamp` (UTC ISO + age in days before target post, when available).
  - Tighten grounding for `behavioral_commentary` (avoid claiming consistent contact routing across rotated channels or inferring standardized terms from truncated snippets) and `targeted_sectors` (label underground/cybercrime forums or clones as `"Cybercrime Forum"` rather than `"Technology"`).

---

### Milestone 1.3: CLI Controls & JSON Export (`main.py`)
* [x] **Task 1.3.1: Command-Line Flags**
  - `--id <COMM_ID>`, `--window <N>`, `--output <PATH>`, `--dry-run`, `--profile-author`, `--author-history-limit <N>`, `--lookback-days <N>`, `--author <NAME>`, `--channel <NAME>`.
* [x] **Task 1.3.2: Terminal Output Cards**
  - Display container info, target previews, WEP probability level/range and rationale, targeted supply chain entities/sectors/tech, and community reaction pulse.
* [x] **Task 1.3.3: Clean JSON Output Export**
  - Export full bundle + analysis matching future ingestion requirements.
* [x] **Task 1.3.4: Window Floor Enforcement**
  - `--window` is clamped to 1–40, then raised to `MIN_CONTEXT_WINDOW` (7) with an ℹ️ console note; both `window_size_requested` and `window_size_configured` are exported.
* [x] **Task 1.3.5: Commentary & Handle Table Rendering**
  - Print `💡 Observable Context Commentary` bullets and `🔗 Extracted @Handles (Target / Thread Root)` rows (`[BOT]` flag, location tags `target post` / `thread root` / `TARGET AUTHOR`, and `senders`; up to 8 rows). `behavioral_commentary` is shown in the CTI highlights after an LLM run.
* [x] **Task 1.3.6: Dry-Run Export & `.env` Autoload**
  - `--dry-run --output` writes the record with `"analysis": null`; API keys are also read from `./.env`, `standalone_code/.env`, its parent `.env`, or `~/.env` without overriding exported variables.

---

### Milestone 1.4: Language-Agnostic Structural Signals (`context_signals.py`, no network — simplified in `v5.0`)
* [x] **Task 1.4.1: Minimal Constants & Window Floor**
  - Replaced the legacy multilingual scam lexicon and 9-verdict handle classifier with pure mathematical/structural signals. Constants: `MIN_CONTEXT_WINDOW = 7`, `THREAD_AGE_FRESH_DAYS = 15`, `THREAD_AGE_STALE_DAYS = 60`, `MEDIA_PLACEHOLDER`.
* [x] **Task 1.4.2: Nested-Quote Stripping & Embedded Sample / Breach Date Staleness**
  - `strip_nested_root_quote()` strips verbatim `Post #1` quote blocks before measuring reply length and near-duplicates.
  - `_extract_sample_date_gap()` extracts ISO (`YYYY-MM-DD`), Unix epoch (`17XXXXXXXX`), and month/year (`MM.YYYY`, `MM/YYYY`, `YYYY.MM`, `YYYY/MM`, conservatively floored to day `28`) dates after stripping GTI `Forward at:` headers; `classify_thread_age_staleness()` assigns `false` / `partial` / `true` (`≤ 15d` / `15–60d` / `> 60d`).
* [x] **Task 1.4.3: Window Diversity, Repetition & Paired Media Metrics**
  - Computes single-author monologue, two-account forum thread, multi-vendor megaphone (`≥ 6` human senders), window near-duplicate count (`SequenceMatcher ≥ 0.80`), paired `≤ 5 s` uncaptioned media drops, and author 14-day short-reply (`≤ 25` chars) and pairwise template similarity (`SequenceMatcher ≥ 0.75`) rates.
* [x] **Task 1.4.4: Neutral Email-Safe `@handle` Extraction**
  - Excludes corporate email domains and broadcast pings (`@everyone`, `@here`, `@all`), deduplicates immediate (`≤ 15 s`) auto-translator bot repeats, and exports neutral fields (`handle`, `is_bot`, `in_target_post`, `in_thread_root`, `is_target_author`, `senders`, `snippet`).
* [x] **Task 1.4.5: Local Offline Regression & Replay Scripts**
  - Local (gitignored by parent `test*` rule) checks under `standalone_code/tests/test_context_signals.py` and `standalone_code/tests/replay_record.py` aligned with the `v5.0` structural signal schema.

---

## Phase 2: Cross-Platform Author Correlation & Reputation Augmentation

### Objective
Expand upon single-post evaluation by correlating the target author's handle or user ID across other underground forums and channels within a bounded temporal window, analyzing the sentiment and reputation of their posts in those environments, and feeding that historical context into the final post verdict.

### Milestone 2.1: Time-Framed Historical Retrieval
* [x] **Task 2.1.1: Time-Framing Bounded Queries (`[T - 14d, T]`)**
  - Given target post timestamp $T$, calculate temporal boundaries (default: $T - 14$ days, configurable via CLI `--lookback-days`).
  - Restrict historical post retrieval and corroboration queries to this window to avoid conflating stale historical events.
* [x] **Task 2.1.2: Multi-Platform Author Querying (Baseline Implemented)**
  - Search GTI DDW by `author.id` (Tier 1) and alias `author.name` (Tier 2), excluding the target post itself.
* [x] **Task 2.1.3: Deterministic Behavioral Metrics & Platform Normalization (Baseline Implemented)**
  - Format author-history locations as `<service> / <channel>` (retaining `service` separately), deduplicate `forum_post` entries by `service` for `unique_platforms_count` so sub-boards on one forum count as one platform (keeping distinct non-forum channels separate), and compute copypasta broadcast rate and active window span via `--profile-author`.

### Milestone 2.2: Cross-Channel Sentiment & Reputation Extraction
* [ ] **Task 2.2.1: Sentiment Extraction Across Platforms**
  - Analyze peer responses on other platforms within the time window (e.g. was this author vouched as a legitimate seller on BreachForums, or banned/disputed on XSS/Exploit?).
  - Classify historical reputation: `Established_Vouched`, `Mixed_Reputation`, `Known_Scammer_Ripper`, `Broadcast_Spammer`, `Unknown_New`.

### Milestone 2.3: Augmented Verdict Synthesis & Live GTI Corroboration
* [ ] **Task 2.3.1: Live GTI Intelligence Report Corroboration**
  - Query GTI reports or DDW search for extracted victim entities within the time frame to corroborate active breach disclosures.
* [ ] **Task 2.3.2: Augmented Synthesis Engine**
  - Combine local context + author reputation + GTI report matches to elevate or downgrade the final Estimative Probability.

---

## Phase 3: Forum & Threat Actor Profiling + Reusable Python Library / SDK

### Objective
Create persistent profiles for forums and threat actors, and package the evaluation capabilities into a clean, reusable Python library/SDK that other internal tools and projects can easily import and call.

### Milestone 3.1: Persistent Profiling
* [ ] **Task 3.1.1: Forum & Channel Profiling**
  - Track channel credibility baselines, spam ratios, and dominant attack themes.
* [ ] **Task 3.1.2: Threat Actor Dossier Models**
  - Aggregate actor aliases, historical targeted industries, and reputation trajectory into structured profiles.

### Milestone 3.2: Reusable Python Library / Entrypoint
* [ ] **Task 3.2.1: Package Engine as Reusable SDK**
  - Structure as an importable module (e.g. `from ddw_sentiment import evaluate_post, get_actor_profile`).
  - Provide simple programmatic APIs for other DTM / VirusTotal automation scripts to invoke.

---

## Phase 4: Analyst Web UX & Threat Actor API

### Objective
Provide a unified web-based command center for CTI analysts to visually inspect conversation windows and receive alerts, alongside an exposed REST API for threat actor intelligence.

### Milestone 4.1: Analyst Web Dashboard
* [ ] **Task 4.1.1: Visual Context Window & Threat Stream**
  - Real-time stream of incoming underground chatter with interactive $\pm N$ chat visualizer.
* [ ] **Task 4.1.2: Supply Chain Alerting Center**
  - Manage supply chain entity watchlists and dispatch webhooks (Slack, Teams, SIEM) on critical alerts.

### Milestone 4.2: Threat Actor REST API
* [ ] **Task 4.2.1: Expose REST/gRPC Endpoints**
  - Endpoints to query threat actor profiles, recent activity, sentiment trajectory, and associated supply chain incidents.
