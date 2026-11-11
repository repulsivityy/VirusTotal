import argparse
import json
import os
import sys

from ddw_client import GTIDDWClient
from analyzer import DDWSentimentAnalyzer
from context_signals import MIN_CONTEXT_WINDOW, classify_thread_age_staleness


def _load_dotenv_files() -> None:
    """Load key=value pairs from standard .env locations without overriding active env vars."""
    script_dir = os.path.dirname(os.path.abspath(__file__))
    candidates = [
        os.path.join(os.getcwd(), ".env"),
        os.path.join(script_dir, ".env"),
        os.path.join(os.path.dirname(script_dir), ".env"),
        os.path.expanduser("~/.env"),
    ]
    for env_path in candidates:
        if os.path.isfile(env_path):
            try:
                with open(env_path, "r", encoding="utf-8") as f:
                    for raw_line in f:
                        line = raw_line.strip()
                        if not line or line.startswith("#") or "=" not in line:
                            continue
                        if line.startswith("export "):
                            line = line[len("export "):].strip()
                        k, v = line.split("=", 1)
                        k = k.strip()
                        v = v.strip().strip('"').strip("'")
                        if k and k not in os.environ:
                            os.environ[k] = v
            except OSError:
                pass


def print_banner():
    print("=" * 70)
    print(" 🕵️ GTI Deep & Dark Web (DDW) Contextual Sentiment Analyzer")
    print("=" * 70)


def main():
    _load_dotenv_files()
    parser = argparse.ArgumentParser(
        description="Fetch GTI Dark Web posts with configurable context window (+/- N chats) and run contextual analysis."
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--id", help="Dark Web Communication ID to inspect and analyze")
    group.add_argument("--author", help="Search and list recent posts by this author")
    group.add_argument("--channel", help="Search and inspect recent posts and info for a channel")

    parser.add_argument(
        "--window",
        type=int,
        default=10,
        help=(
            f"Number of messages before and after the target post (default: 10, max: 40). "
            f"Values below {MIN_CONTEXT_WINDOW} are raised to {MIN_CONTEXT_WINDOW}: the broadcast / handle / "
            f"velocity heuristics are not meaningful on fewer messages."
        )
    )
    parser.add_argument(
        "--profile-author",
        action="store_true",
        help="Search GTI for author's historical footprint across underground channels and forums"
    )
    parser.add_argument(
        "--author-history-limit",
        type=int,
        default=10,
        help="Number of historical posts to query for author profiling (default: 10, max: 25)"
    )
    parser.add_argument(
        "--lookback-days",
        type=int,
        default=14,
        help="Temporal lookback window in days prior to target post for author profiling (default: 14)"
    )
    parser.add_argument("--output", help="Optional path to save full JSON output (ready for BQ/SQL)")
    parser.add_argument("--dry-run", action="store_true", help="Assemble context window and prompt without calling Gemini LLM")
    parser.add_argument("--gti-key", help="GTI API Key (defaults to GTI_APIKEY, GTI_API_KEY or VT_APIKEY env var)")
    parser.add_argument("--gemini-key", help="Gemini API Key (defaults to GEMINI_API_KEY, GEMINI_APIKEY or GOOGLE_API_KEY env var)")
    parser.add_argument("--model", default="gemini-3.8-flash", help="Gemini model to use (default: gemini-3.8-flash)")

    args = parser.parse_args()
    print_banner()

    # Upfront check for GTI API Key (required for all modes)
    gti_key = (
        args.gti_key
        or os.getenv("GTI_APIKEY")
        or os.getenv("GTI_API_KEY")
        or os.getenv("VT_APIKEY")
    )
    if not gti_key:
        print("\n❌ Configuration Error: Missing GTI API Key.")
        print("   Please set one of GTI_APIKEY / GTI_API_KEY / VT_APIKEY (env var or .env file):")
        print("     export GTI_API_KEY=\"your_gti_api_key\"")
        print("   Or provide it via CLI with: --gti-key <KEY>\n")
        sys.exit(1)

    # Upfront check for Gemini API Key (required when analyzing a post without --dry-run)
    gemini_key = (
        args.gemini_key
        or os.getenv("GEMINI_API_KEY")
        or os.getenv("GEMINI_APIKEY")
        or os.getenv("GOOGLE_API_KEY")
    )
    if args.id and not args.dry_run and not gemini_key:
        print("\n❌ Configuration Error: Missing Gemini API Key.")
        print("   Please set the GEMINI_API_KEY environment variable:")
        print("     export GEMINI_API_KEY=\"your_gemini_api_key\"")
        print("   Or provide it via CLI with: --gemini-key <KEY>")
        print("   (Tip: pass --dry-run to fetch and inspect context without calling Gemini)\n")
        sys.exit(1)

    try:
        client = GTIDDWClient(api_key=gti_key)
    except ValueError as e:
        print(f"\n❌ Configuration Error: {e}")
        sys.exit(1)

    # Mode 1: Search by author
    if args.author:
        print(f"\n🔍 Searching GTI DDW communications by author: '{args.author}'...")
        try:
            posts = client.search_communications_by_author(args.author, limit=10)
        except Exception as e:
            print(f"❌ Error querying GTI API: {e}")
            sys.exit(1)

        if not posts:
            print("No communications found for this author.")
            return

        print(f"\nFound {len(posts)} recent communications:\n")
        for i, post in enumerate(posts, 1):
            p_id = post.get("id")
            attrs = post.get("attributes", {})
            orig = (attrs.get("content") or "").strip()
            trans = (attrs.get("content_translated") or "").strip()
            print(f"[{i}] ID: {p_id} | Type: {attrs.get('communication_type')} | Date: {attrs.get('timestamp')}")
            if trans and orig and trans != orig:
                print(f"    Translated: {trans[:150]}...")
                print(f"    Original  : {orig[:150]}...\n")
            else:
                text = trans or orig or (attrs.get("subject") or "")
                print(f"    Text: {text[:200]}...\n")

        print("💡 To analyze one of these posts in its context window, rerun with:")
        print(f"   python main.py --id <POST_ID> --window {args.window}\n")
        return

    # Mode 2: Inspect channel
    if args.channel:
        print(f"\n🔍 Fetching sample posts from channel: '{args.channel}'...")
        try:
            sample_posts = client.search_communications_by_channel(args.channel, limit=5)
        except Exception as e:
            print(f"❌ Error querying GTI API: {e}")
            sys.exit(1)

        if not sample_posts:
            print("No communications found for this channel.")
            return

        print(f"\nSample recent posts in '{args.channel}':\n")
        for i, post in enumerate(sample_posts, 1):
            p_id = post.get("id")
            attrs = post.get("attributes", {})
            rels = post.get("relationships", {})
            author_rel = rels.get("author", {}).get("data", {})
            author_id = author_rel.get("id") if isinstance(author_rel, dict) else None
            author_label = author_id or attrs.get("author") or "Unknown"
            orig = (attrs.get("content") or "").strip()
            trans = (attrs.get("content_translated") or "").strip()
            print(f"[{i}] ID: {p_id} | Author: {author_label}")
            if trans and orig and trans != orig:
                print(f"    Translated: {trans[:150]}...")
                print(f"    Original  : {orig[:150]}...\n")
            else:
                text = trans or orig
                print(f"    Text: {text[:200]}...\n")
        return

    # Mode 3: Contextual Sentiment Analysis for a specific Communication ID
    comm_id = args.id
    requested_window = max(1, min(args.window, 40))
    window = max(MIN_CONTEXT_WINDOW, requested_window)
    if window != requested_window:
        print(
            f"\nℹ️  Context window raised from {requested_window} to {window}: the behavioral heuristics "
            f"(broadcast, shared-handle, velocity) need at least {MIN_CONTEXT_WINDOW} messages per side."
        )
    profile_author = args.profile_author
    author_limit = max(1, min(args.author_history_limit, 25))
    lookback_days = max(1, args.lookback_days)
    profile_msg = (
        f" (with author profiling: limit={author_limit}, lookback={lookback_days}d)"
        if profile_author else ""
    )
    print(f"\n📥 Fetching target post '{comm_id}' with +/- {window} context window{profile_msg}...")

    try:
        context_bundle = client.get_context_window(
            comm_id,
            window_size=window,
            profile_author=profile_author,
            author_history_limit=author_limit,
            lookback_days=lookback_days
        )
    except Exception as e:
        print(f"❌ Failed to fetch context window: {e}")
        sys.exit(1)

    target = context_bundle["target"]
    ch = context_bundle["channel_or_thread"]
    srv = context_bundle.get("service")
    thread_root = ch.get("thread_root")
    prev_chats = context_bundle["context"]["previous_messages"]
    next_chats = context_bundle["context"]["next_messages"]
    footprint = context_bundle.get("author_footprint")
    retrieval_errors = context_bundle.get("retrieval_errors", [])

    print("\n" + "-" * 70)
    if srv and (srv.get("name") or srv.get("domain")):
        srv_label = srv.get("name") or srv.get("domain")
        if srv.get("domain") and srv.get("domain") != srv_label:
            srv_label += f" ({srv.get('domain')})"
        print(f"🌐 Forum / Service: {srv_label}")
    board_label = ch.get("name") or "N/A"
    if ch.get("path"):
        board_label += f" [{ch.get('path')}]"
    print(f"📌 Container Name : {board_label}")
    print(f"📌 Container Bio  : {ch.get('description') or 'N/A'}")
    print(f"📌 Container URL  : {ch.get('url') or 'N/A'}")
    if thread_root:
        if thread_root.get("is_target_post"):
            print("🧵 Thread Root    : Target post IS Post #1 (Original Post)")
        else:
            r_snip = (thread_root.get("text") or "").replace("\n", " ")[:140]
            t_ts = target.get("timestamp")
            r_ts = thread_root.get("timestamp")
            age_tag = ""
            if t_ts is not None and r_ts is not None:
                gap_d = (int(t_ts) - int(r_ts)) / 86400.0
                s_tier = classify_thread_age_staleness(t_ts, r_ts, is_target_root=False)
                age_tag = f" | +{gap_d:.1f}d after Post #1 [stale={s_tier}]"
            print(
                f"🧵 Thread Post #1 : {thread_root.get('id')} by {thread_root.get('author')} "
                f"({thread_root.get('prior_posts_count')} replies prior{age_tag})"
            )
            print(f"   Post #1 Snippet: {r_snip}...")
    print("-" * 70)

    # Display Author Footprint summary if profiled
    if footprint is not None:
        hist_count = footprint.get('total_historical_posts_retrieved', 0)
        u_plat = footprint.get('unique_platforms_count', 0)
        plat_str = ', '.join(footprint.get('platforms_observed', [])) or 'None'
        copy_rate = int(footprint.get('copypasta_broadcast_rate', 0.0) * 100)
        span = footprint.get('activity_span_days', 0.0)
        lb_days = footprint.get('lookback_days')
        win_start = footprint.get('window_start_iso', 'N/A')
        win_end = footprint.get('window_end_iso', 'N/A')
        if lb_days:
            print(f"👤 Lookback Window  : Last {lb_days}d [{win_start} -> {win_end}]")
        print(f"👤 Author Footprint : {hist_count} historical post(s) (excl. target) across {u_plat} platform(s)")
        print(f"👤 Platforms Seen   : {plat_str}")
        print(f"👤 Broadcast Dupl.  : {copy_rate}% copypasta rate | Active span: {span} days")
        print("-" * 70)

    print(f"⏮️  Preceding messages retrieved : {len(prev_chats)} messages")
    print(f"🎯 Target Timestamp             : {target.get('timestamp_iso')} (Epoch: {target.get('timestamp')})")
    print(f"🎯 Target Author                : {target.get('author')}")

    target_orig = (target.get("original_text") or "").strip()
    target_trans = (target.get("translated_text") or "").strip()
    if target_orig and target_trans and target_orig != target_trans:
        print(f"🎯 Target (Translated)          : {target_trans[:200]}")
        print(f"🎯 Target (Original Language)   : {target_orig[:200]}")
    else:
        print(f"🎯 Target Post Preview          : {(target.get('text') or '')[:200]}")

    print(f"⏭️  Subsequent messages retrieved: {len(next_chats)} messages")
    context_insights = context_bundle.get("context_insights") or []
    handle_mentions = context_bundle.get("handle_mentions") or []
    if context_insights:
        print("-" * 70)
        print("💡 Observable Context Commentary:")
        for ins in context_insights:
            print(f"   • {ins}")
    shown_handles = [
        h for h in handle_mentions
        if h.get("assessment") != "mention_only" or h.get("in_target_post") or h.get("is_target_author")
    ]
    if shown_handles:
        print("-" * 70)
        print("🔗 @Handle Classification (window scan):")
        for h in shown_handles[:8]:
            bot_tag = f" [BOT: {h.get('bot_role_hint') or 'role not stated'}]" if h.get("is_bot") else ""
            where = " (in target post)" if h.get("in_target_post") else ""
            if h.get("is_target_author"):
                where += " (TARGET AUTHOR)"
            elif h.get("also_posts_in_window"):
                where += " (also posts in window)"
            print(f"   • {h['handle']}{bot_tag}{where} → {h['assessment']}")
            print(
                f"       promoters: {len(h.get('promoters', []))} | relayed/quoted: {len(h.get('relayers', []))} "
                f"| scam call-outs: {len(h.get('warners', []))} | neutral: {len(h.get('neutral_mentioners', []))}"
            )
    print("-" * 70)

    if retrieval_errors:
        print("\n⚠️  Retrieval Warnings / Incomplete Context:")
        for err in retrieval_errors:
            print(f"   • {err}")
        print("-" * 70)

    analyzer = DDWSentimentAnalyzer(api_key=gemini_key, model=args.model)

    # Unified record (ready for BigQuery/SQL). Assembled before the dry-run branch so that
    # --output always exports the context window + deterministic signals; "analysis" stays
    # null when the LLM step is skipped.
    from datetime import datetime, timezone
    final_record = {
        "communication_id": comm_id,
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "service": srv,
        "channel": ch,
        "target_post": target,
        "author_footprint": footprint,
        "context_insights": context_insights,
        "handle_mentions": handle_mentions,
        "context_window": {
            "window_size_requested": requested_window,
            "window_size_configured": window,
            "previous_count": len(prev_chats),
            "next_count": len(next_chats),
            "previous_messages": prev_chats,
            "next_messages": next_chats
        },
        "retrieval_errors": retrieval_errors,
        "analysis": None
    }

    def save_record() -> None:
        if not args.output:
            return
        out_path = os.path.abspath(args.output)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(final_record, f, indent=2, ensure_ascii=False)
        label = "context" if final_record["analysis"] is None else "context + analysis"
        print(f"\n💾 Saved full {label} record to: {out_path}")

    if args.dry_run:
        print("\n🔎 DRY RUN ENABLED — Assembled Prompt Preview:")
        print("=" * 70)
        print(analyzer.build_analysis_prompt(context_bundle))
        print("=" * 70)
        save_record()
        return

    print(f"\n🧠 Running LLM Reasoning using {args.model}...")
    analysis_result = analyzer.analyze(context_bundle)

    if "error" in analysis_result:
        print(f"\n❌ LLM Analysis Error: {analysis_result['error']}")
        sys.exit(1)

    final_record["analysis"] = analysis_result

    print("\n📊 ANALYSIS RESULT:")
    print("=" * 70)
    print(json.dumps(analysis_result, indent=2, ensure_ascii=False))
    print("=" * 70)

    # Highlight CTI Summary
    threat = analysis_result.get("threat_and_supply_chain", {})
    sentiment = analysis_result.get("community_sentiment_and_reaction", {})
    rec = analysis_result.get("investigative_recommendation")
    b_comm = analysis_result.get("behavioral_commentary")
    if threat:
        ep = threat.get("estimative_probability", {})
        ep_range = ep.get('probability_range')
        range_str = f" [{ep_range}]" if ep_range and ep_range != "N/A" else ""
        ep_str = f"{ep.get('level')}{range_str}" if ep else "N/A"
        print("\n🎯 CTI THREAT & SENTIMENT HIGHLIGHTS:")
        print(f"   • Intent / Category    : {threat.get('intent_category')}")
        print(f"   • Estimative Prob.     : {ep_str} (Actionable: {threat.get('is_actionable_threat')})")
        if ep.get("criteria_matched"):
            print(f"   • Criteria Matched     : {' | '.join(ep.get('criteria_matched'))}")
        if ep.get("rationale"):
            print(f"   • Prob. Rationale      : {ep.get('rationale')}")
        if threat.get("explicitly_claimed_actor"):
            print(f"   • Claimed Threat Actor : {threat.get('explicitly_claimed_actor')}")
        if threat.get("targeted_entities"):
            print(f"   • Targeted Entities    : {', '.join(threat.get('targeted_entities'))}")
        if threat.get("targeted_sectors"):
            print(f"   • Targeted Sectors     : {', '.join(threat.get('targeted_sectors'))}")
        if threat.get("targeted_technologies"):
            print(f"   • Targeted Tech        : {', '.join(threat.get('targeted_technologies'))}")
        if sentiment:
            if sentiment.get("post_author_posture"):
                print(f"   • Target Post Posture  : {sentiment.get('post_author_posture')}")
            print(
                f"   • Community Sentiment  : {sentiment.get('reaction_status')} "
                f"(Vouched: {sentiment.get('vouches_detected')}, "
                f"Scam Disputes: {sentiment.get('disputes_or_scam_warnings', False)}, "
                f"Stale/Broken: {sentiment.get('stale_or_broken_data_warnings', False)})"
            )
        if b_comm:
            print(f"   • Behavioral Commentary: {b_comm}")
        if rec:
            print(f"   • Recommendation       : {rec}")
        disclaimer = analysis_result.get("analytic_scope_disclaimer")
        if disclaimer:
            print(f"   ℹ️  Disclaimer          : {disclaimer}")
        print("-" * 70)

    save_record()


if __name__ == "__main__":
    main()
