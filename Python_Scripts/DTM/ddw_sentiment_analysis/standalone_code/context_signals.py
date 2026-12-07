"""
context_signals.py — Minimal, language-agnostic structural signals for CUTSIS.

Computes deterministic mathematical and structural facts purely over the context
bundle assembled by ``GTIDDWClient.get_context_window()`` (zero network calls,
zero multilingual keyword lists, zero handle role guessing):
  1. Nested forum quote deduplication (strips verbatim Post #1 quote blocks).
  2. Thread age & embedded sample / breach date gaps (ISO YYYY-MM-DD, Unix epochs,
     and MM.YYYY / MM/YYYY / YYYY.MM / YYYY/MM dates vs. target post timestamp).
  3. Window & author history metrics (self-bump monologue count, two-account thread
     flag, multi-vendor megaphone count, fuzzy template similarity, paired <=5s media).
  4. Email-safe @handle extraction (excludes corporate email domains, broadcast pings,
     and immediate <=15s auto-translator bot repeats).
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from difflib import SequenceMatcher
from typing import Any, Dict, List, Optional, Tuple

MIN_CONTEXT_WINDOW = 7
THREAD_AGE_FRESH_DAYS = 15
THREAD_AGE_STALE_DAYS = 60
THREAD_AGE_GAP_DAYS = THREAD_AGE_FRESH_DAYS
MEDIA_PLACEHOLDER = "[Media/Attachment — no text caption]"

_HANDLE_RE = re.compile(r"(?<![/\w.*])@([a-zA-Z0-9_]{3,32})\b(?!\.[a-zA-Z]{2,})")
_IGNORED_HANDLES = {"@everyone", "@here", "@all"}
_BOT_OR_TRANSLATOR_RE = re.compile(r"(\(@[A-Za-z0-9_]*bot\)|\btranslat(?:or|e|ion)\b)", re.IGNORECASE)
_WROTE_HEADER_RE = re.compile(r"^\s*(?:(?:\([^)\n]{1,60}\)\s*)?[A-Za-z0-9_.-]+\s+Wrote:\s*)+", re.IGNORECASE)
_FORWARD_AT_RE = re.compile(r"Forward at:\s*20\d{2}-\d{2}-\d{2}[^\n]*", re.IGNORECASE)
_ISO_DATE_RE = re.compile(r"(?<![0-9])(20\d{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01]))(?![0-9])")
_EPOCH_RE = re.compile(r"(?<![0-9])(17\d{8})(?![0-9])")
_MONTH_YEAR_RE = re.compile(
    r"(?<![0-9./-])(?:(0[1-9]|1[0-2])[./](20[12]\d)|(20[12]\d)[./](0[1-9]|1[0-2]))(?![0-9./-])"
)
_MIN_VALID_EPOCH = 1577836800  # 2020-01-01T00:00:00Z


def classify_thread_age_staleness(
    target_ts: Optional[int], root_ts: Optional[int], is_target_root: bool = False
) -> str:
    """3-tier thread-age staleness: <=15d 'false', 15-60d 'partial', >60d 'true'."""
    if is_target_root or target_ts is None or root_ts is None or int(target_ts) <= int(root_ts):
        return "false"
    gap_days = (int(target_ts) - int(root_ts)) / 86400.0
    if gap_days <= THREAD_AGE_FRESH_DAYS:
        return "false"
    return "partial" if gap_days <= THREAD_AGE_STALE_DAYS else "true"


def _norm_ws(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").replace("&nbsp;", " ").replace("\u00a0", " ")).strip()


def strip_nested_root_quote(raw_text: str, root_text: str) -> str:
    """If a forum reply quotes Post #1 verbatim, strip the quoted block and return the unquoted reply."""
    text = (raw_text or "").strip()
    m = _WROTE_HEADER_RE.match(text)
    if not m or not root_text or len(root_text) < 200:
        return text
    body = text[m.end():].strip()
    norm_root = _norm_ws(root_text)
    root_tail = norm_root[-80:]
    norm_body = _norm_ws(body)
    pos = norm_body.rfind(root_tail)
    if pos != -1 and pos + len(root_tail) >= int(len(norm_root) * 0.7):
        after_tail = norm_body[pos + len(root_tail):].strip()
        after_tail = _WROTE_HEADER_RE.sub("", after_tail).strip()
        return after_tail
    return text


def _extract_sample_date_gap(
    texts: List[str], target_ts: Optional[int]
) -> Tuple[Optional[float], Optional[str]]:
    """
    Scan target post & thread root text/subjects for embedded ISO dates (YYYY-MM-DD),
    Unix epochs (17XXXXXXXX), and month/year breach dates (MM.YYYY, MM/YYYY, YYYY/MM, YYYY.MM)
    after stripping GTI 'Forward at:' ingestion headers.

    Returns (gap_days_from_newest_found_date, newest_date_label).
    """
    if not target_ts:
        return None, None
    t_epoch = int(target_ts)
    found: List[Tuple[int, str]] = []
    for raw_t in texts:
        t = _FORWARD_AT_RE.sub("", raw_t or "")
        for iso_m in _ISO_DATE_RE.findall(t):
            try:
                dt = datetime.fromisoformat(iso_m).replace(tzinfo=timezone.utc)
                ep = int(dt.timestamp())
                if _MIN_VALID_EPOCH <= ep <= t_epoch + 86400:
                    found.append((ep, iso_m))
            except ValueError:
                pass
        for ep_m in _EPOCH_RE.findall(t):
            ep = int(ep_m)
            if _MIN_VALID_EPOCH <= ep <= t_epoch + 86400:
                iso_label = datetime.fromtimestamp(ep, tz=timezone.utc).strftime("%Y-%m-%d")
                found.append((ep, iso_label))
        for g1, g2, g3, g4 in _MONTH_YEAR_RE.findall(t):
            month, year = (int(g1), int(g2)) if g1 else (int(g4), int(g3))
            try:
                # Use day 28 as conservative end-of-month estimate so gap is never overstated
                dt = datetime(year, month, 28, tzinfo=timezone.utc)
                ep = int(dt.timestamp())
                if _MIN_VALID_EPOCH <= ep <= t_epoch + 86400:
                    found.append((ep, f"{month:02d}/{year}"))
            except ValueError:
                pass
    if not found:
        return None, None
    latest_ep, latest_label = max(found, key=lambda x: x[0])
    gap_days = round(max(0.0, (t_epoch - latest_ep) / 86400.0), 1)
    return gap_days, latest_label


def analyze_context_signals(
    target_obj: Dict[str, Any],
    prev_msgs: List[Dict[str, Any]],
    next_msgs: List[Dict[str, Any]],
    thread_root: Optional[Dict[str, Any]] = None,
    author_footprint: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Compute minimal deterministic structural signals and neutral @handle records."""
    target_ts = target_obj.get("timestamp")
    target_author = (target_obj.get("author") or "Unknown").strip()
    root_text = (
        (thread_root.get("original_text") or thread_root.get("text") or "")
        if isinstance(thread_root, dict)
        else ""
    )

    target_raw = (target_obj.get("original_text") or target_obj.get("text") or "").strip()
    target_unquoted = strip_nested_root_quote(target_raw, root_text) if root_text else target_raw
    had_nested_quote = (len(target_raw) - len(target_unquoted)) > 200

    # 1. Window author & duplicate stats (on unquoted text, excluding bots/translators)
    all_window = list(prev_msgs) + [target_obj] + list(next_msgs)
    human_authors = set()
    target_author_posts = 0
    window_dups = 0
    paired_media = 0

    for idx, m in enumerate(all_window):
        sender = (m.get("author") or "Unknown").strip()
        is_bot = bool(_BOT_OR_TRANSLATOR_RE.search(sender)) or bool(
            (m.get("author_profile") or {}).get("is_bot")
        )
        if not is_bot:
            human_authors.add(sender)
            if sender == target_author:
                target_author_posts += 1
        m_raw = (m.get("original_text") or m.get("text") or "").strip()
        if m_raw == MEDIA_PLACEHOLDER and idx + 1 < len(all_window):
            t1, t2 = m.get("timestamp"), all_window[idx + 1].get("timestamp")
            if t1 and t2 and abs(int(t2) - int(t1)) <= 5:
                paired_media += 1
        if m is not target_obj and not is_bot:
            m_unq = strip_nested_root_quote(m_raw, root_text) if root_text else m_raw
            if len(target_unquoted) >= 30 and len(m_unq) >= 30:
                if (
                    SequenceMatcher(
                        None, _norm_ws(target_unquoted)[:500], _norm_ws(m_unq)[:500]
                    ).ratio()
                    >= 0.80
                ):
                    window_dups += 1

    # 2. Author history fuzzy template rate & short-reply rate
    snippets = [
        s.get("snippet", "")
        for s in (author_footprint or {}).get("sample_snippets", [])
        if s.get("snippet")
    ]
    short_reply_rate = (
        round(sum(1 for s in snippets if len(s.strip()) <= 25) / len(snippets), 2)
        if snippets
        else 0.0
    )
    sim_pairs, total_pairs = 0, 0
    for i in range(len(snippets)):
        for j in range(i + 1, len(snippets)):
            total_pairs += 1
            if (
                SequenceMatcher(
                    None, _norm_ws(snippets[i])[:400], _norm_ws(snippets[j])[:400]
                ).ratio()
                >= 0.75
            ):
                sim_pairs += 1
    template_rate = round(sim_pairs / total_pairs, 2) if total_pairs else 0.0

    # 3. Sample/breach date staleness gap & thread age
    date_scan_texts = [
        target_obj.get("subject") or "",
        target_raw,
        target_obj.get("translated_text") or "",
        (thread_root.get("subject") or "") if isinstance(thread_root, dict) else "",
        root_text,
    ]
    sample_gap_days, latest_sample_date = _extract_sample_date_gap(date_scan_texts, target_ts)
    thread_age_days = (
        round((int(target_ts) - int(thread_root["timestamp"])) / 86400.0, 1)
        if isinstance(thread_root, dict)
        and target_ts is not None
        and thread_root.get("timestamp") is not None
        and not thread_root.get("is_target_post")
        else None
    )

    # 4. Email-safe handle extraction (deduplicating immediate translator-bot echoes)
    handle_map: Dict[str, Dict[str, Any]] = {}
    target_author_lc = target_author.lower()

    def _record_handles(
        text: str, sender: str, in_target: bool = False, in_root: bool = False
    ) -> None:
        for hm in _HANDLE_RE.finditer(text):
            raw_h = hm.group(1).lower()
            h = "@" + raw_h
            if h in _IGNORED_HANDLES:
                continue
            rec = handle_map.setdefault(
                h,
                {
                    "handle": h,
                    "is_bot": raw_h.endswith("bot"),
                    "in_target_post": False,
                    "in_thread_root": False,
                    "is_target_author": (raw_h in target_author_lc),
                    "senders": [],
                    "snippet": "",
                },
            )
            if in_target:
                rec["in_target_post"] = True
            if in_root:
                rec["in_thread_root"] = True
            if sender not in rec["senders"]:
                rec["senders"].append(sender)
            if not rec["snippet"]:
                s_idx, e_idx = max(0, hm.start() - 45), min(len(text), hm.end() + 45)
                rec["snippet"] = _norm_ws(text[s_idx:e_idx])

    for idx, m in enumerate(all_window):
        sender = (m.get("author") or "Unknown").strip()
        is_bot = bool(_BOT_OR_TRANSLATOR_RE.search(sender))
        if is_bot and idx > 0 and all_window[idx - 1].get("timestamp") and m.get("timestamp"):
            if 0 <= int(m["timestamp"]) - int(all_window[idx - 1]["timestamp"]) <= 15:
                continue  # skip immediate auto-translator repeat
        is_tgt = m is target_obj
        m_raw = (m.get("original_text") or m.get("text") or "").strip()
        m_txt = strip_nested_root_quote(m_raw, root_text) if (root_text and not is_tgt) else m_raw
        _record_handles(m_txt, sender, in_target=is_tgt)

    if root_text and isinstance(thread_root, dict):
        root_author = (thread_root.get("author") or "ThreadRoot").strip()
        _record_handles(root_text, root_author, in_root=True)

    non_bot_count = sum(
        1 for m in all_window if not _BOT_OR_TRANSLATOR_RE.search(m.get("author") or "")
    )
    insights: List[str] = []
    if had_nested_quote:
        insights.append(
            f"Forum reply quotes Post #1 ({len(target_raw) - len(target_unquoted)} quoted chars stripped); "
            f"unquoted reply is {len(target_unquoted)} chars: \"{target_unquoted[:120]}\""
        )
    elif len(target_unquoted) <= 25:
        insights.append(
            f"Short target post ({len(target_unquoted)} chars); author 14d short-reply rate is "
            f"{int(short_reply_rate * 100)}%."
        )
    if len(human_authors) == 1 and non_bot_count >= 3:
        insights.append(
            f"Single-author monologue: {target_author_posts}/{non_bot_count} messages in the window "
            f"are by '{target_author}' (0 other human peers)."
        )
    elif isinstance(thread_root, dict) and len(human_authors) == 2 and non_bot_count >= 5:
        a1, a2 = sorted(human_authors)
        insights.append(
            f"Two-account thread: only '{a1}' and '{a2}' post across {non_bot_count} messages in this window."
        )
    elif len(human_authors) >= 6:
        insights.append(
            f"Multi-vendor channel stream: {len(human_authors)} distinct human senders in the window; "
            "handles outside the target post belong to other senders."
        )
    if sample_gap_days is not None and sample_gap_days > THREAD_AGE_STALE_DAYS:
        insights.append(
            f"Sample/breach date gap: newest embedded date ({latest_sample_date}) is "
            f"{sample_gap_days} days older than the target post timestamp."
        )
    if thread_age_days is not None:
        tier = classify_thread_age_staleness(target_ts, thread_root.get("timestamp"))
        insights.append(
            f"Thread age: reply posted {thread_age_days} days after Post #1 (staleness tier: {tier})."
        )
    if window_dups > 0 or template_rate >= 0.5:
        insights.append(
            f"Repetition: target post repeated {window_dups} time(s) in window; author 14d template "
            f"similarity rate is {int(template_rate * 100)}%; paired media drops: {paired_media}."
        )

    return {
        "insights": insights,
        "handle_mentions": list(handle_map.values()),
        "metrics": {
            "target_unquoted_chars": len(target_unquoted),
            "target_unquoted_text": target_unquoted,
            "had_nested_quote": had_nested_quote,
            "unique_human_authors_in_window": len(human_authors),
            "target_author_posts_in_window": target_author_posts,
            "non_bot_messages_in_window": non_bot_count,
            "window_duplicate_count": window_dups,
            "paired_media_drops": paired_media,
            "author_short_reply_rate": short_reply_rate,
            "author_template_similarity_rate": template_rate,
            "sample_date_gap_days": sample_gap_days,
            "latest_sample_date": latest_sample_date,
            "thread_age_days": thread_age_days,
        },
    }
