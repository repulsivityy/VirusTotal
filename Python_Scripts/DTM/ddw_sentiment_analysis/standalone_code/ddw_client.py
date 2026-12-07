import os
import re
import hashlib
from collections import Counter
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
import requests

from context_signals import analyze_context_signals

class GTIDDWClient:
    """Client for Google Threat Intelligence (GTI) Deep & Dark Web (DDW) API."""

    BASE_URL = "https://www.virustotal.com/api/v3"

    def __init__(self, api_key: Optional[str] = None, timeout: int = 30):
        self.api_key = api_key or os.getenv("GTI_APIKEY") or os.getenv("GTI_API_KEY") or os.getenv("VT_APIKEY")
        if not self.api_key:
            raise ValueError(
                "GTI API key not found. Set GTI_APIKEY, GTI_API_KEY or VT_APIKEY in the environment (or a .env file), or pass api_key."
            )
        self.timeout = timeout
        self.headers = {
            "accept": "application/json",
            "x-apikey": self.api_key,
            "User-Agent": "GTI-DDW-Sentiment-Client/1.0"
        }
        self._author_cache: Dict[str, Dict[str, Any]] = {}
        self._channel_cache: Dict[str, Dict[str, Any]] = {}
        self._service_cache: Dict[str, Dict[str, Any]] = {}

    def _get(self, path: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Perform a GET request to the VirusTotal / GTI API with timeout and error handling."""
        url = f"{self.BASE_URL}{path}"
        response = requests.get(url, headers=self.headers, params=params, timeout=self.timeout)
        if response.status_code not in (200, 206):
            try:
                err_msg = response.json().get("error", {}).get("message", response.text)
            except Exception:
                err_msg = response.text
            raise RuntimeError(f"GTI API Error ({response.status_code}) for {path}: {err_msg}")
        return response.json()

    def get_communication(self, communication_id: str) -> Dict[str, Any]:
        """
        Fetch details of a single Dark Web Communication object.
        Explicitly requests 'relationships' so channel, thread, and author links are populated.
        """
        params = {"relationships": "communication_channel,conversation_thread,author,service"}
        res = self._get(f"/ddw_communications/{communication_id}", params=params)
        return res.get("data", {})

    @staticmethod
    def _escape_filter_str(val: str) -> str:
        """Escape backslashes and double quotes for GTI filter strings."""
        return val.replace("\\", "\\\\").replace('"', '\\"')

    def get_user_profile(self, user_id: str) -> Dict[str, Any]:
        """Fetch Dark Web User Profile by ID (e.g. name, rank/titles, is_bot). Caches results."""
        if not user_id:
            return {}
        if user_id in self._author_cache:
            return self._author_cache[user_id]
        try:
            res = self._get(f"/ddw_user_profiles/{user_id}")
            profile = res.get("data", {}).get("attributes", {})
            self._author_cache[user_id] = profile
            return profile
        except Exception:
            fallback = {"id": user_id}
            self._author_cache[user_id] = fallback
            return fallback

    def search_communications_by_author(self, author_name: str, limit: int = 10) -> List[Dict[str, Any]]:
        """Search for communications by author name."""
        safe_author = self._escape_filter_str(author_name)
        params = {
            "filter": f'author.name:"{safe_author}"',
            "limit": min(limit, 40)
        }
        res = self._get("/ddw_communications", params=params)
        return res.get("data", [])

    def search_communications_by_channel(self, channel_name: str, limit: int = 5) -> List[Dict[str, Any]]:
        """Fetch sample communications from a specific channel name."""
        safe_channel = self._escape_filter_str(channel_name)
        params = {
            "filter": f'communication_channel.name:"{safe_channel}"',
            "limit": min(limit, 40),
            "relationships": "author"
        }
        res = self._get("/ddw_communications", params=params)
        return res.get("data", [])

    def get_channel_metadata(self, channel_id: str) -> Dict[str, Any]:
        """Fetch metadata for a Dark Web Communication Channel with in-memory caching."""
        if not channel_id:
            return {}
        if channel_id in self._channel_cache:
            return self._channel_cache[channel_id]
        try:
            res = self._get(f"/ddw_communication_channels/{channel_id}")
            data = res.get("data", {})
            self._channel_cache[channel_id] = data
            return data
        except Exception:
            self._channel_cache[channel_id] = {}
            return {}

    def get_service_metadata(self, service_id: str) -> Dict[str, Any]:
        """Fetch metadata for a Dark Web Service / Platform with in-memory caching."""
        if not service_id:
            return {}
        if service_id in self._service_cache:
            return self._service_cache[service_id]
        try:
            res = self._get(f"/ddw_services/{service_id}")
            data = res.get("data", {})
            self._service_cache[service_id] = data
            return data
        except Exception:
            self._service_cache[service_id] = {}
            return {}

    def find_thread_root(
        self,
        thread_id: str,
        target_data: Dict[str, Any],
        first_hop_prev: List[Dict[str, Any]],
        max_hops: int = 15
    ) -> Dict[str, Any]:
        """
        Locate Post #1 (Thread Root) of a forum thread using exclusively public API v3 endpoints:
        - GET /ddw_conversation_threads/{thread_id}/previous_communications/{comm_id}?limit=40
        - GET /ddw_communications/{id} (when intermediate hops fetched minimal attributes)
        - GET /ddw_user_profiles/{id} (to resolve Post #1 author handle)
        """
        target_id = target_data.get("id")
        if not first_hop_prev:
            # Target post itself is Post #1 (0 preceding posts in thread)
            root_item = target_data
            prior_count = 0
            hops_used = 1
            is_exact_root = True
            needs_full_fetch = False
        elif len(first_hop_prev) < 40:
            # Hop 1 already reached the start of the thread (0 extra API calls needed)
            root_item = first_hop_prev[0]
            prior_count = len(first_hop_prev)
            hops_used = 1
            is_exact_root = True
            needs_full_fetch = False
        else:
            # Walk backward in chunks of 40 up to max_hops (15 hops = up to 600 replies)
            root_item = first_hop_prev[0]
            curr_id = root_item.get("id")
            prior_count = len(first_hop_prev)
            hops_used = 1
            is_exact_root = False
            needs_full_fetch = False

            while hops_used < max_hops and curr_id:
                hops_used += 1
                hop_res = self._get(
                    f"/ddw_conversation_threads/{thread_id}/previous_communications/{curr_id}",
                    params={"limit": 40, "attributes": "timestamp"}
                )
                hop_items = hop_res.get("data", [])
                if not hop_items:
                    is_exact_root = True
                    break
                prior_count += len(hop_items)
                root_item = hop_items[0]
                curr_id = root_item.get("id")
                needs_full_fetch = True
                if len(hop_items) < 40:
                    is_exact_root = True
                    break

        root_id = root_item.get("id")
        if needs_full_fetch and root_id:
            full_root = self.get_communication(root_id)
            if full_root:
                root_item = full_root

        r_attrs = root_item.get("attributes", {})
        r_rels = root_item.get("relationships", {})
        r_author_rel = r_rels.get("author", {}).get("data", {})
        r_author_id = r_author_rel.get("id") if isinstance(r_author_rel, dict) else None
        r_author_profile = self.get_user_profile(r_author_id) if r_author_id else {}
        r_author_name = r_author_profile.get("name") or r_author_id or "Unknown"

        r_ts = r_attrs.get("timestamp")
        r_iso = (
            datetime.fromtimestamp(r_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
            if r_ts else "Unknown"
        )
        r_orig = (r_attrs.get("content") or "").strip()
        r_trans = (r_attrs.get("content_translated") or "").strip()

        return {
            "id": root_id,
            "is_target_post": (root_id == target_id),
            "is_exact_root": is_exact_root,
            "prior_posts_count": prior_count,
            "hops_used": hops_used,
            "author": r_author_name,
            "subject": r_attrs.get("subject"),
            "text": r_trans or r_orig,
            "original_text": r_orig,
            "translated_text": r_trans,
            "timestamp": r_ts,
            "timestamp_iso": r_iso,
            "url": r_attrs.get("origin_url")
        }

    def get_author_history(
        self,
        author_id: Optional[str],
        author_name: Optional[str] = None,
        limit: int = 10,
        exclude_comm_id: Optional[str] = None,
        reference_timestamp: Optional[int] = None,
        lookback_days: int = 14
    ) -> List[Dict[str, Any]]:
        """
        Multi-tier, time-framed retrieval of an author's historical posts across underground platforms.
        - Bounded to [T - lookback_days, T] when reference_timestamp is provided (REQ-P2-01 / Task 2.1.1).
        - Excludes the target post (exclude_comm_id) from its own historical footprint (Task 2.1.2).
        - Tier 1: Query by strict GTI user profile ID (no false collisions).
        - Tier 2: If Tier 1 yields 0 other posts, fall back to search by author handle.
        """
        limit = max(1, min(limit, 25))
        query_limit = min(limit + 1, 40)
        items: List[Dict[str, Any]] = []

        start_ts: Optional[int] = None
        end_ts: Optional[int] = None
        time_filter = ""
        if reference_timestamp and lookback_days > 0:
            start_ts = max(0, reference_timestamp - (lookback_days * 86400))
            end_ts = reference_timestamp
            # GTI search grammar: timestamp:X+ is >= X, timestamp:Y- is < Y
            time_filter = f" timestamp:{start_ts}+ timestamp:{end_ts + 1}-"

        def _is_valid_historical_item(m: Dict[str, Any]) -> bool:
            m_id = m.get("id")
            if exclude_comm_id and m_id == exclude_comm_id:
                return False
            if start_ts is not None and end_ts is not None:
                m_ts = m.get("attributes", {}).get("timestamp")
                if m_ts is not None and not (start_ts <= m_ts <= end_ts):
                    return False
            return True

        # Tier 1: Query by author profile ID
        if author_id:
            try:
                safe_id = self._escape_filter_str(author_id)
                params = {
                    "filter": f'author.id:"{safe_id}"{time_filter}',
                    "limit": query_limit,
                    "attributes": "subject,content,content_translated,communication_type,timestamp,origin_url",
                    "relationships": "communication_channel,service"
                }
                res = self._get("/ddw_communications", params=params)
                items = [m for m in res.get("data", []) if _is_valid_historical_item(m)]
            except Exception:
                items = []

        # Tier 2: Fall back to author name/handle if Tier 1 returned 0 other historical posts
        generic_handles = {"unknown", "admin", "administrator", "bot", "channel", "user", "anonymous"}
        clean_name = author_name.strip() if author_name else ""
        if (
            len(items) == 0
            and clean_name
            and clean_name.lower() not in generic_handles
            and len(clean_name) > 2
            and clean_name != author_id
        ):
            try:
                safe_author = self._escape_filter_str(clean_name)
                params = {
                    "filter": f'author.name:"{safe_author}"{time_filter}',
                    "limit": query_limit,
                    "attributes": "subject,content,content_translated,communication_type,timestamp,origin_url",
                    "relationships": "communication_channel,service"
                }
                res = self._get("/ddw_communications", params=params)
                fallback_items = [m for m in res.get("data", []) if _is_valid_historical_item(m)]
                if fallback_items:
                    existing_ids = {m.get("id") for m in items}
                    for m in fallback_items:
                        if m.get("id") not in existing_ids:
                            items.append(m)
                            existing_ids.add(m.get("id"))
            except Exception:
                pass

        # Sort by timestamp descending and slice to limit BEFORE resolving channel/service metadata
        items.sort(key=lambda m: m.get("attributes", {}).get("timestamp") or 0, reverse=True)
        items = items[:limit]

        # Normalize and resolve channel / platform names
        formatted: List[Dict[str, Any]] = []
        for m in items:
            attrs = m.get("attributes", {})
            rels = m.get("relationships", {})
            msg_ts = attrs.get("timestamp")

            ch_data = (rels.get("communication_channel") or {}).get("data")
            srv_data = (rels.get("service") or {}).get("data")
            has_ch = bool(ch_data) and isinstance(ch_data, dict)
            has_srv = bool(srv_data) and isinstance(srv_data, dict)

            ch_name: Optional[str] = None
            if has_ch and ch_data.get("id"):
                ch_meta = self.get_channel_metadata(ch_data["id"])
                ch_name = ((ch_meta.get("attributes") or {}).get("name") or "").strip() or None

            srv_name: Optional[str] = None
            if has_srv and srv_data.get("id"):
                srv_meta = self.get_service_metadata(srv_data["id"])
                srv_name = ((srv_meta.get("attributes") or {}).get("name") or "").strip() or None

            if ch_name and srv_name and srv_name.lower() != ch_name.lower():
                platform_name = f"{srv_name} / {ch_name}"
            else:
                platform_name = (
                    ch_name
                    or srv_name
                    or (
                        "Telegram Channel"
                        if has_ch
                        else "Darknet Forum"
                        if has_srv
                        else "Unknown Platform"
                    )
                )

            iso_time = (
                datetime.fromtimestamp(msg_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
                if msg_ts else "Unknown"
            )

            orig_text = (attrs.get("content") or "").strip()
            trans_text = (attrs.get("content_translated") or "").strip()

            formatted.append({
                "id": m.get("id"),
                "platform": platform_name,
                "service": srv_name,
                "type": attrs.get("communication_type"),
                "subject": attrs.get("subject"),
                "text": trans_text or orig_text,
                "original_text": orig_text,
                "translated_text": trans_text,
                "timestamp": msg_ts,
                "timestamp_iso": iso_time,
                "origin_url": attrs.get("origin_url")
            })

        return formatted

    def compute_author_behavioral_metrics(
        self,
        historical_posts: List[Dict[str, Any]],
        reference_timestamp: Optional[int] = None,
        lookback_days: int = 14
    ) -> Dict[str, Any]:
        """
        Compute deterministic behavioral metrics on an author's historical posts.
        Calculates channel dispersion, copypasta rate (broadcast spam detection), and activity span.
        """
        if reference_timestamp and lookback_days > 0:
            start_ts = max(0, reference_timestamp - (lookback_days * 86400))
            window_start_iso = datetime.fromtimestamp(start_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
            window_end_iso = datetime.fromtimestamp(reference_timestamp, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
            effective_lookback: Optional[int] = lookback_days
        else:
            window_start_iso = "N/A"
            window_end_iso = "N/A"
            effective_lookback = None

        if not historical_posts:
            return {
                "lookback_days": effective_lookback,
                "window_start_iso": window_start_iso,
                "window_end_iso": window_end_iso,
                "total_historical_posts_retrieved": 0,
                "unique_platforms_count": 0,
                "platforms_observed": [],
                "copypasta_broadcast_rate": 0.0,
                "activity_span_days": 0.0,
                "first_seen_in_sample": "N/A",
                "last_seen_in_sample": "N/A",
                "sample_snippets": []
            }

        total = len(historical_posts)
        platforms = [p.get("platform") for p in historical_posts if p.get("platform")]
        unique_platforms = sorted(list(set(platforms)))

        platform_keys = set()
        for p in historical_posts:
            plat = p.get("platform")
            if p.get("type") == "forum_post":
                raw_srv = p.get("service")
                srv = raw_srv.strip() if isinstance(raw_srv, str) else raw_srv
                if srv:
                    key = srv
                elif "service" not in p and isinstance(plat, str) and " / " in plat:
                    key = plat.split(" / ", 1)[0].strip() or plat
                else:
                    key = plat
            else:
                key = plat
            if key:
                platform_keys.add(key)

        # Copypasta detection via normalized message hashes
        text_hashes = []
        for p in historical_posts:
            raw = (p.get("original_text") or p.get("text") or "").strip().lower()
            norm = "".join(raw.split())
            if len(norm) > 10:
                h = hashlib.sha256(norm.encode("utf-8")).hexdigest()
                text_hashes.append(h)

        if text_hashes:
            counts = Counter(text_hashes)
            duplicates = sum(count - 1 for count in counts.values())
            copypasta_rate = round(duplicates / len(text_hashes), 2)
        else:
            copypasta_rate = 0.0

        # Activity timeline span
        timestamps = [p.get("timestamp") for p in historical_posts if p.get("timestamp")]
        if timestamps:
            min_ts = min(timestamps)
            max_ts = max(timestamps)
            span_days = round((max_ts - min_ts) / 86400, 1)
            first_seen = datetime.fromtimestamp(min_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
            last_seen = datetime.fromtimestamp(max_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
        else:
            span_days = 0.0
            first_seen = "N/A"
            last_seen = "N/A"

        # Representative sample snippets for LLM context (up to 4)
        sample_snippets = []
        seen_texts = set()
        for p in historical_posts:
            t = (p.get("text") or "")[:120].strip()
            if t and t not in seen_texts:
                seen_texts.add(t)
                sample_snippets.append({
                    "date": p.get("timestamp_iso"),
                    "platform": p.get("platform"),
                    "snippet": t
                })
                if len(sample_snippets) >= 4:
                    break

        return {
            "lookback_days": effective_lookback,
            "window_start_iso": window_start_iso,
            "window_end_iso": window_end_iso,
            "total_historical_posts_retrieved": total,
            "unique_platforms_count": len(platform_keys),
            "platforms_observed": unique_platforms[:8],
            "copypasta_broadcast_rate": copypasta_rate,
            "activity_span_days": span_days,
            "first_seen_in_sample": first_seen,
            "last_seen_in_sample": last_seen,
            "sample_snippets": sample_snippets
        }

    def get_context_window(
        self,
        communication_id: str,
        window_size: int = 10,
        profile_author: bool = False,
        author_history_limit: int = 10,
        lookback_days: int = 14
    ) -> Dict[str, Any]:
        """
        Fetch target communication, resolve channel/thread metadata, context window,
        and optionally profile the author's cross-channel footprint.
        """
        window_size = max(1, min(window_size, 40))
        target_data = self.get_communication(communication_id)
        if not target_data:
            raise ValueError(f"Communication ID '{communication_id}' not found.")

        target_attrs = target_data.get("attributes", {})
        relationships = target_data.get("relationships", {})
        target_ts = target_attrs.get("timestamp")

        comm_type = target_attrs.get("communication_type", "unknown")

        # Resolve author profile
        author_rel = relationships.get("author", {}).get("data", {})
        author_id = author_rel.get("id") if isinstance(author_rel, dict) else None
        target_author_profile = self.get_user_profile(author_id) if author_id else {}
        target_author_name = target_author_profile.get("name")
        target_author_display = target_author_name or author_id or "Unknown"

        channel_id = None
        thread_id = None
        service_id = None
        channel_metadata = {}
        service_metadata = {}

        if "communication_channel" in relationships and relationships["communication_channel"].get("data"):
            channel_id = relationships["communication_channel"]["data"].get("id")
        if "conversation_thread" in relationships and relationships["conversation_thread"].get("data"):
            thread_id = relationships["conversation_thread"]["data"].get("id")
        if "service" in relationships and relationships["service"].get("data"):
            service_id = relationships["service"].get("data", {}).get("id")

        prev_items: List[Dict[str, Any]] = []
        next_items: List[Dict[str, Any]] = []
        retrieval_errors: List[str] = []

        params = {
            "limit": window_size,
            "attributes": "subject,content,content_translated,communication_type,timestamp",
            "relationships": "author"
        }

        # Resolve Dark Web Service metadata (e.g., forum name/domain or messaging platform)
        if service_id:
            try:
                srv_data = self.get_service_metadata(service_id)
                service_metadata = srv_data.get("attributes", {})
            except Exception as e:
                retrieval_errors.append(f"Service metadata warning: {str(e)}")

        # Resolve Dark Web Communication Channel / Sub-Board metadata
        if channel_id:
            try:
                ch_data = self.get_channel_metadata(channel_id)
                channel_metadata = ch_data.get("attributes", {})
            except Exception as e:
                retrieval_errors.append(f"Channel metadata warning: {str(e)}")

        # For forum posts, prioritize thread_id to get replies rather than unrelated board posts
        is_forum = (comm_type == "forum_post") or bool(thread_id and not channel_id)
        thread_root: Optional[Dict[str, Any]] = None

        if is_forum and thread_id:
            prev_path = f"/ddw_conversation_threads/{thread_id}/previous_communications/{communication_id}"
            next_path = f"/ddw_conversation_threads/{thread_id}/next_communications/{communication_id}"

            try:
                # Request limit=40 on Hop 1 so threads <=40 replies resolve Post #1 with 0 extra HTTP calls
                prev_res = self._get(prev_path, params={**params, "limit": 40})
                first_hop_prev = prev_res.get("data", [])
                prev_items = first_hop_prev[-window_size:] if first_hop_prev else []

                try:
                    thread_root = self.find_thread_root(
                        thread_id=thread_id,
                        target_data=target_data,
                        first_hop_prev=first_hop_prev
                    )
                except Exception as e:
                    retrieval_errors.append(f"Thread root (Post #1) retrieval warning: {str(e)}")
            except Exception as e:
                retrieval_errors.append(f"Failed to fetch previous messages: {str(e)}")
        elif channel_id:
            prev_path = f"/ddw_communication_channels/{channel_id}/previous_communications/{communication_id}"
            next_path = f"/ddw_communication_channels/{channel_id}/next_communications/{communication_id}"

            try:
                prev_res = self._get(prev_path, params=params)
                prev_items = prev_res.get("data", [])
            except Exception as e:
                retrieval_errors.append(f"Failed to fetch previous messages: {str(e)}")
        else:
            prev_path = None
            next_path = None
            retrieval_errors.append(
                f"No parent channel or conversation thread found for communication {communication_id}. "
                "Context window cannot be fetched for this object type."
            )

        if next_path:
            try:
                next_res = self._get(next_path, params=params)
                next_items = next_res.get("data", [])
            except Exception as e:
                retrieval_errors.append(f"Failed to fetch subsequent messages: {str(e)}")

        def _format_time_delta(msg_ts: Optional[int]) -> str:
            if not msg_ts or not target_ts:
                return "N/A"
            diff = msg_ts - target_ts
            sign = "+" if diff >= 0 else "-"
            diff = abs(diff)
            hours, rem = divmod(diff, 3600)
            minutes, seconds = divmod(rem, 60)
            if hours >= 24:
                days = hours // 24
                return f"{sign}{days}d {hours % 24}h"
            return f"{sign}{hours:02d}:{minutes:02d}:{seconds:02d}"

        def _format_item(item: Dict[str, Any]) -> Dict[str, Any]:
            attrs = item.get("attributes", {})
            rels = item.get("relationships", {})
            msg_ts = attrs.get("timestamp")

            a_rel = rels.get("author", {}).get("data", {})
            a_id = a_rel.get("id") if isinstance(a_rel, dict) else None
            prof = self.get_user_profile(a_id) if a_id else {}
            author_name = prof.get("name")
            tg_handles = prof.get("telegram_handle") or []
            author_display = author_name or (tg_handles[0] if tg_handles else None) or a_id or "Unknown"
            if tg_handles and tg_handles[0] and tg_handles[0] not in author_display:
                author_display += f" (@{tg_handles[0].lstrip('@')})"
            if prof.get("is_bot"):
                author_display += " [BOT]"

            iso_time = (
                datetime.fromtimestamp(msg_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
                if msg_ts else "Unknown"
            )

            orig_text = (attrs.get("content") or "").strip()
            trans_text = (attrs.get("content_translated") or "").strip()
            if not orig_text and not trans_text:
                orig_text = "[Media/Attachment — no text caption]"
            display_text = trans_text or orig_text

            return {
                "id": item.get("id"),
                "subject": attrs.get("subject"),
                "text": display_text,
                "original_text": orig_text,
                "translated_text": trans_text,
                "timestamp": msg_ts,
                "timestamp_iso": iso_time,
                "relative_delta": _format_time_delta(msg_ts),
                "author": author_display
            }

        # Deduplicate and sort strictly in chronological order ascending
        formatted_prev = [
            _format_item(m) for m in prev_items if m.get("id") != communication_id
        ]
        formatted_prev.sort(key=lambda x: x.get("timestamp") or 0)

        formatted_next = [
            _format_item(m) for m in next_items if m.get("id") != communication_id
        ]
        formatted_next.sort(key=lambda x: x.get("timestamp") or 0)

        author_footprint = None
        if profile_author:
            try:
                hist_posts = self.get_author_history(
                    author_id=author_id,
                    author_name=target_author_name,
                    limit=author_history_limit,
                    exclude_comm_id=communication_id,
                    reference_timestamp=target_ts,
                    lookback_days=lookback_days
                )
                author_footprint = self.compute_author_behavioral_metrics(
                    hist_posts,
                    reference_timestamp=target_ts,
                    lookback_days=lookback_days
                )
            except Exception as e:
                retrieval_errors.append(f"Author history profiling warning: {str(e)}")

        target_iso_time = (
            datetime.fromtimestamp(target_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
            if target_ts else "Unknown"
        )

        target_orig = (target_attrs.get("content") or "").strip()
        target_trans = (target_attrs.get("content_translated") or "").strip()
        target_display = target_trans or target_orig

        service_info = (
            {
                "id": service_id,
                "name": service_metadata.get("name"),
                "domain": service_metadata.get("domain"),
                "url": service_metadata.get("url"),
                "description": service_metadata.get("description"),
            }
            if service_id
            else None
        )

        target_obj = {
            "id": communication_id,
            "type": comm_type,
            "subject": target_attrs.get("subject"),
            "text": target_display,
            "original_text": target_orig,
            "translated_text": target_trans,
            "timestamp": target_ts,
            "timestamp_iso": target_iso_time,
            "author": target_author_display,
            "author_profile": target_author_profile,
            "origin_url": target_attrs.get("origin_url")
        }

        signals = analyze_context_signals(
            target_obj=target_obj,
            prev_msgs=formatted_prev,
            next_msgs=formatted_next,
            thread_root=thread_root,
            author_footprint=author_footprint,
        )

        return {
            "target": target_obj,
            "service": service_info,
            "channel_or_thread": {
                "channel_id": channel_id,
                "thread_id": thread_id,
                "service_id": service_id,
                "service_name": service_metadata.get("name"),
                "service_domain": service_metadata.get("domain"),
                "service_url": service_metadata.get("url"),
                "name": channel_metadata.get("name") or service_metadata.get("name"),
                "channel_type": channel_metadata.get("channel_type"),
                "path": channel_metadata.get("path"),
                "description": channel_metadata.get("description") or service_metadata.get("description"),
                "url": (
                    channel_metadata.get("url")
                    or channel_metadata.get("invite_url")
                    or service_metadata.get("url")
                    or target_attrs.get("origin_url")
                ),
                "thread_root": thread_root
            },
            "author_footprint": author_footprint,
            "context_insights": signals["insights"],
            "handle_mentions": signals["handle_mentions"],
            "context": {
                "previous_messages": formatted_prev,
                "next_messages": formatted_next
            },
            "retrieval_errors": retrieval_errors
        }

    @staticmethod
    def compute_context_insights(
        target_obj: Dict[str, Any],
        prev_msgs: List[Dict[str, Any]],
        next_msgs: List[Dict[str, Any]],
        thread_root: Optional[Dict[str, Any]] = None,
        author_footprint: Optional[Dict[str, Any]] = None,
    ) -> List[str]:
        """
        Commentary-only view of the deterministic behavioral heuristics.
        The implementation lives in context_signals.py (no network calls).
        """
        return analyze_context_signals(
            target_obj=target_obj,
            prev_msgs=prev_msgs,
            next_msgs=next_msgs,
            thread_root=thread_root,
            author_footprint=author_footprint,
        )["insights"]
