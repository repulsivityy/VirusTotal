"""Deterministic OASIS STIX 2.1 UUIDv5 identifier utilities."""

from __future__ import annotations

import re
import uuid
from typing import Optional

# Official OASIS STIX 2.1 UUIDv5 namespace (Section 2.9)
OASIS_STIX_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")

STIX_ID_PATTERN = re.compile(
    r"^[a-z][a-z0-9-]{2,40}--[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)


def stix_uuid5(stix_type: str, canonical_key: str) -> str:
    """Return a deterministic STIX 2.1 identifier `<stix_type>--<uuid5>`."""
    normalized_type = stix_type.strip().lower()
    normalized_key = canonical_key.strip().lower()
    uid = uuid.uuid5(OASIS_STIX_NAMESPACE, f"{normalized_type}:{normalized_key}")
    return f"{normalized_type}--{uid}"


def slugify(value: str) -> str:
    """Normalize an entity/victim/topic string into a deterministic URL-safe slug."""
    cleaned = re.sub(r"[^a-z0-9]+", "-", value.strip().lower()).strip("-")
    return cleaned or "unknown"


def make_claim_key(
    claim_type: str,
    year_month: str,
    victim_org: Optional[str] = None,
    persona_slug: Optional[str] = None,
    topic_slug: Optional[str] = None,
) -> str:
    """Build the canonical deduplication key for a first-class Claim (`incident`)."""
    ym = year_month.strip()[:7]
    if victim_org:
        return f"{slugify(victim_org)}:{claim_type.strip().lower()}:{ym}"
    owner = slugify(persona_slug or "actor")
    topic = slugify(topic_slug or "general")
    return f"{owner}:{claim_type.strip().lower()}:{topic}:{ym}"


def is_valid_stix_id(value: str, expected_prefix: Optional[str] = None) -> bool:
    """Validate that a string conforms to `<stix-type>--<uuid>` syntax."""
    if not isinstance(value, str) or not STIX_ID_PATTERN.match(value):
        return False
    if expected_prefix and not value.startswith(f"{expected_prefix}--"):
        return False
    return True


# Stable system-level STIX IDs for exported bundles
DWPT_PRODUCER_IDENTITY_ID = stix_uuid5("identity", "dwpt:producer:dark-web-persona-tracker")
DWPT_CLAIM_EXTENSION_ID = stix_uuid5("extension-definition", "dwpt:extension:claim:v1")
