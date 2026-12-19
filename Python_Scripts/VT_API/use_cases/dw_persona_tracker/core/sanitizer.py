"""Pre-publish sanitization, IOC defanging, URL allowlisting, and PII/secret detection."""

from __future__ import annotations

import re
from typing import Iterable, List, Set, Tuple
from urllib.parse import urlparse

from core.models import ExternalReference, IdentifierType, InvestigationBundle

# Dark-web / underground forum hostnames that must NEVER be clickable links
BLOCKED_CLICKABLE_DOMAINS = (
    "darkforums.me",
    "darkforums.ru",
    "darkforums.as",
    "darkforums.su",
    "darkforums.st",
    "forum.exploit.in",
    "exploit.in",
    "breachforums.st",
    "breachforums.is",
    "breachforums.as",
    "xss.is",
    "crdclub.cc",
    "2crd.ru",
    "ramp4u.io",
)

# Regex patterns for hard-failing raw victim PII, credentials, and secrets
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
CREDENTIAL_PAIR_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}:[^\s,;]{4,}\b"
)
PHONE_RE = re.compile(
    r"(?<!\d)(?:\+\d{1,3}[\s.-]?)?(?:\(0?\d{1,4}\)[\s.-]?|\b04\d{2}[\s.-]?)\d{3}[\s.-]?\d{3,4}(?!\d)"
)
CSV_PII_ROW_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\s*,\s*[A-Z][a-z]+\s+[A-Z][a-z]+\s*,"
)
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
CREDIT_CARD_RE = re.compile(r"\b(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6011)[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b")
PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
GCP_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")
GITHUB_TOKEN_RE = re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b")
LABELED_APIKEY_RE = re.compile(r"(?i)(?:x-apikey|gti_api_key|vt_apikey|gemini_api_key)\s*[:=]\s*['\"]?[A-Za-z0-9_-]{24,}")
UNDEFANGED_ONION_RE = re.compile(r"\b[a-z2-7]{16,56}\.onion\b", re.IGNORECASE)
UNDEFANGED_DARKWEB_URL_RE = re.compile(
    r"https?://(?:[a-z0-9-]+\.)*(?:"
    + "|".join(re.escape(d) for d in BLOCKED_CLICKABLE_DOMAINS)
    + r")\b",
    re.IGNORECASE,
)


def strip_untrusted_delimiters(text: str) -> str:
    """Strip prompt-injection delimiter tokens from untrusted dark-web text."""
    return text.replace("<<<", "").replace(">>>", "")


def wrap_untrusted_content(text: str) -> str:
    """Wrap sanitized untrusted dark-web content in explicit structural delimiters."""
    return f"<<<UNTRUSTED_CONTENT>>>\n{strip_untrusted_delimiters(text)}\n<<<UNTRUSTED_CONTENT>>>"


def defang_text(value: str) -> str:
    """Defang raw URLs and domains (`https://` -> `hxxps://`, `.` -> `[.]`)."""
    out = re.sub(r"^https://", "hxxps://", value, flags=re.IGNORECASE)
    out = re.sub(r"^http://", "hxxp://", out, flags=re.IGNORECASE)
    out = out.replace(".", "[.]")
    return out


def validate_reference_url(url: str) -> List[str]:
    """Validate that a clickable outbound reference URL is safe for dashboard rendering."""
    errors: List[str] = []
    parsed = urlparse(url)
    if parsed.scheme != "https":
        errors.append(f"Reference URL must use https:// scheme: {url}")
        return errors
    host = (parsed.hostname or "").lower()
    if not host:
        errors.append(f"Reference URL missing hostname: {url}")
        return errors
    if host.endswith(".onion"):
        errors.append(f"Clickable .onion reference URL is forbidden: {url}")
    if any(host == blocked or host.endswith(f".{blocked}") for blocked in BLOCKED_CLICKABLE_DOMAINS):
        errors.append(f"Clickable dark-web forum URL is forbidden (use GTI dark-web permalink instead): {url}")
    return errors


def _iter_text_fields(bundle: InvestigationBundle) -> Iterable[Tuple[str, str]]:
    yield ("persona.summary", bundle.persona.summary)
    for eco in bundle.ecosystems:
        yield (f"ecosystem[{eco.slug}].summary", eco.summary)
    for ident in bundle.identifiers:
        if ident.notes:
            yield (f"identifier[{ident.id}].notes", ident.notes)
    for claim in bundle.claims:
        yield (f"claim[{claim.claim_slug}].title", claim.title)
        yield (f"claim[{claim.claim_slug}].summary", claim.summary)
        for col in claim.claimed_scope.data_fields_schema:
            yield (f"claim[{claim.claim_slug}].claimed_scope.data_fields_schema", col)
        for entry in claim.monetization.price_history:
            if entry.note:
                yield (f"claim[{claim.claim_slug}].price_history.note", entry.note)
    for edge in bundle.edges:
        yield (f"edge[{edge.id}].rationale", edge.rationale)
    for op in bundle.opinions:
        yield (f"opinion[{op.id}].explanation", op.explanation)
    for ev in bundle.events:
        yield (f"event[{ev.id}].title", ev.title)
        yield (f"event[{ev.id}].summary", ev.summary)


def _iter_references(bundle: InvestigationBundle) -> Iterable[Tuple[str, ExternalReference]]:
    for ref in bundle.persona.gti_references:
        yield ("persona.gti_references", ref)
    for ref in bundle.persona.open_web_references:
        yield ("persona.open_web_references", ref)
    for claim in bundle.claims:
        for ref in claim.external_corroboration.corroborating_refs:
            yield (f"claim[{claim.claim_slug}].corroborating_refs", ref)
    for edge in bundle.edges:
        for ref in edge.external_references:
            yield (f"edge[{edge.id}].external_references", ref)
    for op in bundle.opinions:
        for ref in op.external_references:
            yield (f"opinion[{op.id}].external_references", ref)
    for ev in bundle.events:
        for ref in ev.external_references:
            yield (f"event[{ev.id}].external_references", ref)


def check_bundle_safety(bundle: InvestigationBundle) -> List[str]:
    """Run all pre-publish sanitization, PII/secret, defanging, and URL allowlist checks."""
    violations: List[str] = []

    # Collect explicitly declared actor-owned email/Jabber identifiers so they aren't flagged as victim PII
    declared_actor_emails: Set[str] = {
        ident.value_normalized.lower()
        for ident in bundle.identifiers
        if ident.identifier_type in (IdentifierType.EMAIL, IdentifierType.JABBER_XMPP)
    }

    # 1. Scan all narrative text fields for victim PII, creds, secrets, and undefanged dark-web URLs
    for field_path, text in _iter_text_fields(bundle):
        if PRIVATE_KEY_RE.search(text):
            violations.append(f"{field_path}: contains private key block")
        if GCP_API_KEY_RE.search(text):
            violations.append(f"{field_path}: contains GCP API key pattern")
        if GITHUB_TOKEN_RE.search(text):
            violations.append(f"{field_path}: contains GitHub token pattern")
        if LABELED_APIKEY_RE.search(text):
            violations.append(f"{field_path}: contains labeled API key secret")
        if CREDENTIAL_PAIR_RE.search(text):
            violations.append(f"{field_path}: contains raw email:password credential pair")
        if CSV_PII_ROW_RE.search(text):
            violations.append(f"{field_path}: contains CSV victim PII row")
        if SSN_RE.search(text):
            violations.append(f"{field_path}: contains SSN pattern")
        if CREDIT_CARD_RE.search(text):
            violations.append(f"{field_path}: contains payment card number pattern")
        if PHONE_RE.search(text):
            violations.append(f"{field_path}: contains raw phone number (possible victim PII)")
        if UNDEFANGED_ONION_RE.search(text):
            violations.append(f"{field_path}: contains undefanged .onion domain (use [.]onion)")
        if UNDEFANGED_DARKWEB_URL_RE.search(text):
            violations.append(f"{field_path}: contains undefanged dark-web forum URL")

        found_emails = {m.lower() for m in EMAIL_RE.findall(text)}
        undeclared_emails = found_emails - declared_actor_emails
        if undeclared_emails:
            violations.append(
                f"{field_path}: contains undeclared email address(es) (potential victim PII; "
                f"if actor-owned, declare as Identifier first): {sorted(undeclared_emails)}"
            )

    # 2. Verify defanging on dark-web platforms & domain identifiers
    for plat in bundle.platforms:
        if plat.domain_defanged and "[.]" not in plat.domain_defanged and "." in plat.domain_defanged:
            violations.append(
                f"platform[{plat.slug}].domain_defanged must be defanged with [.]: {plat.domain_defanged}"
            )
    for ident in bundle.identifiers:
        if ident.identifier_type in (IdentifierType.DOMAIN_DEFANGED, IdentifierType.ONION_DOMAIN):
            if "[.]" not in ident.value_display:
                violations.append(
                    f"identifier[{ident.id}].value_display must be defanged with [.]: {ident.value_display}"
                )
    for claim in bundle.claims:
        if claim.claimed_victim and claim.claimed_victim.domain_defanged:
            d = claim.claimed_victim.domain_defanged
            if "[.]" not in d and "." in d:
                violations.append(
                    f"claim[{claim.claim_slug}].claimed_victim.domain_defanged must be defanged: {d}"
                )

    # 3. Validate all clickable external reference URLs
    for ref_path, ref in _iter_references(bundle):
        if ref.url:
            for err in validate_reference_url(ref.url):
                violations.append(f"{ref_path}: {err}")

    return violations
