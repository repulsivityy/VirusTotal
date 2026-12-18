#!/usr/bin/env python3
"""Standalone CLI to submit a threat report URL to Google SecOps OneMCP.

Zero third-party dependencies (Python 3.10+ standard library only).
Supports interactive prompts or CLI flags so the analyst can choose:
  - Option A (tdo):   Extract Threat Detection Opportunities (TDOs) only
  - Option B (rules): Extract TDOs + generate draft YARA-L 2.0 rules
"""

import argparse
import base64
from collections.abc import Callable, Mapping, Sequence
import dataclasses
import enum
from html import parser as html_parser
from http import client as http_client
import ipaddress
import json
import logging
import os
import re
import socket
import subprocess
import sys
import time
from typing import Any
from urllib import error as urllib_error
from urllib import parse as urllib_parse
from urllib import request as urllib_request

DEFAULT_REGION = "us"
DEFAULT_MAX_THREAT_CHARS = 30000
DEFAULT_MAX_FETCH_BYTES = 5 * 1024 * 1024
DEFAULT_FETCH_TIMEOUT_S = 30.0
DEFAULT_MCP_TIMEOUT_S = 300.0
MIN_EXTRACTED_CHARS = 50

_REQUIRED_OAUTH_SCOPES = (
    "https://www.googleapis.com/auth/cloud-platform,"
    "https://www.googleapis.com/auth/chronicle"
)

_METADATA_TOKEN_URL = (
    "http://metadata.google.internal/computeMetadata/v1/instance/"
    f"service-accounts/default/token?scopes={_REQUIRED_OAUTH_SCOPES}"
)

_SKIP_HTML_TAGS = frozenset({
    "aside",
    "footer",
    "form",
    "header",
    "iframe",
    "nav",
    "noscript",
    "script",
    "style",
    "svg",
})

_BLOCK_HTML_TAGS = frozenset({
    "article",
    "blockquote",
    "br",
    "code",
    "div",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "li",
    "p",
    "pre",
    "section",
    "td",
    "th",
    "tr",
})

_BOILERPLATE_LINES = frozenset({
    "click here",
    "continue reading",
    "home",
    "menu",
    "navigation",
    "read more",
    "search",
    "share",
    "skip to content",
    "subscribe",
})

_PROMPT_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"ignore\s+(?:(?:all|previous|prior)\s+)*instructions",
        re.IGNORECASE,
    ),
    re.compile(
        r"disregard\s+(?:(?:all|previous|prior)\s+)*instructions",
        re.IGNORECASE,
    ),
    re.compile(
        r"forget\s+(?:(?:all|previous|prior)\s+)*instructions",
        re.IGNORECASE,
    ),
    re.compile(r"you\s+are\s+now\s+", re.IGNORECASE),
    re.compile(r"system\s+prompt", re.IGNORECASE),
)

_BLOCKED_HOSTNAMES = frozenset({
    "localhost",
    "localhost.localdomain",
    "metadata",
    "metadata.google.internal",
})


class WorkflowMode(enum.Enum):
  """Analyst-selected execution mode."""

  TDO = "tdo"
  RULES = "rules"


class SecOpsUrlAgentError(Exception):
  """Base exception for SecOps URL agent failures."""


class UrlFetchError(SecOpsUrlAgentError):
  """Raised when fetching or validating a target URL fails."""


class PromptInjectionError(SecOpsUrlAgentError):
  """Raised when extracted text matches prompt injection heuristics."""


class SecOpsAuthError(SecOpsUrlAgentError):
  """Raised when GCP OAuth2 credentials cannot be obtained."""


class SecOpsMcpError(SecOpsUrlAgentError):
  """Raised when calling the SecOps OneMCP endpoint fails."""


@dataclasses.dataclass(frozen=True)
class TenantConfig:
  """Resolved Google SecOps tenant and OneMCP endpoint configuration."""

  project_id: str
  customer_id: str
  region: str = DEFAULT_REGION
  mcp_endpoint: str = ""
  impersonate_service_account: str = ""

  @property
  def resolved_mcp_endpoint(self) -> str:
    if self.mcp_endpoint:
      return self.mcp_endpoint
    return f"https://{self.region}-chronicle.googleapis.com/mcp"


@dataclasses.dataclass(frozen=True)
class ExtractedArticle:
  """Sanitized threat intelligence article extracted from a URL."""

  url: str
  title: str
  content: str
  char_count: int
  truncated: bool

  @property
  def formatted_threat_text(self) -> str:
    return f"Title: {self.title}\nSource URL: {self.url}\n\n{self.content}"


@dataclasses.dataclass(frozen=True)
class GeneratedRuleResult:
  """Draft YARA-L 2.0 detection rule returned by generate_rules."""

  rule_text: str
  feedback_id: str = ""

  def to_dict(self) -> dict[str, str]:
    return {"rule_text": self.rule_text, "feedback_id": self.feedback_id}


@dataclasses.dataclass(frozen=True)
class TdoWorkflowItem:
  """Single Threat Detection Opportunity and its rule generation outcome."""

  tdo: dict[str, Any]
  rule_status: str
  generated_rules: tuple[GeneratedRuleResult, ...] = ()
  rule_error: str = ""

  @property
  def tdo_id(self) -> str:
    return str(self.tdo.get("id", "unknown"))

  @property
  def summary(self) -> str:
    return str(self.tdo.get("summary", ""))

  def to_dict(self) -> dict[str, Any]:
    return {
        "tdo": self.tdo,
        "rule_status": self.rule_status,
        "generated_rules": [rule.to_dict() for rule in self.generated_rules],
        "rule_error": self.rule_error,
    }


@dataclasses.dataclass(frozen=True)
class UrlWorkflowResult:
  """Complete output from running a URL through the SecOps Detection Agent."""

  url: str
  title: str
  mode: WorkflowMode
  mcp_endpoint: str
  extracted_char_count: int
  truncated: bool
  items: tuple[TdoWorkflowItem, ...]
  elapsed_seconds: float

  def to_dict(self) -> dict[str, Any]:
    return {
        "url": self.url,
        "title": self.title,
        "mode": self.mode.value,
        "mcp_endpoint": self.mcp_endpoint,
        "extracted_char_count": self.extracted_char_count,
        "truncated": self.truncated,
        "tdo_count": len(self.items),
        "elapsed_seconds": round(self.elapsed_seconds, 2),
        "items": [item.to_dict() for item in self.items],
    }


class _HtmlArticleParser(html_parser.HTMLParser):
  """HTML parser that strips chrome/scripts and extracts article text."""

  def __init__(self) -> None:
    super().__init__()
    self.skip_depth = 0
    self.in_title = False
    self.title_parts: list[str] = []
    self.chunks: list[str] = []

  def handle_starttag(
      self, tag: str, attrs: list[tuple[str, str | None]]
  ) -> None:
    del attrs
    lowered = tag.lower()
    if lowered in _SKIP_HTML_TAGS:
      self.skip_depth += 1
    elif lowered == "title":
      self.in_title = True

  def handle_endtag(self, tag: str) -> None:
    lowered = tag.lower()
    if lowered in _SKIP_HTML_TAGS and self.skip_depth > 0:
      self.skip_depth -= 1
    elif lowered == "title":
      self.in_title = False
    elif lowered in _BLOCK_HTML_TAGS and self.skip_depth == 0:
      self.chunks.append("\n")

  def handle_data(self, data: str) -> None:
    if self.in_title:
      self.title_parts.append(data)
    elif self.skip_depth == 0:
      self.chunks.append(data)


def validate_target_url(
    url: str,
    allow_insecure_http: bool = False,
    resolver: Callable[..., Sequence[Any]] = socket.getaddrinfo,
) -> None:
  """Validates URL scheme and ensures hostname resolves only to public IPs."""
  parsed = urllib_parse.urlsplit(url.strip())
  allowed_schemes = {"https", "http"} if allow_insecure_http else {"https"}
  if parsed.scheme.lower() not in allowed_schemes:
    raise UrlFetchError(
        f"Unsupported URL scheme {parsed.scheme!r}; only HTTPS URLs are"
        " allowed."
    )

  hostname = (parsed.hostname or "").strip().lower().rstrip(".")
  if not hostname:
    raise UrlFetchError(f"URL is missing a valid hostname: {url!r}")

  if (
      hostname in _BLOCKED_HOSTNAMES
      or hostname.endswith(".internal")
      or hostname.endswith(".local")
  ):
    raise UrlFetchError(f"Blocked access to internal hostname: {hostname!r}")

  port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
  try:
    addr_info = resolver(hostname, port, type=socket.SOCK_STREAM)
  except OSError as err:
    raise UrlFetchError(
        f"DNS resolution failed for host {hostname!r}: {err}"
    ) from err

  if not addr_info:
    raise UrlFetchError(f"No IP addresses resolved for host {hostname!r}")

  for entry in addr_info:
    raw_ip = str(entry[4][0]).split("%", maxsplit=1)[0]
    ip_obj = ipaddress.ip_address(raw_ip)
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
      raise UrlFetchError(
          f"Blocked SSRF target: host {hostname!r} resolves to non-public IP"
          f" {ip_obj}"
      )


class _SafeRedirectHandler(urllib_request.HTTPRedirectHandler):
  """Redirect handler that re-validates every redirect destination for SSRF."""

  def __init__(self, allow_insecure_http: bool = False) -> None:
    super().__init__()
    self._allow_insecure_http = allow_insecure_http

  def redirect_request(
      self,
      req: urllib_request.Request,
      fp: Any,
      code: int,
      msg: str,
      headers: http_client.HTTPMessage,
      newurl: str,
  ) -> urllib_request.Request | None:
    validate_target_url(
        newurl, allow_insecure_http=self._allow_insecure_http
    )
    return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_raw_html(
    url: str,
    timeout_s: float = DEFAULT_FETCH_TIMEOUT_S,
    max_bytes: int = DEFAULT_MAX_FETCH_BYTES,
    allow_insecure_http: bool = False,
) -> str:
  """Fetches HTML or plain text from a URL with SSRF and size protections."""
  cleaned_url = url.strip()
  validate_target_url(cleaned_url, allow_insecure_http=allow_insecure_http)

  opener = urllib_request.build_opener(
      _SafeRedirectHandler(allow_insecure_http=allow_insecure_http)
  )
  req = urllib_request.Request(
      cleaned_url,
      headers={
          "User-Agent": (
              "Mozilla/5.0 (compatible; SecOpsDetectionAgentCLI/1.0)"
          ),
          "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.1",
      },
      method="GET",
  )

  try:
    with opener.open(req, timeout=timeout_s) as response:
      chunks: list[bytes] = []
      total_read = 0
      while True:
        chunk = response.read(65536)
        if not chunk:
          break
        total_read += len(chunk)
        if total_read > max_bytes:
          chunks.append(chunk[: max_bytes - (total_read - len(chunk))])
          break
        chunks.append(chunk)
      charset = response.headers.get_content_charset() or "utf-8"
      return b"".join(chunks).decode(charset, errors="replace")
  except UrlFetchError:
    raise
  except (urllib_error.URLError, http_client.HTTPException, OSError) as err:
    raise UrlFetchError(
        f"Failed to fetch threat report from {cleaned_url!r}: {err}"
    ) from err


def extract_clean_text(
    raw_html: str,
    url: str,
    max_chars: int = DEFAULT_MAX_THREAT_CHARS,
    ignore_prompt_injection: bool = False,
) -> ExtractedArticle:
  """Extracts clean article text from HTML and screens for prompt injection."""
  parser = _HtmlArticleParser()
  parser.feed(raw_html)
  parser.close()

  raw_title = " ".join("".join(parser.title_parts).split()).strip()
  title = raw_title or url

  cleaned_lines: list[str] = []
  for line in "".join(parser.chunks).splitlines():
    normalized_line = " ".join(line.split()).strip()
    if not normalized_line:
      if cleaned_lines and cleaned_lines[-1] != "":
        cleaned_lines.append("")
      continue
    if normalized_line.lower() in _BOILERPLATE_LINES:
      continue
    cleaned_lines.append(normalized_line)

  cleaned_text = re.sub(r"\n{3,}", "\n\n", "\n".join(cleaned_lines).strip())
  if len(cleaned_text) < MIN_EXTRACTED_CHARS:
    raise UrlFetchError(
        f"Extracted only {len(cleaned_text)} characters from {url!r}. The page"
        " may require JavaScript rendering or block automated fetches."
    )

  for pattern in _PROMPT_INJECTION_PATTERNS:
    match = pattern.search(cleaned_text)
    if match:
      message = (
          f"Potential prompt injection pattern {match.group(0)!r} detected in"
          f" content from {url!r}."
      )
      if ignore_prompt_injection:
        logging.warning("%s Proceeding due to override flag.", message)
      else:
        raise PromptInjectionError(message)

  truncated = False
  if len(cleaned_text) > max_chars:
    truncated = True
    cutoff = cleaned_text.rfind("\n", 0, max_chars)
    if cutoff < max_chars // 2:
      cutoff = max_chars
    cleaned_text = cleaned_text[:cutoff].rstrip()

  return ExtractedArticle(
      url=url,
      title=title,
      content=cleaned_text,
      char_count=len(cleaned_text),
      truncated=truncated,
  )


def impersonate_access_token(
    source_token: str,
    service_account: str,
    quota_project_id: str = "",
    timeout_s: float = 15.0,
) -> str:
  """Mints a Chronicle-scoped OAuth2 token via IAM service account impersonation."""
  sa = service_account.strip()
  encoded_sa = urllib_parse.quote(sa, safe="")
  api_url = (
      "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/"
      f"{encoded_sa}:generateAccessToken"
  )
  body = json.dumps({
      "scope": _REQUIRED_OAUTH_SCOPES.split(","),
  }).encode("utf-8")
  headers = {
      "Authorization": f"Bearer {source_token}",
      "Content-Type": "application/json",
      "Accept": "application/json",
  }
  if quota_project_id.strip():
    headers["X-Goog-User-Project"] = quota_project_id.strip()

  req = urllib_request.Request(
      api_url, data=body, headers=headers, method="POST"
  )
  try:
    with urllib_request.urlopen(req, timeout=timeout_s) as resp:
      payload = json.loads(resp.read().decode("utf-8"))
  except urllib_error.HTTPError as err:
    err_body = err.read().decode("utf-8", errors="replace")
    hint = ""
    if err.code == 403:
      hint = (
          f" Grant your user 'roles/iam.serviceAccountTokenCreator' on {sa!r}."
      )
    raise SecOpsAuthError(
        f"Failed to impersonate service account {sa!r} (HTTP {err.code}):"
        f" {err_body[:400]}.{hint}"
    ) from err
  except (
      urllib_error.URLError,
      http_client.HTTPException,
      OSError,
      ValueError,
  ) as err:
    raise SecOpsAuthError(
        f"Failed to impersonate service account {sa!r}: {err}"
    ) from err

  impersonated_token = str(payload.get("accessToken", "")).strip()
  if not impersonated_token:
    raise SecOpsAuthError(
        f"IAM impersonation for {sa!r} returned an empty accessToken."
    )
  return impersonated_token


def _has_local_adc_file() -> bool:
  """Returns True if local ADC credentials are configured on disk."""
  if os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "").strip():
    return True
  adc_path = os.path.join(
      os.path.expanduser("~"),
      ".config",
      "gcloud",
      "application_default_credentials.json",
  )
  return os.path.isfile(adc_path)


def _run_gcloud_token(gcloud_args: Sequence[str]) -> str:
  """Runs a gcloud print-access-token command and returns stdout or empty."""
  try:
    completed = subprocess.run(
        gcloud_args,
        capture_output=True,
        text=True,
        timeout=10.0,
        check=False,
    )
  except OSError:
    return ""
  if completed.returncode == 0:
    return completed.stdout.strip()
  return ""


def get_access_token(
    explicit_token: str = "",
    impersonate_service_account: str = "",
    quota_project_id: str = "",
) -> str:
  """Obtains a Google Cloud OAuth2 access token from env, ADC, or metadata."""
  if explicit_token.strip():
    return explicit_token.strip()

  env_token = os.environ.get("SECOPS_ACCESS_TOKEN", "").strip()
  if env_token:
    return env_token

  target_sa = (
      impersonate_service_account.strip()
      or os.environ.get("SECOPS_IMPERSONATE_SA", "").strip()
  )

  base_token = ""
  if _has_local_adc_file():
    base_token = _run_gcloud_token(
        ["gcloud", "auth", "application-default", "print-access-token"]
    )

  if not base_token:
    metadata_req = urllib_request.Request(
        _METADATA_TOKEN_URL,
        headers={"Metadata-Flavor": "Google"},
        method="GET",
    )
    try:
      with urllib_request.urlopen(metadata_req, timeout=1.0) as resp:
        token_payload = json.loads(resp.read().decode("utf-8"))
        metadata_token = str(token_payload.get("access_token", "")).strip()
        if metadata_token:
          base_token = metadata_token
    except (urllib_error.URLError, TimeoutError, OSError, ValueError):
      pass

  if not base_token:
    for gcloud_args in (
        ["gcloud", "auth", "application-default", "print-access-token"],
        ["gcloud", "auth", "print-access-token"],
    ):
      base_token = _run_gcloud_token(gcloud_args)
      if base_token:
        break

  if not base_token:
    raise SecOpsAuthError(
        "Unable to obtain a GCP OAuth2 access token. Run 'gcloud auth"
        " application-default login', or set SECOPS_ACCESS_TOKEN."
    )

  if target_sa:
    return impersonate_access_token(
        source_token=base_token,
        service_account=target_sa,
        quota_project_id=quota_project_id,
    )
  return base_token


def load_tenant_profile_from_secret_manager(
    secret_name: str,
    access_token: str,
    quota_project_id: str = "",
    timeout_s: float = 15.0,
) -> dict[str, str]:
  """Fetches a JSON tenant profile from Google Cloud Secret Manager via REST."""
  normalized_name = secret_name.strip().lstrip("/")
  if "/versions/" not in normalized_name:
    normalized_name = f"{normalized_name}/versions/latest"

  api_url = (
      f"https://secretmanager.googleapis.com/v1/{normalized_name}:access"
  )
  headers = {
      "Authorization": f"Bearer {access_token}",
      "Accept": "application/json",
  }
  if quota_project_id:
    headers["X-Goog-User-Project"] = quota_project_id

  req = urllib_request.Request(api_url, headers=headers, method="GET")
  try:
    with urllib_request.urlopen(req, timeout=timeout_s) as resp:
      secret_response = json.loads(resp.read().decode("utf-8"))
  except (urllib_error.URLError, http_client.HTTPException, OSError) as err:
    raise SecOpsAuthError(
        f"Failed to access Secret Manager secret {normalized_name!r}: {err}"
    ) from err

  encoded_data = secret_response.get("payload", {}).get("data", "")
  if not encoded_data:
    raise SecOpsAuthError(
        f"Secret Manager secret {normalized_name!r} returned an empty payload."
    )

  decoded_text = base64.b64decode(encoded_data).decode("utf-8")
  profile = json.loads(decoded_text)
  return {
      "project_id": str(
          profile.get("project_id") or profile.get("projectId") or ""
      ).strip(),
      "customer_id": str(
          profile.get("customer_id") or profile.get("customerId") or ""
      ).strip(),
      "region": str(profile.get("region") or "").strip(),
      "mcp_endpoint": str(
          profile.get("mcp_endpoint") or profile.get("mcpEndpoint") or ""
      ).strip(),
      "impersonate_service_account": str(
          profile.get("impersonate_service_account")
          or profile.get("impersonateServiceAccount")
          or ""
      ).strip(),
  }


def resolve_tenant_config(
    project_id: str = "",
    customer_id: str = "",
    region: str = "",
    mcp_endpoint: str = "",
    secret_name: str = "",
    access_token: str = "",
    impersonate_service_account: str = "",
) -> TenantConfig:
  """Resolves tenant settings from args, env vars, or Secret Manager."""
  secret_profile: dict[str, str] = {}
  resolved_secret = (
      secret_name.strip() or os.environ.get("SECOPS_SECRET_NAME", "").strip()
  )
  if resolved_secret:
    token = get_access_token(access_token)
    quota_project = (
        project_id.strip() or os.environ.get("SECOPS_PROJECT_ID", "").strip()
    )
    secret_profile = load_tenant_profile_from_secret_manager(
        resolved_secret, token, quota_project_id=quota_project
    )

  resolved_project = (
      project_id.strip()
      or os.environ.get("SECOPS_PROJECT_ID", "").strip()
      or secret_profile.get("project_id", "")
  )
  resolved_customer = (
      customer_id.strip()
      or os.environ.get("SECOPS_CUSTOMER_ID", "").strip()
      or secret_profile.get("customer_id", "")
  )
  resolved_region = (
      region.strip()
      or os.environ.get("SECOPS_REGION", "").strip()
      or secret_profile.get("region", "")
      or DEFAULT_REGION
  )
  resolved_endpoint = (
      mcp_endpoint.strip()
      or os.environ.get("SECOPS_MCP_ENDPOINT", "").strip()
      or secret_profile.get("mcp_endpoint", "")
  )
  resolved_sa = (
      impersonate_service_account.strip()
      or os.environ.get("SECOPS_IMPERSONATE_SA", "").strip()
      or secret_profile.get("impersonate_service_account", "")
  )

  if not resolved_project:
    raise ValueError(
        "Missing GCP project_id. Pass --project-id, set SECOPS_PROJECT_ID, or"
        " pass --secret-name."
    )
  if not resolved_customer:
    raise ValueError(
        "Missing Chronicle customer_id. Pass --customer-id, set"
        " SECOPS_CUSTOMER_ID, or pass --secret-name."
    )

  return TenantConfig(
      project_id=resolved_project,
      customer_id=resolved_customer,
      region=resolved_region,
      mcp_endpoint=resolved_endpoint,
      impersonate_service_account=resolved_sa,
  )


def parse_mcp_http_response(raw_body: str) -> dict[str, Any]:
  """Parses a OneMCP HTTP response in JSON or Server-Sent Events (SSE) format."""
  stripped = raw_body.strip()
  rpc_payload: dict[str, Any] | None = None

  try:
    parsed = json.loads(stripped)
    if isinstance(parsed, dict):
      rpc_payload = parsed
  except json.JSONDecodeError:
    sse_events: list[dict[str, Any]] = []
    for line in stripped.splitlines():
      line_stripped = line.strip()
      if line_stripped.startswith("data:"):
        data_str = line_stripped[len("data:") :].strip()
        if not data_str or data_str == "[DONE]":
          continue
        try:
          event_obj = json.loads(data_str)
          if isinstance(event_obj, dict):
            sse_events.append(event_obj)
        except json.JSONDecodeError:
          continue
    if sse_events:
      rpc_payload = sse_events[-1]

  if rpc_payload is None:
    raise SecOpsMcpError(
        f"Unable to parse OneMCP response payload: {stripped[:300]!r}"
    )

  if "error" in rpc_payload and rpc_payload["error"] is not None:
    error_obj = rpc_payload["error"]
    if isinstance(error_obj, dict):
      message = error_obj.get("message") or json.dumps(error_obj)
      code = error_obj.get("code", "unknown")
      raise SecOpsMcpError(f"OneMCP JSON-RPC error ({code}): {message}")
    raise SecOpsMcpError(f"OneMCP JSON-RPC error: {error_obj}")

  result = rpc_payload.get("result")
  if not isinstance(result, dict):
    return rpc_payload

  text_parts: list[str] = []
  content_items = result.get("content")
  if isinstance(content_items, list):
    for item in content_items:
      if isinstance(item, dict) and isinstance(item.get("text"), str):
        text_parts.append(item["text"])
  joined_text = "\n".join(text_parts).strip()

  if result.get("isError"):
    hint = ""
    if "mcp.googleapis.com/tools.call" in joined_text:
      hint = (
          " Ensure your principal has IAM role 'roles/mcp.toolUser' on the"
          " project."
      )
    raise SecOpsMcpError(
        f"OneMCP tool returned error: {joined_text or result}.{hint}"
    )

  structured = result.get("structuredContent")
  if isinstance(structured, dict):
    return structured

  if joined_text:
    unpacked = json.loads(joined_text)
    return unpacked if isinstance(unpacked, dict) else {"items": unpacked}

  return {}


class SecOpsMcpClient:
  """Minimal HTTP JSON-RPC 2.0 client for Google SecOps OneMCP tools."""

  def __init__(
      self,
      config: TenantConfig,
      access_token: str = "",
      timeout_s: float = DEFAULT_MCP_TIMEOUT_S,
  ) -> None:
    self._config = config
    self._explicit_token = access_token
    self._timeout_s = timeout_s
    self._request_seq = 0

  @property
  def config(self) -> TenantConfig:
    return self._config

  def call_tool(
      self, tool_name: str, arguments: Mapping[str, Any]
  ) -> dict[str, Any]:
    self._request_seq += 1
    token = get_access_token(
        self._explicit_token,
        impersonate_service_account=self._config.impersonate_service_account,
        quota_project_id=self._config.project_id,
    )
    endpoint = self._config.resolved_mcp_endpoint

    rpc_body = {
        "jsonrpc": "2.0",
        "id": f"secops-url-cli-{self._request_seq}-{int(time.time())}",
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": dict(arguments)},
    }
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "Authorization": f"Bearer {token}",
        "X-Goog-User-Project": self._config.project_id,
    }
    req = urllib_request.Request(
        endpoint,
        data=json.dumps(rpc_body).encode("utf-8"),
        headers=headers,
        method="POST",
    )

    try:
      with urllib_request.urlopen(req, timeout=self._timeout_s) as response:
        raw_response = response.read().decode("utf-8", errors="replace")
    except urllib_error.HTTPError as err:
      error_body = err.read().decode("utf-8", errors="replace")
      permission_hint = ""
      if err.code == 403:
        if "insufficient authentication scopes" in error_body.lower():
          permission_hint = (
              " Your OAuth2 token is missing the"
              " 'https://www.googleapis.com/auth/chronicle' scope required by"
              " Chronicle OneMCP. Pass --impersonate-service-account (or set"
              " SECOPS_IMPERSONATE_SA) to mint a Chronicle-scoped token via IAM"
              " impersonation."
          )
        else:
          permission_hint = (
              " Verify that Chronicle MCP is enabled ('gcloud beta services mcp"
              " enable chronicle.googleapis.com') and your principal has"
              " 'roles/mcp.toolUser' plus Chronicle ADE permissions."
          )
      raise SecOpsMcpError(
          f"OneMCP HTTP {err.code} calling {tool_name!r} at {endpoint!r}:"
          f" {error_body[:500]}.{permission_hint}"
      ) from err
    except (urllib_error.URLError, http_client.HTTPException, OSError) as err:
      raise SecOpsMcpError(
          f"Network failure calling {tool_name!r} at {endpoint!r}: {err}"
      ) from err

    return parse_mcp_http_response(raw_response)

  def generate_tdos(self, threat_text: str) -> list[dict[str, Any]]:
    response = self.call_tool(
        "generate_threat_detection_opportunity",
        {
            "projectId": self._config.project_id,
            "customerId": self._config.customer_id,
            "region": self._config.region,
            "threat": threat_text,
        },
    )
    raw_tdos = (
        response.get("threatDetectionOpportunities")
        or response.get("threat_detection_opportunities")
        or []
    )
    return [dict(item) for item in raw_tdos if isinstance(item, dict)]

  def generate_rules(
      self, threat_detection_opportunity: Mapping[str, Any]
  ) -> list[GeneratedRuleResult]:
    response = self.call_tool(
        "generate_rules",
        {
            "projectId": self._config.project_id,
            "customerId": self._config.customer_id,
            "region": self._config.region,
            "threatDetectionOpportunity": dict(threat_detection_opportunity),
        },
    )
    raw_rules = (
        response.get("generatedRules") or response.get("generated_rules") or []
    )
    parsed_rules: list[GeneratedRuleResult] = []
    for item in raw_rules:
      if not isinstance(item, dict):
        continue
      rule_text = str(
          item.get("ruleText") or item.get("rule_text") or ""
      ).strip()
      feedback_id = str(
          item.get("feedbackId") or item.get("feedback_id") or ""
      ).strip()
      if rule_text:
        parsed_rules.append(
            GeneratedRuleResult(rule_text=rule_text, feedback_id=feedback_id)
        )
    return parsed_rules


def run_url_workflow(
    url: str,
    mode: WorkflowMode,
    mcp_client: SecOpsMcpClient,
    max_threat_chars: int = DEFAULT_MAX_THREAT_CHARS,
    allow_insecure_http: bool = False,
    ignore_prompt_injection: bool = False,
) -> UrlWorkflowResult:
  """Executes URL fetch -> TDO extraction -> optional draft YARA-L generation."""
  start_time = time.monotonic()

  print(f"[1/3] Fetching and sanitizing URL: {url}", file=sys.stderr)
  raw_html = fetch_raw_html(url, allow_insecure_http=allow_insecure_http)
  article = extract_clean_text(
      raw_html,
      url=url,
      max_chars=max_threat_chars,
      ignore_prompt_injection=ignore_prompt_injection,
  )

  print(
      f"[2/3] Extracted {article.char_count} chars ({article.title}). Calling"
      " generate_threat_detection_opportunity...",
      file=sys.stderr,
  )
  tdos = mcp_client.generate_tdos(article.formatted_threat_text)

  items: list[TdoWorkflowItem] = []
  for idx, tdo in enumerate(tdos, start=1):
    tdo_id = str(tdo.get("id", f"t{idx:02d}"))
    if mode == WorkflowMode.TDO:
      items.append(TdoWorkflowItem(tdo=tdo, rule_status="NOT_REQUESTED"))
      continue

    print(
        f"[3/3] ({idx}/{len(tdos)}) Calling generate_rules for TDO {tdo_id}...",
        file=sys.stderr,
    )
    try:
      rules = mcp_client.generate_rules(tdo)
      items.append(
          TdoWorkflowItem(
              tdo=tdo,
              rule_status="GENERATED" if rules else "EMPTY",
              generated_rules=tuple(rules),
          )
      )
    except SecOpsMcpError as err:
      items.append(
          TdoWorkflowItem(
              tdo=tdo,
              rule_status="SKIPPED",
              rule_error=str(err),
          )
      )

  return UrlWorkflowResult(
      url=article.url,
      title=article.title,
      mode=mode,
      mcp_endpoint=mcp_client.config.resolved_mcp_endpoint,
      extracted_char_count=article.char_count,
      truncated=article.truncated,
      items=tuple(items),
      elapsed_seconds=time.monotonic() - start_time,
  )


def format_workflow_report(result: UrlWorkflowResult) -> str:
  """Formats the result into a readable terminal summary."""
  mode_label = (
      "Option A (TDO Extraction Only)"
      if result.mode == WorkflowMode.TDO
      else "Option B (TDO Extraction + Draft YARA-L Rules)"
  )
  lines = [
      "=" * 76,
      "Google SecOps Detection Engineering Agent — URL Run Summary",
      "=" * 76,
      f"Source URL      : {result.url}",
      f"Article Title   : {result.title}",
      f"Workflow Mode   : {mode_label}",
      f"OneMCP Endpoint : {result.mcp_endpoint}",
      f"Extracted Text  : {result.extracted_char_count} chars"
      + (" (truncated)" if result.truncated else ""),
      f"TDOs Extracted  : {len(result.items)}",
      f"Elapsed Time    : {result.elapsed_seconds:.1f}s",
      "=" * 76,
  ]

  for idx, item in enumerate(result.items, start=1):
    tdo = item.tdo
    mitre = tdo.get("mitreInfo") or tdo.get("mitre_info") or {}
    tactics = ", ".join(mitre.get("tactics") or []) or "N/A"
    techniques = ", ".join(mitre.get("techniques") or []) or "N/A"
    platform = mitre.get("platform") or "N/A"
    log_types = (
        ", ".join(tdo.get("logTypes") or tdo.get("log_types") or []) or "None"
    )
    lines.extend([
        f"\n[{idx}] TDO {item.tdo_id}: {item.summary}",
        f"    Platform   : {platform}",
        f"    Tactics    : {tactics}",
        f"    Techniques : {techniques}",
        f"    Log Types  : {log_types}",
    ])
    if mitre.get("procedure"):
      lines.append(f"    Procedure  : {mitre['procedure']}")
    if result.mode == WorkflowMode.RULES:
      lines.append(f"    Rule Status: {item.rule_status}")
      if item.rule_error:
        lines.append(f"    Rule Note  : {item.rule_error}")
      for rule_idx, rule in enumerate(item.generated_rules, start=1):
        lines.append(
            f"\n    --- Draft YARA-L Rule {rule_idx} (feedback_id:"
            f" {rule.feedback_id or 'n/a'}) ---"
        )
        for rule_line in rule.rule_text.splitlines():
          lines.append(f"    {rule_line}")

  lines.append("\n" + "=" * 76)
  return "\n".join(lines)


def main() -> None:
  parser = argparse.ArgumentParser(
      description=(
          "Submit a threat intelligence report URL to the Google SecOps"
          " Detection Engineering Agent via OneMCP."
      )
  )
  parser.add_argument(
      "--url", default="", help="Threat report URL (prompts if omitted)."
  )
  parser.add_argument(
      "--mode",
      choices=["tdo", "rules"],
      default="",
      help=(
          "Option A ('tdo': TDOs only) or Option B ('rules': TDOs + YARA-L"
          " rules). Prompts if omitted."
      ),
  )
  parser.add_argument(
      "--project-id",
      default="",
      help="GCP project ID (or set SECOPS_PROJECT_ID / --secret-name).",
  )
  parser.add_argument(
      "--customer-id",
      default="",
      help="Chronicle customer UUID (or set SECOPS_CUSTOMER_ID).",
  )
  parser.add_argument(
      "--region",
      default="",
      help="Chronicle region, e.g. 'us' or 'eu' (default: 'us').",
  )
  parser.add_argument(
      "--secret-name",
      default="",
      help=(
          "Optional GCP Secret Manager resource"
          " ('projects/<p>/secrets/<s>/versions/latest') with JSON tenant"
          " config."
      ),
  )
  parser.add_argument(
      "--mcp-endpoint",
      default="",
      help="Optional override for OneMCP URL.",
  )
  parser.add_argument(
      "--impersonate-service-account",
      default="",
      help=(
          "Optional service account email to impersonate via IAM Credentials"
          " API for Chronicle-scoped tokens (or set SECOPS_IMPERSONATE_SA)."
      ),
  )
  parser.add_argument(
      "--output-json",
      default="",
      help="Optional path to save full structured JSON output.",
  )
  parser.add_argument(
      "--json-only",
      action="store_true",
      help="Print raw JSON to stdout instead of human-readable report.",
  )
  parser.add_argument(
      "--ignore-prompt-injection",
      action="store_true",
      help="Warn instead of aborting if prompt injection heuristics trigger.",
  )
  args = parser.parse_args()

  target_url = args.url.strip()
  if not target_url:
    if not sys.stdin.isatty():
      parser.error("--url is required in non-interactive mode.")
    target_url = input("Enter threat intelligence report URL: ").strip()
    if not target_url:
      parser.error("A non-empty URL is required.")

  raw_mode = args.mode.strip().lower()
  if not raw_mode:
    if not sys.stdin.isatty():
      parser.error("--mode ('tdo' or 'rules') is required non-interactively.")
    print(
        "\nSelect Detection Engineering Agent workflow mode:\n"
        "  [A] Extract Threat Detection Opportunities (TDOs) only (~20-45s)\n"
        "  [B] Extract TDOs + Generate Draft YARA-L 2.0 Rules (~45-90s)"
    )
    choice = input("Choice [A/B]: ").strip().lower()
    if choice in ("a", "tdo"):
      raw_mode = "tdo"
    elif choice in ("b", "rules"):
      raw_mode = "rules"
    else:
      parser.error(f"Invalid selection {choice!r}. Enter 'A' or 'B'.")

  try:
    config = resolve_tenant_config(
        project_id=args.project_id,
        customer_id=args.customer_id,
        region=args.region,
        mcp_endpoint=args.mcp_endpoint,
        secret_name=args.secret_name,
        impersonate_service_account=args.impersonate_service_account,
    )
    client = SecOpsMcpClient(config=config)
    result = run_url_workflow(
        url=target_url,
        mode=WorkflowMode(raw_mode),
        mcp_client=client,
        ignore_prompt_injection=args.ignore_prompt_injection,
    )
  except (ValueError, SecOpsUrlAgentError) as err:
    print(f"Error: {err}", file=sys.stderr)
    sys.exit(1)

  if args.output_json:
    with open(args.output_json, "w", encoding="utf-8") as f:
      json.dump(result.to_dict(), f, indent=2)
      f.write("\n")

  if args.json_only:
    print(json.dumps(result.to_dict(), indent=2))
  else:
    print(format_workflow_report(result))


if __name__ == "__main__":
  main()