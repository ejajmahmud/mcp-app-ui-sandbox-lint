"""Core HTML/CSP/postMessage/budget linter for MCP Apps UI payloads."""
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse


EXPECTED_MIME_PROFILE = "text/html;profile=mcp-app"
DEFAULT_MAX_BYTES = 131072
EVAL_PATTERN = re.compile(r"\b(?:eval|Function)\s*\(|new\s+Function\b|set(?:Timeout|Interval)\s*\(\s*[\"']")
POST_MESSAGE_WILDCARD_RE = re.compile(r"\.postMessage\s*\([^;]+,\s*[\"']\*[\"']\s*\)")
MESSAGE_LISTENER_RE = re.compile(r"addEventListener\s*\(\s*[\"']message[\"']")
EVENT_ORIGIN_CHECK_RE = re.compile(r"\.\s*origin\b")
DATA_URI_RE = re.compile(r"data:[a-zA-Z0-9/+.-]+;base64,[A-Za-z0-9+/=]{512,}")
INLINE_EVENT_ATTRS = {
    "onabort",
    "onblur",
    "onchange",
    "onclick",
    "onerror",
    "onfocus",
    "onload",
    "onmouseover",
    "onsubmit",
}


class McpAppLintError(ValueError):
    """Raised when an MCP App UI payload cannot be parsed or is malformed."""


@dataclass(frozen=True)
class McpAppLintFinding:
    """Single security or budget finding for an MCP App HTML payload."""

    code: str
    severity: str
    location: str
    message: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "location": self.location,
            "message": self.message,
        }


@dataclass(frozen=True)
class McpAppLintReport:
    """Aggregated lint outcome for a text/html;profile=mcp-app payload."""

    valid: bool
    mime_type: str
    payload_bytes: int
    max_bytes: int
    csp_directives: Dict[str, List[str]]
    script_count: int
    findings: List[McpAppLintFinding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "mime_type": self.mime_type,
            "payload_bytes": self.payload_bytes,
            "max_bytes": self.max_bytes,
            "csp_directives": dict(self.csp_directives),
            "script_count": self.script_count,
            "findings": [f.to_dict() for f in self.findings],
        }


class _McpHtmlInspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.meta_csps: List[str] = []
        self.script_srcs: List[str] = []
        self.inline_scripts: List[str] = []
        self.inline_handlers: List[Tuple[str, str]] = []
        self.javascript_urls: List[str] = []
        self._in_script = False
        self._script_chunks: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        for k, v in attr_map.items():
            if k in INLINE_EVENT_ATTRS or (k.startswith("on") and len(k) > 2):
                self.inline_handlers.append((tag_l, k))
            if k in {"href", "src", "action"} and v.strip().lower().startswith("javascript:"):
                self.javascript_urls.append(f"{tag_l}[{k}]")

        if tag_l == "meta" and attr_map.get("http-equiv", "").strip().lower() == "content-security-policy":
            content = attr_map.get("content", "").strip()
            if content:
                self.meta_csps.append(content)

        if tag_l == "script":
            src = attr_map.get("src", "").strip()
            if src:
                self.script_srcs.append(src)
            else:
                self._in_script = True
                self._script_chunks = []

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._script_chunks.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._in_script:
            body = "".join(self._script_chunks).strip()
            if body:
                self.inline_scripts.append(body)
            self._in_script = False
            self._script_chunks = []


def parse_csp_directives(csp_header: str) -> Dict[str, List[str]]:
    """Parse a Content-Security-Policy string into normalized directive -> sources."""
    directives: Dict[str, List[str]] = {}
    for segment in csp_header.split(";"):
        part = segment.strip()
        if not part:
            continue
        tokens = part.split()
        name = tokens[0].lower()
        directives[name] = [t.lower() for t in tokens[1:]]
    return directives


def _is_valid_mcp_mime(mime_type: str) -> bool:
    parts = [p.strip().lower() for p in mime_type.split(";") if p.strip()]
    if not parts or parts[0] != "text/html":
        return False
    return "profile=mcp-app" in parts[1:]


def _origin_of(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
    return ""


def lint_mcp_app_ui(payload: Any) -> McpAppLintReport:
    """Lint an MCP App HTML payload for profile, CSP, script/eval, postMessage, and size rules."""
    if isinstance(payload, str):
        data: Dict[str, Any] = {"mime_type": EXPECTED_MIME_PROFILE, "html": payload}
    elif isinstance(payload, dict):
        data = payload
    else:
        raise McpAppLintError("payload must be an HTML string or a JSON object")

    html = data.get("html")
    if not isinstance(html, str) or not html.strip():
        raise McpAppLintError("html must be a non-empty string")

    mime_type = str(data.get("mime_type", EXPECTED_MIME_PROFILE)).strip()
    max_bytes = data.get("max_bytes", DEFAULT_MAX_BYTES)
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise McpAppLintError("max_bytes must be a positive integer")

    allowed_script_origins_raw: Sequence[str] = data.get("allowed_script_origins", [])
    if not isinstance(allowed_script_origins_raw, (list, tuple)):
        raise McpAppLintError("allowed_script_origins must be a list")
    allowed_origins = {o.strip().lower().rstrip("/") for o in allowed_script_origins_raw if isinstance(o, str)}

    findings: List[McpAppLintFinding] = []
    if not _is_valid_mcp_mime(mime_type):
        findings.append(
            McpAppLintFinding(
                "INVALID_MIME_PROFILE",
                "error",
                "mime_type",
                f"Expected '{EXPECTED_MIME_PROFILE}', got '{mime_type}'",
            )
        )

    payload_bytes = len(html.encode("utf-8"))
    if payload_bytes > max_bytes:
        findings.append(
            McpAppLintFinding(
                "PAYLOAD_SIZE_BUDGET_EXCEEDED",
                "error",
                "html",
                f"Payload size {payload_bytes} bytes exceeds budget of {max_bytes} bytes",
            )
        )

    if DATA_URI_RE.search(html):
        findings.append(
            McpAppLintFinding(
                "LARGE_INLINE_DATA_URI",
                "warning",
                "html",
                "Large base64 data: URI found; externalize assets or respect payload budget",
            )
        )

    inspector = _McpHtmlInspector()
    inspector.feed(html)
    inspector.close()

    header_csp = data.get("csp")
    csp_sources: List[str] = []
    if isinstance(header_csp, str) and header_csp.strip():
        csp_sources.append(header_csp.strip())
    csp_sources.extend(inspector.meta_csps)

    csp_directives: Dict[str, List[str]] = {}
    if not csp_sources:
        findings.append(
            McpAppLintFinding(
                "CSP_MISSING",
                "error",
                "csp",
                "Missing Content-Security-Policy header or <meta http-equiv='Content-Security-Policy'>",
            )
        )
    else:
        csp_directives = parse_csp_directives(csp_sources[0])
        if "default-src" not in csp_directives:
            findings.append(
                McpAppLintFinding("CSP_MISSING_DEFAULT_SRC", "error", "csp", "CSP must declare default-src")
            )
        script_src = csp_directives.get("script-src", csp_directives.get("default-src", []))
        if "'unsafe-eval'" in script_src:
            findings.append(
                McpAppLintFinding("CSP_UNSAFE_EVAL", "error", "csp", "CSP script-src must not allow 'unsafe-eval'")
            )
        if "*" in script_src:
            findings.append(
                McpAppLintFinding("CSP_WILDCARD_SCRIPT_SRC", "error", "csp", "CSP script-src must not use wildcard '*'")
            )

    for tag_name, attr_name in inspector.inline_handlers:
        findings.append(
            McpAppLintFinding(
                "DISALLOWED_INLINE_EVENT_HANDLER",
                "error",
                f"<{tag_name}>",
                f"Inline event attribute '{attr_name}' violates strict MCP App CSP",
            )
        )

    for js_url in inspector.javascript_urls:
        findings.append(
            McpAppLintFinding(
                "DISALLOWED_JAVASCRIPT_URI",
                "error",
                js_url,
                f"javascript: URI in {js_url} is disallowed",
            )
        )

    for src in inspector.script_srcs:
        lower_src = src.lower()
        if lower_src.startswith(("http://", "https://", "//")):
            origin = _origin_of("https:" + src if lower_src.startswith("//") else src)
            if origin not in allowed_origins:
                findings.append(
                    McpAppLintFinding(
                        "DISALLOWED_EXTERNAL_SCRIPT",
                        "error",
                        f"<script src='{src}'>",
                        f"External script origin '{origin or src}' is not in allowed_script_origins",
                    )
                )

    combined_js = "\n".join(inspector.inline_scripts)
    if EVAL_PATTERN.search(combined_js):
        findings.append(
            McpAppLintFinding(
                "DISALLOWED_DYNAMIC_EVAL",
                "error",
                "<script>",
                "Disallowed eval(), new Function(), or string-arg setTimeout/setInterval detected",
            )
        )

    if POST_MESSAGE_WILDCARD_RE.search(combined_js):
        findings.append(
            McpAppLintFinding(
                "POSTMESSAGE_WILDCARD_ORIGIN",
                "error",
                "<script>",
                "postMessage() must specify an explicit targetOrigin instead of '*'",
            )
        )

    if MESSAGE_LISTENER_RE.search(combined_js) and not EVENT_ORIGIN_CHECK_RE.search(combined_js):
        findings.append(
            McpAppLintFinding(
                "MESSAGE_LISTENER_MISSING_ORIGIN_CHECK",
                "error",
                "<script>",
                "window message listener must validate event.origin before processing messages",
            )
        )

    has_error = any(f.severity == "error" for f in findings)
    return McpAppLintReport(
        valid=not has_error,
        mime_type=mime_type,
        payload_bytes=payload_bytes,
        max_bytes=max_bytes,
        csp_directives=csp_directives,
        script_count=len(inspector.script_srcs) + len(inspector.inline_scripts),
        findings=findings,
    )
