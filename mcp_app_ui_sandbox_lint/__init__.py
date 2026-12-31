"""Linter for text/html;profile=mcp-app UI payloads, CSP, postMessage, and budgets."""
from .core import (
    EXPECTED_MIME_PROFILE,
    McpAppLintError,
    McpAppLintFinding,
    McpAppLintReport,
    lint_mcp_app_ui,
    parse_csp_directives,
)

__version__ = "0.1.0"
__all__ = [
    "EXPECTED_MIME_PROFILE",
    "McpAppLintError",
    "McpAppLintFinding",
    "McpAppLintReport",
    "lint_mcp_app_ui",
    "parse_csp_directives",
]
