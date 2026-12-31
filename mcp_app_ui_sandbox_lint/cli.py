"""CLI entrypoint for mcp-app-ui-sandbox-lint."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import McpAppLintError, lint_mcp_app_ui


def _demo_payloads() -> List[Dict[str, Any]]:
    return [
        {
            "mime_type": "text/html;profile=mcp-app",
            "html": (
                '<!doctype html><html><head>'
                '<meta http-equiv="Content-Security-Policy" '
                'content="default-src \'none\'; script-src \'self\'; style-src \'self\'">'
                '</head><body><script>'
                'window.addEventListener("message", (e) => {'
                ' if (e.origin !== "https://host.example") return;'
                ' window.parent.postMessage({ready: true}, "https://host.example");'
                '});</script></body></html>'
            ),
        },
        {
            "mime_type": "text/html",
            "max_bytes": 150,
            "html": (
                '<html><body><button onclick="run()">Go</button>'
                '<script src="https://cdn.evil.example/app.js"></script>'
                '<script>eval("1+1"); window.parent.postMessage("hi", "*");</script>'
                '</body></html>'
            ),
        },
    ]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcp-app-ui-sandbox-lint",
        description="Lint text/html;profile=mcp-app UI payloads for CSP, eval/scripts, postMessage, and size budget.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in valid and failing MCP App UI demos")
    parser.add_argument("--input", type=str, help="Path to JSON payload or raw .html file")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    if args.demo:
        reports = [lint_mcp_app_ui(item).to_dict() for item in _demo_payloads()]
        if args.json:
            print(json.dumps({"demo": True, "reports": reports}, indent=2))
        else:
            for idx, rep in enumerate(reports, start=1):
                print(
                    f"demo[{idx}] valid={rep['valid']} bytes={rep['payload_bytes']} "
                    f"findings={len(rep['findings'])}"
                )
        return 0

    if not args.input:
        parser.error("Provide --input <path> or --demo")

    try:
        raw = Path(args.input).read_text(encoding="utf-8")
        if args.input.lower().endswith(".json"):
            payload: Any = json.loads(raw)
        else:
            payload = raw
        report = lint_mcp_app_ui(payload)
    except (OSError, json.JSONDecodeError, McpAppLintError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"valid={report.valid} bytes={report.payload_bytes}/{report.max_bytes} findings={len(report.findings)}")
        for f in report.findings:
            print(f"[{f.severity}] {f.code} ({f.location}): {f.message}")
    return 0 if report.valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
