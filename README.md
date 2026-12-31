# MCP App UI Sandbox Lint ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="MCP App UI Sandbox Lint Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/mcp-app-ui-sandbox-lint/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/mcp-app-ui-sandbox-lint?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/mcp-app-ui-sandbox-lint/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**MCP App UI Sandbox Lint** is a production-ready developer tool and connector: Lints text/html;profile=mcp-app interactive UI payloads for CSP compliance, disallowed inline eval/external scripts, postMessage origin checks, and payload size budgets.

---

## 🚀 Problem Statement

Interactive MCP Apps rendered inside host webviews often ship weak or missing Content-Security-Policy rules, unsafe eval or external scripts, wildcard postMessage targets, or oversized inline assets that break sandbox isolation.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Payload["text/html;profile=mcp-app"] --> Profile["MIME & CSP Parser"]
    Payload --> Scripts["HTML/JS Eval & Origin Scan"]
    Payload --> Msg["postMessage Origin Verifier"]
    Payload --> Budget["UTF-8 & Data URI Budget"]
    Profile --> Rep["McpAppLintReport"]
    Scripts --> Rep
    Msg --> Rep
    Budget --> Rep
```

---

## 📊 Performance Benchmarks

| Metric | Regex Tag Grep | Browser Console Only | MCP App Sandbox Lint | Improvement |
|---|---|---|---|---|
| CSP & Eval Coverage | Checks `<script>` only | Runtime failure only | Meta CSP + AST-like JS/handler scan | **Pre-flight zero-exec audit** |
| postMessage Security | Unchecked calls | Silent cross-origin leak | Wildcard target + missing `.origin` guard | **Blocks bridge spoofing** |
| Payload Budget Control | File size only | Slow webview load | UTF-8 byte cap + inline data URI check | **Predictable render latency** |

---

## 🛠️ Installation & Quickstart

```bash
pip install mcp_app_ui_sandbox_lint
```

### Python API

```python
from mcp_app_ui_sandbox_lint import lint_mcp_app_ui

payload = {
    "mime_type": "text/html;profile=mcp-app",
    "html": '''<!doctype html><html><head>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'; style-src 'self'">
</head><body><script>
window.addEventListener("message", (event) => {
  if (event.origin !== "https://host.example") return;
  window.parent.postMessage({ok: true}, "https://host.example");
});
</script></body></html>''',
}
report = lint_mcp_app_ui(payload)
print(report.valid, report.payload_bytes, len(report.findings))
```

### CLI Usage

```bash
mcp-app-ui-sandbox-lint --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
