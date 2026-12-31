import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from mcp_app_ui_sandbox_lint import (
    EXPECTED_MIME_PROFILE,
    McpAppLintError,
    __version__,
    lint_mcp_app_ui,
    parse_csp_directives,
)
from mcp_app_ui_sandbox_lint.cli import main


class TestMcpAppUiSandboxLint(unittest.TestCase):
    VALID_HTML = (
        '<!doctype html><html><head>'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; script-src \'self\'">'
        '</head><body><script>'
        'window.addEventListener("message", (ev) => {'
        '  if (ev.origin !== "https://host.example") return;'
        '  window.parent.postMessage({ok: true}, "https://host.example");'
        '});</script></body></html>'
    )

    def test_valid_payload_and_csp_parse(self):
        self.assertEqual(__version__, "0.1.0")
        rep = lint_mcp_app_ui({"mime_type": EXPECTED_MIME_PROFILE, "html": self.VALID_HTML})
        self.assertTrue(rep.valid)
        self.assertEqual(rep.findings, [])
        parsed = parse_csp_directives("default-src 'none'; script-src 'self'")
        self.assertEqual(parsed["default-src"], ["'none'"])

    def test_blocks_eval_external_script_and_inline_handler(self):
        bad_html = (
            '<html><head><meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src * \'unsafe-eval\'"></head>'
            '<body><a href="javascript:alert(1)" onclick="x()">x</a>'
            '<script src="https://evil.example/x.js"></script>'
            '<script>eval("2+2");</script></body></html>'
        )
        rep = lint_mcp_app_ui(bad_html)
        self.assertFalse(rep.valid)
        codes = {f.code for f in rep.findings}
        self.assertTrue(
            {
                "CSP_UNSAFE_EVAL",
                "CSP_WILDCARD_SCRIPT_SRC",
                "DISALLOWED_INLINE_EVENT_HANDLER",
                "DISALLOWED_JAVASCRIPT_URI",
                "DISALLOWED_EXTERNAL_SCRIPT",
                "DISALLOWED_DYNAMIC_EVAL",
            }.issubset(codes)
        )

    def test_postmessage_wildcard_and_missing_origin_check(self):
        html = (
            '<html><head><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; script-src \'self\'"></head>'
            '<body><script>'
            'window.addEventListener("message", (e) => { console.log(e.data); });'
            'window.parent.postMessage({a: 1}, "*");'
            '</script></body></html>'
        )
        rep = lint_mcp_app_ui(html)
        self.assertFalse(rep.valid)
        codes = {f.code for f in rep.findings}
        self.assertIn("POSTMESSAGE_WILDCARD_ORIGIN", codes)
        self.assertIn("MESSAGE_LISTENER_MISSING_ORIGIN_CHECK", codes)

    def test_budget_and_mime_profile_checks(self):
        rep = lint_mcp_app_ui(
            {"mime_type": "text/plain", "html": self.VALID_HTML, "max_bytes": 50}
        )
        self.assertFalse(rep.valid)
        codes = {f.code for f in rep.findings}
        self.assertIn("INVALID_MIME_PROFILE", codes)
        self.assertIn("PAYLOAD_SIZE_BUDGET_EXCEEDED", codes)

    def test_malformed_input_raises_error(self):
        with self.assertRaises(McpAppLintError):
            lint_mcp_app_ui({"html": "   "})
        with self.assertRaises(McpAppLintError):
            lint_mcp_app_ui(123)

    def test_cli_demo_and_html_file(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo", "--json"])
        self.assertEqual(rc, 0)
        demo = json.loads(buf.getvalue())
        self.assertTrue(demo["reports"][0]["valid"])
        self.assertFalse(demo["reports"][1]["valid"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "app.html"
            p.write_text(self.VALID_HTML, encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc2 = main(["--input", str(p), "--json"])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(out.getvalue())["valid"])


if __name__ == "__main__":
    unittest.main()
