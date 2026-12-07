import base64
import json
import re
import tempfile
import unittest
import urllib.parse
from pathlib import Path

from bountyforge.burp import import_burp_xml, load_burp_records, _asset_filter_bucket, _burp_target_filters, _filter_records_by_host, _lines_from_records, _parse_mcp_history_text
from bountyforge.hypothesis_engine import generate_hypotheses
from bountyforge.cli import _default_burp_proxy_jar, _resolve_burp_runtime


def _b64(text):
    return base64.b64encode(text.encode("latin-1")).decode("ascii")


class BurpImportTests(unittest.TestCase):
    def test_static_asset_and_generic_set_cookie_do_not_create_burp_hypotheses(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            record = {
                "url": "https://assets.example.test/assets/tailwind.css",
                "host": "assets.example.test",
                "method": "GET",
                "path": "/assets/tailwind.css",
                "status": 200,
                "mime_type": "text/css",
                "request": {"headers": {}, "raw": "GET /assets/tailwind.css HTTP/1.1"},
                "response": {"headers": {"set-cookie": "locale=en"}, "body_preview": "", "raw": ""},
                "params": [],
                "query_params": [],
                "body_params": [],
                "json_keys": [],
                "upload_fields": [],
                "graphql_operations": [],
                "cookies": [],
                "has_auth_header": False,
                "set_cookie": True,
            }
            (root / "burp_requests.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")

            result = generate_hypotheses(root)
            titles = " ".join(item["title"] for item in result["hypotheses"])

            self.assertNotIn("IDOR", titles)
            self.assertNotIn("auth/session", titles)

    def test_burp_url_filter_keeps_js_and_preserves_filtered_evidence(self):
        def record(url, mime=""):
            return {
                "url": url,
                "method": "GET",
                "path": urllib.parse.urlparse(url).path,
                "mime_type": mime,
                "response": {"headers": {}, "body_preview": ""},
                "request": {"headers": {}},
            }

        records = [
            record("https://example.test/app.js", "text/javascript"),
            record("https://example.test/app.js.map", "application/json"),
            record("https://example.test/site.css", "text/css"),
            record("https://example.test/font.woff2", "font/woff2"),
            record("https://example.test/logo.svg", "image/svg+xml"),
            record("https://example.test/report.pdf", "application/pdf"),
            record("https://example.test/archive.zip", "application/zip"),
            record("https://example.test/api/account", "application/json"),
        ]

        lines = _lines_from_records(records)

        self.assertIn("https://example.test/app.js", lines["burp_urls.txt"])
        self.assertIn("https://example.test/app.js.map", lines["burp_urls.txt"])
        self.assertIn("https://example.test/report.pdf", lines["burp_urls.txt"])
        self.assertIn("https://example.test/archive.zip", lines["burp_urls.txt"])
        self.assertIn("https://example.test/api/account", lines["burp_urls.txt"])
        self.assertNotIn("https://example.test/site.css", lines["burp_urls.txt"])
        self.assertTrue(any("site.css" in line for line in lines["burp_static_filtered.txt"]))
        self.assertTrue(any("logo.svg" in line for line in lines["burp_assets_review.txt"]))
        self.assertEqual(len(lines["burp_urls_all.txt"]), len(records))

    def test_burp_target_filters_domain_and_subdomains(self):
        domain, mcp_regex, host_regex = _burp_target_filters("https://example.test/")

        self.assertEqual(domain, "example.test")
        self.assertRegex("Host: www.example.test", re.compile(mcp_regex))
        self.assertRegex("Host: assets-xbxweb.example.test", re.compile(mcp_regex))
        self.assertIsNone(re.search(mcp_regex, "Host: example.test.evil.test"))
        self.assertRegex("assets-xbxweb.example.test", re.compile(host_regex))
        self.assertIsNone(re.search(host_regex, "notexample.test"))

    def test_kali_burp_profile_uses_native_java_and_shared_folder_jar(self):
        profile, java_cmd = _resolve_burp_runtime("kali", "", "")

        self.assertEqual(profile, "kali")
        self.assertEqual(java_cmd, "java")
        self.assertEqual(_default_burp_proxy_jar("kali"), "/media/sf_kali/mcp-proxy.jar")

    def test_wsl_burp_profile_preserves_java_exe_default(self):
        profile, java_cmd = _resolve_burp_runtime("wsl", "", "")

        self.assertEqual(profile, "wsl")
        self.assertEqual(java_cmd, "java.exe")

    def test_explicit_java_command_overrides_profile_default(self):
        profile, java_cmd = _resolve_burp_runtime("kali", "", "/usr/bin/java")

        self.assertEqual(profile, "kali")
        self.assertEqual(java_cmd, "/usr/bin/java")

    def test_import_burp_xml_writes_structured_artifacts_and_hypotheses(self):
        request = (
            "POST /api/account/update?returnUrl=/home HTTP/1.1\r\n"
            "Host: example.test\r\n"
            "Cookie: session=abc\r\n"
            "Content-Type: application/json\r\n"
            "\r\n"
            '{"userId":123,"email":"a@example.test"}'
        )
        response = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/json\r\n"
            "Set-Cookie: session=def; HttpOnly\r\n"
            "\r\n"
            '{"ok":true,"access_token":"demo"}'
        )

        with tempfile.TemporaryDirectory() as tmp:
            xml = Path(tmp) / "burp.xml"
            out = Path(tmp) / "out"
            xml.write_text(
                f"""<?xml version="1.0"?>
<items>
  <item>
    <time>now</time>
    <url>https://example.test/api/account/update?returnUrl=/home</url>
    <protocol>https</protocol>
    <method>POST</method>
    <path>/api/account/update?returnUrl=/home</path>
    <status>200</status>
    <mimetype>JSON</mimetype>
    <request base64="true">{_b64(request)}</request>
    <response base64="true">{_b64(response)}</response>
  </item>
</items>
""",
                encoding="utf-8",
            )

            summary = import_burp_xml(str(xml), str(out), include_responses=True)
            path, records = load_burp_records(out)
            hypotheses = generate_hypotheses(out)
            titles = [h["title"] for h in hypotheses["hypotheses"]]

            self.assertEqual(summary["total_requests"], 1)
            self.assertTrue(path.exists())
            self.assertEqual(records[0]["method"], "POST")
            self.assertIn("userId", records[0]["json_keys"])
            self.assertIn("returnUrl", records[0]["params"])
            self.assertIn("burp_requests.jsonl", summary["files"])
            self.assertIn("burp_report.md", summary["files"])
            self.assertIn("burp_requests_pretty.txt", summary["files"])
            self.assertTrue((out / "burp_params.txt").exists())
            self.assertIn("BountyForge Burp Traffic Report", (out / "burp_report.md").read_text())
            self.assertIn("[REQUEST]", (out / "burp_requests_pretty.txt").read_text())
            self.assertIn("IDOR", " ".join(titles))
            self.assertIn("CSRF", " ".join(titles))

    def test_parse_mcp_history_text_raw_http_blocks(self):
        text = (
            "Item 1\n"
            "POST /api/orders?orderId=123 HTTP/1.1\n"
            "Host: example.test\n"
            "Content-Type: application/x-www-form-urlencoded\n"
            "\n"
            "returnUrl=/done&userId=42\n"
            "HTTP/1.1 200 OK\n"
            "Content-Type: application/json\n"
            "\n"
            "{\"ok\":true}\n"
        )

        records = _parse_mcp_history_text(text, include_responses=False, max_response_chars=1000)

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["method"], "POST")
        self.assertIn("orderId", records[0]["params"])
        self.assertIn("returnUrl", records[0]["params"])
        self.assertIn("userId", records[0]["params"])

    def test_parse_mcp_history_text_json_lines(self):
        first = {
            "request": (
                "POST /api/account?returnUrl=/home HTTP/2\r\n"
                "Host: www.example.test\r\n"
                "Content-Type: application/json\r\n\r\n"
                '{"userId":123,"email":"a@example.test"}'
            ),
            "response": "HTTP/2 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}",
            "notes": "",
        }
        second = {
            "request": "GET /profile?id=42 HTTP/1.1\r\nHost: www.example.test\r\n\r\n",
            "response": "HTTP/1.1 200 OK\r\n\r\n",
            "notes": "",
        }
        text = json.dumps(first) + "\n" + json.dumps(second)

        records = _parse_mcp_history_text(text, include_responses=False, max_response_chars=1000)

        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["method"], "POST")
        self.assertEqual(records[0]["url"], "https://www.example.test/api/account?returnUrl=/home")
        self.assertIn("returnUrl", records[0]["params"])
        self.assertIn("userId", records[0]["json_keys"])
        self.assertIn("id", records[1]["params"])

    def test_filter_records_by_host_matches_parsed_host_only(self):
        records = [
            {"host": "www.example.test", "url": "https://www.example.test/account"},
            {"host": "browser.events.data.microsoft.com", "url": "https://browser.events.data.microsoft.com/"},
        ]

        filtered = _filter_records_by_host(records, "example")

        self.assertEqual(filtered, [records[0]])

    def test_parse_mcp_history_recovers_request_from_truncated_json(self):
        item = {
            "request": (
                "GET /en-US/home/js/content.js HTTP/1.1\r\n"
                "Host: www.example.test\r\n\r\n"
            ),
            "response": "HTTP/2 200 OK\r\nContent-Type: text/javascript\r\n\r\n" + ("x" * 7000),
            "notes": "",
        }
        truncated = json.dumps(item)[:5000] + "... (truncated)"

        records = _parse_mcp_history_text(
            truncated, include_responses=True, max_response_chars=10000
        )

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["url"], "https://www.example.test/en-US/home/js/content.js")
        self.assertTrue(records[0]["mcp_truncated"])
        self.assertEqual(records[0]["response"]["first_line"], "HTTP/2 200 OK")


if __name__ == "__main__":
    unittest.main()
