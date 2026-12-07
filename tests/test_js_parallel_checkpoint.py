import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from bountyforge.analyzer import JSAnalyzer
from bountyforge.cli import (
    _analyze_js_parallel_checkpoint,
    _extract_content_type_js_urls,
    _extract_hidden_params_from_js,
    _generate_hidden_param_post_templates,
    _generate_hidden_param_urls,
    _run_static_deobfuscation,
    _read_cached_js,
    _write_cached_js,
    step_categorize,
    step_js_analysis,
)


class FakeAnalyzer:
    def analyze_one(self, url, content):
        return {
            "url": url,
            "secrets": [{
                "type": "Demo Secret",
                "severity": "HIGH",
                "confidence": "HIGH",
                "line": 1,
                "value": "abcdefghijklmnopqrstuvwxyz1234567890",
            }],
            "endpoints": [f"{url}/api/test"],
            "frameworks": [],
            "dom_xss": {
                "flows": [{
                    "severity": "HIGH",
                    "source": "location",
                    "sink": "innerHTML",
                }]
            },
            "source_maps": [],
            "takeover": [],
            "subdomains": [],
        }


class JSParallelCheckpointTests(unittest.TestCase):
    def test_postmessage_setimmediate_polyfill_is_not_dom_xss_flow(self):
        content = '''
            setImmediate=function(t){"function"!=typeof t&&(t=new Function(""+t));
            var o="setImmediate$"+Math.random()+"$";
            window.addEventListener("message",p,!1);
            return function(e){window.postMessage(o+e,"*")};
            var r=new MessageChannel;
            r.port1.onmessage=function(t){d(t.data)};
            r.port2.postMessage(0);
        '''

        dom = JSAnalyzer()._analyze_dom_xss(content)

        self.assertTrue(dom["sources"])
        self.assertTrue(dom["sinks"])
        self.assertEqual(dom["flows"], [])

    def test_real_postmessage_to_location_flow_still_reports(self):
        content = '''
            window.addEventListener("message", function(event) {
                var next = event.data.next;
                window.location.href = next;
            });
        '''

        dom = JSAnalyzer()._analyze_dom_xss(content)

        self.assertTrue(any(
            flow["source"] == "postMessage handler" and flow["sink"] == "location.href="
            for flow in dom["flows"]
        ))

    def test_extract_hidden_params_from_js_ranks_high_signal_names(self):
        js_contents = {
            "https://example.test/app.js": """
                const siteKey = "abc";
                let redirectUrl = "/home";
                const boringCounter = 1;
                const params = new URLSearchParams(location.search);
                params.get("returnTo");
                fetch("/api", { body: JSON.stringify({ debug: true, userId: 42 }) });
            """,
        }

        params = _extract_hidden_params_from_js(js_contents)
        names = [item["param"] for item in params]

        self.assertIn("siteKey", names)
        self.assertIn("redirectUrl", names)
        self.assertIn("returnTo", names)
        self.assertIn("debug", names)
        self.assertLess(names.index("redirectUrl"), names.index("boringCounter"))

    def test_generate_hidden_param_urls_uses_benign_marker(self):
        params = [{"param": "redirectUrl"}, {"param": "siteKey"}]
        bases = ["https://example.test/search?q=old"]

        urls = _generate_hidden_param_urls(params, bases, max_params=2, max_urls=10)

        self.assertEqual(urls, [
            "https://example.test/search?q=old&redirectUrl=bountyforge_hidden_param_probe",
            "https://example.test/search?q=old&siteKey=bountyforge_hidden_param_probe",
        ])

    def test_generate_hidden_param_post_templates_include_form_and_json(self):
        params = [{"param": "siteKey"}]
        bases = ["https://example.test/search"]

        templates = _generate_hidden_param_post_templates(params, bases, max_params=1, max_templates=10)

        self.assertEqual(len(templates), 2)
        content_types = {item["content_type"] for item in templates}
        bodies = {item["body"] for item in templates}
        self.assertEqual(content_types, {"application/x-www-form-urlencoded", "application/json"})
        self.assertEqual({item["method"] for item in templates}, {"POST"})
        self.assertIn("siteKey=bountyforge_hidden_param_probe", bodies)
        self.assertIn('{"siteKey":"bountyforge_hidden_param_probe"}', bodies)

    def test_generate_hidden_param_templates_can_include_http_query_method(self):
        params = [{"param": "siteKey"}]
        bases = ["https://example.test/search"]

        templates = _generate_hidden_param_post_templates(
            params,
            bases,
            max_params=1,
            max_templates=10,
            include_query_method=True,
        )

        self.assertEqual(len(templates), 4)
        self.assertEqual({item["method"] for item in templates}, {"POST", "QUERY"})
        self.assertTrue(any(item["method"] == "QUERY" and item["content_type"] == "application/json" for item in templates))

    def test_static_deobfuscation_saves_transformed_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            js_contents = {
                "https://example.test/app.js": "const api = atob('aHR0cHM6Ly9leGFtcGxlLnRlc3QvYXBp');",
            }

            merged, summary_path, changed, saved = _run_static_deobfuscation(
                js_contents,
                tmp,
                "example.test",
                aggressive=False,
                max_save=10,
            )

            self.assertEqual(changed, 1)
            self.assertEqual(saved, 1)
            self.assertIn("https://example.test/app.js", merged)
            self.assertIn("https://example.test/api", merged["https://example.test/app.js"])
            self.assertIn("base64_decode", Path(summary_path).read_text())
            saved_files = list((Path(tmp) / "deobfuscated").glob("*.js"))
            self.assertEqual(len(saved_files), 1)
            self.assertIn("https://example.test/api", saved_files[0].read_text())

    def test_static_deobfuscation_skips_low_value_locale_bundles(self):
        with tempfile.TemporaryDirectory() as tmp:
            js_contents = {
                "https://example.test/strings-es-ES-resjson.1234.chunk.js": "const api = atob('aHR0cHM6Ly9leGFtcGxlLnRlc3QvYXBp');",
            }

            merged, summary_path, changed, saved = _run_static_deobfuscation(
                js_contents,
                tmp,
                "example.test",
                aggressive=False,
                max_save=10,
                max_items=100,
            )

            self.assertEqual(changed, 0)
            self.assertEqual(saved, 0)
            self.assertEqual(merged, js_contents)
            self.assertIn("Low-value/large JS skipped", Path(summary_path).read_text())

    def test_extract_content_type_js_urls(self):
        lines = [
            "https://example.test/app [200] [application/javascript]",
            "https://example.test/chunk?id=1 [200] [text/javascript; charset=utf-8]",
            "https://example.test/page [200] [text/html]",
            "https://example.test/module [200] [application/ecmascript]",
        ]

        self.assertEqual(_extract_content_type_js_urls(lines), [
            "https://example.test/app",
            "https://example.test/chunk?id=1",
            "https://example.test/module",
        ])

    def test_parallel_analysis_writes_redacted_checkpoints(self):
        with tempfile.TemporaryDirectory() as tmp:
            js_contents = {
                "https://example.test/a.js": "console.log('same')",
                "https://example.test/duplicate.js": "console.log('same')",
                "https://example.test/b.js": "console.log('other')",
            }

            results = _analyze_js_parallel_checkpoint(
                FakeAnalyzer(),
                js_contents,
                threads=2,
                js_output=tmp,
                target="example.test",
            )

            self.assertEqual(len(results), 2)
            checkpoint_json = Path(tmp) / "checkpoint_bountyforge_example.test.json"
            checkpoint_secrets = Path(tmp) / "checkpoint_secrets_example.test.txt"
            checkpoint_endpoints = Path(tmp) / "checkpoint_endpoints_example.test.txt"
            checkpoint_dom_xss = Path(tmp) / "checkpoint_dom_xss_example.test.txt"

            self.assertTrue(checkpoint_json.exists())
            self.assertTrue(checkpoint_secrets.exists())
            self.assertTrue(checkpoint_endpoints.exists())
            self.assertTrue(checkpoint_dom_xss.exists())

            secrets_text = checkpoint_secrets.read_text()
            self.assertIn("[REDACTED]", secrets_text)
            self.assertNotIn("abcdefghijklmnopqrstuvwxyz1234567890", secrets_text)
            self.assertIn("/api/test", checkpoint_endpoints.read_text())
            self.assertIn("location -> innerHTML", checkpoint_dom_xss.read_text())

    def test_parallel_analysis_can_write_raw_local_checkpoints(self):
        with tempfile.TemporaryDirectory() as tmp:
            js_contents = {
                "https://example.test/a.js": "console.log('same')",
            }

            _analyze_js_parallel_checkpoint(
                FakeAnalyzer(),
                js_contents,
                threads=1,
                js_output=tmp,
                target="example.test",
                redact_secrets=False,
            )

            checkpoint_json = Path(tmp) / "checkpoint_bountyforge_example.test.json"
            checkpoint_secrets = Path(tmp) / "checkpoint_secrets_example.test.txt"
            secret_value = "abcdefghijklmnopqrstuvwxyz1234567890"
            self.assertIn('"redacted": false', checkpoint_json.read_text())
            self.assertIn(secret_value, checkpoint_secrets.read_text())
            self.assertNotIn("[REDACTED]", checkpoint_secrets.read_text())


    def test_parallel_analysis_resumes_from_checkpoint_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            initial = [{
                "url": "https://example.test/already.js",
                "secrets": [],
                "endpoints": ["https://example.test/already.js/api/test"],
                "frameworks": [],
                "dom_xss": {"flows": []},
                "source_maps": [],
            }]
            js_contents = {
                "https://example.test/already.js": "console.log('done')",
                "https://example.test/new.js": "console.log('new')",
            }

            results = _analyze_js_parallel_checkpoint(
                FakeAnalyzer(),
                js_contents,
                threads=1,
                js_output=tmp,
                target="example.test",
                initial_results=initial,
                skip_urls={"https://example.test/already.js"},
            )

            urls = [item["url"] for item in results]
            self.assertIn("https://example.test/already.js", urls)
            self.assertIn("https://example.test/new.js", urls)
            self.assertEqual(urls.count("https://example.test/already.js"), 1)
            checkpoint = Path(tmp) / "checkpoint_bountyforge_example.test.json"
            self.assertIn('"done": 2', checkpoint.read_text())

    def test_js_fetch_cache_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            fetched = {
                "https://example.test/app.js": "console.log('cached')",
            }
            _write_cached_js(tmp, fetched)

            cached, missing = _read_cached_js(tmp, [
                "https://example.test/app.js",
                "https://example.test/missing.js",
            ])

            self.assertEqual(cached, fetched)
            self.assertEqual(missing, ["https://example.test/missing.js"])
            self.assertTrue((Path(tmp) / "fetched_js" / "manifest.tsv").exists())


    def test_js_limit_survives_httpx_filtering(self):
        class FakeFetcher:
            fetched_urls = []

            def __init__(self, threads=1, timeout=15, retries=3):
                self.threads = threads

            def fetch_all(self, urls):
                FakeFetcher.fetched_urls = list(urls)
                return {}

        with tempfile.TemporaryDirectory() as tmp:
            output_dir = Path(tmp)
            js_file = output_dir / "js_files.txt"
            js_file.write_text("\n".join(f"https://example.test/{i}.js" for i in range(100)) + "\n")
            live_urls = [f"https://example.test/live-{i}.js" for i in range(20)]

            with patch("bountyforge.cli._ask_yn", side_effect=[True, True, True]), \
                 patch("bountyforge.cli._ask_int", side_effect=[5, 1, 1]), \
                 patch("bountyforge.cli._ask", return_value="example.test"), \
                 patch("bountyforge.cli._run_pipe", return_value=live_urls), \
                 patch("bountyforge.cli.JSFetcher", FakeFetcher):
                step_js_analysis({
                    "output_dir": str(output_dir),
                    "project_name": "example.test",
                    "use_hacktricks": False,
                })

            candidate_lines = (output_dir / "js_candidates_for_analysis.txt").read_text().splitlines()
            live_lines = (output_dir / "js_live.txt").read_text().splitlines()
            self.assertEqual(len(candidate_lines), 5)
            self.assertEqual(len(live_lines), 5)
            self.assertEqual(len(FakeFetcher.fetched_urls), 5)
            self.assertEqual(FakeFetcher.fetched_urls, live_urls[:5])

    def test_js_analysis_prefers_clean_js_file(self):
        class FakeFetcher:
            fetched_urls = []

            def __init__(self, threads=1, timeout=15, retries=3):
                self.threads = threads

            def fetch_all(self, urls):
                FakeFetcher.fetched_urls = list(urls)
                return {}

        with tempfile.TemporaryDirectory() as tmp:
            output_dir = Path(tmp)
            (output_dir / "js_files.txt").write_text("\n".join(
                f"https://example.test/noisy-{i}.js" for i in range(20)
            ) + "\n")
            clean_urls = [
                "https://example.test/app.js",
                "https://example.test/runtime.mjs?v=1",
            ]
            (output_dir / "js_files_clean.txt").write_text("\n".join(clean_urls) + "\n")

            with patch("bountyforge.cli._ask_yn", side_effect=[True, True, False]), \
                 patch("bountyforge.cli._ask_int", side_effect=[0, 1, 1]), \
                 patch("bountyforge.cli._ask", return_value="example.test"), \
                 patch("bountyforge.cli.JSFetcher", FakeFetcher):
                step_js_analysis({
                    "output_dir": str(output_dir),
                    "project_name": "example.test",
                    "use_hacktricks": False,
                })

            self.assertEqual(FakeFetcher.fetched_urls, clean_urls)

    def test_js_analysis_can_enrich_from_content_type(self):
        class FakeFetcher:
            fetched_urls = []

            def __init__(self, threads=1, timeout=15, retries=3):
                self.threads = threads

            def fetch_all(self, urls):
                FakeFetcher.fetched_urls = list(urls)
                return {}

        with tempfile.TemporaryDirectory() as tmp:
            output_dir = Path(tmp)
            (output_dir / "js_files_clean.txt").write_text("https://example.test/app.js\n")
            (output_dir / "all_urls.txt").write_text("\n".join([
                "https://example.test/app.js",
                "https://example.test/assets/client",
            ]) + "\n")
            httpx_lines = [
                "https://example.test/assets/client [200] [application/javascript]",
                "https://example.test/page [200] [text/html]",
            ]

            with patch("bountyforge.cli._ask_yn", side_effect=[True, True, True, False]), \
                 patch("bountyforge.cli._ask_int", side_effect=[0, 1, 0, 1, 1]), \
                 patch("bountyforge.cli._ask", return_value="example.test"), \
                 patch("bountyforge.cli._run_pipe", return_value=httpx_lines), \
                 patch("bountyforge.cli.JSFetcher", FakeFetcher):
                step_js_analysis({
                    "output_dir": str(output_dir),
                    "project_name": "example.test",
                    "available": {"httpx": "/usr/bin/httpx"},
                    "use_hacktricks": False,
                })

            self.assertEqual(FakeFetcher.fetched_urls, [
                "https://example.test/app.js",
                "https://example.test/assets/client",
            ])
            self.assertEqual(
                (output_dir / "js_files_enriched.txt").read_text().splitlines(),
                FakeFetcher.fetched_urls,
            )

    def test_js_analysis_beautifies_before_scanning(self):
        class FakeFetcher:
            def __init__(self, threads=1, timeout=15, retries=3):
                self.threads = threads

            def fetch_all(self, urls):
                return {
                    "https://example.test/app.js": "const api = atob('aHR0cHM6Ly9leGFtcGxlLnRlc3QvYXBp');",
                }

        class CaptureAnalyzer:
            seen_content = []

            def __init__(self, *args, **kwargs):
                pass

            def analyze_one(self, url, content):
                CaptureAnalyzer.seen_content.append(content)
                return {
                    "url": url,
                    "secrets": [],
                    "endpoints": [],
                    "frameworks": [],
                    "dom_xss": {"flows": []},
                    "source_maps": [],
                    "takeover": [],
                    "subdomains": [],
                }

        with tempfile.TemporaryDirectory() as tmp:
            output_dir = Path(tmp)
            (output_dir / "js_files.txt").write_text("https://example.test/app.js\n")

            with patch("bountyforge.cli._ask_yn", side_effect=[True, True, True, True, False, False, False, False]), \
                 patch("bountyforge.cli._ask_int", side_effect=[0, 1, 1, 1, 10]), \
                 patch("bountyforge.cli._ask", return_value="example.test"), \
                 patch("bountyforge.cli._run_pipe", return_value=["https://example.test/app.js"]), \
                 patch("bountyforge.cli.JSFetcher", FakeFetcher), \
                 patch("bountyforge.cli.JSAnalyzer", CaptureAnalyzer), \
                 patch("bountyforge.cli.print_results"), \
                 patch("bountyforge.cli.save_report", return_value=(str(output_dir / "report.json"), str(output_dir / "report.html"))):
                step_js_analysis({
                    "output_dir": str(output_dir),
                    "project_name": "example.test",
                    "use_hacktricks": False,
                })

            self.assertTrue(CaptureAnalyzer.seen_content)
            self.assertIn("https://example.test/api", CaptureAnalyzer.seen_content[0])
            self.assertTrue((output_dir / "js_live.txt").exists())
            self.assertTrue((output_dir / "js_analysis" / "deobfuscated").exists())

    def test_categorize_filters_only_real_js_urls(self):
        with tempfile.TemporaryDirectory() as tmp:
            output_dir = Path(tmp)
            all_urls = output_dir / "all_urls.txt"
            all_urls.write_text("\n".join([
                "https://example.test/app.js",
                "https://example.test/runtime.mjs?v=1",
                "https://example.test/app.js#chunk",
                "https://example.test/image.jpg",
                "https://example.test/api/banner.png?user=123",
                "https://example.test/login/font.woff2?cache=1",
                "https://example.test/account/video.mp4?profile=1",
                "https://example.test/api/avatar.bin?user=123",
                "https://example.test/auth/LiveSignup.xex?user=123",
                "https://example.test/admin/dashboard.xzp?user=123",
                "https://example.test/download/report.pdf?user=123",
                "https://example.test/download/backup.zip?user=123",
                "https://example.test/download/logs.gz?user=123",
                "https://example.test/download/cache.br?user=123",
                "https://example.test/download/source.rar?user=123",
                "https://example.test/download/archive.7z?user=123",
                "https://example.test/api/config.json?debug=true",
                "https://example.test/api/js/config",
                "https://example.test/bundle.js.map",
            ]) + "\n")

            step_categorize({
                "output_dir": str(output_dir),
                "available": {},
                "all_urls_file": str(all_urls),
            })

            js_lines = (output_dir / "js_files.txt").read_text().splitlines()
            self.assertEqual(js_lines, [
                "https://example.test/app.js",
                "https://example.test/app.js#chunk",
                "https://example.test/runtime.mjs?v=1",
            ])
            api_lines = (output_dir / "api_endpoints.txt").read_text().splitlines()
            param_lines = (output_dir / "param_urls.txt").read_text().splitlines()
            sensitive_lines = (output_dir / "sensitive_files.txt").read_text().splitlines()

            self.assertIn("https://example.test/api/config.json?debug=true", api_lines)
            self.assertIn("https://example.test/api/config.json?debug=true", param_lines)
            self.assertIn("https://example.test/api/config.json?debug=true", sensitive_lines)
            self.assertNotIn("https://example.test/api/banner.png?user=123", api_lines)
            self.assertNotIn("https://example.test/api/banner.png?user=123", param_lines)
            self.assertNotIn("https://example.test/login/font.woff2?cache=1", param_lines)
            self.assertNotIn("https://example.test/account/video.mp4?profile=1", param_lines)
            self.assertNotIn("https://example.test/api/avatar.bin?user=123", api_lines)
            self.assertNotIn("https://example.test/api/avatar.bin?user=123", param_lines)
            self.assertNotIn("https://example.test/auth/LiveSignup.xex?user=123", param_lines)
            self.assertNotIn("https://example.test/admin/dashboard.xzp?user=123", param_lines)
            self.assertIn("https://example.test/download/report.pdf?user=123", param_lines)
            self.assertIn("https://example.test/download/backup.zip?user=123", param_lines)
            self.assertIn("https://example.test/download/logs.gz?user=123", param_lines)
            self.assertIn("https://example.test/download/cache.br?user=123", param_lines)
            self.assertIn("https://example.test/download/source.rar?user=123", param_lines)
            self.assertIn("https://example.test/download/archive.7z?user=123", param_lines)


if __name__ == "__main__":
    unittest.main()
