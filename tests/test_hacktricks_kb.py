import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from bountyforge import cli
from bountyforge.hacktricks_kb import (
    KB_SCHEMA,
    _active_topic_profiles,
    _extract_refs,
    _ocr_image_text,
    build_knowledge_base,
    search_kb,
)


def page(path, title, *, chunks=None, search_text="", sha="sha"):
    category = path.split("/", 1)[0]
    return {
        "path": path,
        "title": title,
        "category": category,
        "subcategory": category,
        "sha256": sha,
        "headings": [],
        "tags": [],
        "risk_score": 0,
        "payload_snippets": [],
        "chunks": chunks or [],
        "search_text": search_text,
        "image_text_refs": [],
        "methodology_steps": [],
        "attack_patterns": [],
        "prerequisites": [],
        "chains": [],
    }


class SearchTests(unittest.TestCase):
    def test_extracts_markdown_and_html_image_references(self):
        refs, _ = _extract_refs(
            '![diagram](one.png)\n<img src="../../images/two.png" alt="flow">\n'
            '<source srcset="small.webp 1x, large.webp 2x">'
        )
        self.assertEqual(
            {"one.png", "../../images/two.png", "small.webp", "large.webp"},
            {item["target"] for item in refs},
        )

    def test_short_aliases_do_not_match_inside_words(self):
        self.assertEqual([], _active_topic_profiles("rfid"))
        self.assertEqual([], _active_topic_profiles("bashfuscator"))
        self.assertEqual(["lfi-rfi"], [p["name"] for p in _active_topic_profiles("rfi")])
        self.assertEqual(["account-takeover"], [p["name"] for p in _active_topic_profiles("ato")])

    def test_searches_chunks_after_the_old_eight_chunk_limit(self):
        target = page(
            "test/deep.md",
            "Deep Test",
            chunks=[{"text": "ordinary"} for _ in range(8)] + [{"text": "uniquedeepmarker"}],
        )
        self.assertEqual("test/deep.md", search_kb({"pages": [target]}, "uniquedeepmarker")[0]["path"])

    def test_full_source_fallback_finds_unindexed_tail_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)
            (source / "test").mkdir()
            (source / "test" / "tail.md").write_text("# Tail\nfullsourceonlymarker", encoding="utf-8")
            target = page("test/tail.md", "Tail", chunks=[{"text": "short chunk"}])
            matches = search_kb({"source": str(source), "pages": [target]}, "fullsourceonlymarker")
            self.assertEqual("test/tail.md", matches[0]["path"])

    def test_exact_title_beats_repetition_in_large_pages(self):
        target = page("binary/no-exec.md", "No-exec / NX", search_text="# No-exec / NX")
        noise = page(
            "SUMMARY.md",
            "SUMMARY.md",
            search_text=("No-exec / NX linux privilege escalation " * 1000),
        )
        matches = search_kb({"pages": [noise, target]}, "No-exec / NX")
        self.assertEqual("binary/no-exec.md", matches[0]["path"])


class CacheAndFreshnessTests(unittest.TestCase):
    def test_ocr_timeout_is_nonfatal(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / "diagram.png"
            image.write_bytes(b"not-a-real-image")
            with (
                patch("bountyforge.hacktricks_kb.shutil.which", return_value="/usr/bin/tesseract"),
                patch("bountyforge.hacktricks_kb.subprocess.run", side_effect=subprocess.TimeoutExpired("tesseract", 10)),
            ):
                text, status = _ocr_image_text(
                    image,
                    {"visual_class": "diagram-like", "diagram_score": 80},
                    "diagram",
                )
            self.assertEqual("", text)
            self.assertEqual("timeout", status)

    def test_cache_requires_matching_search_version_and_kb_fingerprint(self):
        kb = {"schema": KB_SCHEMA, "source": "/tmp/source", "pages": [page("web/xss.md", "XSS")], "images": []}
        with tempfile.TemporaryDirectory() as tmp, patch.object(cli, "_kb_cache_dir", return_value=Path(tmp)):
            cli._save_query_cache("xss", kb["pages"], kb)
            self.assertEqual("web/xss.md", cli._load_query_cache("xss", kb)[0]["path"])
            changed = {**kb, "pages": [page("web/xss.md", "XSS", sha="changed")]}
            self.assertIsNone(cli._load_query_cache("xss", changed))

    def test_corrupt_cache_is_ignored(self):
        kb = {"schema": KB_SCHEMA, "source": "/tmp/source", "pages": [], "images": []}
        with tempfile.TemporaryDirectory() as tmp, patch.object(cli, "_kb_cache_dir", return_value=Path(tmp)):
            (Path(tmp) / "hacktricks_query_cache.json").write_text("not-json", encoding="utf-8")
            self.assertIsNone(cli._load_query_cache("xss", kb))

    def test_source_newer_than_kb_is_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "src"
            source.mkdir()
            kb_file = root / "kb.json"
            kb_file.write_text("{}", encoding="utf-8")
            source_file = source / "page.md"
            source_file.write_text("# Page", encoding="utf-8")
            now = time.time()
            os.utime(kb_file, (now - 20, now - 20))
            os.utime(source_file, (now, now))
            self.assertTrue(cli._kb_source_is_newer(kb_file, source))
            os.utime(kb_file, (now + 20, now + 20))
            self.assertFalse(cli._kb_source_is_newer(kb_file, source))

    def test_unchanged_pages_and_images_are_reused(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "src"
            source.mkdir()
            (source / "page.md").write_text("# Test Page\n![flow](flow.svg)", encoding="utf-8")
            (source / "flow.svg").write_text(
                '<svg width="100" height="50"><text>Test flow</text></svg>',
                encoding="utf-8",
            )
            first = build_knowledge_base(source)
            second = build_knowledge_base(source, previous_kb=first)
            self.assertEqual(1, second["stats"]["pages_reused"])
            self.assertEqual(1, second["stats"]["images_reused"])
            self.assertEqual(first["pages"][0]["search_text"], second["pages"][0]["search_text"])


if __name__ == "__main__":
    unittest.main()
