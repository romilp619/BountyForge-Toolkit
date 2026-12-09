import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from bountyforge import ai_triage


class _StubModel(BaseHTTPRequestHandler):
    """Answers like the triage model: placeholders for sk_test_, real for sk_live_, garbage otherwise."""

    seen = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        user = body["messages"][1]["content"]
        _StubModel.seen.append(body)
        if "sk_test_" in user:
            reply = "label: test_or_placeholder\nreason: Stripe test-mode key."
        elif "sk_live_" in user:
            reply = "label: real_secret\nreason: Live Stripe secret key in client code."
        else:
            reply = "I am not sure."
        out = json.dumps({"choices": [{"message": {"content": reply}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):
        pass


@pytest.fixture
def stub_url():
    server = HTTPServer(("127.0.0.1", 0), _StubModel)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    _StubModel.seen.clear()
    yield f"http://127.0.0.1:{server.server_port}/v1"
    server.shutdown()


def _secret(type_, value, severity="CRITICAL", confidence="MEDIUM"):
    return {"type": type_, "value": value, "context": f"const k = '{value}';", "severity": severity,
            "original_severity": severity, "confidence": confidence, "triage_note": "rule"}


def test_parse_reply_reads_label_and_reason():
    assert ai_triage.parse_reply("label: false_positive\nreason: UI text.") == ("false_positive", "UI text.")
    assert ai_triage.parse_reply("label: maybe\nreason: x") == (None, "x")


def test_triage_relabels_findings_and_keeps_rule_verdict_on_no_label(stub_url):
    test_key = _secret("Stripe Test SK", "sk_test_" + "a" * 24)
    live_key = _secret("Stripe Live SK", "sk_live_" + "b" * 24, confidence="HIGH")
    unsure = _secret("Hardcoded Token", "token=abcdef0123456789")
    ip = _secret("Internal IP (RFC1918)", "10.0.0.1", severity="LOW", confidence="LOW")
    results = [{"url": "https://a.test/app.js", "secrets": [test_key, live_key, unsure, ip]}]

    labelled, failed = ai_triage.triage_results(results, url=stub_url, model="m", threads=2)

    assert (labelled, failed) == (2, 1)
    assert test_key["ai_label"] == "test_or_placeholder"
    assert (test_key["severity"], test_key["confidence"]) == ("LOW", "LOW")
    assert live_key["ai_label"] == "real_secret"
    assert (live_key["severity"], live_key["confidence"]) == ("CRITICAL", "HIGH")
    assert "ai_label" not in unsure and unsure["triage_note"] == "rule"
    assert "ai_label" not in ip  # informational patterns never go to the model
    assert len(_StubModel.seen) == 3
    assert _StubModel.seen[0]["messages"][0]["content"] == ai_triage.SYSTEM


def test_unreachable_server_counts_as_failed():
    results = [{"secrets": [_secret("Stripe Live SK", "sk_live_" + "c" * 24)]}]
    assert ai_triage.triage_results(results, url="http://127.0.0.1:9/v1", threads=1) == (0, 1)
