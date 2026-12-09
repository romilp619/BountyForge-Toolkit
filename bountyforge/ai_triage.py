"""AI triage of secret findings with the BountyForge triage model.

The model is Ministral 3 8B fine-tuned with Halo to sort a regex hit into one of four labels
(real_secret, public_by_design, test_or_placeholder, false_positive). It runs on any
OpenAI-compatible server you control, for example vLLM on your own GPU:

    vllm serve mistralai/Ministral-3-8B-Instruct-2512-BF16 --enable-lora \
        --lora-modules bountyforge-triage=R0W8L/bountyforge-triage-ministral3-8b-lora

Secrets go only to the URL you set, so point it at your own machine, not a hosted API.
"""

import concurrent.futures
import json
import os
import re
import urllib.error
import urllib.request

DEFAULT_URL = "http://127.0.0.1:8000/v1"
DEFAULT_MODEL = "bountyforge-triage"
URL_ENV = "BOUNTYFORGE_AI_TRIAGE_URL"
MODEL_ENV = "BOUNTYFORGE_AI_TRIAGE_MODEL"

LABELS = ("real_secret", "public_by_design", "test_or_placeholder", "false_positive")

# Must match the prompt the model was trained on, word for word.
SYSTEM = """You triage findings from BountyForge, a secret scanner for JavaScript used in bug bounty hunting.
Each finding is a regex hit: the pattern that fired, the matched value, and up to 200 characters of surrounding code.
Decide what the hit really is. Answer with exactly one label:

real_secret          A working credential that must not be in client code: grants access to an account, API, database or service
                     (live secret keys, tokens, webhook URLs with their secret part, private keys, passwords, server-side API keys).
public_by_design     A real key that the vendor designs to be public in browser code (Stripe pk_live, Sentry DSN, Firebase web
                     apiKey, Google Maps browser key, Algolia search-only key, Supabase anon key). Not a vulnerability by itself.
test_or_placeholder  The value is a test-mode key, a documented example, a default or dummy value, or a placeholder
                     (sk_test_, AKIAIOSFODNN7EXAMPLE, YOUR_API_KEY, xxxx, changeme, localhost credentials).
false_positive       Not a credential at all: UI text, a hash, an identifier, a variable name, minified code, or a pattern that
                     matched by accident.

Reply in exactly two lines:
label: <one of the four labels>
reason: <one short sentence citing the evidence>"""

# Patterns that say where something is rather than carry a credential; the model was not trained on them.
INFORMATIONAL = frozenset({
    "Internal IP (RFC1918)", "Localhost Reference", "Debug Mode Enabled", "Source Map Reference",
    "Webpack Chunk Map", "Environment Variable", "S3 Bucket URL", "GCS Bucket URL", "Azure Blob URL",
    "Firebase URL",
})

# How each label maps onto BountyForge's confidence scale.
CONFIDENCE = {
    "real_secret": "HIGH",
    "public_by_design": "LOW",
    "test_or_placeholder": "LOW",
    "false_positive": "LOW",
}


def is_enabled():
    return bool(os.environ.get(URL_ENV))


def parse_reply(text):
    """(label, reason) from a model reply; label is None when the reply names no known label."""
    text = text or ""
    match = re.search(r"label\s*:\s*([a-z_]+)", text, re.IGNORECASE)
    label = match.group(1).lower() if match and match.group(1).lower() in LABELS else None
    reason = re.search(r"reason\s*:\s*(.+)", text, re.IGNORECASE)
    return label, reason.group(1).strip() if reason else ""


def classify(finding, url=None, model=None, timeout=60):
    """Ask the triage model about one finding; returns (label, reason)."""
    url = (url or os.environ.get(URL_ENV) or DEFAULT_URL).rstrip("/")
    model = model or os.environ.get(MODEL_ENV) or DEFAULT_MODEL
    user = f"pattern: {finding['type']}\nvalue: {finding['value']}\ncontext: {finding['context']}"
    body = json.dumps({
        "model": model,
        "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}],
        "temperature": 0,
        "max_tokens": 96,
    }).encode()
    headers = {"Content-Type": "application/json"}
    if os.environ.get("BOUNTYFORGE_AI_TRIAGE_KEY"):
        headers["Authorization"] = f"Bearer {os.environ['BOUNTYFORGE_AI_TRIAGE_KEY']}"
    request = urllib.request.Request(f"{url}/chat/completions", data=body, headers=headers)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        reply = json.loads(response.read())["choices"][0]["message"]["content"]
    return parse_reply(reply)


def triage_results(all_results, url=None, model=None, threads=8):
    """Label every credential finding in place. Returns (labelled, failed) counts.

    Each labelled finding gains ai_label and ai_reason, and its confidence, severity and
    triage_note follow the model; a finding the model could not label keeps the rule verdict.
    """
    findings = [s for r in all_results for s in r.get("secrets", []) if s.get("type") not in INFORMATIONAL]
    if not findings:
        return 0, 0

    def one(secret):
        try:
            return secret, classify(secret, url=url, model=model)
        except (urllib.error.URLError, TimeoutError, KeyError, ValueError) as exc:
            return secret, (None, f"triage request failed: {exc}")

    labelled = failed = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        for secret, (label, reason) in pool.map(one, findings):
            if label is None:
                failed += 1
                continue
            labelled += 1
            secret["ai_label"] = label
            secret["ai_reason"] = reason
            secret["confidence"] = CONFIDENCE[label]
            secret["triage_note"] = f"AI triage: {label.replace('_', ' ')}. {reason}".strip()
            if label != "real_secret":
                secret["severity"] = "LOW"
            else:
                secret["severity"] = secret.get("original_severity", secret.get("severity"))
    return labelled, failed
