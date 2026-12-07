#!/usr/bin/env python3
"""Two-account comparison helpers for BountyForge.

This module compares two Burp/BountyForge capture directories. It is passive by
purpose: it does not replay requests. The output is a prioritized queue of
IDOR/BOLA, auth, token, and workflow-difference checks with evidence notes
that can be validated manually in Burp.
"""

import json
import re
import urllib.parse
from collections import Counter, defaultdict
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .burp import _asset_filter_bucket, load_burp_records

ID_VALUE_RE = re.compile(
    r"^(?:\d{2,}|[0-9a-f]{8,}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[A-Za-z0-9_-]{12,})$",
    re.I,
)
EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
OBJECT_KEY_RE = re.compile(
    r"^(?:id|uuid|guid|user(?:name|[_-]?id)?|account[_-]?id|customer[_-]?id|member[_-]?id|profile[_-]?id|"
    r"order[_-]?id|invoice[_-]?id|ticket[_-]?id|case[_-]?id|subscription[_-]?id|tenant[_-]?id|org[_-]?id|"
    r"wallet[_-]?id|reward[_-]?id|quest[_-]?id|game[_-]?id|asset[_-]?id|file[_-]?id|document[_-]?id|email)$",
    re.I,
)
TOKEN_KEY_RE = re.compile(r"(?:csrf|xsrf|nonce|token|auth|jwt|session|sid|state|code|key|secret)", re.I)
STATE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


@dataclass
class AccountLead:
    id: str
    category: str
    title: str
    severity: str
    confidence: str
    score: int
    status: str
    why: str
    account_a_evidence: List[str] = field(default_factory=list)
    account_b_evidence: List[str] = field(default_factory=list)
    differing_values: List[str] = field(default_factory=list)
    validation_steps: List[str] = field(default_factory=list)
    false_positive_checks: List[str] = field(default_factory=list)
    safety_notes: List[str] = field(default_factory=list)


def _safe_text(value: Any, width: int = 220) -> str:
    text = str(value or "").replace("\r", " ").replace("\n", " ").strip()
    return text[: width - 3] + "..." if len(text) > width else text


def _record_url(record: Dict[str, Any]) -> str:
    return str(record.get("url") or "")


def _record_method(record: Dict[str, Any]) -> str:
    return str(record.get("method") or "").upper()


def _record_status(record: Dict[str, Any]) -> str:
    return str(record.get("status") or "")


def _is_low_value_static(record: Dict[str, Any]) -> bool:
    bucket, _reason = _asset_filter_bucket(record)
    if bucket in {"static", "asset_review"}:
        url = _record_url(record).lower()
        if not re.search(r"\.(?:js|mjs|cjs|map)(?:[?#]|$)", url):
            return True
    return False


def _jsonish_load(text: str) -> Any:
    text = str(text or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        return None


def _walk_json(value: Any, prefix: str = "") -> Iterable[Tuple[str, Any]]:
    if isinstance(value, dict):
        for key, child in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            yield path, child
            yield from _walk_json(child, path)
    elif isinstance(value, list):
        for idx, child in enumerate(value[:50]):
            path = f"{prefix}[{idx}]" if prefix else f"[{idx}]"
            yield from _walk_json(child, path)


def _interesting_scalar(value: Any) -> bool:
    if isinstance(value, (int, float)):
        return True
    if not isinstance(value, str):
        return False
    if EMAIL_RE.search(value):
        return True
    return bool(ID_VALUE_RE.match(value))


def _extract_body_values(record: Dict[str, Any]) -> Dict[str, List[str]]:
    values: Dict[str, List[str]] = defaultdict(list)
    req = record.get("request") or {}
    body = str(req.get("body") or "")
    ctype = str((req.get("headers") or {}).get("content-type") or "").lower()

    parsed = _jsonish_load(body)
    if parsed is not None:
        for path, value in _walk_json(parsed):
            key = path.split(".")[-1].split("[")[0]
            if OBJECT_KEY_RE.search(key) or TOKEN_KEY_RE.search(key) or _interesting_scalar(value):
                if isinstance(value, (str, int, float, bool)):
                    values[path].append(str(value))
        return {k: sorted(set(v)) for k, v in values.items()}

    if "application/x-www-form-urlencoded" in ctype or "=" in body:
        for key, vals in urllib.parse.parse_qs(body, keep_blank_values=True).items():
            if OBJECT_KEY_RE.search(key) or TOKEN_KEY_RE.search(key):
                values[key].extend(str(v) for v in vals if v != "")
    return {k: sorted(set(v)) for k, v in values.items()}


def _extract_response_values(record: Dict[str, Any]) -> Dict[str, List[str]]:
    values: Dict[str, List[str]] = defaultdict(list)
    resp = record.get("response") or {}
    body = str(resp.get("raw") or resp.get("body_preview") or "")
    if not body:
        return {}
    parsed = _jsonish_load(body)
    if parsed is not None:
        for path, value in _walk_json(parsed):
            key = path.split(".")[-1].split("[")[0]
            if OBJECT_KEY_RE.search(key) or TOKEN_KEY_RE.search(key) or _interesting_scalar(value):
                if isinstance(value, (str, int, float, bool)):
                    values[path].append(str(value))
    else:
        for email in EMAIL_RE.findall(body):
            values["email"].append(email)
    return {k: sorted(set(v)) for k, v in values.items()}


def _path_tokens(path: str) -> List[Tuple[str, str]]:
    parts = [urllib.parse.unquote(p) for p in str(path or "").split("/") if p]
    tokens = []
    for idx, part in enumerate(parts):
        clean = part.split(";", 1)[0]
        if ID_VALUE_RE.match(clean):
            context = parts[idx - 1] if idx else "path"
            tokens.append((context, clean))
    return tokens


def _query_values(url: str) -> Dict[str, List[str]]:
    parsed = urllib.parse.urlparse(url)
    values = defaultdict(list)
    for key, vals in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items():
        if OBJECT_KEY_RE.search(key) or TOKEN_KEY_RE.search(key) or any(ID_VALUE_RE.match(v or "") for v in vals):
            values[key].extend(v for v in vals if v != "")
    return {k: sorted(set(v)) for k, v in values.items()}


def _route_key(record: Dict[str, Any]) -> str:
    url = _record_url(record)
    parsed = urllib.parse.urlparse(url)
    path = urllib.parse.unquote(parsed.path or record.get("path") or "/")
    parts = []
    for part in path.split("/"):
        parts.append("{id}" if ID_VALUE_RE.match(part) else part)
    params = sorted(urllib.parse.parse_qs(parsed.query, keep_blank_values=True).keys())
    q = "?" + "&".join(params) if params else ""
    return f"{_record_method(record)} {parsed.netloc}{'/'.join(parts)}{q}"


def _record_signature(record: Dict[str, Any]) -> str:
    return f"#{record.get('id')} {_record_method(record)} {_record_status(record)} {_record_url(record)}"


def _identity_map(record: Dict[str, Any]) -> Dict[str, List[str]]:
    url = _record_url(record)
    parsed = urllib.parse.urlparse(url)
    values: Dict[str, List[str]] = defaultdict(list)
    for context, value in _path_tokens(parsed.path):
        values[f"path.{context}"].append(value)
    for key, vals in _query_values(url).items():
        values[f"query.{key}"].extend(vals)
    for key, vals in _extract_body_values(record).items():
        values[f"body.{key}"].extend(vals)
    for key, vals in _extract_response_values(record).items():
        values[f"response.{key}"].extend(vals)
    return {k: sorted(set(v)) for k, v in values.items() if v}


def _load_capture(root: Path, limit: int) -> Tuple[Optional[Path], List[Dict[str, Any]]]:
    path, records = load_burp_records(root, limit=limit)
    filtered = [record for record in records if not _is_low_value_static(record)]
    return path, filtered


def _diff_values(a_values: Dict[str, List[str]], b_values: Dict[str, List[str]], max_items: int = 8) -> List[str]:
    diffs = []
    for key in sorted(set(a_values) & set(b_values)):
        av = set(a_values.get(key) or [])
        bv = set(b_values.get(key) or [])
        if av and bv and av != bv:
            diffs.append(f"{key}: A={_safe_text(sorted(av), 90)} | B={_safe_text(sorted(bv), 90)}")
        if len(diffs) >= max_items:
            break
    return diffs


def _make_validation_steps(methods: Iterable[str], route: str) -> List[str]:
    methods = {m.upper() for m in methods if m}
    safe_only = methods <= SAFE_METHODS
    steps = [
        "Open the Account A and Account B requests in Burp Repeater.",
        "Keep Account B cookies/Authorization/CSRF headers fresh, then replace only one Account A object identifier at a time.",
        "Compare status code, content length, JSON fields, usernames/emails, balances, rewards, orders, files, or profile data.",
    ]
    if safe_only:
        steps.append("Start with GET/HEAD/OPTIONS replay only; save both responses if Account B can read Account A data.")
    else:
        steps.append("This route includes state-changing methods. Do not send modified POST/PUT/PATCH/DELETE requests unless it is in-scope and harmless in a test account.")
    steps.append(f"Route pattern: {route}")
    return steps


def _lead_id(counter: int) -> str:
    return f"ACCT-{counter:03d}"


def compare_account_captures(account_a: str, account_b: str, output_dir: Optional[str] = None,
                             max_records: int = 5000) -> Dict[str, Any]:
    a_root = Path(account_a).expanduser()
    b_root = Path(account_b).expanduser()
    if not a_root.exists():
        raise FileNotFoundError(f"Account A capture not found: {a_root}")
    if not b_root.exists():
        raise FileNotFoundError(f"Account B capture not found: {b_root}")

    a_path, a_records = _load_capture(a_root, max_records)
    b_path, b_records = _load_capture(b_root, max_records)
    out = Path(output_dir).expanduser() if output_dir else a_root.parent / f"account_compare_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    out.mkdir(parents=True, exist_ok=True)
    evidence_dir = out / "evidence"
    evidence_dir.mkdir(exist_ok=True)

    a_by_route: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    b_by_route: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for rec in a_records:
        a_by_route[_route_key(rec)].append(rec)
    for rec in b_records:
        b_by_route[_route_key(rec)].append(rec)

    leads: List[AccountLead] = []
    counter = 1

    for route in sorted(set(a_by_route) & set(b_by_route)):
        a_group = a_by_route[route]
        b_group = b_by_route[route]
        a_identity = defaultdict(list)
        b_identity = defaultdict(list)
        methods = set()
        for rec in a_group:
            methods.add(_record_method(rec))
            for key, vals in _identity_map(rec).items():
                a_identity[key].extend(vals)
        for rec in b_group:
            methods.add(_record_method(rec))
            for key, vals in _identity_map(rec).items():
                b_identity[key].extend(vals)
        a_identity = {k: sorted(set(v)) for k, v in a_identity.items()}
        b_identity = {k: sorted(set(v)) for k, v in b_identity.items()}
        diffs = _diff_values(a_identity, b_identity)
        if not diffs:
            continue
        score = 88 if methods <= SAFE_METHODS else 76
        lead = AccountLead(
            id=_lead_id(counter),
            category="IDOR/BOLA",
            title="Same route exposes different account/object identifiers",
            severity="HIGH" if score >= 80 else "MEDIUM",
            confidence="HIGH" if methods <= SAFE_METHODS else "MEDIUM",
            score=score,
            status="NEEDS_MANUAL_VALIDATION",
            why="Both accounts reached the same normalized route, but account-specific object values differ. This is a strong candidate for controlled IDOR/BOLA validation.",
            account_a_evidence=[_record_signature(r) for r in a_group[:5]],
            account_b_evidence=[_record_signature(r) for r in b_group[:5]],
            differing_values=diffs,
            validation_steps=_make_validation_steps(methods, route),
            false_positive_checks=[
                "Confirm Account B cannot legitimately access Account A data through sharing, public profile, or tenant membership.",
                "Confirm the changed identifier is server-side authoritative, not only UI/cache/debug text.",
                "Confirm the response contains Account A private data or causes an unauthorized state change, not just a generic 200 page.",
            ],
            safety_notes=[
                "Use test accounts only and stay inside program scope.",
                "Prefer read-only requests first. Treat purchase, reward, profile update, upload, password, and delete flows as manual-only.",
            ],
        )
        leads.append(lead)
        _write_lead_evidence(evidence_dir, lead)
        counter += 1

    only_a = sorted(set(a_by_route) - set(b_by_route))[:30]
    only_b = sorted(set(b_by_route) - set(a_by_route))[:30]
    interesting_only = [
        r for r in only_a + only_b
        if re.search(r"account|user|profile|admin|wallet|reward|order|invoice|quest|api|wp-json", r, re.I)
    ]
    if interesting_only:
        lead = AccountLead(
            id=_lead_id(counter),
            category="AUTHZ/WORKFLOW",
            title="Accounts have different authenticated route access",
            severity="MEDIUM",
            confidence="MEDIUM",
            score=62,
            status="NEEDS_MANUAL_VALIDATION",
            why="One account captured authenticated routes that the other account did not. This may be normal workflow drift, role difference, or a useful authorization test map.",
            account_a_evidence=[r for r in only_a[:10]],
            account_b_evidence=[r for r in only_b[:10]],
            differing_values=interesting_only[:15],
            validation_steps=[
                "Replay the missing-route request with the other account only if the action is read-only or harmless.",
                "Check whether missing access is expected because of role, profile state, locale, feature flag, or test data.",
                "If lower-privileged Account B can access Account A-only private functionality, save request/response evidence.",
            ],
            false_positive_checks=[
                "Different browsing paths often create different route sets; recapture the same workflow with both accounts before reporting.",
                "Static JS/CSS route differences are not vulnerabilities by themselves.",
            ],
            safety_notes=["Do not replay state-changing account-management requests without a harmless test scenario."],
        )
        leads.append(lead)
        _write_lead_evidence(evidence_dir, lead)
        counter += 1

    token_routes = []
    for route, records in list(a_by_route.items()) + list(b_by_route.items()):
        if re.search(r"nonce|csrf|xsrf|token|session|auth", route, re.I):
            token_routes.extend(_record_signature(r) for r in records[:3])
    if token_routes:
        lead = AccountLead(
            id=_lead_id(counter),
            category="TOKEN/SESSION",
            title="Captured nonce/token/session endpoints for freshness checks",
            severity="LOW",
            confidence="HIGH",
            score=38,
            status="INFO",
            why="Token and nonce routes are present. They are usually expected, but they tell you which requests need fresh per-account tokens before validation.",
            account_a_evidence=token_routes[:15],
            validation_steps=[
                "Before IDOR or business-logic testing, recapture a fresh nonce/token for the account used in Burp Repeater.",
                "If a token from Account A is accepted with Account B cookies, validate whether it is truly cross-account reusable or simply public/non-sensitive.",
            ],
            false_positive_checks=["Many WordPress/nonces are action freshness tokens, not authorization boundaries by themselves."],
            safety_notes=["Do not brute-force, harvest, or reuse real user session tokens."],
        )
        leads.append(lead)
        _write_lead_evidence(evidence_dir, lead)

    severity_counts = Counter(lead.severity.lower() for lead in leads)
    return {
        "tool": "BountyForge Account Compare",
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "account_a": {"root": str(a_root), "source": str(a_path) if a_path else "", "records": len(a_records)},
        "account_b": {"root": str(b_root), "source": str(b_path) if b_path else "", "records": len(b_records)},
        "output_dir": str(out),
        "summary": {
            "total": len(leads),
            "critical": severity_counts.get("critical", 0),
            "high": severity_counts.get("high", 0),
            "medium": severity_counts.get("medium", 0),
            "low": severity_counts.get("low", 0),
            "shared_routes": len(set(a_by_route) & set(b_by_route)),
            "account_a_only_routes": len(set(a_by_route) - set(b_by_route)),
            "account_b_only_routes": len(set(b_by_route) - set(a_by_route)),
        },
        "leads": [asdict(lead) for lead in sorted(leads, key=lambda x: (-x.score, x.id))],
    }


def _write_lead_evidence(evidence_dir: Path, lead: AccountLead) -> None:
    path = evidence_dir / f"{lead.id}.md"
    lines = [
        f"# {lead.id} - {lead.title}",
        "",
        f"Severity: {lead.severity}",
        f"Confidence: {lead.confidence}",
        f"Status: {lead.status}",
        "",
        "## Why",
        lead.why,
        "",
        "## Account A Evidence",
        *[f"- {item}" for item in lead.account_a_evidence],
        "",
        "## Account B Evidence",
        *[f"- {item}" for item in lead.account_b_evidence],
        "",
        "## Differing Values",
        *[f"- {item}" for item in lead.differing_values],
        "",
        "## Validation Steps",
        *[f"{idx}. {item}" for idx, item in enumerate(lead.validation_steps, 1)],
        "",
        "## False Positive Checks",
        *[f"- {item}" for item in lead.false_positive_checks],
        "",
        "## Safety Notes",
        *[f"- {item}" for item in lead.safety_notes],
        "",
    ]
    path.write_text("\n".join(lines), encoding="utf-8")


def save_account_compare(result: Dict[str, Any]) -> Tuple[Path, Path]:
    out = Path(result["output_dir"]).expanduser()
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = out / f"account_compare_{stamp}.json"
    md_path = out / f"account_compare_{stamp}.md"
    json_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    md_path.write_text(_render_markdown(result), encoding="utf-8")
    return json_path, md_path


def _render_markdown(result: Dict[str, Any]) -> str:
    summary = result.get("summary", {})
    lines = [
        "# BountyForge Account Compare Report",
        "",
        f"Generated: {result.get('generated_at')}",
        f"Account A: {result.get('account_a', {}).get('root')} ({result.get('account_a', {}).get('records')} records)",
        f"Account B: {result.get('account_b', {}).get('root')} ({result.get('account_b', {}).get('records')} records)",
        "",
        "## Summary",
        "",
        f"- Leads: {summary.get('total', 0)}",
        f"- High: {summary.get('high', 0)}",
        f"- Medium: {summary.get('medium', 0)}",
        f"- Low: {summary.get('low', 0)}",
        f"- Shared routes: {summary.get('shared_routes', 0)}",
        f"- Account A only routes: {summary.get('account_a_only_routes', 0)}",
        f"- Account B only routes: {summary.get('account_b_only_routes', 0)}",
        "",
    ]
    for lead in result.get("leads", []):
        lines.extend([
            f"## {lead.get('id')} - {lead.get('title')}",
            "",
            f"Severity: {lead.get('severity')}  ",
            f"Confidence: {lead.get('confidence')}  ",
            f"Score: {lead.get('score')}  ",
            f"Status: {lead.get('status')}",
            "",
            lead.get("why", ""),
            "",
            "### Account A Evidence",
            *[f"- {item}" for item in lead.get("account_a_evidence", [])[:8]],
            "",
            "### Account B Evidence",
            *[f"- {item}" for item in lead.get("account_b_evidence", [])[:8]],
            "",
            "### Differing Values",
            *[f"- {item}" for item in lead.get("differing_values", [])[:12]],
            "",
            "### Validation Steps",
            *[f"{idx}. {item}" for idx, item in enumerate(lead.get("validation_steps", []), 1)],
            "",
            "### False Positive Checks",
            *[f"- {item}" for item in lead.get("false_positive_checks", [])],
            "",
            "### Safety Notes",
            *[f"- {item}" for item in lead.get("safety_notes", [])],
            "",
        ])
    if not result.get("leads"):
        lines.extend([
            "No strong two-account differences were found.",
            "",
            "Try capturing the exact same authenticated workflow with both accounts, including API responses.",
        ])
    return "\n".join(lines)
