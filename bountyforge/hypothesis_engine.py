#!/usr/bin/env python3
"""
BountyForge local hypothesis engine.

Turns existing recon and JavaScript analysis artifacts into a prioritized,
human-reviewable testing queue. This is intentionally deterministic: it does
not execute payloads or call an LLM, and every hypothesis keeps its evidence,
false-positive checks, and HackTricks references visible.
"""

import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .hacktricks_kb import _clean_cue_text, search_kb
from .cve_kb import suggest_cves_from_artifacts
from .burp import _asset_filter_bucket, load_burp_records


REDIRECT_PARAM_RE = re.compile(
    r"(?:redirect(?:_uri|url)?|return(?:_url|url|to)?|next|continue|callback(?:url)?|url|uri|dest|destination|relaystate)=",
    re.I,
)
# Broad matcher retained for categorized recon endpoint files. Burp traffic
# uses the stricter field/path matchers below to avoid static-asset noise.
OBJECT_ID_RE = re.compile(
    r"(?:/|[?&])(?:user|account|customer|order|invoice|profile|ticket|case|subscription|asset|file|document|id)"
    r"(?:s)?(?:/|=|Id=|ID=|_id=)",
    re.I,
)
OBJECT_FIELD_RE = re.compile(
    r"^(?:id|uuid|(?:user|account|customer|order|invoice|profile|ticket|case|subscription|file|document|tenant|org)(?:[_-]?id)?)$",
    re.I,
)
OBJECT_PATH_RE = re.compile(
    r"/(?:users?|accounts?|customers?|orders?|invoices?|profiles?|tickets?|cases?|subscriptions?|files?|documents?|tenants?|orgs?)"
    r"/(?:\d+|[0-9a-f]{8,}|[A-Za-z0-9_-]{12,})(?:/|\?|$)",
    re.I,
)
PASSIVE_SCRIPT_RE = re.compile(r"\.(?:js|mjs|cjs|map)(?:[?#]|$)", re.I)
UPLOAD_RE = re.compile(r"/(?:upload|import|attachment|file|files|media|image)(?:/|\b|\?)", re.I)
AUTH_RE = re.compile(r"(login|logout|auth|oauth|saml|token|session|password|reset|mfa|2fa|verify|account)", re.I)
GRAPHQL_RE = re.compile(r"/graphql\b|[?&]query=", re.I)
ADMIN_RE = re.compile(r"/(?:admin|manage|dashboard|console|panel|staff|internal|secure)(?:/|\b|\?)", re.I)
API_RE = re.compile(r"/api/|/v\d+/|/rest/|/graphql\b", re.I)
HIDDEN_PARAM_RISK_RE = re.compile(r"redirect|return|callback|url|uri|token|debug|admin|auth|key|secret|file|path|id|user|account|tenant|query|search", re.I)
HIDDEN_PARAM_NOISE = {
    "classname", "class", "children", "child", "parent", "props", "prop",
    "style", "styles", "theme", "color", "size", "width", "height", "label",
    "title", "text", "value", "values", "type", "types", "component",
    "components", "element", "node", "nodes", "render", "default", "option",
    "options", "config", "configs", "enabled", "disabled", "visible",
    "hidden", "selected", "active", "index", "item", "items", "data",
}


def _is_internal_postmessage_scheduler_text(text: str) -> bool:
    lowered = text.lower()
    markers = [
        "setimmediate$",
        "setimmediate=function",
        "messagechannel",
        "port1.onmessage",
        "port2.postmessage",
        "postmessage(o+e",
        "postmessage(\"\",\"*\")",
        "postmessage('', '*')",
        "attachevent(\"onmessage\"",
        "addeventlistener(\"message\",p",
        "addeventlistener('message',p",
    ]
    return any(marker in lowered for marker in markers)


@dataclass
class Hypothesis:
    id: str
    category: str
    title: str
    severity: str
    confidence: str
    score: int
    status: str
    why: str
    evidence: List[str] = field(default_factory=list)
    validation_steps: List[str] = field(default_factory=list)
    false_positive_checks: List[str] = field(default_factory=list)
    report_evidence: List[str] = field(default_factory=list)
    hacktricks_queries: List[str] = field(default_factory=list)
    hacktricks_refs: List[Dict[str, str]] = field(default_factory=list)
    artifacts: List[str] = field(default_factory=list)


def _read_lines(path: Path, limit: Optional[int] = None) -> List[str]:
    if not path.exists() or not path.is_file():
        return []
    lines = [line.rstrip("\n") for line in path.read_text(encoding="utf-8", errors="ignore").splitlines()]
    lines = [line for line in lines if line.strip()]
    return lines[:limit] if limit else lines


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return None


def _latest(paths: Iterable[Path]) -> Optional[Path]:
    paths = [p for p in paths if p.exists() and p.is_file()]
    if not paths:
        return None
    return max(paths, key=lambda p: p.stat().st_mtime)


def _artifact_root(target: Path) -> Tuple[Path, Path]:
    target = Path(target).expanduser()
    if target.is_file():
        if target.name.startswith("bountyforge_") and target.suffix == ".json":
            js_dir = target.parent
            return js_dir.parent, js_dir
        return target.parent, target.parent / "js_analysis"
    if target.name == "js_analysis":
        return target.parent, target
    return target, target / "js_analysis"


def _first(items: Iterable[str], limit: int = 5, width: int = 180) -> List[str]:
    out = []
    seen = set()
    for item in items:
        item = str(item).strip()
        if not item or item in seen:
            continue
        seen.add(item)
        out.append(_clean_cue_text(item, width))
        if len(out) >= limit:
            break
    return out


def _as_findings(report: Any) -> List[Dict[str, Any]]:
    if not isinstance(report, dict):
        return []
    findings = report.get("findings")
    if isinstance(findings, list):
        return [f for f in findings if isinstance(f, dict)]
    results = report.get("results")
    if isinstance(results, list):
        return [f for f in results if isinstance(f, dict)]
    return []


def _latest_js_report(js_dir: Path) -> Tuple[Optional[Path], List[Dict[str, Any]]]:
    # The jshunter_ names are reports written before the rename.
    report_path = _latest(js_dir.glob("bountyforge_*.json")) or _latest(js_dir.glob("jshunter_*.json"))
    if not report_path:
        report_path = _latest(js_dir.glob("checkpoint_bountyforge_*.json")) or _latest(js_dir.glob("checkpoint_jshunter_*.json"))
    report = _load_json(report_path) if report_path else None
    return report_path, _as_findings(report)


def _latest_text(js_dir: Path, pattern: str, limit: int = 5000) -> Tuple[Optional[Path], List[str]]:
    path = _latest(js_dir.glob(pattern))
    return path, _read_lines(path, limit=limit) if path else []


def _endpoint_lines(root: Path) -> Dict[str, List[str]]:
    names = [
        "api_endpoints_clean.txt", "api_endpoints.txt",
        "auth_endpoints_clean.txt", "auth_endpoints.txt",
        "admin_endpoints_clean.txt", "admin_endpoints.txt",
        "param_urls_clean.txt", "param_urls.txt",
        "sensitive_files.txt", "hidden_param_urls.txt",
    ]
    return {name: _read_lines(root / name, limit=3000) for name in names}


def _confidence_from_score(score: int) -> str:
    if score >= 85:
        return "HIGH"
    if score >= 65:
        return "MEDIUM"
    if score >= 40:
        return "LOW"
    return "INFO"


def _severity_from_score(score: int) -> str:
    if score >= 90:
        return "CRITICAL"
    if score >= 70:
        return "HIGH"
    if score >= 45:
        return "MEDIUM"
    return "LOW"


def _add_refs(hypotheses: List[Hypothesis], kb: Optional[Dict[str, Any]], refs_per_query: int = 2) -> None:
    if not kb:
        return
    for hyp in hypotheses:
        seen = set()
        refs = []
        for query in hyp.hacktricks_queries[:4]:
            try:
                matches = search_kb(kb, query, limit=refs_per_query)
            except Exception:
                matches = []
            for page in matches:
                path = page.get("path", "")
                if not path or path in seen:
                    continue
                seen.add(path)
                refs.append({
                    "title": _clean_cue_text(page.get("title", path), 120),
                    "path": path,
                    "category": page.get("category", ""),
                })
                if len(refs) >= 6:
                    break
            if len(refs) >= 6:
                break
        hyp.hacktricks_refs = refs


def _next_id(prefix: str, counters: Counter) -> str:
    counters[prefix] += 1
    return f"{prefix}-{counters[prefix]:03d}"


def _dom_hypotheses(findings: List[Dict[str, Any]], report_path: Optional[Path], counters: Counter) -> List[Hypothesis]:
    buckets: Dict[str, Dict[str, Any]] = {}
    for result in findings:
        url = result.get("url", "")
        flows = result.get("dom_xss", {}).get("flows", []) if isinstance(result.get("dom_xss"), dict) else []
        for flow in flows:
            source = str(flow.get("source", ""))
            sink = str(flow.get("sink", ""))
            ctx = " ".join(str(flow.get(k, "")) for k in ("source_context", "sink_context", "context"))
            text = f"{source} {sink} {ctx}".lower()
            if source == "postMessage handler" and sink == "postMessage" and _is_internal_postmessage_scheduler_text(text):
                continue
            if "postmessage" in text or "message" in source.lower():
                key = "postmessage-navigation"
            elif "location." in text or "urlsearchparams" in text or "window.name" in text or "localstorage" in text:
                key = "client-side-navigation"
            else:
                key = "dom-source-sink"
            item = buckets.setdefault(key, {"examples": [], "origins": 0, "no_origin": 0, "sinks": Counter(), "sources": Counter()})
            item["sinks"][sink] += 1
            item["sources"][source] += 1
            origin_present = bool(re.search(r"event\.origin|\.origin|allowedorigin|trustedorigin", ctx, re.I))
            item["origins"] += 1 if origin_present else 0
            item["no_origin"] += 0 if origin_present else 1
            if len(item["examples"]) < 8:
                item["examples"].append(f"{source} -> {sink} | {url}")

    hypotheses = []
    for key, data in buckets.items():
        score = 72 if key == "postmessage-navigation" else 55
        if data["no_origin"] and key == "postmessage-navigation":
            score += 12
        if any("innerhtml" in sink.lower() or "eval" in sink.lower() for sink in data["sinks"]):
            score += 10
        if any("window.open" in sink.lower() or "location" in sink.lower() for sink in data["sinks"]):
            score += 6
        title = {
            "postmessage-navigation": "postMessage handler may trust attacker-controlled messages",
            "client-side-navigation": "URL-controlled client-side navigation needs reachability validation",
            "dom-source-sink": "DOM source-to-sink flow needs browser validation",
        }[key]
        fp_checks = [
            "Confirm the source is attacker-controlled on a reachable page, not only framework routing.",
            "Check whether sanitization, URL allowlists, or trusted-origin checks occur before the sink.",
            "Reject if the sink only rewrites same-origin routes or normalized paths with no security impact.",
        ]
        if key == "postmessage-navigation":
            fp_checks.insert(0, "Inspect the handler for strict event.origin validation and exact expected message schema.")
        hypotheses.append(Hypothesis(
            id=_next_id("DOM", counters),
            category="DOM XSS / Client-side navigation",
            title=title,
            severity=_severity_from_score(score),
            confidence=_confidence_from_score(score),
            score=score,
            status="NEEDS_MANUAL_VALIDATION",
            why="BountyForge found browser-controllable sources flowing toward navigation or DOM sinks.",
            evidence=_first(data["examples"], 8),
            validation_steps=[
                "Open the owning page in a browser profile with DevTools console and preserve logs enabled.",
                "Use a harmless marker value first and confirm the exact source reaches the sink.",
                "For postMessage, send a benign message from a different origin and observe whether the handler accepts it.",
                "Only escalate to security-impact proof after confirming reachability, scope, and rules of engagement.",
            ],
            false_positive_checks=fp_checks,
            report_evidence=[
                "Affected URL and JavaScript file.",
                "Source, sink, and surrounding code context.",
                "Browser proof that attacker-controlled input reaches the sink.",
                "Impact proof such as cross-origin navigation, token leakage path, or script execution where allowed.",
            ],
            hacktricks_queries=["DOM XSS postMessage", "postMessage vulnerabilities", "DOM XSS location.href", "client side path traversal"],
            artifacts=[str(report_path)] if report_path else [],
        ))
    return hypotheses


def _secret_hypotheses(secret_lines: List[str], secret_path: Optional[Path], counters: Counter) -> List[Hypothesis]:
    if not secret_lines:
        return []
    types = Counter()
    high_examples = []
    low_examples = []
    for line in secret_lines:
        m = re.match(r"\[(?P<sev>[^\]]+)\]\s+(?P<typ>[^|]+)", line)
        if m:
            typ = m.group("typ").strip()
            types[typ] += 1
            if m.group("sev").upper() in {"CRITICAL", "HIGH"} and len(high_examples) < 8:
                high_examples.append(line)
            elif len(low_examples) < 5:
                low_examples.append(line)
    score = 80 if high_examples else 42
    if any("private key" in t.lower() or "token" in t.lower() or "secret" in t.lower() for t in types):
        score += 8
    top = ", ".join(f"{name}({count})" for name, count in types.most_common(5)) or f"{len(secret_lines)} raw lines"
    return [Hypothesis(
        id=_next_id("SEC", counters),
        category="Secret exposure",
        title="Client-side JavaScript contains secret-like values requiring ownership validation",
        severity=_severity_from_score(score),
        confidence=_confidence_from_score(score),
        score=score,
        status="VALIDATION_READY",
        why=f"Secret scanner produced {len(secret_lines)} lines. Top classes: {top}.",
        evidence=_first(high_examples or low_examples or secret_lines, 8),
        validation_steps=[
            "Identify whether the value is a real credential, public identifier, test token, or framework string.",
            "Validate ownership safely through provider metadata or non-invasive status checks; do not use the secret.",
            "Check whether the credential is current, scoped, and exposed from an in-scope asset.",
            "Prepare a report with redacted value, exact URL, line/context, and recommended rotation.",
        ],
        false_positive_checks=[
            "Reject UI labels, translation strings, route names, config keys, and example placeholders.",
            "Reject vendor challenge scripts or intentionally public client-side keys unless impact is proven.",
            "Reject duplicate values already known as public documentation or non-sensitive IDs.",
        ],
        report_evidence=[
            "Exact public URL serving the value.",
            "Credential type and provider-specific validation result.",
            "Scope/permission impact without performing unauthorized actions.",
            "Redaction and rotation recommendation.",
        ],
        hacktricks_queries=["secret leakage", "credential exposure", "api key leak", "source code review secrets"],
        artifacts=[str(secret_path)] if secret_path else [],
    )]


def _sourcemap_hypotheses(lines: List[str], path: Optional[Path], counters: Counter) -> List[Hypothesis]:
    if not lines:
        return []
    score = 64
    if len(lines) >= 20:
        score += 8
    return [Hypothesis(
        id=_next_id("MAP", counters),
        category="Source map disclosure",
        title="Public source maps may expose original source, endpoints, and hidden logic",
        severity=_severity_from_score(score),
        confidence=_confidence_from_score(score),
        score=score,
        status="VALIDATION_READY",
        why=f"BountyForge found {len(lines)} source-map references.",
        evidence=_first(lines, 10),
        validation_steps=[
            "Fetch the map with a normal GET and confirm HTTP 200 plus JSON source-map structure.",
            "Check whether sourcesContent or recovered files expose non-minified source, comments, endpoints, or secrets.",
            "Correlate recovered source with hidden params, auth logic, API routes, or debug features.",
            "Report only if disclosure creates meaningful security impact under the program rules.",
        ],
        false_positive_checks=[
            "404/403 maps are not findings.",
            "Maps containing only third-party library source are usually informational.",
            "A sourceMappingURL comment alone is not impact unless the map is retrievable or reconstructable.",
        ],
        report_evidence=[
            "Map URL and HTTP status.",
            "Recovered sensitive source excerpts, endpoints, or secrets with minimal quoting.",
            "Security impact chain from recovered source to testable behavior.",
        ],
        hacktricks_queries=["source map disclosure", "javascript source code review", "client side source disclosure"],
        artifacts=[str(path)] if path else [],
    )]


def _hidden_param_hypotheses(param_lines: List[str], reflection_lines: List[str], param_path: Optional[Path], counters: Counter) -> List[Hypothesis]:
    if not param_lines and not reflection_lines:
        return []
    filtered_params = []
    for line in param_lines:
        name = re.split(r"\s+", line.strip(), maxsplit=1)[0].strip().lower()
        count_match = re.search(r"count=(\d+)", line)
        count = int(count_match.group(1)) if count_match else 0
        if name in HIDDEN_PARAM_NOISE:
            continue
        if count > 2000 and not HIDDEN_PARAM_RISK_RE.search(name):
            continue
        filtered_params.append(line)
    param_lines = filtered_params
    if not param_lines and not reflection_lines:
        return []
    risky = []
    for line in param_lines:
        name = re.split(r"\s+", line.strip(), maxsplit=1)[0].strip().lower()
        if HIDDEN_PARAM_RISK_RE.search(name):
            risky.append(line)
    score = 58 + min(len(risky), 10)
    if reflection_lines:
        score += 18
    return [Hypothesis(
        id=_next_id("PAR", counters),
        category="Hidden parameter mining",
        title="JavaScript variable names suggest hidden parameters worth benign probing",
        severity=_severity_from_score(score),
        confidence=_confidence_from_score(score),
        score=score,
        status="VALIDATION_READY",
        why=f"Found {len(param_lines)} candidate parameters and {len(reflection_lines)} benign marker reflections.",
        evidence=_first(reflection_lines or risky or param_lines, 10),
        validation_steps=[
            "Start with benign marker probes only and compare response status, length, cache behavior, and reflection.",
            "Prioritize parameters containing redirect, url, callback, token, debug, admin, auth, file, or path.",
            "If reflected, test context safely: HTML text, attribute, script, JSON, or redirect target.",
            "Promote only parameters with a confirmed behavioral difference or security boundary impact.",
        ],
        false_positive_checks=[
            "Reject parameters that are accepted but ignored with no response difference.",
            "Reject pure analytics/tracking params unless they influence security-sensitive behavior.",
            "Reject reflections that are safely encoded and have no exploitable context.",
        ],
        report_evidence=[
            "Original JS variable/property source.",
            "Probe URL with harmless marker.",
            "Before/after response difference or reflection context.",
            "Impact validation if the parameter controls redirect, auth, file, or rendering behavior.",
        ],
        hacktricks_queries=["hidden parameter xss", "parameter discovery", "DOM XSS reflected parameter", "open redirect parameter"],
        artifacts=[str(param_path)] if param_path else [],
    )]


def _endpoint_hypotheses(root: Path, endpoint_map: Dict[str, List[str]], counters: Counter) -> List[Hypothesis]:
    all_lines = []
    for lines in endpoint_map.values():
        all_lines.extend(lines)
    hypotheses: List[Hypothesis] = []

    categories = [
        ("API", "API / object access control", API_RE, 60, "API endpoints may expose object-level authorization gaps", ["api idor authorization", "broken access control api", "graphql idor"]),
        ("IDOR", "IDOR / BOLA candidate", OBJECT_ID_RE, 70, "Endpoints contain object/account/customer identifiers worth two-account validation", ["idor", "broken object level authorization", "access control"]),
        ("AUTH", "Auth/session/account workflow", AUTH_RE, 58, "Auth endpoints can chain into reset, token, session, OAuth, or account takeover tests", ["account takeover", "oauth", "password reset vulnerabilities", "jwt"]),
        ("REDIR", "Redirect/SSRF parameter candidate", REDIRECT_PARAM_RE, 62, "URL-like parameters can create open redirect, OAuth abuse, SSRF, or client-side navigation bugs", ["open redirect", "ssrf url bypass", "oauth redirect_uri"]),
        ("UPLOAD", "Upload/import/file handling candidate", UPLOAD_RE, 64, "Upload or file endpoints can expose extension, parser, content-type, or storage bypasses", ["file upload bypass", "unrestricted file upload", "polyglot upload"]),
        ("GQL", "GraphQL endpoint candidate", GRAPHQL_RE, 66, "GraphQL endpoints need introspection, auth, batching, and object access review", ["graphql introspection", "graphql idor", "graphql batching"]),
        ("ADMIN", "Admin/internal route candidate", ADMIN_RE, 54, "Admin/internal routes need auth boundary and cache/indexing validation", ["admin bypass", "authorization bypass", "forced browsing"]),
    ]
    for prefix, category, regex, base_score, why, queries in categories:
        matches = [line for line in all_lines if regex.search(line)]
        if not matches:
            continue
        score = base_score + min(len(matches) // 10, 12)
        hypotheses.append(Hypothesis(
            id=_next_id(prefix, counters),
            category=category,
            title=why,
            severity=_severity_from_score(score),
            confidence=_confidence_from_score(score),
            score=score,
            status="PENDING",
            why=f"Matched {len(matches)} URLs from recon categories.",
            evidence=_first(matches, 10),
            validation_steps=[
                "Confirm every URL is in scope and reachable before testing.",
                "Use low-rate GET/HEAD or normal browser navigation first to understand behavior.",
                "Validate with two accounts or unauthenticated/authenticated comparisons when authorization is involved.",
                "Save request, response, status, headers, and screenshots for any behavior difference.",
            ],
            false_positive_checks=[
                "Reject static assets, public documentation, redirects to login with no bypass, and duplicate routes.",
                "Reject scanner-only matches when the endpoint is unreachable or always returns generic content.",
                "Reject impact claims until an authorization, data exposure, state change, or redirect boundary is proven.",
            ],
            report_evidence=[
                "Affected endpoint list.",
                "Authorization state used for each request.",
                "Expected vs actual access or behavior difference.",
                "Business/security impact under the bounty program rules.",
            ],
            hacktricks_queries=queries,
            artifacts=[str(root / name) for name, lines in endpoint_map.items() if lines],
        ))
    return hypotheses


def _exploit_indicator_hypotheses(js_dir: Path, counters: Counter) -> List[Hypothesis]:
    path = _latest(js_dir.glob("exploit_findings_*.json"))
    data = _load_json(path) if path else None
    findings = data.get("findings", []) if isinstance(data, dict) else []
    if not findings:
        return []
    buckets: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for finding in findings:
        vt = str(finding.get("vuln_type") or finding.get("title") or "indicator")
        buckets[vt[:80]].append(finding)
    hypotheses = []
    for vuln_type, items in sorted(buckets.items(), key=lambda item: -len(item[1]))[:10]:
        sev_counts = Counter(str(i.get("severity", "LOW")).upper() for i in items)
        top_sev = "HIGH" if sev_counts["HIGH"] or sev_counts["CRITICAL"] else "MEDIUM" if sev_counts["MEDIUM"] else "LOW"
        score = {"CRITICAL": 82, "HIGH": 74, "MEDIUM": 55, "LOW": 35}.get(top_sev, 40) + min(len(items), 10)
        examples = []
        for item in items[:8]:
            examples.append(f"{item.get('title', vuln_type)} | {item.get('file', '')} | line {item.get('line', '?')}")
        hypotheses.append(Hypothesis(
            id=_next_id("IND", counters),
            category="Exploit indicator",
            title=f"Pattern engine flagged {vuln_type}",
            severity=_severity_from_score(score),
            confidence=_confidence_from_score(score),
            score=score,
            status="NEEDS_MANUAL_VALIDATION",
            why=f"{len(items)} static indicator(s) of this class were detected.",
            evidence=_first(examples, 8),
            validation_steps=[
                "Open the exact source context and verify this is application logic, not a third-party library or UI text.",
                "Confirm attacker control over the input path and security-sensitive effect at the sink.",
                "Use the least intrusive reproduction that proves impact without damaging data or services.",
            ],
            false_positive_checks=[
                "Reject framework internals, dead code, comments, minified libraries, and values not reachable by users.",
                "Reject findings that lack both attacker-controlled input and a security-sensitive sink.",
            ],
            report_evidence=[
                "Exact source context.",
                "Reachability path.",
                "Safe reproduction and impact proof.",
            ],
            hacktricks_queries=[vuln_type, f"{vuln_type} methodology", "web vulnerability methodology"],
            artifacts=[str(path)] if path else [],
        ))
    return hypotheses


def _cve_hypotheses(root: Path, cve_kb: Optional[Dict[str, Any]], counters: Counter) -> List[Hypothesis]:
    if not cve_kb:
        return []
    try:
        matches = suggest_cves_from_artifacts(root, cve_kb, limit=20)
    except Exception:
        return []
    hypotheses = []
    for match in matches:
        score = 55 + min(int(match.get("match_score", 0)) // 3, 35)
        if match.get("source") == "local-CVEs":
            score += 5
        severity = match.get("severity") or _severity_from_score(score)
        refs = []
        for ref in match.get("references", [])[:4]:
            url = ref.get("url")
            if url:
                refs.append(url)
        affected = []
        for item in match.get("affected", [])[:4]:
            product = " ".join(str(x) for x in (item.get("vendor"), item.get("product")) if x).strip()
            versions = ", ".join(item.get("versions", [])[:4])
            if product or versions:
                affected.append(f"{product} {versions}".strip())
        evidence = [
            f"{match.get('id')} | {match.get('title')}",
            f"severity={match.get('severity') or 'unknown'} cvss={match.get('cvss') or 'unknown'} source={match.get('source')}",
        ]
        evidence.extend(match.get("match_reasons", [])[:5])
        evidence.extend(affected[:4])
        hypotheses.append(Hypothesis(
            id=_next_id("CVE", counters),
            category="CVE intelligence",
            title=f"Check applicability of {match.get('id')} - {match.get('title')}",
            severity=severity if severity in {"CRITICAL", "HIGH", "MEDIUM", "LOW"} else _severity_from_score(score),
            confidence=_confidence_from_score(score),
            score=score,
            status="NEEDS_VERSION_CONFIRMATION",
            why="A local CVE knowledge-base entry matched products, vendors, titles, or technologies observed in recon artifacts.",
            evidence=_first(evidence, 10),
            validation_steps=[
                "Confirm the product and exact version from headers, app UI, package files, source maps, docs, or authenticated admin pages.",
                "Read the vendor advisory and patch range before attempting any reproduction.",
                "Prefer non-invasive version/applicability checks first; do not run PoC code against third-party systems without explicit permission.",
                "If applicable, create a scoped proof that demonstrates impact safely and avoids service disruption.",
            ],
            false_positive_checks=[
                "Reject if the matched product term is generic or only appears in an unrelated URL/path.",
                "Reject if the target version is patched, the vulnerable component is not installed, or the vulnerable feature is disabled.",
                "Reject local-only or authenticated CVEs when the required access/prerequisites do not apply to your test context.",
            ],
            report_evidence=[
                "Product/version proof from the target.",
                "CVE advisory link, affected version range, CVSS/CWE.",
                "Safe reproduction evidence or reasoned applicability proof.",
                "Remediation: upgrade version, disable feature, or apply vendor patch.",
            ],
            hacktricks_queries=[
                match.get("title", ""),
                "cve exploitation methodology",
                "vulnerability validation methodology",
            ],
            artifacts=[match.get("path", "")],
        ))
    return hypotheses


def _burp_hypotheses(root: Path, counters: Counter) -> Tuple[Optional[Path], List[Hypothesis]]:
    path, records = load_burp_records(root)
    if not records:
        return path, []

    buckets: Dict[str, Dict[str, Any]] = {}
    for rec in records:
        method = str(rec.get("method") or "").upper()
        url = str(rec.get("url") or "")
        path_part = str(rec.get("path") or "")
        params = [str(p) for p in rec.get("params", [])]
        json_keys = [str(k) for k in rec.get("json_keys", [])]
        names = params + [k.split(".")[-1] for k in json_keys]
        evidence = f"{method} {rec.get('status')} {url}"

        asset_bucket, _asset_reason = _asset_filter_bucket(rec)
        if asset_bucket != "actionable" or PASSIVE_SCRIPT_RE.search(path_part):
            continue

        object_names = [name for name in names if OBJECT_FIELD_RE.fullmatch(name)]
        if object_names or OBJECT_PATH_RE.search(path_part):
            item = buckets.setdefault("idor", {"examples": [], "count": 0})
            item["count"] += 1
            if len(item["examples"]) < 10:
                signal = ", ".join(_first(object_names, 5, width=60)) or "identifier in object path"
                item["examples"].append(f"{evidence} | object fields: {signal}")

        if method in {"POST", "PUT", "PATCH", "DELETE"}:
            header_names = set((rec.get("request") or {}).get("headers", {}).keys())
            csrf_names = [n for n in names if re.search(r"csrf|xsrf|nonce|state", n, re.I)]
            if not csrf_names and not any("csrf" in h or "xsrf" in h for h in header_names):
                item = buckets.setdefault("csrf", {"examples": [], "count": 0})
                item["count"] += 1
                if len(item["examples"]) < 10:
                    item["examples"].append(evidence)

        if any(re.search(r"redirect|return|callback|url|uri|next|continue|dest|relaystate", name, re.I) for name in names):
            item = buckets.setdefault("redirect", {"examples": [], "count": 0})
            item["count"] += 1
            if len(item["examples"]) < 10:
                signal = ", ".join(n for n in names if re.search(r"redirect|return|callback|url|uri|next|continue|dest|relaystate", n, re.I))
                item["examples"].append(f"{evidence} | redirect-like fields: {_clean_cue_text(signal, 120)}")

        if rec.get("upload_fields") or UPLOAD_RE.search(url):
            item = buckets.setdefault("upload", {"examples": [], "count": 0})
            item["count"] += 1
            if len(item["examples"]) < 10:
                fields = ", ".join(rec.get("upload_fields", [])) or "upload-like endpoint"
                item["examples"].append(f"{evidence} | {fields}")

        if rec.get("graphql_operations") or "/graphql" in path_part.lower():
            item = buckets.setdefault("graphql", {"examples": [], "count": 0})
            item["count"] += 1
            if len(item["examples"]) < 10:
                ops = ", ".join(rec.get("graphql_operations", [])) or "graphql endpoint"
                item["examples"].append(f"{evidence} | {ops}")

        if AUTH_RE.search(url) or rec.get("has_auth_header"):
            item = buckets.setdefault("auth", {"examples": [], "count": 0})
            item["count"] += 1
            if len(item["examples"]) < 10:
                auth_bits = []
                if rec.get("has_auth_header"):
                    auth_bits.append("Authorization header")
                if rec.get("set_cookie"):
                    auth_bits.append("Set-Cookie")
                if rec.get("cookies"):
                    auth_bits.append("Cookie")
                item["examples"].append(f"{evidence} | {', '.join(auth_bits) or 'auth-like URL'}")

        response_preview = str((rec.get("response") or {}).get("body_preview", ""))
        if re.search(r"\b(?:access_token|refresh_token|id_token|api[_-]?key|secret|password)\b", response_preview, re.I):
            item = buckets.setdefault("sensitive-response", {"examples": [], "count": 0})
            item["count"] += 1
            if len(item["examples"]) < 10:
                item["examples"].append(evidence)

    templates = {
        "idor": (
            "Burp traffic contains object identifiers suitable for IDOR/BOLA validation",
            "Burp captured authenticated requests with user/account/order/file-style identifiers.",
            ["IDOR", "BOLA API authorization", "access control testing"],
            ["Use two authorized test accounts and replay only your own objects first.", "Change one identifier at a time and compare status, response length, and object ownership.", "Reject if the server enforces ownership or the identifier is non-security-sensitive."]
        ),
        "csrf": (
            "State-changing Burp requests may lack CSRF defenses",
            "Burp captured unsafe HTTP methods without obvious CSRF/XSRF/state tokens.",
            ["CSRF", "SameSite cookie bypass", "state changing request"],
            ["Confirm the request changes server-side state.", "Check SameSite, Origin/Referer validation, custom headers, and re-authentication requirements.", "Use a harmless profile/change setting in an authorized test account."]
        ),
        "redirect": (
            "Burp traffic contains redirect-like parameters",
            "Burp captured URL/return/callback-style parameters that may influence navigation or SSRF-like fetches.",
            ["open redirect", "SSRF URL parameter", "OAuth redirect_uri bypass"],
            ["Try benign same-origin and off-domain marker URLs where rules allow.", "Check allowlist normalization, double encoding, scheme-relative URLs, and OAuth state binding.", "Reject if the parameter is only stored/displayed or strictly allowlisted."]
        ),
        "upload": (
            "Burp traffic contains upload-capable endpoints",
            "Burp captured multipart/upload-like requests and fields.",
            ["file upload bypass", "unrestricted file upload", "content type bypass"],
            ["Use harmless files only and verify extension, MIME, magic bytes, and storage location checks.", "Check whether uploaded content is served back with executable or scriptable content type.", "Reject if files are private, transformed safely, or never served back."]
        ),
        "graphql": (
            "Burp traffic contains GraphQL operations",
            "Burp captured GraphQL endpoints or operations.",
            ["GraphQL vulnerabilities", "GraphQL IDOR", "GraphQL introspection"],
            ["Map queries/mutations and variables from Burp.", "Check introspection, authorization per object, batching, aliases, and excessive depth with safe limits.", "Reject if schema/operation access is properly scoped."]
        ),
        "auth": (
            "Burp traffic exposes auth/session workflows for validation",
            "Burp captured authentication, cookies, authorization headers, or session-setting responses.",
            ["authentication bypass", "session management", "OAuth vulnerabilities"],
            ["Map login/logout/reset/MFA/session refresh flows.", "Check session invalidation, token rotation, privilege changes, and stale sessions using owned accounts.", "Reject if tokens are scoped, short-lived, and invalidated correctly."]
        ),
        "sensitive-response": (
            "Burp responses contain sensitive-looking fields",
            "Burp response previews contained token/secret/password-like keys.",
            ["sensitive data exposure", "token leakage", "API response secrets"],
            ["Confirm the value is real and belongs to the authenticated test account.", "Check whether lower-privileged users can access it.", "Do not use leaked secrets; report exposure with minimal proof."]
        ),
    }

    hypotheses = []
    base_scores = {
        "idor": 68,
        "csrf": 58,
        "redirect": 62,
        "upload": 60,
        "graphql": 62,
        "auth": 50,
        "sensitive-response": 75,
    }
    for key, data in buckets.items():
        title, why, queries, steps = templates[key]
        score = base_scores[key] + min(data["count"], 5)
        hypotheses.append(Hypothesis(
            id=_next_id("BURP", counters),
            category="Burp traffic intelligence",
            title=title,
            severity=_severity_from_score(score),
            confidence=_confidence_from_score(score),
            score=score,
            status="NEEDS_MANUAL_VALIDATION",
            why=why,
            evidence=_first(data["examples"], 10),
            validation_steps=steps,
            false_positive_checks=[
                "Reject traffic outside the authorized scope or from third-party embedded services.",
                "Reject if the request is only static content, telemetry, or non-security-sensitive UI state.",
                "Validate with owned accounts and least-intrusive changes before attempting stronger proof.",
            ],
            report_evidence=[
                "Raw Burp request from burp_requests.jsonl.",
                "Before/after response comparison.",
                "Account/role used for validation and exact authorization boundary.",
                "Screenshots or response excerpts with sensitive values minimized.",
            ],
            hacktricks_queries=queries,
            artifacts=[str(path)] if path else [],
        ))
    return path, hypotheses


def generate_hypotheses(target: Path, kb: Optional[Dict[str, Any]] = None,
                        cve_kb: Optional[Dict[str, Any]] = None, max_items: int = 80) -> Dict[str, Any]:
    root, js_dir = _artifact_root(target)
    counters: Counter = Counter()
    report_path, findings = _latest_js_report(js_dir)
    secret_path, secret_lines = _latest_text(js_dir, "secrets_*.txt")
    sourcemap_path, sourcemap_lines = _latest_text(js_dir, "sourcemaps_*.txt")
    param_path, param_lines = _latest_text(js_dir, "hidden_params_*.txt")
    reflection_path, reflection_lines = _latest_text(js_dir, "hidden_param_reflections_*.txt")
    endpoint_map = _endpoint_lines(root)
    burp_path, burp_hyps = _burp_hypotheses(root, counters)

    hypotheses: List[Hypothesis] = []
    hypotheses.extend(burp_hyps)
    hypotheses.extend(_dom_hypotheses(findings, report_path, counters))
    hypotheses.extend(_secret_hypotheses(secret_lines, secret_path, counters))
    hypotheses.extend(_sourcemap_hypotheses(sourcemap_lines, sourcemap_path, counters))
    hypotheses.extend(_hidden_param_hypotheses(param_lines, reflection_lines, param_path, counters))
    hypotheses.extend(_endpoint_hypotheses(root, endpoint_map, counters))
    hypotheses.extend(_exploit_indicator_hypotheses(js_dir, counters))
    hypotheses.extend(_cve_hypotheses(root, cve_kb, counters))

    # Remove near-duplicate titles while keeping the strongest instance.
    best: Dict[Tuple[str, str], Hypothesis] = {}
    for hyp in hypotheses:
        key = (hyp.category.lower(), hyp.title.lower())
        if key not in best or hyp.score > best[key].score:
            best[key] = hyp
    hypotheses = sorted(best.values(), key=lambda h: (-h.score, h.category, h.id))[:max_items]
    _add_refs(hypotheses, kb)

    summary = Counter(h.severity for h in hypotheses)
    source_files = {
        "root": str(root),
        "js_analysis": str(js_dir),
        "report": str(report_path) if report_path else "",
        "secrets": str(secret_path) if secret_path else "",
        "sourcemaps": str(sourcemap_path) if sourcemap_path else "",
        "hidden_params": str(param_path) if param_path else "",
        "hidden_param_reflections": str(reflection_path) if reflection_path else "",
        "burp": str(burp_path) if burp_path else "",
    }
    return {
        "tool": "BountyForge Hypothesis Engine",
        "version": 1,
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "target": str(target),
        "source_files": source_files,
        "cve_kb": {
            "loaded": bool(cve_kb),
            "entries": len(cve_kb.get("entries", [])) if cve_kb else 0,
            "sources": cve_kb.get("sources", {}) if cve_kb else {},
        },
        "summary": {
            "total": len(hypotheses),
            "critical": summary.get("CRITICAL", 0),
            "high": summary.get("HIGH", 0),
            "medium": summary.get("MEDIUM", 0),
            "low": summary.get("LOW", 0),
        },
        "hypotheses": [asdict(h) for h in hypotheses],
    }


def render_markdown(result: Dict[str, Any]) -> str:
    lines = [
        "# BountyForge Hypothesis Queue",
        "",
        f"Generated: {result.get('generated_at')}",
        f"Target/artifact: `{result.get('target')}`",
        "",
        "## Summary",
        "",
    ]
    summary = result.get("summary", {})
    lines.append(
        f"- Total: {summary.get('total', 0)} | Critical: {summary.get('critical', 0)} | "
        f"High: {summary.get('high', 0)} | Medium: {summary.get('medium', 0)} | Low: {summary.get('low', 0)}"
    )
    lines.extend(["", "## Source Files", ""])
    for key, value in result.get("source_files", {}).items():
        if value:
            lines.append(f"- {key}: `{value}`")
    lines.extend(["", "## Queue", ""])
    for hyp in result.get("hypotheses", []):
        lines.append(f"### {hyp['id']} - {hyp['title']}")
        lines.append("")
        lines.append(f"- Category: {hyp['category']}")
        lines.append(f"- Severity: {hyp['severity']}")
        lines.append(f"- Confidence: {hyp['confidence']}")
        lines.append(f"- Score: {hyp['score']}")
        lines.append(f"- Status: {hyp['status']}")
        lines.append(f"- Why: {hyp['why']}")
        if hyp.get("evidence"):
            lines.append("")
            lines.append("Evidence:")
            for item in hyp["evidence"]:
                lines.append(f"- {item}")
        if hyp.get("validation_steps"):
            lines.append("")
            lines.append("Safe Validation:")
            for idx, step in enumerate(hyp["validation_steps"], 1):
                lines.append(f"{idx}. {step}")
        if hyp.get("false_positive_checks"):
            lines.append("")
            lines.append("False-Positive Checks:")
            for item in hyp["false_positive_checks"]:
                lines.append(f"- {item}")
        if hyp.get("report_evidence"):
            lines.append("")
            lines.append("Report Evidence To Save:")
            for item in hyp["report_evidence"]:
                lines.append(f"- {item}")
        if hyp.get("hacktricks_refs"):
            lines.append("")
            lines.append("HackTricks References:")
            for ref in hyp["hacktricks_refs"]:
                lines.append(f"- {ref.get('title')} - `{ref.get('path')}`")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def save_hypotheses(result: Dict[str, Any], output_dir: Optional[Path] = None) -> Tuple[Path, Path]:
    root = Path(result.get("source_files", {}).get("root") or ".").expanduser()
    out_dir = Path(output_dir).expanduser() if output_dir else root
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = out_dir / f"bountyforge_hypotheses_{ts}.json"
    md_path = out_dir / f"bountyforge_hypotheses_{ts}.md"
    json_path.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    md_path.write_text(render_markdown(result), encoding="utf-8")
    return json_path, md_path
