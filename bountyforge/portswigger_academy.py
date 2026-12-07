"""
PortSwigger Web Security Academy metadata and recommendation helpers.

The bundled data is extracted from the official all-labs page and stores lab
metadata only: category, difficulty, title, and URL. It does not copy lab
walkthrough content. Recommendations are deterministic and intended for
authorized validation planning.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional


DEFAULT_PORTSWIGGER_DATA_PATH = Path(__file__).with_name("data") / "portswigger_labs.json"
DEFAULT_PORTSWIGGER_PATTERNS_PATH = Path(__file__).with_name("data") / "portswigger_solution_patterns.json"


TOPIC_ALIASES = {
    "xss": "cross-site-scripting",
    "dom xss": "dom-based-vulnerabilities",
    "sqli": "sql-injection",
    "sql": "sql-injection",
    "csrf": "cross-site-request-forgery-csrf",
    "cors": "cross-origin-resource-sharing-cors",
    "xxe": "xml-external-entity-xxe-injection",
    "ssrf": "server-side-request-forgery-ssrf",
    "smuggling": "http-request-smuggling",
    "request smuggling": "http-request-smuggling",
    "cmd": "os-command-injection",
    "rce": "os-command-injection",
    "ssti": "server-side-template-injection",
    "traversal": "path-traversal",
    "idor": "access-control-vulnerabilities",
    "bola": "access-control-vulnerabilities",
    "auth": "authentication",
    "websocket": "websockets",
    "cache poisoning": "web-cache-poisoning",
    "cache deception": "web-cache-deception",
    "deserialization": "insecure-deserialization",
    "info disclosure": "information-disclosure",
    "business logic": "business-logic-vulnerabilities",
    "host header": "http-host-header-attacks",
    "oauth": "oauth-authentication",
    "upload": "file-upload-vulnerabilities",
    "jwt": "jwt",
    "prototype": "prototype-pollution",
    "graphql": "graphql-api-vulnerabilities",
    "race": "race-conditions",
    "nosql": "nosql-injection",
    "api": "api-testing",
    "llm": "web-llm-attacks",
}


SECURITY_CUES = {
    "sql-injection": ["sql", "sqli", "query", "search", "filter", "sort", "where", "database"],
    "cross-site-scripting": ["xss", "html", "innerhtml", "document.write", "script", "search", "q="],
    "dom-based-vulnerabilities": ["postmessage", "location.hash", "location.search", "document.write", "innerhtml", "web message"],
    "cross-site-request-forgery-csrf": ["csrf", "_csrf", "xsrf", "state-changing", "set-cookie", "sameSite"],
    "clickjacking": ["x-frame-options", "frame-ancestors", "iframe"],
    "cross-origin-resource-sharing-cors": ["access-control-allow-origin", "cors", "origin"],
    "xml-external-entity-xxe-injection": ["xml", "soap", "doctype", "entity"],
    "server-side-request-forgery-ssrf": ["url=", "uri=", "callback", "webhook", "fetch", "proxy", "avatar"],
    "http-request-smuggling": ["transfer-encoding", "content-length", "front-end", "proxy", "cdn"],
    "os-command-injection": ["cmd", "command", "ping", "host", "exec"],
    "server-side-template-injection": ["template", "render", "jinja", "twig", "freemarker", "velocity"],
    "path-traversal": ["file=", "path=", "download", "filename", "template", "image"],
    "access-control-vulnerabilities": ["user", "account", "order", "invoice", "tenant", "role", "admin", "id="],
    "authentication": ["login", "logout", "password", "reset", "mfa", "2fa", "verify", "session"],
    "websockets": ["websocket", "socket.io", "ws://", "wss://"],
    "web-cache-poisoning": ["cache-control", "vary", "x-forwarded", "cdn", "akamai", "cloudflare"],
    "insecure-deserialization": ["serialize", "serialized", "pickle", "object", "base64"],
    "information-disclosure": ["debug", "trace", "stack", "error", "backup", ".bak", ".old", "source map"],
    "business-logic-vulnerabilities": ["cart", "price", "coupon", "discount", "quantity", "payment", "workflow"],
    "http-host-header-attacks": ["host", "x-forwarded-host", "password reset", "absolute-url"],
    "oauth-authentication": ["oauth", "redirect_uri", "client_id", "openid", "sso"],
    "file-upload-vulnerabilities": ["upload", "multipart", "filename", "content-type", "avatar", "attachment"],
    "jwt": ["jwt", "bearer", "authorization", "jwk", "kid", "alg"],
    "prototype-pollution": ["__proto__", "constructor", "prototype", "merge", "extend"],
    "graphql-api-vulnerabilities": ["graphql", "query", "mutation", "__schema"],
    "race-conditions": ["coupon", "redeem", "transfer", "checkout", "limit", "rate"],
    "nosql-injection": ["mongodb", "nosql", "$ne", "$regex", "where"],
    "api-testing": ["/api/", "/v1/", "/v2/", "swagger", "openapi", "postman", "rest"],
    "web-llm-attacks": ["llm", "prompt", "chatbot", "ai", "agent"],
    "web-cache-deception": ["cache-control", "static", ".css", ".js", "path normalization"],
}


def load_academy(path: Optional[str | Path] = None) -> Dict[str, Any]:
    data_path = Path(path).expanduser() if path else DEFAULT_PORTSWIGGER_DATA_PATH
    return json.loads(data_path.read_text(encoding="utf-8"))


def iter_labs(academy: Dict[str, Any]) -> Iterable[Dict[str, str]]:
    for group in academy.get("groups", []):
        for lab in group.get("labs", []):
            row = dict(lab)
            row["category"] = group.get("title", "")
            row["category_id"] = group.get("id", "")
            yield row


def academy_stats(academy: Dict[str, Any]) -> Dict[str, Any]:
    labs = list(iter_labs(academy))
    difficulty = Counter((lab.get("difficulty") or "UNKNOWN").upper() for lab in labs)
    categories = [
        {
            "id": group.get("id", ""),
            "title": group.get("title", ""),
            "count": len(group.get("labs", [])),
        }
        for group in academy.get("groups", [])
    ]
    return {
        "source": academy.get("source", ""),
        "captured_at": academy.get("captured_at", ""),
        "categories": len(categories),
        "labs": len(labs),
        "difficulty": dict(sorted(difficulty.items())),
        "category_counts": categories,
    }


def _terms(query: str) -> List[str]:
    query = query.lower().replace("-", " ")
    return [term for term in re.split(r"[^a-z0-9_+#.]+", query) if term]


def search_labs(academy: Dict[str, Any], query: str, limit: int = 20) -> List[Dict[str, str]]:
    query = (query or "").strip().lower()
    if not query:
        return []
    terms = _terms(query)
    alias_id = TOPIC_ALIASES.get(query)
    scored = []
    for lab in iter_labs(academy):
        hay = " ".join([
            lab.get("title", ""),
            lab.get("category", ""),
            lab.get("category_id", ""),
            lab.get("difficulty", ""),
            lab.get("path", ""),
        ]).lower()
        score = 0
        if alias_id and lab.get("category_id") == alias_id:
            score += 50
        for term in terms:
            if term in hay:
                score += 10
            if term == lab.get("category_id", ""):
                score += 20
        if score:
            row = dict(lab)
            row["score"] = str(score)
            scored.append(row)
    scored.sort(key=lambda row: (-int(row["score"]), row.get("category", ""), row.get("title", "")))
    return scored[:limit]


def recommend_from_text(academy: Dict[str, Any], text: str, limit: int = 12) -> List[Dict[str, Any]]:
    lowered = text.lower()
    recommendations = []
    for category_id, cues in SECURITY_CUES.items():
        hits = sorted({cue for cue in cues if cue.lower() in lowered})
        if not hits:
            continue
        group = next((g for g in academy.get("groups", []) if g.get("id") == category_id), None)
        if not group:
            continue
        labs = group.get("labs", [])
        recommendations.append({
            "category_id": category_id,
            "category": group.get("title", ""),
            "score": min(100, 35 + len(hits) * 12 + min(len(labs), 10)),
            "evidence_cues": hits[:10],
            "lab_count": len(labs),
            "sample_labs": labs[:5],
            "topic_url": f"https://portswigger.net/web-security/all-labs#{category_id}",
        })
    recommendations.sort(key=lambda row: (-row["score"], row["category"]))
    return recommendations[:limit]


def recommend_from_artifacts(academy: Dict[str, Any], target: str | Path, limit: int = 12) -> List[Dict[str, Any]]:
    root = Path(target).expanduser()
    snippets: List[str] = []
    if root.is_file():
        snippets.append(root.read_text(encoding="utf-8", errors="ignore")[:500000])
    elif root.exists():
        names = [
            "api_endpoints_clean.txt",
            "auth_endpoints_clean.txt",
            "admin_endpoints_clean.txt",
            "param_urls_clean.txt",
            "sensitive_files.txt",
            "burp_urls.txt",
            "burp_params.txt",
            "burp_auth_flows.txt",
            "burp_interesting_responses.txt",
        ]
        for name in names:
            path = root / name
            if path.exists():
                snippets.append(path.read_text(encoding="utf-8", errors="ignore")[:200000])
        js_dir = root / "js_analysis"
        if js_dir.exists():
            for pattern in ("dom_xss_*.txt", "secrets_*.txt", "hidden_params_*.txt", "endpoints_*.txt"):
                for path in sorted(js_dir.glob(pattern))[-3:]:
                    snippets.append(path.read_text(encoding="utf-8", errors="ignore")[:120000])
    return recommend_from_text(academy, "\n".join(snippets), limit=limit)


def render_lab_rows(rows: List[Dict[str, str]], show_category: bool = True) -> str:
    lines = []
    for idx, lab in enumerate(rows, 1):
        prefix = f"{idx:02d}. "
        if show_category:
            lines.append(f"{prefix}{lab.get('category')} / {lab.get('difficulty')}: {lab.get('title')}")
        else:
            lines.append(f"{prefix}{lab.get('difficulty')}: {lab.get('title')}")
        lines.append(f"    {lab.get('url')}")
    return "\n".join(lines)
def load_solution_patterns(path: Optional[str | Path] = None) -> Dict[str, Any]:
    """Load derived PortSwigger solution methodology patterns.

    The bundled pattern file stores derived summaries and signal tags only. It
    intentionally does not copy full PortSwigger solution text.
    """
    data_path = Path(path).expanduser() if path else DEFAULT_PORTSWIGGER_PATTERNS_PATH
    return json.loads(data_path.read_text(encoding="utf-8"))


def iter_solution_patterns(patterns: Dict[str, Any]) -> Iterable[Dict[str, Any]]:
    for group in patterns.get("groups", []):
        for lab in group.get("labs", []):
            row = dict(lab)
            row["category"] = group.get("category", "")
            row["category_id"] = group.get("category_id", "")
            yield row


def solution_pattern_stats(patterns: Dict[str, Any]) -> Dict[str, Any]:
    labs = list(iter_solution_patterns(patterns))
    methods: Counter[str] = Counter()
    categories = []
    for group in patterns.get("groups", []):
        categories.append({
            "id": group.get("category_id", ""),
            "title": group.get("category", ""),
            "count": group.get("lab_count", len(group.get("labs", []))),
            "solutions_read": group.get("solutions_read", 0),
        })
        for method, count in group.get("methodology_groups", {}).items():
            methods[method] += len(count) if isinstance(count, list) else count
    return {
        "source": patterns.get("source", ""),
        "generated_at": patterns.get("generated_at", ""),
        "categories": patterns.get("total_categories", len(categories)),
        "labs": patterns.get("total_labs", len(labs)),
        "solutions_read": patterns.get("solutions_read", sum(row["solutions_read"] for row in categories)),
        "top_methods": dict(methods.most_common(20)),
        "category_counts": categories,
    }


def search_solution_patterns(patterns: Dict[str, Any], query: str, limit: int = 20) -> List[Dict[str, Any]]:
    query = (query or "").strip().lower()
    if not query:
        return []
    terms = _terms(query)
    rows: List[Dict[str, Any]] = []
    for lab in iter_solution_patterns(patterns):
        hay = " ".join([
            lab.get("title", ""),
            lab.get("category", ""),
            lab.get("category_id", ""),
            lab.get("difficulty", ""),
            " ".join(lab.get("method_tags", [])),
            lab.get("primary_method", ""),
        ]).lower()
        hay_terms = set(_terms(hay))
        method_terms = set()
        for tag in lab.get("method_tags", []):
            method_terms.update(_terms(tag))
        score = 0
        matched_terms = set()
        if "sql" in terms and lab.get("category_id") == "sql-injection":
            score += 20
            matched_terms.add("sql")
        if "nosql" in terms and lab.get("category_id") == "nosql-injection":
            score += 20
            matched_terms.add("nosql")
        for term in terms:
            if term in hay_terms:
                score += 10
                matched_terms.add(term)
            if term in method_terms or term in lab.get("method_tags", []):
                score += 20
                matched_terms.add(term)
        if score and set(terms).issubset(matched_terms):
            row = dict(lab)
            row["score"] = score
            rows.append(row)
    rows.sort(key=lambda row: (-int(row["score"]), row.get("category", ""), row.get("title", "")))
    return rows[:limit]


def recommend_solution_patterns_from_text(patterns: Dict[str, Any], text: str, limit: int = 12) -> List[Dict[str, Any]]:
    lowered = text.lower()
    rows: List[Dict[str, Any]] = []
    for lab in iter_solution_patterns(patterns):
        score = 0
        evidence: List[str] = []
        category_id = lab.get("category_id", "")
        for cue in SECURITY_CUES.get(category_id, []):
            if cue.lower() in lowered:
                score += 8
                evidence.append(cue)
        for tag in lab.get("method_tags", []):
            tag_terms = tag.replace("-", " ").split()
            hits = [term for term in tag_terms if len(term) > 3 and term in lowered]
            if hits:
                score += 12 + len(hits)
                evidence.extend(hits[:3])
        for artifact in lab.get("bountyforge_artifacts", []):
            artifact_name = Path(str(artifact)).name.lower().replace("*", "")
            if artifact_name and artifact_name in lowered:
                score += 5
        if score:
            row = dict(lab)
            row["score"] = min(100, score)
            row["evidence_cues"] = sorted(set(evidence))[:10]
            rows.append(row)
    rows.sort(key=lambda row: (-int(row["score"]), row.get("category", ""), row.get("title", "")))
    return rows[:limit]


def recommend_solution_patterns_from_artifacts(patterns: Dict[str, Any], target: str | Path, limit: int = 12) -> List[Dict[str, Any]]:
    root = Path(target).expanduser()
    snippets: List[str] = []
    if root.is_file():
        snippets.append(root.read_text(encoding="utf-8", errors="ignore")[:500000])
    elif root.exists():
        names = [
            "api_endpoints_clean.txt",
            "auth_endpoints_clean.txt",
            "admin_endpoints_clean.txt",
            "param_urls_clean.txt",
            "sensitive_files.txt",
            "burp_urls.txt",
            "burp_params.txt",
            "burp_auth_flows.txt",
            "burp_graphql.txt",
            "burp_interesting_responses.txt",
            "burp_requests_pretty.txt",
        ]
        for name in names:
            path = root / name
            if path.exists():
                snippets.append(path.read_text(encoding="utf-8", errors="ignore")[:200000])
        js_dir = root / "js_analysis"
        if js_dir.exists():
            for pattern in ("dom_xss_*.txt", "secrets_*.txt", "hidden_params_*.txt", "endpoints_*.txt"):
                for path in sorted(js_dir.glob(pattern))[-3:]:
                    snippets.append(path.read_text(encoding="utf-8", errors="ignore")[:120000])
    return recommend_solution_patterns_from_text(patterns, "\n".join(snippets), limit=limit)


def render_solution_pattern_rows(rows: List[Dict[str, Any]], show_category: bool = True) -> str:
    lines = []
    for idx, lab in enumerate(rows, 1):
        prefix = f"{idx:02d}. "
        method = lab.get("primary_method") or ", ".join(lab.get("method_tags", [])[:2])
        if show_category:
            lines.append(f"{prefix}{lab.get('category')} / {lab.get('difficulty')}: {lab.get('title')}")
        else:
            lines.append(f"{prefix}{lab.get('difficulty')}: {lab.get('title')}")
        lines.append(f"    method: {method}")
        if lab.get("evidence_cues"):
            lines.append(f"    evidence: {', '.join(lab.get('evidence_cues', [])[:8])}")
        if lab.get("bountyforge_artifacts"):
            lines.append(f"    BountyForge: {', '.join(lab.get('bountyforge_artifacts', [])[:4])}")
        lines.append(f"    {lab.get('official_solution_url') or lab.get('url')}")
    return "\n".join(lines)
