#!/usr/bin/env python3
"""
BountyForge methodology assistant.

This module indexes a local HackTricks checkout and maps BountyForge findings to
authorized bug bounty testing checklists. It stores paths and short titles, not
copied book content, so the user's HackTricks clone remains the source of truth.
"""

import re
from dataclasses import dataclass
from pathlib import Path


DEFAULT_HACKTRICKS_PATH = "~/hacktricks/src"


@dataclass
class MethodologyPage:
    title: str
    category: str
    path: str
    summary: str


TOPIC_PLAYBOOKS = {
    "recon": [
        "Confirm written authorization and scope before scanning.",
        "Build asset inventory from subdomains, certificates, ASN/cloud hints, and historical URLs.",
        "Probe only scoped hosts and keep rate limits appropriate for the program.",
        "Deduplicate URLs by route shape, method, content type, and parameter set.",
        "Save evidence with timestamp, request/response samples, affected asset, and impact hypothesis.",
    ],
    "api": [
        "Map REST, GraphQL, WebSocket, mobile, and undocumented JSON endpoints.",
        "Identify auth boundaries: anonymous, user, admin, partner, service-to-service.",
        "Check object-level authorization, function-level authorization, mass assignment, and excessive data exposure.",
        "Review pagination, filters, exports, batch endpoints, and state-changing methods.",
        "Validate impact with low-risk proof, never destructive changes or data exfiltration beyond program rules.",
    ],
    "auth": [
        "Review login, signup, reset, email/phone verification, MFA, OAuth, SSO, session refresh, and logout.",
        "Check rate limits, token lifetime, replay, audience/issuer confusion, and account linking edge cases.",
        "Test role transitions and tenant/user switching with two authorized test accounts.",
        "Look for weak recovery flows, missing re-authentication, and stale sessions after password/MFA changes.",
    ],
    "idor": [
        "Collect IDs from URLs, JSON bodies, GraphQL variables, websockets, local storage, and JS routes.",
        "Compare object access across two authorized accounts in the same and different tenant/workspace.",
        "Test read, write, delete, export, invite, billing, and file endpoints separately.",
        "Check predictable numeric IDs, UUID leakage, nested IDs, indirect references, and batch endpoints.",
    ],
    "xss": [
        "Classify contexts: HTML body, attribute, JavaScript string, URL, CSS, markdown, PDF, and template output.",
        "Trace DOM sources to sinks; prioritize flows involving location, postMessage, storage, and URLSearchParams.",
        "Check sanitizer bypasses, CSP strength, trusted types, framework escaping, and stored/reflected variants.",
        "Keep payloads benign and demonstrate impact with program-approved proof only.",
    ],
    "ssrf": [
        "Find URL fetchers: importers, webhooks, image/PDF renderers, previews, callbacks, integrations, and XML parsers.",
        "Test parser confusion safely: scheme, redirects, DNS rebinding, IPv6, decimal/octal IPs, and allowlist bypasses.",
        "For cloud targets, follow program rules for metadata testing and avoid accessing sensitive data.",
        "Check blind SSRF with your own controlled callback endpoint when allowed.",
    ],
    "sqli": [
        "Identify query-bearing endpoints, filters, sort/order parameters, search, reports, exports, and GraphQL resolvers.",
        "Prefer non-destructive boolean/time/error checks and observe response differences.",
        "Consider DB-specific syntax only after evidence suggests a backend family.",
        "Avoid data dumping; prove impact with minimal, authorized evidence.",
    ],
    "graphql": [
        "Discover endpoints and schemas via JS, introspection when allowed, docs, and network traffic.",
        "Review authorization on queries, mutations, nested resolvers, aliases, batching, and fragments.",
        "Check depth/complexity limits and excessive data exposure.",
        "Test IDOR and mass assignment through variables and nested input objects.",
    ],
    "jwt": [
        "Inspect algorithm, key ID, issuer, audience, expiry, not-before, and refresh flow.",
        "Check weak validation patterns: alg confusion, none, stale keys, missing aud/iss, and client-side trust.",
        "Test only with tokens for accounts you control.",
    ],
    "oauth": [
        "Map redirect URIs, state, nonce, PKCE, account linking, scopes, and token exchange.",
        "Check redirect validation, state fixation, code reuse, mix-up, and confused deputy flows.",
        "Use test accounts and never capture real third-party credentials.",
    ],
    "cors": [
        "Check exact origin reflection, wildcard with credentials, null origin, prefix/suffix bypasses, and subdomain trust.",
        "Confirm sensitive authenticated response exposure before reporting.",
        "Record request Origin, ACAO, ACAC, cookies, and response body sensitivity.",
    ],
    "csrf": [
        "Identify state-changing endpoints that rely on cookies or ambient credentials.",
        "Check SameSite, CSRF token presence, token binding, method override, content type, and CORS interactions.",
        "Use benign state changes or test-only objects for proof.",
    ],
    "file-upload": [
        "Inspect extension/content-type validation, storage bucket exposure, image/PDF processing, archives, and path handling.",
        "Check parser bugs such as SVG script handling, PDF/XXE, polyglots, overwrite, and public access.",
        "Avoid uploading malware or destructive payloads; use benign proof files.",
    ],
    "xxe": [
        "Look for XML, SVG, DOCX/XLSX, PDF, SOAP, SAML, and file import paths.",
        "Test external entity handling with controlled callbacks when allowed.",
        "Avoid reading sensitive local files; prove parser behavior safely.",
    ],
    "ssti": [
        "Find server-rendered templates in emails, previews, PDFs, CMS pages, and admin tools.",
        "Fingerprint template engines with harmless arithmetic/string payloads.",
        "Do not execute system commands unless a program explicitly permits it; use safe impact proof.",
    ],
    "deserialization": [
        "Identify signed/serialized blobs, ViewState, Java/PHP/.NET/Ruby/Python objects, cookies, and queue messages.",
        "Check signing, encryption, gadget exposure, replay, and unsafe YAML/pickle-like parsers.",
        "Keep tests non-destructive and scoped to your own objects.",
    ],
    "prototype-pollution": [
        "Find recursive merge, querystring, JSON body, config, and client-side state merge points.",
        "Check pollution through __proto__, constructor.prototype, and nested input objects.",
        "Demonstrate safe impact such as property injection, DOM sink influence, or authz logic change.",
    ],
    "request-smuggling": [
        "Test only where allowed and start against lab/staging or explicitly permitted targets.",
        "Check CL/TE, TE/CL, HTTP/2 downgrade, proxy/CDN/backend differentials, and cache poisoning impact.",
        "Use safe detection payloads and avoid disrupting other users.",
    ],
    "cache": [
        "Map CDN/proxy behavior, cache keys, unkeyed headers, path normalization, query handling, and Vary behavior.",
        "Check cache deception, cache poisoning, web cache entanglement, and auth cache separation.",
        "Use a unique harmless marker and avoid poisoning shared production paths.",
    ],
    "business-logic": [
        "Model expected workflow, roles, limits, pricing, coupons, refunds, inventory, and abuse controls.",
        "Check skipped steps, replay, race, negative values, currency/rounding, and state machine confusion.",
        "Use test accounts and low-value/test transactions only where permitted.",
    ],
}


TOPIC_KEYWORDS = {
    "recon": ["recon", "methodology", "subdomain", "wayback", "discovery"],
    "api": ["api", "graphql", "rest", "websocket", "swagger"],
    "auth": ["auth", "login", "password", "account", "sso", "2fa", "mfa"],
    "idor": ["idor"],
    "xss": ["xss", "dom-xss", "cross-site-scripting", "postmessage"],
    "ssrf": ["ssrf", "server-side-request-forgery"],
    "sqli": ["sql", "sqli", "injection"],
    "graphql": ["graphql"],
    "jwt": ["jwt", "json-web-tokens"],
    "oauth": ["oauth", "saml", "sso"],
    "cors": ["cors"],
    "csrf": ["csrf"],
    "file-upload": ["file-upload", "upload"],
    "xxe": ["xxe", "xml-external"],
    "ssti": ["ssti", "template-injection"],
    "deserialization": ["deserialization", "viewstate", "pickle", "yaml"],
    "prototype-pollution": ["prototype-pollution", "proto"],
    "request-smuggling": ["request-smuggling", "http-request-smuggling"],
    "cache": ["cache-deception", "cache-poisoning", "web-cache"],
    "business-logic": ["business-logic", "race-condition", "payment", "logic"],
}


def resolve_hacktricks_path(path=None):
    root = Path(path or DEFAULT_HACKTRICKS_PATH).expanduser()
    if root.name != "src" and (root / "src").is_dir():
        root = root / "src"
    return root


def _extract_title(path):
    try:
        for line in path.read_text(errors="replace").splitlines()[:80]:
            line = line.strip()
            if line.startswith("#"):
                return line.lstrip("#").strip()[:120] or path.stem
    except Exception:
        pass
    return path.stem.replace("-", " ").replace("_", " ").title()


def _summary_from_path(path, root):
    rel = path.relative_to(root)
    parts = rel.parts
    return " / ".join(parts[:-1]) if len(parts) > 1 else parts[0]


def build_hacktricks_index(path=None):
    root = resolve_hacktricks_path(path)
    if not root.exists():
        raise FileNotFoundError(f"HackTricks src path not found: {root}")

    pages = []
    for md in sorted(root.rglob("*.md")):
        rel = md.relative_to(root)
        category = rel.parts[0] if len(rel.parts) > 1 else "_root"
        pages.append(MethodologyPage(
            title=_extract_title(md),
            category=category,
            path=str(rel),
            summary=_summary_from_path(md, root),
        ))
    return root, pages


def category_counts(pages):
    counts = {}
    for page in pages:
        counts[page.category] = counts.get(page.category, 0) + 1
    return dict(sorted(counts.items(), key=lambda item: item[0].lower()))


def subcategory_counts(pages, depth=2):
    counts = {}
    for page in pages:
        parts = Path(page.path).parts
        if len(parts) >= depth:
            key = "/".join(parts[:depth])
        else:
            key = page.category
        counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items(), key=lambda item: (-item[1], item[0].lower())))


def pages_in_category(pages, category, limit=100):
    query = category.strip().strip("/")
    if not query:
        return []
    query_lower = query.lower()
    results = [
        page for page in pages
        if page.category.lower() == query_lower or page.path.lower().startswith(query_lower + "/")
    ]
    return sorted(results, key=lambda page: page.path)[:limit]


def search_pages(pages, query, limit=25):
    terms = [t.lower() for t in re.split(r"\s+", query.strip()) if t.strip()]
    if not terms:
        return []

    scored = []
    for page in pages:
        haystack = f"{page.title} {page.path} {page.summary}".lower()
        score = sum(haystack.count(term) for term in terms)
        if score:
            scored.append((score, page))
    scored.sort(key=lambda item: (-item[0], item[1].path))
    return [page for _, page in scored[:limit]]


def topic_pages(pages, topic, limit=20):
    keywords = TOPIC_KEYWORDS.get(topic, [topic])
    results = []
    seen = set()
    for keyword in keywords:
        for page in search_pages(pages, keyword, limit=limit):
            if page.path not in seen:
                seen.add(page.path)
                results.append(page)
            if len(results) >= limit:
                break
    preferred = {
        "pentesting-web": 0,
        "network-services-pentesting": 1,
        "generic-methodologies-and-resources": 2,
        "mobile-pentesting": 3,
    }
    results.sort(key=lambda page: (
        preferred.get(page.category, 9),
        0 if topic.replace("-", "") in page.path.lower().replace("-", "") else 1,
        page.path,
    ))
    return results[:limit]


def infer_topics_from_results(results):
    topics = set()
    for result in results or []:
        if result.get("secrets"):
            topics.update(["auth", "api"])
        if result.get("source_maps"):
            topics.update(["recon", "xss"])
        if result.get("takeover"):
            topics.add("recon")
        dom = result.get("dom_xss", {})
        if dom.get("flows") or dom.get("sinks"):
            topics.add("xss")
        for ep in result.get("endpoints", []):
            lower = ep.lower()
            if "graphql" in lower:
                topics.add("graphql")
            if any(word in lower for word in ["login", "auth", "oauth", "token", "password"]):
                topics.add("auth")
            if any(word in lower for word in ["user", "account", "profile", "order", "invoice", "admin"]):
                topics.add("idor")
            if any(word in lower for word in ["url=", "redirect", "callback", "next="]):
                topics.update(["ssrf", "open-redirect"])
            if any(word in lower for word in ["upload", "file", "import"]):
                topics.add("file-upload")
    return sorted(t for t in topics if t in TOPIC_PLAYBOOKS)


def render_topic(topic, pages=None, root=None, limit=10):
    lines = [f"# Methodology: {topic}", ""]
    for item in TOPIC_PLAYBOOKS.get(topic, []):
        lines.append(f"- {item}")

    if pages is not None:
        related = topic_pages(pages, topic, limit=limit)
        if related:
            lines.extend(["", "Related local HackTricks pages:"])
            for page in related:
                prefix = str(root / page.path) if root else page.path
                lines.append(f"- {page.title} ({prefix})")
    return "\n".join(lines)


def render_recommendations(results, hacktricks_path=None):
    root, pages = build_hacktricks_index(hacktricks_path)
    topics = infer_topics_from_results(results)
    if not topics:
        topics = ["recon", "api", "auth", "idor", "xss"]

    out = [
        "# BountyForge Methodology Recommendations",
        "",
        f"HackTricks source: {root}",
        "Use these as authorized testing checklists and open the linked local HackTricks pages for details.",
        "",
    ]
    for topic in topics:
        out.append(render_topic(topic, pages=pages, root=root, limit=8))
        out.append("")
    return "\n".join(out).strip() + "\n"
