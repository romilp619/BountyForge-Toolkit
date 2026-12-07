#!/usr/bin/env python3
"""
Local HackTricks knowledge-base builder for BountyForge.

The index keeps HackTricks as the source of truth: it stores paths, metadata,
headings, short snippets, image metadata, and extracted testing cues.
"""

import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import unicodedata
from collections import Counter, defaultdict
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path


IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp"}
DEFAULT_KB_PATH = "~/.cache/bountyforge/hacktricks_kb.json"
KB_SCHEMA = "bountyforge.hacktricks_kb.v4"
KB_SEARCH_VERSION = 5

TAG_KEYWORDS = {
    "xss": ["xss", "cross-site", "dom xss", "script", "postmessage", "csp"],
    "ssrf": ["ssrf", "server-side request forgery", "metadata", "url parser"],
    "idor": ["idor", "object reference", "authorization", "access control"],
    "auth": ["auth", "login", "password", "oauth", "saml", "jwt", "mfa", "2fa", "account takeover"],
    "sqli": ["sql injection", "sqli", "sqlmap", "mysql", "postgresql", "mssql", "oracle"],
    "nosql": ["nosql", "mongodb", "$ne", "$regex"],
    "xxe": ["xxe", "xml external", "entity"],
    "ssti": ["ssti", "template injection", "jinja", "twig", "freemarker"],
    "deserialization": ["deserialization", "pickle", "yaml", "viewstate", "objectinputstream"],
    "prototype-pollution": ["prototype pollution", "__proto__", "constructor.prototype"],
    "request-smuggling": ["request smuggling", "desync", "cl.te", "te.cl", "http/2 downgrade"],
    "csrf": ["csrf", "cross-site request forgery", "samesite"],
    "cors": ["cors", "access-control-allow-origin", "acao"],
    "open-redirect": ["open redirect", "redirect_uri", "returnurl", "next="],
    "file-upload": ["file upload", "upload", "polyglot", "svg", "pdf"],
    "lfi-rfi": ["lfi", "rfi", "file inclusion", "path traversal"],
    "network": ["smb", "ldap", "ssh", "redis", "kibana", "docker", "mongodb", "kerberos"],
    "windows": ["windows", "active directory", "kerberos", "ntlm", "powershell", "privilege escalation"],
    "linux": ["linux", "sudo", "capabilities", "suid", "privilege escalation"],
    "mobile": ["android", "ios", "apk", "ipa", "mobile"],
    "cloud": ["aws", "azure", "gcp", "metadata", "s3", "cloud"],
    "binary": ["rop", "heap", "stack", "buffer overflow", "format string"],
    "ai": ["llm", "prompt", "model", "mcp", "ai"],
}

RISK_WORDS = [
    "rce", "remote code execution", "privilege escalation", "account takeover",
    "bypass", "exfiltration", "deserialization", "ssrf", "sqli", "xss",
    "command injection", "path traversal", "request smuggling",
]

GENERIC_SEARCH_TERMS = {
    "host", "hosts", "scanner", "scan", "tool", "tools", "test", "testing",
    "attack", "attacks", "methodology", "vulnerability", "vulnerabilities",
    "exploit", "exploits", "payload", "payloads", "diagram", "image",
}

FOCUS_TERMS = {
    "deserialization", "xss", "ssrf", "idor", "sqli", "xxe", "ssti",
    "csrf", "cors", "redirect", "upload", "takeover", "smuggling",
    "pollution", "jwt", "oauth", "jndi", "log4shell",
}

PLATFORM_CATEGORIES = {
    "windows-hardening", "linux-hardening", "macos-hardening",
    "mobile-pentesting", "binary-exploitation", "hardware-physical-access",
    "reversing", "stego", "crypto",
}

WEB_RESEARCH_CATEGORIES = {
    "pentesting-web", "generic-methodologies-and-resources",
    "network-services-pentesting",
}

SECURITY_CUE_WORDS = {
    "burp", "repeater", "intruder", "scanner", "host", "http", "request",
    "response", "deserialization", "serialize", "deserialize", "gadget",
    "jndi", "ldap", "rmi", "dns", "jwt", "oauth", "token", "xss", "ssrf",
    "sqli", "idor", "csrf", "cors", "prototype", "pollution", "upload",
    "redirect", "bypass", "rce", "admin", "auth", "cookie", "header",
    "parameter", "endpoint", "wordpress", "nginx", "java", "php", "node",
}

QUERY_HINTS = {
    "telegram bot token": {
        "boost": ["telegram", "bot token", "secret", "api key", "credential", "leaked secrets", "github", "source code"],
        "paths": ["github-leaked-secrets", "code-review", "hacking-jwt", "oauth", "api-key"],
    },
    "bot token": {
        "boost": ["bot token", "secret", "api key", "credential", "leaked secrets", "github", "source code"],
        "paths": ["github-leaked-secrets", "code-review", "hacking-jwt", "oauth", "api-key"],
    },
    "source map": {
        "boost": ["javascript", "source code", "code review", "sast", "client side", "webpack", "nextjs"],
        "paths": ["code-review", "javascript", "nextjs", "pentesting-web"],
    },
    "fuzzing methodology": {
        "boost": ["fuzzing", "fuzz", "mutation", "coverage", "corpus", "grammar", "harness"],
        "paths": ["generic-methodologies-and-resources/fuzzing", "ai-assisted-fuzzing", "fuzzing"],
    },
    "fuzzing": {
        "boost": ["fuzzing", "fuzz", "mutation", "coverage", "corpus", "grammar", "harness"],
        "paths": ["generic-methodologies-and-resources/fuzzing", "ai-assisted-fuzzing", "fuzzing"],
    },
    "javascript injection": {
        "boost": ["xss", "javascript", "dom xss", "client side", "script injection", "html injection", "csp bypass"],
        "paths": ["xss-cross-site-scripting", "dom-xss", "client-side-template-injection", "content-security-policy", "dangling-markup"],
    },
    "dom vulnerabilities": {
        "boost": ["dom xss", "dom invader", "postmessage", "client side", "sink", "source"],
        "paths": ["dom-xss", "dom-invader", "postmessage-vulnerabilities", "xss-cross-site-scripting", "client-side"],
    },
    "prototype pollution": {
        "boost": ["prototype pollution", "__proto__", "constructor.prototype", "nodejs", "client side"],
        "paths": ["prototype-pollution", "deserialization", "nodejs"],
    },
    "dom xss": {
        "boost": ["dom xss", "postmessage", "client side", "sink", "source", "csp bypass"],
        "paths": ["xss", "postmessage", "content-security-policy"],
    },
    "postmessage": {
        "boost": ["postmessage", "dom xss", "client side", "message event", "origin check", "window.postmessage"],
        "paths": ["postmessage-vulnerabilities", "dom-xss", "xss", "dom-invader", "browser-extension"],
    },
    "subdomain takeover": {
        "boost": ["subdomain takeover", "domain takeover", "dangling cname", "takeover"],
        "paths": ["domain-subdomain-takeover"],
    },
    "ssrf": {
        "boost": ["ssrf", "metadata", "url parser", "cloud metadata", "gopher"],
        "paths": ["ssrf", "cloud"],
    },
    "sql injection": {
        "boost": ["sql injection", "sqli", "mysql", "postgresql", "mssql", "oracle", "sqlmap", "union select"],
        "paths": ["sql-injection", "mysql-injection", "postgresql-injection", "mssql-injection", "oracle-injection"],
    },
    "sqli": {
        "boost": ["sql injection", "sqli", "mysql", "postgresql", "mssql", "oracle", "sqlmap", "union select"],
        "paths": ["sql-injection", "mysql-injection", "postgresql-injection", "mssql-injection", "oracle-injection"],
    },
    "idor": {
        "boost": ["idor", "access control", "authorization", "object reference"],
        "paths": ["idor", "authorization", "access-control"],
    },
    "web methodology": {
        "boost": ["web vulnerabilities methodology", "pentesting web methodology", "web methodology", "checklist"],
        "paths": ["web-vulnerabilities-methodology", "pentesting-web/README", "network-services-pentesting/pentesting-web/README"],
    },
    "open redirect": {
        "boost": ["open redirect", "redirect_uri", "url format", "oauth"],
        "paths": ["open-redirect", "url-format", "oauth"],
    },
    "account takeover": {
        "boost": ["account takeover", "login bypass", "password reset", "registration", "oauth", "magic link", "mfa", "2fa"],
        "paths": ["account-takeover", "login-bypass", "reset-password", "registration", "oauth"],
    },
    "auth token": {
        "boost": ["jwt", "oauth", "api key", "token", "authorization", "bearer", "secret", "credential"],
        "paths": ["hacking-jwt", "oauth", "api-keys", "secrets", "account-takeover"],
    },
    "secret leakage": {
        "boost": ["secret", "api key", "token", "credential", "github", "source code", "client side"],
        "paths": ["secrets", "code-review", "hacking-jwt", "oauth"],
    },
    "credential exposure": {
        "boost": ["credential", "secret", "password", "api key", "token", "source code"],
        "paths": ["secrets", "code-review", "password", "hacking-jwt"],
    },
    "deserialization": {
        "boost": ["deserialization", "gadget", "objectinputstream", "ysoserial", "burp", "repeater", "scanner"],
        "paths": ["deserialization", "gadgetprobe", "jndi", "java"],
    },
    "burp": {
        "boost": ["burp", "repeater", "intruder", "scanner", "request", "response"],
        "paths": ["deserialization", "pentesting-web", "burp"],
    },
}

TOPIC_PROFILES = [
    {
        "name": "file-upload",
        "aliases": ["file upload", "upload bypass", "upload vulnerability", "polyglot upload"],
        "categories": {"pentesting-web", "network-services-pentesting"},
        "paths": ["pentesting-web/file-upload", "file-upload/", "file-inclusion/lfi2rce-via-temp-file-uploads", "file-inclusion/via-php_session_upload_progress"],
        "terms": ["file upload", "upload bypass", "polyglot", "content-type", "extension bypass", "unrestricted file upload"],
        "exclude_paths": ["forensic", "file-data-carving", "generic-hacking/exfiltration", "wildcards-spare-tricks", "ssrf-server-side-request-forgery/readme.md", "csrf-cross-site-request-forgery"],
    },
    {
        "name": "cors",
        "aliases": ["cors", "cors bypass", "cors misconfiguration"],
        "categories": {"pentesting-web"},
        "paths": ["cors-bypass", "cors"],
        "terms": ["cors", "access-control-allow-origin", "acao", "origin reflection"],
    },
    {
        "name": "csrf",
        "aliases": ["csrf", "cross site request forgery", "cross-site request forgery"],
        "categories": {"pentesting-web"},
        "paths": ["csrf-cross-site-request-forgery", "csrf"],
        "terms": ["csrf", "cross-site request forgery", "samesite", "anti-csrf"],
    },
    {
        "name": "idor",
        "aliases": ["idor", "access control", "broken access control", "object reference"],
        "categories": {"pentesting-web"},
        "paths": ["pentesting-web/idor", "mass-assignment-cwe-915"],
        "terms": ["idor", "insecure direct object reference", "broken access control", "authorization bypass"],
        "exclude_paths": ["active-directory", "macos", "linux-hardening", "authorization-plugins", "authorizations-db"],
    },
    {
        "name": "ssrf",
        "aliases": ["ssrf", "server side request forgery", "server-side request forgery", "metadata ssrf"],
        "categories": {"pentesting-web", "network-services-pentesting"},
        "paths": ["ssrf-server-side-request-forgery", "cloud-ssrf", "url-format-bypass", "php-ssrf"],
        "terms": ["ssrf", "server-side request forgery", "metadata", "imds", "gopher", "url parser"],
        "exclude_paths": ["integer-overflow", "browser-extension-pentesting-methodology/forced-extension"],
    },
    {
        "name": "open-redirect",
        "aliases": ["open redirect", "redirect bypass", "url redirect"],
        "categories": {"pentesting-web"},
        "paths": ["open-redirect", "url-format-bypass", "oauth-to-account-takeover"],
        "terms": ["open redirect", "redirect_uri", "returnurl", "next=", "url format bypass"],
    },
    {
        "name": "jwt",
        "aliases": ["jwt", "json web token", "jwt vulnerabilities"],
        "categories": {"pentesting-web"},
        "paths": ["hacking-jwt-json-web-tokens"],
        "terms": ["jwt", "json web token", "jku", "jwk", "alg none", "kid"],
        "path_required": True,
    },
    {
        "name": "oauth",
        "aliases": ["oauth", "oidc", "oauth takeover", "oauth account takeover"],
        "categories": {"pentesting-web"},
        "paths": ["oauth-to-account-takeover"],
        "terms": ["oauth", "oidc", "redirect_uri", "authorization code", "access token"],
    },
    {
        "name": "account-takeover",
        "aliases": ["account takeover", "ato", "password reset", "registration takeover", "login bypass", "mfa bypass", "2fa bypass"],
        "categories": {"pentesting-web"},
        "paths": ["account-takeover", "reset-password", "registration-vulnerabilities", "login-bypass", "2fa-bypass", "oauth-to-account-takeover"],
        "terms": ["account takeover", "password reset", "login bypass", "magic link", "mfa", "2fa", "registration"],
        "exclude_paths": ["domain-subdomain-takeover"],
    },
    {
        "name": "prototype-pollution",
        "aliases": ["prototype pollution", "__proto__", "constructor.prototype"],
        "categories": {"pentesting-web", "generic-methodologies-and-resources"},
        "paths": ["prototype-pollution", "class-pollution"],
        "terms": ["prototype pollution", "__proto__", "constructor.prototype", "client side prototype"],
    },
    {
        "name": "xxe",
        "aliases": ["xxe", "xml external entity", "xee"],
        "categories": {"pentesting-web"},
        "paths": ["xxe-xee-xml-external-entity", "pdf-upload-xxe"],
        "terms": ["xxe", "xml external entity", "xee", "doctype", "entity"],
    },
    {
        "name": "ssti",
        "aliases": ["ssti", "server side template injection", "server-side template injection", "template injection"],
        "categories": {"pentesting-web"},
        "paths": ["ssti-server-side-template-injection", "client-side-template-injection"],
        "terms": ["ssti", "server-side template injection", "template injection", "jinja", "twig"],
    },
    {
        "name": "request-smuggling",
        "aliases": ["request smuggling", "http smuggling", "desync", "http desync"],
        "categories": {"pentesting-web"},
        "paths": ["http-request-smuggling", "http-connection-request-smuggling", "http-response-smuggling", "h2c-smuggling"],
        "terms": ["request smuggling", "http desync", "cl.te", "te.cl", "h2c", "upgrade header"],
    },
    {
        "name": "graphql",
        "aliases": ["graphql", "graphql injection", "graphql api"],
        "categories": {"network-services-pentesting", "pentesting-web"},
        "paths": ["graphql"],
        "terms": ["graphql", "introspection", "__schema", "query", "mutation"],
        "path_required": True,
    },
    {
        "name": "websocket",
        "aliases": ["websocket", "websocket attacks", "web socket"],
        "categories": {"pentesting-web"},
        "paths": ["websocket-attacks"],
        "terms": ["websocket", "web socket", "ws://", "wss://"],
        "path_required": True,
    },
    {
        "name": "csp",
        "aliases": ["csp", "content security policy", "csp bypass"],
        "categories": {"pentesting-web"},
        "paths": ["content-security-policy-csp-bypass"],
        "terms": ["content security policy", "csp", "unsafe-inline", "script-src"],
    },
    {
        "name": "lfi-rfi",
        "aliases": ["lfi", "rfi", "path traversal", "file inclusion", "local file inclusion", "remote file inclusion"],
        "categories": {"pentesting-web"},
        "paths": ["file-inclusion", "path-traversal"],
        "terms": ["lfi", "rfi", "path traversal", "file inclusion", "../", "php filters"],
        "exclude_paths": ["file-upload/readme.md"],
    },
    {
        "name": "command-injection",
        "aliases": ["command injection", "os command injection", "rce command"],
        "categories": {"pentesting-web"},
        "paths": ["command-injection"],
        "terms": ["command injection", "os command", "shell injection", "blind command"],
        "exclude_paths": ["linux-hardening", "windows-hardening", "macos-hardening"],
    },
    {
        "name": "deserialization",
        "aliases": ["deserialization", "deserialize", "insecure deserialization", "viewstate"],
        "categories": {"pentesting-web", "generic-methodologies-and-resources"},
        "paths": ["deserialization", "viewstate", "jndi-java-naming"],
        "terms": ["deserialization", "deserialize", "gadget", "viewstate", "ysoserial", "jndi"],
    },
    {
        "name": "nosql",
        "aliases": ["nosql", "nosql injection", "mongodb injection"],
        "categories": {"pentesting-web"},
        "paths": ["nosql-injection"],
        "terms": ["nosql", "mongodb", "$ne", "$regex", "operator injection"],
        "path_required": True,
    },
    {
        "name": "race-rate",
        "aliases": ["race condition", "rate limit", "rate limit bypass", "business logic race"],
        "categories": {"pentesting-web"},
        "paths": ["race-condition", "rate-limit-bypass"],
        "terms": ["race condition", "rate limit", "limit bypass", "parallel requests"],
        "exclude_paths": ["windows-hardening", "linux-hardening", "macos-hardening"],
    },
    {
        "name": "fuzzing",
        "aliases": ["fuzzing", "fuzzing methodology", "web fuzzing", "api fuzzing", "coverage fuzzing", "fuzzing harness"],
        "paths": ["generic-methodologies-and-resources/fuzzing.md", "ai-assisted-fuzzing-and-vulnerability-discovery", "ksmbd-attack-surface-and-fuzzing", "pocs-and-polygloths-cheatsheet"],
        "terms": ["fuzzing", "fuzz", "coverage", "corpus", "grammar", "harness", "mutation"],
        "exclude_paths": ["summary.md", "frida-configuration", "403-and-401", "135-pentesting-msrpc", "4840-pentesting-opc-ua", "other-js-tricks", "integer-overflow.md"],
    },
]


def _query_contains_alias(query_lower, alias):
    """Match a topic alias as a phrase/token, not inside another word."""
    alias = (alias or "").strip().lower()
    if not alias:
        return False
    escaped = re.escape(alias).replace(r"\ ", r"\s+")
    left = r"(?<![a-z0-9])" if alias[0].isalnum() else ""
    right = r"(?![a-z0-9])" if alias[-1].isalnum() else ""
    return bool(re.search(f"{left}{escaped}{right}", query_lower))


def _active_topic_profiles(query_lower):
    active = []
    for profile in TOPIC_PROFILES:
        if any(_query_contains_alias(query_lower, alias) for alias in profile.get("aliases", [])):
            active.append(profile)
    return active


TOPIC_STOPWORDS = {
    "about", "after", "against", "also", "and", "are", "arbitrary",
    "attack", "attacks", "automatic", "automated", "basic", "basics",
    "before", "between", "book", "can", "cheat", "cheatsheet", "check",
    "checks", "common", "configure", "configuration", "confirm", "ctf",
    "default", "different", "example",
    "examples", "exploit", "exploitation", "exploits", "file", "files",
    "for", "from", "general", "generic", "guide", "hack", "hacking",
    "hardening", "how", "images", "intro", "introduction", "list",
    "based", "code", "data", "http", "method", "methodology", "misc",
    "notes", "other", "page", "pages",
    "pentest", "pentesting", "readme", "resource", "resources", "security",
    "readme.md", "request", "server", "service", "services", "summary",
    "test", "testing", "the", "this", "tips", "tool", "tools", "user",
    "trick", "tricks", "using", "vulnerability", "vulnerabilities", "web",
    "via", "what", "when", "where", "with",
}

TOPIC_PHRASES = [
    "account takeover", "active directory", "api key", "business logic",
    "cache deception", "client side template injection", "command injection",
    "content security policy", "cross site request forgery",
    "cross-site request forgery", "deserialization", "directory traversal",
    "dom clobbering", "dom invader", "dom xss", "file inclusion",
    "file upload", "format string", "graphql", "http request smuggling",
    "insecure direct object reference", "json web token", "local file inclusion",
    "nosql injection", "oauth", "open redirect", "path traversal",
    "prototype pollution", "race condition", "rate limit", "remote file inclusion",
    "request smuggling", "server side request forgery",
    "server side template injection", "server-side request forgery",
    "server-side template injection", "source map", "sql injection",
    "subdomain takeover", "template injection", "websocket", "xml external entity",
]

TOPIC_ALIASES = {
    "2fa": "mfa",
    "acao": "cors",
    "ato": "account takeover",
    "csrf": "csrf",
    "csp": "content security policy",
    "deserialize": "deserialization",
    "deserialisation": "deserialization",
    "deserialise": "deserialization",
    "graphql": "graphql",
    "idor": "idor",
    "jwt": "json web token",
    "lfi": "local file inclusion",
    "mongodb": "nosql injection",
    "nosql": "nosql injection",
    "oauth": "oauth",
    "oidc": "oauth",
    "rfi": "remote file inclusion",
    "sqli": "sql injection",
    "ssrf": "server side request forgery",
    "ssti": "server side template injection",
    "websockets": "websocket",
    "xxe": "xml external entity",
}


def _topic_terms_from_blob(blob):
    """Extract stable topic terms from titles, paths, headings, and queries."""
    lower = (blob or "").lower().replace("_", "-")
    normalized = re.sub(r"[^a-z0-9+#.$/-]+", " ", lower)
    terms = set()
    for phrase in TOPIC_PHRASES:
        if phrase in normalized:
            terms.add(TOPIC_ALIASES.get(phrase, phrase))

    parts = [part for part in re.split(r"[^a-z0-9+#.$]+", normalized) if part]
    for token in parts:
        token = token.strip("-/.")
        if token.endswith(".md"):
            token = token[:-3].strip("-/.")
        if token.isdigit():
            continue
        if len(token) < 3 or token in TOPIC_STOPWORDS:
            continue
        token = TOPIC_ALIASES.get(token, token)
        terms.add(token)
        if token.endswith("ies") and len(token) > 5:
            terms.add(token[:-3] + "y")
        elif token.endswith("es") and len(token) > 5:
            terms.add(token[:-2])
        elif token.endswith("s") and len(token) > 4 and not token.endswith(("ss", "us")):
            terms.add(token[:-1])
    return terms


def _topic_terms_related(left, right):
    left = (left or "").lower()
    right = (right or "").lower()
    if not left or not right:
        return False
    if left == right:
        return True
    if len(left) >= 5 and right.startswith(left):
        return True
    if len(right) >= 5 and left.startswith(right):
        return True
    left_parts = set(left.split())
    right_parts = set(right.split())
    return bool(left_parts and right_parts and left_parts & right_parts)


def _matched_topic_terms(query_topics, page_topics):
    matched = set()
    for query_topic in query_topics:
        for page_topic in page_topics:
            if _topic_terms_related(query_topic, page_topic):
                matched.add(page_topic)
    return matched


def _query_topic_terms(query):
    return _topic_terms_from_blob(query)


def _page_topic_terms(page):
    blob = " ".join([
        page.get("title", ""),
        page.get("path", ""),
        page.get("category", ""),
        page.get("subcategory", ""),
        " ".join(page.get("headings", [])[:12]),
        " ".join(page.get("tags", [])),
    ])
    return _topic_terms_from_blob(blob)


def _page_primary_topic_terms(page):
    blob = " ".join([
        page.get("title", ""),
        page.get("path", ""),
        page.get("category", ""),
        page.get("subcategory", ""),
        " ".join(page.get("tags", [])),
    ])
    return _topic_terms_from_blob(blob)


@dataclass
class KBPage:
    path: str
    title: str
    category: str
    subcategory: str
    sha256: str
    size: int
    headings: list
    tags: list
    risk_score: int
    code_blocks: int
    search_text: str
    chunks: list
    methodology_steps: list
    attack_patterns: list
    prerequisites: list
    chains: list
    payload_snippets: list
    image_refs: list
    image_text_refs: list
    links: list


@dataclass
class KBImage:
    path: str
    sha256: str
    extension: str
    size: int
    width: int
    height: int
    kind: str
    visual_features: dict
    extracted_text: str
    ocr_status: str
    referenced_by: list


def resolve_hacktricks_src(path):
    root = Path(path or "~/hacktricks/src").expanduser()
    if root.name != "src" and (root / "src").is_dir():
        root = root / "src"
    return root


def _title_from_markdown(text, fallback):
    for line in text.splitlines()[:100]:
        stripped = line.strip()
        if stripped.startswith("#"):
            return _clean_cue_text(stripped.lstrip("#").strip())[:160] or fallback
    return fallback.replace("-", " ").replace("_", " ").title()


def _decode_mojibake(text):
    if not isinstance(text, str):
        return ""
    if any(marker in text for marker in ("â", "Ã", "Â")):
        try:
            repaired = text.encode("latin1", errors="ignore").decode("utf-8", errors="ignore")
            if len(repaired) >= len(text) * 0.5:
                return repaired
        except Exception:
            pass
    return text


def _clean_cue_text(text, limit=500):
    text = _decode_mojibake(str(text or ""))
    replacements = {
        "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"',
        "\u2013": "-", "\u2014": "-", "\u2026": "...", "\xa0": " ",
    }
    for src, dst in replacements.items():
        text = text.replace(src, dst)
    text = re.sub(r"\\_", "_", text)
    text = re.sub(r"(\*\*|__)(.*?)\1", r"\2", text)
    text = text.replace("**", "").replace("__", "")
    text = unicodedata.normalize("NFKD", text)
    text = text.encode("ascii", errors="ignore").decode("ascii", errors="ignore")
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) <= limit:
        return text
    clipped = text[:limit].rstrip()
    boundary = max(clipped.rfind(" "), clipped.rfind("."), clipped.rfind(","), clipped.rfind(";"), clipped.rfind(":"))
    if boundary >= max(40, limit - 45):
        clipped = clipped[:boundary].rstrip()
    return clipped.rstrip(" ,;:") + "..."


def _cue_quality(text):
    text = _clean_cue_text(text, limit=1200)
    if len(text) < 18:
        return 0
    tokens = re.findall(r"[a-zA-Z0-9_./:-]{2,}", text.lower())
    if not tokens:
        return 0
    alpha = sum(ch.isalpha() for ch in text)
    printable = sum(ch.isprintable() and not ch.isspace() for ch in text)
    ratio = alpha / max(printable, 1)
    security_hits = sum(1 for token in tokens if token in SECURITY_CUE_WORDS)
    code_hits = len(re.findall(r"(?:https?://|/[a-z0-9_.-]+|[A-Z]{3,7} /|[a-z0-9_-]+=|<[^>]+>|\\b(?:GET|POST|PUT|PATCH|DELETE)\\b)", text, flags=re.I))
    repeated_noise = len(re.findall(r"\b(?:ee|ae|oe|uc|rn|cc|tt|rr){2,}\b", text.lower()))
    quality = security_hits * 3 + code_hits * 2
    if ratio < 0.45:
        quality -= 4
    if repeated_noise:
        quality -= repeated_noise
    if len(set(tokens[:30])) < max(4, len(tokens[:30]) // 4):
        quality -= 4
    return quality


def _extract_code_blocks(text):
    return [
        {"lang": (m.group(1) or "").strip(), "code": m.group(2).strip()}
        for m in re.finditer(r"```([^\n`]*)\n(.*?)```", text, re.S)
    ]


def _extract_payload_snippets(text, code_blocks, limit=12):
    snippets = []
    patterns = [
        r"(?im)^\s*(?:curl|httpx|nuclei|sqlmap|ffuf|wfuzz|nmap|python3?|node|openssl|nc|dig|host)\b.{0,500}",
        r"(?im)^\s*(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+/.{0,500}",
        r"(?i)(?:<script|onerror=|javascript:|__proto__|constructor\.prototype|169\.254\.169\.254|union\s+select|sleep\(|benchmark\()",
    ]
    for block in code_blocks:
        code = block["code"]
        if any(re.search(p, code) for p in patterns):
            snippets.append(code[:700])
        if len(snippets) >= limit:
            return snippets
    for pattern in patterns:
        for match in re.finditer(pattern, text):
            snippets.append(match.group(0).strip()[:700])
            if len(snippets) >= limit:
                return snippets
    return snippets


def _plain_markdown(line):
    if "{{#include" in line:
        return ""
    line = re.sub(r"`([^`]+)`", r"\1", line)
    line = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", line)
    line = re.sub(r"<[^>]+>", " ", line)
    line = re.sub(r"\s+", " ", line)
    return _clean_cue_text(line.strip(" -*\t\r\n"))


def _extract_chunks(text, rel_path, max_chars=1800, limit=160):
    """Split a HackTricks page into searchable heading-aware chunks."""
    chunks = []
    current_heading = Path(str(rel_path)).stem.replace("-", " ").title()
    buf = []

    def flush():
        if not buf:
            return
        body = "\n".join(buf).strip()
        if not body:
            buf.clear()
            return
        while len(body) > max_chars:
            part = body[:max_chars]
            cut = max(part.rfind("\n"), part.rfind(". "), part.rfind("; "))
            if cut < max_chars // 2:
                cut = max_chars
            chunk_text = body[:cut].strip()
            chunks.append({
                "heading": current_heading[:180],
                "text": chunk_text,
                "tags": _classify_tags(f"{current_heading} {chunk_text[:5000]}"),
            })
            body = body[cut:].strip()
            if len(chunks) >= limit:
                return
        if body and len(chunks) < limit:
            chunks.append({
                "heading": current_heading[:180],
                "text": body[:max_chars],
                "tags": _classify_tags(f"{current_heading} {body[:5000]}"),
            })
        buf.clear()

    in_code = False
    for raw in text.splitlines():
        if raw.strip().startswith("```"):
            in_code = not in_code
            buf.append(raw)
            continue
        heading = re.match(r"^#{1,6}\s+(.+)$", raw)
        if heading and not in_code:
            flush()
            current_heading = _plain_markdown(heading.group(1)) or current_heading
            continue
        if raw.strip() or buf:
            buf.append(raw)
        if sum(len(item) + 1 for item in buf) >= max_chars:
            flush()
        if len(chunks) >= limit:
            break
    flush()
    return chunks[:limit]


def _extract_lines_by_patterns(text, patterns, limit=80):
    matches = []
    in_code = False
    current_heading = ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if stripped.startswith("```"):
            in_code = not in_code
            continue
        heading = re.match(r"^#{1,6}\s+(.+)$", stripped)
        if heading:
            current_heading = _plain_markdown(heading.group(1))
            continue
        if not stripped or in_code:
            continue
        cleaned = _plain_markdown(stripped)
        if len(cleaned) < 8:
            continue
        lower = f"{current_heading} {cleaned}".lower()
        if any(re.search(pattern, lower) for pattern in patterns):
            matches.append({
                "heading": current_heading[:160],
                "text": cleaned[:500],
            })
            if len(matches) >= limit:
                break
    return matches


def _extract_methodology_steps(text, code_blocks, limit=100):
    patterns = [
        r"\b(test|check|enumerat|scan|fuzz|bruteforce|brute force|probe|discover|validate|verify)\b",
        r"\b(exploit|bypass|escalat|dump|extract|exfiltrat|pivot|spray)\b",
        r"\b(nmap|ffuf|wfuzz|sqlmap|nuclei|curl|httpx|subfinder|ldapsearch|smbclient|kerbrute)\b",
    ]
    steps = _extract_lines_by_patterns(text, patterns, limit=limit)
    for block in code_blocks:
        code = block["code"].strip()
        if re.search(r"(?im)^\s*(curl|nmap|ffuf|wfuzz|sqlmap|nuclei|python3?|ldapsearch|smbclient|kerbrute)\b", code):
            steps.append({
                "heading": "Code command",
                "text": code.splitlines()[0][:500],
            })
        if len(steps) >= limit:
            break
    return steps[:limit]


def _extract_prerequisites(text, limit=80):
    patterns = [
        r"\b(prereq|require|requirement|required|needs?|before|first|initial access)\b",
        r"\b(if|when|only if|must|should have|you need|valid account|authenticated|permission)\b",
        r"\b(scope|authorization|credential|token|session|test account)\b",
    ]
    return _extract_lines_by_patterns(text, patterns, limit=limit)


def _extract_chains(text, limit=80):
    patterns = [
        r"\b(chain|chaining|leads? to|from .+ to |to rce|to ssrf|to xss|to account takeover)\b",
        r"\b(escalat|pivot|bypass .+ then|combine|post exploitation|lateral movement)\b",
        r"(?:->|=>|-->)",
    ]
    return _extract_lines_by_patterns(text, patterns, limit=limit)


def _extract_attack_patterns(text, headings, tags, limit=60):
    pattern_words = [
        "injection", "bypass", "takeover", "smuggling", "pollution", "deserialization",
        "upload", "traversal", "escalation", "forgery", "redirect", "disclosure",
        "rce", "xss", "ssrf", "idor", "csrf", "ssti", "xxe", "lfi", "rfi",
    ]
    patterns = []
    for heading in headings:
        lower = heading.lower()
        if any(word in lower for word in pattern_words):
            patterns.append({"source": "heading", "text": heading[:220]})
    for tag in tags:
        patterns.append({"source": "tag", "text": tag})
    for line in _extract_lines_by_patterns(text, [r"\b(vulnerab|attack|exploit|abuse|misconfig|bypass)\b"], limit=limit):
        patterns.append({"source": "body", "text": line["text"]})
        if len(patterns) >= limit:
            break
    seen = set()
    deduped = []
    for item in patterns:
        key = item["text"].lower()
        if key not in seen:
            seen.add(key)
            deduped.append(item)
    return deduped[:limit]


def _extract_refs(text):
    image_refs = []
    links = []
    seen_images = set()
    for alt, target in re.findall(r"!\[([^\]]*)\]\(<([^>]+)>\)", text):
        key = (alt.strip(), target.strip())
        seen_images.add(key)
        image_refs.append({"alt": key[0], "target": key[1]})
    for alt, target in re.findall(r"!\[([^\]]*)\]\((?!<)([^)\n]+)\)", text):
        key = (alt.strip(), target.strip())
        if key not in seen_images:
            seen_images.add(key)
            image_refs.append({"alt": key[0], "target": key[1]})

    for tag in re.findall(r"<(?:img|source)\b[^>]*>", text, flags=re.I):
        source = re.search(r"\b(?:src|srcset)\s*=\s*([\"'])(.*?)\1", tag, flags=re.I | re.S)
        if not source:
            continue
        alt_match = re.search(r"\balt\s*=\s*([\"'])(.*?)\1", tag, flags=re.I | re.S)
        alt = alt_match.group(2).strip() if alt_match else ""
        targets = [part.strip().split()[0] for part in source.group(2).split(",") if part.strip()]
        for target in targets:
            key = (alt, target)
            if key not in seen_images:
                seen_images.add(key)
                image_refs.append({"alt": alt, "target": target})

    seen_links = set()
    for label, target in re.findall(r"(?<!!)\[([^\]]+)\]\(<([^>]+)>\)", text):
        key = (label.strip()[:120], target.strip())
        seen_links.add(key)
        links.append({"label": key[0], "target": key[1]})
    for label, target in re.findall(r"(?<!!)\[([^\]]+)\]\((?!<)([^)\n]+)\)", text):
        key = (label.strip()[:120], target.strip())
        if key not in seen_links:
            links.append({"label": key[0], "target": key[1]})
    return image_refs, links[:80]


def _classify_tags(haystack):
    lower = haystack.lower()
    tags = []
    for tag, keywords in TAG_KEYWORDS.items():
        matched = False
        for keyword in keywords:
            escaped = re.escape(keyword.lower())
            if re.search(rf"(?<![a-z0-9]){escaped}(?![a-z0-9])", lower):
                matched = True
                break
        if matched:
            tags.append(tag)
    return sorted(tags)


def _risk_score(text, tags, code_count, payload_count):
    lower = text.lower()
    score = sum(2 for word in RISK_WORDS if word in lower)
    score += min(10, len(tags))
    score += min(8, code_count)
    score += min(12, payload_count * 2)
    return min(score, 100)


def _image_dimensions(path):
    try:
        data = path.read_bytes()[:4096]
        if data.startswith(b"\x89PNG\r\n\x1a\n") and len(data) >= 24:
            return struct.unpack(">II", data[16:24])
        if data.startswith(b"\xff\xd8"):
            i = 2
            full = path.read_bytes()
            while i + 9 < len(full):
                if full[i] != 0xFF:
                    i += 1
                    continue
                marker = full[i + 1]
                size = int.from_bytes(full[i + 2:i + 4], "big")
                if marker in {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}:
                    return (
                        int.from_bytes(full[i + 7:i + 9], "big"),
                        int.from_bytes(full[i + 5:i + 7], "big"),
                    )
                i += 2 + size
        if path.suffix.lower() == ".svg":
            text = path.read_text(errors="replace")[:3000]
            width = re.search(r'\bwidth=["\']?([0-9.]+)', text)
            height = re.search(r'\bheight=["\']?([0-9.]+)', text)
            if width and height:
                return int(float(width.group(1))), int(float(height.group(1)))
            viewbox = re.search(r'viewBox=["\'][^"\']*\s([0-9.]+)\s([0-9.]+)["\']', text)
            if viewbox:
                return int(float(viewbox.group(1))), int(float(viewbox.group(2)))
    except Exception:
        pass
    return 0, 0


def _image_kind(path, referenced_by, width, height):
    haystack = f"{path} {' '.join(referenced_by)}".lower()
    if any(word in haystack for word in ["flow", "workflow", "diagram", "schema", "graph", "attack"]):
        return "diagram"
    if any(word in haystack for word in ["screenshot", "burp", "request", "response", "console"]):
        return "screenshot"
    if path.suffix.lower() == ".svg":
        return "vector"
    if width > 900 and height > 500:
        return "large-visual"
    return "image"


def _extract_svg_text(path, limit=3000):
    if path.suffix.lower() != ".svg":
        return ""
    try:
        text = path.read_text(errors="replace")
    except Exception:
        return ""
    values = []
    for pattern in [
        r"<title[^>]*>(.*?)</title>",
        r"<desc[^>]*>(.*?)</desc>",
        r"<text[^>]*>(.*?)</text>",
        r"<tspan[^>]*>(.*?)</tspan>",
    ]:
        values.extend(re.findall(pattern, text, flags=re.I | re.S))
    cleaned = " ".join(_plain_markdown(value) for value in values)
    return re.sub(r"\s+", " ", cleaned).strip()[:limit]


def _ocr_image_text(path, features, base_kind, limit=3000):
    """Optional OCR hook. It is used only when tesseract is installed locally."""
    tesseract = shutil.which("tesseract")
    if not tesseract:
        return "", "not-installed"
    if path.suffix.lower() == ".svg":
        return "", "svg-text"
    if path.suffix.lower() not in {".png", ".jpg", ".jpeg", ".webp", ".gif"}:
        return "", "unsupported"

    try:
        size = path.stat().st_size
    except Exception:
        size = 0
    if size and size > 4_000_000:
        return "", "skipped-large"

    visual_class = features.get("visual_class")
    diagram_score = features.get("diagram_score", 0)
    looks_textual = (
        base_kind in {"diagram", "screenshot", "large-visual"}
        or visual_class in {"diagram-like", "screenshot-like"}
        or diagram_score >= 40
    )
    if not looks_textual:
        return "", "skipped-nontextual"

    try:
        result = subprocess.run(
            [tesseract, str(path), "stdout", "--psm", "6", "-l", "eng"],
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=10,
        )
    except subprocess.TimeoutExpired:
        return "", "timeout"
    except Exception:
        return "", "error"
    if result.returncode != 0:
        return "", "error"
    text = re.sub(r"\s+", " ", result.stdout).strip()[:limit]
    text = _clean_cue_text(text, limit=limit)
    return text, ("extracted" if text else "attempted-empty")


def _visual_features(path, width, height):
    features = {
        "aspect_ratio": round(width / height, 3) if width and height else 0,
        "orientation": "unknown",
        "approx_colors": 0,
        "edge_mean": 0,
        "diagram_score": 0,
        "visual_class": "unknown",
        "ocr_available": bool(shutil.which("tesseract")),
    }
    if width and height:
        if width > height * 1.25:
            features["orientation"] = "wide"
        elif height > width * 1.25:
            features["orientation"] = "tall"
        else:
            features["orientation"] = "balanced"

    if path.suffix.lower() == ".svg":
        features["visual_class"] = "vector"
        features["diagram_score"] = 40
        return features

    try:
        from PIL import Image, ImageFilter, ImageStat

        with Image.open(path) as img:
            features["mode"] = img.mode
            features["has_alpha"] = img.mode in {"RGBA", "LA"} or ("transparency" in img.info)
            thumb = img.convert("RGB")
            thumb.thumbnail((160, 160))
            colors = thumb.getcolors(maxcolors=8192)
            features["approx_colors"] = len(colors) if colors else 8192
            gray = thumb.convert("L")
            edge = gray.filter(ImageFilter.FIND_EDGES)
            edge_mean = ImageStat.Stat(edge).mean[0]
            features["edge_mean"] = round(edge_mean, 2)
            diagram_score = 0
            if features["approx_colors"] and features["approx_colors"] < 512:
                diagram_score += 25
            if edge_mean > 18:
                diagram_score += 25
            if width > 700 or height > 500:
                diagram_score += 15
            if path.suffix.lower() in {".png", ".gif"}:
                diagram_score += 10
            if features["orientation"] in {"wide", "balanced"}:
                diagram_score += 10
            features["diagram_score"] = min(diagram_score, 100)
            if diagram_score >= 50:
                features["visual_class"] = "diagram-like"
            elif features["approx_colors"] > 3000:
                features["visual_class"] = "photo-like"
            else:
                features["visual_class"] = "screenshot-like"
    except Exception:
        pass
    return features


def _refine_image_kind(base_kind, features, extracted_text):
    if base_kind in {"diagram", "screenshot", "vector"}:
        return base_kind
    text = (extracted_text or "").lower()
    if any(word in text for word in ["flow", "diagram", "attack", "workflow", "step"]):
        return "diagram"
    if features.get("visual_class") == "diagram-like":
        return "diagram"
    if features.get("visual_class") == "screenshot-like":
        return "screenshot"
    return base_kind


def _image_ref_keys(target):
    cleaned = str(target or "").split("#", 1)[0].split("?", 1)[0].strip().strip("<>\"'")
    if not cleaned:
        return []
    normalized = cleaned.replace("\\", "/")
    parts = [normalized, normalized.lstrip("./"), Path(normalized).name]
    collapsed = []
    for part in parts:
        if not part:
            continue
        while "/../" in part:
            part = re.sub(r"(^|/)[^/]+/\.\./", r"\1", part)
        collapsed.append(part.lstrip("/"))
    return list(dict.fromkeys(collapsed))


def _attach_image_text_to_pages(page_dicts, image_dicts, limit_per_page=20):
    image_text_index = {}
    for image in image_dicts:
        text = (image.get("extracted_text") or "").strip()
        if not text:
            continue
        for key in _image_ref_keys(image.get("path", "")):
            image_text_index.setdefault(key, []).append(image)

    linked_count = 0
    for page in page_dicts:
        refs = []
        for ref in page.get("image_refs", []):
            for key in _image_ref_keys(ref.get("target", "")):
                for image in image_text_index.get(key, []):
                    refs.append({
                        "image": image.get("path"),
                        "kind": image.get("kind"),
                        "text": _clean_cue_text(image.get("extracted_text", ""), limit=1200),
                        "quality": _cue_quality(image.get("extracted_text", "")),
                    })
        deduped = []
        seen = set()
        for ref in refs:
            key = (ref["image"], ref["text"][:80])
            if key in seen:
                continue
            seen.add(key)
            deduped.append(ref)
            if len(deduped) >= limit_per_page:
                break
        page["image_text_refs"] = deduped
        linked_count += len(deduped)
    return linked_count


def build_knowledge_base(hacktricks_path, previous_kb=None, progress=None):
    root = resolve_hacktricks_src(hacktricks_path)
    if not root.exists():
        raise FileNotFoundError(f"HackTricks src path not found: {root}")

    pages = []
    image_ref_index = defaultdict(list)
    reused_pages = 0
    can_reuse_pages = (previous_kb or {}).get("schema") == KB_SCHEMA
    previous_pages = {
        item.get("path"): item
        for item in (previous_kb or {}).get("pages", [])
        if item.get("path")
    }

    markdown_files = sorted(root.rglob("*.md"))
    for page_index, md in enumerate(markdown_files, start=1):
        rel = md.relative_to(root)
        text = md.read_text(errors="replace")
        page_sha256 = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()
        previous = previous_pages.get(str(rel))
        if can_reuse_pages and previous and previous.get("sha256") == page_sha256 and previous.get("search_text") == text:
            reused = dict(previous)
            pages.append(reused)
            for ref in reused.get("image_refs", []):
                target = ref.get("target", "").split("#", 1)[0].split("?", 1)[0]
                if target:
                    image_ref_index[target].append(str(rel))
                    image_ref_index[Path(target).name].append(str(rel))
            reused_pages += 1
            if progress:
                progress("pages", page_index, len(markdown_files))
            continue
        headings = [h.strip().lstrip("#").strip()[:180] for h in re.findall(r"(?m)^#{1,6}\s+(.+)$", text)]
        code_blocks = _extract_code_blocks(text)
        image_refs, links = _extract_refs(text)
        for ref in image_refs:
            target = ref["target"].split("#", 1)[0].split("?", 1)[0]
            if target:
                image_ref_index[target].append(str(rel))
                image_ref_index[Path(target).name].append(str(rel))
        category = rel.parts[0] if len(rel.parts) > 1 else "_root"
        subcategory = "/".join(rel.parts[:2]) if len(rel.parts) > 2 else category
        title = _title_from_markdown(text, md.stem)
        tags = _classify_tags(f"{title} {rel} {' '.join(headings[:20])} {text[:8000]}")
        snippets = _extract_payload_snippets(text, code_blocks)
        chunks = _extract_chunks(text, rel)
        methodology_steps = _extract_methodology_steps(text, code_blocks)
        prerequisites = _extract_prerequisites(text)
        chains = _extract_chains(text)
        attack_patterns = _extract_attack_patterns(text, headings, tags)
        pages.append(KBPage(
            path=str(rel),
            title=title,
            category=category,
            subcategory=subcategory,
            sha256=page_sha256,
            size=len(text.encode("utf-8", errors="replace")),
            headings=headings[:80],
            tags=tags,
            risk_score=_risk_score(text, tags, len(code_blocks), len(snippets)),
            code_blocks=len(code_blocks),
            search_text=text,
            chunks=chunks,
            methodology_steps=methodology_steps,
            attack_patterns=attack_patterns,
            prerequisites=prerequisites,
            chains=chains,
            payload_snippets=snippets,
            image_refs=image_refs[:40],
            image_text_refs=[],
            links=links,
        ))
        if progress:
            progress("pages", page_index, len(markdown_files))

    images = []
    reused_images = 0
    previous_images = {
        item.get("path"): item
        for item in (previous_kb or {}).get("images", [])
        if item.get("path")
    }
    image_files = sorted(p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in IMAGE_EXTENSIONS)
    for image_index, image in enumerate(image_files, start=1):
        rel = image.relative_to(root)
        refs = sorted(set(image_ref_index.get(str(rel), []) + image_ref_index.get(image.name, [])))
        image_sha256 = hashlib.sha256(image.read_bytes()).hexdigest()
        previous = previous_images.get(str(rel))
        if previous and previous.get("sha256") == image_sha256:
            images.append(KBImage(
                path=str(rel),
                sha256=image_sha256,
                extension=image.suffix.lower(),
                size=image.stat().st_size,
                width=previous.get("width", 0),
                height=previous.get("height", 0),
                kind=previous.get("kind", "image"),
                visual_features=previous.get("visual_features", {}),
                extracted_text=previous.get("extracted_text", ""),
                ocr_status=previous.get("ocr_status", "reused"),
                referenced_by=refs[:30],
            ))
            reused_images += 1
            if progress:
                progress("images", image_index, len(image_files))
            continue
        width, height = _image_dimensions(image)
        features = _visual_features(image, width, height)
        base_kind = _image_kind(rel, refs, width, height)
        svg_text = _extract_svg_text(image)
        if svg_text:
            extracted_text = svg_text
            ocr_status = "svg-text"
        else:
            extracted_text, ocr_status = _ocr_image_text(image, features, base_kind)
        images.append(KBImage(
            path=str(rel),
            sha256=image_sha256,
            extension=image.suffix.lower(),
            size=image.stat().st_size,
            width=width,
            height=height,
            kind=_refine_image_kind(base_kind, features, extracted_text),
            visual_features=features,
            extracted_text=extracted_text,
            ocr_status=ocr_status,
            referenced_by=refs[:30],
        ))
        if progress:
            progress("images", image_index, len(image_files))

    page_dicts = [asdict(page) if isinstance(page, KBPage) else page for page in pages]
    image_dicts = [asdict(image) for image in images]
    image_text_links = _attach_image_text_to_pages(page_dicts, image_dicts)
    stats = summarize_kb_pages(page_dicts, image_dicts)
    stats["image_text_links"] = image_text_links
    stats["pages_reused"] = reused_pages
    stats["images_reused"] = reused_images

    return {
        "schema": KB_SCHEMA,
        "built_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": str(root),
        "pages": page_dicts,
        "images": image_dicts,
        "stats": stats,
    }


def summarize_kb_pages(pages, images):
    categories = Counter(page["category"] for page in pages)
    subcategories = Counter(page["subcategory"] for page in pages)
    tags = Counter(tag for page in pages for tag in page["tags"])
    image_kinds = Counter(image["kind"] for image in images)
    visual_classes = Counter(image.get("visual_features", {}).get("visual_class", "unknown") for image in images)
    ocr_statuses = Counter(image.get("ocr_status", "unknown") for image in images)
    return {
        "pages": len(pages),
        "images": len(images),
        "full_text_pages": sum(1 for page in pages if page.get("search_text")),
        "full_text_chars": sum(len(page.get("search_text", "")) for page in pages),
        "code_blocks": sum(page["code_blocks"] for page in pages),
        "chunks": sum(len(page.get("chunks", [])) for page in pages),
        "methodology_steps": sum(len(page.get("methodology_steps", [])) for page in pages),
        "attack_patterns": sum(len(page.get("attack_patterns", [])) for page in pages),
        "prerequisites": sum(len(page.get("prerequisites", [])) for page in pages),
        "chains": sum(len(page.get("chains", [])) for page in pages),
        "payload_snippets": sum(len(page["payload_snippets"]) for page in pages),
        "image_text_assets": sum(1 for image in images if image.get("extracted_text")),
        "referenced_images": sum(1 for image in images if image.get("referenced_by")),
        "unreferenced_images": sum(1 for image in images if not image.get("referenced_by")),
        "pages_with_image_text": sum(1 for page in pages if page.get("image_text_refs")),
        "page_image_text_refs": sum(len(page.get("image_text_refs", [])) for page in pages),
        "ocr_attempted": sum(count for status, count in ocr_statuses.items() if status in {"extracted", "attempted-empty", "timeout", "error"}),
        "categories": dict(sorted(categories.items())),
        "top_subcategories": dict(subcategories.most_common(80)),
        "top_tags": dict(tags.most_common(40)),
        "image_kinds": dict(sorted(image_kinds.items())),
        "visual_classes": dict(sorted(visual_classes.items())),
        "ocr_statuses": dict(sorted(ocr_statuses.items())),
    }


def save_kb(kb, output_path=None):
    out = Path(output_path or DEFAULT_KB_PATH).expanduser()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(kb, indent=2, ensure_ascii=False), encoding="utf-8")
    return out


def load_kb(path=None):
    kb_path = Path(path or DEFAULT_KB_PATH).expanduser()
    return json.loads(kb_path.read_text(encoding="utf-8"))


def search_kb(kb, query, limit=25):
    query_lower = query.strip().lower()
    stop_terms = {"prereq", "prereqs", "prerequisite", "prerequisites", "methodology", "testing", "vulnerability", "vulnerabilities"}
    terms = [term.lower() for term in re.split(r"\s+", query_lower) if term.strip() and term.lower() not in stop_terms]
    meaningful_terms = [
        term for term in terms
        if len(term) >= 4 and term not in GENERIC_SEARCH_TERMS
    ]
    active_hints = [
        hints for phrase, hints in QUERY_HINTS.items()
        if phrase in query_lower
    ]
    active_profiles = _active_topic_profiles(query_lower)
    query_topics = _query_topic_terms(query_lower)
    telegram_token_query = "telegram" in query_lower or "bot token" in query_lower
    source_map_query = "source map" in query_lower or "sourcemap" in query_lower
    fuzzing_query = "fuzz" in query_lower
    javascript_injection_query = "javascript injection" in query_lower or "js injection" in query_lower
    sql_injection_query = ("sql injection" in query_lower or "sqli" in query_lower) and "nosql" not in query_lower
    web_methodology_query = "web methodology" in query_lower or "web vulnerabilities methodology" in query_lower
    dom_query = (
        "dom xss" in query_lower
        or "dom vulnerability" in query_lower
        or "dom vulnerabilities" in query_lower
        or query_lower.strip() == "dom"
    )
    postmessage_query = "postmessage" in query_lower or "post message" in query_lower
    subdomain_takeover_query = "subdomain takeover" in query_lower or ("subdomain" in query_lower and "takeover" in query_lower)
    source_root = Path(kb.get("source", "")).expanduser()
    scored = []
    for page in kb.get("pages", []):
        page_path = page.get("path", "").lower()
        page_title = page.get("title", "").lower()
        page_category = page.get("category", "")
        title_path = f"{page['title']} {page['path']} {page['subcategory']}".lower()
        headings_tags = f"{' '.join(page['headings'])} {' '.join(page['tags'])}".lower()
        # Search every indexed item. Limiting these collections made files appear
        # indexed while silently missing terms found later in long pages.
        snippets = " ".join(page.get("payload_snippets", [])).lower()
        chunks = " ".join(chunk.get("text", "") for chunk in page.get("chunks", [])).lower()
        page_text = page.get("search_text", "")
        if not page_text and source_root:
            try:
                page_text = (source_root / page.get("path", "")).read_text(errors="replace")
            except (OSError, ValueError):
                page_text = ""
        searchable_body = page_text.lower() if page_text else chunks
        image_text = " ".join(ref.get("text", "") for ref in page.get("image_text_refs", [])).lower()
        extracted = " ".join(
            item.get("text", "")
            for field in ("methodology_steps", "attack_patterns", "prerequisites", "chains")
            for item in page.get(field, [])
        ).lower()
        score = 0
        matched_meaningful = set()
        page_topics = _page_topic_terms(page)
        primary_page_topics = _page_primary_topic_terms(page)
        matched_topics = _matched_topic_terms(query_topics, page_topics)
        matched_primary_topics = _matched_topic_terms(query_topics, primary_page_topics)
        if matched_topics:
            score += 35 * len(matched_topics)
            score += 110 * len(matched_primary_topics)
            primary_topic_text = f"{title_path} {headings_tags}"
            if matched_primary_topics or any(topic in primary_topic_text for topic in matched_topics):
                score += 55
            for term in meaningful_terms:
                if any(_topic_terms_related(term, topic) for topic in matched_topics):
                    matched_meaningful.add(term)
        for term in terms:
            title_hits = title_path.count(term)
            heading_hits = headings_tags.count(term)
            extracted_hits = extracted.count(term)
            image_hits = image_text.count(term)
            snippet_hits = snippets.count(term)
            body_hits = searchable_body.count(term)
            score += min(title_hits, 4) * 8
            score += min(heading_hits, 10) * 4
            score += min(extracted_hits, 12) * 2
            score += min(image_hits, 8) * 2
            score += min(snippet_hits, 10)
            score += min(body_hits, 20)
            if term in meaningful_terms and (title_hits or heading_hits or extracted_hits or image_hits or snippet_hits or body_hits):
                matched_meaningful.add(term)
        full_haystack = f"{title_path} {headings_tags} {extracted} {snippets} {searchable_body} {image_text}"
        exact_content_match = bool(query_lower and query_lower in full_haystack)
        normalized_query = query_lower.lstrip("#").strip()
        normalized_title = page_title.lstrip("#").strip()
        exact_title_match = bool(normalized_query and normalized_query == normalized_title)
        title_phrase_match = bool(normalized_query and normalized_query in normalized_title)
        all_meaningful_matched = bool(meaningful_terms) and all(
            term in matched_meaningful for term in meaningful_terms
        )
        if all_meaningful_matched:
            score += 20
        if exact_title_match:
            score += 900
        elif title_phrase_match:
            score += 450

        if active_profiles:
            profile_matched = False
            for profile in active_profiles:
                if any(blocked in page_path for blocked in profile.get("exclude_paths", [])):
                    continue
                profile_categories = profile.get("categories")
                category_ok = not profile_categories or page_category in profile_categories
                path_hit = any(path_hint in page_path for path_hint in profile.get("paths", []))
                title_tag_text = f"{title_path} {headings_tags}"
                term_hit = any(term in title_tag_text for term in profile.get("terms", []))
                if profile.get("path_required") and not path_hit:
                    continue
                if not category_ok and not path_hit:
                    continue
                if path_hit or term_hit:
                    profile_matched = True
                    score += 140
                    matched_meaningful.update(meaningful_terms)
                    if path_hit:
                        score += 180
                    if page_path.endswith("/readme.md") or page_path.endswith(".md"):
                        score += 15
                    if page_category == "pentesting-web":
                        score += 30
                    elif page_category == "network-services-pentesting":
                        score += 15
                    break
            if not profile_matched:
                continue

        if telegram_token_query:
            preferred = any(item in page_path for item in [
                "github-leaked-secrets", "code-review", "source-code",
                "hacking-jwt", "oauth", "api-key", "hacking-with-cookies",
                "reset-password", "pentesting-web/readme.md", "git.md",
                "nextjs", "cache-deception", "parameter-pollution",
            ])
            primary_text = f"{title_path} {headings_tags}"
            exact_secret_topic = any(item in primary_text for item in [
                "github dorks", "leaked secrets", "source code", "api key",
                "jwt", "oauth", "cookie", "session", "javascript",
            ])
            if page_category not in WEB_RESEARCH_CATEGORIES:
                continue
            if not (preferred or exact_secret_topic):
                continue
            if any(item in page_path for item in [
                "prompt-injection", "wifi", "firmware", "forensics", "hardware",
                "spring-actuators", "nginx", "influxdb", "grafana", "mongodb",
            ]):
                continue
            if "/hacking-with-cookies/" in page_path and not page_path.endswith("readme.md"):
                continue
            if "/cache-deception/" in page_path and not page_path.endswith("readme.md"):
                continue
            if preferred:
                score += 90
                matched_meaningful.update(meaningful_terms)

        if source_map_query:
            source_signal = any(item in f"{title_path} {headings_tags}" for item in [
                "source map", "sourcemap", "sourcemaps", "sourcemapper",
            ])
            source_path = any(item in page_path for item in [
                "code-review", "source-code", "javascript", "nextjs", "angular",
                "web-vulnerabilities-methodology", "xss-cross-site-scripting/readme.md",
                "mass-assignment", "pentesting-web/readme.md",
            ])
            if page_category not in WEB_RESEARCH_CATEGORIES and not source_path:
                continue
            if not source_path and not source_signal:
                continue
            if any(item in page_path for item in ["ios", "android", "python", "linux", "windows", "sqlmap", "xs-search"]):
                continue
            if source_path:
                score += 100
                matched_meaningful.update(meaningful_terms)

        if fuzzing_query:
            fuzz_text = f"{title_path} {headings_tags}"
            fuzz_signal = any(item in fuzz_text for item in [
                "fuzzing", "fuzz", "coverage", "corpus", "grammar", "harness",
                "mutation", "automated vulnerability discovery",
            ])
            fuzz_path = any(item in page_path for item in [
                "fuzzing", "ai-assisted-fuzzing-and-vulnerability-discovery",
                "pocs-and-polygloths-cheatsheet",
            ])
            if not (fuzz_signal or fuzz_path):
                continue
            if page_path in ("summary.md", "readme.md") or page_category == "_root":
                continue
            if any(item in page_path for item in [
                "frida-configuration", "403-and-401", "135-pentesting-msrpc",
                "4840-pentesting-opc-ua", "integer-overflow.md",
                "other-js-tricks", "summary",
            ]):
                continue
            if fuzz_path:
                score += 180
                matched_meaningful.update(meaningful_terms)
            if "generic-methodologies-and-resources/fuzzing.md" in page_path:
                score += 320
            elif "ai-assisted-fuzzing-and-vulnerability-discovery" in page_path:
                score += 240
            elif "ksmbd-attack-surface-and-fuzzing" in page_path:
                score += 180

        if javascript_injection_query:
            js_path = any(item in page_path for item in [
                "xss-cross-site-scripting", "dom-xss", "dom-invader",
                "client-side-template-injection", "content-security-policy",
                "dangling-markup", "iframes-in-xss", "server-side-xss",
                "browser-extension-pentesting-methodology",
            ])
            js_signal = any(item in f"{title_path} {headings_tags}" for item in [
                "xss", "javascript", "script injection", "dom xss",
                "client side", "html injection", "csp",
            ])
            if page_category != "pentesting-web" and not js_path:
                continue
            if not (js_path or js_signal):
                continue
            if any(item in page_path for item in [
                "command-injection", "nosql-injection", "xpath-injection",
                "xslt-server-side-injection", "macos", "android", "ios",
                "mcp-servers",
            ]):
                continue
            if js_path:
                score += 140
                matched_meaningful.update(meaningful_terms)
            if "xss-cross-site-scripting/readme.md" in page_path:
                score += 220
            elif "dom-xss" in page_path:
                score += 200
            elif "dom-invader" in page_path:
                score += 170

        if sql_injection_query:
            sql_path = any(item in page_path for item in [
                "sql-injection", "mysql-injection", "postgresql-injection",
                "mssql-injection", "oracle-injection", "sqlite", "sqlmap",
            ])
            sql_signal = any(item in f"{title_path} {headings_tags}" for item in [
                "sql injection", "sqli", "mysql", "postgresql", "mssql",
                "oracle", "sqlite", "sqlmap", "union select",
            ])
            if page_category != "pentesting-web" and not sql_path:
                continue
            if not (sql_path or sql_signal):
                continue
            if any(item in page_path for item in [
                "ai-", "phishing", "mobile-pentesting", "windows-hardening",
                "xss-cross-site-scripting", "command-injection", "nosql-injection",
                "crlf", "ssti", "unicode-injection", "domain-subdomain",
            ]):
                continue
            if sql_path:
                score += 180
                matched_meaningful.update(meaningful_terms)
            if page_path.endswith("sql-injection/README.md".lower()) or "sql-injection/readme.md" in page_path:
                score += 260
            elif "mysql-injection" in page_path:
                score += 170
            elif "postgresql-injection" in page_path:
                score += 160
            elif "mssql-injection" in page_path:
                score += 160
            elif "oracle-injection" in page_path:
                score += 150

        if web_methodology_query:
            methodology_path = any(item in page_path for item in [
                "web-vulnerabilities-methodology",
                "network-services-pentesting/pentesting-web/readme.md",
                "pentesting-web/readme.md",
                "pocs-and-polygloths-cheatsheet",
            ])
            if not methodology_path:
                continue
            score += 220
            matched_meaningful.update(meaningful_terms)
            if "web-vulnerabilities-methodology" in page_path:
                score += 260
            elif "network-services-pentesting/pentesting-web/readme.md" in page_path:
                score += 240

        if dom_query:
            dom_path = any(item in page_path for item in [
                "dom-xss", "dom-invader", "postmessage-vulnerabilities",
                "xss-cross-site-scripting/readme.md", "client-side-template-injection",
                "browser-extension-pentesting-methodology",
            ])
            dom_signal = any(item in f"{title_path} {headings_tags}" for item in [
                "dom xss", "dom invader", "dom clobbering", "document object model",
                "postmessage", "client side", "sink", "source",
            ])
            if page_category != "pentesting-web" and not dom_path:
                continue
            if not (dom_path or dom_signal):
                continue
            if any(item in page_path for item in [
                "domain-subdomain", "external-forest-domain", "active-directory",
                "phishing-methodology", "pentesting-dns", "pentesting-smtp",
                "pentesting-whois", "pentesting-ldap", "cookies",
            ]):
                continue
            if dom_path:
                score += 150
                matched_meaningful.update(meaningful_terms)
            if "dom-xss" in page_path:
                score += 250
            elif "dom-invader" in page_path:
                score += 220
            elif "postmessage-vulnerabilities" in page_path:
                score += 180

        if postmessage_query:
            primary_text = f"{title_path} {headings_tags}"
            postmessage_signal = any(item in primary_text for item in [
                "postmessage", "post message", "window.postmessage", "message event",
            ])
            postmessage_path = any(item in page_path for item in [
                "postmessage-vulnerabilities", "dom-xss", "dom-invader",
                "browser-extension-pentesting-methodology", "xss-cross-site-scripting/readme.md",
            ])
            if page_category != "pentesting-web" and "browser-extension" not in page_path:
                continue
            if not (postmessage_signal or postmessage_path):
                continue
            if "phishing-methodology" in page_path or "domain-subdomain-takeover" in page_path:
                continue
            if postmessage_path:
                score += 100
                matched_meaningful.update(meaningful_terms)
            if "postmessage-vulnerabilities" in page_path:
                score += 250
            elif "dom-xss" in page_path:
                score += 180
            elif "dom-invader" in page_path:
                score += 160

        if subdomain_takeover_query:
            if "account-takeover" in page_path or "account takeover" in page_title:
                continue
            subdomain_signal = (
                "domain-subdomain-takeover" in page_path
                or ("subdomain" in f"{title_path} {headings_tags}" and "takeover" in f"{title_path} {headings_tags}")
                or ("domain" in page_title and "takeover" in page_title)
            )
            if not subdomain_signal:
                continue

        if exact_content_match:
            score += 250
        for hints in active_hints:
            for boost in hints.get("boost", []):
                if boost in full_haystack:
                    score += 18
            for path_hint in hints.get("paths", []):
                if path_hint in page_path:
                    score += 25
        if "source map" in query_lower:
            if "code-review-tools" in page_path or "source code review" in page_title:
                score += 120
            if "javascript" in full_haystack or "client side" in full_haystack:
                score += 25
            if "nextjs" in page_path or "angular" in page_path or "web-vulnerabilities-methodology" in page_path:
                score += 20
            if "xs-search" in page_path or "sqlmap" in page_path:
                score -= 25
        if "account takeover" in query_lower:
            if "domain-subdomain-takeover" in page_path or "subdomain takeover" in page_title:
                continue
            if any(item in page_path for item in ["account-takeover", "login-bypass", "reset-password", "registration", "oauth"]):
                score += 60
        if "auth token" in query_lower or "secret leakage" in query_lower or "credential exposure" in query_lower:
            platform_requested = any(platform in query_lower for platform in ["windows", "linux", "macos", "ios", "android", "active directory"])
            token_web_primary = any(item in page_path for item in [
                "hacking-jwt", "oauth", "code-review", "account-takeover",
                "github-leaked-secrets", "source-code", "api-key",
                "reset-password", "hacking-with-cookies",
            ])
            token_web_title = any(item in page_title for item in [
                "jwt", "oauth", "account takeover", "source code", "github",
                "leaks", "password reset", "cookie", "session",
            ])
            if "auth token" in query_lower and not platform_requested:
                if page.get("category") in PLATFORM_CATEGORIES:
                    continue
                if not (token_web_primary or token_web_title):
                    continue
            if "ssrf" in page_path or "cloud-ssrf" in page_path:
                score -= 160
            token_primary = token_web_primary
            token_title = token_web_title
            if token_primary:
                score += 55
            if token_title:
                score += 35
            if "auth token" in query_lower and not (token_primary or token_title):
                score -= 80
        if len(meaningful_terms) >= 2 and len(matched_meaningful) < 2:
            continue
        if len(meaningful_terms) >= 3 and len(matched_meaningful) < 2 and query_lower not in full_haystack:
            continue
        focus_terms = [term for term in terms if term in FOCUS_TERMS]
        if focus_terms:
            focus_haystack = f"{title_path} {' '.join(page.get('tags', []))}"
            if not any(term in focus_haystack for term in focus_terms):
                continue
        if query_topics and not active_profiles and not active_hints and len(meaningful_terms) <= 2:
            primary_topic_text = f"{title_path} {headings_tags}"
            primary_term_match = any(
                term in title_path or any(_topic_terms_related(term, topic) for topic in primary_page_topics)
                for term in meaningful_terms
            )
            if (
                not matched_primary_topics
                and not primary_term_match
                and not exact_content_match
                and not all_meaningful_matched
                and score < 120
            ):
                continue
        if page.get("category") == "pentesting-web":
            score += 4
        elif page.get("category") == "network-services-pentesting":
            score += 2
        elif page.get("category") == "generic-methodologies-and-resources":
            score += 1
        if page_path == "summary.md" and normalized_query != "summary":
            score -= 500
        if score >= 6:
            scored.append((score + page.get("risk_score", 0) / 100, page))
    scored.sort(key=lambda item: (-item[0], item[1]["path"]))
    return [page for _, page in scored[:limit]]


def _signals_from_report(report):
    signals = []
    for result in report.get("findings", []):
        if result.get("secrets"):
            signals.extend(["secret leakage", "auth token", "credential exposure"])
        if result.get("source_maps"):
            signals.extend(["source map disclosure", "client source disclosure"])
        dom = result.get("dom_xss", {})
        if dom.get("flows") or dom.get("sinks"):
            signals.extend(["dom xss", "postmessage", "client side xss"])
        if result.get("takeover"):
            signals.append("subdomain takeover")
        for fw in result.get("frameworks", []):
            name = fw.get("name", "").lower()
            cves = fw.get("cves", [])
            if not cves:
                continue
            if "jquery" in name:
                signals.extend(["jquery xss htmlprefilter prototype pollution", "dom xss jquery"])
            elif "react" in name:
                signals.extend(["react xss svg server side rendering", "dom xss react"])
            elif "lodash" in name or "underscore" in name:
                signals.append("prototype pollution lodash underscore")
            else:
                signals.append(f"{name} vulnerable javascript library")
        for ep in result.get("endpoints", [])[:200]:
            lower = ep.lower()
            if "login" in lower or "auth" in lower or "password" in lower:
                signals.append("auth login account takeover")
            if "redirect" in lower or "returnurl" in lower or "callback" in lower:
                signals.append("open redirect ssrf")
            if "user" in lower or "account" in lower or "order" in lower or "admin" in lower:
                signals.append("idor access control")
            if "upload" in lower or "file" in lower or "import" in lower:
                signals.append("file upload")
            if "graphql" in lower:
                signals.append("graphql")
    return sorted(set(signals))


def _prefer_web_pages(pages, signal, limit):
    platform_terms = {"windows", "linux", "macos", "android", "ios", "active directory", "kerberos"}
    signal_lower = signal.lower()
    if any(term in signal_lower for term in platform_terms):
        return pages[:limit]

    preferred = []
    secondary = []
    fallback = []
    for page in pages:
        path = page.get("path", "").lower()
        category = page.get("category", "")
        is_primary_web = (
            category == "pentesting-web"
            or category == "generic-methodologies-and-resources"
            or category == "AI"
            or "browser" in path
            or "oauth" in path
        )
        is_secondary_web = "pentesting-web" in path
        if is_primary_web:
            preferred.append(page)
        elif is_secondary_web:
            secondary.append(page)
        else:
            fallback.append(page)
    return (preferred + secondary + fallback)[:limit]


def _best_signal_image_cue(page, signal):
    signal_terms = {
        term for term in re.split(r"\s+", signal.lower())
        if len(term) >= 4 and term not in GENERIC_SEARCH_TERMS
    }
    focus_terms = {term for term in signal_terms if term in FOCUS_TERMS or term in SECURITY_CUE_WORDS}
    if not focus_terms:
        focus_terms = signal_terms
    candidates = []
    for ref in page.get("image_text_refs", []):
        text = _clean_cue_text(ref.get("text", ""), 1200)
        lower = text.lower()
        if ref.get("quality", 0) < 5:
            continue
        if focus_terms and not any(term in lower for term in focus_terms):
            continue
        candidates.append((ref.get("quality", 0), text))
    if not candidates:
        return ""
    candidates.sort(reverse=True)
    return candidates[0][1]


def generate_attack_plan(kb, report_path, limit_per_signal=5):
    report = json.loads(Path(report_path).expanduser().read_text(encoding="utf-8"))
    signals = _signals_from_report(report)
    lines = [
        "# BountyForge HackTricks Attack Plan",
        "",
        f"Report: {Path(report_path).expanduser()}",
        f"HackTricks KB source: {kb.get('source')}",
        "",
        "Execution model: generate and review testing steps first. Run active tests only inside written authorization and scope.",
        "",
    ]
    if not signals:
        signals = ["web methodology", "recon", "auth", "xss", "idor"]
    for signal in signals:
        pages = _prefer_web_pages(search_kb(kb, signal, limit=limit_per_signal * 5), signal, limit_per_signal)
        lines.extend([f"## Signal: {signal}", ""])
        if pages:
            lines.append("Relevant HackTricks pages:")
            for page in pages:
                lines.append(f"- {_clean_cue_text(page['title'], 180)} ({kb.get('source')}/{page['path']})")
                if page.get("prerequisites"):
                    prereq = _clean_cue_text(page["prerequisites"][0]["text"], 160)
                    lines.append(f"  - prerequisite cue: {prereq}")
                if page.get("chains"):
                    chain = _clean_cue_text(page["chains"][0]["text"], 160)
                    lines.append(f"  - chain cue: {chain}")
                if page.get("methodology_steps"):
                    step = _clean_cue_text(page["methodology_steps"][0]["text"], 160)
                    lines.append(f"  - methodology cue: {step}")
                # OCR/image text is indexed for KB search, but default attack
                # plans stay text-source focused to avoid screenshot OCR noise.
                if any(term in signal.lower() for term in ("ocr", "image", "diagram", "flowchart")):
                    image_cue = _best_signal_image_cue(page, signal)
                    if image_cue:
                        lines.append(f"  - diagram/image cue: {_clean_cue_text(image_cue, 160)}")
                if page.get("payload_snippets"):
                    first = _clean_cue_text(page["payload_snippets"][0].splitlines()[0], 140)
                    lines.append(f"  - snippet cue: `{first}`")
        else:
            lines.append("- No direct KB match found.")
        lines.extend([
            "",
            "Prerequisites to verify:",
            "- Asset is in scope and active test is permitted.",
            "- You have test accounts or safe test objects where auth/data access is involved.",
            "- Expected impact is clear before running payloads.",
            "",
            "Plan:",
            "- Read the linked local HackTricks pages.",
            "- Map the prerequisite to a specific endpoint, JS flow, parameter, header, or auth state.",
            "- Run the least intrusive validation first and save request/response evidence.",
            "- Escalate only if the previous step shows a real vulnerability condition.",
            "",
        ])
    return "\n".join(lines).rstrip() + "\n"
