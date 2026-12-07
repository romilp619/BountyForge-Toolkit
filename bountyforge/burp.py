#!/usr/bin/env python3
"""Burp Suite artifact import for BountyForge.

The first supported path is Burp HTTP history XML export because it works with
Community and Professional editions. The output format is intentionally simple
JSONL/text so MCP/live integrations can reuse the same downstream pipeline.
"""

import base64
import json
import re
import subprocess
import time
import select
import urllib.parse
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple


AUTH_RE = re.compile(r"(login|logout|auth|oauth|saml|token|session|password|reset|mfa|2fa|verify|account)", re.I)
UPLOAD_RE = re.compile(r"/(?:upload|import|attachment|file|files|media|image)(?:/|\b|\?)", re.I)
REDIRECT_RE = re.compile(r"(?:redirect(?:_uri|url)?|return(?:_url|url|to)?|next|continue|callback(?:url)?|url|uri|dest|destination|relaystate)$", re.I)
OBJECT_ID_RE = re.compile(r"(?:^|[_-])(?:user|account|customer|order|invoice|profile|ticket|case|subscription|asset|file|document|tenant|org|id)(?:$|[_-])", re.I)
SENSITIVE_RESPONSE_RE = re.compile(r"\b(?:access_token|refresh_token|id_token|api[_-]?key|secret|password|ssn|email|phone|address)\b", re.I)
GRAPHQL_RE = re.compile(r"\b(?:query|mutation|subscription)\s+(?:[A-Za-z_][A-Za-z0-9_]*)?|\b__schema\b")
LOW_VALUE_STATIC_EXTENSIONS = {
    ".css", ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".ico", ".bmp",
    ".mp3", ".wav", ".ogg", ".m4a", ".aac",
    ".mp4", ".webm", ".mov", ".avi", ".mkv",
}


def _text(node: ET.Element, name: str, default: str = "") -> str:
    child = node.find(name)
    if child is None or child.text is None:
        return default
    return child.text


def _decode_message(node: ET.Element, name: str) -> str:
    child = node.find(name)
    if child is None or child.text is None:
        return ""
    data = child.text
    if child.attrib.get("base64", "").lower() == "true":
        try:
            return base64.b64decode(data).decode("latin-1", errors="replace")
        except Exception:
            return ""
    return data


def _split_message(raw: str) -> Tuple[str, str]:
    if "\r\n\r\n" in raw:
        return raw.split("\r\n\r\n", 1)
    if "\n\n" in raw:
        return raw.split("\n\n", 1)
    return raw, ""


def _parse_headers(header_block: str) -> Tuple[str, Dict[str, str]]:
    lines = header_block.replace("\r\n", "\n").split("\n")
    first = lines[0].strip() if lines else ""
    headers: Dict[str, str] = {}
    current = ""
    for line in lines[1:]:
        if not line:
            continue
        if line[:1] in " \t" and current:
            headers[current] += " " + line.strip()
            continue
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        current = name.strip().lower()
        headers[current] = value.strip()
    return first, headers


def _request_method_path(first_line: str) -> Tuple[str, str]:
    parts = first_line.split()
    if len(parts) >= 2:
        return parts[0].upper(), parts[1]
    return "", ""


def _response_status(first_line: str, fallback: str = "") -> str:
    parts = first_line.split()
    if len(parts) >= 2 and parts[1].isdigit():
        return parts[1]
    return fallback


def _safe_url_from_request(xml_url: str, protocol: str, headers: Dict[str, str], path: str) -> str:
    if xml_url:
        return xml_url
    host = headers.get("host", "")
    if host and path:
        scheme = protocol or "https"
        return urllib.parse.urljoin(f"{scheme}://{host}", path)
    return path


def _json_keys(value: Any, prefix: str = "") -> Iterable[str]:
    if isinstance(value, dict):
        for key, child in value.items():
            name = f"{prefix}.{key}" if prefix else str(key)
            yield name
            yield from _json_keys(child, name)
    elif isinstance(value, list):
        for child in value[:20]:
            yield from _json_keys(child, prefix)


def _parse_body_features(body: str, content_type: str) -> Dict[str, List[str]]:
    features = {
        "body_params": [],
        "json_keys": [],
        "upload_fields": [],
        "graphql_operations": [],
    }
    ctype = content_type.lower()

    if "application/x-www-form-urlencoded" in ctype:
        for key, _values in urllib.parse.parse_qs(body, keep_blank_values=True).items():
            features["body_params"].append(key)

    if "json" in ctype or body.lstrip().startswith(("{", "[")):
        try:
            parsed = json.loads(body)
            features["json_keys"] = sorted(set(_json_keys(parsed)))
        except Exception:
            pass

    if "multipart/form-data" in ctype:
        for match in re.finditer(r'Content-Disposition:\s*form-data;\s*name="([^"]+)"(?:;\s*filename="([^"]*)")?', body, re.I):
            name, filename = match.groups()
            item = name if not filename else f"{name} (file: {filename})"
            features["upload_fields"].append(item)

    if GRAPHQL_RE.search(body) or "graphql" in ctype:
        for match in re.finditer(r"\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)?", body):
            op_type, op_name = match.groups()
            features["graphql_operations"].append(" ".join(x for x in (op_type, op_name) if x))
        if not features["graphql_operations"]:
            features["graphql_operations"].append("graphql request")

    return {key: sorted(set(value)) for key, value in features.items()}


def _query_params(url: str) -> List[str]:
    parsed = urllib.parse.urlparse(url)
    return sorted(urllib.parse.parse_qs(parsed.query, keep_blank_values=True).keys())


def _dedup_write(path: Path, lines: Iterable[str]) -> int:
    seen = set()
    out = []
    for line in lines:
        line = str(line).strip()
        if not line or line in seen:
            continue
        seen.add(line)
        out.append(line)
    path.write_text("\n".join(out) + ("\n" if out else ""), encoding="utf-8")
    return len(out)


def _record_from_raw_request(raw_request: str, raw_response: str, idx: int,
                             include_responses: bool, max_response_chars: int) -> Dict[str, Any]:
    req_head, req_body = _split_message(raw_request)
    resp_head, resp_body = _split_message(raw_response)
    req_first, req_headers = _parse_headers(req_head)
    resp_first, resp_headers = _parse_headers(resp_head)
    method, path = _request_method_path(req_first)
    scheme = "https" if req_headers.get("x-forwarded-proto", "").lower() == "https" else "https"
    url = _safe_url_from_request("", scheme, req_headers, path)
    parsed = urllib.parse.urlparse(url)
    content_type = req_headers.get("content-type", "")
    body_features = _parse_body_features(req_body, content_type)
    query_params = _query_params(url)
    all_params = sorted(set(query_params + body_features["body_params"]))
    return {
        "id": idx,
        "time": "",
        "url": url,
        "host": parsed.netloc or req_headers.get("host", ""),
        "method": method,
        "path": path or parsed.path,
        "status": _response_status(resp_first),
        "mime_type": resp_headers.get("content-type", ""),
        "request": {
            "first_line": req_first,
            "headers": req_headers,
            "body": req_body,
            "raw": raw_request,
        },
        "response": {
            "first_line": resp_first,
            "headers": resp_headers,
            "body_preview": resp_body[:5000],
            "raw": raw_response[:max_response_chars] if include_responses else "",
            "raw_truncated": include_responses and len(raw_response) > max_response_chars,
        },
        "params": all_params,
        "query_params": query_params,
        "body_params": body_features["body_params"],
        "json_keys": body_features["json_keys"],
        "upload_fields": body_features["upload_fields"],
        "graphql_operations": body_features["graphql_operations"],
        "cookies": sorted(req_headers.get("cookie", "").split("; ")) if req_headers.get("cookie") else [],
        "has_auth_header": "authorization" in req_headers,
        "set_cookie": bool(resp_headers.get("set-cookie")),
    }


def _record_from_item(item: ET.Element, idx: int, include_responses: bool, max_response_chars: int) -> Dict[str, Any]:
    raw_request = _decode_message(item, "request")
    raw_response = _decode_message(item, "response")
    req_head, req_body = _split_message(raw_request)
    resp_head, resp_body = _split_message(raw_response)
    req_first, req_headers = _parse_headers(req_head)
    resp_first, resp_headers = _parse_headers(resp_head)
    method, path = _request_method_path(req_first)
    url = _safe_url_from_request(
        _text(item, "url"),
        _text(item, "protocol"),
        req_headers,
        path,
    )
    parsed = urllib.parse.urlparse(url)
    content_type = req_headers.get("content-type", "")
    body_features = _parse_body_features(req_body, content_type)
    query_params = _query_params(url)
    all_params = sorted(set(query_params + body_features["body_params"]))
    response_preview = resp_body[:5000]

    record = {
        "id": idx,
        "time": _text(item, "time"),
        "url": url,
        "host": parsed.netloc or req_headers.get("host", ""),
        "method": method or _text(item, "method"),
        "path": path or parsed.path,
        "status": _response_status(resp_first, _text(item, "status")),
        "mime_type": _text(item, "mimetype"),
        "request": {
            "first_line": req_first,
            "headers": req_headers,
            "body": req_body,
            "raw": raw_request,
        },
        "response": {
            "first_line": resp_first,
            "headers": resp_headers,
            "body_preview": response_preview,
            "raw": raw_response[:max_response_chars] if include_responses else "",
            "raw_truncated": include_responses and len(raw_response) > max_response_chars,
        },
        "params": all_params,
        "query_params": query_params,
        "body_params": body_features["body_params"],
        "json_keys": body_features["json_keys"],
        "upload_fields": body_features["upload_fields"],
        "graphql_operations": body_features["graphql_operations"],
        "cookies": sorted(req_headers.get("cookie", "").split("; ")) if req_headers.get("cookie") else [],
        "has_auth_header": "authorization" in req_headers,
        "set_cookie": bool(resp_headers.get("set-cookie")),
    }
    return record


def _asset_filter_bucket(record: Dict[str, Any]) -> Tuple[str, str]:
    """Classify a URL without discarding its underlying Burp evidence."""
    url = str(record.get("url") or "")
    path = urllib.parse.unquote(urllib.parse.urlparse(url).path).lower()
    extension = Path(path).suffix.lower()
    response_headers = (record.get("response") or {}).get("headers", {})
    mime = str(record.get("mime_type") or response_headers.get("content-type") or "").lower()

    if extension == ".svg" or "image/svg+xml" in mime:
        return "review", "svg-active-content-review"
    if extension in LOW_VALUE_STATIC_EXTENSIONS:
        return "static", extension.lstrip(".") or "static"
    if "text/css" in mime:
        return "static", "css-content-type"
    if mime.startswith("font/") or "application/font" in mime:
        return "static", "font-content-type"
    if mime.startswith("image/"):
        return "static", "image-content-type"
    if mime.startswith("audio/") or mime.startswith("video/"):
        return "static", "media-content-type"
    return "actionable", ""


def _lines_from_records(records: List[Dict[str, Any]]) -> Dict[str, List[str]]:
    urls, all_urls, static_urls, review_urls = [], [], [], []
    params, json_keys, auth, uploads, graphql, interesting = [], [], [], [], [], []
    for rec in records:
        url = rec["url"]
        method = rec.get("method", "")
        path = rec.get("path", "")
        all_urls.append(url)
        bucket, reason = _asset_filter_bucket(rec)
        if bucket == "actionable":
            urls.append(url)
        elif bucket == "review":
            review_urls.append(f"{reason}\t{url}")
        else:
            static_urls.append(f"{reason}\t{url}")
        for name in rec.get("params", []):
            loc = "body" if name in rec.get("body_params", []) else "query"
            params.append(f"{name}\t{loc}\t{method}\t{url}")
        for key in rec.get("json_keys", []):
            json_keys.append(f"{key}\t{method}\t{url}")
        if AUTH_RE.search(url) or rec.get("has_auth_header") or rec.get("cookies") or rec.get("set_cookie"):
            auth.append(f"{method}\t{rec.get('status')}\t{url}")
        if rec.get("upload_fields") or UPLOAD_RE.search(url):
            fields = ", ".join(rec.get("upload_fields", [])) or "upload-like endpoint"
            uploads.append(f"{fields}\t{method}\t{url}")
        if rec.get("graphql_operations") or "/graphql" in path.lower():
            ops = ", ".join(rec.get("graphql_operations", [])) or "graphql endpoint"
            graphql.append(f"{ops}\t{method}\t{url}")
        if SENSITIVE_RESPONSE_RE.search(rec.get("response", {}).get("body_preview", "")):
            interesting.append(f"{method}\t{rec.get('status')}\t{sensitive_response_reason(rec)}\t{url}")
    return {
        "burp_urls.txt": urls,
        "burp_urls_all.txt": all_urls,
        "burp_static_filtered.txt": static_urls,
        "burp_assets_review.txt": review_urls,
        "burp_params.txt": params,
        "burp_json_keys.txt": json_keys,
        "burp_auth_flows.txt": auth,
        "burp_uploads.txt": uploads,
        "burp_graphql.txt": graphql,
        "burp_interesting_responses.txt": interesting,
    }


def sensitive_response_reason(record: Dict[str, Any]) -> str:
    preview = record.get("response", {}).get("body_preview", "")
    hits = sorted(set(m.group(0).lower() for m in SENSITIVE_RESPONSE_RE.finditer(preview)))
    return ", ".join(hits[:8]) if hits else "sensitive keyword"


def _short(text: Any, limit: int = 220) -> str:
    text = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
    text = re.sub(r"\n{3,}", "\n\n", text).strip()
    if len(text) <= limit:
        return text
    return text[:limit].rstrip() + " ... [truncated]"


def _record_tags(record: Dict[str, Any]) -> List[str]:
    url = str(record.get("url", ""))
    path = str(record.get("path", ""))
    host = str(record.get("host", ""))
    method = str(record.get("method", "")).upper()
    params = [str(p) for p in record.get("params", [])]
    json_keys = [str(k) for k in record.get("json_keys", [])]
    names = params + [k.split(".")[-1] for k in json_keys]
    response_headers = (record.get("response") or {}).get("headers", {})
    request_headers = (record.get("request") or {}).get("headers", {})
    tags = []

    if "events.data.microsoft.com" in host or "telemetry" in url.lower() or "OneCollector" in url:
        tags.append("telemetry/noise")
    if re.search(r"\.(?:png|jpe?g|gif|svg|ico|webp|woff2?|css)(?:[?#]|$)", path, re.I):
        tags.append("static")
    if AUTH_RE.search(url) or record.get("has_auth_header") or record.get("set_cookie") or record.get("cookies"):
        tags.append("auth/session")
    if response_headers.get("access-control-allow-origin") or request_headers.get("origin"):
        tags.append("cors")
    if any(REDIRECT_RE.search(name) for name in names):
        tags.append("redirect-param")
    if any(OBJECT_ID_RE.search(name) for name in names) or OBJECT_ID_RE.search(path):
        tags.append("object-id")
    if method in {"POST", "PUT", "PATCH", "DELETE"}:
        tags.append("state-changing")
    if record.get("json_keys"):
        tags.append("json")
    if record.get("upload_fields"):
        tags.append("upload")
    if record.get("graphql_operations"):
        tags.append("graphql")
    if SENSITIVE_RESPONSE_RE.search((record.get("response") or {}).get("body_preview", "")):
        tags.append("sensitive-response")
    return tags or ["general"]


def _record_interest_score(record: Dict[str, Any]) -> int:
    tags = set(_record_tags(record))
    score = 0
    score += 25 if "object-id" in tags else 0
    score += 22 if "redirect-param" in tags else 0
    score += 20 if "auth/session" in tags else 0
    score += 18 if "state-changing" in tags else 0
    score += 15 if "sensitive-response" in tags else 0
    score += 12 if "upload" in tags or "graphql" in tags else 0
    score += 8 if "cors" in tags else 0
    score -= 20 if "telemetry/noise" in tags else 0
    score -= 10 if "static" in tags else 0
    return score


def _write_clean_reports(out: Path, records: List[Dict[str, Any]], summary: Dict[str, Any]) -> Dict[str, int]:
    """Write human-friendly Burp views alongside machine-readable JSONL."""
    report_path = out / "burp_report.md"
    pretty_path = out / "burp_requests_pretty.txt"

    methods = Counter(str(r.get("method") or "UNKNOWN") for r in records)
    statuses = Counter(str(r.get("status") or "unknown") for r in records)
    hosts = Counter(str(r.get("host") or "unknown") for r in records)
    tag_counts = Counter(tag for r in records for tag in _record_tags(r))
    param_counts = Counter(param for r in records for param in r.get("params", []))
    json_key_counts = Counter(key for r in records for key in r.get("json_keys", []))
    interesting = sorted(records, key=_record_interest_score, reverse=True)

    lines = [
        "# BountyForge Burp Traffic Report",
        "",
        f"Total parsed requests: {len(records)}",
        f"Raw MCP pages: {summary.get('raw_pages', 0)}",
        f"Response bodies saved: {summary.get('include_responses', False)}",
        "",
        "## Quick Counts",
        "",
        f"- Methods: {dict(methods)}",
        f"- Statuses: {dict(statuses)}",
        f"- Tags: {dict(tag_counts)}",
        "",
        "## Top Hosts",
        "",
    ]
    for host, count in hosts.most_common(15):
        lines.append(f"- {host}: {count}")
    lines.extend(["", "## Top Parameters", ""])
    for param, count in param_counts.most_common(30):
        lines.append(f"- {param}: {count}")
    lines.extend(["", "## Top JSON Keys", ""])
    for key, count in json_key_counts.most_common(30):
        lines.append(f"- {key}: {count}")
    lines.extend(["", "## Highest-Signal Requests", ""])
    for record in interesting[:80]:
        tags = ", ".join(_record_tags(record))
        req = record.get("request") or {}
        resp = record.get("response") or {}
        lines.append(f"### {record.get('id'):03d}. {record.get('method')} {record.get('status')} {record.get('host')}")
        lines.append("")
        lines.append(f"- URL: `{_short(record.get('url'), 500)}`")
        lines.append(f"- Tags: {tags}")
        if record.get("params"):
            lines.append(f"- Params: `{_short(', '.join(record.get('params', [])[:30]), 500)}`")
        if record.get("json_keys"):
            lines.append(f"- JSON keys: `{_short(', '.join(record.get('json_keys', [])[:30]), 500)}`")
        if req.get("headers", {}).get("origin"):
            lines.append(f"- Origin: `{req['headers'].get('origin')}`")
        if resp.get("headers", {}).get("access-control-allow-origin"):
            lines.append(f"- ACAO: `{resp['headers'].get('access-control-allow-origin')}`")
        if resp.get("headers", {}).get("set-cookie"):
            lines.append("- Response sets cookies")
        if req.get("body"):
            lines.append(f"- Request body preview: `{_short(req.get('body'), 350)}`")
        if resp.get("body_preview"):
            lines.append(f"- Response body preview: `{_short(resp.get('body_preview'), 350)}`")
        lines.append("")
    report_path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")

    pretty = []
    for record in records:
        req = record.get("request") or {}
        resp = record.get("response") or {}
        pretty.append("=" * 90)
        pretty.append(f"ID {record.get('id'):03d} | {record.get('method')} {record.get('status')} | {record.get('host')}")
        pretty.append(f"URL: {record.get('url')}")
        pretty.append(f"TAGS: {', '.join(_record_tags(record))}")
        pretty.append("")
        pretty.append("[REQUEST]")
        pretty.append(_short(req.get("raw") or req.get("first_line"), 3500))
        pretty.append("")
        pretty.append("[RESPONSE]")
        response_text = resp.get("raw") or "\n".join(
            x for x in [resp.get("first_line"), resp.get("body_preview")] if x
        )
        pretty.append(_short(response_text, 3500))
        pretty.append("")
    pretty_path.write_text("\n".join(pretty).rstrip() + "\n", encoding="utf-8")
    return {
        "burp_report.md": len(records),
        "burp_requests_pretty.txt": len(records),
    }


def _write_burp_record_artifacts(out: Path, records: List[Dict[str, Any]], summary: Dict[str, Any]) -> Dict[str, Any]:
    jsonl_path = out / "burp_requests.jsonl"
    with jsonl_path.open("w", encoding="utf-8") as handle:
        for idx, rec in enumerate(records, 1):
            rec["id"] = idx
            handle.write(json.dumps(rec, ensure_ascii=False) + "\n")

    written = {"burp_requests.jsonl": len(records)}
    for filename, lines in _lines_from_records(records).items():
        written[filename] = _dedup_write(out / filename, lines)
    written.update(_write_clean_reports(out, records, summary))
    summary["files"] = written
    (out / "burp_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def import_burp_xml(xml_path: str, output_dir: str, include_responses: bool = False,
                    max_response_chars: int = 200000) -> Dict[str, Any]:
    """Import Burp HTTP history XML and write BountyForge-friendly artifacts."""
    src = Path(xml_path).expanduser()
    if not src.exists():
        raise FileNotFoundError(f"Burp XML not found: {src}")
    out = Path(output_dir).expanduser()
    out.mkdir(parents=True, exist_ok=True)

    records: List[Dict[str, Any]] = []
    for _event, item in ET.iterparse(str(src), events=("end",)):
        if item.tag != "item":
            continue
        records.append(_record_from_item(item, len(records) + 1, include_responses, max_response_chars))
        item.clear()

    methods = Counter(rec.get("method") or "UNKNOWN" for rec in records)
    statuses = Counter(str(rec.get("status") or "unknown") for rec in records)
    summary = {
        "tool": "BountyForge Burp Import",
        "source": str(src),
        "output_dir": str(out),
        "total_requests": len(records),
        "methods": dict(methods),
        "statuses": dict(statuses),
        "files": {},
        "include_responses": include_responses,
    }
    return _write_burp_record_artifacts(out, records, summary)


class MCPError(RuntimeError):
    pass


class BurpMCPClient:
    """Minimal newline-framed MCP client for Burp's mcp-proxy.jar."""

    def __init__(self, proxy_jar: str, sse_url: str = "http://127.0.0.1:9876",
                 java_cmd: str = "java.exe", timeout: int = 20):
        self.proxy_jar = proxy_jar
        self.sse_url = sse_url
        self.java_cmd = java_cmd
        self.timeout = timeout
        self.proc: Optional[subprocess.Popen] = None
        self._next_id = 1

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, _exc_type, _exc, _tb):
        self.close()

    def start(self) -> None:
        jar = str(Path(self.proxy_jar).expanduser())
        if not Path(jar).exists() and not re.match(r"^[A-Za-z]:\\", jar):
            raise FileNotFoundError(f"Burp MCP proxy jar not found: {jar}")
        jar_arg = self._jar_arg_for_java(jar)
        cmd = [self.java_cmd, "-jar", jar_arg, "--sse-url", self.sse_url]
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self.request("initialize", {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "bountyforge", "version": "2.3"},
        })
        self.notify("notifications/initialized", {})

    def _jar_arg_for_java(self, jar: str) -> str:
        if self.java_cmd.lower().endswith(".exe"):
            match = re.match(r"^/mnt/([a-zA-Z])/(.*)$", jar)
            if match:
                drive, rest = match.groups()
                rest = rest.replace("/", "\\")
                return f"{drive.upper()}:\\{rest}"
        return jar

    def close(self) -> None:
        if not self.proc:
            return
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None

    def _send(self, payload: Dict[str, Any]) -> None:
        if not self.proc or not self.proc.stdin:
            raise MCPError("MCP proxy is not running")
        self.proc.stdin.write(json.dumps(payload) + "\n")
        self.proc.stdin.flush()

    def _read_response(self, expected_id: int) -> Dict[str, Any]:
        if not self.proc or not self.proc.stdout:
            raise MCPError("MCP proxy is not running")
        deadline = time.time() + self.timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                stderr = self.proc.stderr.read() if self.proc.stderr else ""
                raise MCPError(f"MCP proxy exited early: {stderr[-1000:]}")
            ready, _, _ = select.select([self.proc.stdout], [], [], 0.5)
            if not ready:
                continue
            line = self.proc.stdout.readline()
            if not line:
                continue
            try:
                message = json.loads(line)
            except Exception:
                continue
            if message.get("id") != expected_id:
                continue
            if "error" in message:
                raise MCPError(str(message["error"]))
            return message.get("result", {})
        raise MCPError(f"Timed out waiting for MCP response id={expected_id}")

    def request(self, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        payload = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        self._send(payload)
        return self._read_response(req_id)

    def notify(self, method: str, params: Optional[Dict[str, Any]] = None) -> None:
        payload = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        self._send(payload)

    def call_tool(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        return self.request("tools/call", {"name": name, "arguments": arguments})


def _tool_text(result: Dict[str, Any]) -> str:
    chunks = []
    for item in result.get("content", []):
        if isinstance(item, dict) and item.get("type") == "text":
            chunks.append(str(item.get("text", "")))
    return "\n".join(chunks)


def _extract_json_string_field(text: str, field: str) -> str:
    """Decode a JSON string field even when Burp truncates the object after it."""
    match = re.search(r'"' + re.escape(field) + r'"\s*:\s*', text)
    if not match:
        return ""
    fragment = text[match.end():].lstrip()
    if not fragment.startswith('"'):
        return ""
    try:
        value, _end = json.JSONDecoder().raw_decode(fragment)
        return value if isinstance(value, str) else ""
    except Exception:
        pass

    # Burp MCP v1.3 limits serialized history entries to 5,000 characters.
    # Close a truncated string at its last valid escape boundary so the full
    # request and the available response prefix can still be analyzed.
    payload = re.sub(r"\.\.\. \(truncated\)\s*$", "", fragment[1:])
    for trim in range(0, min(12, len(payload)) + 1):
        candidate = payload[:-trim] if trim else payload
        try:
            value = json.loads('"' + candidate + '"')
            return value if isinstance(value, str) else ""
        except Exception:
            continue
    return ""


def _parse_mcp_history_text(text: str, include_responses: bool, max_response_chars: int) -> List[Dict[str, Any]]:
    """Best-effort parser for Burp MCP history text output."""
    records: List[Dict[str, Any]] = []
    if not text.strip() or text.strip() == "Reached end of items":
        return records

    # Some versions may return JSON inside the text field.
    try:
        parsed = json.loads(text)
    except Exception:
        parsed = None
    if isinstance(parsed, list):
        for item in parsed:
            raw_request = str(item.get("request", "") if isinstance(item, dict) else "")
            raw_response = str(item.get("response", "") if isinstance(item, dict) else "")
            if raw_request:
                records.append(_record_from_raw_request(raw_request, raw_response, len(records) + 1, include_responses, max_response_chars))
        return records

    # Burp MCP currently emits one JSON object per history item in the text
    # content, for example: {"request":"GET ...","response":"HTTP/2 ..."}.
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except Exception:
            raw_request = _extract_json_string_field(line, "request")
            if not raw_request:
                continue
            raw_response = _extract_json_string_field(line, "response")
            rec = _record_from_raw_request(
                raw_request,
                raw_response,
                len(records) + 1,
                include_responses,
                max_response_chars,
            )
            rec["mcp_truncated"] = True
            records.append(rec)
            continue
        if not isinstance(item, dict):
            continue
        raw_request = str(item.get("request", ""))
        raw_response = str(item.get("response", ""))
        if raw_request:
            rec = _record_from_raw_request(raw_request, raw_response, len(records) + 1, include_responses, max_response_chars)
            if item.get("notes"):
                rec["notes"] = str(item.get("notes", ""))
            records.append(rec)
    if records:
        return records

    # Fallback for displayed raw HTTP blocks.
    starts = [m.start() for m in re.finditer(r"(?m)^(?:GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\s+[^\r\n]+\s+HTTP/[12]", text)]
    for pos, start in enumerate(starts):
        end = starts[pos + 1] if pos + 1 < len(starts) else len(text)
        block = text[start:end].strip()
        response_match = re.search(r"(?m)^HTTP/[12]\s+\d{3}[^\r\n]*", block)
        if response_match:
            raw_request = block[:response_match.start()].strip()
            raw_response = block[response_match.start():].strip()
        else:
            raw_request = block
            raw_response = ""
        records.append(_record_from_raw_request(raw_request, raw_response, len(records) + 1, include_responses, max_response_chars))
    return records


def _filter_records_by_host(records: List[Dict[str, Any]], host_regex: str) -> List[Dict[str, Any]]:
    """Keep only records whose parsed Host header matches host_regex."""
    pattern = (host_regex or "").strip()
    if not pattern:
        return records
    try:
        compiled = re.compile(pattern, re.I)
    except re.error as exc:
        raise ValueError(f"Invalid --burp-host-regex: {exc}") from exc
    return [record for record in records if compiled.search(str(record.get("host") or ""))]


def _burp_target_filters(target: str) -> Tuple[str, str, str]:
    """Return normalized domain plus MCP-content and parsed-host regexes."""
    value = (target or "").strip()
    if not value:
        return "", "", ""
    parsed = urllib.parse.urlparse(value if "://" in value else "//" + value)
    domain = (parsed.hostname or "").lower().lstrip("*.")
    if not domain or not re.fullmatch(r"[a-z0-9.-]+", domain):
        raise ValueError(f"Invalid --burp-target domain: {target}")
    escaped = re.escape(domain)
    mcp_regex = rf"(?im)^Host:\s*(?:[a-z0-9-]+\.)*{escaped}(?::\d+)?\s*$"
    host_regex = rf"(?i)(?:^|\.){escaped}(?::\d+)?$"
    return domain, mcp_regex, host_regex


def sync_burp_mcp(proxy_jar: str, sse_url: str, output_dir: str, page_size: int = 50,
                  max_items: int = 500, regex: str = "", include_responses: bool = False,
                  max_response_chars: int = 200000, java_cmd: str = "java.exe",
                  host_regex: str = "", target: str = "") -> Dict[str, Any]:
    """Pull Burp HTTP history through MCP and write BountyForge-friendly artifacts."""
    out = Path(output_dir).expanduser()
    out.mkdir(parents=True, exist_ok=True)
    records: List[Dict[str, Any]] = []
    raw_pages: List[str] = []
    target_domain, target_mcp_regex, target_host_regex = _burp_target_filters(target)
    effective_regex = regex
    if target_mcp_regex and regex:
        target_expression = target_mcp_regex.removeprefix("(?im)")
        effective_regex = rf"(?ims)(?=.*(?:{target_expression}))(?=.*(?:{regex}))"
    elif target_mcp_regex:
        effective_regex = target_mcp_regex
    tool_name = "get_proxy_http_history_regex" if effective_regex else "get_proxy_http_history"

    with BurpMCPClient(proxy_jar, sse_url=sse_url, java_cmd=java_cmd) as client:
        tools = client.request("tools/list", {})
        (out / "burp_mcp_tools.json").write_text(json.dumps(tools, indent=2), encoding="utf-8")
        offset = 0
        while offset < max_items:
            count = min(page_size, max_items - offset)
            args = {"count": count, "offset": offset}
            if effective_regex:
                args["regex"] = effective_regex
            result = client.call_tool(tool_name, args)
            text = _tool_text(result)
            raw_pages.append(f"--- offset={offset} count={count} ---\n{text}")
            parsed = _parse_mcp_history_text(text, include_responses, max_response_chars)
            records.extend(parsed)
            if "Reached end of items" in text or not text.strip():
                break
            offset += count

    before_host_filter = len(records)
    records = _filter_records_by_host(records, target_host_regex)
    records = _filter_records_by_host(records, host_regex)
    truncated_records = sum(1 for record in records if record.get("mcp_truncated"))

    (out / "burp_mcp_history_raw.txt").write_text("\n\n".join(raw_pages), encoding="utf-8")
    jsonl_path = out / "burp_requests.jsonl"
    with jsonl_path.open("w", encoding="utf-8") as handle:
        for idx, rec in enumerate(records, 1):
            rec["id"] = idx
            handle.write(json.dumps(rec, ensure_ascii=False) + "\n")

    written = {"burp_requests.jsonl": len(records), "burp_mcp_history_raw.txt": len(raw_pages)}
    for filename, lines in _lines_from_records(records).items():
        written[filename] = _dedup_write(out / filename, lines)

    summary = {
        "tool": "BountyForge Burp MCP Sync",
        "proxy_jar": proxy_jar,
        "sse_url": sse_url,
        "output_dir": str(out),
        "total_requests": len(records),
        "raw_pages": len(raw_pages),
        "regex": regex,
        "effective_mcp_regex": effective_regex,
        "target": target_domain,
        "host_regex": host_regex,
        "pre_host_filter_requests": before_host_filter,
        "truncated_mcp_records": truncated_records,
        "files": written,
        "include_responses": include_responses,
    }
    written.update(_write_clean_reports(out, records, summary))
    summary["files"] = written
    (out / "burp_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def load_burp_records(root: Path, limit: int = 5000) -> Tuple[Optional[Path], List[Dict[str, Any]]]:
    path = Path(root).expanduser() / "burp_requests.jsonl"
    if not path.exists():
        return None, []
    records = []
    with path.open("r", encoding="utf-8", errors="ignore") as handle:
        for line in handle:
            if len(records) >= limit:
                break
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except Exception:
                continue
            if isinstance(item, dict):
                records.append(item)
    return path, records
