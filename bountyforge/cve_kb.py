#!/usr/bin/env python3
"""
BountyForge CVE knowledge-base integration.

Indexes the local official CVE List v5 JSON tree plus a local CVE writeup/PoC
repository. The output is used for matching and safe validation planning; it
does not execute proof-of-concept code.
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple


DEFAULT_CVE_KB_PATH = "~/.cache/bountyforge/cve_kb.json"
CVE_KB_SCHEMA = "bountyforge.cve_kb.v1"
IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp"}
CODE_EXTENSIONS = {".py", ".sh", ".ps1", ".rb", ".html", ".yaml", ".yml", ".ovpn", ".zip", ".txt"}
GENERIC_TERMS = {
    "server", "client", "application", "app", "system", "web", "api", "user",
    "users", "admin", "service", "services", "plugin", "plugins", "module",
    "modules", "software", "platform", "product", "version", "vulnerable",
    "remote", "local", "file", "files", "data", "request", "response",
    "device", "devices", "various", "versions", "function", "functions",
    "endpoint", "endpoints", "line", "connect", "management", "cloud",
    "component", "components", "library", "libraries", "package", "packages",
    "unknown", "n/a", "firmware", "hardware", "solution", "solutions",
    "element", "elements", "content", "contents", "social", "type", "types",
    "value", "values", "field", "fields", "form", "forms", "page", "pages",
    "portal", "dashboard", "console", "control", "controls", "core",
    "query", "queries", "open", "source", "path", "paths", "auth",
    "authentication", "authorization", "profile", "profiles", "subscription",
    "subscriptions", "account", "accounts", "store", "stores",
    "medium", "image", "images", "external", "true", "false", "regex",
    "message", "messages", "object", "objects", "model", "models",
    "template", "templates", "script", "scripts", "static", "asset", "assets",
    "basis", "access", "technology", "technologies",
}


def _expand(path: str) -> Path:
    return Path(os.path.expanduser(path)).resolve()


def _read_text(path: Path, limit: Optional[int] = None) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return ""
    return text[:limit] if limit else text


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
    except Exception:
        return ""
    return h.hexdigest()


def _clean(value: Any, width: int = 240) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    return text[:width].rstrip()


def _first_lang(items: Iterable[Dict[str, Any]], key: str = "value") -> str:
    for item in items or []:
        if isinstance(item, dict) and item.get("lang") == "en" and item.get(key):
            return str(item.get(key))
    for item in items or []:
        if isinstance(item, dict) and item.get(key):
            return str(item.get(key))
    return ""


def _metric_score(containers: Dict[str, Any]) -> Tuple[float, str, str]:
    best_score = 0.0
    best_sev = ""
    vector = ""
    for container in containers.values():
        if not isinstance(container, dict):
            continue
        for metric in container.get("metrics", []) or []:
            if not isinstance(metric, dict):
                continue
            for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
                cvss = metric.get(key)
                if not isinstance(cvss, dict):
                    continue
                try:
                    score = float(cvss.get("baseScore", 0) or 0)
                except Exception:
                    score = 0.0
                if score >= best_score:
                    best_score = score
                    best_sev = str(cvss.get("baseSeverity") or cvss.get("severity") or "")
                    vector = str(cvss.get("vectorString") or "")
    return best_score, best_sev.upper(), vector


def _affected(containers: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows = []
    for container in containers.values():
        if not isinstance(container, dict):
            continue
        for item in container.get("affected", []) or []:
            if not isinstance(item, dict):
                continue
            versions = []
            for version in item.get("versions", []) or []:
                if isinstance(version, dict):
                    bits = [str(version.get(k, "")) for k in ("version", "lessThan", "lessThanOrEqual", "status") if version.get(k)]
                    if bits:
                        versions.append(" ".join(bits))
            rows.append({
                "vendor": _clean(item.get("vendor"), 120),
                "product": _clean(item.get("product"), 160),
                "versions": versions[:12],
            })
    return rows[:24]


def _problem_types(containers: Dict[str, Any]) -> List[str]:
    out = []
    for container in containers.values():
        if not isinstance(container, dict):
            continue
        for problem in container.get("problemTypes", []) or []:
            for desc in problem.get("descriptions", []) or []:
                if not isinstance(desc, dict):
                    continue
                value = desc.get("cweId") or desc.get("description")
                if value and value not in out:
                    out.append(_clean(value, 120))
    return out[:16]


def _references(containers: Dict[str, Any]) -> List[Dict[str, str]]:
    refs = []
    seen = set()
    for container in containers.values():
        if not isinstance(container, dict):
            continue
        for ref in container.get("references", []) or []:
            if not isinstance(ref, dict):
                continue
            url = str(ref.get("url") or "").strip()
            if not url or url in seen:
                continue
            seen.add(url)
            refs.append({
                "name": _clean(ref.get("name") or url, 180),
                "url": url,
                "tags": list(ref.get("tags", []) or [])[:8],
            })
    return refs[:20]


def _official_entry(path: Path, root: Path) -> Optional[Dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return None
    meta = data.get("cveMetadata", {}) if isinstance(data, dict) else {}
    containers = data.get("containers", {}) if isinstance(data, dict) else {}
    cna = containers.get("cna", {}) if isinstance(containers, dict) else {}
    cve_id = meta.get("cveId") or path.stem
    title = _clean(cna.get("title") or cve_id, 240)
    description = _clean(_first_lang(cna.get("descriptions", [])), 1200)
    score, severity, vector = _metric_score(containers)
    affected = _affected(containers)
    cwes = _problem_types(containers)
    refs = _references(containers)
    search_parts = [
        cve_id, title, description, severity, vector,
        " ".join(cwes),
        " ".join(f"{a.get('vendor')} {a.get('product')} {' '.join(a.get('versions', []))}" for a in affected),
        " ".join(r.get("url", "") for r in refs),
    ]
    return {
        "id": cve_id,
        "source": "cvelistV5",
        "state": meta.get("state", ""),
        "title": title,
        "description": description,
        "published": meta.get("datePublished", ""),
        "updated": meta.get("dateUpdated", ""),
        "assigner": meta.get("assignerShortName", ""),
        "severity": severity,
        "cvss": score,
        "vector": vector,
        "cwes": cwes,
        "affected": affected,
        "references": refs,
        "path": str(path.relative_to(root)),
        "search_text": " ".join(search_parts).lower(),
    }


def _markdown_images(markdown: str) -> List[str]:
    refs = []
    for match in re.finditer(r"!\[[^\]]*\]\(([^)]+)\)", markdown):
        refs.append(match.group(1).strip())
    return refs


def _ocr_image(path: Path, timeout: int = 8) -> Tuple[str, str]:
    if path.suffix.lower() == ".svg":
        text = re.sub(r"<[^>]+>", " ", _read_text(path, limit=200000))
        return _clean(text, 2000), "svg-text"
    if path.suffix.lower() == ".gif":
        return "", "skipped-gif"
    if not shutil.which("tesseract"):
        return "", "no-tesseract"
    try:
        proc = subprocess.run(
            ["tesseract", str(path), "stdout", "--psm", "6"],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return "", "timeout"
    except Exception as exc:
        return "", f"error:{exc}"
    text = _clean(proc.stdout, 2000)
    return text, "ocr" if text else "ocr-empty"


def _local_poc_entry(folder: Path, root: Path, ocr_images: bool = True) -> Optional[Dict[str, Any]]:
    readme = folder / "README.md"
    if not readme.exists():
        return None
    markdown = _read_text(readme)
    heading = re.search(r"^#\s+(.+)$", markdown, re.M)
    title = _clean(heading.group(1) if heading else folder.name, 240)
    cve_ids = sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", f"{folder.name}\n{markdown}", re.I)))
    cve_id = cve_ids[0].upper() if cve_ids else folder.name
    info = {}
    for match in re.finditer(r"\*\*([^:*]+):\*\*\s*(.+)", markdown):
        info[_clean(match.group(1), 80).lower()] = _clean(match.group(2), 500)
    description = info.get("description") or _clean(markdown, 900)
    images = []
    referenced = set(_markdown_images(markdown))
    for path in sorted(folder.iterdir()):
        if not path.is_file() or path.suffix.lower() not in IMAGE_EXTENSIONS:
            continue
        image_text, image_status = _ocr_image(path) if ocr_images else ("", "not-run")
        images.append({
            "path": str(path.relative_to(root)),
            "name": path.name,
            "referenced": path.name in referenced or str(path.relative_to(folder)) in referenced,
            "size": path.stat().st_size,
            "sha256": _sha256(path),
            "text": image_text,
            "text_status": image_status,
        })
    code_files = []
    for path in sorted(folder.iterdir()):
        if path.is_file() and path.name != "README.md" and path.suffix.lower() in CODE_EXTENSIONS:
            code_files.append({
                "path": str(path.relative_to(root)),
                "name": path.name,
                "suffix": path.suffix.lower(),
                "size": path.stat().st_size,
                "sha256": _sha256(path),
            })
    search_parts = [
        cve_id, title, description, markdown,
        " ".join(info.values()),
        " ".join(img.get("text", "") for img in images),
        " ".join(cf.get("name", "") for cf in code_files),
    ]
    return {
        "id": cve_id,
        "source": "local-CVEs",
        "state": "LOCAL_WRITEUP",
        "title": title,
        "description": description,
        "info": info,
        "published": "",
        "updated": datetime.fromtimestamp(readme.stat().st_mtime).isoformat(timespec="seconds"),
        "assigner": "",
        "severity": "",
        "cvss": 0,
        "vector": "",
        "cwes": [],
        "affected": [{
            "vendor": "",
            "product": info.get("versions affected", ""),
            "versions": [info.get("versions affected", "")] if info.get("versions affected") else [],
        }],
        "references": [
            {"name": "NIST CVE Link", "url": info.get("nist cve link", ""), "tags": ["local"]},
            {"name": "Disclosure Link", "url": info.get("disclosure link", ""), "tags": ["local"]},
            {"name": "Vendor Advisory", "url": info.get("vendor advisory", ""), "tags": ["local"]},
        ],
        "path": str(readme.relative_to(root)),
        "images": images,
        "code_files": code_files,
        "search_text": " ".join(search_parts).lower(),
    }


def build_cve_knowledge_base(cvelist_path: str = "~/cvelistV5/cves", local_cves_path: str = "~/CVEs",
                             ocr_images: bool = True, progress=None) -> Dict[str, Any]:
    entries: List[Dict[str, Any]] = []
    source_roots = {}
    cvelist_root = _expand(cvelist_path)
    local_root = _expand(local_cves_path)

    if cvelist_root.exists():
        source_roots["cvelistV5"] = str(cvelist_root)
        for idx, path in enumerate(sorted(cvelist_root.rglob("*.json")), 1):
            entry = _official_entry(path, cvelist_root)
            if entry:
                entries.append(entry)
            if progress and idx % 5000 == 0:
                progress(f"official CVEs indexed: {idx}")

    if local_root.exists():
        source_roots["local-CVEs"] = str(local_root)
        for idx, folder in enumerate(sorted(local_root.glob("CVE-*")), 1):
            if not folder.is_dir():
                continue
            entry = _local_poc_entry(folder, local_root, ocr_images=ocr_images)
            if entry:
                entries.append(entry)
            if progress:
                progress(f"local CVE writeups indexed: {idx}")

    stats = Counter()
    stats["entries"] = len(entries)
    stats["official_entries"] = sum(1 for e in entries if e.get("source") == "cvelistV5")
    stats["local_writeups"] = sum(1 for e in entries if e.get("source") == "local-CVEs")
    stats["images"] = sum(len(e.get("images", [])) for e in entries)
    stats["image_text_assets"] = sum(1 for e in entries for img in e.get("images", []) if img.get("text"))
    stats["code_files"] = sum(len(e.get("code_files", [])) for e in entries)
    stats["critical"] = sum(1 for e in entries if e.get("severity") == "CRITICAL")
    stats["high"] = sum(1 for e in entries if e.get("severity") == "HIGH")
    stats["medium"] = sum(1 for e in entries if e.get("severity") == "MEDIUM")

    return {
        "schema": CVE_KB_SCHEMA,
        "built_at": datetime.now().isoformat(timespec="seconds"),
        "sources": source_roots,
        "stats": dict(stats),
        "entries": entries,
    }


def save_cve_kb(kb: Dict[str, Any], path: str = DEFAULT_CVE_KB_PATH) -> str:
    out = _expand(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(kb, separators=(",", ":"), default=str), encoding="utf-8")
    return str(out)


def load_cve_kb(path: str = DEFAULT_CVE_KB_PATH) -> Dict[str, Any]:
    return json.loads(_expand(path).read_text(encoding="utf-8", errors="ignore"))


def search_cve_kb(kb: Dict[str, Any], query: str, limit: int = 20) -> List[Dict[str, Any]]:
    terms = [t.lower() for t in re.findall(r"[a-zA-Z0-9_.:-]{3,}", query or "") if t.lower() not in GENERIC_TERMS]
    cve_terms = [t.upper() for t in re.findall(r"CVE-\d{4}-\d{4,}", query or "", re.I)]
    if not terms and not cve_terms:
        return []
    scored = []
    for entry in kb.get("entries", []):
        text = entry.get("search_text", "")
        score = 0
        if entry.get("id", "").upper() in cve_terms:
            score += 500
        for term in terms:
            if term in entry.get("id", "").lower():
                score += 100
            if term in entry.get("title", "").lower():
                score += 45
            if term in text:
                score += 12
            for affected in entry.get("affected", []):
                if term and (term == affected.get("product", "").lower() or term == affected.get("vendor", "").lower()):
                    score += 60
        if entry.get("state") == "REJECTED" and score > 0:
            score -= 40
        if score > 0 and entry.get("source") == "local-CVEs":
            score += 15
        if score > 0:
            copy = {k: v for k, v in entry.items() if k != "search_text"}
            copy["match_score"] = score
            scored.append(copy)
    scored.sort(key=lambda e: (-e.get("match_score", 0), -float(e.get("cvss", 0) or 0), e.get("id", "")))
    return scored[:limit]


def _artifact_text(root: Path, limit_per_file: int = 3000) -> str:
    names = [
        "live_hosts.txt", "subdomains_alive.txt", "naabu_ports.txt",
        "sensitive_files.txt",
        "hacktricks_auto_suggestions.txt",
    ]
    parts = []
    for name in names:
        path = root / name
        if path.exists():
            parts.append(_read_text(path, limit=200000))
    js_dir = root / "js_analysis"
    for pattern in ("bountyforge_*.json", "checkpoint_bountyforge_*.json", "jshunter_*.json", "checkpoint_jshunter_*.json"):
        for path in sorted(js_dir.glob(pattern), key=lambda p: p.stat().st_mtime, reverse=True)[:2]:
            try:
                data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
            except Exception:
                continue
            findings = data.get("findings", []) if isinstance(data, dict) else []
            for finding in findings[:500]:
                if not isinstance(finding, dict):
                    continue
                parts.append(str(finding.get("url", "")))
                for framework in finding.get("frameworks", []) or []:
                    if isinstance(framework, dict):
                        parts.append(str(framework.get("name", "")))
                        parts.append(str(framework.get("version", "")))
                for source_map in finding.get("source_maps", []) or []:
                    if isinstance(source_map, dict):
                        parts.append(str(source_map.get("url", "")))
    return "\n".join(parts)[:limit_per_file * 300].lower()


def _candidate_terms(text: str) -> List[str]:
    raw = re.findall(r"[A-Za-z][A-Za-z0-9_.+-]{2,40}", text)
    counts = Counter(t.lower().strip("._-") for t in raw)
    terms = []
    for term, count in counts.most_common(500):
        if term in GENERIC_TERMS or len(term) < 4:
            continue
        if term.startswith(("http", "www", "static", "assets", "cdn")):
            continue
        if re.fullmatch(r"[a-f0-9]{8,}", term):
            continue
        terms.append(term)
    return terms[:120]


def _significant_terms(value: str) -> List[str]:
    return [
        t for t in re.findall(r"[a-zA-Z][a-zA-Z0-9_.+-]{2,40}", (value or "").lower())
        if len(t) >= 4 and t not in GENERIC_TERMS and not re.fullmatch(r"[a-f0-9]{8,}", t)
    ]


def suggest_cves_from_artifacts(root: Path, kb: Dict[str, Any], limit: int = 25) -> List[Dict[str, Any]]:
    root = Path(root).expanduser()
    text = _artifact_text(root)
    if not text:
        return []
    terms = set(_candidate_terms(text))
    scored = []
    for entry in kb.get("entries", []):
        score = 0
        reasons = []
        concrete_product_match = False
        for affected in entry.get("affected", []):
            vendor = (affected.get("vendor") or "").lower()
            product = (affected.get("product") or "").lower()
            product_terms = _significant_terms(product)
            vendor_terms = _significant_terms(vendor)
            if product_terms:
                product_hits = [term for term in product_terms if term in terms]
                if product_hits and (len(product_terms) == 1 or len(product_hits) >= min(2, len(product_terms))):
                    score += 70
                    reasons.append(f"product terms: {', '.join(product_hits[:4])}")
                    concrete_product_match = True
            if vendor_terms:
                vendor_hits = [term for term in vendor_terms if term in terms]
                if vendor_hits:
                    score += 20
                    reasons.append(f"vendor terms: {', '.join(vendor_hits[:4])}")
        if entry.get("source") == "local-CVEs":
            title_terms = [
                t for t in re.findall(r"[a-zA-Z][a-zA-Z0-9_.+-]{3,}", entry.get("title", "").lower())
                if t not in GENERIC_TERMS
            ]
            overlaps = [t for t in title_terms if t in terms][:5]
            if overlaps:
                score += 8 * len(overlaps)
                reasons.append("local title terms: " + ", ".join(overlaps))
                concrete_product_match = True
        if not concrete_product_match:
            continue
        if entry.get("source") == "local-CVEs" and score:
            score += 20
        if entry.get("severity") in {"CRITICAL", "HIGH"}:
            score += 10
        if entry.get("state") == "REJECTED":
            score -= 50
        if score >= 55:
            copy = {k: v for k, v in entry.items() if k != "search_text"}
            copy["match_score"] = score
            copy["match_reasons"] = reasons[:8]
            scored.append(copy)
    scored.sort(key=lambda e: (-e.get("match_score", 0), -float(e.get("cvss", 0) or 0), e.get("id", "")))
    return scored[:limit]
