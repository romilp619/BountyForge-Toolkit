#!/usr/bin/env python3
"""
BountyForge v2.3 - Core JS Analyzer Module
Performs deep analysis of JavaScript files including:
- Secret detection (80+ patterns)
- Endpoint extraction
- Framework/CVE detection
- DOM XSS sink/source detection
- Source map detection & analysis
- JavaScript deobfuscation
- Subdomain takeover indicators
- Sensitive comment extraction
"""

import re
import hashlib
import threading
import collections
import concurrent.futures
import urllib.parse

from .display import log, progress_bar, CY, G, Y, R, M, BR, DM, RS
from .patterns import SECRET_PATTERNS, ENDPOINT_PATTERNS, INTERESTING_PARAMS, get_severity
from .frameworks import detect_frameworks

# ─── DOM XSS Sinks & Sources ─────────────────────────────────
# These are patterns indicating potential DOM-based XSS
DOM_SINKS = {
    "innerHTML":           re.compile(r'\.innerHTML\s*[=+]', re.IGNORECASE),
    "outerHTML":           re.compile(r'\.outerHTML\s*[=+]', re.IGNORECASE),
    "document.write":      re.compile(r'document\.write(?:ln)?\s*\(', re.IGNORECASE),
    "eval":                re.compile(r'\beval\s*\(', re.IGNORECASE),
    "setTimeout(string)":  re.compile(r'setTimeout\s*\(\s*["\']', re.IGNORECASE),
    "setInterval(string)": re.compile(r'setInterval\s*\(\s*["\']', re.IGNORECASE),
    "Function()":          re.compile(r'new\s+Function\s*\(', re.IGNORECASE),
    "insertAdjacentHTML":  re.compile(r'\.insertAdjacentHTML\s*\(', re.IGNORECASE),
    "$.html()":            re.compile(r'\$\([^)]*\)\.html\s*\(', re.IGNORECASE),
    "$.append()":          re.compile(r'\$\([^)]*\)\.append\s*\(', re.IGNORECASE),
    "$.prepend()":         re.compile(r'\$\([^)]*\)\.prepend\s*\(', re.IGNORECASE),
    "$.after()":           re.compile(r'\$\([^)]*\)\.after\s*\(', re.IGNORECASE),
    "$.before()":          re.compile(r'\$\([^)]*\)\.before\s*\(', re.IGNORECASE),
    "$.replaceWith()":     re.compile(r'\$\([^)]*\)\.replaceWith\s*\(', re.IGNORECASE),
    "$.wrap()":            re.compile(r'\$\([^)]*\)\.wrap(?:All|Inner)?\s*\(', re.IGNORECASE),
    "v-html":              re.compile(r'v-html\s*=\s*["\']', re.IGNORECASE),
    "dangerouslySetHTML":  re.compile(r'dangerouslySetInnerHTML', re.IGNORECASE),
    "srcdoc":              re.compile(r'srcdoc\s*=\s*["\']', re.IGNORECASE),
    "location.href=":      re.compile(r'(?:window\.)?location(?:\.href)?\s*=', re.IGNORECASE),
    "location.replace":    re.compile(r'(?:window\.)?location\.replace\s*\(', re.IGNORECASE),
    "location.assign":     re.compile(r'(?:window\.)?location\.assign\s*\(', re.IGNORECASE),
    "window.open":         re.compile(r'window\.open\s*\(', re.IGNORECASE),
    "postMessage":         re.compile(r'\.postMessage\s*\(', re.IGNORECASE),
    "createContextualFrag":re.compile(r'createContextualFragment\s*\(', re.IGNORECASE),
    "document.domain":     re.compile(r'document\.domain\s*=', re.IGNORECASE),
}

DOM_SOURCES = {
    "location.hash":       re.compile(r'(?:window\.)?location\.hash', re.IGNORECASE),
    "location.href":       re.compile(r'(?:window\.)?location\.href(?!\s*=)', re.IGNORECASE),
    "location.search":     re.compile(r'(?:window\.)?location\.search', re.IGNORECASE),
    "location.pathname":   re.compile(r'(?:window\.)?location\.pathname', re.IGNORECASE),
    "document.URL":        re.compile(r'document\.URL\b', re.IGNORECASE),
    "document.documentURI":re.compile(r'document\.documentURI', re.IGNORECASE),
    "document.referrer":   re.compile(r'document\.referrer', re.IGNORECASE),
    "document.cookie":     re.compile(r'document\.cookie', re.IGNORECASE),
    "window.name":         re.compile(r'window\.name', re.IGNORECASE),
    "URLSearchParams":     re.compile(r'(?:new\s+)?URLSearchParams', re.IGNORECASE),
    "history.pushState":   re.compile(r'history\.(?:push|replace)State', re.IGNORECASE),
    "localStorage":        re.compile(r'localStorage\.getItem', re.IGNORECASE),
    "sessionStorage":      re.compile(r'sessionStorage\.getItem', re.IGNORECASE),
    "postMessage handler": re.compile(r'addEventListener\s*\(\s*["\']message', re.IGNORECASE),
    "$.param()":           re.compile(r'\$\.param\s*\(', re.IGNORECASE),
}

# ─── Subdomain Takeover Indicators ───────────────────────────
TAKEOVER_FINGERPRINTS = {
    "GitHub Pages":       re.compile(r'There isn\'t a GitHub Pages site here', re.IGNORECASE),
    "Heroku":             re.compile(r'(?:herokucdn\.com/error-pages|No such app|no-such-app)', re.IGNORECASE),
    "AWS S3":             re.compile(r'(?:NoSuchBucket|The specified bucket does not exist)', re.IGNORECASE),
    "Shopify":            re.compile(r'Sorry, this shop is currently unavailable', re.IGNORECASE),
    "Tumblr":             re.compile(r'Whatever you were looking for doesn\'t currently exist', re.IGNORECASE),
    "WordPress.com":      re.compile(r'Do you want to register.*wordpress\.com', re.IGNORECASE),
    "Zendesk":            re.compile(r'Help Center Closed', re.IGNORECASE),
    "Fastly":             re.compile(r'Fastly error: unknown domain', re.IGNORECASE),
    "Pantheon":           re.compile(r'The gods are angry|404 error unknown site', re.IGNORECASE),
    "Unbounce":           re.compile(r'The requested URL was not found on this server.*unbounce', re.IGNORECASE),
    "Surge.sh":           re.compile(r'project not found', re.IGNORECASE),
    "Bitbucket":          re.compile(r'Repository not found', re.IGNORECASE),
    "Intercom":           re.compile(r'This page is reserved for artistic dogs', re.IGNORECASE),
    "Netlify":            re.compile(r'Not Found - Request ID:', re.IGNORECASE),
    "Ghost":              re.compile(r'The thing you were looking for is no longer here', re.IGNORECASE),
    "Fly.io":             re.compile(r'404 Not Found.*fly\.io', re.IGNORECASE),
    "Azure":              re.compile(r'(?:Error 404.*The web app you have attempted|Web App - Unavailable)', re.IGNORECASE),
    "Cloudfront":         re.compile(r'ERROR: The request could not be satisfied', re.IGNORECASE),
}

# ─── CNAME Takeover Domains ──────────────────────────────────
TAKEOVER_CNAMES = [
    "s3.amazonaws.com", "s3-website", "herokuapp.com",
    "herokudns.com", "ghost.io", "pantheonsite.io",
    "domains.tumblr.com", "wpengine.com", "wordpress.com",
    "myshopify.com", "zendesk.com", "surge.sh",
    "bitbucket.io", "custom.intercom.help", "netlify.app",
    "ngrok.io", "cargocollective.com", "cloudfront.net",
    "azurewebsites.net", "cloudapp.net", "trafficmanager.net",
    "blob.core.windows.net", "fly.dev", "vercel.app",
    "pages.dev", "r2.dev",
]


def _secret_confidence(name, value, context):
    """Estimate whether a regex secret hit is likely actionable."""
    text = f"{value} {context}".lower()
    if name == "Hardcoded Password":
        ui_markers = [
            "must be at least", "forgot-password", "reset-password",
            "password requirements", "go-to-tab", "account-modal",
            "placeholder", "translation", "label", "message",
        ]
        if any(marker in text for marker in ui_markers):
            return "LOW", "Looks like UI copy, route metadata, or validation text"
    if name == "Hardcoded Token":
        if re.search(r'aHR0cHM6Ly9|aHR0cDovLw', value):
            return "LOW", "Looks like base64-encoded URL/config, not an auth secret"
    if name == "TODO/FIXME Secret":
        if re.search(r'\bdebug(?:ger|source)?\b|bugfix|bugowner', text):
            return "LOW", "Looks like debug/bug metadata, not a secret-bearing TODO"
        if not re.search(r'\b(?:todo|fixme|hack|xxx|bug)\b', text):
            return "LOW", "Marker is a substring match, not an actionable TODO/FIXME secret"
    if name in {"Internal IP (RFC1918)", "Localhost Reference", "Debug Mode Enabled", "Config Object"}:
        return "LOW", "Informational exposure; validate context before reporting"
    if name in {"Telegram Bot Token", "GitHub PAT", "AWS Access Key", "Stripe Live SK"}:
        return "HIGH", "Pattern is specific; validate ownership and revocation status safely"
    return "MEDIUM", "Regex match requires manual validation"


def _effective_secret_severity(name, confidence):
    """Demote likely false positives while preserving actionable matches."""
    base = get_severity(name)
    if confidence == "LOW":
        return "LOW"
    return base


def _is_internal_postmessage_scheduler_flow(source, sink):
    """Identify framework/polyfill message loops that are not attacker-data flows."""
    if source.get("type") != "postMessage handler" or sink.get("type") != "postMessage":
        return False

    text = f"{source.get('context', '')} {sink.get('context', '')}".lower()
    scheduler_markers = [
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
    return any(marker in text for marker in scheduler_markers)


# ─── Source Map Patterns ─────────────────────────────────────
SOURCEMAP_PATTERN = re.compile(r'//[#@]\s*sourceMappingURL\s*=\s*(\S+)', re.IGNORECASE)
SOURCEMAP_HEADER = re.compile(r'SourceMap:\s*(\S+)', re.IGNORECASE)

# ─── Deobfuscation Indicators ────────────────────────────────
OBFUSCATION_INDICATORS = {
    "Hex Encoded Strings":     re.compile(r'\\x[0-9a-fA-F]{2}(?:\\x[0-9a-fA-F]{2}){3,}'),
    "Unicode Escaped":         re.compile(r'\\u[0-9a-fA-F]{4}(?:\\u[0-9a-fA-F]{4}){3,}'),
    "Array-Based Obfuscation": re.compile(r'var\s+_0x[a-f0-9]+\s*=\s*\['),
    "JSFuck/JJEncode":         re.compile(r'(?:\[\]|!\[\]|!!\[\]|\+!\+\[\]){5,}'),
    "Base64 Encoded Block":    re.compile(r'(?:atob|btoa)\s*\(\s*["\'][A-Za-z0-9+/=]{50,}["\']'),
    "Packed (p,a,c,k,e,d)":   re.compile(r'eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*d\s*\)'),
    "Obfuscator.io Pattern":   re.compile(r'var\s+_0x[a-f0-9]{4,6}\s*=\s*function'),
    "Char Code Array":         re.compile(r'String\.fromCharCode\s*\(\s*\d+\s*(?:,\s*\d+\s*){5,}\)'),
    "Long Hex Variable":       re.compile(r'_0x[a-f0-9]{4,8}\s*[=(\[]'),
}


class JSAnalyzer:
    """
    Deep JavaScript file analyzer.
    Analyzes content for secrets, endpoints, frameworks, DOM XSS,
    source maps, obfuscation, and subdomain takeover indicators.
    """

    def __init__(self, enable_deobfuscation=False, enable_sourcemaps=True,
                 enable_dom_xss=True, enable_takeover=True):
        self.enable_deobfuscation = enable_deobfuscation
        self.enable_sourcemaps = enable_sourcemaps
        self.enable_dom_xss = enable_dom_xss
        self.enable_takeover = enable_takeover
        self._lock = threading.Lock()

    def analyze_one(self, url, content):
        """
        Perform deep analysis on a single JS file.

        Returns:
            dict with all findings
        """
        file_results = {
            "url":         url,
            "size":        len(content),
            "hash":        hashlib.md5(content.encode("utf-8", errors="surrogatepass")).hexdigest()[:12],
            "secrets":     [],
            "endpoints":   [],
            "frameworks":  [],
            "params":      [],
            "comments":    [],
            "dom_xss":     {"sinks": [], "sources": []},
            "source_maps": [],
            "obfuscation": [],
            "takeover":    [],
            "env_vars":    [],
            "subdomains":  [],
        }

        # ── 1. Secret Detection ──────────────────────────────
        seen_secret_values = set()
        for name, pattern in SECRET_PATTERNS.items():
            for match in pattern.finditer(content):
                val = match.group(0)[:250]
                dedup_key = (name, val)
                if dedup_key in seen_secret_values:
                    continue
                seen_secret_values.add(dedup_key)
                line_no = content[:match.start()].count("\n") + 1
                # Context extraction (surrounding code)
                start = max(0, match.start() - 80)
                end = min(len(content), match.end() + 80)
                context = content[start:end].replace("\n", " ").strip()
                confidence, triage_note = _secret_confidence(name, val, context)

                original_severity = get_severity(name)
                file_results["secrets"].append({
                    "type":     name,
                    "value":    val,
                    "line":     line_no,
                    "severity": _effective_secret_severity(name, confidence),
                    "original_severity": original_severity,
                    "context":  context[:200],
                    "confidence": confidence,
                    "triage_note": triage_note,
                })

        # ── 2. Endpoint Extraction ───────────────────────────
        seen_endpoints = set()
        for pattern in ENDPOINT_PATTERNS:
            for match in pattern.finditer(content):
                ep = match.group(1).strip().rstrip("'\"`;,)")
                if ep and ep not in seen_endpoints and len(ep) > 3:
                    # Filter out obvious non-endpoints
                    if not re.match(r'^[0-9.]+$', ep) and not ep.startswith('//'):
                        seen_endpoints.add(ep)
                        file_results["endpoints"].append(ep)

        # ── 3. Interesting Parameters ────────────────────────
        seen_params = set()
        for match in INTERESTING_PARAMS.finditer(content):
            p = match.group(0)[:150]
            if p not in seen_params:
                seen_params.add(p)
                file_results["params"].append(p)

        # ── 4. Framework Detection ───────────────────────────
        file_results["frameworks"] = detect_frameworks(content)

        # ── 5. DOM XSS Analysis ──────────────────────────────
        if self.enable_dom_xss:
            file_results["dom_xss"] = self._analyze_dom_xss(content)

        # ── 6. Source Map Detection ──────────────────────────
        if self.enable_sourcemaps:
            file_results["source_maps"] = self._detect_source_maps(url, content)

        # ── 7. Obfuscation Detection ─────────────────────────
        file_results["obfuscation"] = self._detect_obfuscation(content)

        # ── 8. Subdomain Takeover Indicators ─────────────────
        if self.enable_takeover:
            file_results["takeover"] = self._detect_takeover(content)

        # ── 9. Subdomain Extraction ──────────────────────────
        file_results["subdomains"] = self._extract_subdomains(url, content)

        # ── 10. Environment Variables ────────────────────────
        env_pattern = re.compile(r'process\.env\.([A-Z_][A-Z0-9_]{2,40})')
        env_vars = set()
        for match in env_pattern.finditer(content):
            env_vars.add(match.group(1))
        file_results["env_vars"] = sorted(env_vars)

        # ── 11. Sensitive Comments ───────────────────────────
        comment_pattern = re.compile(
            r'//[^\n]*(?:password|secret|key|token|todo|fixme|hack|bug|vuln|auth|admin|internal|credential|private|api_key|debug)[^\n]*'
            r'|/\*[\s\S]{0,500}?(?:password|secret|key|token|todo|fixme|hack|bug|vuln|auth|admin|internal|credential|private|api_key|debug)[\s\S]{0,500}?\*/',
            re.IGNORECASE
        )
        for match in comment_pattern.finditer(content):
            cmt = match.group(0)[:400].strip()
            line_no = content[:match.start()].count("\n") + 1
            file_results["comments"].append({
                "text": cmt,
                "line": line_no,
            })

        return file_results

    def _analyze_dom_xss(self, content):
        """Detect DOM-based XSS sinks and sources with smart proximity detection."""
        result = {"sinks": [], "sources": [], "flows": []}

        # Check if file is minified (very few lines relative to size)
        line_count = content.count("\n") + 1
        is_minified = (line_count < 10 and len(content) > 5000)

        # Collect sinks with character positions
        sink_matches = []
        seen_sink_types = {}  # type -> count (limit per type)
        for name, pattern in DOM_SINKS.items():
            for match in pattern.finditer(content):
                if seen_sink_types.get(name, 0) >= 5:
                    continue  # Cap at 5 per sink type
                seen_sink_types[name] = seen_sink_types.get(name, 0) + 1
                line_no = content[:match.start()].count("\n") + 1
                # Context: grab ~100 chars around the match
                ctx_start = max(0, match.start() - 50)
                ctx_end = min(len(content), match.end() + 100)
                context = content[ctx_start:ctx_end].replace("\n", " ").strip()[:200]
                entry = {
                    "type": name,
                    "line": line_no,
                    "pos":  match.start(),
                    "context": context,
                }
                sink_matches.append(entry)
                result["sinks"].append({
                    "type": name, "line": line_no, "context": context,
                })

        # Collect sources with character positions
        source_matches = []
        seen_source_types = {}
        for name, pattern in DOM_SOURCES.items():
            for match in pattern.finditer(content):
                if seen_source_types.get(name, 0) >= 5:
                    continue
                seen_source_types[name] = seen_source_types.get(name, 0) + 1
                line_no = content[:match.start()].count("\n") + 1
                ctx_start = max(0, match.start() - 50)
                ctx_end = min(len(content), match.end() + 100)
                context = content[ctx_start:ctx_end].replace("\n", " ").strip()[:200]
                entry = {
                    "type": name,
                    "line": line_no,
                    "pos":  match.start(),
                    "context": context,
                }
                source_matches.append(entry)
                result["sources"].append({
                    "type": name, "line": line_no, "context": context,
                })

        # Detect potential flows using character proximity (not line numbers)
        # Use ~500 chars proximity for minified, ~10 lines for normal code
        if sink_matches and source_matches:
            proximity = 500 if is_minified else 800
            seen_flows = set()  # Deduplicate by (source_type, sink_type)

            for source in source_matches:
                for sink in sink_matches:
                    flow_key = (source["type"], sink["type"])
                    if flow_key in seen_flows:
                        continue  # Already recorded this flow type

                    char_distance = abs(sink["pos"] - source["pos"])
                    if char_distance <= proximity:
                        # Source should come before sink for a real flow
                        if source["pos"] < sink["pos"]:
                            if _is_internal_postmessage_scheduler_flow(source, sink):
                                continue
                            seen_flows.add(flow_key)
                            result["flows"].append({
                                "source": source["type"],
                                "sink":   sink["type"],
                                "source_line": source["line"],
                                "sink_line":   sink["line"],
                                "char_distance": char_distance,
                                "severity": "HIGH",
                                "source_context": source["context"][:100],
                                "sink_context":   sink["context"][:100],
                            })

                    if len(seen_flows) >= 20:
                        break  # Cap at 20 unique flow types per file
                if len(seen_flows) >= 20:
                    break

        return result

    def _detect_source_maps(self, url, content):
        """Detect source map references."""
        maps = []
        for match in SOURCEMAP_PATTERN.finditer(content):
            map_ref = match.group(1).strip()
            # Resolve relative URLs
            if map_ref.startswith("data:"):
                maps.append({
                    "type": "inline",
                    "url":  "data:... (inline source map)",
                    "note": "Source map embedded inline — may contain original source",
                })
            elif map_ref.startswith("http"):
                maps.append({
                    "type": "external",
                    "url":  map_ref,
                })
            else:
                # Relative URL
                resolved = urllib.parse.urljoin(url, map_ref)
                maps.append({
                    "type": "external",
                    "url":  resolved,
                })
        return maps

    def _detect_obfuscation(self, content):
        """Detect JavaScript obfuscation patterns."""
        found = []
        for name, pattern in OBFUSCATION_INDICATORS.items():
            matches = pattern.findall(content)
            if matches:
                found.append({
                    "type":  name,
                    "count": len(matches),
                    "sample": matches[0][:100] if matches else "",
                })

        # Entropy-based detection: high ratio of non-alphanumeric chars
        if len(content) > 500:
            non_alnum = sum(1 for c in content[:5000] if not c.isalnum() and c not in ' \n\t\r')
            ratio = non_alnum / min(len(content), 5000)
            if ratio > 0.45:
                found.append({
                    "type":  "High Non-Alphanumeric Ratio",
                    "count": 1,
                    "sample": f"Ratio: {ratio:.2f} (threshold: 0.45)",
                })

        # Long single-line detection (minified is OK, but extremely long suggests obfuscation)
        lines = content.split("\n")
        if len(lines) < 5 and len(content) > 50000:
            found.append({
                "type": "Extreme Minification/Obfuscation",
                "count": 1,
                "sample": f"{len(lines)} lines, {len(content)} bytes",
            })

        return found

    def _detect_takeover(self, content):
        """Detect subdomain takeover indicators in JS content."""
        findings = []

        # Check for known takeover fingerprints
        for service, pattern in TAKEOVER_FINGERPRINTS.items():
            if pattern.search(content):
                findings.append({
                    "service": service,
                    "type": "error_fingerprint",
                    "severity": "HIGH",
                })

        # Check for references to takeover-vulnerable CNAME targets
        for cname in TAKEOVER_CNAMES:
            if cname in content.lower():
                findings.append({
                    "service": cname,
                    "type": "cname_reference",
                    "severity": "MEDIUM",
                })

        return findings

    def _extract_subdomains(self, url, content):
        """Extract subdomains from JS content."""
        try:
            parsed = urllib.parse.urlparse(url)
            parts = parsed.netloc.split(".")
            if len(parts) >= 2:
                base_domain = ".".join(parts[-2:])
            else:
                base_domain = parsed.netloc
        except Exception:
            return []

        # Find all subdomains of the base domain
        subdomain_pattern = re.compile(
            r'(?:https?://)?([a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*\.' +
            re.escape(base_domain) + r')',
            re.IGNORECASE
        )
        subdomains = set()
        for match in subdomain_pattern.finditer(content):
            sub = match.group(1).lower()
            if sub != base_domain and len(sub) < 200:
                subdomains.add(sub)

        return sorted(subdomains)

    def analyze_all(self, js_contents, threads=20):
        """
        Analyze all JS file contents in parallel.

        Args:
            js_contents: Dict[url, content]
            threads: Number of analysis threads

        Returns:
            List of analysis results
        """
        all_results = []
        items = []
        seen_hashes = {}
        for url, content in js_contents.items():
            content_hash = hashlib.sha256(content.encode("utf-8", errors="surrogatepass")).hexdigest()
            if content_hash in seen_hashes:
                continue
            seen_hashes[content_hash] = url
            items.append((url, content))
        total = len(items)
        if total == 0:
            return all_results

        if len(items) < len(js_contents):
            skipped = len(js_contents) - len(items)
            log("INFO", f"Skipped {DM}{skipped}{RS} duplicate JS responses by content hash")

        log("THREAD", f"Analyzing {CY}{BR}{total}{RS} JS files with {Y}{threads}{RS} threads")

        with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {executor.submit(self.analyze_one, url, content): url
                      for url, content in items}
            done = 0
            for future in concurrent.futures.as_completed(futures):
                url = futures[future]
                try:
                    result = future.result()
                    all_results.append(result)
                except Exception as e:
                    short_url = url.split("/")[-1][:50]
                    log("WARN", f"Skipping {DM}{short_url}{RS}: {e}")
                done += 1
                if done % max(1, total // 20) == 0 or done == total:
                    progress_bar(done, total, color=M)

        seen_secrets = set()
        duplicate_secrets = 0
        for result in all_results:
            unique_secrets = []
            for secret in result.get("secrets", []):
                dedup_key = (secret.get("type"), secret.get("value"))
                if dedup_key in seen_secrets:
                    duplicate_secrets += 1
                    continue
                seen_secrets.add(dedup_key)
                unique_secrets.append(secret)
            result["secrets"] = unique_secrets
        if duplicate_secrets:
            log("INFO", f"Skipped {DM}{duplicate_secrets}{RS} duplicate secret hits across JS files")

        print()
        return all_results
