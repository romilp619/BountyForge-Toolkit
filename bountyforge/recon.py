#!/usr/bin/env python3
"""
BountyForge v2.3 - Reconnaissance Tools Module
Integrates with external bug bounty tools:
subfinder, httpx, gau, waybackurls, dnsx, naabu, anew, qsreplace,
dirsearch, uro, nuclei, crt.sh
"""

import re
import json
import subprocess
from pathlib import Path

try:
    import requests as _requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

from .display import log, section, CY, G, Y, R, M, BR, DM, RS

# Tool definitions
TOOLS = {
    "subfinder":     "Subdomain enumeration",
    "httpx":         "HTTP probing & tech detection",
    "httpx-toolkit": "HTTP probing (alt name)",
    "gau":           "URL gathering (Wayback/OTX/CC)",
    "waybackurls":   "Wayback Machine URL extraction",
    "dnsx":          "DNS resolution & brute-force",
    "naabu":         "Port scanning",
    "qsreplace":     "Query string replacement for fuzzing",
    "anew":          "Deduplicate & append new lines",
    "dirsearch":     "Directory brute-forcing",
    "uro":           "URL deduplication & filtering",
    "nuclei":        "Template-based vulnerability scanning",
}


def check_tools():
    """Check availability of all external tools."""
    section("TOOL CHECK")
    available = {}
    for tool, desc in TOOLS.items():
        try:
            # Try 'which' on Linux/Mac, 'where' on Windows
            result = subprocess.run(
                ["which", tool], capture_output=True, text=True, timeout=5
            )
            path = result.stdout.strip()
            if not path:
                # Try 'where' for Windows
                result = subprocess.run(
                    ["where", tool], capture_output=True, text=True, timeout=5
                )
                path = result.stdout.strip().split("\n")[0] if result.stdout.strip() else ""
        except FileNotFoundError:
            try:
                result = subprocess.run(
                    ["where", tool], capture_output=True, text=True, timeout=5
                )
                path = result.stdout.strip().split("\n")[0] if result.stdout.strip() else ""
            except FileNotFoundError:
                path = ""
        except Exception:
            path = ""

        if path:
            log("OK", f"{G}{BR}{tool:<15}{RS} {DM}{desc}{RS}  {DM}-> {path}{RS}")
            available[tool] = path
        else:
            log("WARN", f"{Y}{tool:<15}{RS} {DM}{desc}{RS}  {R}NOT FOUND{RS}")
    return available


def run_tool(cmd, timeout=120, stdin_data=None):
    """Run an external tool and return output lines."""
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True,
            timeout=timeout, input=stdin_data
        )
        lines = [l.strip() for l in result.stdout.splitlines() if l.strip()]
        return lines
    except subprocess.TimeoutExpired:
        log("WARN", f"Timeout ({timeout}s) running: {' '.join(cmd[:3])}")
        return []
    except FileNotFoundError:
        log("ERROR", f"Tool not found: {cmd[0]}")
        return []
    except Exception as e:
        log("ERROR", f"Error running {cmd[0]}: {e}")
        return []


def run_pipeline(cmd1, cmd2, timeout=120):
    """Pipe cmd1 stdout into cmd2 stdin."""
    try:
        p1 = subprocess.Popen(cmd1, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        p2 = subprocess.Popen(cmd2, stdin=p1.stdout, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        p1.stdout.close()
        out, _ = p2.communicate(timeout=timeout)
        return [l.strip() for l in out.splitlines() if l.strip()]
    except Exception as e:
        log("ERROR", f"Pipeline error: {e}")
        return []


# Individual tool runners

def run_subfinder(domain, available, extra_args=None, recursive=False):
    """Run subfinder for subdomain enumeration."""
    if "subfinder" not in available:
        log("WARN", "subfinder not available, skipping subdomain enumeration")
        return []
    log("TOOL", f"Running {Y}subfinder{RS} on {CY}{domain}{RS}")
    cmd = ["subfinder", "-d", domain, "-all", "-silent"]
    if recursive:
        cmd.append("-recursive")
    if extra_args:
        cmd.extend(extra_args)
    subs = run_tool(cmd, timeout=600)
    log("OK", f"subfinder found {G}{BR}{len(subs)}{RS} subdomains")
    return subs


def run_subfinder_list(domain_file, available, recursive=False):
    """Run subfinder with a domain list file (-dL)."""
    if "subfinder" not in available:
        log("WARN", "subfinder not available, skipping subdomain enumeration")
        return []
    log("TOOL", f"Running {Y}subfinder -dL{RS} on {CY}{domain_file}{RS}")
    cmd = ["subfinder", "-dL", domain_file, "-all", "-silent"]
    if recursive:
        cmd.append("-recursive")
    subs = run_tool(cmd, timeout=600)
    log("OK", f"subfinder found {G}{BR}{len(subs)}{RS} subdomains")
    return subs


def run_crtsh(domain):
    """Query crt.sh for passive subdomain enumeration."""
    if not HAS_REQUESTS:
        log("WARN", "requests library required for crt.sh, skipping")
        return []
    log("TOOL", f"Running {Y}crt.sh{RS} on {CY}{domain}{RS}")
    try:
        resp = _requests.get(
            f"https://crt.sh/?q=%25.{domain}&output=json",
            timeout=30,
            headers={"User-Agent": "Mozilla/5.0"}
        )
        if resp.status_code == 200:
            data = resp.json()
            subs = set()
            for entry in data:
                name = entry.get("name_value", "")
                for line in name.split("\n"):
                    line = line.strip().lower()
                    if line and "*" not in line:
                        subs.add(line)
            log("OK", f"crt.sh found {G}{BR}{len(subs)}{RS} subdomains")
            return list(subs)
        else:
            log("WARN", f"crt.sh returned status {resp.status_code}")
            return []
    except Exception as e:
        log("WARN", f"crt.sh error: {e}")
        return []


def run_dnsx(hosts, available, threads=50):
    """Run dnsx for DNS resolution."""
    if "dnsx" not in available or not hosts:
        return hosts
    log("TOOL", f"Running {Y}dnsx{RS} on {len(hosts)} hosts ({threads} threads)")
    input_data = "\n".join(hosts)
    resolved = run_tool(
        ["dnsx", "-silent", "-t", str(threads)],
        stdin_data=input_data, timeout=300
    )
    log("OK", f"dnsx resolved {G}{BR}{len(resolved)}{RS} live hosts")
    return resolved


def run_httpx(hosts, available, threads=50, ports="443,80,8080,8000,8888", extra_flags=None):
    """Run httpx (or httpx-toolkit) for HTTP probing with tech detection."""
    # Support both 'httpx' and 'httpx-toolkit' names
    httpx_bin = None
    if "httpx" in available:
        httpx_bin = "httpx"
    elif "httpx-toolkit" in available:
        httpx_bin = "httpx-toolkit"
    if not httpx_bin or not hosts:
        return []
    log("TOOL", f"Running {Y}{httpx_bin}{RS} on {len(hosts)} hosts (ports: {ports}, {threads} threads)")
    input_data = "\n".join(hosts)
    cmd = [
        httpx_bin, "-silent", "-status-code", "-title",
        "-tech-detect", "-threads", str(threads),
        "-timeout", "10", "-follow-redirects",
        "-ports", ports,
    ]
    if extra_flags:
        cmd.extend(extra_flags)
    results = run_tool(cmd, stdin_data=input_data, timeout=600)
    log("OK", f"{httpx_bin} found {G}{BR}{len(results)}{RS} live HTTP hosts")
    return results


def run_gau(domain, available, extra_args=None):
    """Run gau for URL gathering from multiple sources."""
    if "gau" not in available:
        return []
    log("TOOL", f"Running {Y}gau{RS} on {CY}{domain}{RS}")
    cmd = ["gau", "--subs", domain]
    if extra_args:
        cmd.extend(extra_args)
    urls = run_tool(cmd, timeout=300)
    log("OK", f"gau found {G}{BR}{len(urls)}{RS} URLs")
    return urls


def run_waybackurls(domain, available):
    """Run waybackurls for Wayback Machine URL extraction."""
    if "waybackurls" not in available:
        return []
    log("TOOL", f"Running {Y}waybackurls{RS} on {CY}{domain}{RS}")
    urls = run_tool(["waybackurls"], stdin_data=domain, timeout=300)
    log("OK", f"waybackurls found {G}{BR}{len(urls)}{RS} URLs")
    return urls


def run_naabu(hosts, available, ports="-", threads=50, nmap_cli=None, output_file=None):
    """Run naabu for port scanning with optional nmap service detection."""
    if "naabu" not in available or not hosts:
        return []
    log("TOOL", f"Running {Y}naabu{RS} on {len(hosts)} hosts ({threads} threads)")
    input_data = "\n".join(hosts)
    cmd = ["naabu", "-silent", "-c", str(threads)]
    if ports:
        cmd.extend(["-p", ports])
    if nmap_cli:
        cmd.extend(["-nmap-cli", nmap_cli])
    if output_file:
        cmd.extend(["-o", output_file])
    results = run_tool(cmd, stdin_data=input_data, timeout=600)
    log("OK", f"naabu found {G}{BR}{len(results)}{RS} open ports")
    return results


def run_anew(new_lines, existing_file):
    """Deduplicate lines using anew or fallback."""
    if not new_lines:
        return new_lines
    try:
        input_data = "\n".join(new_lines)
        result = subprocess.run(
            ["anew", existing_file], input=input_data,
            capture_output=True, text=True, timeout=30
        )
        new_only = [l.strip() for l in result.stdout.splitlines() if l.strip()]
        return new_only
    except FileNotFoundError:
        # Fallback: manual dedup
        seen = set()
        if Path(existing_file).exists():
            seen = set(Path(existing_file).read_text().splitlines())
        new_only = [l for l in new_lines if l not in seen]
        with open(existing_file, "a") as f:
            for l in new_only:
                f.write(l + "\n")
        return new_only
    except Exception:
        return new_lines


def run_dirsearch(targets, available, wordlist=None, threads=100,
                  exclude_codes="500,502,429,404,400", output_file=None):
    """Run dirsearch for directory brute-forcing."""
    if "dirsearch" not in available or not targets:
        return []
    log("TOOL", f"Running {Y}dirsearch{RS} on {CY}{len(targets)}{RS} targets ({threads} threads)")
    # Write targets to temp file
    target_file = "/tmp/bountyforge_dirsearch_targets.txt"
    Path(target_file).write_text("\n".join(targets))
    cmd = [
        "dirsearch", "-l", target_file,
        "-x", exclude_codes,
        "-R", "5",
        "--random-agent",
        "-t", str(threads),
        "-F",
    ]
    if wordlist:
        cmd.extend(["-w", wordlist])
    if output_file:
        cmd.extend(["-o", output_file])
    results = run_tool(cmd, timeout=1800)  # dirsearch can be slow
    log("OK", f"dirsearch completed with {G}{BR}{len(results)}{RS} results")
    return results


def run_uro(urls, output_file=None):
    """Run uro for smart URL deduplication and filtering."""
    if not urls:
        return urls
    log("TOOL", f"Running {Y}uro{RS} on {CY}{len(urls)}{RS} URLs")
    input_data = "\n".join(urls)
    try:
        cmd = ["uro"]
        if output_file:
            cmd.extend(["-o", output_file])
        result = subprocess.run(
            cmd, input=input_data,
            capture_output=True, text=True, timeout=120
        )
        filtered = [l.strip() for l in result.stdout.splitlines() if l.strip()]
        log("OK", f"uro filtered to {G}{BR}{len(filtered)}{RS} unique URLs (from {len(urls)})")
        return filtered
    except FileNotFoundError:
        log("WARN", "uro not found, using basic deduplication")
        return list(set(urls))
    except Exception as e:
        log("WARN", f"uro error: {e}, using basic dedup")
        return list(set(urls))


def run_nuclei(target_file, available, templates=None, threads=70,
               rate_limit=200, exclude_severity=None, output_file=None):
    """Run nuclei for template-based vulnerability scanning."""
    if "nuclei" not in available:
        log("WARN", "nuclei not available, skipping vulnerability scanning")
        return []
    log("TOOL", f"Running {Y}nuclei{RS} on {CY}{target_file}{RS} ({threads} threads, {rate_limit} req/s)")
    cmd = [
        "nuclei", "-list", target_file,
        "-c", str(threads),
        "-rl", str(rate_limit),
        "-fhr",  # follow host redirects
        "-lfa",  # use all loaded templates
    ]
    if templates:
        if isinstance(templates, list):
            for t in templates:
                cmd.extend(["-t", t])
        else:
            cmd.extend(["-t", templates])
    if exclude_severity:
        cmd.extend(["-es", exclude_severity])
    if output_file:
        cmd.extend(["-o", output_file])
    results = run_tool(cmd, timeout=3600)  # nuclei can take a while
    log("OK", f"nuclei found {G}{BR}{len(results)}{RS} vulnerabilities")
    return results


# JS URL extraction

JS_EXTENSIONS = re.compile(r'https?://[^\s\'"<>]+\.js(?:\?[^\s\'"<>]*)?', re.IGNORECASE)
INLINE_JS_PATHS = re.compile(
    r"""(?:src|href|action|data-src)\s*=\s*['"]([^'"]*\.js(?:\?[^'"]*)?)['"]\s*""",
    re.IGNORECASE
)


def extract_js_from_urls(urls):
    """Extract JS file URLs from a list of URLs."""
    js_files = set()
    for url in urls:
        if re.search(r'\.js(\?|$)', url, re.IGNORECASE):
            clean_url = url.strip()
            # Filter out obvious non-JS
            if not re.search(r'\.json$', clean_url, re.IGNORECASE):
                js_files.add(clean_url)
    return list(js_files)


def extract_js_from_html(html_content, base_url):
    """Extract JS file references from HTML content."""
    js_files = set()

    # src/href attributes
    for match in INLINE_JS_PATHS.finditer(html_content):
        path = match.group(1)
        resolved = _resolve_url(path, base_url)
        if resolved:
            js_files.add(resolved)

    # Full URLs in content
    for match in JS_EXTENSIONS.finditer(html_content):
        js_files.add(match.group(0))

    # Script tags without src (inline scripts are not JS files, skip)
    # But find dynamically loaded scripts
    dynamic_pattern = re.compile(
        r'(?:createElement|appendChild|insertBefore).*?["\']([^"\']+\.js(?:\?[^"\']*)?)["\']',
        re.IGNORECASE
    )
    for match in dynamic_pattern.finditer(html_content):
        path = match.group(1)
        resolved = _resolve_url(path, base_url)
        if resolved:
            js_files.add(resolved)

    return list(js_files)


def _resolve_url(path, base_url):
    """Resolve a potentially relative URL against a base URL."""
    import urllib.parse
    if not path:
        return None
    if path.startswith("http"):
        return path
    elif path.startswith("//"):
        return "https:" + path
    elif path.startswith("/"):
        parsed = urllib.parse.urlparse(base_url)
        return f"{parsed.scheme}://{parsed.netloc}{path}"
    else:
        return urllib.parse.urljoin(base_url, path)
