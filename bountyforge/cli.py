#!/usr/bin/env python3
"""
BountyForge v2.3 - Interactive Recon Pipeline

Steps:
  1.  Directory setup
  2.  Subdomain enumeration (subfinder)
  3.  Port scanning (naabu)
  4.  Live host detection (httpx)
  5.  Extract live URLs
  6.  URL gathering (gau + waybackurls)
  7.  Combine and deduplicate
  8.  Categorize endpoints
  9.  URO filtering
 10.  Check counts and preview
 11.  Test live endpoints
 12.  JS analysis
"""

import os
import sys
import re
import glob
import json
import hashlib
import shlex
import signal
import argparse
import subprocess
import time
import shutil
import readline
import collections
import concurrent.futures
import urllib.parse
import urllib.request
import urllib.error
from pathlib import Path
from datetime import datetime

from .display import banner, log, section, progress_bar, CY, G, Y, R, M, B, W, BR, DM, RS
from .fetcher import JSFetcher
from .analyzer import JSAnalyzer
from . import ai_triage
from .deobfuscator import deobfuscate_content
from .reporter import print_results, save_report
from .exploit_engine import ExploitEngine, findings_to_dicts, summarize_findings
from .methodology import (
    TOPIC_PLAYBOOKS,
    build_hacktricks_index,
    category_counts,
    pages_in_category,
    render_recommendations,
    render_topic,
    search_pages,
    subcategory_counts,
)
from .hacktricks_kb import (
    DEFAULT_KB_PATH,
    KB_SCHEMA,
    KB_SEARCH_VERSION,
    build_knowledge_base,
    generate_attack_plan,
    load_kb,
    save_kb,
    search_kb,
    _clean_cue_text,
    _page_topic_terms,
    _page_primary_topic_terms,
    _query_topic_terms,
    _topic_terms_related,
    resolve_hacktricks_src,
)
from .hypothesis_engine import generate_hypotheses, save_hypotheses
from .burp import import_burp_xml, sync_burp_mcp
from .account_compare import compare_account_captures, save_account_compare
from .cve_kb import (
    DEFAULT_CVE_KB_PATH,
    build_cve_knowledge_base,
    load_cve_kb,
    save_cve_kb,
    search_cve_kb,
)
from .portswigger_academy import (
    DEFAULT_PORTSWIGGER_DATA_PATH,
    DEFAULT_PORTSWIGGER_PATTERNS_PATH,
    academy_stats,
    load_academy,
    load_solution_patterns,
    recommend_from_artifacts,
    recommend_solution_patterns_from_artifacts,
    render_lab_rows,
    render_solution_pattern_rows,
    search_labs,
    search_solution_patterns,
    solution_pattern_stats,
)


# ------------------------------------------------------------
# READLINE SETUP (tab completion + proper backspace)
# ------------------------------------------------------------

def _setup_readline():
    """Setup readline for tab completion of file paths and proper terminal."""
    # Enable tab completion for file paths
    readline.set_completer_delims(' \t\n;')
    readline.parse_and_bind('tab: complete')
    readline.set_completer(_path_completer)

    # Fix backspace in some terminals
    try:
        readline.parse_and_bind('"\\C-h": backward-delete-char')
        readline.parse_and_bind('"\\e[3~": delete-char')
    except Exception:
        pass


def _path_completer(text, state):
    """Tab-complete file/directory paths."""
    # Expand ~ to home dir
    expanded = os.path.expanduser(text)

    # If text ends with /, list contents of that directory
    if expanded.endswith('/') and os.path.isdir(expanded):
        pattern = expanded + '*'
    elif os.path.isdir(expanded):
        pattern = expanded + '/*'
    else:
        pattern = expanded + '*'

    matches = glob.glob(pattern)

    # Add trailing / for directories
    results = []
    for m in matches:
        if os.path.isdir(m):
            results.append(m + '/')
        else:
            results.append(m)

    # Replace expanded path back with ~/
    home = os.path.expanduser('~')
    if text.startswith('~'):
        results = [r.replace(home, '~', 1) for r in results]

    if state < len(results):
        return results[state]
    return None


_setup_readline()


# ------------------------------------------------------------
# HELPER FUNCTIONS
# ------------------------------------------------------------

class GoBack(Exception):
    """Raised when user types 'back' to go to previous step."""
    pass


def _prompt_input(prompt_text):
    """Read terminal input with explicit Backspace handling for fragile TTYs."""
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        return input(prompt_text)
    try:
        import termios
        import tty
    except Exception:
        return input(prompt_text)

    fd = sys.stdin.fileno()
    old_settings = termios.tcgetattr(fd)
    buf = []
    sys.stdout.write(prompt_text)
    sys.stdout.flush()
    try:
        tty.setcbreak(fd)
        while True:
            ch = sys.stdin.read(1)
            if ch in ("\n", "\r"):
                sys.stdout.write("\n")
                sys.stdout.flush()
                return "".join(buf)
            if ch == "\x03":
                raise KeyboardInterrupt
            if ch == "\x04":
                raise EOFError
            if ch in ("\x7f", "\b", "\x08"):
                if buf:
                    buf.pop()
                    sys.stdout.write("\b \b")
                    sys.stdout.flush()
                continue
            if ch == "\x1b":
                # Drop simple escape sequences from arrow keys.
                sys.stdin.read(2)
                continue
            if ch == "\t":
                continue
            if ch.isprintable():
                buf.append(ch)
                sys.stdout.write(ch)
                sys.stdout.flush()
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)


def _ask(prompt, default=None):
    """Ask user for input with optional default. Supports 'back' to go back."""
    if default:
        prompt_text = f"  {CY}>{RS} {prompt} [{G}{default}{RS}]: "
    else:
        prompt_text = f"  {CY}>{RS} {prompt}: "
    try:
        # Use normal input() here so readline can provide Tab path completion.
        answer = input(prompt_text).strip()
        if answer.lower() == "back":
            raise GoBack()
        return answer if answer else (default or "")
    except (EOFError, KeyboardInterrupt):
        print()
        return default or ""


def _ask_file(prompt, default=None, must_exist=True):
    """Ask for a file path with tab completion and validation."""
    while True:
        if default:
            prompt_text = f"  {CY}>{RS} {prompt} [{G}{default}{RS}]: "
        else:
            prompt_text = f"  {CY}>{RS} {prompt}: "
        try:
            answer = input(prompt_text).strip()
            if answer.lower() == "back":
                raise GoBack()
            path = answer if answer else (default or "")
            if not path:
                return ""
            path = os.path.expanduser(path)
            if must_exist and not Path(path).exists():
                print(f"  {R}X File not found: {path}{RS}")
                print(f"  {DM}  (Use Tab to autocomplete paths, type 'back' to go back){RS}")
                continue
            return path
        except (EOFError, KeyboardInterrupt):
            print()
            return default or ""


def _ask_choice(prompt, options, default=1):
    """Ask user to choose from numbered options."""
    print(f"\n  {CY}{prompt}{RS}")
    for i, opt in enumerate(options, 1):
        marker = f"{G}>{RS}" if i == default else " "
        print(f"  {marker} {W}{i}{RS}) {opt}")
    print(f"  {DM}  (type 'back' to go to previous step){RS}")
    try:
        answer = _prompt_input(f"  {CY}>{RS} Choice [{G}{default}{RS}]: ").strip()
        if answer.lower() == "back":
            raise GoBack()
        if not answer:
            return default
        return int(answer)
    except ValueError:
        return default
    except (EOFError, KeyboardInterrupt):
        return default


def _ask_yn(prompt, default="y"):
    """Ask yes/no question."""
    hint = f"[{G}Y{RS}/n]" if default.lower() == "y" else f"[y/{G}N{RS}]"
    while True:
        try:
            answer = _prompt_input(f"  {CY}>{RS} {prompt} {hint}: ").strip().lower()
            if answer == "back":
                raise GoBack()
            if not answer:
                return default.lower() == "y"
            if answer in ("y", "yes"):
                return True
            if answer in ("n", "no"):
                return False
            print(f"  {Y}Please answer y or n. Type 'back' to return to the previous step.{RS}")
        except (EOFError, KeyboardInterrupt):
            return default.lower() == "y"


def _ask_int(prompt, default=10):
    """Ask for an integer with default."""
    while True:
        try:
            answer = _prompt_input(f"  {CY}>{RS} {prompt} [{G}{default}{RS}]: ").strip()
            lowered = answer.lower()
            if lowered == "back":
                raise GoBack()
            if not answer:
                return default
            if lowered in ("all", "a", "alll", "sll", "none", "no-limit", "unlimited"):
                return 0
            value = int(answer)
            if value < 0:
                print(f"  {Y}Please enter 0 or a positive number. Type 'all' for no limit.{RS}")
                continue
            return value
        except GoBack:
            raise
        except ValueError:
            print(f"  {Y}Please enter a number, 0/all for no limit, or 'back'.{RS}")
        except (EOFError, KeyboardInterrupt):
            return default


def _read_lines(filepath):
    """Read non-empty lines from a file."""
    p = Path(filepath)
    if not p.exists():
        return []
    return [l.strip() for l in p.read_text().splitlines() if l.strip()]


def _write_lines(filepath, lines):
    """Write lines to a file."""
    Path(filepath).write_text("\n".join(lines) + "\n" if lines else "")


JS_URL_GREP_PATTERN = r"\.(m?js)([?#].*)?$"
JS_CONTENT_TYPE_MARKERS = ("javascript", "ecmascript", "x-javascript")
HIDDEN_PARAM_MARKER = "bountyforge_hidden_param_probe"

JS_RESERVED_IDENTIFIERS = {
    "abstract", "arguments", "await", "boolean", "break", "byte", "case", "catch",
    "char", "class", "const", "continue", "debugger", "default", "delete", "do",
    "double", "else", "enum", "eval", "export", "extends", "false", "final",
    "finally", "float", "for", "function", "goto", "if", "implements", "import",
    "in", "instanceof", "int", "interface", "let", "long", "native", "new",
    "null", "package", "private", "protected", "public", "return", "short",
    "static", "super", "switch", "synchronized", "this", "throw", "throws",
    "transient", "true", "try", "typeof", "var", "void", "volatile", "while",
    "with", "yield", "undefined", "window", "document", "console", "prototype",
    "constructor", "length", "push", "pop", "map", "filter", "reduce", "then",
    "catch", "json", "stringify", "parse", "log", "error", "warn", "href",
    "location", "localStorage", "sessionStorage", "setTimeout", "setInterval",
}

HIDDEN_PARAM_HIGH_SIGNAL = {
    "redirect", "redirect_uri", "redirecturl", "return", "returnto", "returnurl",
    "next", "url", "uri", "dest", "destination", "continue", "callback",
    "callbackurl", "webhook", "debug", "test", "preview", "admin", "role",
    "scope", "state", "code", "token", "access_token", "id_token", "jwt",
    "auth", "authorization", "session", "sid", "key", "apikey", "api_key",
    "sitekey", "site_key", "client_id", "clientid", "client_secret",
    "email", "user", "userid", "user_id", "account", "accountid", "org",
    "orgid", "tenant", "tenantid", "id", "uuid", "file", "filename", "path",
    "folder", "download", "upload", "image", "template", "view", "page",
    "q", "query", "search", "keyword", "filter", "sort", "order", "lang",
    "locale", "currency", "country", "region", "host", "domain", "origin",
    "referer", "referrer", "target", "continueurl", "relaystate",
}

HIDDEN_PARAM_CONTEXT_PATTERNS = [
    (re.compile(r"\b(?:var|let|const)\s+([A-Za-z_$][\w$]{1,63})\b"), 2, "declaration"),
    (re.compile(r"\b([A-Za-z_$][\w$]{1,63})\s*:"), 2, "object-key"),
    (re.compile(r"['\"]([A-Za-z_$][\w$]{1,63})['\"]\s*:"), 2, "quoted-key"),
    (re.compile(r"\b(?:get|set|append|delete|has)\(\s*['\"]([^'\"]{1,64})['\"]\s*\)"), 5, "urlsearchparams"),
    (re.compile(r"\bURLSearchParams\b[\s\S]{0,180}?['\"]([^'\"]{1,64})['\"]"), 5, "urlsearchparams"),
    (re.compile(r"\b(?:params|query|searchParams|body|data)\s*[.\[]\s*['\"]?([A-Za-z_$][\w$]{1,63})['\"]?"), 3, "request-param"),
    (re.compile(r"[?&]([A-Za-z_$][\w$]{1,63})="), 5, "url-literal"),
    (re.compile(r"\b([A-Za-z_$][\w$]{1,63})(?:Id|ID|Url|URL|Uri|URI|Token|Key|Secret|Redirect|Callback|Search|Query)\b"), 3, "compound-name"),
]

STATIC_URL_EXTENSIONS = {
    ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".avif",
    ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".mp3", ".pdf", ".zip",
    ".gz", ".br", ".map", ".json", ".xml", ".txt", ".csv",
}

NOISE_STATIC_EXTENSIONS = {
    ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".avif",
    ".bmp", ".tif", ".tiff", ".heic", ".heif", ".woff", ".woff2", ".ttf", ".eot",
    ".otf", ".mp4", ".m4v", ".webm", ".mov", ".avi", ".wmv", ".mp3", ".m4a",
    ".wav", ".ogg", ".flac", ".wasm", ".bin", ".xex", ".xzp", ".xap",
    ".appx", ".appxbundle", ".msix", ".msixbundle", ".lex", ".media",
}


def _ascii_safe(text):
    """Keep terminal output readable on consoles with mixed encodings."""
    return str(text).replace("—", "-").replace("–", "-").replace("→", "->").replace("←", "<-")


def _count_lines(filepath):
    """Count lines in a file."""
    p = Path(filepath)
    if not p.exists():
        return 0
    return len([l for l in p.read_text().splitlines() if l.strip()])


def _url_path_suffix(url):
    try:
        parsed = urllib.parse.urlparse(str(url).strip())
    except Exception:
        return ""
    return Path(parsed.path or "").suffix.lower()


def _is_noise_static_asset_url(url):
    return _url_path_suffix(url) in NOISE_STATIC_EXTENSIONS


def _filter_noise_static_asset_urls(lines):
    return [line for line in lines if not _is_noise_static_asset_url(line)]


def _run_shell(cmd_str, timeout=600, label=""):
    """Run a shell command string via bash and return stdout."""
    try:
        result = subprocess.run(
            ["bash", "-c", cmd_str],
            capture_output=True, text=True, timeout=timeout
        )
        return result.stdout.strip()
    except subprocess.TimeoutExpired:
        log("WARN", f"[{label}] Timed out after {timeout}s")
        return ""
    except FileNotFoundError:
        log("WARN", f"[{label}] bash not found")
        return ""
    except Exception as e:
        log("WARN", f"[{label}] Error: {e}")
        return ""


def _run_cmd(cmd, timeout=600, label=""):
    """Run a command list and return stdout lines."""
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout
        )
        lines = [l.strip() for l in result.stdout.splitlines() if l.strip()]
        return lines
    except subprocess.TimeoutExpired:
        log("WARN", f"[{label}] Timed out after {timeout}s")
        return []
    except FileNotFoundError:
        log("WARN", f"[{label}] Command not found: {cmd[0]}")
        return []
    except Exception as e:
        log("WARN", f"[{label}] Error: {e}")
        return []


def _stop_process_group(proc):
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGINT)
        proc.wait(timeout=3)
    except (ProcessLookupError, subprocess.TimeoutExpired):
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(timeout=2)
        except (ProcessLookupError, subprocess.TimeoutExpired):
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


def _run_pipe(cmd_str, timeout=600, label="", show_live=False, checkpoint_file=None):
    """Run a shell command, optionally saving each unique output line immediately."""
    checkpoint_path = Path(checkpoint_file).expanduser() if checkpoint_file else None
    existing_lines = _read_lines(checkpoint_path) if checkpoint_path else []
    output_lines = list(existing_lines)
    seen = set(existing_lines)
    checkpoint_handle = None
    proc = None
    try:
        if show_live:
            if checkpoint_path:
                checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
                checkpoint_handle = checkpoint_path.open("a", encoding="utf-8", buffering=1)
                if existing_lines:
                    log("INFO", f"Resuming with {len(existing_lines)} URLs already saved -> {checkpoint_path}")
            proc = subprocess.Popen(
                ["bash", "-c", cmd_str],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                start_new_session=True,
            )
            try:
                for line in proc.stdout:
                    line = line.strip()
                    if not line or line in seen:
                        continue
                    seen.add(line)
                    output_lines.append(line)
                    if checkpoint_handle:
                        checkpoint_handle.write(line + "\n")
                        checkpoint_handle.flush()
                    sys.stdout.write(f"\r  {DM}Saved: {len(output_lines)} unique items...{RS}")
                    sys.stdout.flush()
                proc.wait(timeout=timeout)
            except KeyboardInterrupt:
                _stop_process_group(proc)
                if output_lines:
                    print()
                if checkpoint_path:
                    log("WARN", f"Interrupted: {len(output_lines)} URLs preserved -> {checkpoint_path}")
                raise
            except subprocess.TimeoutExpired:
                _stop_process_group(proc)
                if output_lines:
                    print()
                log("WARN", f"[{label}] Timed out after {timeout}s; partial results were preserved")
            if output_lines:
                print()
            return output_lines
        else:
            result = subprocess.run(
                ["bash", "-c", cmd_str],
                capture_output=True, text=True, timeout=timeout
            )
            return [l.strip() for l in result.stdout.splitlines() if l.strip()]
    except KeyboardInterrupt:
        raise
    except Exception as e:
        log("WARN", f"[{label}] Error: {e}")
        return []
    finally:
        if proc is not None and getattr(proc, "stdout", None) is not None:
            close_stdout = getattr(proc.stdout, "close", None)
            if close_stdout:
                close_stdout()
        if checkpoint_handle:
            checkpoint_handle.close()


def _extract_content_type_js_urls(httpx_lines):
    """Extract URLs from httpx -ct output when Content-Type is JavaScript."""
    urls = []
    seen = set()
    for line in httpx_lines:
        lower = line.lower()
        if not any(marker in lower for marker in JS_CONTENT_TYPE_MARKERS):
            continue
        url = _extract_url_token(line)
        if not url or url in seen:
            continue
        seen.add(url)
        urls.append(url)
    return urls


def _content_type_source_file(output_dir):
    """Pick the best URL list for optional content-type JS discovery."""
    for name in ("all_urls_clean.txt", "all_urls.txt", "all_urls_raw.txt"):
        path = os.path.join(output_dir, name)
        if Path(path).exists() and _count_lines(path) > 0:
            return path
    return ""


def _merge_unique_lines(*groups):
    """Merge multiple line groups preserving first-seen order."""
    merged = []
    seen = set()
    for group in groups:
        for item in group:
            if not item or item in seen:
                continue
            seen.add(item)
            merged.append(item)
    return merged


def _discover_js_by_content_type(output_dir, source_file, limit=None, threads=50):
    """Use httpx Content-Type output to find JavaScript URLs without .js suffixes."""
    candidates = _read_lines(source_file)
    if limit and len(candidates) > limit:
        candidates = candidates[:limit]
    if not candidates:
        return []

    candidate_file = os.path.join(output_dir, "js_content_type_candidates.txt")
    _write_lines(candidate_file, candidates)

    threads = max(1, min(int(threads or 50), 100))
    log("TOOL", f"Running: {Y}cat {Path(candidate_file).name} | httpx -silent -mc 200 -ct{RS}")
    cmd = f"cat {shlex.quote(candidate_file)} | httpx -silent -mc 200 -ct -threads {threads}"
    raw_lines = _run_pipe(cmd, timeout=600, label="httpx-js-content-type", show_live=True)
    js_urls = _extract_content_type_js_urls(raw_lines)
    out_file = os.path.join(output_dir, "js_content_type_urls.txt")
    _write_lines(out_file, js_urls)
    log("OK", f"Content-Type JS URLs: {G}{BR}{len(js_urls)}{RS} -> {CY}{out_file}{RS}")
    return js_urls


def _normalize_hidden_param_name(name):
    name = str(name or "").strip().strip("'\"`")
    if not name:
        return ""
    if re.match(r"^[A-Z0-9_]{3,}$", name):
        return name.lower()
    return name


def _hidden_param_terms(name):
    normalized = _normalize_hidden_param_name(name)
    snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", normalized).lower()
    parts = [p for p in re.split(r"[^a-z0-9]+", snake) if p]
    return normalized, snake, parts


def _is_hidden_param_candidate(name):
    normalized, snake, parts = _hidden_param_terms(name)
    if not re.match(r"^[A-Za-z_$][\w$]{1,63}$", normalized):
        return False
    if "$" in normalized:
        return False
    if normalized.lower() in JS_RESERVED_IDENTIFIERS:
        return False
    if len(normalized) < 2 and normalized.lower() not in {"q"}:
        return False
    if len(normalized) <= 2 and normalized.lower() not in {"q", "id"}:
        return False
    if len(set(normalized.lower())) <= 2 and normalized.lower() not in {"id"}:
        return False
    if normalized.startswith("_") or normalized.endswith("_"):
        return False
    if snake in JS_RESERVED_IDENTIFIERS:
        return False
    if parts and all(len(part) <= 2 for part in parts) and snake not in {"id", "q"}:
        return False
    return True


def _hidden_param_signal_score(name):
    normalized, snake, parts = _hidden_param_terms(name)
    score = 0
    if snake in HIDDEN_PARAM_HIGH_SIGNAL:
        score += 12
    for term in parts:
        if term in HIDDEN_PARAM_HIGH_SIGNAL:
            score += 5
    if any(term in snake for term in ("redirect", "callback", "return", "token", "secret", "debug", "admin", "auth", "url", "uri", "key")):
        score += 5
    if any(term in snake for term in ("id", "user", "account", "tenant", "file", "path", "search", "query")):
        score += 3
    if re.search(r"(Url|URL|Uri|URI|Id|ID|Token|Key|Secret)$", normalized):
        score += 3
    if len(normalized) > 32:
        score -= 2
    return score


def _extract_hidden_params_from_js(js_contents, max_sources_per_param=5):
    """Mine candidate hidden parameters from JavaScript variable and property names."""
    candidates = {}
    for url, content in js_contents.items():
        text = str(content or "")
        for regex, weight, source_type in HIDDEN_PARAM_CONTEXT_PATTERNS:
            for match in regex.finditer(text):
                name = _normalize_hidden_param_name(match.group(1))
                if not _is_hidden_param_candidate(name):
                    continue
                info = candidates.setdefault(name, {
                    "param": name,
                    "score": _hidden_param_signal_score(name),
                    "count": 0,
                    "contexts": collections.Counter(),
                    "sources": [],
                })
                info["score"] += weight
                info["count"] += 1
                info["contexts"][source_type] += 1
                if len(info["sources"]) < max_sources_per_param and url not in info["sources"]:
                    info["sources"].append(url)

    ranked = []
    for info in candidates.values():
        info["score"] += min(info["count"], 10)
        info["contexts"] = dict(info["contexts"])
        ranked.append(info)
    ranked.sort(key=lambda item: (-item["score"], -item["count"], item["param"].lower()))
    return ranked


def _is_testable_base_url(url):
    try:
        parsed = urllib.parse.urlparse(url)
    except Exception:
        return False
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False
    suffix = Path(parsed.path).suffix.lower()
    if suffix in STATIC_URL_EXTENSIONS:
        return False
    return True


def _hidden_param_base_urls(output_dir, limit=30):
    """Pick page-like URLs to receive benign hidden-parameter probes."""
    source_files = [
        "live_urls.txt",
        "all_urls_clean.txt",
        "all_urls.txt",
        "param_urls_clean.txt",
        "param_urls.txt",
    ]
    bases = []
    seen = set()
    for fname in source_files:
        for url in _read_lines(os.path.join(output_dir, fname)):
            if not _is_testable_base_url(url):
                continue
            parsed = urllib.parse.urlparse(url)
            key = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, parsed.path or "/", "", "", ""))
            if key in seen:
                continue
            seen.add(key)
            bases.append(key)
            if len(bases) >= limit:
                return bases
    return bases


def _add_hidden_param_to_url(url, param, marker=HIDDEN_PARAM_MARKER):
    parsed = urllib.parse.urlparse(url)
    query = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    query.append((param, marker))
    new_query = urllib.parse.urlencode(query)
    return urllib.parse.urlunparse(parsed._replace(query=new_query))


def _generate_hidden_param_urls(params, base_urls, max_params=80, max_urls=1000):
    generated = []
    for param_info in params[:max_params]:
        param = param_info["param"] if isinstance(param_info, dict) else str(param_info)
        for base_url in base_urls:
            generated.append(_add_hidden_param_to_url(base_url, param))
            if len(generated) >= max_urls:
                return generated
    return generated


def _generate_hidden_param_post_templates(
    params,
    base_urls,
    max_params=80,
    max_templates=1000,
    marker=HIDDEN_PARAM_MARKER,
    include_query_method=False,
):
    """Create safe body-based probe templates for hidden parameters mined from JavaScript."""
    templates = []
    methods = ["POST"]
    if include_query_method:
        methods.append("QUERY")
    for param_info in params[:max_params]:
        param = param_info["param"] if isinstance(param_info, dict) else str(param_info)
        for base_url in base_urls:
            form_body = urllib.parse.urlencode({param: marker})
            json_body = json.dumps({param: marker}, separators=(",", ":"))
            for method in methods:
                for content_type, body in (
                    ("application/x-www-form-urlencoded", form_body),
                    ("application/json", json_body),
                ):
                    templates.append({
                        "method": method,
                        "url": base_url,
                        "param": param,
                        "marker": marker,
                        "content_type": content_type,
                        "body": body,
                        "purpose": "hidden-parameter acceptance/reflection probe",
                        "triage": "Compare status, length, redirect, Set-Cookie, and marker reflection before trying any payload.",
                    })
                    if len(templates) >= max_templates:
                        return templates
    return templates


def _curl_for_hidden_param_template(template):
    return " ".join([
        "curl",
        "-i",
        "-sS",
        "-X", shlex.quote(template.get("method", "POST")),
        shlex.quote(template["url"]),
        "-H", shlex.quote(f"Content-Type: {template['content_type']}"),
        "--data", shlex.quote(template["body"]),
    ])


def _write_hidden_param_files(js_output, target, params, generated_urls, post_templates=None):
    safe_target = _safe_target_name(target)
    param_path = Path(js_output) / f"hidden_params_{safe_target}.txt"
    url_path = Path(js_output) / f"hidden_param_urls_{safe_target}.txt"
    template_path = Path(js_output) / f"hidden_param_post_templates_{safe_target}.jsonl"
    form_curl_path = Path(js_output) / f"hidden_param_post_form_curl_{safe_target}.txt"
    json_curl_path = Path(js_output) / f"hidden_param_post_json_curl_{safe_target}.txt"
    query_curl_path = Path(js_output) / f"hidden_param_query_method_curl_{safe_target}.txt"
    notes_path = Path(js_output) / f"hidden_param_testing_notes_{safe_target}.md"

    param_lines = []
    for item in params:
        contexts = ",".join(f"{k}:{v}" for k, v in sorted(item.get("contexts", {}).items()))
        sources = " | ".join(item.get("sources", [])[:3])
        param_lines.append(
            f"{item['param']}\tscore={item['score']}\tcount={item['count']}\tcontexts={contexts}\tsources={sources}"
        )
    _atomic_write_text(param_path, "\n".join(param_lines))
    _atomic_write_text(url_path, "\n".join(generated_urls))

    post_templates = post_templates or []
    _atomic_write_text(
        template_path,
        "\n".join(json.dumps(item, sort_keys=True) for item in post_templates),
    )
    _atomic_write_text(
        form_curl_path,
        "\n".join(_curl_for_hidden_param_template(item) for item in post_templates if item["method"] == "POST" and item["content_type"] == "application/x-www-form-urlencoded"),
    )
    _atomic_write_text(
        json_curl_path,
        "\n".join(_curl_for_hidden_param_template(item) for item in post_templates if item["method"] == "POST" and item["content_type"] == "application/json"),
    )
    _atomic_write_text(
        query_curl_path,
        "\n".join(_curl_for_hidden_param_template(item) for item in post_templates if item["method"] == "QUERY"),
    )
    notes = [
        "# Hidden Parameter Testing Notes",
        "",
        f"Marker: `{HIDDEN_PARAM_MARKER}`",
        "",
        "This is the Hakluke/Intigriti hidden-parameter workflow implemented safely:",
        "",
        "1. BountyForge mines JavaScript variable, object, URLSearchParams, query, body, and JSON keys.",
        "2. It ranks high-signal names such as redirectUrl, siteKey, token, debug, userId, returnTo, and callback.",
        "3. It creates GET URLs plus POST form/JSON templates with a harmless marker.",
        "4. Optionally, it creates experimental HTTP QUERY method templates to test method handling across WAFs, proxies, caches, and API gateways.",
        "5. First validate acceptance/reflection/behavior changes. Only after confirmation should you manually test a vuln-specific payload.",
        "",
        "Good signs:",
        "",
        "- The marker appears in the response body or DOM.",
        "- Response status, length, redirect target, cookie, or JSON shape changes only when the mined parameter is present.",
        "- A parameter controls a URL, callback, template, file, account, role, token, feature flag, or debug behavior.",
        "",
        "False-positive checks:",
        "",
        "- Static assets and CDN files may ignore every parameter.",
        "- Reflections inside analytics or logs are usually not exploitable by themselves.",
        "- Use two-account comparison for IDOR/BOLA parameters before reporting.",
    ]
    _atomic_write_text(notes_path, "\n".join(notes))
    return {
        "params": str(param_path),
        "get_urls": str(url_path),
        "post_templates": str(template_path),
        "post_form_curl": str(form_curl_path),
        "post_json_curl": str(json_curl_path),
        "query_curl": str(query_curl_path),
        "notes": str(notes_path),
    }


def _deobfuscated_filename(url, index):
    parsed = urllib.parse.urlparse(url)
    name = Path(parsed.path or "").name or f"script_{index}.js"
    name = re.sub(r"[^A-Za-z0-9_.-]+", "_", name)[:80] or f"script_{index}.js"
    digest = hashlib.sha1(url.encode("utf-8", errors="ignore")).hexdigest()[:10]
    if not name.lower().endswith((".js", ".mjs", ".cjs")):
        name = f"{name}.js"
    return f"{index:05d}_{digest}_{name}"


def _looks_low_value_for_deobf(url, content):
    """Skip expensive beautify/deobf for bundles that rarely improve security signal."""
    lower_url = str(url or "").lower()
    if re.search(r"(?:^|/)(?:core-)?strings-[a-z]{2}(?:-[a-z]{2})?-resjson\.", lower_url):
        return True
    if re.search(r"/(?:locale|locales|i18n|l10n)/|(?:^|[-_.])(?:locale|i18n|l10n)(?:[-_.]|$)", lower_url):
        return True
    if len(content or "") > 3_000_000:
        return True
    return False


def _run_static_deobfuscation(js_contents, js_output, target, aggressive=False, max_save=500, max_items=None):
    """Apply safe static deobfuscation and return scan contents keyed by original URLs."""
    deobf_dir = Path(js_output) / "deobfuscated"
    deobf_dir.mkdir(parents=True, exist_ok=True)
    safe_target = _safe_target_name(target)
    summary_path = Path(js_output) / f"deobfuscation_summary_{safe_target}.txt"

    transformed_contents = dict(js_contents)
    summary_lines = []
    saved = 0
    changed = 0
    processed = 0
    skipped_low_value = 0
    skipped_limit = 0

    total_items = len(js_contents)
    progress_every = max(1, total_items // 20) if total_items else 1
    log("THREAD", f"Beautifying/deobfuscating up to {Y}{BR}{max_items or total_items}{RS} JS files")

    for index, (url, content) in enumerate(js_contents.items(), 1):
        if index % progress_every == 0 or index == total_items:
            progress_bar(index, total_items, color=M)
        if _looks_low_value_for_deobf(url, content):
            skipped_low_value += 1
            continue
        if max_items is not None and processed >= max_items:
            skipped_limit += 1
            continue
        processed += 1
        try:
            new_content, transforms = deobfuscate_content(content, url=url, aggressive=aggressive, quiet=True)
        except Exception as exc:
            summary_lines.append(f"[ERROR] {url}\n  {exc}")
            continue
        if not transforms or new_content == content:
            continue
        changed += 1
        transformed_contents[url] = new_content
        saved_path = ""
        if saved < max_save:
            out_path = deobf_dir / _deobfuscated_filename(url, index)
            out_path.write_text(new_content, encoding="utf-8", errors="ignore")
            saved += 1
            saved_path = str(out_path)
        summary_lines.append(
            f"[DEOBF] {url}\n"
            f"  transforms: {', '.join(transforms)}\n"
            f"  bytes: {len(content)} -> {len(new_content)}\n"
            f"  saved: {saved_path or 'not saved; max_save reached'}"
        )

    if skipped_low_value:
        summary_lines.append(f"[SKIP] Low-value/large JS skipped for memory safety: {skipped_low_value}")
    if skipped_limit:
        summary_lines.append(f"[SKIP] Max deobfuscation item limit reached; analyzed raw instead: {skipped_limit}")

    if total_items:
        print()
    _atomic_write_text(summary_path, "\n\n".join(summary_lines))
    log("OK", f"Deobfuscated JS: {G}{BR}{changed}{RS} changed, {G}{saved}{RS} saved -> {CY}{summary_path}{RS}")
    if skipped_low_value or skipped_limit:
        log("INFO", f"Memory-safe deobf skipped {DM}{skipped_low_value + skipped_limit}{RS} JS files; they remain in raw analysis")
    return transformed_contents, str(summary_path), changed, saved


def _check_hidden_param_reflections(urls, output_path, limit=200, marker=HIDDEN_PARAM_MARKER):
    """Fetch benign hidden-param probes and save URLs that reflect the marker."""
    reflections = []
    headers = {"User-Agent": "Mozilla/5.0 BountyForge/2.3"}
    for url in urls[:limit]:
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=8) as response:
                body = response.read(200000).decode("utf-8", errors="ignore")
                status = getattr(response, "status", "?")
        except Exception:
            continue
        if marker not in body:
            continue
        idx = body.find(marker)
        snippet = body[max(0, idx - 80):idx + len(marker) + 80].replace("\n", " ").replace("\r", " ")
        reflections.append(f"[{status}] {url}\n  reflected: {snippet}")
    _atomic_write_text(output_path, "\n\n".join(reflections))
    return reflections


def _find_tool(tool):
    """Find a tool in PATH plus common bug bounty install folders."""
    path = shutil.which(tool)
    if path:
        return path
    home = Path.home()
    for candidate in (
        home / "bugbounty-tools" / "bin" / tool,
        home / "go" / "bin" / tool,
        home / ".local" / "bin" / tool,
    ):
        if candidate.exists() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def _which(tool):
    """Check if a tool exists."""
    return _find_tool(tool) is not None


def _safe_slug(value, default="item"):
    """Create a filesystem-safe short name."""
    slug = re.sub(r"[^\w.-]+", "_", str(value or default)).strip("._")
    return slug[:80] or default


def _collect_source_map_urls(results):
    """Collect external source-map URLs from analyzer results."""
    seen = set()
    maps = []
    for result in results:
        owner = result.get("url", "")
        for source_map in result.get("source_maps", []):
            sm_url = source_map.get("url", "")
            if not sm_url or sm_url.startswith("data:"):
                continue
            if sm_url in seen:
                continue
            seen.add(sm_url)
            maps.append({
                "url": sm_url,
                "owner": owner,
                "type": source_map.get("type", "external"),
            })
    return maps


def _source_file_candidates(root):
    """Return recovered source files that are useful for JS analysis."""
    source_exts = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue"}
    files = []
    root = Path(root)
    if not root.exists():
        return files
    for path in root.rglob("*"):
        if path.is_file() and path.suffix.lower() in source_exts:
            files.append(path)
    return sorted(files)


def _load_recovered_sources(root, max_bytes=2_000_000):
    """Load recovered source-map files as analyzer input without executing them."""
    contents = {}
    for path in _source_file_candidates(root):
        try:
            if path.stat().st_size > max_bytes:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        rel = path.relative_to(root).as_posix()
        contents[f"sourcemap://{rel}"] = text
    return contents


def _download_clean_sourcemap(sm_url, dest):
    """Download a sourcemap and strip common BOM/encoding bytes before parsing."""
    headers = {
        "User-Agent": "Mozilla/5.0 BountyForge/2.3",
        "Accept": "application/json,text/plain,*/*",
    }
    try:
        request = urllib.request.Request(sm_url, headers=headers)
        with urllib.request.urlopen(request, timeout=30) as response:
            data = response.read()
    except urllib.error.URLError as exc:
        return False, f"download failed: {exc}"
    except Exception as exc:
        return False, f"download failed: {exc}"

    # sourcemapper's Go JSON parser may reject UTF-8 BOM-prefixed maps.
    data = data.lstrip()
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    if data.startswith("ï»¿".encode("utf-8")):
        data = data[len("ï»¿".encode("utf-8")):]
    if not data.startswith(b"{"):
        sample = data[:40].decode("utf-8", errors="replace").replace("\n", " ")
        return False, f"downloaded content is not JSON: {sample}"

    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    return True, str(dest)


def _run_sourcemapper(sourcemapper_bin, sm_url, out_dir, timeout):
    """Run sourcemapper, retrying locally for BOM-prefixed source maps."""
    proc = subprocess.run(
        [sourcemapper_bin, "-url", sm_url, "-output", str(out_dir)],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    files = _source_file_candidates(out_dir)
    if proc.returncode == 0 and files:
        return proc, files, None

    combined = f"{proc.stderr}\n{proc.stdout}"
    if "invalid character" not in combined and "looking for beginning of value" not in combined:
        return proc, files, None

    local_map = Path(out_dir) / "_cleaned_source.map"
    ok, detail = _download_clean_sourcemap(sm_url, local_map)
    if not ok:
        return proc, files, detail

    retry = subprocess.run(
        [sourcemapper_bin, "-url", str(local_map), "-output", str(out_dir)],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return retry, _source_file_candidates(out_dir), f"retried with cleaned local map: {local_map}"


def _grep_recovered_source_hints(root, limit=80):
    """Summarize high-signal strings in recovered source."""
    pattern = re.compile(
        r"\b(api|graphql|token|secret|password|auth|session|admin|debug|internal|redirect|callback|upload)\b",
        re.IGNORECASE,
    )
    hits = []
    for path in _source_file_candidates(root):
        try:
            rel = path.relative_to(root).as_posix()
            for line_no, line in enumerate(path.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
                if pattern.search(line):
                    clean = re.sub(r"\s+", " ", line.strip())[:180]
                    hits.append((rel, line_no, clean))
                    if len(hits) >= limit:
                        return hits
        except Exception:
            continue
    return hits


def _extract_and_analyze_sourcemaps(results, js_output, target, analyzer, threads=20,
                                    limit=20, timeout=120):
    """Run sourcemapper for discovered maps and analyze recovered source files."""
    maps = _collect_source_map_urls(results)
    if not maps:
        return [], None
    sourcemapper_bin = _find_tool("sourcemapper")
    if not sourcemapper_bin:
        log("WARN", "Source maps found, but sourcemapper is not installed. Run: go install github.com/denandz/sourcemapper@latest")
        return [], None

    if limit and len(maps) > limit:
        log("WARN", f"Limiting source-map extraction to {limit} of {len(maps)} maps")
        maps = maps[:limit]

    section("SOURCE MAP EXTRACTION")
    root = Path(js_output) / "sourcemaps" / _safe_slug(target, "target")
    root.mkdir(parents=True, exist_ok=True)
    summary_lines = [
        "BountyForge Source Map Extraction",
        f"Time: {datetime.now().isoformat(timespec='seconds')}",
        f"Target: {target}",
        f"Output: {root}",
        "",
    ]

    for idx, item in enumerate(maps, 1):
        sm_url = item["url"]
        map_name = Path(urllib.parse.urlparse(sm_url).path).name or "sourcemap"
        out_dir = root / f"{idx:02d}_{_safe_slug(map_name)}"
        out_dir.mkdir(parents=True, exist_ok=True)
        log("TOOL", f"sourcemapper {idx}/{len(maps)} -> {CY}{sm_url[:110]}{RS}")
        try:
            proc, files, retry_note = _run_sourcemapper(sourcemapper_bin, sm_url, out_dir, timeout)
        except subprocess.TimeoutExpired:
            log("WARN", f"sourcemapper timed out after {timeout}s: {sm_url[:100]}")
            summary_lines.extend([f"[TIMEOUT] {sm_url}", f"  owner: {item.get('owner', '')}", ""])
            continue
        except FileNotFoundError:
            log("WARN", "sourcemapper command not found")
            break
        except Exception as exc:
            log("WARN", f"sourcemapper failed: {exc}")
            summary_lines.extend([f"[ERROR] {sm_url}", f"  error: {exc}", ""])
            continue

        status = "OK" if proc.returncode == 0 and files else "WARN"
        if status == "OK":
            log("OK", f"{len(files)} source files recovered -> {G}{out_dir}{RS}")
            if retry_note:
                log("INFO", retry_note)
        else:
            stderr = (proc.stderr or proc.stdout or "").strip().splitlines()
            detail = retry_note or (stderr[-1] if stderr else "No source files recovered")
            log("WARN", f"{detail[:140]} -> {out_dir}")
        summary_lines.extend([
            f"[{status}] {sm_url}",
            f"  owner: {item.get('owner', '')}",
            f"  output: {out_dir}",
            f"  files: {len(files)}",
            f"  note: {retry_note or ''}",
            "",
        ])

    recovered_contents = _load_recovered_sources(root)
    recovered_results = []
    if recovered_contents:
        log("THREAD", f"Analyzing {Y}{BR}{len(recovered_contents)}{RS} recovered source files")
        recovered_results = analyzer.analyze_all(recovered_contents, threads=max(1, threads))
        for result in recovered_results:
            result["recovered_source_map"] = True
        log("OK", f"Recovered source analysis complete: {G}{len(recovered_results)}{RS} files")

    hints = _grep_recovered_source_hints(root)
    if hints:
        summary_lines.extend(["High-signal recovered-source hints:", ""])
        for rel, line_no, text in hints:
            summary_lines.append(f"- {rel}:{line_no} {text}")
        summary_lines.append("")

    summary_path = root / "sourcemap_extract_summary.txt"
    summary_path.write_text("\n".join(summary_lines), encoding="utf-8")
    log("OK", f"Source map summary -> {G}{summary_path}{RS}")
    return recovered_results, str(summary_path)


# ------------------------------------------------------------
# HACKTRICKS INTELLIGENCE HELPERS
# ------------------------------------------------------------

def _kb_json_path(path=None):
    return Path(path or DEFAULT_KB_PATH).expanduser()


def _kb_cache_dir():
    root = Path("~/.cache/bountyforge").expanduser()
    root.mkdir(parents=True, exist_ok=True)
    return root


def _kb_age_days(kb_file=None):
    path = _kb_json_path(kb_file)
    if not path.exists():
        return None
    return (time.time() - path.stat().st_mtime) / 86400


def _kb_source_is_newer(kb_file=None, hacktricks_path="~/hacktricks/src"):
    kb_path = _kb_json_path(kb_file)
    root = resolve_hacktricks_src(hacktricks_path)
    if not kb_path.exists() or not root.is_dir():
        return False
    cutoff = kb_path.stat().st_mtime
    suffixes = {".md", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp"}
    try:
        return any(
            path.stat().st_mtime > cutoff
            for path in root.rglob("*")
            if path.is_file() and path.suffix.lower() in suffixes
        )
    except OSError:
        return False


def _kb_fingerprint(kb):
    digest = hashlib.sha256()
    digest.update(str(kb.get("schema", "")).encode())
    digest.update(str(kb.get("source", "")).encode())
    for page in kb.get("pages", []):
        digest.update(str(page.get("path", "")).encode())
        digest.update(str(page.get("sha256", "")).encode())
    for image in kb.get("images", []):
        digest.update(str(image.get("path", "")).encode())
        digest.update(str(image.get("sha256", "")).encode())
        digest.update(str(image.get("size", 0)).encode())
    return digest.hexdigest()[:24]


def _kb_build_progress(stage, current, total):
    if current == 1 or current == total or current % 100 == 0:
        label = "Markdown pages" if stage == "pages" else "Images/OCR"
        log("INFO", f"{label}: {current}/{total}")


def _ensure_hacktricks_kb(kb_file=None, hacktricks_path="~/hacktricks/src", auto_rebuild=False):
    """Load the KB, optionally rebuilding if missing/stale."""
    kb_path = _kb_json_path(kb_file)
    existing_kb = None
    load_error = None
    if not kb_path.exists():
        print(f"  {Y}HackTricks KB not built yet.{RS}")
        print(f"  {CY}Run:{RS} {W}python3 bountyforge --kb-build --hacktricks-path ~/hacktricks/src{RS}")
        if auto_rebuild:
            print(f"  {CY}Auto-building now because HackTricks intelligence was requested...{RS}")
        else:
            return None
    else:
        try:
            existing_kb = load_kb(kb_path)
        except Exception as exc:
            load_error = exc

    age = _kb_age_days(kb_path)
    schema_outdated = bool(existing_kb and existing_kb.get("schema") != KB_SCHEMA)
    source_newer = _kb_source_is_newer(kb_path, hacktricks_path)
    should_rebuild = auto_rebuild and (
        age is None or age > 7 or schema_outdated or source_newer or load_error is not None
    )
    if should_rebuild:
        if load_error is not None:
            reason = "unreadable"
        elif schema_outdated:
            reason = f"schema {existing_kb.get('schema', 'unknown')} (expected {KB_SCHEMA})"
        elif source_newer:
            reason = "older than the local HackTricks source"
        else:
            reason = "missing" if age is None else f"{age:.1f} days old"
        section("HACKTRICKS KB AUTO-UPDATE")
        log("WARN", f"KB is {reason}. Rebuilding with OCR/image metadata if available.")
        try:
            kb = build_knowledge_base(
                hacktricks_path,
                previous_kb=existing_kb,
                progress=_kb_build_progress,
            )
            out = save_kb(kb, kb_path)
            log("OK", f"KB rebuilt -> {G}{out}{RS}")
            stats = kb.get("stats", {})
            log("INFO", f"Reused unchanged: {G}{stats.get('pages_reused', 0)} pages{RS} | {G}{stats.get('images_reused', 0)} images/OCR assets{RS}")
        except Exception as exc:
            log("WARN", f"Auto-rebuild failed: {exc}")
            if not kb_path.exists():
                print(f"  {Y}Run manually:{RS} python3 bountyforge --kb-build --hacktricks-path ~/hacktricks/src")
                return None
        else:
            return kb

    if existing_kb is not None:
        if schema_outdated:
            log("WARN", f"KB schema is {existing_kb.get('schema', 'unknown')}; run with --use-hacktricks or --kb-build to upgrade to {KB_SCHEMA}.")
        if source_newer:
            log("WARN", "Local HackTricks source is newer than the KB; run with --use-hacktricks or --kb-build.")
        return existing_kb
    try:
        return load_kb(kb_path)
    except Exception as exc:
        log("ERROR", f"Could not load HackTricks KB: {exc}")
        print(f"  {Y}Run:{RS} {W}python3 bountyforge --kb-build --hacktricks-path ~/hacktricks/src{RS}")
        return None


def _load_query_cache(query, kb):
    cache_path = _kb_cache_dir() / "hacktricks_query_cache.json"
    try:
        cache = json.loads(cache_path.read_text(encoding="utf-8"))
        entry = cache.get(query.strip().lower())
        if not entry:
            return None
        if entry.get("search_version") != KB_SEARCH_VERSION:
            return None
        if entry.get("kb_fingerprint") != _kb_fingerprint(kb):
            return None
        pages = {page.get("path"): page for page in kb.get("pages", [])}
        paths = entry.get("results", [])
        if any(path not in pages for path in paths):
            return None
        return [pages[path] for path in paths]
    except (OSError, ValueError, TypeError, AttributeError):
        return None


def _save_query_cache(query, matches, kb):
    cache_path = _kb_cache_dir() / "hacktricks_query_cache.json"
    try:
        cache = json.loads(cache_path.read_text(encoding="utf-8")) if cache_path.exists() else {}
    except Exception:
        cache = {}
    cache[query.strip().lower()] = {
        "query": query,
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "search_version": KB_SEARCH_VERSION,
        "kb_fingerprint": _kb_fingerprint(kb),
        "results": [m.get("path") for m in matches[:30]],
    }
    if len(cache) > 200:
        newest = sorted(cache.items(), key=lambda item: item[1].get("timestamp", ""), reverse=True)[:200]
        cache = dict(newest)
    cache_path.write_text(json.dumps(cache, indent=2), encoding="utf-8")


def _save_search_results(query, matches, kb, output_dir="."):
    out = Path(output_dir).expanduser() / "hacktricks_search_results.txt"
    lines = [
        f"BountyForge HackTricks Search Results",
        f"Time: {datetime.now().isoformat(timespec='seconds')}",
        f"Query: {query}",
        f"KB source: {kb.get('source')}",
        "",
    ]
    grouped = collections.defaultdict(list)
    for page in matches:
        grouped[page.get("category", "_unknown")].append(page)
    for category, pages in sorted(grouped.items()):
        lines.append(f"[{category}]")
        for page in pages:
            lines.append(f"- {_clean_cue_text(page.get('title'), 180)}")
            lines.append(f"  {kb.get('source')}/{page.get('path')}")
            topics = ", ".join(sorted(_page_primary_topic_terms(page))[:8])
            if topics:
                lines.append(f"  topics: {topics}")
            if page.get("chains"):
                lines.append(f"  chain: {_clean_cue_text(page['chains'][0].get('text'), 180)}")
        lines.append("")
    out.write_text("\n".join(lines), encoding="utf-8")
    return out


def _short_kb_path(path):
    path = str(path or "")
    for prefix in (
        "pentesting-web/",
        "network-services-pentesting/",
        "generic-methodologies-and-resources/",
        "mobile-pentesting/",
        "windows-hardening/",
        "linux-hardening/",
        "macos-hardening/",
    ):
        if path.startswith(prefix):
            return path
    return path


def _result_badge(page, query=""):
    query_lower = (query or "").lower()
    if "fuzz" in query_lower:
        return f"{M}FUZZ{RS}"
    if "nosql" in query_lower:
        return f"{Y}NoSQL{RS}"
    if "file upload" in query_lower or "upload" in query_lower:
        return f"{B}UPLOAD{RS}"
    if "cors" in query_lower:
        return f"{CY}CORS{RS}"
    if "csrf" in query_lower:
        return f"{Y}CSRF{RS}"
    if "idor" in query_lower or "access control" in query_lower:
        return f"{R}IDOR{RS}"
    if "open redirect" in query_lower or "redirect" in query_lower:
        return f"{Y}REDIR{RS}"
    if "jwt" in query_lower or "oauth" in query_lower or "account takeover" in query_lower:
        return f"{CY}AUTH{RS}"
    if "prototype" in query_lower:
        return f"{M}PROTO{RS}"
    if "xxe" in query_lower:
        return f"{B}XXE{RS}"
    if "ssti" in query_lower or "template injection" in query_lower:
        return f"{M}SSTI{RS}"
    if "request smuggling" in query_lower or "desync" in query_lower:
        return f"{R}SMUG{RS}"
    if "graphql" in query_lower:
        return f"{CY}GQL{RS}"
    if "websocket" in query_lower or "web socket" in query_lower:
        return f"{CY}WS{RS}"
    if "lfi" in query_lower or "rfi" in query_lower or "path traversal" in query_lower:
        return f"{B}LFI{RS}"
    if "command injection" in query_lower:
        return f"{R}CMD{RS}"
    if "deserialization" in query_lower:
        return f"{M}DESER{RS}"
    if "methodology" in query_lower:
        return f"{CY}METHOD{RS}"
    if "dom" in query_lower or "xss" in query_lower or "javascript injection" in query_lower:
        return f"{R}XSS{RS}"
    if "ssrf" in query_lower:
        return f"{M}SSRF{RS}"
    if "sql" in query_lower or "sqli" in query_lower:
        return f"{Y}SQLi{RS}"
    if query_lower and not any(term in query_lower for term in (
        "xss", "dom", "ssrf", "sqli", "sql", "nosql", "idor", "auth",
        "oauth", "jwt", "token", "secret", "upload", "redirect", "cors",
        "csrf", "xxe", "ssti", "smuggling", "desync", "graphql", "websocket",
        "lfi", "rfi", "traversal", "command", "deserialization", "prototype",
        "takeover", "fuzz", "bypass", "methodology",
    )):
        return f"{DM}KB{RS}"
    tags = set(page.get("tags", []))
    path = page.get("path", "").lower()
    if "xss" in tags or "xss" in path or "dom" in path or "postmessage" in path:
        return f"{R}XSS{RS}"
    if "ssrf" in tags or "ssrf" in path:
        return f"{M}SSRF{RS}"
    if "sqli" in tags or "sql-injection" in path:
        return f"{Y}SQLi{RS}"
    if "auth" in tags or "account-takeover" in path:
        return f"{CY}AUTH{RS}"
    if "file-upload" in tags:
        return f"{B}UPLOAD{RS}"
    return f"{DM}KB{RS}"


def _search_tip(query):
    q = (query or "").lower()
    if "dom" in q or "xss" in q:
        return 'Tip: search narrower terms like "DOM XSS postMessage", "DOM XSS innerHTML", or "DOM XSS window.name".'
    if "nosql" in q:
        return 'Tip: search narrower terms like "MongoDB operator injection", "NoSQL login bypass", or "JSON NoSQL injection".'
    if "graphql" in q:
        return 'Tip: search narrower terms like "GraphQL introspection", "GraphQL IDOR", or "GraphQL batching".'
    if "file upload" in q or "upload" in q:
        return 'Tip: search narrower terms like "file upload bypass", "PHP upload RCE", or "upload polyglot".'
    if "cors" in q:
        return 'Tip: search narrower terms like "CORS credentials", "CORS origin reflection", or "CORS bypass".'
    if "idor" in q or "access control" in q:
        return 'Tip: search narrower terms like "IDOR UUID", "authorization bypass", or "object reference".'
    if "jwt" in q or "oauth" in q or "account takeover" in q:
        return 'Tip: search narrower terms like "JWT kid", "OAuth redirect_uri", "password reset", or "2FA bypass".'
    if "ssrf" in q:
        return 'Tip: search narrower terms like "Cloud SSRF", "SSRF URL bypass", or "SSRF metadata".'
    if "fuzz" in q:
        return 'Tip: search narrower terms like "web fuzzing", "API fuzzing", "coverage fuzzing", or "fuzzing harness".'
    if "sql" in q or "sqli" in q:
        return 'Tip: search narrower terms like "SQL Injection MySQL", "SQLMap", or "SQL login bypass".'
    if "request smuggling" in q or "desync" in q:
        return 'Tip: search narrower terms like "HTTP/2 request smuggling", "CL TE", or "H2C smuggling".'
    if "methodology" in q:
        return 'Tip: use "method web", "method recon", or search a specific class like "file upload methodology".'
    return 'Tip: use specific terms like "auth token", "file upload bypass", "prototype pollution", or "open redirect".'


def _page_best_cue(page, width=135):
    if page.get("chains"):
        return "chain", _clean_cue_text(page["chains"][0].get("text"), width)
    if page.get("methodology_steps"):
        return "step", _clean_cue_text(page["methodology_steps"][0].get("text"), width)
    if page.get("payload_snippets"):
        snippet = page["payload_snippets"][0].splitlines()[0]
        return "payload", _clean_cue_text(snippet, width)
    if page.get("prerequisites"):
        return "prereq", _clean_cue_text(page["prerequisites"][0].get("text"), width)
    return "", ""


def _print_grouped_kb_results(kb, query, matches, limit=12):
    if not matches:
        print(f"  {Y}No KB matches found for: {query}{RS}")
        print(f"  {DM}Try broader terms: xss, ssrf, idor, auth token, file upload, prototype pollution{RS}")
        return

    shown = matches[:limit]
    print(f"\n  {BR}{G}Top matches{RS} {DM}(showing {len(shown)} of {len(matches)}; full list saved to file){RS}")
    print(f"  {DM}{_search_tip(query)}{RS}")

    last_category = None
    for idx, page in enumerate(shown, start=1):
        category = page.get("category", "_unknown")
        if category != last_category:
            print(f"\n  {BR}{CY}{category.upper()}{RS}")
            last_category = category
        title = _clean_cue_text(page.get("title"), 95)
        path = _short_kb_path(page.get("path"))
        print(f"  {DM}{idx:02d}.{RS} {BR}{title}{RS}")
        print(f"      {DM}path:{RS} {path}")
        print(f"      {DM}open:{RS} less ~/{'hacktricks/src/' + path if not path.startswith('/') else path}")

    if len(matches) > limit:
        print(f"\n  {Y}More matches hidden in terminal view.{RS} {DM}Open hacktricks_search_results.txt for all {len(matches)} results.{RS}")


def _run_hacktricks_search(query, kb_file=None, hacktricks_path="~/hacktricks/src", output_dir=".", auto_rebuild=False):
    if not query:
        query = _ask("Search HackTricks KB", "")
    if not query:
        print(f"  {Y}Search query is required.{RS}")
        return []
    kb = _ensure_hacktricks_kb(kb_file, hacktricks_path, auto_rebuild=auto_rebuild)
    if not kb:
        return []
    section("HACKTRICKS KB SEARCH")
    print(f"  Query: {CY}{query}{RS}")
    matches = _load_query_cache(query, kb)
    if matches is None:
        matches = search_kb(kb, query, limit=30)
        _save_query_cache(query, matches, kb)
    else:
        print(f"  {DM}Cache: hit{RS}")
    _print_grouped_kb_results(kb, query, matches)
    out = _save_search_results(query, matches, kb, output_dir=output_dir)
    log("OK", f"Search results saved -> {G}{out}{RS}")
    return matches


def _timestamped_plan_path(report_path):
    p = Path(report_path).expanduser()
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    return p.parent / f"{p.stem}_hacktricks_plan_{ts}.md"


# Reports written before the rename from JSHunter still carry the old prefix.
REPORT_PREFIXES = ("bountyforge_", "jshunter_", "checkpoint_bountyforge_", "checkpoint_jshunter_")


def _find_latest_bountyforge_report(start="."):
    root = Path(start).expanduser()
    candidates = [
        p for p in root.rglob("*.json")
        if p.is_file() and (p.name.startswith(REPORT_PREFIXES) or p.name == "report.json")
    ]
    if not candidates:
        return ""
    newest = max(candidates, key=lambda p: p.stat().st_mtime)
    return str(newest)


def _run_hacktricks_plan(report_path, kb_file=None, hacktricks_path="~/hacktricks/src", auto_rebuild=False):
    if not report_path:
        latest = _find_latest_bountyforge_report(".")
        if latest:
            log("INFO", f"Using newest report: {CY}{latest}{RS}")
            report_path = latest
        else:
            report_path = _ask_file("Path to BountyForge JSON report", must_exist=True)
    if not report_path:
        print(f"  {Y}Report path is required.{RS}")
        return ""
    kb = _ensure_hacktricks_kb(kb_file, hacktricks_path, auto_rebuild=auto_rebuild)
    if not kb:
        return ""
    try:
        plan = generate_attack_plan(kb, report_path)
    except Exception as exc:
        log("ERROR", f"Could not generate plan: {exc}")
        return ""
    output = _timestamped_plan_path(report_path)
    output.write_text(plan, encoding="utf-8")
    section("HACKTRICKS ATTACK PLAN")
    log("OK", f"Plan saved -> {G}{output}{RS}")
    preview = plan[:5000]
    if len(plan) > 5000 and "\n" in preview:
        preview = preview.rsplit("\n", 1)[0]
    print(preview)
    if len(plan) > len(preview):
        print(f"\n  {DM}... plan truncated in terminal; full file saved above{RS}")
    return str(output)


def _render_kb_checklist(query, matches):
    title = _clean_cue_text(query or "web testing", 80).title()
    lines = [f"# HackTricks Checklist - {title}", ""]
    if not matches:
        lines.extend([
            "- Confirm asset is in scope.",
            "- Identify endpoint, parameter, header, auth state, and expected impact.",
            "- Run least-intrusive validation first.",
            "- Save request/response evidence.",
        ])
        return "\n".join(lines) + "\n"
    for page in matches[:8]:
        lines.append(f"## {_clean_cue_text(page.get('title'), 120)}")
        for item in page.get("prerequisites", [])[:3]:
            lines.append(f"- Prereq: {_clean_cue_text(item.get('text'), 180)}")
        for item in page.get("methodology_steps", [])[:4]:
            lines.append(f"- Step: {_clean_cue_text(item.get('text'), 180)}")
        for item in page.get("chains", [])[:2]:
            lines.append(f"- Chain: {_clean_cue_text(item.get('text'), 180)}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _show_hacktricks_stats(kb_file=None, hacktricks_path="~/hacktricks/src", auto_rebuild=False):
    kb = _ensure_hacktricks_kb(kb_file, hacktricks_path, auto_rebuild=auto_rebuild)
    if not kb:
        return
    stats = kb.get("stats", {})
    section("HACKTRICKS KB STATS")
    log("INFO", f"Source: {CY}{kb.get('source')}{RS}")
    log("INFO", f"Schema: {G}{kb.get('schema', 'unknown')}{RS}")
    log("INFO", f"Pages: {G}{stats.get('pages', 0)}{RS} | Images: {G}{stats.get('images', 0)}{RS} | OCR text assets: {G}{stats.get('image_text_assets', 0)}{RS}")
    log("INFO", f"Full-text pages: {G}{stats.get('full_text_pages', 0)}{RS} | Searchable characters: {G}{stats.get('full_text_chars', 0):,}{RS}")
    log("INFO", f"Code blocks: {G}{stats.get('code_blocks', 0)}{RS} | Payload cues: {G}{stats.get('payload_snippets', 0)}{RS} | Chunks: {G}{stats.get('chunks', 0)}{RS}")
    log("INFO", f"Steps: {G}{stats.get('methodology_steps', 0)}{RS} | Prereqs: {G}{stats.get('prerequisites', 0)}{RS} | Chains: {G}{stats.get('chains', 0)}{RS}")
    log("INFO", f"Referenced images: {G}{stats.get('referenced_images', 0)}{RS} | Unreferenced assets: {Y}{stats.get('unreferenced_images', 0)}{RS} | OCR links: {G}{stats.get('page_image_text_refs', 0)}{RS}")
    age = _kb_age_days(kb_file)
    if age is not None:
        stale = age > 7
        color = Y if stale else G
        print(f"  {color}KB age:{RS} {age:.1f} days {'(stale)' if stale else '(fresh)'}")


def _show_hacktricks_topics(kb_file=None, hacktricks_path="~/hacktricks/src", query="", limit=80, auto_rebuild=False):
    kb = _ensure_hacktricks_kb(kb_file, hacktricks_path, auto_rebuild=auto_rebuild)
    if not kb:
        return []

    query_lower = (query or "").strip().lower()
    query_topics = _query_topic_terms(query_lower)
    topic_counts = collections.Counter()
    topic_categories = collections.defaultdict(collections.Counter)
    topic_examples = collections.defaultdict(list)

    for page in kb.get("pages", []):
        searchable = f"{page.get('title', '')} {page.get('path', '')} {page.get('category', '')}".lower()
        topics = sorted(_page_topic_terms(page))
        if query_lower:
            filtered_topics = [
                topic for topic in topics
                if query_lower in topic or any(_topic_terms_related(query_topic, topic) for query_topic in query_topics)
            ]
            if not filtered_topics and query_lower in searchable:
                filtered_topics = [topic for topic in topics if any(word in topic for word in query_lower.split())]
            if not filtered_topics:
                continue
            topics = sorted(set(filtered_topics))
        for topic in topics:
            if len(topic) < 3 or len(topic) > 48:
                continue
            topic_counts[topic] += 1
            topic_categories[topic][page.get("category", "_unknown")] += 1
            if len(topic_examples[topic]) < 2:
                topic_examples[topic].append(_clean_cue_text(page.get("title"), 80))

    section("HACKTRICKS TOPIC MAP")
    if query_lower:
        print(f"  Filter: {CY}{query}{RS}")
    print(f"  {G}Topics found:{RS} {len(topic_counts)}")
    if not topic_counts:
        print(f"  {Y}No topic matches. Try: xss, upload, oauth, smuggling, active directory, fuzzing{RS}")
        return []

    rows = topic_counts.most_common(limit)
    for idx, (topic, count) in enumerate(rows, start=1):
        categories = ", ".join(f"{cat}:{num}" for cat, num in topic_categories[topic].most_common(2))
        examples = " | ".join(topic_examples[topic])
        print(f"  {DM}{idx:02d}.{RS} {BR}{topic:<32}{RS} {G}{count:>3}{RS}  {DM}{categories}{RS}")
        if examples:
            print(f"      {DM}{examples}{RS}")

    out = Path("hacktricks_topics.txt")
    lines = [
        "BountyForge HackTricks Topic Map",
        f"Time: {datetime.now().isoformat(timespec='seconds')}",
        f"Filter: {query or '(none)'}",
        f"KB source: {kb.get('source')}",
        "",
    ]
    for topic, count in rows:
        categories = ", ".join(f"{cat}:{num}" for cat, num in topic_categories[topic].most_common(4))
        examples = "; ".join(topic_examples[topic])
        lines.append(f"- {topic} ({count}) [{categories}]")
        if examples:
            lines.append(f"  examples: {examples}")
    out.write_text("\n".join(lines), encoding="utf-8")
    log("OK", f"Topic map saved -> {G}{out}{RS}")
    return rows


def _run_hypotheses_command(target_path=".", kb_file=None, hacktricks_path="~/hacktricks/src", cve_kb_file=None):
    """Generate a local hypothesis queue from existing BountyForge artifacts."""
    target = Path(os.path.expanduser(target_path or "."))
    if not target.exists():
        log("ERROR", f"Artifact path not found: {target}")
        print(f"  {Y}Example:{RS} {W}python3 bountyforge hypotheses /path/to/bountyforge-results{RS}")
        return {}

    kb = _ensure_hacktricks_kb(kb_file, hacktricks_path, auto_rebuild=True)
    section("BOUNTYFORGE HYPOTHESIS ENGINE")
    print(f"  {CY}Input:{RS} {target}")
    if kb:
        print(f"  {G}HackTricks context:{RS} {kb.get('stats', {}).get('pages', 0)} pages available")
    else:
        print(f"  {Y}HackTricks context unavailable; generating artifact-only hypotheses.{RS}")

    cve_kb = _load_cve_kb_silent(cve_kb_file or DEFAULT_CVE_KB_PATH)
    if cve_kb:
        print(f"  {G}CVE context:{RS} {len(cve_kb.get('entries', []))} entries available")
    result = generate_hypotheses(target, kb=kb, cve_kb=cve_kb, max_items=120)
    json_path, md_path = save_hypotheses(result)
    summary = result.get("summary", {})
    total = summary.get("total", 0)
    log(
        "OK",
        f"Hypotheses: {G}{total}{RS} total | "
        f"{R}{summary.get('critical', 0)} critical{RS} | "
        f"{R}{summary.get('high', 0)} high{RS} | "
        f"{Y}{summary.get('medium', 0)} medium{RS} | "
        f"{DM}{summary.get('low', 0)} low{RS}",
    )

    print(f"\n  {BR}Top hypothesis queue{RS}")
    for hyp in result.get("hypotheses", [])[:15]:
        sev = hyp.get("severity", "LOW")
        color = R if sev in ("CRITICAL", "HIGH") else Y if sev == "MEDIUM" else DM
        print(f"  {color}[{sev:<8}]{RS} {BR}{hyp.get('id')}{RS} {hyp.get('title')}")
        print(f"      {DM}score:{RS} {hyp.get('score')}  {DM}confidence:{RS} {hyp.get('confidence')}  {DM}status:{RS} {hyp.get('status')}")
        evidence = hyp.get("evidence") or []
        if evidence:
            print(f"      {DM}basis:{RS} {evidence[0][:150]}")
        refs = hyp.get("hacktricks_refs") or []
        if refs:
            print(f"      {DM}HackTricks:{RS} {refs[0].get('title')} ({refs[0].get('path')})")

    log("OK", f"Hypothesis JSON -> {G}{json_path}{RS}")
    log("OK", f"Hypothesis report -> {G}{md_path}{RS}")
    print(f"\n  {DM}Open the Markdown report first; it contains validation steps and false-positive checks for each item.{RS}")
    return result


def _run_account_compare_command(account_a="", account_b="", output_dir="", max_records=5000):
    """Compare two Burp/BountyForge captures from different accounts."""
    account_a = account_a or _ask_file("Account A Burp/BountyForge folder", "", must_exist=True)
    account_b = account_b or _ask_file("Account B Burp/BountyForge folder", "", must_exist=True)
    if not account_a or not account_b:
        log("ERROR", "Both Account A and Account B folders are required")
        print(f"  {Y}Example:{RS} {W}python3 bountyforge account-compare ./account_a ./account_b -o ./account_compare{RS}")
        return {}

    section("TWO ACCOUNT COMPARISON")
    print(f"  {CY}Account A:{RS} {account_a}")
    print(f"  {CY}Account B:{RS} {account_b}")
    if output_dir:
        print(f"  {CY}Output:{RS} {output_dir}")
    try:
        result = compare_account_captures(
            account_a,
            account_b,
            output_dir=output_dir or None,
            max_records=max(1, int(max_records or 5000)),
        )
        json_path, md_path = save_account_compare(result)
    except Exception as exc:
        log("ERROR", str(exc))
        return {}

    summary = result.get("summary", {})
    log(
        "OK",
        f"Account leads: {G}{summary.get('total', 0)}{RS} total | "
        f"{R}{summary.get('high', 0)} high{RS} | "
        f"{Y}{summary.get('medium', 0)} medium{RS} | "
        f"{DM}{summary.get('low', 0)} low{RS}",
    )
    print(f"  {DM}Shared routes:{RS} {summary.get('shared_routes', 0)}")
    print(f"  {DM}Account A only routes:{RS} {summary.get('account_a_only_routes', 0)}")
    print(f"  {DM}Account B only routes:{RS} {summary.get('account_b_only_routes', 0)}")

    print(f"\n  {BR}Top account comparison leads{RS}")
    for lead in result.get("leads", [])[:10]:
        sev = lead.get("severity", "LOW")
        color = R if sev in ("CRITICAL", "HIGH") else Y if sev == "MEDIUM" else DM
        print(f"  {color}[{sev:<8}]{RS} {BR}{lead.get('id')}{RS} {lead.get('title')}")
        print(f"      {DM}score:{RS} {lead.get('score')}  {DM}confidence:{RS} {lead.get('confidence')}  {DM}status:{RS} {lead.get('status')}")
        diff = (lead.get("differing_values") or [""])[0]
        if diff:
            print(f"      {DM}diff:{RS} {diff[:160]}")

    log("OK", f"Account compare JSON -> {G}{json_path}{RS}")
    log("OK", f"Account compare report -> {G}{md_path}{RS}")
    print(f"\n  {DM}Open the Markdown report first. It is passive: no requests were replayed.{RS}")
    return result


def _cve_build_progress(message):
    log("INFO", message)


def _load_cve_kb_silent(cve_kb_file=None):
    try:
        return load_cve_kb(cve_kb_file or DEFAULT_CVE_KB_PATH)
    except Exception:
        return None


def _show_cve_stats(cve_kb_file=None):
    kb = _load_cve_kb_silent(cve_kb_file)
    if not kb:
        section("CVE KB STATS")
        log("WARN", f"CVE KB not built. Run: {W}python3 bountyforge cve-build{RS}")
        return
    stats = kb.get("stats", {})
    section("CVE KB STATS")
    log("INFO", f"Built: {CY}{kb.get('built_at')}{RS}")
    for name, path in kb.get("sources", {}).items():
        log("INFO", f"Source {name}: {CY}{path}{RS}")
    log("INFO", f"Entries: {G}{stats.get('entries', 0):,}{RS} | Official: {G}{stats.get('official_entries', 0):,}{RS} | Local writeups: {G}{stats.get('local_writeups', 0)}{RS}")
    log("INFO", f"Images: {G}{stats.get('images', 0)}{RS} | OCR/SVG text assets: {G}{stats.get('image_text_assets', 0)}{RS} | Code/archive files: {G}{stats.get('code_files', 0)}{RS}")
    log("INFO", f"Severity: Critical {R}{stats.get('critical', 0):,}{RS} | High {R}{stats.get('high', 0):,}{RS} | Medium {Y}{stats.get('medium', 0):,}{RS}")


def _run_cve_command(args):
    if args.command == "cve-build":
        section("CVE KB BUILD")
        log("INFO", f"Official CVE List: {CY}{os.path.expanduser(args.cvelist_path)}{RS}")
        log("INFO", f"Local CVE writeups: {CY}{os.path.expanduser(args.local_cves_path)}{RS}")
        kb = build_cve_knowledge_base(
            cvelist_path=args.cvelist_path,
            local_cves_path=args.local_cves_path,
            ocr_images=not args.no_cve_ocr,
            progress=_cve_build_progress,
        )
        out = save_cve_kb(kb, args.cve_kb_file)
        log("OK", f"CVE KB saved -> {G}{out}{RS}")
        _show_cve_stats(args.cve_kb_file)
        return True
    if args.command == "cve-stats":
        _show_cve_stats(args.cve_kb_file)
        return True
    if args.command == "cve-search":
        query = " ".join(args.command_args).strip() or _ask("Search CVE KB", "")
        if not query:
            print(f"  {Y}Search query is required.{RS}")
            return True
        kb = _load_cve_kb_silent(args.cve_kb_file)
        section("CVE KB SEARCH")
        if not kb:
            log("WARN", f"CVE KB not built. Run: {W}python3 bountyforge cve-build{RS}")
            return True
        print(f"  Query: {CY}{query}{RS}")
        matches = search_cve_kb(kb, query, limit=25)
        if not matches:
            print(f"  {Y}No CVE matches found.{RS}")
            return True
        for idx, item in enumerate(matches, 1):
            sev = item.get("severity") or "UNKNOWN"
            color = R if sev in ("CRITICAL", "HIGH") else Y if sev == "MEDIUM" else DM
            print(f"\n  {DM}{idx:02d}.{RS} {color}{sev:<8}{RS} {BR}{item.get('id')}{RS} {item.get('title')}")
            print(f"      {DM}score:{RS} {item.get('match_score')}  {DM}cvss:{RS} {item.get('cvss') or 'n/a'}  {DM}source:{RS} {item.get('source')}")
            if item.get("description"):
                print(f"      {DM}desc:{RS} {_ascii_safe(item.get('description'))[:220]}")
            affected = item.get("affected") or []
            if affected:
                shown = []
                for row in affected[:3]:
                    shown.append(" ".join(str(x) for x in (row.get("vendor"), row.get("product"), ", ".join(row.get("versions", [])[:2])) if x).strip())
                print(f"      {DM}affected:{RS} {' | '.join(shown)[:220]}")
            if item.get("images"):
                print(f"      {DM}images:{RS} {len(item.get('images', []))} local image/GIF/SVG assets indexed")
            if item.get("code_files"):
                print(f"      {DM}code/artifacts:{RS} {len(item.get('code_files', []))} local files indexed")
            refs = [r.get("url") for r in item.get("references", []) if r.get("url")]
            if refs:
                print(f"      {DM}ref:{RS} {refs[0]}")
            print(f"      {DM}path:{RS} {item.get('path')}")
        return True
    return False


def _cve_menu():
    while True:
        section("CVE INTELLIGENCE")
        print(f"  {G}1{RS}) Search CVE Knowledge Base")
        print(f"  {G}2{RS}) Build / Rebuild CVE Knowledge Base")
        print(f"  {G}3{RS}) CVE KB Statistics")
        print(f"  {G}4{RS}) Back to Main Menu")
        choice = _ask("Choice", "1").strip()
        if choice == "1":
            query = _ask("Search CVE/product/CWE/version", "")
            if not query:
                continue
            kb = _load_cve_kb_silent(DEFAULT_CVE_KB_PATH)
            if not kb:
                log("WARN", f"CVE KB not built. Run: {W}python3 bountyforge cve-build{RS}")
                continue
            section("CVE KB SEARCH")
            matches = search_cve_kb(kb, query, limit=20)
            if not matches:
                print(f"  {Y}No CVE matches found.{RS}")
                continue
            for idx, item in enumerate(matches, 1):
                sev = item.get("severity") or "UNKNOWN"
                color = R if sev in ("CRITICAL", "HIGH") else Y if sev == "MEDIUM" else DM
                print(f"  {DM}{idx:02d}.{RS} {color}{sev:<8}{RS} {BR}{item.get('id')}{RS} {item.get('title')}")
                print(f"      {DM}path:{RS} {item.get('path')}")
        elif choice == "2":
            if not _ask_yn("Build full CVE KB now? This can take a while.", "n"):
                continue
            kb = build_cve_knowledge_base(progress=_cve_build_progress)
            out = save_cve_kb(kb, DEFAULT_CVE_KB_PATH)
            log("OK", f"CVE KB saved -> {G}{out}{RS}")
        elif choice == "3":
            _show_cve_stats(DEFAULT_CVE_KB_PATH)
        elif choice == "4":
            return
        else:
            print(f"  {Y}Choose 1-4.{RS}")


def _hacktricks_menu(kb_file=None, hacktricks_path="~/hacktricks/src"):
    while True:
        section("HACKTRICKS INTELLIGENCE")
        print(f"  {G}1{RS}) Search Knowledge Base")
        print(f"  {G}2{RS}) Generate Attack Plan")
        print(f"  {G}3{RS}) Show Methodology")
        print(f"  {G}4{RS}) Vulnerability Details")
        print(f"  {G}5{RS}) Get Bypass Techniques")
        print(f"  {G}6{RS}) Generate Checklist")
        print(f"  {G}7{RS}) KB Statistics")
        print(f"  {G}8{RS}) Back to Main Menu")
        choice = _ask("Choice", "1").strip()
        if choice == "1":
            _run_hacktricks_search("", kb_file, hacktricks_path, auto_rebuild=True)
        elif choice == "2":
            report = _ask_file("Path to BountyForge JSON report", must_exist=True)
            _run_hacktricks_plan(report, kb_file, hacktricks_path, auto_rebuild=True)
        elif choice == "3":
            topic = _ask("Methodology topic (web/xss/ssrf/idor/auth/recon)", "web")
            if topic in TOPIC_PLAYBOOKS:
                try:
                    root, pages = build_hacktricks_index(hacktricks_path)
                    print(render_topic(topic, pages=pages, root=root, limit=20))
                except Exception as exc:
                    log("ERROR", str(exc))
            else:
                _run_hacktricks_search(f"{topic} methodology", kb_file, hacktricks_path, auto_rebuild=True)
        elif choice == "4":
            vuln = _ask("Vulnerability name/details query", "xss")
            _run_hacktricks_search(vuln, kb_file, hacktricks_path, auto_rebuild=True)
        elif choice == "5":
            vuln = _ask("Bypass topic", "xss")
            _run_hacktricks_search(f"{vuln} bypass filter evasion", kb_file, hacktricks_path, auto_rebuild=True)
        elif choice == "6":
            query = _ask("Checklist topic", "web")
            kb = _ensure_hacktricks_kb(kb_file, hacktricks_path, auto_rebuild=True)
            if kb:
                matches = search_kb(kb, query, limit=12)
                checklist = _render_kb_checklist(query, matches)
                out = Path("hacktricks_checklist.txt")
                out.write_text(checklist, encoding="utf-8")
                print(checklist[:4000])
                log("OK", f"Checklist saved -> {G}{out}{RS}")
        elif choice == "7":
            _show_hacktricks_stats(kb_file, hacktricks_path, auto_rebuild=True)
        elif choice == "8":
            return
        else:
            print(f"  {Y}Choose 1-8.{RS}")


def _signals_from_endpoints(endpoints):
    return list(_endpoint_signal_basis(endpoints).keys())[:8]


def _endpoint_signal_basis(endpoints):
    basis = collections.OrderedDict()
    checks = [
        ("API vulnerabilities", re.compile(r"/api/|/v\d+/|/rest/|/graphql\b", re.I), "API/REST/GraphQL endpoint"),
        ("Admin bypass", re.compile(r"/(?:admin|manage|dashboard|console|panel|staff|internal|secure)\b", re.I), "admin/secure/manage endpoint"),
        ("File upload bypass", re.compile(r"/(?:upload|import|attachment|file|files)\b|multipart|content-type", re.I), "upload/import/file endpoint"),
        ("Auth token/session testing", re.compile(r"login|logout|auth|oauth|token|session|password|reset|account", re.I), "auth/session/account endpoint"),
        ("IDOR/access control", re.compile(r"user|account|order|customer|invoice|profile|userid|accountid", re.I), "object/account/customer identifier"),
        ("Open redirect/SSRF", re.compile(r"redirect|callback|returnurl|returnUrl|next=|url=|webhook|os_destination", re.I), "redirect/callback/url parameter"),
    ]
    for label, pattern, reason in checks:
        examples = []
        for ep in endpoints:
            if pattern.search(str(ep)):
                examples.append(str(ep)[:90])
            if len(examples) >= 2:
                break
        if examples:
            basis[label] = f"{reason}: " + "; ".join(examples)
    return basis


def _is_actionable_endpoint(value):
    value = str(value or "").strip()
    if not value or value.startswith("#") or value.startswith("${"):
        return False
    if len(value) < 4:
        return False
    if value.lower() in {"click", "close", "error", "critical", "https://"}:
        return False
    if re.search(r"\.(?:png|jpg|jpeg|gif|svg|css|ico|woff2?|ttf)(?:[?#]|$)", value, re.I):
        return False
    return value.startswith("/") or value.startswith("http")


def _suggestion_query(label):
    mapping = {
        "API vulnerabilities": "api graphql rest idor authorization",
        "Admin bypass": "admin bypass authorization access control",
        "File upload bypass": "file upload bypass polyglot content type",
        "Auth token/session testing": "auth token jwt oauth session cookie",
        "IDOR/access control": "idor access control authorization",
        "Open redirect/SSRF": "open redirect ssrf url bypass",
        "Client-side route abuse": "client side path traversal route abuse",
        "Source map review": "source map disclosure source code review",
        "Prototype Pollution": "prototype pollution client side",
        "CSP bypass": "content security policy csp bypass",
    }
    return mapping.get(label, label)


def _hacktricks_auto_suggest(kb, *, endpoints=None, frameworks=None, results=None, output_dir=None):
    if not kb:
        return
    section("HACKTRICKS INTELLIGENCE")
    print(f"  {G}[*] HackTricks Intelligence Activated{RS}")
    suggested = []
    suggestion_basis = collections.OrderedDict()
    frameworks = frameworks or []
    endpoints = endpoints or []

    tech_map = {
        "php": ["LFI/RFI", "File Upload Bypass", "PHP deserialization"],
        "jquery": ["DOM XSS", "Prototype Pollution", "CSP bypass"],
        "react": ["DOM XSS", "Client-side route abuse", "Source map review"],
        "angular": ["Client-side template injection", "DOM XSS", "CSP bypass"],
        "vue": ["Client-side template injection", "DOM XSS", "Prototype pollution"],
        "next": ["Source map review", "SSRF", "Middleware/auth bypass"],
        "wordpress": ["Login bypass", "Plugin exposure", "File upload"],
    }
    for fw in frameworks[:10]:
        name = str(fw).lower()
        for tech, tests in tech_map.items():
            if tech in name:
                suggested.extend(tests)
                for test in tests:
                    suggestion_basis.setdefault(test, []).append(f"technology detected: {fw}")
                pages = search_kb(kb, " ".join(tests), limit=12)
                print(f"  {CY}-> Technology detected:{RS} {Y}{fw}{RS}")
                print(f"     Suggested tests: {G}{', '.join(tests)}{RS}")
                print(f"     Relevant pages: {G}{len(pages)} found{RS}")
                break

    endpoints = [ep for ep in endpoints if _is_actionable_endpoint(ep)]
    endpoint_basis = _endpoint_signal_basis(endpoints)
    endpoint_signals = list(endpoint_basis.keys())[:8]
    if endpoints:
        priority = sorted(
            endpoints,
            key=lambda ep: (
                0 if re.search(r"/api/|graphql|auth|login|admin|upload|token|account|redirect|callback", ep, re.I) else 1,
                len(ep),
            ),
        )
        shown = ", ".join(priority[:3])
        print(f"  {CY}-> Endpoints discovered:{RS} {Y}{shown}{RS}{DM}{' ...' if len(endpoints) > 3 else ''}{RS}")
    for signal in endpoint_signals:
        suggested.append(signal)
        suggestion_basis.setdefault(signal, []).append(endpoint_basis.get(signal, "endpoint pattern matched"))
    if endpoint_signals:
        print(f"     Test: {G}{', '.join(endpoint_signals)}{RS}")

    if results:
        if any(r.get("secrets") for r in results):
            suggested.append("Secret leakage")
            suggestion_basis.setdefault("Secret leakage", []).append("secret-like values detected by regex scanner")
        if any(r.get("source_maps") for r in results):
            suggested.append("Source map disclosure")
            suggestion_basis.setdefault("Source map disclosure", []).append("sourceMappingURL/source map found")
        if any(r.get("dom_xss", {}).get("flows") for r in results):
            suggested.append("DOM XSS")
            suggestion_basis.setdefault("DOM XSS", []).append("DOM source-to-sink flow detected")
        if any(r.get("takeover") for r in results):
            suggested.append("Subdomain takeover")
            suggestion_basis.setdefault("Subdomain takeover", []).append("takeover CNAME/reference indicator detected")
        for fw in [f.get("name", "") for r in results for f in r.get("frameworks", [])]:
            if fw:
                frameworks.append(fw)

    deduped = []
    for item in suggested:
        if item and item not in deduped:
            deduped.append(item)
    if deduped:
        print(f"\n  {BR}Recommended HackTricks searches{RS}")
        for item in deduped[:10]:
            matches = search_kb(kb, _suggestion_query(item), limit=5)
            print(f"  {G}-{RS} {item:<28} {DM}{len(matches)} relevant pages{RS}")
            reasons = suggestion_basis.get(item, [])
            if reasons:
                print(f"      {DM}basis: {reasons[0]}{RS}")
        if output_dir:
            out = Path(output_dir) / "hacktricks_auto_suggestions.txt"
            lines = []
            for item in deduped:
                lines.append(item)
                for reason in suggestion_basis.get(item, [])[:3]:
                    lines.append(f"  basis: {reason}")
            out.write_text("\n".join(lines) + "\n", encoding="utf-8")
            log("OK", f"HackTricks suggestions -> {G}{out}{RS}")


# ------------------------------------------------------------
# PIPELINE STEPS (each step is a function, enables back navigation)
# ------------------------------------------------------------

def step_tool_check():
    """Check available tools."""
    section("TOOL CHECK")
    tools = {
        "subfinder":    "Subdomain enumeration",
        "httpx":        "HTTP probing & tech detection",
        "gau":          "URL gathering (Wayback/OTX/CC)",
        "waybackurls":  "Wayback Machine URL extraction",
        "dnsx":         "DNS resolution & brute-force",
        "naabu":        "Port scanning",
        "qsreplace":    "Query string replacement for fuzzing",
        "anew":         "Deduplicate & append new lines",
        "uncover":      "Shodan/Censys/Fofa search",
        "uro":          "URL deduplication & filtering",
        "sourcemapper": "Source map extraction",
        "nuclei":       "Vulnerability scanning",
    }
    available = {}
    for tool, desc in tools.items():
        path = _find_tool(tool)
        if path:
            log("OK", f"{Y}{tool:<16}{RS} {desc}  -> {DM}{path}{RS}")
            available[tool] = path
        else:
            log("WARN", f"{DM}{tool:<16}{RS} {desc}  -> {R}NOT FOUND{RS}")
    return available


def step_directory_setup(ctx):
    """Step 1: Setup output directory."""
    section("1) DIRECTORY SETUP")

    project_name = _ask("Project/target name or existing output path (e.g., 3hongkong)", "")
    while not project_name:
        print(f"  {R}Project name is required!{RS}")
        project_name = _ask("Project/target name or existing output path (e.g., 3hongkong)", "")

    expanded_project = os.path.expanduser(project_name)
    if "/" in project_name or expanded_project.startswith(os.sep):
        output_dir = expanded_project.rstrip("/")
        project_name = os.path.basename(output_dir) or "target"
        log("INFO", f"Detected output path. Project name set to: {CY}{project_name}{RS}")
    else:
        output_dir = os.path.expanduser(f"~/bugbounty-tools/results/{project_name}")
        output_dir = _ask_file("Output directory", output_dir, must_exist=False)
        output_dir = os.path.expanduser(output_dir)

    while True:
        try:
            Path(output_dir).mkdir(parents=True, exist_ok=True)
            break
        except PermissionError:
            print(f"  {R}Cannot create or write to output path: {output_dir}{RS}")
            print(f"  {DM}Use a path under your home folder, for example ~/bountyforge-results/example.com{RS}")
            project_name = _ask("Project/target name or existing output path (e.g., 3hongkong)", "")
            while not project_name:
                print(f"  {R}Project name is required!{RS}")
                project_name = _ask("Project/target name or existing output path (e.g., 3hongkong)", "")
            expanded_project = os.path.expanduser(project_name)
            if "/" in project_name or expanded_project.startswith(os.sep):
                output_dir = expanded_project.rstrip("/")
                project_name = os.path.basename(output_dir) or "target"
                log("INFO", f"Detected output path. Project name set to: {CY}{project_name}{RS}")
            else:
                output_dir = os.path.expanduser(f"~/bugbounty-tools/results/{project_name}")
                output_dir = _ask_file("Output directory", output_dir, must_exist=False)
                output_dir = os.path.expanduser(output_dir)
    log("OK", f"Output directory: {G}{output_dir}{RS}")

    ctx["project_name"] = project_name
    ctx["output_dir"] = output_dir


def step_subfinder(ctx):
    """Step 2: Subdomain enumeration."""
    section("2) SUBDOMAIN ENUMERATION")
    output_dir = ctx["output_dir"]
    available = ctx["available"]
    subdomains_file = os.path.join(output_dir, "subdomains.txt")
    ctx["subdomains_file"] = subdomains_file

    if "subfinder" not in available:
        log("WARN", "subfinder not found - skipping subdomain enumeration")
        return

    run_subfinder = _ask_yn("Run subfinder for subdomain enumeration?")
    if not run_subfinder:
        if Path(subdomains_file).exists() and _count_lines(subdomains_file) > 0:
            log("INFO", f"Using existing: {CY}{subdomains_file}{RS} ({_count_lines(subdomains_file)} domains)")
        else:
            fallback_files = [
                os.path.join(output_dir, "subdomains_alive.txt"),
                os.path.join(output_dir, "live_hosts.txt"),
                os.path.join(output_dir, "live_urls.txt"),
            ]
            for fallback in fallback_files:
                if Path(fallback).exists() and _count_lines(fallback) > 0:
                    shutil.copy2(fallback, subdomains_file)
                    log("INFO", f"Created {CY}{subdomains_file}{RS} from existing {CY}{Path(fallback).name}{RS}")
                    return
            existing = _ask_file("Path to existing subdomains file (or Enter to skip)", must_exist=True)
            if existing:
                shutil.copy2(existing, subdomains_file)
                log("OK", f"Copied subdomains from {CY}{existing}{RS} ({_count_lines(subdomains_file)} domains)")
        return

    mode = _ask_choice("Subfinder mode:", [
        "Single domain",
        "Multiple domains (from file)",
    ], default=2)

    if mode == 1:
        # Single domain
        domain = _ask("Enter target domain (e.g., three.com.hk)", "")
        while not domain:
            print(f"  {R}Domain is required!{RS}")
            domain = _ask("Enter target domain (e.g., three.com.hk)", "")

        log("TOOL", f"Running: {Y}subfinder -d {domain} -all -recursive -o subdomains.txt{RS}")
        cmd = f"subfinder -d {domain} -all -recursive -silent"
        lines = _run_pipe(cmd, timeout=300, label="subfinder", show_live=True)
        _write_lines(subdomains_file, lines)
        log("OK", f"subfinder found {G}{BR}{len(lines)}{RS} subdomains -> {CY}{subdomains_file}{RS}")

    elif mode == 2:
        # Multiple domains from file
        domains_file = _ask_file(
            "Enter path to domains file",
            must_exist=True
        )
        if not domains_file:
            log("WARN", "No domains file provided - skipping")
            return

        log("INFO", f"Domains file: {CY}{domains_file}{RS}")
        domains = _read_lines(domains_file)
        log("INFO", f"Domains loaded: {CY}{len(domains)}{RS}")
        for d in domains[:10]:
            print(f"    {DM}-{RS} {d}")
        if len(domains) > 10:
            print(f"    {DM}... and {len(domains)-10} more{RS}")

        log("TOOL", f"Running: {Y}subfinder -dL {domains_file} -all -recursive -o subdomains.txt{RS}")
        cmd = f"subfinder -dL {domains_file} -all -recursive -silent"
        lines = _run_pipe(cmd, timeout=600, label="subfinder", show_live=True)
        _write_lines(subdomains_file, lines)
        log("OK", f"subfinder found {G}{BR}{len(lines)}{RS} subdomains -> {CY}{subdomains_file}{RS}")


def step_naabu(ctx):
    """Step 3: Port scanning."""
    section("3) PORT SCANNING (naabu)")
    output_dir = ctx["output_dir"]
    available = ctx["available"]
    subdomains_file = ctx["subdomains_file"]
    naabu_file = os.path.join(output_dir, "naabu_ports.txt")
    naabu_all_file = os.path.join(output_dir, "naabu_all_ports.txt")
    ctx["naabu_file"] = naabu_file

    if "naabu" not in available:
        log("WARN", "naabu not found - skipping port scanning")
        return
    if not Path(subdomains_file).exists() or _count_lines(subdomains_file) == 0:
        log("WARN", "No subdomains file found - skipping port scanning")
        return

    if not _ask_yn("Run naabu port scanning?"):
        log("INFO", "Skipping port scanning")
        return

    log("TOOL", f"Running: {Y}cat subdomains.txt | naabu -silent -top-ports 1000 -ec{RS}")
    cmd = f"cat {subdomains_file} | naabu -silent -top-ports 1000 -ec"
    lines = _run_pipe(cmd, timeout=600, label="naabu", show_live=True)
    _write_lines(naabu_file, lines)
    log("OK", f"Open ports found: {G}{BR}{len(lines)}{RS} -> {CY}{naabu_file}{RS}")

    if _ask_yn("Run a deep all-ports scan on a specific domain?", "n"):
        deep_domain = _ask("Domain for deep scan", "")
        if deep_domain:
            log("TOOL", f"Running: {Y}naabu -host {deep_domain} -p - -silent{RS}")
            cmd = f"naabu -host {deep_domain} -p - -silent"
            lines = _run_pipe(cmd, timeout=900, label="naabu-deep", show_live=True)
            _write_lines(naabu_all_file, lines)
            log("OK", f"Deep scan found {G}{BR}{len(lines)}{RS} open ports -> {CY}{naabu_all_file}{RS}")


def step_httpx(ctx):
    """Step 4: Live host detection."""
    section("4) LIVE HOST DETECTION")
    output_dir = ctx["output_dir"]
    available = ctx["available"]
    subdomains_file = ctx["subdomains_file"]
    naabu_file = ctx.get("naabu_file", os.path.join(output_dir, "naabu_ports.txt"))
    live_hosts_file = os.path.join(output_dir, "live_hosts.txt")
    alive_file = os.path.join(output_dir, "subdomains_alive.txt")
    ctx["alive_file"] = alive_file

    if "httpx" not in available:
        log("WARN", "httpx not found - skipping live host detection")
        return
    if not Path(subdomains_file).exists() or _count_lines(subdomains_file) == 0:
        log("WARN", "No subdomains file found - skipping live host detection")
        return

    if not _ask_yn("Run httpx live host detection?"):
        log("INFO", "Skipping live host detection")
        return

    # If naabu results exist, filter web ports
    if Path(naabu_file).exists() and _count_lines(naabu_file) > 0:
        log("TOOL", f"Running: {Y}cat naabu_ports.txt | grep web ports | httpx -silent -status-code -title{RS}")
        cmd = (f"cat {naabu_file} | grep -E ':80$|:443$|:8080$|:8443$|:3000$|:5000$|:8000$|:8888$' "
               f"| httpx -silent -status-code -title")
        lines = _run_pipe(cmd, timeout=300, label="httpx-naabu", show_live=True)
        _write_lines(live_hosts_file, lines)
        log("OK", f"Live hosts (from naabu): {G}{BR}{len(lines)}{RS} -> {CY}{live_hosts_file}{RS}")

    # Check all subdomains on standard ports
    threads = _ask_int("httpx threads", 100)
    log("TOOL", f"Running: {Y}cat subdomains.txt | httpx -silent -status-code -title -threads {threads}{RS}")
    cmd = f"cat {subdomains_file} | httpx -silent -status-code -title -threads {threads}"
    lines = _run_pipe(cmd, timeout=300, label="httpx", show_live=True)
    _write_lines(alive_file, lines)
    log("OK", f"Alive subdomains: {G}{BR}{len(lines)}{RS} -> {CY}{alive_file}{RS}")


def step_extract_urls(ctx):
    """Step 5: Extract live URLs."""
    section("5) EXTRACT LIVE URLS")
    output_dir = ctx["output_dir"]
    alive_file = ctx.get("alive_file", os.path.join(output_dir, "subdomains_alive.txt"))
    live_urls_file = os.path.join(output_dir, "live_urls.txt")
    ctx["live_urls_file"] = live_urls_file

    if Path(alive_file).exists() and _count_lines(alive_file) > 0:
        log("TOOL", f"Running: {Y}cat subdomains_alive.txt | awk '{{print $1}}' > live_urls.txt{RS}")
        cmd = f"cat {alive_file} | awk '{{print $1}}'"
        lines = _run_pipe(cmd, timeout=30, label="extract-urls")
        _write_lines(live_urls_file, lines)
        log("OK", f"Live URLs extracted: {G}{BR}{len(lines)}{RS} -> {CY}{live_urls_file}{RS}")
    else:
        log("WARN", "No alive subdomains file found - skipping URL extraction")
        if Path(live_urls_file).exists():
            log("INFO", f"Using existing: {CY}{live_urls_file}{RS} ({_count_lines(live_urls_file)} URLs)")


def step_gau(ctx):
    """Step 6: URL gathering with gau."""
    section("6) URL GATHERING (gau)")
    output_dir = ctx["output_dir"]
    available = ctx["available"]
    live_urls_file = ctx.get("live_urls_file", os.path.join(output_dir, "live_urls.txt"))
    gau_file = os.path.join(output_dir, "gau_urls.txt")
    ctx["gau_file"] = gau_file

    if "gau" not in available:
        log("WARN", "gau not found - skipping")
        return
    if not Path(live_urls_file).exists() or _count_lines(live_urls_file) == 0:
        log("WARN", "No live URLs found - skipping gau")
        return

    if not _ask_yn("Run gau URL gathering?"):
        log("INFO", "Skipping gau")
        return

    threads = max(1, min(_ask_int("gau threads", 10), 100))
    gau_bin = shlex.quote(available["gau"])
    live_file_arg = shlex.quote(live_urls_file)
    log("TOOL", f"Running gau with {Y}{threads}{RS} internal workers; URLs are checkpointed live")
    cmd = f"{gau_bin} --threads {threads} --providers wayback,commoncrawl,otx,urlscan < {live_file_arg} 2>/dev/null"
    lines = _run_pipe(
        cmd,
        timeout=900,
        label="gau",
        show_live=True,
        checkpoint_file=gau_file,
    )
    _write_lines(gau_file, lines)
    log("OK", f"gau found {G}{BR}{len(lines)}{RS} URLs -> {CY}{gau_file}{RS}")


def step_waybackurls(ctx):
    """Step 7: URL gathering with waybackurls."""
    section("7) URL GATHERING (waybackurls)")
    output_dir = ctx["output_dir"]
    available = ctx["available"]
    live_urls_file = ctx.get("live_urls_file", os.path.join(output_dir, "live_urls.txt"))
    wayback_file = os.path.join(output_dir, "wayback_urls.txt")
    ctx["wayback_file"] = wayback_file

    if "waybackurls" not in available:
        log("WARN", "waybackurls not found - skipping")
        return
    if not Path(live_urls_file).exists() or _count_lines(live_urls_file) == 0:
        log("WARN", "No live URLs found - skipping waybackurls")
        return

    if not _ask_yn("Run waybackurls URL gathering?"):
        log("INFO", "Skipping waybackurls")
        return

    workers = max(1, min(_ask_int("waybackurls parallel domain workers", 5), 50))
    wayback_bin = shlex.quote(available["waybackurls"])
    live_file_arg = shlex.quote(live_urls_file)
    log("INFO", "waybackurls has no native threads flag; BountyForge parallelizes separate input domains")
    log("TOOL", f"Running waybackurls with {Y}{workers}{RS} parallel workers; URLs are checkpointed live")
    cmd = (
        f"awk '{{print $1}}' {live_file_arg} | "
        f"xargs -r -P {workers} -n 1 sh -c "
        f"'printf \"%s\\n\" \"$1\" | {wayback_bin} 2>/dev/null' _"
    )
    lines = _run_pipe(
        cmd,
        timeout=900,
        label="waybackurls",
        show_live=True,
        checkpoint_file=wayback_file,
    )
    _write_lines(wayback_file, lines)
    log("OK", f"waybackurls found {G}{BR}{len(lines)}{RS} URLs -> {CY}{wayback_file}{RS}")


def step_combine(ctx):
    """Step 8: Combine and deduplicate."""
    section("8) COMBINE & DEDUPLICATE")
    output_dir = ctx["output_dir"]
    gau_file = ctx.get("gau_file", os.path.join(output_dir, "gau_urls.txt"))
    wayback_file = ctx.get("wayback_file", os.path.join(output_dir, "wayback_urls.txt"))
    all_urls_raw = os.path.join(output_dir, "all_urls_raw.txt")
    all_urls_file = os.path.join(output_dir, "all_urls.txt")
    ctx["all_urls_file"] = all_urls_file

    gau_exists = Path(gau_file).exists() and _count_lines(gau_file) > 0
    wb_exists = Path(wayback_file).exists() and _count_lines(wayback_file) > 0

    if gau_exists or wb_exists:
        files_to_combine = []
        if gau_exists:
            files_to_combine.append(gau_file)
        if wb_exists:
            files_to_combine.append(wayback_file)

        cat_cmd = f"cat {' '.join(files_to_combine)}"
        log("TOOL", f"Running: {Y}{cat_cmd} > all_urls_raw.txt{RS}")
        _run_shell(f"{cat_cmd} > {all_urls_raw}", label="combine")

        log("TOOL", f"Running: {Y}sort -u all_urls_raw.txt -o all_urls.txt{RS}")
        _run_shell(f"sort -u {all_urls_raw} -o {all_urls_file}", label="dedup")

        raw_count = _count_lines(all_urls_raw)
        dedup_count = _count_lines(all_urls_file)
        log("OK", f"Combined: {Y}{raw_count}{RS} -> Deduplicated: {G}{BR}{dedup_count}{RS} -> {CY}{all_urls_file}{RS}")
    elif Path(all_urls_file).exists():
        log("INFO", f"Using existing: {CY}{all_urls_file}{RS} ({_count_lines(all_urls_file)} URLs)")
    else:
        log("WARN", "No URL files to combine")


def step_categorize(ctx):
    """Step 9: Categorize endpoints."""
    section("9) CATEGORIZE ENDPOINTS")
    output_dir = ctx["output_dir"]
    available = ctx["available"]
    all_urls_file = ctx.get("all_urls_file", os.path.join(output_dir, "all_urls.txt"))

    if not Path(all_urls_file).exists() or _count_lines(all_urls_file) == 0:
        log("WARN", "No URLs to categorize")
        return

    categories = [
        ("api_endpoints.txt",      r"api|v1|v2|v3|graphql|/api/|/v1/",              "API endpoints"),
        ("auth_endpoints.txt",     r"login|signin|auth|oauth|register|signup|forgot|reset|password|verify|otp",  "Auth endpoints"),
        ("admin_endpoints.txt",    r"admin|dashboard|portal|manage|console|backend", "Admin endpoints"),
        ("order_endpoints.txt",    r"order|subscription|purchase|buy|payment|checkout|cart|plan|package|bundle|renew|cancel",  "Order/Subscription"),
        ("customer_endpoints.txt", r"customer|user|profile|account|member|personal|address|phone|email|history|details|info", "Customer data"),
        ("js_files.txt",           JS_URL_GREP_PATTERN,                             "JS files"),
        ("param_urls.txt",         r"\?",                                           "URLs with parameters"),
        ("sensitive_files.txt",    r"\.json|\.xml|\.config|\.yaml|\.yml|\.env|\.bak|\.backup|\.sql|\.log|\.key|\.pem", "Sensitive files"),
    ]

    use_anew = "anew" in available
    keep_static_categories = {"js_files.txt", "sensitive_files.txt"}

    for filename, pattern, desc in categories:
        outpath = os.path.join(output_dir, filename)
        tmp_outpath = f"{outpath}.tmp"
        cmd = f'grep -iE "{pattern}" {shlex.quote(all_urls_file)} | sort -u > {shlex.quote(tmp_outpath)}'
        _run_shell(cmd, label=f"categorize:{filename}")
        if filename not in keep_static_categories:
            before_static_filter = _count_lines(tmp_outpath)
            filtered_lines = _filter_noise_static_asset_urls(_read_lines(tmp_outpath))
            if len(filtered_lines) != before_static_filter:
                _write_lines(tmp_outpath, filtered_lines)
                log("INFO", f"  {DM}Filtered {before_static_filter - len(filtered_lines)} static asset URLs from {filename}{RS}")
        if use_anew:
            # Use anew for append-only visibility, then replace with the exact
            # filtered set so old lines from previous rules do not linger.
            cmd = f'cat {shlex.quote(tmp_outpath)} | anew -q {shlex.quote(outpath)}'
            _run_shell(cmd, label=f"categorize-anew:{filename}")
        shutil.move(tmp_outpath, outpath)
        count = _count_lines(outpath)
        color = G if count > 0 else DM
        icon = "*" if count > 10 else "."
        log("OK", f"  {color}{icon} {desc:<40}{RS} {color}{BR}{count}{RS}")

    if ctx.get("use_hacktricks") and ctx.get("hacktricks_kb"):
        endpoints = []
        for fname in ("api_endpoints.txt", "auth_endpoints.txt", "admin_endpoints.txt", "param_urls.txt", "sensitive_files.txt"):
            endpoints.extend(_read_lines(os.path.join(output_dir, fname))[:40])
        _hacktricks_auto_suggest(
            ctx["hacktricks_kb"],
            endpoints=sorted(set(endpoints))[:120],
            output_dir=output_dir,
        )


def step_counts(ctx):
    """Step 10: Check counts."""
    section("10) CHECK COUNTS")
    output_dir = ctx["output_dir"]
    count_files = [
        "all_urls.txt", "api_endpoints.txt", "auth_endpoints.txt",
        "admin_endpoints.txt", "js_files.txt", "js_files_clean.txt",
        "js_files_enriched.txt", "js_content_type_urls.txt", "param_urls.txt",
        "order_endpoints.txt", "customer_endpoints.txt", "sensitive_files.txt",
    ]
    for fname in count_files:
        fpath = os.path.join(output_dir, fname)
        if Path(fpath).exists():
            count = _count_lines(fpath)
            color = G if count > 0 else DM
            if "auth" in fname or "admin" in fname:
                color = Y if count > 0 else DM
            elif "secret" in fname:
                color = R if count > 0 else DM
            log("INFO", f"  {color}{fname:<40}{RS} {color}{BR}{count:>6}{RS} lines")


def step_uro(ctx):
    """Step 11: URO filtering."""
    section("11) URO FILTERING")
    output_dir = ctx["output_dir"]
    available = ctx["available"]

    if "uro" not in available:
        log("WARN", "uro not found - skipping. Install: pip3 install uro")
        return

    if not _ask_yn("Apply URO filtering to remove duplicate-like URLs?"):
        log("INFO", "Skipping URO filtering")
        return

    uro_files = [
        "all_urls.txt", "api_endpoints.txt", "auth_endpoints.txt",
        "admin_endpoints.txt", "js_files.txt", "param_urls.txt",
    ]
    for fname in uro_files:
        src = os.path.join(output_dir, fname)
        clean_name = fname.replace(".txt", "_clean.txt")
        dst = os.path.join(output_dir, clean_name)

        if not Path(src).exists() or _count_lines(src) == 0:
            continue

        log("TOOL", f"Running: {Y}cat {fname} | uro > {clean_name}{RS}")
        cmd = f"cat {src} | uro > {dst}"
        _run_shell(cmd, timeout=120, label=f"uro:{fname}")

        before = _count_lines(src)
        after = _count_lines(dst)
        log("OK", f"  {fname}: {Y}{before}{RS} -> {G}{after}{RS} ({clean_name})")

    # Show clean counts
    section("CLEAN COUNTS")
    for fname in uro_files:
        clean = os.path.join(output_dir, fname.replace(".txt", "_clean.txt"))
        if Path(clean).exists():
            count = _count_lines(clean)
            color = G if count > 0 else DM
            log("INFO", f"  {color}{Path(clean).name:<40}{RS} {color}{BR}{count:>6}{RS}")


def step_preview(ctx):
    """Step 12: Preview results."""
    section("12) PREVIEW RESULTS")
    output_dir = ctx["output_dir"]

    preview_files = [
        ("api_endpoints_clean.txt", "API Endpoints (clean)", 20),
        ("auth_endpoints_clean.txt", "Auth Endpoints (clean)", 20),
        ("admin_endpoints_clean.txt", "Admin Endpoints (clean)", 15),
        ("param_urls_clean.txt", "Parameter URLs (clean)", 15),
        ("api_endpoints.txt", "API Endpoints (raw)", 10),
        ("auth_endpoints.txt", "Auth Endpoints (raw)", 10),
        ("admin_endpoints.txt", "Admin Endpoints (raw)", 8),
    ]

    for fname, title, lines_count in preview_files:
        fpath = os.path.join(output_dir, fname)
        if Path(fpath).exists() and _count_lines(fpath) > 0:
            print(f"\n  {CY}{BR}-- {title} (head -{lines_count} {fname}) --{RS}")
            preview = _read_lines(fpath)[:lines_count]
            for line in preview:
                print(f"    {DM}-{RS} {line[:120]}")
            total = _count_lines(fpath)
            if total > lines_count:
                print(f"    {DM}... and {total - lines_count} more{RS}")


def step_test_endpoints(ctx):
    """Step 13: Test live endpoints."""
    section("13) TEST LIVE ENDPOINTS")
    output_dir = ctx["output_dir"]
    available = ctx["available"]

    if "httpx" not in available:
        log("WARN", "httpx not found - skipping endpoint testing")
        return

    if not _ask_yn("Test live endpoints with httpx?", "n"):
        log("INFO", "Skipping endpoint testing")
        return

    test_files = [
        ("api_endpoints_clean.txt", "api_endpoints.txt", "API"),
        ("auth_endpoints_clean.txt", "auth_endpoints.txt", "Auth"),
        ("admin_endpoints.txt", None, "Admin"),
    ]

    for clean, fallback, label in test_files:
        fpath = os.path.join(output_dir, clean)
        if not Path(fpath).exists() and fallback:
            fpath = os.path.join(output_dir, fallback)
        if not Path(fpath).exists() or _count_lines(fpath) == 0:
            continue

        log("TOOL", f"Testing {Y}{label}{RS}: {Y}head -30 {Path(fpath).name} | httpx -status-code -title -silent -threads 10{RS}")
        cmd = f"head -30 {fpath} | httpx -status-code -title -silent -threads 10"
        lines = _run_pipe(cmd, timeout=120, label=f"httpx-test:{label}", show_live=True)
        if lines:
            print(f"\n  {G}{BR}-- {label} Endpoints (live) --{RS}")
            for line in lines[:20]:
                print(f"    {G}OK{RS} {line[:140]}")


def _safe_target_name(target):
    return re.sub(r'[^\w\-.]', '_', target or "target")


def _redact_checkpoint_value(value):
    value = str(value or "")
    if len(value) <= 12:
        return "[REDACTED]"
    return f"{value[:6]}...{value[-4:]} [REDACTED]"



def _apply_ai_triage(all_results):
    """Relabel secret findings with the triage model when --ai-triage (or its env var) is set."""
    if not ai_triage.is_enabled():
        return
    section("AI TRIAGE")
    log("INFO", f"Asking the triage model at {CY}{os.environ[ai_triage.URL_ENV]}{RS}")
    labelled, failed = ai_triage.triage_results(all_results)
    counts = collections.Counter(
        s["ai_label"] for r in all_results for s in r.get("secrets", []) if s.get("ai_label")
    )
    summary = ", ".join(f"{label} {counts[label]}" for label in ai_triage.LABELS if counts[label])
    log("OK", f"AI triage labelled {G}{BR}{labelled}{RS} findings ({summary or 'none'})")
    if failed:
        log("WARN", f"{failed} findings kept their rule verdict: the model gave no label")

def _env_wants_raw_secrets():
    """Return True when the operator explicitly asks for local raw secret output."""
    value = os.environ.get("BOUNTYFORGE_REDACT_SECRETS", os.environ.get("JSHUNTER_REDACT_SECRETS", "")).strip().lower()
    return value in ("0", "false", "no", "off", "raw", "full")


def _atomic_write_text(path, text):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


def _checkpoint_safe_results(results, redact_secrets=True):
    safe_results = []
    for result in results:
        safe = dict(result)
        safe_secrets = []
        for secret in result.get("secrets", []):
            safe_secret = dict(secret)
            if redact_secrets:
                safe_secret["value"] = _redact_checkpoint_value(secret.get("value", ""))
            safe_secrets.append(safe_secret)
        safe["secrets"] = safe_secrets
        safe_results.append(safe)
    return safe_results


def _write_js_checkpoint(results, js_output, target, total=None, done=None, redact_secrets=True):
    """Write lightweight, deterministic JS checkpoint reports during long analysis."""
    if not results:
        return

    Path(js_output).mkdir(parents=True, exist_ok=True)
    safe_target = _safe_target_name(target)
    safe_results = _checkpoint_safe_results(results, redact_secrets=redact_secrets)

    summary = {
        "partial": total is not None and done is not None and done < total,
        "target": target,
        "updated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "analyzed": len(results),
        "done": done,
        "total": total,
        "secrets": sum(len(r.get("secrets", [])) for r in results),
        "endpoints": sum(len(r.get("endpoints", [])) for r in results),
        "dom_xss_flows": sum(len(r.get("dom_xss", {}).get("flows", [])) for r in results),
        "source_maps": sum(len(r.get("source_maps", [])) for r in results),
    }

    json_path = Path(js_output) / f"checkpoint_bountyforge_{safe_target}.json"
    _atomic_write_text(json_path, json.dumps({
        "tool": "BountyForge v2.3",
        "checkpoint": True,
        "redacted": redact_secrets,
        "summary": summary,
        "findings": safe_results,
    }, indent=2, default=str))

    endpoints = sorted(set(ep for r in results for ep in r.get("endpoints", [])))
    _atomic_write_text(
        Path(js_output) / f"checkpoint_endpoints_{safe_target}.txt",
        "\n".join(endpoints),
    )

    secret_lines = []
    for r in safe_results:
        for secret in r.get("secrets", []):
            triage = f"\n  triage: {secret.get('triage_note')}" if secret.get("triage_note") else ""
            secret_lines.append(
                f"[{secret.get('severity', 'UNKNOWN')}] {secret.get('type', 'Secret')} "
                f"| confidence {secret.get('confidence', 'UNKNOWN')} "
                f"| line {secret.get('line', '?')} | {r.get('url', '')}\n"
                f"  {secret.get('value', '[REDACTED]')}{triage}"
            )
    _atomic_write_text(
        Path(js_output) / f"checkpoint_secrets_{safe_target}.txt",
        "\n\n".join(secret_lines),
    )

    xss_lines = []
    seen_flow_keys = set()
    for r in results:
        for flow in r.get("dom_xss", {}).get("flows", []):
            flow_key = (r.get("url"), flow.get("source"), flow.get("sink"))
            if flow_key in seen_flow_keys:
                continue
            seen_flow_keys.add(flow_key)
            xss_lines.append(
                f"[{flow.get('severity', 'UNKNOWN')}] {flow.get('source')} -> "
                f"{flow.get('sink')} | {r.get('url', '')}"
            )
    _atomic_write_text(
        Path(js_output) / f"checkpoint_dom_xss_{safe_target}.txt",
        "\n".join(xss_lines),
    )



def _js_checkpoint_file(js_output, target):
    path = Path(js_output) / f"checkpoint_bountyforge_{_safe_target_name(target)}.json"
    legacy = path.with_name(path.name.replace("checkpoint_bountyforge_", "checkpoint_jshunter_", 1))
    # Resume a scan started before the rename from JSHunter.
    return legacy if legacy.exists() and not path.exists() else path


def _load_js_checkpoint(js_output, target):
    """Load previous JS analysis checkpoint findings, if present."""
    checkpoint_path = _js_checkpoint_file(js_output, target)
    if not checkpoint_path.exists():
        return None, [], {}
    try:
        data = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    except Exception as exc:
        log("WARN", f"Could not read JS checkpoint {checkpoint_path}: {exc}")
        return checkpoint_path, [], {}
    findings = data.get("findings") or []
    summary = data.get("summary") or {}
    if not isinstance(findings, list):
        findings = []
    return checkpoint_path, findings, summary


def _result_url_set(results):
    return {r.get("url") for r in results if isinstance(r, dict) and r.get("url")}


def _js_cache_path(js_output, url):
    digest = hashlib.sha1(url.encode("utf-8", errors="ignore")).hexdigest()
    parsed = urllib.parse.urlparse(url)
    name = Path(parsed.path or "").name or "script.js"
    name = re.sub(r"[^A-Za-z0-9_.-]+", "_", name)[:80] or "script.js"
    if not name.lower().endswith((".js", ".mjs", ".cjs", ".map")):
        name = f"{name}.js"
    return Path(js_output) / "fetched_js" / f"{digest}_{name}"


def _read_cached_js(js_output, js_urls):
    cached = {}
    missing = []
    for url in js_urls:
        cache_path = _js_cache_path(js_output, url)
        if cache_path.exists():
            try:
                cached[url] = cache_path.read_text(encoding="utf-8", errors="ignore")
                continue
            except Exception:
                pass
        missing.append(url)
    return cached, missing


def _write_cached_js(js_output, fetched):
    if not fetched:
        return
    cache_dir = Path(js_output) / "fetched_js"
    cache_dir.mkdir(parents=True, exist_ok=True)
    manifest_lines = []
    for url, content in fetched.items():
        cache_path = _js_cache_path(js_output, url)
        try:
            cache_path.write_text(content, encoding="utf-8", errors="ignore")
            manifest_lines.append(f"{url}\t{cache_path.name}\t{len(content)}")
        except Exception:
            continue
    manifest_path = cache_dir / "manifest.tsv"
    previous = []
    if manifest_path.exists():
        previous = manifest_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    seen = {}
    for line in previous + manifest_lines:
        url = line.split("\t", 1)[0]
        seen[url] = line
    _atomic_write_text(manifest_path, "\n".join(seen.values()))


def _dedupe_js_items(js_contents):
    items = []
    seen_hashes = {}
    for url, content in js_contents.items():
        content_hash = hashlib.sha256(content.encode("utf-8", errors="surrogatepass")).hexdigest()
        if content_hash in seen_hashes:
            continue
        seen_hashes[content_hash] = url
        items.append((url, content))
    skipped = len(js_contents) - len(items)
    return items, skipped


def _dedupe_result_secrets(results, log_duplicates=False):
    seen_secrets = set()
    duplicate_secrets = 0
    for result in results:
        unique_secrets = []
        for secret in result.get("secrets", []):
            dedup_key = (secret.get("type"), secret.get("value"))
            if dedup_key in seen_secrets:
                duplicate_secrets += 1
                continue
            seen_secrets.add(dedup_key)
            unique_secrets.append(secret)
        result["secrets"] = unique_secrets
    if duplicate_secrets and log_duplicates:
        log("INFO", f"Skipped {DM}{duplicate_secrets}{RS} duplicate secret hits across JS files")
    return duplicate_secrets


def _analyze_js_parallel_checkpoint(analyzer, js_contents, threads, js_output, target, redact_secrets=True, initial_results=None, skip_urls=None):
    """Analyze JS in parallel and keep checkpoint files fresh during long runs."""
    all_results = list(initial_results or [])
    skip_urls = set(skip_urls or [])
    items, skipped = _dedupe_js_items(js_contents)
    if skip_urls:
        before_skip = len(items)
        items = [(url, content) for url, content in items if url not in skip_urls]
        already_done = before_skip - len(items)
        if already_done:
            log("INFO", f"Resume mode: skipped {G}{BR}{already_done}{RS} already analyzed JS entries")
    total = len(items)
    overall_total = len(all_results) + total
    if total == 0:
        if all_results:
            log("OK", f"No remaining JS entries to analyze; using {G}{BR}{len(all_results)}{RS} checkpoint findings")
            _write_js_checkpoint(all_results, js_output, target, total=len(all_results), done=len(all_results), redact_secrets=redact_secrets)
        return all_results

    if skipped:
        log("INFO", f"Skipped {DM}{skipped}{RS} duplicate JS responses by content hash")

    checkpoint_every = max(25, min(500, total // 20 or 25))
    log("THREAD", f"Analyzing {CY}{BR}{total}{RS} remaining JS files with {Y}{threads}{RS} analysis threads")
    log("INFO", f"Live JS checkpoints -> {CY}{js_output}/checkpoint_*{RS}")

    executor = concurrent.futures.ThreadPoolExecutor(max_workers=threads)
    futures = {executor.submit(analyzer.analyze_one, url, content): url for url, content in items}
    done = 0
    last_checkpoint = time.time()
    duplicate_secret_hits = 0

    try:
        for future in concurrent.futures.as_completed(futures):
            url = futures[future]
            try:
                result = future.result()
                all_results.append(result)
            except Exception as exc:
                short_url = url.split("/")[-1][:50]
                log("WARN", f"Skipping {DM}{short_url}{RS}: {exc}")

            done += 1
            if done % max(1, total // 20) == 0 or done == total:
                progress_bar(done, total, color=M)

            now = time.time()
            if done % checkpoint_every == 0 or now - last_checkpoint >= 30 or done == total:
                duplicate_secret_hits += _dedupe_result_secrets(all_results)
                _write_js_checkpoint(all_results, js_output, target, total=overall_total, done=len(initial_results or []) + done, redact_secrets=redact_secrets)
                last_checkpoint = now
    except KeyboardInterrupt:
        for future in futures:
            future.cancel()
        duplicate_secret_hits += _dedupe_result_secrets(all_results)
        _write_js_checkpoint(all_results, js_output, target, total=overall_total, done=len(initial_results or []) + done, redact_secrets=redact_secrets)
        if duplicate_secret_hits:
            log("INFO", f"Skipped {DM}{duplicate_secret_hits}{RS} duplicate secret hits across JS files")
        log("WARN", f"Interrupted after {done}/{total}; checkpoint reports preserved in {js_output}")
        executor.shutdown(wait=False, cancel_futures=True)
        raise
    else:
        executor.shutdown(wait=True)

    duplicate_secret_hits += _dedupe_result_secrets(all_results)
    if duplicate_secret_hits:
        log("INFO", f"Skipped {DM}{duplicate_secret_hits}{RS} duplicate secret hits across JS files")
    print()
    return all_results


def step_js_analysis(ctx):
    """Step 14: JS analysis."""
    section("14) JS FILE ANALYSIS")
    output_dir = ctx["output_dir"]
    project_name = ctx.get("project_name", "target")

    js_files_path = os.path.join(output_dir, "js_files.txt")
    js_clean_path = os.path.join(output_dir, "js_files_clean.txt")
    js_enriched_path = os.path.join(output_dir, "js_files_enriched.txt")

    # Pick the best JS file list
    js_source = None
    if Path(js_enriched_path).exists() and _count_lines(js_enriched_path) > 0:
        js_source = js_enriched_path
    elif Path(js_clean_path).exists() and _count_lines(js_clean_path) > 0:
        js_source = js_clean_path
    elif Path(js_files_path).exists() and _count_lines(js_files_path) > 0:
        js_source = js_files_path

    if not js_source:
        custom_js = _ask_file("Path to JS URLs file (or Enter to skip)", must_exist=True)
        if custom_js:
            js_source = custom_js

    if not js_source:
        log("INFO", "No JS files found - skipping JS analysis")
        return

    if not _ask_yn(f"Run JS analysis on {_count_lines(js_source)} JS files?"):
        log("INFO", "Skipping JS analysis")
        return

    js_urls = _read_lines(js_source)
    log("INFO", f"JS files to analyze: {CY}{BR}{len(js_urls)}{RS}")

    content_type_source = _content_type_source_file(output_dir)
    if "httpx" in ctx.get("available", {}) and content_type_source:
        source_count = _count_lines(content_type_source)
        if _ask_yn("Discover extra JS by HTTP Content-Type? (slower, catches extensionless JS)", "n"):
            default_probe_limit = min(5000, source_count)
            probe_limit = _ask_int("Max URLs to content-type probe (0=all)", default_probe_limit)
            probe_limit = None if probe_limit == 0 else probe_limit
            probe_threads = _ask_int("Threads for content-type probe", 50)
            content_type_js = _discover_js_by_content_type(
                output_dir,
                content_type_source,
                limit=probe_limit,
                threads=probe_threads,
            )
            if content_type_js:
                before_merge = len(js_urls)
                js_urls = _merge_unique_lines(js_urls, content_type_js)
                _write_lines(js_enriched_path, js_urls)
                added = len(js_urls) - before_merge
                log("OK", f"Enriched JS list: +{G}{BR}{added}{RS} new URLs -> {CY}{js_enriched_path}{RS}")
            else:
                log("INFO", "No additional JavaScript content-types found")

    use_hacktricks = bool(ctx.get("use_hacktricks"))
    if "use_hacktricks" not in ctx:
        use_hacktricks = _ask_yn("Use HackTricks Intelligence for suggestions and attack plan?", "y")
    hacktricks_kb = ctx.get("hacktricks_kb")
    if use_hacktricks and not hacktricks_kb:
        hacktricks_kb = _ensure_hacktricks_kb(DEFAULT_KB_PATH, "~/hacktricks/src", auto_rebuild=True)
        ctx["hacktricks_kb"] = hacktricks_kb
        if hacktricks_kb:
            print(f"  {G}[*] HackTricks Intelligence Activated{RS}")

    # Limit
    limit = _ask_int("Max JS files to analyze (0=all)", 500)
    if limit == 0:
        limit = None
    if limit and len(js_urls) > limit:
        log("WARN", f"Limiting to {limit} JS files")
        js_urls = js_urls[:limit]

    # Threads
    fetch_threads = _ask_int("Threads for fetching", 40)
    fetch_threads = max(1, min(fetch_threads, 100))
    default_analyze_threads = min(fetch_threads, max(4, (os.cpu_count() or 4) * 2))
    analyze_threads = _ask_int("Threads for JS analysis", default_analyze_threads)
    analyze_threads = max(1, min(analyze_threads, 100))

    # Target domain for report
    target = _ask("Target domain (for report naming)", project_name)
    js_output = os.path.join(output_dir, "js_analysis")
    Path(js_output).mkdir(parents=True, exist_ok=True)
    safe_target = _safe_target_name(target)
    log("INFO", f"JS analysis output directory: {CY}{js_output}{RS}")
    log("INFO", f"Fetch cache: {CY}{Path(js_output) / 'fetched_js'}{RS}")
    log("INFO", f"Checkpoint JSON: {CY}{_js_checkpoint_file(js_output, target)}{RS}")
    log("INFO", f"Final reports: {CY}{js_output}/bountyforge_{safe_target}_<timestamp>.json/html{RS}")
    log("INFO", f"JS pipeline: {CY}candidates -> httpx live filter -> fetch/cache -> beautify/deobfuscate -> secrets/endpoints/DOM analysis{RS}")

    resume_results = []
    resume_skip_urls = set()
    checkpoint_path, checkpoint_results, checkpoint_summary = _load_js_checkpoint(js_output, target)
    if checkpoint_results:
        done = checkpoint_summary.get("done") or checkpoint_summary.get("analyzed") or len(checkpoint_results)
        total = checkpoint_summary.get("total") or "?"
        partial = checkpoint_summary.get("partial")
        state = "partial" if partial else "complete"
        log("INFO", f"Existing JS checkpoint detected ({state}): {G}{BR}{len(checkpoint_results)}{RS} findings, progress {done}/{total}")
        print(f"  {DM}checkpoint:{RS} {checkpoint_path}")
        if _ask_yn("Resume from checkpoint and skip already analyzed JS?", "y"):
            resume_results = checkpoint_results
            resume_skip_urls = _result_url_set(checkpoint_results)

    redact_secrets = not _env_wants_raw_secrets()
    if redact_secrets:
        redact_secrets = _ask_yn("Redact secret values in reports/checkpoints?", "y")
    else:
        log("WARN", "Raw secret values enabled by BOUNTYFORGE_REDACT_SECRETS=0")
    if not redact_secrets:
        log("WARN", "Raw secret values will be written to local reports/checkpoints")

    # Filter live JS before spending time fetching, beautifying, and scanning.
    if _ask_yn("Filter JS files through httpx first before beautify/secrets?", "y"):
        httpx_input = os.path.join(output_dir, "js_candidates_for_analysis.txt")
        _write_lines(httpx_input, js_urls)
        log("TOOL", f"Running: {Y}cat {Path(httpx_input).name} | httpx -silent -mc 200{RS}")
        cmd = f"cat {shlex.quote(httpx_input)} | httpx -silent -mc 200 -threads 50"
        live_js = _run_pipe(cmd, timeout=300, label="httpx-js", show_live=True)
        if live_js:
            if limit and len(live_js) > limit:
                log("WARN", f"httpx returned {len(live_js)} live JS files; keeping first {limit}")
                live_js = live_js[:limit]
            live_js_file = os.path.join(output_dir, "js_live.txt")
            _write_lines(live_js_file, live_js)
            log("OK", f"Live JS files: {G}{BR}{len(live_js)}{RS} -> {CY}{live_js_file}{RS}")
            js_urls = live_js

    if resume_skip_urls:
        before_resume_filter = len(js_urls)
        js_urls = [url for url in js_urls if url not in resume_skip_urls]
        skipped_before_fetch = before_resume_filter - len(js_urls)
        if skipped_before_fetch:
            log("INFO", f"Resume mode: skipped {G}{BR}{skipped_before_fetch}{RS} already analyzed JS URLs before fetch")
        if not js_urls and resume_results:
            log("OK", f"Nothing left to fetch/analyze; saving reports from {G}{BR}{len(resume_results)}{RS} checkpoint findings")
            _apply_ai_triage(resume_results)
            section("SAVING REPORTS")
            json_path, html_path = save_report(resume_results, js_output, target, redact_secrets=redact_secrets)
            log("OK", f"Main JSON report -> {G}{json_path}{RS}")
            log("OK", f"HTML report      -> {G}{html_path}{RS}")
            log("OK", f"Checkpoint JSON  -> {G}{_js_checkpoint_file(js_output, target)}{RS}")
            return

    # Fetch JS files, reusing local cache when possible
    log("THREAD", f"Preparing {Y}{BR}{len(js_urls)}{RS} JS files with {Y}{BR}{fetch_threads}{RS} fetch threads")

    try:
        import urllib3
        urllib3.disable_warnings()
    except Exception:
        pass

    cached_js, missing_js = _read_cached_js(js_output, js_urls)
    use_cache = bool(cached_js)
    if cached_js:
        log("INFO", f"Cached JS available: {G}{BR}{len(cached_js)}{RS} files -> {CY}{Path(js_output) / 'fetched_js'}{RS}")
        use_cache = _ask_yn("Use cached fetched JS from previous runs?", "y")
    if not use_cache:
        cached_js = {}
        missing_js = js_urls

    js_contents = dict(cached_js)
    if missing_js:
        log("THREAD", f"Fetching {Y}{BR}{len(missing_js)}{RS} missing JS files with {Y}{BR}{fetch_threads}{RS} threads")
        fetcher = JSFetcher(threads=fetch_threads, timeout=15, retries=3)
        fetched_now = fetcher.fetch_all(missing_js)
        _write_cached_js(js_output, fetched_now)
        js_contents.update(fetched_now)
        log("OK", f"Fetched {G}{BR}{len(fetched_now)}{RS} / {len(missing_js)} missing JS files")
    log("OK", f"JS content ready: {G}{BR}{len(js_contents)}{RS} / {len(js_urls)} requested")

    if js_contents:

        # Beautify/deobfuscate first so secrets, endpoints, and DOM checks inspect readable code.
        if _ask_yn("Beautify/deobfuscate fetched JS before secrets/endpoints analysis?", "y"):
            aggressive_deobf = _ask_yn("Use aggressive static string-join cleanup? (can change formatting)", "n")
            default_deobf_items = min(1000, len(js_contents))
            max_deobf_items = _ask_int("Max JS files to beautify/deobfuscate (0=all)", default_deobf_items)
            max_deobf_items = None if max_deobf_items == 0 else max_deobf_items
            max_deobf_save = _ask_int("Max deobfuscated files to save", 500)
            max_deobf_save = 1000000 if max_deobf_save == 0 else max_deobf_save
            js_contents, _, changed_deobf, _ = _run_static_deobfuscation(
                js_contents,
                js_output,
                target,
                aggressive=aggressive_deobf,
                max_save=max_deobf_save,
                max_items=max_deobf_items,
            )
            log("OK", f"Beautify/deobfuscation complete: {G}{BR}{changed_deobf}{RS} transformed JS entries will be used for analysis")

        if _ask_yn("Mine hidden parameters from JavaScript variable/property names?", "y"):
            hidden_params = _extract_hidden_params_from_js(js_contents)
            if hidden_params:
                max_hidden_params = _ask_int("Max hidden params to keep", 80)
                max_hidden_params = None if max_hidden_params == 0 else max_hidden_params
                selected_params = hidden_params[:max_hidden_params] if max_hidden_params else hidden_params
                base_limit = _ask_int("Max base URLs for hidden-param probes", 30)
                base_limit = None if base_limit == 0 else base_limit
                base_urls = _hidden_param_base_urls(output_dir, limit=base_limit or 1000000)
                max_probe_urls = _ask_int("Max hidden-param URLs to generate", 1000)
                max_probe_urls = 1000000 if max_probe_urls == 0 else max_probe_urls
                generated_urls = _generate_hidden_param_urls(
                    selected_params,
                    base_urls,
                    max_params=len(selected_params),
                    max_urls=max_probe_urls,
                )
                post_templates = []
                if base_urls and _ask_yn("Generate POST form/JSON hidden-param templates?", "y"):
                    include_query_method = _ask_yn("Also generate experimental HTTP QUERY method templates?", "n")
                    per_param_base = 4 if include_query_method else 2
                    default_post_templates = min(1000, max(1, len(selected_params) * len(base_urls) * per_param_base))
                    max_post_templates = _ask_int("Max body-based hidden-param templates to generate", default_post_templates)
                    max_post_templates = 1000000 if max_post_templates == 0 else max_post_templates
                    post_templates = _generate_hidden_param_post_templates(
                        selected_params,
                        base_urls,
                        max_params=len(selected_params),
                        max_templates=max_post_templates,
                        include_query_method=include_query_method,
                    )
                hidden_paths = _write_hidden_param_files(
                    js_output,
                    target,
                    selected_params,
                    generated_urls,
                    post_templates=post_templates,
                )
                log("OK", f"Hidden params: {G}{BR}{len(selected_params)}{RS} -> {CY}{hidden_paths['params']}{RS}")
                log("OK", f"Hidden-param GET probe URLs: {G}{BR}{len(generated_urls)}{RS} -> {CY}{hidden_paths['get_urls']}{RS}")
                if post_templates:
                    log("OK", f"Hidden-param POST templates: {G}{BR}{len(post_templates)}{RS} -> {CY}{hidden_paths['post_templates']}{RS}")
                    log("OK", f"POST curl helpers: {CY}{hidden_paths['post_form_curl']}{RS} and {CY}{hidden_paths['post_json_curl']}{RS}")
                    if any(item.get("method") == "QUERY" for item in post_templates):
                        log("OK", f"HTTP QUERY method helpers: {CY}{hidden_paths['query_curl']}{RS}")
                log("OK", f"Hidden-param testing notes: {CY}{hidden_paths['notes']}{RS}")
                if generated_urls and _ask_yn("Check hidden-param reflections with benign marker?", "n"):
                    reflection_limit = _ask_int("Max hidden-param URLs to request", min(200, len(generated_urls)))
                    reflection_limit = len(generated_urls) if reflection_limit == 0 else reflection_limit
                    reflection_path = Path(js_output) / f"hidden_param_reflections_{_safe_target_name(target)}.txt"
                    reflections = _check_hidden_param_reflections(generated_urls, reflection_path, limit=reflection_limit)
                    log("OK", f"Hidden-param reflections: {G}{BR}{len(reflections)}{RS} -> {CY}{reflection_path}{RS}")
            else:
                log("INFO", "No high-signal hidden parameters found in fetched JavaScript")

        analyzer = JSAnalyzer(
            enable_deobfuscation=False,
            enable_sourcemaps=True,
            enable_dom_xss=True,
            enable_takeover=True,
        )
        all_results = _analyze_js_parallel_checkpoint(
            analyzer,
            js_contents,
            threads=analyze_threads,
            js_output=js_output,
            target=target,
            redact_secrets=redact_secrets,
            initial_results=resume_results,
            skip_urls=resume_skip_urls,
        )

        source_maps = _collect_source_map_urls(all_results)
        if source_maps:
            log("INFO", f"Source maps discovered: {CY}{BR}{len(source_maps)}{RS}")
            if _ask_yn("Extract source maps and analyze recovered source?", "y"):
                sm_limit = _ask_int("Max source maps to extract (0=all)", min(20, len(source_maps)))
                sm_limit = None if sm_limit == 0 else sm_limit
                recovered_results, _ = _extract_and_analyze_sourcemaps(
                    all_results,
                    js_output,
                    target,
                    analyzer,
                    threads=analyze_threads,
                    limit=sm_limit,
                )
                if recovered_results:
                    all_results.extend(recovered_results)
                    _write_js_checkpoint(all_results, js_output, target, redact_secrets=redact_secrets)

        verbose = _ask_yn("Show verbose output?", "y")
        print_results(all_results, verbose=verbose)
        if use_hacktricks and hacktricks_kb:
            endpoints = sorted(set(ep for r in all_results for ep in r.get("endpoints", [])))
            frameworks = sorted(set(fw.get("name", "") for r in all_results for fw in r.get("frameworks", []) if fw.get("name")))
            _hacktricks_auto_suggest(
                hacktricks_kb,
                endpoints=endpoints,
                frameworks=frameworks,
                results=all_results,
                output_dir=output_dir,
            )

            # Exploit indicator engine
        if _ask_yn("Run Exploit Engine (IDOR/JWT/SSRF/GraphQL/Proto Pollution)?", "y"):
            section("EXPLOIT ENGINE (Zero-Day Hunter)")
            # Extract base URL from the first JS URL for PoC generation
            first_url = list(js_contents.keys())[0] if js_contents else ""
            try:
                from urllib.parse import urlparse
                parsed = urlparse(first_url)
                base_url = f"{parsed.scheme}://{parsed.netloc}" if parsed.netloc else "https://target.com"
            except Exception:
                base_url = "https://target.com"

            engine = ExploitEngine(base_url=base_url)
            log("THREAD", f"Scanning {CY}{BR}{len(js_contents)}{RS} JS files for exploitable patterns...")
            exploit_findings = engine.scan_all(js_contents)
            summary = summarize_findings(exploit_findings)

            if exploit_findings:
                log("VULN", f"Found {R}{BR}{summary['total']}{RS} exploit indicators "
                    f"({R}{BR}{summary['critical']}{RS} critical, "
                    f"{R}{summary['high']}{RS} high, "
                    f"{Y}{summary['medium']}{RS} medium, "
                    f"{DM}{summary['low']}{RS} low)")
                print(f"  {DM}Unique files affected: {summary['unique_files']}{RS}")
                print(f"  {DM}Vulnerability types: {', '.join(summary['by_type'].keys())}{RS}")

                # Print findings grouped by severity
                sev_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
                from .display import SEVERITY_COLOR
                for sev in sev_order:
                    sev_findings = [f for f in exploit_findings if f.severity == sev]
                    if not sev_findings:
                        continue
                    sc = SEVERITY_COLOR.get(sev, "")
                    print(f"\n  {sc}{'-'*4} {sev} ({len(sev_findings)}) {'-'*4}{RS}")
                    seen_titles = set()
                    for f in sev_findings:
                        # Deduplicate by title+file for display
                        dedup_key = f"{f.title}|{f.file}"
                        if dedup_key in seen_titles:
                            continue
                        seen_titles.add(dedup_key)
                        title = _ascii_safe(f.title)
                        evidence = _ascii_safe(f.evidence)
                        poc = _ascii_safe(f.poc)
                        print(f"    {sc}{BR}[{sev[:4]}]{RS} "
                              f"{Y}{f.vuln_type:<25}{RS} "
                              f"{W}{title[:55]}{RS}")
                        print(f"           {DM}File: {f.file}  Line: {f.line}  "
                              f"Confidence: {f.confidence}{RS}")
                        if verbose:
                            print(f"           {DM}Evidence: {evidence[:120]}{RS}")
                            if f.poc:
                                poc_first = poc.strip().split('\n')[0][:100]
                                print(f"           {CY}PoC: {poc_first}{RS}")

                # Save exploit findings
                exploit_dicts = findings_to_dicts(exploit_findings)
            else:
                log("OK", f"{G}No exploit indicators found - clean JS code{RS}")
                exploit_dicts = []
        else:
            exploit_dicts = []

        _apply_ai_triage(all_results)
        section("SAVING REPORTS")
        Path(js_output).mkdir(parents=True, exist_ok=True)
        json_path, html_path = save_report(all_results, js_output, target, redact_secrets=redact_secrets)
        log("OK", f"Main JSON report -> {G}{json_path}{RS}")
        log("OK", f"HTML report      -> {G}{html_path}{RS}")
        log("OK", f"Checkpoint JSON  -> {G}{_js_checkpoint_file(js_output, target)}{RS}")
        log("OK", f"Fetch cache      -> {G}{Path(js_output) / 'fetched_js'}{RS}")
        if use_hacktricks and hacktricks_kb:
            _run_hacktricks_plan(json_path, DEFAULT_KB_PATH, "~/hacktricks/src", auto_rebuild=False)

        # Save exploit engine results separately
        if exploit_dicts:
            import json
            exploit_path = os.path.join(js_output, f"exploit_findings_{target}.json")
            with open(exploit_path, "w") as ef:
                json.dump({
                    "tool": "BountyForge v3.0 - Exploit Engine",
                    "target": target,
                    "summary": summarize_findings(exploit_findings) if exploit_findings else {},
                    "findings": exploit_dicts,
                }, ef, indent=2, default=str)
            log("OK", f"Exploit report -> {G}{exploit_path}{RS} ({len(exploit_dicts)} findings)")


def step_complete(ctx):
    """Final step: summary."""
    output_dir = ctx["output_dir"]

    section("COMPLETE")
    log("OK", f"{G}{BR}BountyForge v2.3 recon pipeline finished!{RS}")
    log("INFO", f"All results saved to: {CY}{output_dir}/{RS}")

    # Show all output files
    section("OUTPUT FILES")
    for f in sorted(Path(output_dir).glob("*.txt")):
        count = _count_lines(str(f))
        if count > 0:
            color = G
            if "secret" in f.name.lower():
                color = R
            elif "auth" in f.name.lower() or "admin" in f.name.lower():
                color = Y
            elif "api" in f.name.lower() or "order" in f.name.lower():
                color = M
            log("INFO", f"  {color}{f.name:<45}{RS} {color}{BR}{count:>6}{RS} lines")

    # Next steps
    section("NEXT STEPS")
    print(f"""
  {CY}# Test API endpoints:{RS}
  {W}head -30 {output_dir}/api_endpoints_clean.txt | httpx -status-code -title -silent -threads 10{RS}

  {CY}# Test Auth endpoints:{RS}
  {W}head -30 {output_dir}/auth_endpoints_clean.txt | httpx -status-code -title -silent -threads 10{RS}

  {CY}# XSS Testing:{RS}
  {W}cat {output_dir}/param_urls_clean.txt | qsreplace '"\\><img src=x onerror=alert(1)>' | httpx -silent -mc 200{RS}

  {CY}# SQLi Testing:{RS}
  {W}cat {output_dir}/param_urls_clean.txt | qsreplace "' OR 1=1--" | httpx -silent -mc 200{RS}

  {CY}# SSRF Testing:{RS}
  {W}cat {output_dir}/param_urls_clean.txt | qsreplace 'http://169.254.169.254/latest/meta-data/' | httpx -silent -mc 200{RS}

  {CY}# Search local HackTricks methodology:{RS}
  {W}python3 bountyforge search ssrf{RS}

  {CY}# Generate HackTricks attack plan from latest report:{RS}
  {W}python3 bountyforge plan{RS}

  {CY}# Open HackTricks Intelligence menu:{RS}
  {W}python3 bountyforge menu{RS}
""")


# ------------------------------------------------------------
# MAIN (with back navigation)
# ------------------------------------------------------------

def _populate_ctx_from_existing(ctx, output_dir):
    """Pre-populate ctx keys from existing files so skipped steps don't crash later ones."""
    ctx["project_name"] = ctx.get("project_name", os.path.basename(output_dir))
    ctx["output_dir"] = output_dir

    # File references that steps set in ctx
    file_keys = {
        "subdomains_file": "subdomains.txt",
        "naabu_file":      "naabu_ports.txt",
        "live_hosts_file": "live_hosts.txt",
        "live_urls_file":  "live_urls.txt",
    }
    for key, filename in file_keys.items():
        filepath = os.path.join(output_dir, filename)
        if Path(filepath).exists():
            ctx[key] = filepath
        elif key not in ctx:
            ctx[key] = filepath  # set path even if doesn't exist


def _build_arg_parser():
    """Build non-interactive CLI for repeatable JS analysis workflows."""
    parser = argparse.ArgumentParser(
        prog="bountyforge",
        description="Advanced authorized bug bounty JavaScript analyzer",
    )
    parser.add_argument("command", nargs="?", choices=["search", "plan", "method", "bypass", "stats", "topics", "menu", "hypotheses", "account-compare", "portswigger-stats", "portswigger-search", "portswigger-patterns", "portswigger-recommend", "burp-import", "burp-mcp-sync", "burp-stats", "cve-build", "cve-search", "cve-stats"],
                        help="Simple HackTricks command wrapper")
    parser.add_argument("command_args", nargs="*", help="Arguments for simple wrappers")
    parser.add_argument("-t", "--target", default="target", help="Target label/domain for report names")
    parser.add_argument("-jf", "--js-file", help="File containing JavaScript URLs")
    parser.add_argument("-uf", "--url-file", help="File containing URLs; .js URLs are extracted")
    parser.add_argument("-o", "--output", default="results", help="Output directory")
    parser.add_argument("-T", "--threads", type=int, default=20, help="Fetcher/analyzer thread count")
    parser.add_argument("-to", "--timeout", type=int, default=15, help="HTTP timeout in seconds")
    parser.add_argument("-l", "--limit", type=int, default=500, help="Max JS files to analyze; 0 means all")
    parser.add_argument("--retries", type=int, default=3, help="HTTP retry count")
    parser.add_argument("--deobfuscate", action="store_true", help="Run deobfuscation before analysis")
    parser.add_argument("--aggressive-deobf", action="store_true", help="Enable aggressive deobfuscation")
    parser.add_argument("--check-cors", action="store_true", help="Check loaded URLs for CORS misconfiguration")
    parser.add_argument("--skip-xss", action="store_true", help="Disable DOM XSS source/sink analysis")
    parser.add_argument("--skip-sourcemaps", action="store_true", help="Disable source map detection")
    parser.add_argument("--extract-sourcemaps", action="store_true", help="Extract discovered .js.map files with sourcemapper and analyze recovered source")
    parser.add_argument("--sourcemap-limit", type=int, default=20, help="Max source maps to extract when --extract-sourcemaps is used; 0 means all")
    parser.add_argument("--sourcemap-timeout", type=int, default=120, help="Timeout per source-map extraction in seconds")
    parser.add_argument("--skip-takeover", action="store_true", help="Disable takeover indicator checks")
    parser.add_argument("--stealth", action="store_true", help="Use browser-like randomized headers and delays")
    parser.add_argument("--proxy-file", help="Proxy list for authorized testing")
    parser.add_argument("--rate-limit", type=float, default=0, help="Max JS fetches per second; 0 means unlimited")
    parser.add_argument("--delay-min", type=float, default=0, help="Minimum per-request delay in stealth mode")
    parser.add_argument("--delay-max", type=float, default=0, help="Maximum per-request delay in stealth mode")
    parser.add_argument("--insecure", action="store_true", help="Disable TLS verification for lab/broken targets")
    parser.add_argument("--verbose", action="store_true", help="Print detailed findings")
    parser.add_argument("--no-exploit-engine", action="store_true", help="Skip exploit-indicator pattern checks")
    parser.add_argument("--no-redact-secrets", action="store_true", help="Save raw secrets in reports")
    parser.add_argument("--ai-triage", nargs="?", const=ai_triage.DEFAULT_URL, default="",
                        help="Label secret findings with the BountyForge triage model at this OpenAI-compatible URL "
                             f"(default {ai_triage.DEFAULT_URL}); use a server you control")
    parser.add_argument("--ai-triage-model", default="", help=f"Model name on the triage server (default {ai_triage.DEFAULT_MODEL})")
    parser.add_argument("--check-tools", action="store_true", help="Show external tool availability and exit")
    parser.add_argument("--hacktricks-path", default="~/hacktricks/src", help="Path to HackTricks src or repo root")
    parser.add_argument("--methodology-list", action="store_true", help="List local HackTricks category coverage")
    parser.add_argument("--methodology-audit", action="store_true", help="List local HackTricks top folders and subfolder coverage")
    parser.add_argument("--methodology-category", help="List local HackTricks pages under a category/subfolder")
    parser.add_argument("--methodology-search", help="Search local HackTricks page titles and paths")
    parser.add_argument("--methodology-topic", choices=sorted(TOPIC_PLAYBOOKS), help="Print an authorized testing playbook")
    parser.add_argument("--no-methodology-report", action="store_true", help="Do not save methodology recommendations after analysis")
    parser.add_argument("--kb-build", action="store_true", help="Build full local HackTricks KB index with pages, snippets, and images")
    parser.add_argument("--kb-file", default=DEFAULT_KB_PATH, help="HackTricks KB JSON path")
    parser.add_argument("--kb-stats", action="store_true", help="Show full HackTricks KB statistics")
    parser.add_argument("--kb-topics", nargs="?", const="", help="Show extracted HackTricks topic map, optionally filtered")
    parser.add_argument("--kb-search", help="Search the full HackTricks KB index")
    parser.add_argument("--kb-plan", help="Generate a HackTricks-driven attack plan from a BountyForge JSON report")
    parser.add_argument("--use-hacktricks", action="store_true", help="Activate HackTricks intelligence, auto-suggestions, and stale KB rebuild checks")
    parser.add_argument("--portswigger-file", default=str(DEFAULT_PORTSWIGGER_DATA_PATH), help="PortSwigger Academy lab metadata JSON path")
    parser.add_argument("--portswigger-patterns-file", default=str(DEFAULT_PORTSWIGGER_PATTERNS_PATH), help="Derived PortSwigger solution-pattern JSON path")
    parser.add_argument("--cve-kb-file", default=DEFAULT_CVE_KB_PATH, help="CVE KB JSON path")
    parser.add_argument("--cvelist-path", default="~/cvelistV5/cves", help="Path to local cvelistV5/cves directory")
    parser.add_argument("--local-cves-path", default="~/CVEs", help="Path to local CVE writeup/PoC repository")
    parser.add_argument("--no-cve-ocr", action="store_true", help="Skip OCR/SVG text extraction for local CVE images")
    parser.add_argument("--burp-include-responses", action="store_true", help="When importing Burp XML, save response bodies in burp_requests.jsonl")
    parser.add_argument("--burp-max-response-chars", type=int, default=200000, help="Max response chars per Burp item when --burp-include-responses is used")
    parser.add_argument("--proxy-jar", default="", help="Path to Burp MCP mcp-proxy.jar for burp-mcp-sync")
    parser.add_argument("--burp-profile", choices=("auto", "wsl", "kali"), default="auto",
                        help="Burp MCP runtime profile; auto detects WSL or native Kali/Linux")
    parser.add_argument("--sse-url", default="http://127.0.0.1:9876", help="Burp MCP SSE URL for burp-mcp-sync")
    parser.add_argument("--mcp-page-size", type=int, default=50, help="Burp MCP history page size")
    parser.add_argument("--mcp-max-items", type=int, default=500, help="Max Burp MCP history items to sync")
    parser.add_argument("--mcp-regex", default="", help="Optional regex filter for Burp MCP HTTP history")
    parser.add_argument("--burp-target", default="", help="Only sync this domain and its subdomains (for example example.test)")
    parser.add_argument("--burp-host-regex", default="", help="Keep only parsed Burp requests whose Host header matches this regex")
    parser.add_argument("--java-cmd", default="", help="Java command for the MCP proxy (auto: java.exe on WSL, java on Kali/Linux)")
    parser.add_argument("--account-max-records", type=int, default=5000, help="Max records per account folder for account-compare")
    return parser



def _run_portswigger_command(args):
    """Handle PortSwigger Academy lab metadata commands."""
    if args.command not in {"portswigger-stats", "portswigger-search", "portswigger-patterns", "portswigger-recommend"}:
        return False
    try:
        academy = load_academy(args.portswigger_file)
    except Exception as exc:
        log("ERROR", f"Could not load PortSwigger Academy data: {exc}")
        return True

    query = " ".join(args.command_args).strip()
    patterns = None
    try:
        patterns = load_solution_patterns(args.portswigger_patterns_file)
    except Exception:
        patterns = None

    if args.command == "portswigger-stats":
        stats = academy_stats(academy)
        section("PORTSWIGGER ACADEMY STATS")
        print(f"  Source: {CY}{stats.get('source')}{RS}")
        print(f"  Captured: {DM}{stats.get('captured_at')}{RS}")
        print(f"  Categories: {G}{stats.get('categories')}{RS}")
        print(f"  Labs indexed: {G}{stats.get('labs')}{RS}")
        print(f"  Difficulty: {stats.get('difficulty')}")
        if patterns:
            pst = solution_pattern_stats(patterns)
            print(f"  Solution patterns: {G}{pst.get('solutions_read')}/{pst.get('labs')}{RS} labs read")
        print(f"\n  {BR}Category coverage{RS}")
        for row in stats.get("category_counts", []):
            print(f"  {row['title']:<45} {row['count']:>3}")
        return True

    if args.command == "portswigger-search":
        if not query:
            query = _ask("Search PortSwigger Academy labs", "xss")
        rows = search_labs(academy, query, limit=30)
        section("PORTSWIGGER ACADEMY SEARCH")
        print(f"  Query: {CY}{query}{RS}")
        if not rows:
            print(f"  {Y}No matching PortSwigger labs found.{RS}")
        else:
            print(render_lab_rows(rows))
        return True

    if args.command == "portswigger-patterns":
        if not query:
            query = _ask("Search PortSwigger solution patterns", "blind sql")
        section("PORTSWIGGER SOLUTION PATTERNS")
        print(f"  Query: {CY}{query}{RS}")
        if not patterns:
            print(f"  {Y}Solution pattern data not available.{RS}")
            return True
        rows = search_solution_patterns(patterns, query, limit=30)
        if not rows:
            print(f"  {Y}No matching solution patterns found.{RS}")
        else:
            print(render_solution_pattern_rows(rows))
        return True

    target = query or "."
    rows = recommend_from_artifacts(academy, target, limit=12)
    section("PORTSWIGGER ACADEMY RECOMMENDATIONS")
    print(f"  Artifact folder/file: {CY}{target}{RS}")
    if not rows:
        print(f"  {Y}No strong PortSwigger lab patterns matched the current artifacts.{RS}")
        return True
    for idx, rec in enumerate(rows, 1):
        print(f"\n  {G}{idx:02d}.{RS} {BR}{rec['category']}{RS}  score {rec['score']}  labs {rec['lab_count']}")
        print(f"      cues: {', '.join(rec['evidence_cues'])}")
        print(f"      topic: {rec['topic_url']}")
        for lab in rec.get("sample_labs", [])[:3]:
            print(f"      - {lab.get('difficulty')}: {lab.get('title')}")
    return True


def _portswigger_menu():
    """Interactive PortSwigger Academy helper."""
    section("PORTSWIGGER ACADEMY")
    print(f"  {G}1{RS}) Search labs")
    print(f"  {G}2{RS}) Recommend from BountyForge artifacts")
    print(f"  {G}3{RS}) Search solution patterns")
    print(f"  {G}4{RS}) Stats")
    print(f"  {G}0{RS}) Back")
    choice = _ask("Choice", "1").strip()
    dummy = argparse.Namespace(
        command="portswigger-search",
        command_args=[],
        portswigger_file=str(DEFAULT_PORTSWIGGER_DATA_PATH),
        portswigger_patterns_file=str(DEFAULT_PORTSWIGGER_PATTERNS_PATH),
    )
    if choice == "1":
        dummy.command = "portswigger-search"
        dummy.command_args = [_ask("Search PortSwigger Academy labs", "xss")]
        _run_portswigger_command(dummy)
    elif choice == "2":
        dummy.command = "portswigger-recommend"
        dummy.command_args = [_ask_file("BountyForge output folder or artifact file", ".", must_exist=True)]
        _run_portswigger_command(dummy)
    elif choice == "3":
        dummy.command = "portswigger-patterns"
        dummy.command_args = [_ask("Search solution patterns", "blind sql")]
        _run_portswigger_command(dummy)
    elif choice == "4":
        dummy.command = "portswigger-stats"
        _run_portswigger_command(dummy)


def _run_methodology_cli(args):
    """Handle methodology-only commands. Returns True when handled."""
    if not (
        args.methodology_list
        or args.methodology_audit
        or args.methodology_category
        or args.methodology_search
        or args.methodology_topic
    ):
        return False

    try:
        root, pages = build_hacktricks_index(args.hacktricks_path)
    except Exception as exc:
        log("ERROR", str(exc))
        return True

    if args.methodology_list:
        section("HACKTRICKS COVERAGE")
        log("INFO", f"Source: {CY}{root}{RS}")
        log("INFO", f"Markdown pages indexed: {G}{BR}{len(pages)}{RS}")
        for category, count in category_counts(pages).items():
            print(f"  {category:<40} {count:>4}")

    if args.methodology_audit:
        section("HACKTRICKS FULL AUDIT")
        log("INFO", f"Source: {CY}{root}{RS}")
        log("INFO", f"Markdown pages indexed: {G}{BR}{len(pages)}{RS}")
        print(f"\n  {BR}Top-level folders{RS}")
        for category, count in category_counts(pages).items():
            print(f"  {category:<45} {count:>4}")
        print(f"\n  {BR}Subfolder coverage{RS}")
        for category, count in subcategory_counts(pages, depth=2).items():
            print(f"  {category:<60} {count:>4}")

    if args.methodology_category:
        section("HACKTRICKS CATEGORY")
        print(f"  Category: {CY}{args.methodology_category}{RS}")
        matches = pages_in_category(pages, args.methodology_category, limit=200)
        if not matches:
            print(f"  {Y}No local HackTricks pages found for that category/subfolder{RS}")
        for page in matches:
            print(f"  {G}-{RS} {page.title}")
            print(f"    {DM}{root / page.path}{RS}")

    if args.methodology_search:
        section("HACKTRICKS SEARCH")
        print(f"  Query: {CY}{args.methodology_search}{RS}")
        matches = search_pages(pages, args.methodology_search, limit=30)
        if not matches:
            print(f"  {Y}No matching local HackTricks pages found{RS}")
        for page in matches:
            print(f"  {G}-{RS} {page.title}")
            print(f"    {DM}{root / page.path}{RS}")

    if args.methodology_topic:
        section("METHODOLOGY TOPIC")
        print(render_topic(args.methodology_topic, pages=pages, root=root, limit=20))

    return True


def _run_simple_hacktricks_command(args):
    """Handle short commands: search/plan/method/bypass/stats/menu/hypotheses."""
    if not args.command:
        return False
    query = " ".join(args.command_args).strip()
    if _run_burp_command(args):
        return True
    if _run_cve_command(args):
        return True
    if _run_portswigger_command(args):
        return True
    if args.command == "hypotheses":
        _run_hypotheses_command(query or ".", args.kb_file, args.hacktricks_path, args.cve_kb_file)
        return True
    if args.command == "account-compare":
        account_a = args.command_args[0] if len(args.command_args) >= 1 else ""
        account_b = args.command_args[1] if len(args.command_args) >= 2 else ""
        _run_account_compare_command(account_a, account_b, args.output, args.account_max_records)
        return True
    if args.command == "search":
        _run_hacktricks_search(query, args.kb_file, args.hacktricks_path, auto_rebuild=True)
        return True
    if args.command == "plan":
        report = query
        _run_hacktricks_plan(report, args.kb_file, args.hacktricks_path, auto_rebuild=True)
        return True
    if args.command == "method":
        topic = query or "web"
        if topic in TOPIC_PLAYBOOKS:
            try:
                root, pages = build_hacktricks_index(args.hacktricks_path)
                section("METHODOLOGY TOPIC")
                print(render_topic(topic, pages=pages, root=root, limit=20))
            except Exception as exc:
                log("ERROR", str(exc))
        else:
            _run_hacktricks_search(f"{topic} methodology", args.kb_file, args.hacktricks_path, auto_rebuild=True)
        return True
    if args.command == "bypass":
        topic = query or _ask("Bypass topic", "xss")
        _run_hacktricks_search(f"{topic} bypass filter evasion", args.kb_file, args.hacktricks_path, auto_rebuild=True)
        return True
    if args.command == "stats":
        _show_hacktricks_stats(args.kb_file, args.hacktricks_path, auto_rebuild=True)
        return True
    if args.command == "topics":
        _show_hacktricks_topics(args.kb_file, args.hacktricks_path, query=query, auto_rebuild=True)
        return True
    if args.command == "menu":
        _hacktricks_menu(args.kb_file, args.hacktricks_path)
        return True
    return False


def _run_burp_command(args):
    """Handle Burp Suite artifact import and inspection commands."""
    if args.command not in {"burp-import", "burp-mcp-sync", "burp-stats"}:
        return False

    output_dir = os.path.expanduser(args.output)
    if args.command == "burp-import":
        xml_path = args.command_args[0] if args.command_args else ""
        if not xml_path:
            xml_path = _ask_file("Burp HTTP history XML file", "", must_exist=True)
        if not xml_path:
            log("ERROR", "Burp XML file is required")
            return True
        section("BURP IMPORT")
        if args.burp_include_responses:
            log("WARN", "Response bodies will be saved locally in burp_requests.jsonl")
        try:
            summary = import_burp_xml(
                xml_path,
                output_dir,
                include_responses=args.burp_include_responses,
                max_response_chars=max(0, args.burp_max_response_chars),
            )
        except Exception as exc:
            log("ERROR", str(exc))
            return True
        log("OK", f"Imported {G}{summary['total_requests']}{RS} Burp requests -> {G}{output_dir}{RS}")
        for filename, count in summary.get("files", {}).items():
            print(f"  {CY}{filename:<32}{RS} {count:>7}")
        print(f"\n  {W}Next:{RS} python3 bountyforge hypotheses {shlex.quote(output_dir)}")
        return True

    if args.command == "burp-mcp-sync":
        proxy_jar = args.proxy_jar or (args.command_args[0] if args.command_args else "")
        if not proxy_jar:
            proxy_jar = _default_burp_proxy_jar(args.burp_profile)
        runtime_profile, java_cmd = _resolve_burp_runtime(
            args.burp_profile, proxy_jar, args.java_cmd
        )
        section("BURP MCP SYNC")
        log("INFO", f"Runtime profile: {CY}{runtime_profile}{RS}")
        log("INFO", f"SSE URL: {CY}{args.sse_url}{RS}")
        log("INFO", f"Proxy jar: {CY}{proxy_jar}{RS}")
        log("INFO", f"Java command: {CY}{java_cmd}{RS}")
        if args.burp_target:
            log("INFO", f"Target filter: {CY}{args.burp_target}{RS} (includes subdomains)")
        if args.burp_include_responses:
            log("WARN", "Response bodies will be saved locally in burp_requests.jsonl")
        try:
            summary = sync_burp_mcp(
                proxy_jar=proxy_jar,
                sse_url=args.sse_url,
                output_dir=output_dir,
                page_size=max(1, args.mcp_page_size),
                max_items=max(1, args.mcp_max_items),
                regex=args.mcp_regex,
                include_responses=args.burp_include_responses,
                max_response_chars=max(0, args.burp_max_response_chars),
                java_cmd=java_cmd,
                host_regex=args.burp_host_regex,
                target=args.burp_target,
            )
        except Exception as exc:
            log("ERROR", str(exc))
            print(f"  {DM}Check Burp MCP is Enabled and use --sse-url http://127.0.0.1:9876 for your current setup.{RS}")
            return True
        log("OK", f"Synced {G}{summary['total_requests']}{RS} parsed Burp requests -> {G}{output_dir}{RS}")
        if summary.get("truncated_mcp_records"):
            log(
                "WARN",
                f"Recovered {summary['truncated_mcp_records']} requests from Burp MCP's 5,000-character response truncation",
            )
        if summary["total_requests"] == 0:
            log("WARN", "MCP connected, but no proxy history items were parsed. Browse traffic through Burp, then run again.")
            print(f"  {DM}Raw MCP output saved: {Path(output_dir).expanduser() / 'burp_mcp_history_raw.txt'}{RS}")
        for filename, count in summary.get("files", {}).items():
            print(f"  {CY}{filename:<32}{RS} {count:>7}")
        print(f"\n  {W}Next:{RS} python3 bountyforge hypotheses {shlex.quote(output_dir)}")
        return True

    summary_path = Path(output_dir).expanduser() / "burp_summary.json"
    section("BURP STATS")
    if not summary_path.exists():
        log("WARN", f"No Burp summary found at {summary_path}")
        print(f"  {DM}Run: python3 bountyforge burp-import burp_history.xml -o {output_dir}{RS}")
        return True
    try:
        summary = json.loads(summary_path.read_text(encoding="utf-8", errors="ignore"))
    except Exception as exc:
        log("ERROR", f"Could not read {summary_path}: {exc}")
        return True
    log("INFO", f"Requests: {G}{summary.get('total_requests', 0)}{RS}")
    print(f"  Methods: {summary.get('methods', {})}")
    print(f"  Statuses: {summary.get('statuses', {})}")
    for filename, count in summary.get("files", {}).items():
        print(f"  {CY}{filename:<32}{RS} {count:>7}")
    return True


def _is_wsl_runtime():
    """Return True when BountyForge is running inside WSL."""
    if os.environ.get("WSL_DISTRO_NAME") or os.environ.get("WSL_INTEROP"):
        return True
    try:
        return "microsoft" in Path("/proc/version").read_text(
            encoding="utf-8", errors="ignore"
        ).lower()
    except OSError:
        return False


def _resolve_burp_runtime(profile="auto", proxy_jar="", java_cmd=""):
    """Choose a portable Burp MCP profile and Java executable."""
    selected = profile
    if selected == "auto":
        jar = str(proxy_jar or "")
        selected = "wsl" if _is_wsl_runtime() or jar.startswith("/mnt/") else "kali"
    resolved_java = java_cmd or ("java.exe" if selected == "wsl" else "java")
    return selected, resolved_java


def _default_burp_proxy_jar(profile="auto"):
    """Find the Burp MCP proxy jar in common local install/export locations."""
    wsl_candidates = [
        "/mnt/c/Users/Romil/Downloads/mcp-proxy.jar",
        "/mnt/c/Users/Romil/Downloads/andorid/mcp-proxy.jar",
    ]
    kali_candidates = [
        "/media/sf_kali/mcp-proxy.jar",
        os.path.expanduser("~/Downloads/mcp-proxy.jar"),
    ]
    if profile == "kali":
        candidates = kali_candidates
    elif profile == "wsl":
        candidates = wsl_candidates
    else:
        candidates = (wsl_candidates + kali_candidates) if _is_wsl_runtime() else (kali_candidates + wsl_candidates)
    for candidate in candidates:
        if Path(candidate).expanduser().exists():
            return candidate
    return candidates[0]


def _run_kb_cli(args):
    """Handle full HackTricks knowledge-base commands."""
    if not (args.kb_build or args.kb_stats or args.kb_topics is not None or args.kb_search or args.kb_plan):
        return False

    if args.kb_build:
        section("HACKTRICKS KB BUILD")
        log("INFO", f"Source: {CY}{os.path.expanduser(args.hacktricks_path)}{RS}")
        previous_kb = None
        kb_path = _kb_json_path(args.kb_file)
        if kb_path.exists():
            try:
                previous_kb = load_kb(kb_path)
            except Exception:
                previous_kb = None
        kb = build_knowledge_base(
            args.hacktricks_path,
            previous_kb=previous_kb,
            progress=_kb_build_progress,
        )
        out = save_kb(kb, args.kb_file)
        stats = kb["stats"]
        log("OK", f"KB saved -> {G}{out}{RS}")
        log("INFO", f"Pages: {G}{stats['pages']}{RS} | Images: {G}{stats['images']}{RS} | Code blocks: {G}{stats['code_blocks']}{RS} | Snippet cues: {G}{stats['payload_snippets']}{RS}")
        log("INFO", f"Chunks: {G}{stats.get('chunks', 0)}{RS} | Steps: {G}{stats.get('methodology_steps', 0)}{RS} | Prereqs: {G}{stats.get('prerequisites', 0)}{RS} | Chains: {G}{stats.get('chains', 0)}{RS}")
        log("INFO", f"Reused unchanged: {G}{stats.get('pages_reused', 0)} pages{RS} | {G}{stats.get('images_reused', 0)} images/OCR assets{RS}")
        return True

    kb = _ensure_hacktricks_kb(args.kb_file, args.hacktricks_path, auto_rebuild=args.use_hacktricks)
    if not kb:
        return True

    if args.kb_stats:
        _show_hacktricks_stats(args.kb_file, args.hacktricks_path, auto_rebuild=args.use_hacktricks)

    if args.kb_topics is not None:
        _show_hacktricks_topics(args.kb_file, args.hacktricks_path, query=args.kb_topics, auto_rebuild=args.use_hacktricks)

    if args.kb_search:
        _run_hacktricks_search(args.kb_search, args.kb_file, args.hacktricks_path, auto_rebuild=args.use_hacktricks)

    if args.kb_plan:
        _run_hacktricks_plan(args.kb_plan, args.kb_file, args.hacktricks_path, auto_rebuild=args.use_hacktricks)

    return True


def _extract_url_token(line):
    """Extract the first URL from a raw line or httpx-style output."""
    match = re.search(r'https?://[^\s\]\)\'"<>]+', line)
    if not match:
        return ""
    return match.group(0).rstrip(".,;")


def _load_cli_urls(args):
    """Load JS URLs from --js-file or extract them from --url-file."""
    source = args.js_file or args.url_file
    if not source:
        raise ValueError("Provide --js-file or --url-file for non-interactive analysis.")

    path = Path(os.path.expanduser(source))
    if not path.exists():
        raise ValueError(f"Input file not found: {path}")

    urls = []
    seen = set()
    for raw in path.read_text(errors="replace").splitlines():
        url = _extract_url_token(raw.strip())
        if not url:
            continue
        if args.url_file and not re.search(r'\.js(?:[?#]|$)', url, re.I):
            continue
        if url not in seen:
            seen.add(url)
            urls.append(url)

    if args.limit and args.limit > 0:
        urls = urls[:args.limit]
    return urls


def _run_cli_analysis(args):
    """Run advanced non-interactive JS analysis."""
    banner()
    available = step_tool_check()
    if args.check_tools:
        return 0

    if args.no_redact_secrets:
        log("WARN", "Raw secret values will be written to reports because --no-redact-secrets was used")
    if args.insecure:
        log("WARN", "TLS verification disabled because --insecure was used")

    try:
        js_urls = _load_cli_urls(args)
    except ValueError as exc:
        log("ERROR", str(exc))
        return 2

    if not js_urls:
        log("WARN", "No JavaScript URLs found in the input file")
        return 1

    output_dir = os.path.expanduser(args.output)
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    js_output = os.path.join(output_dir, "js_analysis")
    Path(js_output).mkdir(parents=True, exist_ok=True)

    section("ADVANCED JS ANALYSIS")
    log("INFO", f"Target: {CY}{args.target}{RS}")
    log("INFO", f"JS URLs loaded: {CY}{BR}{len(js_urls)}{RS}")
    log("INFO", f"Output: {CY}{js_output}{RS}")
    hacktricks_kb = None
    if args.use_hacktricks:
        hacktricks_kb = _ensure_hacktricks_kb(args.kb_file, args.hacktricks_path, auto_rebuild=True)
        if hacktricks_kb:
            print(f"  {G}[*] HackTricks Intelligence Activated{RS}")

    fetcher = JSFetcher(
        threads=max(1, args.threads),
        timeout=max(1, args.timeout),
        retries=max(0, args.retries),
        rate_limit=max(0, args.rate_limit),
        proxy_file=args.proxy_file,
        stealth=args.stealth,
        delay_range=(max(0, args.delay_min), max(0, args.delay_max)),
        verify_tls=not args.insecure,
    )

    js_contents = fetcher.fetch_all(js_urls)
    log("OK", f"Fetched {G}{BR}{len(js_contents)}{RS} / {len(js_urls)} JS files")
    if not js_contents:
        log("WARN", "No JavaScript content fetched")
        return 1

    if args.deobfuscate:
        section("DEOBFUSCATION")
        transformed = {}
        for url, content in js_contents.items():
            new_content, transforms = deobfuscate_content(
                content, url=url, aggressive=args.aggressive_deobf
            )
            if transforms:
                log("OK", f"{url.split('/')[-1][:60]}: {', '.join(transforms)}")
            transformed[url] = new_content
        js_contents = transformed

    analyzer = JSAnalyzer(
        enable_deobfuscation=args.deobfuscate,
        enable_sourcemaps=not args.skip_sourcemaps,
        enable_dom_xss=not args.skip_xss,
        enable_takeover=not args.skip_takeover,
    )
    all_results = analyzer.analyze_all(js_contents, threads=max(1, args.threads))

    if args.extract_sourcemaps:
        if args.skip_sourcemaps:
            log("WARN", "--extract-sourcemaps ignored because --skip-sourcemaps is enabled")
        else:
            source_maps = _collect_source_map_urls(all_results)
            if source_maps:
                log("INFO", f"Source maps discovered: {CY}{BR}{len(source_maps)}{RS}")
                sm_limit = None if args.sourcemap_limit == 0 else max(1, args.sourcemap_limit)
                recovered_results, _ = _extract_and_analyze_sourcemaps(
                    all_results,
                    js_output,
                    args.target,
                    analyzer,
                    threads=max(1, args.threads),
                    limit=sm_limit,
                    timeout=max(10, args.sourcemap_timeout),
                )
                if recovered_results:
                    all_results.extend(recovered_results)
            else:
                log("INFO", "No external source maps discovered")

    cors_findings = None
    if args.check_cors:
        section("CORS CHECK")
        cors_findings = fetcher.check_cors(js_urls, threads=min(max(1, args.threads), 20))

    print_results(all_results, verbose=args.verbose, cors_findings=cors_findings)
    if args.use_hacktricks and hacktricks_kb:
        endpoints = sorted(set(ep for r in all_results for ep in r.get("endpoints", [])))
        frameworks = sorted(set(fw.get("name", "") for r in all_results for fw in r.get("frameworks", []) if fw.get("name")))
        _hacktricks_auto_suggest(
            hacktricks_kb,
            endpoints=endpoints,
            frameworks=frameworks,
            results=all_results,
            output_dir=js_output,
        )

    exploit_dicts = []
    if not args.no_exploit_engine:
        section("EXPLOIT INDICATOR ENGINE")
        first_url = next(iter(js_contents.keys()), "")
        from urllib.parse import urlparse
        parsed = urlparse(first_url)
        base_url = f"{parsed.scheme}://{parsed.netloc}" if parsed.netloc else "https://target.local"
        engine = ExploitEngine(base_url=base_url)
        exploit_findings = engine.scan_all(js_contents)
        exploit_dicts = findings_to_dicts(exploit_findings)
        summary = summarize_findings(exploit_findings)
        log("INFO", f"Indicators: {summary.get('total', 0)} total, {summary.get('critical', 0)} critical, {summary.get('high', 0)} high")
        if exploit_dicts:
            safe_target = re.sub(r'[^\w\-.]', '_', args.target)
            exploit_path = Path(js_output) / f"exploit_findings_{safe_target}.json"
            exploit_path.write_text(json.dumps({
                "tool": "BountyForge v2.3 - Exploit Indicator Engine",
                "target": args.target,
                "summary": summary,
                "findings": exploit_dicts,
            }, indent=2, default=str))
            log("OK", f"Exploit indicators -> {G}{exploit_path}{RS}")

    _apply_ai_triage(all_results)
    section("SAVING REPORTS")
    json_path, html_path = save_report(
        all_results,
        js_output,
        args.target,
        cors_findings=cors_findings,
        redact_secrets=not args.no_redact_secrets,
    )
    if args.use_hacktricks and hacktricks_kb:
        safe_target = re.sub(r'[^\w\-.]', '_', args.target)
        newest_reports = sorted(Path(js_output).glob(f"bountyforge_{safe_target}_*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        if newest_reports:
            _run_hacktricks_plan(str(newest_reports[0]), args.kb_file, args.hacktricks_path, auto_rebuild=False)

    if not args.no_methodology_report:
        try:
            safe_target = re.sub(r'[^\w\-.]', '_', args.target)
            methodology_path = Path(js_output) / f"methodology_recommendations_{safe_target}.md"
            methodology_path.write_text(
                render_recommendations(all_results, hacktricks_path=args.hacktricks_path),
                encoding="utf-8",
            )
            log("OK", f"Methodology  -> {G}{methodology_path}{RS}")
        except Exception as exc:
            log("WARN", f"Could not write methodology recommendations: {exc}")

    if "nuclei" not in available:
        log("WARN", "nuclei not found. Install it separately before template scanning.")
    log("OK", f"Advanced analysis complete -> {G}{js_output}{RS}")
    return 0


def main():
    """Main interactive entry point with back navigation."""
    interactive_use_hacktricks = None
    if len(sys.argv) > 1:
        args = _build_arg_parser().parse_args()
        if args.ai_triage:
            os.environ[ai_triage.URL_ENV] = args.ai_triage
        if args.ai_triage_model:
            os.environ[ai_triage.MODEL_ENV] = args.ai_triage_model
        if _run_simple_hacktricks_command(args):
            return
        if _run_kb_cli(args):
            return
        if _run_methodology_cli(args):
            return
        if args.use_hacktricks and not args.js_file and not args.url_file and not args.check_tools:
            interactive_use_hacktricks = True
        else:
            raise SystemExit(_run_cli_analysis(args))

    banner()

    ctx = {}
    ctx["available"] = step_tool_check()

    while True:
        section("MAIN MENU")
        print(f"  {G}1{RS}) Run / Resume Recon Pipeline")
        print(f"  {G}8{RS}) HackTricks Intelligence")
        print(f"  {G}9{RS}) Hypothesis Engine")
        print(f"  {G}10{RS}) CVE Intelligence")
        print(f"  {G}11{RS}) Burp Intelligence")
        print(f"  {G}12{RS}) PortSwigger Academy")
        print(f"  {G}0{RS}) Exit")
        main_choice = _ask("Choice", "1").strip()
        if main_choice in ("", "1"):
            break
        if main_choice == "8":
            _hacktricks_menu(DEFAULT_KB_PATH, "~/hacktricks/src")
            continue
        if main_choice == "9":
            target = _ask_file("Existing BountyForge output folder or JS report", ".", must_exist=True)
            _run_hypotheses_command(target or ".", DEFAULT_KB_PATH, "~/hacktricks/src")
            continue
        if main_choice == "10":
            _cve_menu()
            continue
        if main_choice == "12":
            _portswigger_menu()
            continue
        if main_choice == "11":
            section("BURP INTELLIGENCE")
            print(f"  {G}1{RS}) Import Burp HTTP history XML")
            print(f"  {G}2{RS}) Sync live Burp MCP HTTP history")
            print(f"  {G}3{RS}) Compare two account captures")
            burp_choice = _ask("Choice", "2").strip()
            if burp_choice == "3":
                account_a = _ask_file("Account A Burp/BountyForge folder", "", must_exist=True)
                account_b = _ask_file("Account B Burp/BountyForge folder", "", must_exist=True)
                out_dir = _ask_file("Comparison output folder", "./account_compare", must_exist=False)
                max_records = _ask_int("Max records per account", 5000)
                _run_account_compare_command(account_a, account_b, out_dir, max_records or 5000)
                continue
            out_dir = _ask_file("BountyForge output folder", ".", must_exist=False)
            include_responses = _ask_yn("Save response bodies too?", "n")
            if burp_choice == "1":
                xml_path = _ask_file("Burp HTTP history XML file", "", must_exist=True)
                section("BURP IMPORT")
                if include_responses:
                    log("WARN", "Response bodies will be saved locally in burp_requests.jsonl")
                try:
                    summary = import_burp_xml(xml_path, out_dir, include_responses=include_responses)
                    log("OK", f"Imported {G}{summary['total_requests']}{RS} Burp requests -> {G}{out_dir}{RS}")
                    print(f"\n  {W}Next:{RS} python3 bountyforge hypotheses {shlex.quote(out_dir)}")
                except Exception as exc:
                    log("ERROR", str(exc))
            else:
                proxy_jar = _ask_file("Burp MCP proxy jar", _default_burp_proxy_jar(), must_exist=True)
                sse_url = _ask("Burp MCP SSE URL", "http://127.0.0.1:9876")
                section("BURP MCP SYNC")
                try:
                    summary = sync_burp_mcp(proxy_jar, sse_url, out_dir, include_responses=include_responses)
                    log("OK", f"Synced {G}{summary['total_requests']}{RS} parsed Burp requests -> {G}{out_dir}{RS}")
                    if summary["total_requests"] == 0:
                        log("WARN", "MCP connected, but no proxy history items were parsed. Browse traffic through Burp, then run again.")
                    print(f"\n  {W}Next:{RS} python3 bountyforge hypotheses {shlex.quote(out_dir)}")
                except Exception as exc:
                    log("ERROR", str(exc))
            continue
        if main_choice == "0":
            print(f"  {DM}Bye.{RS}")
            return
        print(f"  {Y}Choose 1, 8, 9, 10, 11, 12, or 0.{RS}")

    ctx["use_hacktricks"] = interactive_use_hacktricks if interactive_use_hacktricks is not None else _ask_yn("Enable HackTricks Intelligence during scan?", "y")
    ctx["hacktricks_kb"] = None
    if ctx["use_hacktricks"]:
        ctx["hacktricks_kb"] = _ensure_hacktricks_kb(DEFAULT_KB_PATH, "~/hacktricks/src", auto_rebuild=True)

    # Define steps in order
    steps = [
        ("setup",      step_directory_setup),       #  1
        ("subfinder",  step_subfinder),              #  2
        ("naabu",      step_naabu),                  #  3
        ("httpx",      step_httpx),                  #  4
        ("extract",    step_extract_urls),            #  5
        ("gau",        step_gau),                    #  6
        ("wayback",    step_waybackurls),             #  7
        ("combine",    step_combine),                #  8
        ("categorize", step_categorize),             #  9
        ("counts",     step_counts),                 # 10
        ("uro",        step_uro),                    # 11
        ("preview",    step_preview),                # 12
        ("test",       step_test_endpoints),         # 13
        ("js",         step_js_analysis),            # 14
        ("complete",   step_complete),               # 15
    ]

    # Always run setup first; it is fast.
    try:
        step_directory_setup(ctx)
    except GoBack:
        pass

    output_dir = ctx.get("output_dir", "")

    # Check if output dir has existing data and offer resume.
    current = 1  # skip setup (already done), start from subfinder
    if output_dir and Path(output_dir).exists():
        existing_files = list(Path(output_dir).glob("*.txt"))
        existing_markers = [
            "subdomains.txt", "subdomains_alive.txt", "live_hosts.txt",
            "live_urls.txt", "gau_urls.txt", "wayback_urls.txt", "all_urls.txt",
            "js_files.txt", "js_files_clean.txt", "js_files_enriched.txt", "js_live.txt",
            "api_endpoints.txt", "param_urls.txt", "js_analysis",
        ]
        has_existing_data = len(existing_files) > 0 or any(
            (Path(output_dir) / marker).exists() for marker in existing_markers
        )
        if has_existing_data:
            _populate_ctx_from_existing(ctx, output_dir)

            print(f"\n  {G}{BR}Existing data detected in {output_dir}{RS}")
            print(f"  {CY}Found {len(existing_files)} text files plus reusable scan artifacts{RS}\n")
            print(f"  {W}Skip to a specific step:{RS}")
            for i, (name, _) in enumerate(steps):
                marker = f"{DM} {i+1:>2}){RS}"
                label = name.replace("_", " ").title()
                # Show checkmark if data exists for this step
                indicator = ""
                check_files = {
                    1: "subdomains.txt", 3: "naabu_ports.txt",
                    4: "live_hosts.txt", 5: "live_urls.txt",
                    6: "gau_urls.txt", 7: "wayback_urls.txt",
                    8: "all_urls.txt",   9: "js_files.txt",
                    14: "js_analysis",
                }
                check = check_files.get(i + 1, "")
                if check:
                    check_path = os.path.join(output_dir, check)
                    if Path(check_path).exists():
                        indicator = f" {G}OK{RS}"
                print(f"  {marker} {label}{indicator}")

            print(f"\n  {DM}Press Enter to start from step 2 (subfinder){RS}")
            try:
                skip = _prompt_input(f"  {CY}>{RS} Jump to step number [{G}2{RS}]: ").strip()
                if skip and skip.isdigit():
                    step_num = int(skip)
                    if 1 <= step_num <= len(steps):
                        current = step_num - 1  # 0-indexed
                        jumped_name = steps[current][0].replace("_", " ").title()
                        print(f"\n  {G}>> Jumping to step {step_num}: {jumped_name}{RS}\n")
                    else:
                        print(f"  {Y}Invalid step, starting from step 2{RS}")
            except (EOFError, KeyboardInterrupt):
                pass

    while current < len(steps):
        name, func = steps[current]
        try:
            func(ctx)
            current += 1
        except GoBack:
            if current > 0:
                current -= 1
                print(f"\n  {Y}<- Going back to previous step...{RS}\n")
            else:
                print(f"\n  {DM}Already at first step{RS}\n")
        except KeyboardInterrupt:
            print(f"\n\n{Y}[!] Interrupted. Type 'back' to go back or Ctrl+C again to exit.{RS}")
            try:
                _prompt_input(f"  {CY}>{RS} Press Enter to continue or Ctrl+C to quit: ")
            except KeyboardInterrupt:
                print(f"\n{Y}[!] Exiting...{RS}")
                sys.exit(0)


if __name__ == "__main__":
    main()
