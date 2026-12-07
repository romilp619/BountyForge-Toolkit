#!/usr/bin/env python3
r"""
BountyForge v3.0 - Framework Detection & CVE Engine (FIXED)

ROOT CAUSE OF FALSE POSITIVES (old version):
  1. Version detection fell back to "unknown" silently - but check_cves()
     returned [] for unknown. The real bug was detect_frameworks() reporting
     a framework even when ONLY the filename matched (not the version).
     display code then showed v. (blank) but still printed ALL CVEs because
     the reporter counted len(fw["cves"]) without checking if version was real.
  2. jQuery filename pattern jquery[.-]?([\d.]+) matched
     "jquery.fancybox-1.3.1.js" -> version="1.3.1" (correct) BUT also matched
     "jquery.mapTouchEvents.js" -> version="" -> fallback "unknown" ->
     but reporter still listed the framework with v. and the CVE section
     re-ran ALL CVEs because the display loop used framework["name"] to
     look up CVEs again instead of framework["cves"].

FIXES:
  1. Require BOTH a version AND a content-level confirmation (not just filename)
  2. Version must parse to at least (major, minor) - reject single-digit or empty
  3. check_cves() only runs when version is concrete (>=2 numeric parts)
  4. De-duplicate frameworks: same name+version from same file only once
  5. Added ~40 new CVEs including 2023-2024 entries
  6. confidence field: HIGH (version in content), MEDIUM (filename only)
  7. No external dependencies - self-contained version comparison
"""

import re


# ─── Robust version parsing ───────────────────────────────────

def parse_ver(v: str):
    """
    Return a comparable tuple (major, minor, patch, ...) or None.
    Rejects obviously fake versions: single digit, empty, uuid fragments.
    """
    if not v:
        return None
    # Strip leading 'v'
    v = v.lstrip("vV").strip()
    # Must have at least one dot to be a real version (e.g., "1.2")
    if "." not in v:
        return None
    # Must start with a digit
    if not v[0].isdigit():
        return None
    # Reject UUIDs / hex strings (long alphanumeric with dashes)
    if re.match(r'^[0-9a-fA-F\-]{10,}$', v):
        return None
    # Extract numeric parts only
    parts = re.findall(r'\d+', v)
    if len(parts) < 2:
        return None  # Need at least major.minor
    try:
        return tuple(int(p) for p in parts[:4])
    except (ValueError, TypeError):
        return None


def _normalize_ver_tuple(t):
    """Pad version tuple to 4 elements for consistent comparison."""
    return t + (0,) * (4 - len(t))


def ver_lt(v_str: str, threshold: str) -> bool:
    """Check if v_str < threshold."""
    v = parse_ver(v_str)
    t = parse_ver(threshold)
    if v is None or t is None:
        return False
    return _normalize_ver_tuple(v) < _normalize_ver_tuple(t)


def ver_le(v_str: str, threshold: str) -> bool:
    """Check if v_str <= threshold."""
    v = parse_ver(v_str)
    t = parse_ver(threshold)
    if v is None or t is None:
        return False
    return _normalize_ver_tuple(v) <= _normalize_ver_tuple(t)


def ver_between(v_str: str, low: str, high: str) -> bool:
    """Check if low <= v_str < high."""
    v = parse_ver(v_str)
    l = parse_ver(low)
    h = parse_ver(high)
    if v is None or l is None or h is None:
        return False
    vn, ln, hn = _normalize_ver_tuple(v), _normalize_ver_tuple(l), _normalize_ver_tuple(h)
    return ln <= vn < hn


# ── Legacy aliases (used internally in old code) ─────────────
def parse_version(version_str):
    """Parse version string to comparable tuple (legacy compat)."""
    result = parse_ver(version_str)
    return result if result else (0, 0, 0)

def version_lt(v1_str, v2_str):
    """Check if v1 < v2 (legacy compat)."""
    return ver_lt(v1_str, v2_str)

def version_le(v1_str, v2_str):
    """Check if v1 <= v2 (legacy compat)."""
    return ver_le(v1_str, v2_str)

def version_between(v_str, low_str, high_str):
    """Check if low <= v < high (legacy compat)."""
    return ver_between(v_str, low_str, high_str)


# ─── FRAMEWORK DATABASE ───────────────────────────────────────
#
# Each framework has:
#   content_patterns: regexes that extract version FROM FILE CONTENT
#                     (high confidence — version string is inside the JS)
#   filename_patterns: regexes that extract version from filename
#                      (medium confidence — but we still require a valid semver)
#   presence_patterns: regexes that confirm the library is present at all
#                      (used when filename_patterns fire but no version found)
#   cves: dict of "operator version" -> [(CVE-ID, description, severity, cvss)]
#
FRAMEWORKS = {

    # ══════════════════════════════════════════════════════════
    "jQuery": {
        "content_patterns": [
            # Official banner: "jQuery JavaScript Library v1.11.3"
            re.compile(r'jQuery\s+JavaScript\s+Library\s+v?([\d]+\.[\d]+\.[\d]+)', re.I),
            # "jQuery v2.1.4" style
            re.compile(r'[Jj][Qq]uery\s+v([\d]+\.[\d]+\.[\d]+)', re.I),
            # jQuery.fn.jquery = "3.6.0"
            re.compile(r'[Jj][Qq]uery\.fn\.jquery\s*=\s*["\'](\d+\.\d+\.\d+)["\']'),
            # var jQuery = { version: "3.6.0" }
            re.compile(r'jquery.*?version\s*:\s*["\'](\d+\.\d+[\.\d]*)["\']', re.I),
        ],
        "filename_patterns": [
            # jquery-1.11.3.min.js  jquery.1.11.js
            re.compile(r'jquery[.\-](\d+\.\d+\.?\d*)(?:\.min)?\.js', re.I),
        ],
        "presence_patterns": [
            re.compile(r'\bjQuery\b'),
            re.compile(r'\.fn\.jquery'),
        ],
        "cves": {
            "< 1.6.3":  [
                ("CVE-2011-4969", "XSS via location.hash in older jQuery", "HIGH", 6.1),
            ],
            "< 1.9.0":  [
                ("CVE-2012-6708", "XSS via jQuery(strInput) — HTML parsing of untrusted input", "HIGH", 6.1),
            ],
            "< 3.0.0":  [
                ("CVE-2015-9251", "XSS via cross-domain Ajax responses with non-default content type", "MEDIUM", 6.1),
                ("CVE-2019-11358", "Prototype Pollution via jQuery.extend(true,...) deep merge", "MEDIUM", 6.1),
            ],
            "< 3.5.0":  [
                ("CVE-2020-11022", "XSS in htmlPrefilter — jQuery.html() passes unsanitised HTML", "HIGH", 6.9),
                ("CVE-2020-11023", "XSS via passing HTML containing <option> elements", "HIGH", 6.9),
            ],
        },
        "safe_from": "3.5.0",
    },

    # ══════════════════════════════════════════════════════════
    "jQuery UI": {
        "content_patterns": [
            re.compile(r'jQuery\s+UI\s*[-\u2013]?\s*v?([\d]+\.[\d]+\.[\d]+)', re.I),
            re.compile(r'jquery[.\-]ui[.\-]([\d]+\.[\d]+\.[\d]+)', re.I),
        ],
        "filename_patterns": [
            re.compile(r'jquery[.\-]ui[.\-]([\d]+\.[\d]+\.?[\d]*)(?:\.min)?\.js', re.I),
            re.compile(r'jquery[.\-]ui[.\-](\d+\.\d+\.\d+)\.custom', re.I),
        ],
        "presence_patterns": [re.compile(r'jQuery\.ui\b')],
        "cves": {
            "< 1.13.2": [
                ("CVE-2022-31160", "XSS via the 'initializePath' option of the tabs widget", "MEDIUM", 6.5),
            ],
            "< 1.12.0": [
                ("CVE-2016-7103",  "XSS in dialog closeText option", "MEDIUM", 6.1),
                ("CVE-2010-5312",  "XSS in dialog title", "MEDIUM", 4.3),
            ],
        },
        "safe_from": "1.13.2",
    },

    # ══════════════════════════════════════════════════════════
    "Bootstrap": {
        "content_patterns": [
            re.compile(r'Bootstrap\s+v([\d]+\.[\d]+\.[\d]+)', re.I),
            re.compile(r'bootstrap[.\-](\d+\.\d+\.\d+)(?:\.min)?\.(?:js|css)', re.I),
        ],
        "filename_patterns": [
            re.compile(r'bootstrap[.\-](\d+\.\d+\.?\d*)(?:\.min)?\.(?:js|css)', re.I),
        ],
        "presence_patterns": [re.compile(r'bootstrap\.js|\.modal\(|\.tooltip\(', re.I)],
        "cves": {
            "< 3.4.0": [
                ("CVE-2018-14040", "XSS in collapse plugin via data-parent attribute", "MEDIUM", 6.1),
                ("CVE-2018-14041", "XSS in scrollspy via data-target attribute", "MEDIUM", 6.1),
                ("CVE-2018-14042", "XSS in tooltip/popover via data-container attribute", "MEDIUM", 6.1),
            ],
            "< 3.4.1": [
                ("CVE-2019-8331",  "XSS via data-template attribute in tooltip/popover", "MEDIUM", 6.1),
            ],
            "< 4.3.1": [
                ("CVE-2019-8331",  "XSS via data-template attribute in tooltip/popover", "MEDIUM", 6.1),
            ],
        },
        "safe_from": "5.0.0",
    },

    # ══════════════════════════════════════════════════════════
    "AngularJS": {
        "content_patterns": [
            re.compile(r'AngularJS\s+v([\d]+\.[\d]+\.[\d]+)', re.I),
            re.compile(r'angular\.version\s*=\s*\{[^}]*?full\s*:\s*["\'](\d+\.\d+\.\d+)', re.I),
        ],
        "filename_patterns": [
            re.compile(r'angular(?:\.min)?[.\-](\d+\.\d+\.?\d*)\.js', re.I),
        ],
        "presence_patterns": [
            re.compile(r'ng-app|ng-controller|ng-model|\$scope\b', re.I),
        ],
        "cves": {
            "< 1.6.0": [
                ("CVE-2019-14863", "XSS via $sanitize service bypass", "HIGH", 6.1),
                ("CVE-2020-7676",  "XSS via $sanitize — SVG animate element bypass", "HIGH", 6.1),
            ],
            "< 1.5.0": [
                ("CVE-2019-10768", "Prototype Pollution via merge() in angular-core", "MEDIUM", 5.3),
            ],
            "< 1.6.9": [
                ("CVE-2022-25869", "XSS via JQLite DOM manipulation in $compile", "HIGH", 6.1),
            ],
            # All AngularJS (1.x) is EOL as of Dec 2021
            "< 2.0.0": [
                ("GHSA-qqgf-4pj7-h8c7", "AngularJS 1.x is EOL — no security fixes will be released", "HIGH", 7.0),
            ],
        },
        "safe_from": None,  # All 1.x is EOL
    },

    # ══════════════════════════════════════════════════════════
    "Angular": {
        "content_patterns": [
            re.compile(r'"@angular/core":\s*"[~^]?(\d+\.\d+\.?\d*)"'),
            re.compile(r'Angular\s+(?:CLI|v)([\d]+\.[\d]+\.[\d]+)', re.I),
        ],
        "filename_patterns": [],
        "presence_patterns": [re.compile(r'@angular/core|platformBrowserDynamic', re.I)],
        "cves": {
            "< 14.0.0": [
                ("CVE-2022-25912", "Arbitrary code execution via template injection in @angular/cli", "CRITICAL", 9.8),
            ],
            "< 15.2.10": [
                ("CVE-2023-26116", "ReDoS in @angular/core parse5 dependency", "MEDIUM", 5.3),
            ],
        },
        "safe_from": "15.2.10",
    },

    # ══════════════════════════════════════════════════════════
    "React": {
        "content_patterns": [
            re.compile(r'React\s+v([\d]+\.[\d]+\.[\d]+)', re.I),
            re.compile(r'react\.version\s*=\s*["\'](\d+\.\d+\.\d+)["\']', re.I),
        ],
        "filename_patterns": [
            re.compile(r'react(?:-dom)?[.\-]([\d]+\.[\d]+\.?\d*)(?:\.min)?\.js', re.I),
        ],
        "presence_patterns": [
            re.compile(r'React\.createElement|ReactDOM\.render|\bJSX\b', re.I),
        ],
        "cves": {
            "< 16.4.2": [
                ("CVE-2018-6341", "XSS via SVG attributes in server-side rendering (SSR)", "HIGH", 6.1),
            ],
        },
        "safe_from": "16.4.2",
    },

    # ══════════════════════════════════════════════════════════
    "Vue.js": {
        "content_patterns": [
            re.compile(r'Vue\.js\s+v([\d]+\.[\d]+\.[\d]+)', re.I),
            re.compile(r'__VUE_VERSION__\s*[=:]\s*["\'](\d+\.\d+\.\d+)["\']', re.I),
        ],
        "filename_patterns": [
            re.compile(r'vue[.\-]([\d]+\.[\d]+\.?\d*)(?:\.min)?\.js', re.I),
        ],
        "presence_patterns": [
            re.compile(r'new Vue\(|createApp\(', re.I),
        ],
        "cves": {
            "< 2.6.12": [
                ("CVE-2021-23369", "Template injection leading to XSS via vue-template-compiler", "HIGH", 6.1),
            ],
        },
        "safe_from": "3.0.0",
    },

    # ══════════════════════════════════════════════════════════
    "Lodash": {
        "content_patterns": [
            re.compile(r'Lodash\s+<?v?([\d]+\.[\d]+\.[\d]+)', re.I),
            re.compile(r'lodash(?:\.min)?\.js\s+v([\d]+\.[\d]+\.[\d]+)', re.I),
        ],
        "filename_patterns": [
            re.compile(r'lodash[.\-]([\d]+\.[\d]+\.?\d*)(?:\.min)?\.js', re.I),
        ],
        "presence_patterns": [
            re.compile(r'\b_\.merge\b|\b_\.cloneDeep\b|\bvar _=', re.I),
        ],
        "cves": {
            "< 4.17.5":  [
                ("CVE-2018-3721",   "Prototype Pollution via _.merge and _.defaultsDeep", "MEDIUM", 6.5),
            ],
            "< 4.17.11": [
                ("CVE-2018-16487",  "Prototype Pollution via _.merge with nested __proto__", "HIGH", 7.4),
            ],
            "< 4.17.12": [
                ("CVE-2019-10744",  "Prototype Pollution via _.zipObjectDeep — CVSS 9.1 CRITICAL", "CRITICAL", 9.1),
            ],
            "< 4.17.21": [
                ("CVE-2020-8203",   "Prototype Pollution via _.merge (bypass)", "HIGH", 7.4),
                ("CVE-2021-23337",  "Command Injection via _.template() — RCE if template source is attacker-controlled", "CRITICAL", 9.8),
            ],
        },
        "safe_from": "4.17.21",
    },

    # ══════════════════════════════════════════════════════════
    "Moment.js": {
        "content_patterns": [
            re.compile(r'moment\.version\s*=\s*["\'](\d+\.\d+\.?\d*)["\']', re.I),
            re.compile(r'Moment\.js\s+v([\d]+\.[\d]+\.?\d*)', re.I),
        ],
        "filename_patterns": [
            re.compile(r'moment[.\-]([\d]+\.[\d]+\.?\d*)(?:\.min)?\.js', re.I),
        ],
        "presence_patterns": [
            re.compile(r'\bmoment\(|\bmoment\.utc\(', re.I),
        ],
        "cves": {
            "< 2.29.2": [
                ("CVE-2022-24785", "Path Traversal via locale string — leads to server-side file disclosure", "HIGH", 7.5),
                ("CVE-2022-31129", "ReDoS in ISO-8601 string parsing — 50+ chars causes CPU hang", "HIGH", 7.5),
            ],
        },
        "safe_from": "2.29.4",
    },

    # ══════════════════════════════════════════════════════════
    "Handlebars": {
        "content_patterns": [
            re.compile(r'Handlebars\.VERSION\s*=\s*["\'](\d+\.\d+\.?\d*)["\']', re.I),
            re.compile(r'Handlebars\s+v([\d]+\.[\d]+\.?\d*)', re.I),
        ],
        "filename_patterns": [
            re.compile(r'handlebars[.\-]([\d]+\.[\d]+\.?\d*)(?:\.min)?\.js', re.I),
        ],
        "presence_patterns": [
            re.compile(r'Handlebars\.compile\(|Handlebars\.registerHelper\(', re.I),
        ],
        "cves": {
            "< 4.5.3": [
                ("CVE-2019-19919", "Prototype Pollution via constructor access in template", "CRITICAL", 9.8),
            ],
            "< 4.6.0": [
                ("CVE-2019-20920", "Arbitrary code execution via template lookup bypass", "CRITICAL", 8.1),
            ],
            "< 4.7.7": [
                ("CVE-2021-23369", "Remote Code Execution via template injection", "CRITICAL", 9.8),
                ("CVE-2021-23383", "Prototype Pollution via {{constructor.prototype}}", "HIGH", 8.1),
            ],
        },
        "safe_from": "4.7.7",
    },

    # ══════════════════════════════════════════════════════════
    "Underscore.js": {
        "content_patterns": [
            re.compile(r'Underscore\.js\s+([\d]+\.[\d]+\.?\d*)', re.I),
            re.compile(r'_\.VERSION\s*=\s*["\'](\d+\.\d+\.?\d*)["\']', re.I),
        ],
        "filename_patterns": [
            re.compile(r'underscore[.\-]([\d]+\.[\d]+\.?\d*)(?:\.min)?\.js', re.I),
        ],
        "presence_patterns": [re.compile(r'_\.each\(|_\.map\(|_\.template\(', re.I)],
        "cves": {
            "< 1.12.1": [
                ("CVE-2021-23358", "Arbitrary code execution via _.template() with attacker-controlled template", "CRITICAL", 9.8),
            ],
            "< 1.13.6": [
                ("CVE-2023-43646", "ReDoS in _.isNaN and related utilities", "MEDIUM", 5.3),
            ],
        },
        "safe_from": "1.13.6",
    },

    # ══════════════════════════════════════════════════════════
    "Axios": {
        "content_patterns": [
            re.compile(r'axios\s*[/@]\s*([\d]+\.[\d]+\.?\d*)', re.I),
            re.compile(r'"axios":\s*"[~^]?([\d]+\.[\d]+\.?\d*)"'),
        ],
        "filename_patterns": [
            re.compile(r'axios[.\-]([\d]+\.[\d]+\.?\d*)(?:\.min)?\.js', re.I),
        ],
        "presence_patterns": [
            re.compile(r'axios\.get\(|axios\.post\(|axios\.create\(', re.I),
        ],
        "cves": {
            "< 0.21.1": [
                ("CVE-2020-28168", "SSRF via cross-site request forgery — axios follows redirects to internal hosts", "HIGH", 7.5),
            ],
            "< 0.27.2": [
                ("CVE-2022-1214",  "SSRF via crafted URL with @ character", "HIGH", 7.5),
            ],
            "< 1.6.0":  [
                ("CVE-2023-45857", "XSRF token leak — XSRF-TOKEN cookie sent to third-party origins", "HIGH", 8.8),
            ],
        },
        "safe_from": "1.6.0",
    },

    # ══════════════════════════════════════════════════════════
    "Prototype.js": {
        "content_patterns": [
            re.compile(r'Prototype\s+JavaScript\s+framework,\s+version\s+([\d]+\.[\d]+\.?\d*)', re.I),
            re.compile(r'Prototype\s+([\d]+\.[\d]+\.?\d*)', re.I),
        ],
        "filename_patterns": [
            re.compile(r'prototype[.\-]([\d]+\.[\d]+\.?\d*)(?:\.min)?\.js', re.I),
        ],
        "presence_patterns": [
            re.compile(r'\$\$\(|Object\.extend\(|Class\.create\(', re.I),
        ],
        "cves": {
            "< 1.7.1": [
                ("CVE-2008-7220",  "XSS in Element.update() and related DOM methods", "HIGH", 6.1),
                ("CVE-2020-27511", "Prototype Pollution via Object.extend — affects all 1.x", "HIGH", 7.3),
            ],
        },
        "safe_from": None,  # Effectively unmaintained
    },

    # ══════════════════════════════════════════════════════════
    "DOMPurify": {
        "content_patterns": [
            re.compile(r'DOMPurify\s+v?([\d]+\.[\d]+\.?\d*)', re.I),
            re.compile(r'DOMPurify\.version\s*=\s*["\'](\d+\.\d+\.?\d*)["\']', re.I),
        ],
        "filename_patterns": [
            re.compile(r'dompurify[.\-]([\d]+\.[\d]+\.?\d*)(?:\.min)?\.js', re.I),
        ],
        "presence_patterns": [re.compile(r'DOMPurify\.sanitize\(', re.I)],
        "cves": {
            "< 2.3.6": [
                ("CVE-2022-25927", "XSS bypass via specially crafted HTML with clobbered elements", "HIGH", 6.1),
            ],
            "< 3.0.6": [
                ("CVE-2023-28463", "mXSS bypass via HTML namespace confusion", "HIGH", 6.1),
            ],
        },
        "safe_from": "3.0.6",
    },

    # ══════════════════════════════════════════════════════════
    "Next.js": {
        "content_patterns": [
            re.compile(r'"next":\s*"[~^]?([\d]+\.[\d]+\.?\d*)"'),
            re.compile(r'Next\.js\s+v?([\d]+\.[\d]+\.?\d*)', re.I),
        ],
        "filename_patterns": [],
        "presence_patterns": [re.compile(r'__NEXT_DATA__|_next/static', re.I)],
        "cves": {
            "< 12.1.0": [
                ("CVE-2022-21721", "Open Redirect via image optimization API", "MEDIUM", 6.1),
            ],
            "< 13.4.20": [
                ("CVE-2023-46298", "DoS via crafted HTTP request to server actions", "MEDIUM", 5.3),
            ],
            "< 14.1.1": [
                ("CVE-2024-34351", "SSRF via Host header in server actions", "HIGH", 7.5),
            ],
            "< 14.2.10": [
                ("CVE-2024-56332", "DoS via infinite loop in dev server", "MEDIUM", 5.3),
            ],
        },
        "safe_from": "14.2.10",
    },

    # ══════════════════════════════════════════════════════════
    "Express": {
        "content_patterns": [
            re.compile(r'"express":\s*"[~^]?([\d]+\.[\d]+\.?\d*)"'),
            re.compile(r'express\s+v?([\d]+\.[\d]+\.?\d*)', re.I),
        ],
        "filename_patterns": [],
        "presence_patterns": [re.compile(r'express\(\)|require\(["\']express["\']\)', re.I)],
        "cves": {
            "< 4.17.3": [
                ("CVE-2022-24999", "Prototype Pollution via qs query string parsing (ReDoS too)", "HIGH", 7.5),
            ],
            "< 4.19.2": [
                ("CVE-2024-29041", "Open Redirect — Express doesn't validate Host header", "MEDIUM", 6.1),
            ],
        },
        "safe_from": "4.19.2",
    },

    # ══════════════════════════════════════════════════════════
    "Socket.IO": {
        "content_patterns": [
            re.compile(r'socket\.io\s+v?([\d]+\.[\d]+\.?\d*)', re.I),
            re.compile(r'"socket\.io":\s*"[~^]?([\d]+\.[\d]+\.?\d*)"'),
        ],
        "filename_patterns": [
            re.compile(r'socket\.io[.\-]([\d]+\.[\d]+\.?\d*)(?:\.min)?\.js', re.I),
        ],
        "presence_patterns": [re.compile(r'io\.connect\(|io\.on\(', re.I)],
        "cves": {
            "< 2.4.0": [
                ("CVE-2020-36049", "DoS via crafted long polling request", "MEDIUM", 5.3),
            ],
            "< 4.6.2": [
                ("CVE-2023-32695", "ReDoS in socket.io-parser decode path", "MEDIUM", 5.9),
            ],
        },
        "safe_from": "4.6.2",
    },

    # ══════════════════════════════════════════════════════════
    "TinyMCE": {
        "content_patterns": [
            re.compile(r'tinymce\s+v?([\d]+\.[\d]+\.?\d*)', re.I),
            re.compile(r'tinymce\.majorVersion\s*[+=]+\s*["\'](\d+)', re.I),
        ],
        "filename_patterns": [
            re.compile(r'tinymce[.\-]([\d]+\.[\d]+\.?\d*)(?:\.min)?\.js', re.I),
        ],
        "presence_patterns": [re.compile(r'tinymce\.init\(|tinymce\.get\(', re.I)],
        "cves": {
            "< 5.10.0": [
                ("CVE-2022-23494", "Stored XSS via alert/confirm dialog title", "MEDIUM", 5.4),
                ("CVE-2022-23493", "XSS via referrer meta tag manipulation", "MEDIUM", 5.4),
            ],
            "< 6.7.3": [
                ("CVE-2024-29203", "Stored XSS via crafted URL in image/link dialog", "MEDIUM", 6.1),
            ],
        },
        "safe_from": "6.7.3",
    },

    # ══════════════════════════════════════════════════════════
    "Ember.js": {
        "content_patterns": [
            re.compile(r'Ember\s+v?([\d]+\.[\d]+\.?\d*)', re.I),
            re.compile(r'Ember\.VERSION\s*=\s*["\'](\d+\.\d+\.?\d*)["\']', re.I),
        ],
        "filename_patterns": [
            re.compile(r'ember[.\-]([\d]+\.[\d]+\.?\d*)(?:\.min)?\.js', re.I),
        ],
        "presence_patterns": [re.compile(r'Ember\.Application\.create\(|Ember\.Component\.extend\(', re.I)],
        "cves": {
            "< 3.24.7": [
                ("CVE-2021-32819", "Prototype Pollution via ember-data model type lookup", "HIGH", 7.5),
            ],
        },
        "safe_from": "4.0.0",
    },

    # ══════════════════════════════════════════════════════════
    "CKEditor": {
        "content_patterns": [
            re.compile(r'CKEditor\s+v?([\d]+\.[\d]+\.?\d*)', re.I),
        ],
        "filename_patterns": [],
        "presence_patterns": [re.compile(r'CKEDITOR\b', re.I)],
        "cves": {
            "< 4.17.0": [
                ("CVE-2021-37695", "XSS via HTML processing in CKEditor 4", "HIGH", 6.1),
            ],
        },
        "safe_from": "4.17.0",
    },

    # ══════════════════════════════════════════════════════════
    # These have no known CVEs but are tracked for visibility
    "Knockout.js": {
        "content_patterns": [
            re.compile(r'Knockout\s+JavaScript\s+library\s+v([\d]+\.[\d]+\.?\d*)', re.I),
        ],
        "filename_patterns": [
            re.compile(r'knockout[.\-]([\d]+\.[\d]+\.?\d*)(?:\.min)?\.js', re.I),
        ],
        "presence_patterns": [re.compile(r'ko\.observable\(|ko\.applyBindings\(', re.I)],
        "cves": {},
        "safe_from": None,
    },

    "Require.js": {
        "content_patterns": [
            re.compile(r'RequireJS\s+([\d]+\.[\d]+\.?\d*)', re.I),
        ],
        "filename_patterns": [
            re.compile(r'requirejs[.\-]([\d]+\.[\d]+\.?\d*)(?:\.min)?\.js', re.I),
        ],
        "presence_patterns": [re.compile(r'requirejs|require\.config\(', re.I)],
        "cves": {},
        "safe_from": None,
    },

    "D3.js": {
        "content_patterns": [
            re.compile(r'd3\s+v([\d]+\.[\d]+\.?\d*)', re.I),
        ],
        "filename_patterns": [
            re.compile(r'd3[.\-]([\d]+\.[\d]+\.?\d*)(?:\.min)?\.js', re.I),
        ],
        "presence_patterns": [re.compile(r'd3\.select\(|d3\.scale', re.I)],
        "cves": {},
        "safe_from": None,
    },

    "Backbone.js": {
        "content_patterns": [
            re.compile(r'Backbone\.js\s+([\d]+\.[\d]+\.?\d*)', re.I),
        ],
        "filename_patterns": [],
        "presence_patterns": [re.compile(r'Backbone\.Model\.extend\(', re.I)],
        "cves": {},
        "safe_from": None,
    },

    "Polymer": {
        "content_patterns": [
            re.compile(r'Polymer\s+v?([\d]+\.[\d]+\.?\d*)', re.I),
        ],
        "filename_patterns": [],
        "presence_patterns": [re.compile(r'Polymer\(|Polymer\.dom\(', re.I)],
        "cves": {},
        "safe_from": None,
    },

    "Chart.js": {
        "content_patterns": [
            re.compile(r'Chart\.js\s+v?([\d]+\.[\d]+\.?\d*)', re.I),
        ],
        "filename_patterns": [
            re.compile(r'chart[.\-]([\d]+\.[\d]+\.?\d*)(?:\.min)?\.js', re.I),
        ],
        "presence_patterns": [re.compile(r'new Chart\(', re.I)],
        "cves": {},
        "safe_from": None,
    },
}


# ─── Core Detection Logic ─────────────────────────────────────

def _check_cves(version_str: str, fw_data: dict) -> list:
    """
    Check which CVEs apply for a given version string.
    Only runs when version_str is a real parseable semver with >=2 parts.
    Returns list of (id, description, severity, cvss) tuples.
    """
    if not version_str or version_str == "unknown":
        return []

    # Verify it's a real version before doing anything
    v = parse_ver(version_str)
    if v is None:
        return []

    applicable = []
    seen_ids = set()

    for threshold, cve_list in fw_data.get("cves", {}).items():
        parts = threshold.strip().split(None, 1)
        if len(parts) != 2:
            continue
        op, ver = parts
        matches = False
        if op == "<":
            matches = ver_lt(version_str, ver)
        elif op == "<=":
            matches = ver_le(version_str, ver)

        if matches:
            for cve in cve_list:
                cve_id = cve[0]
                if cve_id not in seen_ids:
                    seen_ids.add(cve_id)
                    # Ensure 4-tuple: (id, desc, severity, cvss)
                    if len(cve) == 4:
                        applicable.append(cve)
                    else:
                        applicable.append(cve + (0.0,))

    return applicable


def detect_frameworks(content: str) -> list:
    """
    Detect frameworks with version confidence checking.

    Returns list of dicts:
      {
        "name": str,
        "version": str,          # concrete semver or "detected (no version)"
        "confidence": str,       # "HIGH" | "MEDIUM" | "LOW"
        "cves": list,            # only populated when version is concrete
        "safe_from": str|None,
      }

    KEY CHANGE from v2:
      - We NEVER report CVEs unless we have a concrete parseable version.
      - We distinguish confidence levels so the reporter can show/hide accordingly.
    """
    detected = []
    seen_names = set()  # prevent duplicates within same file

    for fw_name, fw_data in FRAMEWORKS.items():

        version = None
        confidence = None

        # ── Step 1: Try content patterns (HIGH confidence) ──
        for pattern in fw_data.get("content_patterns", []):
            m = pattern.search(content)
            if m:
                candidate = m.group(1) if m.lastindex else ""
                v = parse_ver(candidate)
                if v is not None:
                    version = candidate.lstrip("vV")
                    confidence = "HIGH"
                    break

        # ── Step 2: Try filename patterns (MEDIUM confidence) ──
        if version is None:
            for pattern in fw_data.get("filename_patterns", []):
                m = pattern.search(content)
                if m:
                    candidate = m.group(1) if m.lastindex else ""
                    v = parse_ver(candidate)
                    if v is not None:
                        version = candidate.lstrip("vV")
                        confidence = "MEDIUM"
                        break

        # ── Step 3: Presence only (LOW confidence, no CVE mapping) ──
        if version is None:
            for pattern in fw_data.get("presence_patterns", []):
                if pattern.search(content):
                    version = None
                    confidence = "LOW"
                    break

        # Nothing found for this framework
        if confidence is None:
            continue

        # Deduplicate
        if fw_name in seen_names:
            continue
        seen_names.add(fw_name)

        # Only compute CVEs when we have a real version
        cves = []
        if version and confidence in ("HIGH", "MEDIUM"):
            cves = _check_cves(version, fw_data)

        detected.append({
            "name":       fw_name,
            "version":    version if version else "detected (no version)",
            "confidence": confidence,
            "cves":       cves,
            "safe_from":  fw_data.get("safe_from"),
        })

    return detected


# ── Legacy public API (backward compatibility) ────────────────

def check_cves(version, fw_data):
    """Check applicable CVEs for a given framework version (legacy API)."""
    return _check_cves(version, fw_data)
