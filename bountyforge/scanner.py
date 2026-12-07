#!/usr/bin/env python3
"""
BountyForge v2.0 - Smart Nuclei Scanner Module
Instead of blindly running 13,000+ templates, this module intelligently
selects templates based on what BountyForge already discovered:

Phase 7a: RECON SCAN     — exposed panels, technologies, misconfigs on alive hosts
Phase 7b: CVE HUNT       — only CVEs matching detected frameworks/technologies
Phase 7c: DAST FUZZING   — XSS, SQLi, SSRF, SSTI on parameterized URLs
Phase 7d: TAKEOVER       — subdomain takeover checks
Phase 7e: CUSTOM         — user-provided custom templates

This saves hours compared to running all templates blindly.
"""

import os
import re
import json
import subprocess
import time
from pathlib import Path
from typing import List, Dict, Optional, Set

from .display import log, section, CY, G, Y, R, M, BR, DM, RS


# ─── Template Path Discovery ────────────────────────────────

DEFAULT_TEMPLATE_PATHS = [
    os.path.expanduser("~/bugbounty-tools/nuclei-templates"),
    os.path.expanduser("~/nuclei-templates"),
    os.path.expanduser("~/.local/nuclei-templates"),
    "/opt/nuclei-templates",
]


def find_template_base():
    """Auto-discover the nuclei-templates directory."""
    for path in DEFAULT_TEMPLATE_PATHS:
        if Path(path).is_dir() and (Path(path) / "http").is_dir():
            return path
    # Try nuclei's default path
    try:
        result = subprocess.run(
            ["nuclei", "-tl"], capture_output=True, text=True, timeout=10
        )
        if result.stdout:
            # Extract path from first template
            first_line = result.stdout.strip().split("\n")[0]
            # Templates are usually at ~/.local/nuclei-templates or similar
            for known in ["nuclei-templates"]:
                idx = first_line.find(known)
                if idx >= 0:
                    return first_line[:idx + len(known)]
    except Exception:
        pass
    return None


# ─── Framework → CVE Template Mapping ───────────────────────
# Maps detected JS frameworks to relevant nuclei template paths/tags

FRAMEWORK_TO_TEMPLATES = {
    # Frontend frameworks
    "jquery":      {"tags": ["jquery"], "paths": []},
    "angular":     {"tags": ["angular", "angularjs"], "paths": ["dast/vulnerabilities/csti/"]},
    "react":       {"tags": ["react"], "paths": []},
    "vue":         {"tags": ["vue", "vuejs"], "paths": []},
    "next.js":     {"tags": ["nextjs"], "paths": []},
    "nuxt":        {"tags": ["nuxt"], "paths": []},

    # Backend / Server frameworks (detected in JS endpoints)
    "wordpress":   {"tags": ["wordpress", "wp"], "paths": ["http/vulnerabilities/wordpress/", "workflows/wordpress-workflow.yaml"]},
    "drupal":      {"tags": ["drupal"], "paths": ["http/vulnerabilities/drupal/"]},
    "joomla":      {"tags": ["joomla"], "paths": ["workflows/joomla-workflow.yaml"]},
    "spring":      {"tags": ["spring", "springboot"], "paths": ["http/vulnerabilities/spring/", "dast/cves/2022/CVE-2022-22965.yaml"]},
    "laravel":     {"tags": ["laravel"], "paths": []},
    "django":      {"tags": ["django"], "paths": []},
    "express":     {"tags": ["express", "expressjs"], "paths": []},
    "flask":       {"tags": ["flask"], "paths": []},
    "rails":       {"tags": ["rails", "ruby-on-rails"], "paths": []},

    # Libraries with known vulns
    "lodash":      {"tags": ["lodash"], "paths": []},
    "moment":      {"tags": ["momentjs"], "paths": []},
    "bootstrap":   {"tags": ["bootstrap"], "paths": []},
    "backbone":    {"tags": ["backbone"], "paths": []},
    "ember":       {"tags": ["ember"], "paths": []},
    "handlebars":  {"tags": ["handlebars"], "paths": []},
    "underscore":  {"tags": ["underscore"], "paths": []},

    # CMS / Platforms
    "grafana":     {"tags": ["grafana"], "paths": ["workflows/grafana-workflow.yaml"]},
    "jenkins":     {"tags": ["jenkins"], "paths": []},
    "gitlab":      {"tags": ["gitlab"], "paths": []},
    "confluence":  {"tags": ["confluence"], "paths": []},
    "jira":        {"tags": ["jira"], "paths": []},
    "tomcat":      {"tags": ["tomcat"], "paths": ["workflows/tomcat-workflow.yaml"]},
    "nginx":       {"tags": ["nginx"], "paths": []},
    "apache":      {"tags": ["apache"], "paths": []},
}

# Endpoint patterns → specific DAST template categories
ENDPOINT_PATTERN_TEMPLATES = {
    r"/api/|/v\d+/|/rest/|/graphql": "dast/vulnerabilities/",
    r"upload|file|import|attachment": "http/vulnerabilities/",
    r"login|auth|oauth|token|sso":   "http/default-logins/",
    r"admin|dashboard|panel|manage": "http/exposed-panels/",
    r"wp-content|wp-admin|wp-json":  "http/vulnerabilities/wordpress/",
}


# ─── Smart Scanner ──────────────────────────────────────────

class SmartNucleiScanner:
    """
    Intelligent nuclei scanner that selects templates based on
    discoveries from BountyForge's analysis phases.
    """

    def __init__(self, template_base=None, threads=70, rate_limit=200,
                 timeout=3600, custom_templates=None):
        self.template_base = template_base or find_template_base()
        self.threads = threads
        self.rate_limit = rate_limit
        self.timeout = timeout
        self.custom_templates = custom_templates
        self.results = {}
        self._check_nuclei()

    def _check_nuclei(self):
        """Verify nuclei is available."""
        try:
            result = subprocess.run(
                ["nuclei", "-version"], capture_output=True, text=True, timeout=10
            )
            version = result.stdout.strip() or result.stderr.strip()
            if version:
                log("OK", f"Nuclei found: {CY}{version.split(chr(10))[0]}{RS}")
            self.available = True
        except (FileNotFoundError, Exception):
            log("WARN", "Nuclei not found — install: go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest")
            self.available = False

    def _run_nuclei(self, target_file, templates=None, tags=None, severity=None,
                    exclude_severity=None, profile=None, output_file=None,
                    extra_args=None, label="scan"):
        """Run nuclei with specified options. Returns list of findings."""
        if not self.available:
            return []

        cmd = [
            "nuclei",
            "-list", target_file,
            "-c", str(self.threads),
            "-rl", str(self.rate_limit),
            "-fhr",   # follow host redirects
            "-silent",
            "-nc",    # no color (clean output)
        ]

        if templates:
            if isinstance(templates, list):
                for t in templates:
                    full_path = t
                    if self.template_base and not os.path.isabs(t):
                        full_path = os.path.join(self.template_base, t)
                    if os.path.exists(full_path):
                        cmd.extend(["-t", full_path])
                    else:
                        cmd.extend(["-t", t])
            else:
                full_path = templates
                if self.template_base and not os.path.isabs(templates):
                    full_path = os.path.join(self.template_base, templates)
                cmd.extend(["-t", full_path])

        if tags:
            cmd.extend(["-tags", ",".join(tags) if isinstance(tags, list) else tags])

        if severity:
            cmd.extend(["-s", ",".join(severity) if isinstance(severity, list) else severity])

        if exclude_severity:
            cmd.extend(["-es", exclude_severity])

        if profile:
            cmd.extend(["-profile", profile])

        if output_file:
            cmd.extend(["-o", output_file])
            cmd.extend(["-j"])  # JSON output to file

        if extra_args:
            cmd.extend(extra_args)

        log("TOOL", f"Running {Y}nuclei{RS} [{M}{label}{RS}] → {CY}{target_file}{RS}")

        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=self.timeout
            )
            findings = [l.strip() for l in result.stdout.splitlines() if l.strip()]
            if findings:
                log("FOUND", f"[{label}] Found {R}{BR}{len(findings)}{RS} results")
            else:
                log("OK", f"[{label}] No findings")
            return findings
        except subprocess.TimeoutExpired:
            log("WARN", f"[{label}] Timed out after {self.timeout}s")
            return []
        except Exception as e:
            log("ERROR", f"[{label}] Error: {e}")
            return []

    def scan_all(self, output_dir, safe_target, alive_hosts_file=None,
                 filtered_urls_file=None, subdomains_file=None,
                 js_results=None, exclude_severity="info",
                 skip_phases=None):
        """
        Run the full smart scanning pipeline.

        Args:
            output_dir: Directory to save results
            safe_target: Sanitized target name for file naming
            alive_hosts_file: File with alive host URLs (from httpx)
            filtered_urls_file: File with filtered param URLs (from uro)
            subdomains_file: File with subdomains
            js_results: List of JS analysis results (from JSAnalyzer)
            exclude_severity: Severity to exclude (default: info)
            skip_phases: Set of phase names to skip
        """
        if not self.available:
            log("WARN", "Nuclei not available, skipping all scans")
            return {}

        if not self.template_base:
            log("WARN", "Nuclei templates not found. Falling back to default nuclei templates.")

        skip_phases = skip_phases or set()
        start_time = time.time()
        all_findings = {}

        # ──────────────────────────────────────────────────────
        # Phase 7a: RECON SCAN — exposed panels, tech detection, misconfigs
        # ──────────────────────────────────────────────────────
        if "recon" not in skip_phases and alive_hosts_file and Path(alive_hosts_file).exists():
            section("⑦a NUCLEI: RECON SCAN")
            log("INFO", f"Scanning alive hosts for exposed panels, misconfigs, default logins...")

            recon_templates = []
            if self.template_base:
                for t in ["http/exposed-panels/", "http/misconfiguration/",
                           "http/default-logins/", "http/technologies/"]:
                    full = os.path.join(self.template_base, t)
                    if os.path.isdir(full):
                        recon_templates.append(t)

            if recon_templates:
                recon_output = os.path.join(output_dir, f"nuclei_recon_{safe_target}.txt")
                findings = self._run_nuclei(
                    alive_hosts_file,
                    templates=recon_templates,
                    exclude_severity=exclude_severity,
                    output_file=recon_output,
                    label="RECON",
                )
                all_findings["recon"] = findings
            else:
                # No template base, use profile
                recon_output = os.path.join(output_dir, f"nuclei_recon_{safe_target}.txt")
                findings = self._run_nuclei(
                    alive_hosts_file,
                    severity=["critical", "high", "medium"],
                    tags=["panel", "login", "misconfig", "tech"],
                    output_file=recon_output,
                    label="RECON",
                )
                all_findings["recon"] = findings

        # ──────────────────────────────────────────────────────
        # Phase 7b: CVE HUNT — smart CVE scanning based on detected tech
        # ──────────────────────────────────────────────────────
        if "cves" not in skip_phases and alive_hosts_file and Path(alive_hosts_file).exists():
            section("⑦b NUCLEI: CVE HUNT")

            # Collect detected frameworks from JS analysis
            detected_frameworks = set()
            detected_tags = set()
            specific_templates = []

            if js_results:
                for r in js_results:
                    for fw in r.get("frameworks", []):
                        fw_name = fw.get("name", "").lower()
                        detected_frameworks.add(fw_name)
                        mapping = FRAMEWORK_TO_TEMPLATES.get(fw_name)
                        if mapping:
                            detected_tags.update(mapping["tags"])
                            for p in mapping["paths"]:
                                if self.template_base:
                                    full = os.path.join(self.template_base, p)
                                    if os.path.exists(full):
                                        specific_templates.append(p)
                                else:
                                    specific_templates.append(p)

            if detected_frameworks:
                log("INFO", f"Detected frameworks: {CY}{', '.join(sorted(detected_frameworks))}{RS}")
                log("INFO", f"Targeting tags: {Y}{', '.join(sorted(detected_tags))}{RS}")

            # Run CVE templates
            cve_output = os.path.join(output_dir, f"nuclei_cves_{safe_target}.txt")

            if detected_tags:
                # Smart: only scan CVEs for detected technologies
                findings = self._run_nuclei(
                    alive_hosts_file,
                    templates=["http/cves/", "http/cnvd/"] + specific_templates if self.template_base else None,
                    tags=list(detected_tags) if detected_tags else None,
                    severity=["critical", "high"],
                    output_file=cve_output,
                    label="CVE-TARGETED",
                )
            else:
                # No framework info — run critical/high CVEs broadly
                log("INFO", "No framework info from JS analysis — running critical+high CVEs broadly")
                cve_templates = []
                if self.template_base:
                    for t in ["http/cves/", "http/cnvd/"]:
                        full = os.path.join(self.template_base, t)
                        if os.path.isdir(full):
                            cve_templates.append(t)

                findings = self._run_nuclei(
                    alive_hosts_file,
                    templates=cve_templates if cve_templates else None,
                    severity=["critical", "high"],
                    output_file=cve_output,
                    label="CVE-BROAD",
                )
            all_findings["cves"] = findings

        # ──────────────────────────────────────────────────────
        # Phase 7c: DAST FUZZING — XSS, SQLi, SSRF, SSTI on params
        # ──────────────────────────────────────────────────────
        if "dast" not in skip_phases and filtered_urls_file and Path(filtered_urls_file).exists():
            section("⑦c NUCLEI: DAST FUZZING")
            log("INFO", f"Running DAST templates (XSS, SQLi, SSRF, SSTI, CRLF, XXE) on filtered URLs...")

            dast_templates = []
            if self.template_base:
                dast_dir = os.path.join(self.template_base, "dast")
                if os.path.isdir(dast_dir):
                    dast_templates.append("dast/")

                # Also add HTTP fuzzing templates
                fuzz_dir = os.path.join(self.template_base, "http", "fuzzing")
                if os.path.isdir(fuzz_dir):
                    dast_templates.append("http/fuzzing/")

            if dast_templates:
                dast_output = os.path.join(output_dir, f"nuclei_dast_{safe_target}.txt")
                findings = self._run_nuclei(
                    filtered_urls_file,
                    templates=dast_templates,
                    exclude_severity=exclude_severity,
                    output_file=dast_output,
                    label="DAST",
                )
                all_findings["dast"] = findings
            else:
                # No template base, use tags
                dast_output = os.path.join(output_dir, f"nuclei_dast_{safe_target}.txt")
                findings = self._run_nuclei(
                    filtered_urls_file,
                    tags=["xss", "sqli", "ssrf", "ssti", "rce", "lfi", "rfi",
                          "redirect", "crlf", "xxe", "injection"],
                    output_file=dast_output,
                    label="DAST",
                )
                all_findings["dast"] = findings

        # ──────────────────────────────────────────────────────
        # Phase 7d: TAKEOVER — subdomain takeover checks
        # ──────────────────────────────────────────────────────
        if "takeover" not in skip_phases and subdomains_file and Path(subdomains_file).exists():
            section("⑦d NUCLEI: SUBDOMAIN TAKEOVER")

            takeover_templates = []
            if self.template_base:
                for t in ["http/takeovers/", "dns/"]:
                    full = os.path.join(self.template_base, t)
                    if os.path.isdir(full):
                        takeover_templates.append(t)

            takeover_output = os.path.join(output_dir, f"nuclei_takeover_{safe_target}.txt")
            findings = self._run_nuclei(
                subdomains_file,
                templates=takeover_templates if takeover_templates else None,
                tags=["takeover"] if not takeover_templates else None,
                output_file=takeover_output,
                label="TAKEOVER",
            )
            all_findings["takeover"] = findings

        # ──────────────────────────────────────────────────────
        # Phase 7e: CUSTOM — user-provided templates
        # ──────────────────────────────────────────────────────
        if "custom" not in skip_phases and self.custom_templates:
            section("⑦e NUCLEI: CUSTOM TEMPLATES")

            # Determine best target file
            target_file = filtered_urls_file or alive_hosts_file
            if not target_file or not Path(target_file).exists():
                log("WARN", "No target file for custom templates")
            else:
                custom_list = self.custom_templates
                if isinstance(custom_list, str):
                    custom_list = [t.strip() for t in custom_list.split(",")]

                log("INFO", f"Running {CY}{len(custom_list)}{RS} custom template path(s): "
                    f"{Y}{', '.join(custom_list)}{RS}")

                custom_output = os.path.join(output_dir, f"nuclei_custom_{safe_target}.txt")
                findings = self._run_nuclei(
                    target_file,
                    templates=custom_list,
                    exclude_severity=exclude_severity,
                    output_file=custom_output,
                    label="CUSTOM",
                )
                all_findings["custom"] = findings

        # ──────────────────────────────────────────────────────
        # Summary
        # ──────────────────────────────────────────────────────
        elapsed = time.time() - start_time
        total = sum(len(f) for f in all_findings.values())

        section("NUCLEI SCAN SUMMARY")
        for phase, findings in all_findings.items():
            count = len(findings)
            color = R if count > 0 else G
            icon = "★" if count > 0 else "✓"
            log("INFO", f"  {color}{icon} {phase.upper():.<20}{RS} {color}{BR}{count}{RS} findings")

        log("OK", f"Total nuclei findings: {R}{BR}{total}{RS} in {CY}{elapsed:.0f}s{RS}")

        # Save combined results
        combined_output = os.path.join(output_dir, f"nuclei_all_{safe_target}.txt")
        all_lines = []
        for phase, findings in all_findings.items():
            for f in findings:
                all_lines.append(f"[{phase}] {f}")
        if all_lines:
            Path(combined_output).write_text("\n".join(all_lines))
            log("OK", f"Combined results → {G}{combined_output}{RS}")

        return all_findings
