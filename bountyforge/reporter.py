#!/usr/bin/env python3
"""
BountyForge v2.3 - Report Generator Module
Generates comprehensive reports in JSON, TXT, and HTML formats.
"""

import re
import json
import html
import copy
import collections
from pathlib import Path
from datetime import datetime

from .display import (
    log, section, print_finding, CY, G, Y, R, M, B, W, BR, DM, RS,
    SEVERITY_COLOR
)


def _ascii_safe(text):
    """Keep terminal output readable on consoles with mixed encodings."""
    return str(text).replace("—", "-").replace("–", "-").replace("→", "->").replace("←", "<-")


def _format_framework_version(version):
    version = str(version or "detected")
    if "no version" in version.lower() or version.lower() == "detected":
        return "detected"
    return f"v{version}"


def print_results(all_results, verbose=False, cors_findings=None):
    """Print all analysis results to terminal with color-coded output."""

    # Summary stats
    total_secrets    = sum(len(r["secrets"])    for r in all_results)
    total_endpoints  = sum(len(r["endpoints"])  for r in all_results)
    total_frameworks = sum(len(r["frameworks"]) for r in all_results)
    total_cves       = sum(len(c["cves"]) for r in all_results for c in r["frameworks"])
    total_comments   = sum(len(r["comments"])   for r in all_results)
    total_xss_sinks  = sum(len(r.get("dom_xss", {}).get("sinks", []))   for r in all_results)
    total_xss_sources= sum(len(r.get("dom_xss", {}).get("sources", [])) for r in all_results)
    total_xss_flows  = sum(len(r.get("dom_xss", {}).get("flows", []))   for r in all_results)
    total_sourcemaps = sum(len(r.get("source_maps", []))  for r in all_results)
    total_obfuscated = sum(1 for r in all_results if r.get("obfuscation"))
    total_takeover   = sum(len(r.get("takeover", []))     for r in all_results)
    total_subdomains = len(set(s for r in all_results for s in r.get("subdomains", [])))
    total_env_vars   = len(set(v for r in all_results for v in r.get("env_vars", [])))
    total_cors       = len(cors_findings) if cors_findings else 0
    secret_confidence = collections.Counter(
        s.get("confidence", "UNKNOWN")
        for r in all_results
        for s in r.get("secrets", [])
    )

    section("RESULTS SUMMARY")
    print(f"  {W}{BR}JS Files Analyzed:{RS}     {CY}{BR}{len(all_results)}{RS}")
    print(f"  {R}{BR}Secrets Found:{RS}          {R}{BR}{total_secrets}{RS}")
    if total_secrets:
        print(f"  {Y}  - High confidence:{RS}    {secret_confidence.get('HIGH', 0)}")
        print(f"  {Y}  - Medium confidence:{RS}  {secret_confidence.get('MEDIUM', 0)}")
        print(f"  {Y}  - Low confidence:{RS}     {secret_confidence.get('LOW', 0)}")
    print(f"  {G}{BR}Endpoints Found:{RS}        {G}{BR}{total_endpoints}{RS}")
    print(f"  {M}{BR}Frameworks Detected:{RS}    {M}{BR}{total_frameworks}{RS}")
    print(f"  {Y}{BR}CVEs Applicable:{RS}        {Y}{BR}{total_cves}{RS}")
    print(f"  {R}{BR}DOM XSS Flows:{RS}          {R}{BR}{total_xss_flows}{RS}")
    print(f"  {R}  - Sinks:{RS}              {total_xss_sinks}")
    print(f"  {R}  - Sources:{RS}            {total_xss_sources}")
    print(f"  {CY}{BR}Source Maps:{RS}            {CY}{BR}{total_sourcemaps}{RS}")
    print(f"  {Y}{BR}Obfuscated Files:{RS}       {Y}{BR}{total_obfuscated}{RS}")
    print(f"  {R}{BR}Takeover Indicators:{RS}    {R}{BR}{total_takeover}{RS}")
    print(f"  {CY}{BR}Subdomains Extracted:{RS}  {CY}{BR}{total_subdomains}{RS}")
    print(f"  {B}{BR}Environment Vars:{RS}       {B}{BR}{total_env_vars}{RS}")
    print(f"  {B}{BR}Sensitive Comments:{RS}     {B}{BR}{total_comments}{RS}")
    if total_cors:
        print(f"  {Y}{BR}CORS Misconfigs:{RS}        {Y}{BR}{total_cors}{RS}")

    # Secrets
    if total_secrets > 0:
        section(f"SECRETS ({total_secrets} found)")
        sev_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        by_sev = collections.defaultdict(list)
        for r in all_results:
            for s in r["secrets"]:
                by_sev[s["severity"]].append((r["url"], s))
        for sev in sev_order:
            items = by_sev.get(sev, [])
            if not items:
                continue
            if sev == "LOW" and not verbose:
                hidden = sum(1 for _, secret in items if secret.get("confidence") == "LOW")
                visible_items = [(url, secret) for url, secret in items if secret.get("confidence") != "LOW"]
                if hidden:
                    print(f"\n  {DM}---- LOW ({len(items)}) ----{RS}")
                    print(f"    {DM}{hidden} low-confidence informational/false-positive secret matches hidden. Use --verbose to show them.{RS}")
                items = visible_items
                if not items:
                    continue
            sc = SEVERITY_COLOR[sev]
            print(f"\n  {sc}{'-'*4} {sev} ({len(items)}) {'-'*4}{RS}")
            for url, secret in items:
                short_url = url.split("/")[-1][:50]
                print(f"    {sc}{BR}[{secret['severity'][:4]}]{RS} "
                      f"{Y}{secret['type']:<30}{RS} "
                      f"{CY}{secret.get('confidence', 'MED'):<6}{RS} "
                      f"{DM}line {secret['line']:>5}{RS}  "
                      f"{DM}{short_url}{RS}")
                if verbose:
                    val = secret['value'][:120]
                    print(f"           {DM}-> {val}{RS}")
                    original = secret.get("original_severity")
                    if original and original != secret.get("severity"):
                        print(f"           {DM}original severity: {original} (demoted by confidence){RS}")
                    if secret.get("triage_note"):
                        print(f"           {DM}triage: {secret['triage_note']}{RS}")

    # DOM XSS
    # Globally deduplicate flows across all files
    if total_xss_flows > 0:
        # Collect unique flow types with file count
        global_flows = collections.defaultdict(lambda: {"count": 0, "files": set(), "example": None})
        for r in all_results:
            flows = r.get("dom_xss", {}).get("flows", [])
            short_url = r["url"].split("/")[-1][:50]
            for flow in flows:
                flow_key = (flow["source"], flow["sink"])
                gf = global_flows[flow_key]
                gf["count"] += 1
                gf["files"].add(short_url)
                if gf["example"] is None:
                    gf["example"] = flow

        unique_flow_count = len(global_flows)
        total_files_with_xss = len(set(r["url"] for r in all_results
                                       if r.get("dom_xss", {}).get("flows")))

        section(f"DOM XSS FLOWS ({unique_flow_count} unique patterns across {total_files_with_xss} files)")

        # Sort by count (most common first)
        for (source, sink), data in sorted(global_flows.items(), key=lambda x: -x[1]["count"]):
            file_count = len(data["files"])
            ctx = ""
            if verbose and data["example"]:
                ctx = f"\n      {DM}src: {data['example'].get('source_context', '')[:80]}{RS}"
            print(f"    {R}{BR}FLOW {source}{RS} -> {R}{BR}{sink}{RS}  "
                  f"{DM}(in {file_count} file{'s' if file_count > 1 else ''}){RS}{ctx}")

        if not verbose:
            print(f"\n  {DM}  Use --verbose to see code context for each flow{RS}")

    elif total_xss_sinks > 0 and verbose:
        section(f"DOM XSS SINKS ({total_xss_sinks} found, no confirmed flows)")
        sink_types = collections.Counter()
        for r in all_results:
            for sink in r.get("dom_xss", {}).get("sinks", []):
                sink_types[sink["type"]] += 1
        for sink_type, count in sink_types.most_common(15):
            print(f"    {Y}-{RS} {sink_type}: {count} occurrences")

    # Frameworks & CVEs
    fw_findings = [(r["url"], fw) for r in all_results for fw in r["frameworks"]]
    if fw_findings:
        section(f"FRAMEWORKS & CVEs ({len(fw_findings)} detected)")
        for url, fw in fw_findings:
            short_url = url.split("/")[-1][:50]
            cve_str = ""
            if fw["cves"]:
                cve_str = f"  {R}{BR}[!] {len(fw['cves'])} CVE(s){RS}"
            fw_version = _format_framework_version(fw.get("version"))
            print(f"  {M}{BR}{fw['name']:<20}{RS} "
                  f"{CY}{fw_version:<18}{RS} "
                  f"{DM}{short_url}{RS}{cve_str}")
            if fw["cves"]:
                for cve in fw["cves"]:
                    cve_id = cve[0] if isinstance(cve, (list, tuple)) else cve.get("id", "?")
                    desc = _ascii_safe(cve[1] if isinstance(cve, (list, tuple)) else cve.get("desc", ""))
                    sev = cve[2] if isinstance(cve, (list, tuple)) and len(cve) > 2 else "HIGH"
                    sc = SEVERITY_COLOR.get(sev, "")
                    print(f"      {sc}-> {cve_id}{RS}  {DM}{desc}{RS}")

    # Source maps
    if total_sourcemaps > 0:
        section(f"SOURCE MAPS ({total_sourcemaps} found)")
        for r in all_results:
            for sm in r.get("source_maps", []):
                short_url = r["url"].split("/")[-1][:50]
                print(f"  {CY}-{RS} {DM}[{short_url}]{RS} {sm['url'][:100]}")
        print(f"\n  {Y}{BR}[!] Source maps may expose original source code!{RS}")
        print(f"  {DM}  Try: curl <sourcemap_url> | python -m json.tool{RS}")

    # Subdomain takeover
    if total_takeover > 0:
        section(f"SUBDOMAIN TAKEOVER INDICATORS ({total_takeover} found)")
        for r in all_results:
            for tk in r.get("takeover", []):
                sc = SEVERITY_COLOR.get(tk.get("severity", "MEDIUM"), "")
                short_url = r["url"].split("/")[-1][:50]
                print(f"  {sc}{BR}[{tk['severity'][:4]}]{RS} "
                      f"{Y}{tk['service']:<30}{RS} "
                      f"{DM}{tk['type']}{RS}  "
                      f"{DM}{short_url}{RS}")

    # CORS misconfigurations
    if cors_findings:
        section(f"CORS MISCONFIGURATIONS ({len(cors_findings)} found)")
        for cf in cors_findings:
            sc = SEVERITY_COLOR.get(cf.get("severity", "MEDIUM"), "")
            creds = f" {R}+ Credentials{RS}" if cf.get("credentials") else ""
            print(f"  {sc}{BR}[{cf['severity'][:4]}]{RS} "
                  f"{Y}{cf['type']:<30}{RS} "
                  f"{DM}Origin: {cf['origin_tested']}{RS}{creds}")
            if verbose:
                print(f"    {DM}URL: {cf['url'][:100]}{RS}")
                print(f"    {DM}ACAO: {cf['acao']}{RS}")

    # Endpoints
    if total_endpoints > 0:
        all_eps = sorted(set(ep for r in all_results for ep in r["endpoints"]))
        section(f"ENDPOINTS ({total_endpoints} found, {len(all_eps)} unique)")

        display_eps = all_eps if verbose else [e for e in all_eps if _display_endpoint(e)]
        api_eps   = [e for e in display_eps if re.search(r'/api/|/v\d+/|/rest/|/graphql', e, re.I)]
        auth_eps  = [e for e in display_eps if re.search(r'/(?:login|logout|auth|oauth|signup|register|password|session)\b|token|account', e, re.I)]
        admin_eps = [e for e in display_eps if re.search(r'/(?:admin|manage|dashboard|console|panel|staff|internal|secure)\b', e, re.I)]
        upload_eps= [e for e in display_eps if re.search(r'/(?:upload|file|import|attachment)\b', e, re.I)]
        other_eps = [e for e in all_eps if e not in api_eps + auth_eps + admin_eps + upload_eps]
        other_eps = other_eps if verbose else [e for e in other_eps if _display_endpoint(e)]

        if not verbose and len(display_eps) != len(all_eps):
            print(f"  {DM}Showing {len(display_eps)} likely endpoint candidates; {len(all_eps) - len(display_eps)} noisy/static/code fragments hidden. Use --verbose for raw output.{RS}")

        categories = [
            ("API Endpoints",    api_eps,    G),
            ("Auth Endpoints",   auth_eps,   R),
            ("Admin Endpoints",  admin_eps,  f"{R}{BR}"),
            ("Upload Endpoints", upload_eps, Y),
            ("Other Endpoints",  other_eps[:100], DM),
        ]
        for category, eps, color in categories:
            if eps:
                print(f"\n  {color}{BR}-- {category} ({len(eps)}) --{RS}")
                limit = len(eps) if verbose else min(30, len(eps))
                for ep in eps[:limit]:
                    print(f"    {color}-{RS} {ep[:120]}")
                if len(eps) > limit:
                    print(f"    {DM}  ... and {len(eps)-limit} more (use --verbose){RS}")

    # Subdomains
    if total_subdomains > 0:
        section(f"SUBDOMAINS EXTRACTED ({total_subdomains} unique)")
        all_subs = sorted(set(s for r in all_results for s in r.get("subdomains", [])))
        limit = len(all_subs) if verbose else min(30, len(all_subs))
        for sub in all_subs[:limit]:
            print(f"  {CY}-{RS} {sub}")
        if len(all_subs) > limit:
            print(f"  {DM}  ... and {len(all_subs)-limit} more (use --verbose){RS}")

    # Environment variables
    if total_env_vars > 0 and verbose:
        section(f"ENVIRONMENT VARIABLES ({total_env_vars} referenced)")
        all_vars = sorted(set(v for r in all_results for v in r.get("env_vars", [])))
        for var in all_vars[:50]:
            print(f"  {B}-{RS} process.env.{var}")

    # Sensitive comments
    if total_comments > 0:
        section(f"SENSITIVE COMMENTS ({total_comments} found)")
        all_cmts = [(r["url"], c) for r in all_results for c in r["comments"]]
        limit = len(all_cmts) if verbose else min(20, len(all_cmts))
        for url, cmt in all_cmts[:limit]:
            short_url = url.split("/")[-1][:40]
            text = cmt["text"] if isinstance(cmt, dict) else str(cmt)
            short_cmt = text[:120].replace("\n", " ")
            line = cmt.get("line", "?") if isinstance(cmt, dict) else "?"
            print(f"  {Y}-{RS} {DM}[{short_url}:L{line}]{RS} {short_cmt}")
        if len(all_cmts) > limit:
            print(f"  {DM}  ... and {len(all_cmts)-limit} more (use --verbose){RS}")


def _display_endpoint(ep):
    """Keep normal terminal output focused on actionable endpoint candidates."""
    ep = str(ep or "").strip()
    if not ep or len(ep) < 2:
        return False
    if re.search(r'\$\{|concat\(|\{headers:|function\(|=>|^\W{2,}|%url%|%id%', ep):
        return False
    if ep.startswith("#") or ep in {"click", "close", "error", "critical", "history-scroll"}:
        return False
    if re.match(r'https?://www\.w3\.org/', ep, re.I):
        return False
    if re.search(r'\.(?:js|mjs|png|jpg|jpeg|gif|svg|webp|ico|css|woff2?|ttf)(?:[?#]|$)', ep, re.I):
        return False
    if re.search(r'googletagmanager\.com/(?:gtm|ns)\.(?:js|html?)|google-analytics\.com', ep, re.I):
        return False
    return ep.startswith("/") or ep.startswith("http://") or ep.startswith("https://") or ep.startswith("ws://") or ep.startswith("wss://")


def _redact_secret(value, keep_start=6, keep_end=4):
    """Return a report-safe secret preview."""
    value = "" if value is None else str(value)
    if len(value) <= keep_start + keep_end + 3:
        return "[REDACTED]"
    return f"{value[:keep_start]}...{value[-keep_end:]} [REDACTED]"


def _sanitize_results(all_results, redact_secrets=True):
    """Copy analysis results and redact secret values/context for saved reports."""
    sanitized = copy.deepcopy(all_results)
    if not redact_secrets:
        return sanitized
    for result in sanitized:
        for secret in result.get("secrets", []):
            if "value" in secret:
                secret["value"] = _redact_secret(secret["value"])
            if "context" in secret:
                secret["context"] = "[REDACTED]"
    return sanitized


def save_report(all_results, output_dir, target, cors_findings=None, redact_secrets=True):
    """Save reports in JSON, TXT endpoints, TXT secrets, and HTML formats."""
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_target = re.sub(r'[^\w\-.]', '_', target)
    report_findings = _sanitize_results(all_results, redact_secrets=redact_secrets)

    # JSON report
    json_path = Path(output_dir) / f"bountyforge_{safe_target}_{ts}.json"
    report = {
        "tool":      "BountyForge v2.3",
        "target":    target,
        "timestamp": ts,
        "summary": {
            "js_files":     len(all_results),
            "secrets":      sum(len(r["secrets"])    for r in all_results),
            "endpoints":    sum(len(r["endpoints"])  for r in all_results),
            "frameworks":   sum(len(r["frameworks"]) for r in all_results),
            "cves":         sum(len(c["cves"]) for r in all_results for c in r["frameworks"]),
            "dom_xss_flows":sum(len(r.get("dom_xss",{}).get("flows",[])) for r in all_results),
            "source_maps":  sum(len(r.get("source_maps",[])) for r in all_results),
            "takeover":     sum(len(r.get("takeover",[])) for r in all_results),
            "subdomains":   len(set(s for r in all_results for s in r.get("subdomains",[]))),
            "cors_misconfigs": len(cors_findings) if cors_findings else 0,
        },
        "findings": report_findings,
        "redacted": redact_secrets,
    }
    if cors_findings:
        report["cors_findings"] = cors_findings

    json_path.write_text(json.dumps(report, indent=2, default=str))
    log("OK", f"JSON report  -> {G}{json_path}{RS}")

    # Endpoints file
    ep_path = Path(output_dir) / f"endpoints_{safe_target}_{ts}.txt"
    all_eps = sorted(set(ep for r in all_results for ep in r["endpoints"]))
    ep_path.write_text("\n".join(all_eps))
    log("OK", f"Endpoints    -> {G}{ep_path}{RS} ({len(all_eps)} unique)")

    # Secrets file
    sec_path = Path(output_dir) / f"secrets_{safe_target}_{ts}.txt"
    lines = []
    for r in report_findings:
        for s in r["secrets"]:
            original = s.get("original_severity")
            original_note = f" | original {original}" if original and original != s.get("severity") else ""
            triage = f"\n  triage: {s.get('triage_note')}" if s.get("triage_note") else ""
            lines.append(
                f"[{s['severity']}] {s['type']} | confidence {s.get('confidence', 'UNKNOWN')}{original_note} | line {s['line']} | {r['url']}\n"
                f"  {s['value'][:200]}{triage}"
            )
    sec_path.write_text("\n\n".join(lines))
    log("OK", f"Secrets      -> {G}{sec_path}{RS} ({len(lines)} found)")

    # Subdomains file
    all_subs = sorted(set(s for r in all_results for s in r.get("subdomains", [])))
    if all_subs:
        sub_path = Path(output_dir) / f"subdomains_{safe_target}_{ts}.txt"
        sub_path.write_text("\n".join(all_subs))
        log("OK", f"Subdomains   -> {G}{sub_path}{RS} ({len(all_subs)} unique)")

    # Source maps file
    all_maps = []
    for r in all_results:
        for sm in r.get("source_maps", []):
            all_maps.append(sm["url"])
    if all_maps:
        map_path = Path(output_dir) / f"sourcemaps_{safe_target}_{ts}.txt"
        map_path.write_text("\n".join(all_maps))
        log("OK", f"Source Maps  -> {G}{map_path}{RS} ({len(all_maps)} found)")

    # Params for QSReplace file
    param_urls = [e for e in all_eps if "?" in e and "=" in e]
    if param_urls:
        qs_path = Path(output_dir) / f"params_qsreplace_{safe_target}_{ts}.txt"
        qs_path.write_text("\n".join(param_urls))
        log("OK", f"Params(qsr)  -> {G}{qs_path}{RS} ({len(param_urls)} URLs)")

    # DOM XSS flows file (deduplicated)
    seen_flow_keys = set()
    xss_flows = []
    for r in all_results:
        for flow in r.get("dom_xss", {}).get("flows", []):
            flow_key = (flow["source"], flow["sink"])
            if flow_key not in seen_flow_keys:
                seen_flow_keys.add(flow_key)
                xss_flows.append(
                    f"[{flow['severity']}] {flow['source']} -> {flow['sink']} "
                    f"| {r['url']}"
                )
    if xss_flows:
        xss_path = Path(output_dir) / f"dom_xss_{safe_target}_{ts}.txt"
        xss_path.write_text("\n".join(xss_flows))
        log("OK", f"DOM XSS      -> {G}{xss_path}{RS} ({len(xss_flows)} unique flows)")

    # HTML report
    html_path = Path(output_dir) / f"bountyforge_{safe_target}_{ts}.html"
    html_content = _generate_html_report(report, target, ts)
    html_path.write_text(html_content, encoding="utf-8")
    log("OK", f"HTML report  -> {G}{html_path}{RS}")

    return json_path, html_path


def _generate_html_report(report, target, ts):
    """Generate a comprehensive HTML report."""

    # Build secrets table
    secrets_html = ""
    for r in report["findings"]:
        for s in r["secrets"]:
            sc = {
                "CRITICAL": "#ff4444", "HIGH": "#ff8800",
                "MEDIUM": "#ffcc00", "LOW": "#888888"
            }.get(s["severity"], "#888")
            secrets_html += f"""
            <tr>
                <td><span style="background:{sc};color:#000;padding:2px 6px;border-radius:3px;font-size:11px">{html.escape(s['severity'])}</span></td>
                <td>{html.escape(s['type'])}</td>
                <td>line {s['line']}</td>
                <td><code style="font-size:11px;word-break:break-all">{html.escape(s['value'][:100])}</code></td>
                <td style="font-size:11px;color:#888">{html.escape(r['url'].split('/')[-1][:40])}</td>
            </tr>"""

    # Build endpoints
    endpoints_html = ""
    all_eps = sorted(set(ep for r in report["findings"] for ep in r["endpoints"]))
    for ep in all_eps[:500]:
        cat = "api" if re.search(r'/api/|/v\d+/', ep, re.I) else \
              "auth" if re.search(r'login|auth|token|oauth', ep, re.I) else \
              "admin" if re.search(r'admin|dashboard|panel', ep, re.I) else "other"
        color = {"api": "#3fb950", "auth": "#ff6666", "admin": "#ff4444", "other": "#888"}.get(cat, "#888")
        endpoints_html += f'<div style="padding:2px 0"><span style="color:{color}">-</span> <code>{html.escape(ep[:150])}</code></div>'

    # Build frameworks table
    fw_html = ""
    for r in report["findings"]:
        for fw in r["frameworks"]:
            cve_html = ""
            if fw["cves"]:
                for cve in fw["cves"]:
                    cve_id = cve[0] if isinstance(cve, (list, tuple)) else cve.get("id", "?")
                    desc = cve[1] if isinstance(cve, (list, tuple)) else cve.get("desc", "")
                    cve_html += (
                        f'<div style="margin:2px 0">'
                        f'<span style="background:#ff4444;color:#fff;padding:1px 5px;border-radius:3px;font-size:10px">{html.escape(str(cve_id))}</span>'
                        f' <span style="color:#888;font-size:11px">{html.escape(str(desc))}</span>'
                        f'</div>'
                    )
            fw_html += f"""
            <tr>
                <td><b>{html.escape(fw['name'])}</b></td>
                <td>v{html.escape(fw['version'])}</td>
                <td>{cve_html or '<span style="color:#888">none</span>'}</td>
                <td style="font-size:11px;color:#888">{html.escape(r['url'].split('/')[-1][:40])}</td>
            </tr>"""

    # Build DOM XSS section (deduplicated)
    xss_html = ""
    seen_xss_keys = set()
    for r in report["findings"]:
        for flow in r.get("dom_xss", {}).get("flows", []):
            flow_key = (flow["source"], flow["sink"])
            if flow_key in seen_xss_keys:
                continue
            seen_xss_keys.add(flow_key)
            # Count how many files have this flow
            file_count = sum(1 for r2 in report["findings"]
                           for f2 in r2.get("dom_xss", {}).get("flows", [])
                           if f2["source"] == flow["source"] and f2["sink"] == flow["sink"])
            xss_html += f"""
            <tr>
                <td><span style="background:#ff4444;color:#fff;padding:2px 6px;border-radius:3px;font-size:11px">{html.escape(flow['severity'])}</span></td>
                <td>{html.escape(flow['source'])}</td>
                <td>-&gt;</td>
                <td>{html.escape(flow['sink'])}</td>
                <td>{file_count} file{'s' if file_count > 1 else ''}</td>
                <td style="font-size:11px;color:#888">{html.escape(r['url'].split('/')[-1][:40])}</td>
            </tr>"""

    # Build source maps section
    maps_html = ""
    for r in report["findings"]:
        for sm in r.get("source_maps", []):
            maps_html += f'<div style="padding:3px 0"><code style="font-size:12px">{html.escape(sm["url"][:150])}</code></div>'

    # Build takeover section
    takeover_html = ""
    for r in report["findings"]:
        for tk in r.get("takeover", []):
            sc = {"HIGH": "#ff4444", "MEDIUM": "#ffcc00"}.get(tk.get("severity", "MEDIUM"), "#888")
            takeover_html += f"""
            <tr>
                <td><span style="background:{sc};color:#000;padding:2px 6px;border-radius:3px;font-size:11px">{html.escape(tk.get('severity','MEDIUM'))}</span></td>
                <td>{html.escape(tk['service'])}</td>
                <td>{html.escape(tk['type'])}</td>
                <td style="font-size:11px;color:#888">{html.escape(r['url'].split('/')[-1][:40])}</td>
            </tr>"""


    sm = report["summary"]

    return f"""<!DOCTYPE html>
<html><head>
<meta charset="UTF-8">
<title>BountyForge v2.3 Report - {html.escape(target)}</title>
<style>
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{font-family:'Segoe UI','Courier New',monospace;background:#0d1117;color:#c9d1d9;padding:20px;max-width:1400px;margin:0 auto}}
  h1{{color:#58a6ff;margin-bottom:5px;font-size:28px}}
  h2{{color:#8b949e;font-size:14px;font-weight:normal;margin-bottom:20px}}
  .card{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:20px;margin:15px 0}}
  .card h3{{color:#58a6ff;margin-bottom:12px;font-size:16px;border-bottom:1px solid #30363d;padding-bottom:8px}}
  .stats{{display:flex;flex-wrap:wrap;gap:10px;margin:15px 0}}
  .stat{{background:#21262d;border:1px solid #30363d;border-radius:6px;padding:12px 20px;text-align:center;min-width:120px}}
  .stat .num{{font-size:28px;font-weight:bold}}
  .stat .lbl{{font-size:12px;color:#8b949e;margin-top:4px}}
  .red{{color:#ff6b6b}} .green{{color:#3fb950}} .yellow{{color:#d29922}}
  .blue{{color:#58a6ff}} .purple{{color:#bc8cff}} .cyan{{color:#39d2c0}}
  table{{width:100%;border-collapse:collapse;font-size:13px}}
  th{{background:#21262d;padding:8px;text-align:left;color:#8b949e;font-weight:normal;position:sticky;top:0}}
  td{{padding:6px 8px;border-bottom:1px solid #21262d}}
  tr:hover td{{background:#1c2128}}
  code{{background:#21262d;padding:1px 4px;border-radius:3px;font-family:'Courier New';font-size:12px}}
  .eps,.maps{{max-height:400px;overflow-y:auto;font-size:12px;line-height:1.8}}
  .badge{{display:inline-block;padding:2px 8px;border-radius:12px;font-size:11px;font-weight:600}}
  @media(max-width:768px){{.stats{{flex-direction:column}} .stat{{min-width:auto}}}}
</style>
</head><body>
<h1>BountyForge v2.3 Report</h1>
<h2>Target: {html.escape(target)} &nbsp;|&nbsp; Generated: {ts} &nbsp;|&nbsp; Automated Bug Bounty Pipeline</h2>

<div class="card">
<h3>Summary</h3>
<div class="stats">
<div class="stat"><div class="num blue">{sm['js_files']}</div><div class="lbl">JS Files</div></div>
<div class="stat"><div class="num red">{sm['secrets']}</div><div class="lbl">Secrets</div></div>
<div class="stat"><div class="num green">{sm['endpoints']}</div><div class="lbl">Endpoints</div></div>
<div class="stat"><div class="num purple">{sm['frameworks']}</div><div class="lbl">Frameworks</div></div>
<div class="stat"><div class="num yellow">{sm['cves']}</div><div class="lbl">CVEs</div></div>
<div class="stat"><div class="num red">{sm['dom_xss_flows']}</div><div class="lbl">XSS Flows</div></div>
<div class="stat"><div class="num cyan">{sm['source_maps']}</div><div class="lbl">Source Maps</div></div>
<div class="stat"><div class="num red">{sm['takeover']}</div><div class="lbl">Takeover</div></div>
<div class="stat"><div class="num cyan">{sm['subdomains']}</div><div class="lbl">Subdomains</div></div>
<div class="stat"><div class="num yellow">{sm.get('cors_misconfigs',0)}</div><div class="lbl">CORS Issues</div></div>
</div></div>



<div class="card">
<h3>Secrets Found ({sm['secrets']})</h3>
<div style="max-height:500px;overflow-y:auto">
<table><tr><th>Severity</th><th>Type</th><th>Location</th><th>Value (truncated)</th><th>File</th></tr>
{secrets_html or '<tr><td colspan="5" style="color:#888;text-align:center">No secrets found</td></tr>'}
</table></div></div>

{'<div class="card"><h3>DOM XSS Flows (' + str(sm["dom_xss_flows"]) + ')</h3><div style="max-height:400px;overflow-y:auto"><table><tr><th>Severity</th><th>Source</th><th></th><th>Sink</th><th>Lines</th><th>File</th></tr>' + xss_html + '</table></div></div>' if xss_html else ''}

<div class="card">
<h3>Frameworks & CVEs ({sm['frameworks']} detected)</h3>
<div style="max-height:400px;overflow-y:auto">
<table><tr><th>Framework</th><th>Version</th><th>CVEs</th><th>File</th></tr>
{fw_html or '<tr><td colspan="4" style="color:#888;text-align:center">No frameworks detected</td></tr>'}
</table></div></div>

{'<div class="card"><h3>Source Maps (' + str(sm["source_maps"]) + ')</h3><div class="maps">' + maps_html + '</div><p style="color:#d29922;margin-top:10px">[!] Source maps may expose original source code - download and inspect!</p></div>' if maps_html else ''}

{'<div class="card"><h3>Subdomain Takeover (' + str(sm["takeover"]) + ')</h3><div style="max-height:300px;overflow-y:auto"><table><tr><th>Severity</th><th>Service</th><th>Type</th><th>File</th></tr>' + takeover_html + '</table></div></div>' if takeover_html else ''}

<div class="card">
<h3>Endpoints Found ({len(all_eps)})</h3>
<div class="eps">{endpoints_html or '<span style="color:#888">No endpoints found</span>'}</div>
</div>

<div style="text-align:center;color:#30363d;margin:30px 0;font-size:12px">
Generated by BountyForge v2.3 - Automated Authorized Bug Bounty Pipeline
</div>
</body></html>"""
