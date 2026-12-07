# BountyForge v2.3

**Automated Bug Bounty Recon-to-Exploit Pipeline**

> One command. Full pipeline. From subdomains to vulnerabilities.

---

## 🚀 Pipeline Flow

```
① Subdomains → ② Live Hosts → ③ Ports → ④ Dirs → ⑤ URLs → ⑥ JS Analysis → ⑦ Nuclei → ⑧ Report
```

| Phase | What It Does | Tools Used |
|-------|-------------|------------|
| **① Subdomain Enumeration** | Finds all subdomains of target | subfinder (recursive), crt.sh |
| **② Live Host Detection** | Probes subdomains on multiple ports | httpx / httpx-toolkit |
| **③ Port Scanning** | Full port scan + nmap service detection | naabu + nmap |
| **④ Directory Brute-Force** | Finds hidden directories and files | dirsearch |
| **⑤ URL/Param Gathering** | Gathers all URLs and parameters | gau, waybackurls, uro |
| **⑥ JS File Analysis** | Analyzes JS for secrets, endpoints, CVEs, XSS | Built-in (80+ patterns) |
| **⑦ Nuclei Scanning** | Template-based vulnerability scanning | nuclei |
| **⑧ Reporting** | Organized output in JSON, HTML, TXT | Built-in |

---

## 🔥 Features

| Feature | Description |
|---------|-------------|
| **80+ Secret Patterns** | AWS, Azure, GCP, Stripe, Discord, Telegram, GitHub, Firebase, and more |
| **25+ Framework Detection** | jQuery, React, Angular, Vue, Lodash, Moment, Bootstrap + CVE mapping |
| **DOM XSS Analysis** | Sink/source detection with data flow analysis |
| **Source Map Detection** | Find exposed `.js.map` files that leak original source |
| **JS Deobfuscation** | Hex/Unicode decode, base64, js-beautify unpackers, p-a-c-k-e-d unpack, jsbeautifier |
| **Subdomain Takeover** | 18+ service fingerprints (GitHub Pages, Heroku, S3, etc.) |
| **CORS Misconfiguration** | Tests null origin, arbitrary origin, subdomain bypass |
| **Proxy Rotation** | Rotate through proxy list to avoid IP blocking |
| **Rate Limiting** | Token bucket rate limiter for stealth scanning |
| **Stealth Mode** | Random User-Agents, realistic headers, request delays |
| **Nuclei Integration** | Run nuclei with custom templates on gathered URLs |
| **Comprehensive Reports** | JSON, HTML, TXT (endpoints, secrets, subdomains, source maps) |

---

## 📦 Installation

### Quick Install (Kali/WSL/Linux)

```bash
cd ~/bugbounty-tools/
git clone <repo-url> bountyforge-v2
cd bountyforge-v2

# Install core dependencies
pip3 install -r requirements.txt

# Deobfuscation support is installed from requirements.txt
# Optional manual install/upgrade:
pip3 install -U jsbeautifier

# Optional: Install rich terminal UI
pip3 install rich

# Run directly
python3 bountyforge.py -t example.com --help
```

### Full Install (as package)

```bash
cd bountyforge-v2
pip3 install -e ".[full]"   # Install with all optional deps
bountyforge -t example.com     # Now available as command
```

---

## 🎯 Usage

### Full Pipeline (Single Domain)

```bash
# Run the complete pipeline — subdomains to nuclei
python3 bountyforge.py -t example.com

# Full pipeline with verbose output
python3 bountyforge.py -t example.com --verbose

# Full pipeline with port scanning + nmap
python3 bountyforge.py -t example.com --nmap-cli 'nmap -sV -sC'
```

### Multiple Domains

```bash
# Create a domains file
echo -e "example.com\nexample.org" > domains.txt

# Run pipeline on all domains
python3 bountyforge.py -t example.com -dL domains.txt
```

### Skip Phases

```bash
# Skip port scanning and directory brute-forcing (faster)
python3 bountyforge.py -t example.com --skip-portscan --skip-dirsearch

# Skip nuclei scanning
python3 bountyforge.py -t example.com --skip-nuclei

# Skip crt.sh (if it's slow/down)
python3 bountyforge.py -t example.com --skip-crtsh
```

### Resume From Existing Data

```bash
# Already have subdomains? Skip Phase 1
python3 bountyforge.py -t example.com --subdomains-file subdomains.txt

# Already have URLs? Skip to Phase 5+6
python3 bountyforge.py -t example.com --url-file all_urls.txt

# Already have JS URLs? Skip straight to Phase 6
python3 bountyforge.py -t example.com --js-file jsfiles.txt -T 40 --verbose
```

### Nuclei with Custom Templates

```bash
# Use custom nuclei templates
python3 bountyforge.py -t example.com --nuclei-templates ~/nuclei-templates/

# Multiple template paths
python3 bountyforge.py -t example.com --nuclei-templates ~/custom-templates/,~/more-templates/

# Control nuclei threads and rate
python3 bountyforge.py -t example.com --nuclei-threads 100 --nuclei-rate 300

# Exclude info severity
python3 bountyforge.py -t example.com --nuclei-exclude-severity info
```

### Stealth Mode

```bash
# Stealth mode with proxy rotation
python3 bountyforge.py -t example.com --stealth --proxy-file proxies.txt --rate-limit 5
```

### JS Analysis Only (Advanced)

```bash
# Deep JS analysis with deobfuscation + CORS checking
python3 bountyforge.py -t example.com --js-file js.txt --deobfuscate --check-cors --verbose

# Custom dirsearch wordlist
python3 bountyforge.py -t example.com -w /path/to/wordlist.txt --dirsearch-threads 150
```

### Full Arsenal

```bash
python3 bountyforge.py -t example.com \
    --deobfuscate \
    --check-cors \
    --stealth \
    --rate-limit 10 \
    --nmap-cli 'nmap -sV -sC' \
    --nuclei-templates ~/custom-templates/ \
    --nuclei-exclude-severity info \
    -T 50 \
    --verbose \
    --output results/
```

### Check Available Tools

```bash
python3 bountyforge.py -t _ --check-tools
```

---

## 📊 Output Files

After a scan, you'll find these in the output directory:

| File | Description |
|------|-------------|
| `subdomains_<target>.txt` | All discovered subdomains |
| `subdomains_alive_<target>.txt` | Live hosts (httpx output) |
| `naabu_<target>.txt` | Port scan results |
| `directory_<target>.txt` | Directory brute-force results |
| `params_<target>.txt` | All gathered URLs/params |
| `filterparam_<target>.txt` | Filtered/deduped URLs (uro) |
| `jsfiles_<target>.txt` | Extracted JS file URLs |
| `bountyforge_<target>_<ts>.json` | Full JSON report with all JS findings |
| `bountyforge_<target>_<ts>.html` | Interactive HTML report |
| `endpoints_<target>_<ts>.txt` | All discovered endpoints |
| `secrets_<target>_<ts>.txt` | All secrets with severity |
| `dom_xss_<target>_<ts>.txt` | DOM XSS flow details |
| `nuclei_<target>.txt` | Nuclei vulnerability findings |

---

## 🔧 All CLI Options

```
Target:
  -t, --target          Target domain (required)
  -dL, --domain-list    File with multiple domains
  -jf, --js-file        File with JS URLs (skip to Phase 6)
  -uf, --url-file       File with all URLs (skip to Phase 5)
  --subdomains-file     File with subdomains (skip Phase 1)
  -o, --output          Output directory

Performance:
  -T, --threads         Thread count (default: 20)
  -to, --timeout        HTTP timeout seconds (default: 15)
  -l, --limit           Max JS files (0=all, default: 500)
  --retries             HTTP retry count (default: 3)

Phase Controls:
  --skip-crtsh          Skip crt.sh passive enumeration
  --skip-httpx          Skip httpx live host detection
  --skip-portscan       Skip naabu port scanning
  --skip-dirsearch      Skip dirsearch directory brute-force
  --skip-scrape         Skip scraping live hosts for JS
  --skip-nuclei         Skip nuclei vulnerability scanning
  --skip-xss            Skip DOM XSS analysis
  --skip-sourcemaps     Skip source map detection
  --skip-takeover       Skip subdomain takeover detection

httpx Options:
  --httpx-ports         Ports for httpx (default: 443,80,8080,8000,8888)

Port Scanning:
  --nmap-cli            nmap command for naabu (e.g., 'nmap -sV -sC')

Directory Brute-Force:
  -w, --wordlist        Wordlist for dirsearch
  --dirsearch-threads   Threads for dirsearch (default: 100)

Nuclei Options:
  --nuclei-templates    Custom template path(s), comma-separated
  --nuclei-threads      Nuclei concurrency (default: 70)
  --nuclei-rate         Nuclei rate limit req/s (default: 200)
  --nuclei-exclude-severity  Exclude severity (e.g., 'info')

JS Analysis:
  --deobfuscate         Enable JS deobfuscation
  --aggressive-deobf    Aggressive deobfuscation
  --check-cors          Check for CORS misconfigs

Stealth & Evasion:
  --stealth             Stealth mode (random UA, delays)
  --proxy-file          Proxy list file for rotation
  --rate-limit          Max requests/second (0=unlimited)

Misc:
  -v, --verbose         Show all findings
  --check-tools         Check tool availability
```

---

## 🔗 External Tools Integration

BountyForge integrates with these bug bounty tools (install what you need):

| Tool | Purpose | Install |
|------|---------|---------| 
| subfinder | Subdomain enumeration | `go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| httpx | HTTP probing | `go install github.com/projectdiscovery/httpx/cmd/httpx@latest` |
| gau | URL gathering | `go install github.com/lc/gau/v2/cmd/gau@latest` |
| waybackurls | Wayback URLs | `go install github.com/tomnomnom/waybackurls@latest` |
| dnsx | DNS resolution | `go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest` |
| naabu | Port scanning | `go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest` |
| nuclei | Vuln scanning | `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` |
| dirsearch | Dir brute-force | `pip3 install dirsearch` |
| uro | URL dedup | `pip3 install uro` |
| anew | Deduplication | `go install github.com/tomnomnom/anew@latest` |
| qsreplace | Query replacement | `go install github.com/tomnomnom/qsreplace@latest` |

---

## 📋 Proxy File Format

```
# proxies.txt
http://1.2.3.4:8080
http://user:pass@5.6.7.8:3128
socks5://9.10.11.12:1080
```

---

## ⚠️ Disclaimer

This tool is intended for **authorized bug bounty testing and security research only**.
Always ensure you have explicit permission before scanning any target.
The author is not responsible for any misuse of this tool.

---

## 📄 License

MIT License — Use freely for bug bounty and security research.
# BountyForge v2.3

Authorized bug bounty recon and JavaScript analysis toolkit.

## New in v2.3

- Non-interactive advanced JS analysis mode.
- TLS verification is enabled by default.
- Reported secret values are redacted by default.
- Local HackTricks methodology indexing with search/topic commands.
- Optional `--insecure` mode for broken lab targets.
- Optional `--deobfuscate`, `--check-cors`, `--stealth`, `--proxy-file`, and `--rate-limit`.
- Original guided interactive recon still works with `python3 bountyforge.py`.

## Safe Usage

Only scan systems where you have explicit authorization. This tool is intended for bug bounty and internal security testing, not unauthorized access, malware, persistence, credential theft, or destructive activity.

## Advanced CLI Examples

Analyze known JavaScript URLs:

```bash
python3 bountyforge.py -t example.com --js-file js_urls.txt -o results/example --deobfuscate --check-cors --verbose
```

Extract exposed source maps and analyze the recovered source files:

```bash
python3 bountyforge.py -t example.com --js-file js_urls.txt -o results/example --extract-sourcemaps --use-hacktricks --verbose
```

Extract `.js` URLs from a larger URL list and analyze them:

```bash
python3 bountyforge.py -t example.com --url-file all_urls.txt -o results/example -T 40 --limit 1000
```

Use stealth pacing for authorized rate-sensitive targets:

```bash
python3 bountyforge.py -t example.com --js-file js_urls.txt --stealth --rate-limit 5 --delay-min 0.2 --delay-max 1.0
```

Check external tool availability:

```bash
python3 bountyforge.py --check-tools
```

Reports are redacted by default. To save raw secret values for a private local case folder only:

```bash
python3 bountyforge.py -t example.com --js-file js_urls.txt --no-redact-secrets
```

## HackTricks Methodology

BountyForge builds a local, searchable HackTricks knowledge base from every Markdown page and supported image in your clone. Full Markdown text, headings, code/payload cues, methodology steps, prerequisites, chains, links, image metadata, and available OCR text are indexed. Search ranks the best 30 pages, prints the first 12, and saves the ranked results to `hacktricks_search_results.txt`.

Build or refresh the complete index:

```bash
python3 bountyforge.py --kb-build --hacktricks-path ~/hacktricks/src
python3 bountyforge.py stats
```

Unchanged pages and images are reused on later builds. `--use-hacktricks` automatically rebuilds when the index is over seven days old, its schema changes, or the local HackTricks source is newer.

Open the interactive intelligence menu:

```bash
python3 bountyforge.py menu
```

Search the full knowledge base:

```bash
python3 bountyforge.py search "DOM XSS postMessage"
python3 bountyforge.py search "CVE-2025-64755"
python3 bountyforge.py bypass XSS
python3 bountyforge.py topics OAuth
```

Generate a plan from an existing BountyForge JSON report:

```bash
python3 bountyforge.py plan results/example/bountyforge_example_YYYYMMDD_HHMMSS.json
```

HackTricks recommendations are testing references, not proof of a vulnerability. Validate scope, prerequisites, behavior, and impact before reporting a finding.

The lightweight methodology commands remain available and read the local clone directly:

List coverage:

```bash
python3 bountyforge.py --methodology-list --hacktricks-path ~/hacktricks/src
```

Search local HackTricks:

```bash
python3 bountyforge.py --methodology-search ssrf
python3 bountyforge.py --methodology-search "request smuggling"
```

Print an authorized testing playbook:

```bash
python3 bountyforge.py --methodology-topic idor
python3 bountyforge.py --methodology-topic graphql
```

After JS analysis, BountyForge writes `methodology_recommendations_<target>.md` with next checks mapped to findings and local HackTricks pages.

## PortSwigger Academy Intelligence

BountyForge includes a local PortSwigger Web Security Academy intelligence layer. It stores structured, derived methodology patterns for all indexed labs, not copied walkthrough prose. The patterns map real scan artifacts to testing ideas, validation steps, false-positive checks, and the official lab reference.

Check coverage:

```bash
python3 bountyforge.py portswigger-stats
```

Search lab-derived patterns:

```bash
python3 bountyforge.py portswigger-patterns "jwt kid path traversal"
python3 bountyforge.py portswigger-patterns "graphql csrf form urlencoded mutation"
python3 bountyforge.py portswigger-patterns "web cache deception path delimiter"
python3 bountyforge.py portswigger-patterns "api mass assignment hidden json field"
```

Recommend PortSwigger checks from an existing target folder:

```bash
python3 bountyforge.py portswigger-recommend ./results/example
python3 bountyforge.py portswigger-recommend ./burp_results
```

The index covers every PortSwigger lab currently bundled with BountyForge:

```text
31 categories
274 labs indexed
274/274 solution patterns mapped
```

Use these recommendations as guided methodology, not proof. A reportable finding still needs in-scope validation, reproducible behavior, impact, and false-positive elimination.

## Hypothesis Engine

The hypothesis engine reads BountyForge output, Burp captures, JS analysis, HackTricks context, CVE context, and PortSwigger patterns to produce a prioritized manual-validation queue.

```bash
python3 bountyforge.py hypotheses ./results/example
python3 bountyforge.py hypotheses ./burp_results
```

Outputs are written into the input folder:

```text
bountyforge_hypotheses_<timestamp>.json
bountyforge_hypotheses_<timestamp>.md
```

Open the Markdown report first. It explains the evidence basis, suggested checks, and why each item is still a hypothesis until validated.

## Burp Intelligence

BountyForge can import Burp HTTP history XML or sync live Burp MCP history into clean local files that the hypothesis engine can read.

Import exported Burp XML:

```bash
python3 bountyforge.py burp-import burp-history.xml -o ./burp_results --burp-include-responses
```

Sync live Burp MCP history:

```bash
python3 bountyforge.py burp-mcp-sync \
  --sse-url http://127.0.0.1:9876 \
  --mcp-max-items 500 \
  --burp-include-responses \
  -o ./burp_results
```

Optional target filter:

```bash
python3 bountyforge.py burp-mcp-sync \
  --sse-url http://127.0.0.1:9876 \
  --burp-target example.com \
  --mcp-max-items 500 \
  --burp-include-responses \
  -o ./burp_results
```

Generated files include:

```text
burp_requests.jsonl
burp_requests_pretty.txt
burp_urls.txt
burp_params.txt
burp_json_keys.txt
burp_auth_flows.txt
burp_uploads.txt
burp_graphql.txt
burp_interesting_responses.txt
burp_report.md
```

If MCP output is truncated by the proxy, use Burp/Logger++ XML/JSON export and import it with `burp-import` for full request and response bodies.

## CVE Intelligence

BountyForge can index local CVE sources and match technology/version evidence against known CVE records.

```bash
python3 bountyforge.py cve-build --cvelist-path ~/cvelistV5 --local-cves-path ~/CVEs
python3 bountyforge.py cve-stats
python3 bountyforge.py cve-search "jquery 3.4.1 xss"
```

CVE matches are leads. Confirm the exact library, version, reachable code path, vulnerable configuration, and impact before reporting.

## JS Resume, Cache, and Beautify

The JS analysis stage is resumable. BountyForge writes live checkpoints and a fetch cache so interrupted runs can continue without re-analyzing everything.

Important paths:

```text
<target>/js_analysis/fetched_js/
<target>/js_analysis/checkpoint_bountyforge_<target>.json
<target>/js_analysis/checkpoint_*
<target>/js_analysis/bountyforge_<target>_<timestamp>.json
<target>/js_analysis/bountyforge_<target>_<timestamp>.html
```

Guided mode shows these paths before analysis starts. If a checkpoint exists, choose resume to skip already analyzed JS URLs.

Recommended large-target settings:

```text
Max JS files to analyze: 0
Threads for fetching: 20-40
Threads for JS analysis: 20-40
Beautify/deobfuscate: Y
Aggressive static string cleanup: N
Max deobfuscated files to save: 200-500
```

For very large targets, analyze in batches rather than forcing all files through beautification at once. This keeps memory stable and preserves useful checkpoints.

## Interactive Mode

Run the guided recon pipeline:

```bash
python3 bountyforge.py
```

The guided mode still integrates tools such as `subfinder`, `httpx`, `gau`, `waybackurls`, `naabu`, `uro`, and `nuclei` when installed.

### URL collection checkpoints

- GAU asks for its native worker-thread count.
- `waybackurls` has no native threads flag, so BountyForge asks for the number of parallel domain workers.
- Every unique URL is flushed immediately to `gau_urls.txt` or `wayback_urls.txt` while the command runs.
- Press `Ctrl+C` to interrupt a stage. URLs already received remain saved; rerunning that stage resumes from the checkpoint and ignores duplicates.
- Pressing the Escape key alone does not stop a terminal process; use `Ctrl+C`.

---

# Legacy README
