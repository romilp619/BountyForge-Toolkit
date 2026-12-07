#!/usr/bin/env python3
"""
BountyForge v2.3 - Display & Logging Module
ASCII-safe terminal output with color-coded severity, progress bars, and sections.
"""

import sys
from datetime import datetime

try:
    from colorama import Fore, Back, Style, init
    init(autoreset=True)
    HAS_COLORAMA = True
except ImportError:
    HAS_COLORAMA = False

    class _Dummy:
        def __getattr__(self, _):
            return ""

    Fore = Back = Style = _Dummy()

# Color aliases
R = Fore.RED
G = Fore.GREEN
Y = Fore.YELLOW
B = Fore.BLUE
M = Fore.MAGENTA
CY = Fore.CYAN
W = Fore.WHITE
BR = Style.BRIGHT
DM = Style.DIM
RS = Style.RESET_ALL

# Severity colors
SEVERITY_COLOR = {
    "CRITICAL": f"{R}{BR}",
    "HIGH": f"{R}",
    "MEDIUM": f"{Y}",
    "LOW": f"{DM}",
    "INFO": f"{CY}",
}


def banner():
    """Print the BountyForge v2.3 banner."""
    line = "=" * 74
    print(f"""
{M}{BR}{line}
{CY}{BR}  BountyForge v2.3
{M}{BR}{line}
{G}  Automated | Secrets | Endpoints | CVEs | XSS | Methodology
{Y}  Subdomains | httpx | gau | waybackurls | dnsx | anew | naabu
{CY}  Deobfuscation | CORS | Takeover | Resume Mode | Triage
{M}{BR}{line}{RS}
""")


def log(level, msg, end="\n"):
    """Print a timestamped, color-coded log message."""
    ts = datetime.now().strftime("%H:%M:%S")
    icons = {
        "INFO": f"{CY}[*]{RS}",
        "OK": f"{G}[OK]{RS}",
        "WARN": f"{Y}[!]{RS}",
        "ERROR": f"{R}[ERR]{RS}",
        "FOUND": f"{M}{BR}[FOUND]{RS}",
        "SECTION": f"{B}{BR}[>]{RS}",
        "THREAD": f"{CY}[THREAD]{RS}",
        "TOOL": f"{Y}[TOOL]{RS}",
        "AI": f"{M}{BR}[AI]{RS}",
        "VULN": f"{R}{BR}[VULN]{RS}",
        "DEOBF": f"{CY}[DEOBF]{RS}",
        "CORS": f"{Y}[CORS]{RS}",
        "TAKEOVER": f"{R}[TAKEOVER]{RS}",
        "STEALTH": f"{DM}[STEALTH]{RS}",
    }
    icon = icons.get(level, f"[{level}]")
    print(f"{DM}{ts}{RS} {icon} {msg}", end=end, flush=True)


def section(title):
    """Print a section header bar."""
    width = 70
    bar = "-" * width
    print(f"\n{B}{BR}{bar}{RS}")
    print(f"{B}{BR}  {title}{RS}")
    print(f"{B}{BR}{bar}{RS}")


def progress_bar(done, total, prefix="", color=CY, width=25):
    """Print an inline progress bar."""
    if total == 0:
        return
    pct = int(done / total * 100)
    filled = pct * width // 100
    bar = "#" * filled + "-" * (width - filled)
    print(f"\r  {color}[{bar}]{RS} {done}/{total} ({pct}%) {prefix}  ", end="", flush=True)


def print_table(headers, rows, colors=None):
    """Print a formatted table."""
    if not rows:
        return
    col_widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            col_widths[i] = max(col_widths[i], len(str(cell)))

    header_line = " | ".join(f"{h:<{col_widths[i]}}" for i, h in enumerate(headers))
    print(f"  {BR}{header_line}{RS}")
    print(f"  {'-' * (sum(col_widths) + 3 * (len(headers) - 1))}")

    for row in rows:
        cells = []
        for i, cell in enumerate(row):
            c = colors[i] if colors and i < len(colors) else ""
            cells.append(f"{c}{str(cell):<{col_widths[i]}}{RS}")
        print(f"  {' | '.join(cells)}")


def print_finding(severity, finding_type, detail, file_info="", line=None):
    """Print a single finding with severity coloring."""
    sc = SEVERITY_COLOR.get(severity, "")
    line_info = f"line {line:>5}" if line else "       "
    print(
        f"    {sc}{BR}[{severity[:4]:>4}]{RS} "
        f"{Y}{finding_type:<35}{RS} "
        f"{DM}{line_info}{RS}  "
        f"{DM}{file_info[:50]}{RS}"
    )


def error_exit(msg, code=1):
    """Print error and exit."""
    log("ERROR", msg)
    sys.exit(code)
