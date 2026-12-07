#!/usr/bin/env python3
"""
ANSI-to-HTML converter for BountyForge output.
Pipe terminal output through this to save with colors preserved.

Usage:
  python3 bountyforge.py ... 2>&1 | python3 save_colored.py output.html
  
  # Or capture both terminal + file:
  python3 bountyforge.py ... 2>&1 | tee >(python3 save_colored.py output.html)
"""

import sys
import re
import os
from datetime import datetime

# ANSI color code → CSS color mapping
ANSI_COLORS = {
    '30': '#4d4d4d',   # Black
    '31': '#ff5555',   # Red
    '32': '#50fa7b',   # Green
    '33': '#f1fa8c',   # Yellow
    '34': '#6272a4',   # Blue
    '35': '#ff79c6',   # Magenta
    '36': '#8be9fd',   # Cyan
    '37': '#f8f8f2',   # White
    '90': '#6272a4',   # Bright Black (Gray)
    '91': '#ff6e6e',   # Bright Red
    '92': '#69ff94',   # Bright Green
    '93': '#ffffa5',   # Bright Yellow
    '94': '#d6acff',   # Bright Blue
    '95': '#ff92df',   # Bright Magenta
    '96': '#a4ffff',   # Bright Cyan
    '97': '#ffffff',   # Bright White
}


def ansi_to_html(text):
    """Convert ANSI escape sequences to HTML spans."""
    
    # Escape HTML entities first
    text = text.replace('&', '&amp;')
    text = text.replace('<', '&lt;')
    text = text.replace('>', '&gt;')
    
    result = []
    open_spans = 0
    i = 0
    
    while i < len(text):
        # Match ANSI escape sequence: ESC[ ... m
        match = re.match(r'\x1b\[([0-9;]*)m', text[i:])
        if match:
            codes = match.group(1).split(';')
            styles = []
            
            for code in codes:
                if code == '0' or code == '':
                    # Reset - close all spans
                    result.append('</span>' * open_spans)
                    open_spans = 0
                elif code == '1':
                    styles.append('font-weight:bold')
                elif code == '2':
                    styles.append('opacity:0.6')
                elif code == '3':
                    styles.append('font-style:italic')
                elif code == '4':
                    styles.append('text-decoration:underline')
                elif code in ANSI_COLORS:
                    styles.append(f'color:{ANSI_COLORS[code]}')
                elif code.startswith('4') and len(code) == 2:
                    # Background colors
                    fg_code = str(int(code) - 10)
                    if fg_code in ANSI_COLORS:
                        styles.append(f'background:{ANSI_COLORS[fg_code]}')
            
            if styles:
                result.append(f'<span style="{";".join(styles)}">')
                open_spans += 1
            
            i += match.end()
        else:
            result.append(text[i])
            i += 1
    
    # Close remaining spans
    result.append('</span>' * open_spans)
    
    return ''.join(result)


def generate_html(content, title="BountyForge v2.0 Output"):
    """Wrap converted content in a full HTML page."""
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{title}</title>
<style>
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{
    background: #0d1117;
    color: #c9d1d9;
    font-family: 'JetBrains Mono', 'Fira Code', 'Cascadia Code', 'Consolas', monospace;
    font-size: 13px;
    line-height: 1.6;
    padding: 0;
  }}
  .header {{
    background: linear-gradient(135deg, #161b22 0%, #1a1f2e 100%);
    border-bottom: 1px solid #30363d;
    padding: 20px 30px;
    position: sticky;
    top: 0;
    z-index: 100;
    backdrop-filter: blur(10px);
  }}
  .header h1 {{
    color: #58a6ff;
    font-size: 18px;
    margin-bottom: 4px;
  }}
  .header .meta {{
    color: #8b949e;
    font-size: 12px;
  }}
  .toolbar {{
    background: #161b22;
    border-bottom: 1px solid #21262d;
    padding: 8px 30px;
    display: flex;
    gap: 12px;
    position: sticky;
    top: 65px;
    z-index: 99;
  }}
  .toolbar button {{
    background: #21262d;
    color: #c9d1d9;
    border: 1px solid #30363d;
    padding: 4px 12px;
    border-radius: 6px;
    cursor: pointer;
    font-family: inherit;
    font-size: 12px;
    transition: all 0.2s;
  }}
  .toolbar button:hover {{
    background: #30363d;
    border-color: #58a6ff;
  }}
  .content {{
    padding: 20px 30px;
    white-space: pre-wrap;
    word-wrap: break-word;
    max-width: 100%;
    overflow-x: auto;
  }}
  /* Selection highlight */
  ::selection {{
    background: #264f78;
    color: #fff;
  }}
  /* Scrollbar */
  ::-webkit-scrollbar {{ width: 8px; height: 8px; }}
  ::-webkit-scrollbar-track {{ background: #161b22; }}
  ::-webkit-scrollbar-thumb {{ background: #30363d; border-radius: 4px; }}
  ::-webkit-scrollbar-thumb:hover {{ background: #484f58; }}
  /* Search highlight */
  .highlight {{ background: #e2b714; color: #000; border-radius: 2px; padding: 0 2px; }}
  /* Line numbers (optional) */
  .line-numbers {{
    counter-reset: line;
  }}
  .line-numbers .line::before {{
    counter-increment: line;
    content: counter(line);
    display: inline-block;
    width: 4em;
    text-align: right;
    margin-right: 1em;
    color: #30363d;
    font-size: 11px;
    user-select: none;
  }}
  @media print {{
    body {{ background: #fff; color: #000; }}
    .header, .toolbar {{ display: none; }}
    .content {{ padding: 10px; }}
    span {{ color: inherit !important; }}
  }}
</style>
</head>
<body>
<div class="header">
  <h1>⚡ BountyForge v2.0 — Scan Report</h1>
  <div class="meta">Generated: {ts} | Automated Bug Bounty Pipeline</div>
</div>
<div class="toolbar">
  <button onclick="navigator.clipboard.writeText(document.querySelector('.content').innerText)">📋 Copy Text</button>
  <button onclick="window.print()">🖨️ Print</button>
  <button onclick="toggleSearch()">🔍 Search</button>
  <input type="text" id="searchBox" placeholder="Search..." 
         style="display:none;background:#21262d;color:#c9d1d9;border:1px solid #30363d;padding:4px 8px;border-radius:6px;font-family:inherit;font-size:12px;width:250px"
         oninput="doSearch(this.value)">
</div>
<div class="content">{content}</div>
<script>
function toggleSearch() {{
  var box = document.getElementById('searchBox');
  box.style.display = box.style.display === 'none' ? 'inline-block' : 'none';
  if (box.style.display !== 'none') box.focus();
}}
function doSearch(query) {{
  // Remove old highlights
  document.querySelectorAll('.highlight').forEach(el => {{
    el.outerHTML = el.innerHTML;
  }});
  if (!query || query.length < 2) return;
  var content = document.querySelector('.content');
  var walker = document.createTreeWalker(content, NodeFilter.SHOW_TEXT);
  var nodes = [];
  while (walker.nextNode()) nodes.push(walker.currentNode);
  nodes.forEach(node => {{
    var text = node.textContent;
    var regex = new RegExp('(' + query.replace(/[.*+?^${{}}()|[\\]\\\\]/g, '\\\\$&') + ')', 'gi');
    if (regex.test(text)) {{
      var span = document.createElement('span');
      span.innerHTML = text.replace(regex, '<span class="highlight">$1</span>');
      node.parentNode.replaceChild(span, node);
    }}
  }});
}}
document.addEventListener('keydown', function(e) {{
  if ((e.ctrlKey || e.metaKey) && e.key === 'f') {{
    e.preventDefault();
    toggleSearch();
  }}
}});
</script>
</body>
</html>"""


def main():
    if len(sys.argv) < 2:
        print("Usage: command 2>&1 | python3 save_colored.py output.html")
        print("       python3 save_colored.py input.ansi output.html")
        sys.exit(1)
    
    output_file = sys.argv[-1]
    
    # Read from stdin (piped) or from file
    if not sys.stdin.isatty():
        raw = sys.stdin.read()
    elif len(sys.argv) >= 3:
        with open(sys.argv[1], 'r', errors='replace') as f:
            raw = f.read()
    else:
        print("Error: No input. Pipe command output or specify input file.")
        sys.exit(1)
    
    # Convert ANSI to HTML
    html_content = ansi_to_html(raw)
    full_html = generate_html(html_content)
    
    # Save
    os.makedirs(os.path.dirname(os.path.abspath(output_file)) if os.path.dirname(output_file) else '.', exist_ok=True)
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write(full_html)
    
    # Also save raw text version
    txt_file = output_file.rsplit('.', 1)[0] + '.txt'
    # Strip ANSI codes for plain text
    plain = re.sub(r'\x1b\[[0-9;]*m', '', raw)
    with open(txt_file, 'w', encoding='utf-8') as f:
        f.write(plain)
    
    print(f"\n✓ Colored HTML saved → {output_file}")
    print(f"✓ Plain text saved  → {txt_file}")
    print(f"  Open in browser: file://{os.path.abspath(output_file)}")


if __name__ == "__main__":
    main()
