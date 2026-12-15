"""User-initiated export of results (from the Results tab) to a location the user chooses."""

from __future__ import annotations

import csv
import html
import os
from datetime import datetime

from . import __version__
from .core import CSV_FIELDS, csv_safe, is_web_url, sha256

EXPORT_FIELDS = CSV_FIELDS + ["safety"]


def export_rows(rows: list[dict], path: str, *, case: str = "", scope: str = "", investigator: str = "",
                with_hash: bool = True) -> list[str]:
    """Write rows to `path` as CSV or HTML (by extension). Returns the paths written."""
    fmt = "html" if path.lower().endswith((".html", ".htm")) else "csv"
    stamp = datetime.now().isoformat(timespec="seconds")
    if fmt == "csv":
        with open(path, "w", newline="", encoding="utf-8-sig") as f:  # -sig so Excel reads UTF-8
            w = csv.DictWriter(f, fieldnames=EXPORT_FIELDS, extrasaction="ignore")
            w.writeheader()
            for r in rows:
                w.writerow(csv_safe({k: r.get(k, "") for k in EXPORT_FIELDS}))
    else:
        _write_html(rows, path, case, scope, investigator, stamp)
    written = [path]
    if with_hash:
        hp = path + ".sha256"
        with open(hp, "w", encoding="utf-8") as h:
            h.write(f"{sha256(path)}  {os.path.basename(path)}\n")
            h.write(f"# Exported {stamp} by Dork Runner v{__version__}"
                    f"{' - ' + investigator if investigator else ''} | {scope} | {len(rows)} rows\n")
        written.append(hp)
    return written


def _write_html(rows, path, case, scope, investigator, stamp):
    e = html.escape

    def link(u):
        if not u:
            return ""
        if not is_web_url(u):
            return e(u)
        return f'<a href="{e(u.strip(), quote=True)}" target="_blank" rel="noopener noreferrer">{e(u)}</a>'

    body = "".join(
        f"<tr class='{'flag' if r.get('flag_hits') else ''}'><td>{e(str(r.get('subject', '')))}</td>"
        f"<td>{e(str(r.get('title', '') or r.get('status', '')))}<div class='snip'>{e(str(r.get('snippet', '')))}</div></td>"
        f"<td>{link(r.get('url', ''))}</td><td class='fl'>{e(str(r.get('flag_hits', '')))}</td>"
        f"<td>{e(str(r.get('safety', '')))}</td><td><code>{e(str(r.get('query', '')))}</code></td>"
        f"<td>{e(str(r.get('run_timestamp', '')))}</td></tr>" for r in rows) or "<tr><td colspan='7'>No rows.</td></tr>"
    doc = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; form-action 'none'; base-uri 'none'">
<meta name="referrer" content="no-referrer">
<title>Dork Runner export - {e(case)}</title>
<style>
body{{font:14px/1.45 Segoe UI,Arial,sans-serif;margin:0;color:#1a2326;background:#f6f5f2}}
header{{background:#0c2a2d;color:#ece9e2;padding:18px 28px;border-bottom:4px solid #1f8a85}} header h1{{margin:0;font-size:20px}}
header p{{margin:4px 0 0;color:#9fc9c5;font-size:13px}} main{{padding:20px 28px}}
table{{border-collapse:collapse;width:100%;background:#fffdf9}} th,td{{border:1px solid #e1dbd0;padding:6px 8px;vertical-align:top;text-align:left}}
th{{background:#e3efee;color:#0c3b3e}} .fl{{color:#6a4fb0;font-weight:600}} .snip{{color:#6b6a63;font-size:12px;margin-top:3px}}
code{{font-size:12px}} a{{color:#13736e;word-break:break-all}}
.note{{background:#f0ecfa;border-left:4px solid #8f78d6;padding:8px 12px}}
</style></head><body>
<header><h1>Dork Runner export &mdash; {e(case or 'no case label')}</h1>
<p>Exported {e(stamp)}{' &middot; by ' + e(investigator) if investigator else ''} &middot; {e(scope)} &middot; {len(rows)} rows &middot; Dork Runner v{__version__}</p></header>
<main><p class="note">Every result is a lead, not evidence. Open it, confirm identity, and capture the page with URL and date visible before relying on it.</p>
<table><tr><th>Subject</th><th>Title / snippet</th><th>URL</th><th>Flags</th><th>Safety</th><th>Query</th><th>Searched</th></tr>{body}</table>
</main></body></html>"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)
