from __future__ import annotations

import csv
import datetime
from typing import Any, Dict, List, Optional

from .banner import BANNER_ART, DEVELOPER, VERSION, WEBSITE
from .servicedata import CVE_HINTS

# ════════════════════════════════════════════════════════════════════════════
#   HTML REPORT
# ════════════════════════════════════════════════════════════════════════════

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>OSpecter Report — {target}</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Rajdhani:wght@400;600;700&display=swap');
:root{{--bg:#07090d;--panel:#0d1118;--panel2:#101520;--border:#1e2630;
      --accent:#a855f7;--cyan:#06b6d4;--green:#22c55e;--yellow:#eab308;
      --red:#ef4444;--orange:#f97316;--teal:#2dd4bf;
      --text:#d1dce8;--dim:#4b5a6b;--dim2:#6e7e8f;}}
*{{box-sizing:border-box;margin:0;padding:0;}}
body{{background:var(--bg);color:var(--text);
     font-family:'Share Tech Mono',monospace;font-size:13px;
     line-height:1.65;padding:2.5rem;}}
header{{border-bottom:1px solid var(--accent);padding-bottom:1.5rem;margin-bottom:2rem;}}
header pre{{color:var(--accent);font-size:10.5px;line-height:1.2;}}
h1{{font-family:'Rajdhani',sans-serif;font-size:2.2rem;color:var(--cyan);font-weight:700;margin:.5rem 0;}}
h2{{font-family:'Rajdhani',sans-serif;font-size:1.15rem;color:var(--accent);
    margin:2rem 0 .6rem;text-transform:uppercase;letter-spacing:2px;
    border-left:3px solid var(--accent);padding-left:10px;}}
.meta{{color:var(--dim2);margin:.4rem 0 1rem;font-size:12px;}}
.meta span{{color:var(--text);}}
table{{width:100%;border-collapse:collapse;margin-bottom:1.5rem;font-size:12.5px;}}
th{{background:var(--panel2);color:var(--cyan);padding:9px 14px;text-align:left;
    border-bottom:2px solid var(--border);font-family:'Rajdhani',sans-serif;
    font-weight:600;letter-spacing:1px;font-size:13px;}}
td{{padding:8px 14px;border-bottom:1px solid var(--border);vertical-align:top;}}
tr:hover td{{background:#0f151e;}}
.open{{color:var(--green);font-weight:bold;}}
.openf{{color:var(--teal);font-weight:bold;}}
.svc{{color:var(--cyan);}}
.banner{{color:var(--dim2);font-size:11.5px;word-break:break-all;}}
.tls{{color:var(--teal);font-size:11.5px;}}
.issue{{color:var(--red);font-size:11.5px;}}
.cve{{color:var(--yellow);font-size:11.5px;}}
.cve li{{list-style:none;padding-left:1em;margin:2px 0;}}
.cve li::before{{content:"⚑ ";color:var(--red);}}
.os-box,.stat{{display:inline-block;background:var(--panel);
    border:1px solid var(--border);padding:10px 20px;
    border-radius:6px;margin:6px 6px 6px 0;}}
.stat-bar{{display:flex;flex-wrap:wrap;gap:.5rem;margin:1rem 0;}}
.stat .num{{font-size:1.7rem;font-family:'Rajdhani',sans-serif;font-weight:700;}}
.stat .lbl{{color:var(--dim2);font-size:11px;text-transform:uppercase;letter-spacing:1px;}}
.os-box .label{{color:var(--dim2);font-size:11px;}}
.os-box .value{{color:var(--cyan);font-size:1.1rem;}}
.os-box .ttl{{color:var(--accent);}}
.pill{{display:inline-block;background:var(--panel2);border:1px solid var(--border);
       border-radius:3px;padding:1px 7px;font-size:11px;margin:1px;}}
footer{{color:var(--dim);font-size:11px;margin-top:3rem;
        border-top:1px solid var(--border);padding-top:1rem;text-align:center;}}
.waf-box{{display:inline-block;background:#1a0a2e;border:1px solid var(--accent);
          color:var(--accent);border-radius:4px;padding:4px 12px;margin:4px 0;}}
.hop-table td:nth-child(1){{color:var(--dim2);width:40px;}}
.hop-table td:nth-child(2){{color:var(--cyan);}}
.hop-table td:nth-child(3){{color:var(--text);}}
.hop-table td:nth-child(4){{color:var(--green);}}
</style>
</head>
<body>
<header>
<pre>{banner_art}</pre>
<h1>Scan Report</h1>
<div class="meta">
  Target: <span>{target}</span> &nbsp;|&nbsp;
  Scan: <span>{scan_type}</span> &nbsp;|&nbsp;
  Started: <span>{start_time}</span> &nbsp;|&nbsp;
  Duration: <span>{duration}s</span>
</div>
</header>
{summary_html}
{os_html}
{waf_html}
{ssl_html}
{ports_html}
{traceroute_html}
{scripted_html}
<footer>
  OSpecter {version} &nbsp;|&nbsp; {website} &nbsp;|&nbsp; {developer}
  &nbsp;|&nbsp; Generated: {generated_at}
  &nbsp;|&nbsp; <em>For authorized use only.</em>
</footer>
</body>
</html>"""


def build_html_report(
    target:     str,
    scan_type:  str,
    start_time: str,
    duration:   float,
    results:    List[Dict[str, Any]],
    ttl:        Optional[int],
    os_guess:   str,
    waf:        Optional[str] = None,
    traceroute: Optional[List[Dict[str, Any]]] = None,
    scripted:   Optional[Dict[str, Any]] = None,
) -> str:

    def esc(s: str) -> str:
        return str(s).replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")

    open_r   = [r for r in results if "open" in r["state"]]
    filt_r   = [r for r in results if r["state"] == "filtered"]
    closed_r = [r for r in results if r["state"] == "closed"]

    summary_html = (
        '<h2>Summary</h2><div class="stat-bar">'
        f'<div class="stat"><div class="num">{len(results)}</div><div class="lbl">Scanned</div></div>'
        f'<div class="stat"><div class="num open">{len(open_r)}</div><div class="lbl">Open</div></div>'
        f'<div class="stat"><div class="num" style="color:var(--yellow)">{len(filt_r)}</div><div class="lbl">Filtered</div></div>'
        f'<div class="stat"><div class="num" style="color:var(--dim2)">{len(closed_r)}</div><div class="lbl">Closed</div></div>'
        '</div>'
    )

    os_html = (
        f'<h2>OS Fingerprint</h2><div class="os-box">'
        f'<div class="label">TTL-based heuristic</div>'
        f'<div class="value">{esc(os_guess)}</div>'
        f'<div class="ttl">TTL = {ttl}</div></div>'
    ) if ttl else (
        '<h2>OS Fingerprint</h2><div class="os-box">'
        '<div class="value" style="color:var(--dim2)">Could not determine</div></div>'
    )

    waf_html = f'<h2>WAF / CDN Detected</h2><div class="waf-box">⚡ {esc(waf)}</div>' \
        if waf else ""

    ssl_rows = []
    for r in open_r:
        si = r.get("ssl")
        if si and si.get("supported"):
            port    = r["port"]
            ver     = esc(si.get("version") or "?")
            cipher  = esc(si.get("cipher")  or "?")
            cn      = esc(si.get("cert_cn") or "?")
            exp     = esc(si.get("cert_exp") or "?")
            expired = si.get("cert_expired", False)
            issues  = si.get("issues", [])
            iss_h   = "".join(f'<div class="issue">⚠ {esc(i)}</div>' for i in issues)
            exp_style = 'style="color:var(--red)"' if expired else ''
            ssl_rows.append(
                f"<tr><td>{port}</td><td>{ver}</td><td>{cipher}</td>"
                f"<td>{cn}</td><td {exp_style}>{exp}</td>"
                f"<td>{iss_h or '—'}</td></tr>"
            )
    ssl_html = (
        "<h2>SSL/TLS Audit</h2>"
        "<table><tr><th>Port</th><th>Version</th><th>Cipher</th>"
        "<th>CN</th><th>Expires</th><th>Issues</th></tr>"
        + "".join(ssl_rows) + "</table>"
    ) if ssl_rows else ""

    if open_r:
        rows = ""
        for r in sorted(open_r, key=lambda x: x["port"]):
            svc   = esc(r.get("service","—"))
            bnr   = esc((r.get("banner") or "")[:120])
            hints = CVE_HINTS.get(r.get("service",""), [])
            cve_h = ('<ul class="cve">' +
                     "".join(f"<li>{esc(h)}</li>" for h in hints) +
                     "</ul>") if hints else "—"
            st    = r["state"]
            sc    = "open" if st == "open" else "openf"
            rows += (f"<tr><td>{r['port']}</td>"
                     f"<td class='{sc}'>{st.upper()}</td>"
                     f"<td class='svc'>{svc}</td>"
                     f"<td class='banner'>{bnr or '—'}</td>"
                     f"<td>{cve_h}</td></tr>")
        ports_html = (
            "<h2>Open Ports</h2>"
            "<table><tr><th>Port</th><th>State</th><th>Service</th>"
            "<th>Banner</th><th>CVE Hints</th></tr>"
            + rows + "</table>"
        )
    else:
        ports_html = "<h2>Open Ports</h2><p style='color:var(--dim2)'>No open ports found.</p>"

    traceroute_html = ""
    if traceroute:
        def _rtt(h):
            return f"{h['rtt_ms']} ms" if h.get('rtt_ms') else '*'
        rows = "".join(
            f"<tr><td>{h['ttl']}</td><td>{esc(h.get('ip','*'))}</td>"
            f"<td>{esc(h.get('hostname', h.get('ip','*')))}</td>"
            f"<td>{_rtt(h)}</td></tr>"
            for h in traceroute
        )
        traceroute_html = (
            "<h2>Traceroute</h2>"
            "<table class='hop-table'><tr><th>Hop</th><th>IP</th>"
            "<th>Hostname</th><th>RTT</th></tr>" + rows + "</table>"
        )

    scripted_html = ""
    if scripted:
        parts = []
        if scripted.get("http_methods"):
            parts.append("<b>HTTP Methods:</b> " +
                "".join(f'<span class="pill">{esc(m)}</span>'
                        for m in scripted["http_methods"]))
        if scripted.get("ftp_anon") is not None:
            val = ('<span style="color:var(--red)">ALLOWED — anonymous login</span>'
                   if scripted["ftp_anon"] else
                   '<span style="color:var(--green)">Blocked</span>')
            parts.append(f"<b>FTP Anonymous:</b> {val}")
        if scripted.get("redis_info"):
            parts.append(f"<b>Redis:</b> {esc(scripted['redis_info'])}")
        if scripted.get("smb_null") is not None:
            val = ('<span style="color:var(--red)">NULL session possible</span>'
                   if scripted["smb_null"] else
                   '<span style="color:var(--green)">Blocked</span>')
            parts.append(f"<b>SMB Null Session:</b> {val}")
        if parts:
            scripted_html = "<h2>Scripted Probes</h2>" + "<br>".join(parts)

    return HTML_TEMPLATE.format(
        banner_art      = BANNER_ART,
        target          = target,
        scan_type       = scan_type,
        start_time      = start_time,
        duration        = f"{duration:.1f}",
        summary_html    = summary_html,
        os_html         = os_html,
        waf_html        = waf_html,
        ssl_html        = ssl_html,
        ports_html      = ports_html,
        traceroute_html = traceroute_html,
        scripted_html   = scripted_html,
        version         = VERSION,
        website         = WEBSITE,
        developer       = DEVELOPER,
        generated_at    = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    )

# ════════════════════════════════════════════════════════════════════════════
#   CSV EXPORT
# ════════════════════════════════════════════════════════════════════════════

def save_csv(path: str, target: str, results: List[Dict[str, Any]]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["target","port","state","service","banner",
                    "ssl_version","ssl_issues"])
        for r in sorted(results, key=lambda x: x["port"]):
            si = r.get("ssl") or {}
            w.writerow([
                target,
                r["port"],
                r["state"],
                r.get("service",""),
                (r.get("banner") or "").replace("\n"," "),
                si.get("version",""),
                "; ".join(si.get("issues",[])),
            ])

