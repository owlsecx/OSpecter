from __future__ import annotations

import datetime
import ipaddress
import json
import os
import time
from typing import Any, Dict, List

from . import scapy_compat
from .palette import C, c
from .osfinger import TCP_WINDOW_OS, guess_os_from_ttl, probe_tcp_window, probe_ttl
from .scanengines import SCAN_ENGINES
from .sslaudit import ssl_audit
from .wafdetect import detect_waf
from .probes import (
    probe_ftp_anonymous,
    probe_http_methods,
    probe_redis_info,
    probe_smb_null_session,
)
from .sweep import arp_sweep, icmp_sweep
from .traceroute import traceroute_host
from .riskscore import compute_risk_score
from .httpheaders import probe_http_security_headers
from .macoui import mac_vendor
from .scandiff import diff_scan_reports
from .portparser import parse_ports
from .scanrunner import run_scan
from .report import build_html_report, save_csv
from .helpers import ask, ask_yn, print_header, print_open_summary, resolve, sec

# ════════════════════════════════════════════════════════════════════════════
#   MODULE: NEW SCAN
# ════════════════════════════════════════════════════════════════════════════

def module_new_scan():
    print_header("New Scan — Configure & Launch")

    target_raw = ask("Target IP or hostname")
    if not target_raw:
        print(c("  [✘] No target provided.", C.RED)); return
    target = resolve(target_raw)
    if not target: return

    port_str  = ask("Ports", "top100")
    try:
        ports = parse_ports(port_str)
    except ValueError as e:
        print(c(f"  [✘] {e}", C.RED)); return

    scan_type = ask("Scan type (syn/connect/udp/null/fin/xmas)", "syn").lower()
    if scan_type not in SCAN_ENGINES:
        scan_type = "syn"

    try:
        threads = int(ask("Threads", "200"))
        if threads < 1: threads = 200
    except ValueError:
        threads = 200

    try:
        timeout = float(ask("Timeout (seconds)", "1.5"))
        if timeout <= 0: timeout = 1.5
    except ValueError:
        timeout = 1.5

    banner_grab   = ask_yn("Grab banners",                     True)
    show_closed   = ask_yn("Show closed ports",                False)
    show_filtered = ask_yn("Show filtered ports",              False)
    do_waf        = ask_yn("WAF/CDN detection",                False)
    do_ssl        = ask_yn("Deep SSL/TLS audit on TLS ports",  True)
    do_scripted   = ask_yn("Run scripted probes",              False)
    do_traceroute = ask_yn("Run traceroute after scan",        False)

    html_out = ask("HTML report filename (Enter to skip)", "")
    json_out = ask("JSON report filename (Enter to skip)", "")
    csv_out  = ask("CSV report filename (Enter to skip)",  "")

    start_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    t0         = time.time()

    sec("OS Fingerprint")
    ttl      = probe_ttl(target)
    os_guess = guess_os_from_ttl(ttl) if ttl else "Unknown"
    if ttl:
        win = probe_tcp_window(target, 80) or probe_tcp_window(target, 443)
        print(f"  {c('[✔]', C.GREEN)} TTL = {c(str(ttl), C.CYAN)} → {c(os_guess, C.WHITE)}")
        if win:
            win_hint = TCP_WINDOW_OS.get(win, f"Window={win}")
            print(f"  {c('[✔]', C.GREEN)} TCP Window → {c(win_hint, C.WHITE)}")
    else:
        print(c("  [!] No ICMP reply — OS unknown.", C.YELLOW))

    waf_result = None
    if do_waf:
        sec("WAF / CDN Detection")
        for waf_port in (80, 443):
            waf_result = detect_waf(target, waf_port)
            if waf_result:
                print(f"  {c('[⚡]', C.PURPLE + C.BOLD)} Detected: {c(waf_result, C.PURPLE)}")
                break
        if not waf_result:
            print(c("  [*] No WAF/CDN signatures detected.", C.DIM))

    sec(f"Scanning {len(ports)} ports  [{scan_type.upper()} | {threads} threads | {timeout}s]")
    print()
    results  = run_scan(target, ports, scan_type, threads, timeout,
                        banner_grab, show_closed, show_filtered)
    duration = time.time() - t0
    open_r   = [r for r in results if "open" in r["state"]]

    if do_ssl:
        for r in open_r:
            if r["port"] in (443, 8443, 636, 993, 995) and not r.get("ssl"):
                r["ssl"] = ssl_audit(target, r["port"])

    print(c("─" * 66, C.MAGENTA))
    print(c(f"  [✔] Scan complete in {duration:.1f}s", C.GREEN + C.BOLD))
    print(f"  {c('Open:', C.WHITE)} {c(str(len(open_r)), C.GREEN + C.BOLD)}  "
          f"{c('of', C.DIM)} {c(str(len(ports)), C.WHITE)} ports scanned")

    print_open_summary(open_r)

    scripted_result: Dict[str, Any] = {}
    if do_scripted and open_r:
        sec("Scripted Probes")
        open_set = {r["port"] for r in open_r}

        if any(p in open_set for p in (80, 443, 8080, 8443)):
            probe_port = next(p for p in (443, 80, 8443, 8080) if p in open_set)
            methods = probe_http_methods(target, probe_port)
            scripted_result["http_methods"] = methods
            print(c(f"  [HTTP] Methods on :{probe_port}: ", C.CYAN) +
                  "  ".join(c(m, C.WHITE) for m in methods))
            dangerous = [m for m in methods if any(d in m for d in ("PUT →","DELETE →","TRACE →"))]
            if dangerous:
                print(c(f"  [!] Dangerous: {', '.join(dangerous)}", C.YELLOW))

        if 21 in open_set:
            anon = probe_ftp_anonymous(target)
            scripted_result["ftp_anon"] = anon
            print((c("  [!] FTP ANONYMOUS LOGIN ALLOWED!", C.RED + C.BOLD)
                   if anon else c("  [✔] Anonymous FTP blocked.", C.GREEN)))

        if 6379 in open_set:
            info = probe_redis_info(target)
            scripted_result["redis_info"] = info
            if info:
                print(f"  {c('[REDIS]', C.CYAN)} {info}")
                print(c("  [!] Redis responding without auth!", C.RED))

        if 445 in open_set:
            smb = probe_smb_null_session(target)
            scripted_result["smb_null"] = smb
            print((c("  [!] SMB null session succeeded.", C.RED)
                   if smb else c("  [✔] SMB null session blocked.", C.GREEN)))

    trace_result = None
    if do_traceroute:
        if not scapy_compat.SCAPY_AVAILABLE:
            print(c("  [!] Traceroute requires Scapy.", C.YELLOW))
        else:
            sec("Traceroute")
            try:
                max_hops = int(ask("Max hops", "30"))
            except ValueError:
                max_hops = 30
            trace_result = traceroute_host(target, max_hops)
            print(f"  {'HOP':<6} {'IP':<18} {'HOSTNAME':<35} RTT")
            print(c("  " + "─" * 66, C.DIM))
            for hop in trace_result:
                ip  = hop.get("ip","*")
                hn  = hop.get("hostname", ip)
                rtt = f"{hop['rtt_ms']} ms" if hop.get("rtt_ms") else "*"
                print(f"  {c(str(hop['ttl']), C.DIM):<12} {c(ip, C.CYAN):<24} "
                      f"{c(hn[:32], C.WHITE):<41} {c(rtt, C.GREEN)}")

    if html_out:
        try:
            html = build_html_report(target, scan_type.upper(), start_time,
                                     duration, results, ttl, os_guess,
                                     waf_result, trace_result, scripted_result)
            with open(html_out, "w", encoding="utf-8") as f:
                f.write(html)
            print(c(f"\n  [✔] HTML report → {html_out}", C.GREEN))
        except OSError as e:
            print(c(f"  [✘] HTML save failed: {e}", C.RED))

    if json_out:
        try:
            risk = compute_risk_score(open_r)
            data = {"target": target, "scan_type": scan_type,
                    "start_time": start_time, "duration_s": round(duration, 2),
                    "os_hint": {"ttl": ttl, "guess": os_guess},
                    "waf": waf_result, "results": results,
                    "risk": {"score": risk["score"], "tier": risk["tier"],
                             "findings": risk["findings"]},
                    "traceroute": trace_result, "scripted": scripted_result}
            with open(json_out, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
            print(c(f"  [✔] JSON report → {json_out}", C.GREEN))
        except OSError as e:
            print(c(f"  [✘] JSON save failed: {e}", C.RED))

    if csv_out:
        try:
            save_csv(csv_out, target, results)
            print(c(f"  [✔] CSV report  → {csv_out}", C.GREEN))
        except OSError as e:
            print(c(f"  [✘] CSV save failed: {e}", C.RED))

# ════════════════════════════════════════════════════════════════════════════
#   MODULE: NETWORK SWEEP
# ════════════════════════════════════════════════════════════════════════════

def module_sweep():
    print_header("Network Sweep — CIDR Range Discovery")
    if not scapy_compat.SCAPY_AVAILABLE:
        print(c("  [!] Network sweep requires Scapy.", C.YELLOW)); return

    cidr = ask("CIDR range (e.g. 192.168.1.0/24)")
    if not cidr:
        print(c("  [✘] No CIDR provided.", C.RED)); return
    try:
        net = ipaddress.IPv4Network(cidr, strict=False)
    except ValueError as e:
        print(c(f"  [✘] Invalid CIDR: {e}", C.RED)); return

    try:
        timeout = float(ask("Timeout per host (s)", "2.0"))
    except ValueError:
        timeout = 2.0

    sweep_type = ask("Sweep method (arp/icmp/both)", "both").lower()
    live_ips: List[str] = []

    if sweep_type in ("arp", "both"):
        sec("ARP Sweep")
        print(c(f"  [*] ARP pinging {net.num_addresses} addresses…", C.DIM))
        for h in arp_sweep(cidr, timeout):
            vendor = mac_vendor(h.get("mac", ""))
            print(f"  {c('[ARP]', C.GREEN + C.BOLD)} {c(h['ip'], C.WHITE):<20} MAC: {c(h['mac'], C.CYAN)}  {c(vendor, C.DIM)}")
            live_ips.append(h["ip"])
        if not live_ips:
            print(c("  [*] No ARP responses.", C.DIM))

    if sweep_type in ("icmp", "both"):
        sec("ICMP Sweep")
        for h in icmp_sweep(cidr, timeout):
            if h not in live_ips:
                print(f"  {c('[ALIVE]', C.GREEN + C.BOLD)} {c(h, C.WHITE)}")
                live_ips.append(h)

    print(c(f"\n  [✔] Total live hosts: {len(set(live_ips))}", C.GREEN + C.BOLD))

# ════════════════════════════════════════════════════════════════════════════
#   MODULE: TRACEROUTE
# ════════════════════════════════════════════════════════════════════════════

def module_traceroute():
    print_header("Traceroute — Path Discovery")
    if not scapy_compat.SCAPY_AVAILABLE:
        print(c("  [!] Traceroute requires Scapy.", C.YELLOW)); return

    target_raw = ask("Target IP or hostname")
    if not target_raw: return
    target = resolve(target_raw)
    if not target: return

    try:
        max_hops = int(ask("Max hops", "30"))
    except ValueError:
        max_hops = 30
    try:
        timeout = float(ask("Timeout per hop (s)", "2.0"))
    except ValueError:
        timeout = 2.0

    print()
    print(f"  {c('HOP', C.DIM):<8} {c('IP', C.DIM):<20} {c('HOSTNAME', C.DIM):<36} {c('RTT', C.DIM)}")
    print(c("  " + "─" * 70, C.DIM))
    hops = traceroute_host(target, max_hops, timeout)
    for hop in hops:
        ip  = hop.get("ip","*")
        hn  = hop.get("hostname", ip)
        rtt = f"{hop['rtt_ms']} ms" if hop.get("rtt_ms") else "*"
        print(f"  {c(str(hop['ttl']), C.DIM):<14} {c(ip, C.CYAN):<26} "
              f"{c(hn[:32], C.WHITE):<42} {c(rtt, C.GREEN)}")
    print(c(f"\n  [✔] {len(hops)} hops traced.", C.GREEN))

# ════════════════════════════════════════════════════════════════════════════
#   MODULE: SSL AUDIT
# ════════════════════════════════════════════════════════════════════════════

def module_ssl_audit():
    print_header("SSL/TLS Audit — Certificate & Cipher Inspector")

    target_raw = ask("Target IP or hostname")
    if not target_raw: return
    target = resolve(target_raw)
    if not target: return

    try:
        port = int(ask("Port", "443"))
    except ValueError:
        port = 443

    print(c(f"\n  [*] TLS audit on {target}:{port}…", C.DIM))
    r = ssl_audit(target, port)

    if not r["supported"]:
        print(c(f"  [✘] No TLS on {target}:{port}", C.RED)); return

    print(f"  {c('[✔]', C.GREEN)} TLS supported")
    print(f"  Version : {c(r['version'] or '?', C.CYAN)}")
    print(f"  Cipher  : {c(r['cipher']  or '?', C.WHITE)}")
    print(f"  Cert CN : {c(r['cert_cn'] or '?', C.WHITE)}")
    col = C.RED if r["cert_expired"] else C.GREEN
    print(f"  Expires : {c(r['cert_exp'] or '?', col)}")
    if r["issues"]:
        print()
        for issue in r["issues"]:
            print(c(f"  ⚠ {issue}", C.RED))
    else:
        print(c("  [✔] No TLS issues detected.", C.GREEN))

# ════════════════════════════════════════════════════════════════════════════
#   MODULE: SCRIPTED PROBES
# ════════════════════════════════════════════════════════════════════════════

def module_scripted_probes():
    print_header("Scripted Probes — Service Interaction")

    target_raw = ask("Target IP or hostname")
    if not target_raw: return
    target = resolve(target_raw)
    if not target: return

    options = {
        "1": ("HTTP Methods",     lambda: probe_http_methods(target, int(ask("Port","80")))),
        "2": ("FTP Anonymous",    lambda: probe_ftp_anonymous(target)),
        "3": ("Redis INFO",       lambda: probe_redis_info(target)),
        "4": ("SMB Null Session", lambda: probe_smb_null_session(target)),
    }
    print()
    for k, (name, _) in options.items():
        print(f"  {c('[' + k + ']', C.GREEN)}  {name}")
    print(f"  {c('[A]', C.CYAN)}  Run All")
    print()

    choice       = ask("Select probe").upper()
    probes_to_run = list(options.values()) if choice == "A" \
                    else ([options[choice]] if choice in options else [])

    for name, fn in probes_to_run:
        sec(name)
        try:
            result = fn()
            if isinstance(result, list):
                for item in result:
                    print(f"  {c('→', C.CYAN)} {item}")
                if not result:
                    print(c("  [*] No results.", C.DIM))
            elif isinstance(result, bool):
                if result:
                    print(c(f"  [!] {name}: VULNERABLE / ACCESSIBLE", C.RED + C.BOLD))
                else:
                    print(c(f"  [✔] {name}: Secured / Blocked", C.GREEN))
            elif result:
                print(f"  {c('→', C.CYAN)} {result}")
            else:
                print(c("  [*] No response.", C.DIM))
        except Exception as e:
            print(c(f"  [✘] Probe error: {e}", C.RED))


# ════════════════════════════════════════════════════════════════════════════
#   MODULE: HTTP SECURITY HEADERS  (NEW v1.1)
# ════════════════════════════════════════════════════════════════════════════

def module_http_headers():
    print_header("HTTP Security Headers — Missing Header Audit")
    target_raw = ask("Target IP or hostname")
    if not target_raw:
        return
    target = resolve(target_raw)
    if not target:
        return
    try:
        port = int(ask("Port", "443"))
    except ValueError:
        port = 443
    print(c(f"\n  [*] Probing security headers on {target}:{port}…", C.DIM))
    r = probe_http_security_headers(target, port)
    if r.get("error"):
        print(c(f"  [✘] {r['error']}", C.RED))
        return
    if r.get("status"):
        print(f"  {c('[✔]', C.GREEN)} HTTP status: {c(str(r['status']), C.CYAN)}")
    if r.get("server"):
        print(f"  Server : {c(r['server'], C.WHITE)}")
    print()
    sec("Present headers")
    if r["present"]:
        for k, v in r["present"].items():
            print(f"  {c('[✔]', C.GREEN)} {c(k, C.CYAN)}: {c(v, C.DIM)}")
    else:
        print(c("  [*] None of the tracked security headers present.", C.YELLOW))
    sec("Missing headers")
    if r["missing"]:
        for h in r["missing"]:
            print(c(f"  [!] {h}", C.RED))
    else:
        print(c("  [✔] All tracked security headers present.", C.GREEN))


# ════════════════════════════════════════════════════════════════════════════
#   MODULE: SCAN DIFF  (NEW v1.1)
# ════════════════════════════════════════════════════════════════════════════

def module_scan_diff():
    print_header("Scan Diff — Compare Two JSON Reports")
    path_a = ask("Baseline JSON report path")
    path_b = ask("New JSON report path")
    if not path_a or not path_b:
        print(c("  [✘] Both paths required.", C.RED))
        return
    if not os.path.isfile(path_a) or not os.path.isfile(path_b):
        print(c("  [✘] One or both files not found.", C.RED))
        return
    try:
        d = diff_scan_reports(path_a, path_b)
    except Exception as e:
        print(c(f"  [✘] Diff failed: {e}", C.RED))
        return
    print(f"\n  Baseline target: {c(str(d['target_a']), C.CYAN)}")
    print(f"  New target     : {c(str(d['target_b']), C.CYAN)}")
    sec(f"Added open ports ({len(d['added'])})")
    for item in d["added"]:
        print(f"  {c('[+]', C.GREEN)} :{item['port']:<6} {c(item.get('service') or '?', C.CYAN)}")
    if not d["added"]:
        print(c("  [*] None", C.DIM))
    sec(f"Removed open ports ({len(d['removed'])})")
    for item in d["removed"]:
        print(f"  {c('[-]', C.RED)} :{item['port']:<6} {c(item.get('service') or '?', C.CYAN)}")
    if not d["removed"]:
        print(c("  [*] None", C.DIM))
    sec(f"Changed services/banners ({len(d['changed'])})")
    for item in d["changed"]:
        print(f"  {c('[~]', C.YELLOW)} :{item['port']}  "
              f"{item.get('old_service')} → {item.get('new_service')}")
    if not d["changed"]:
        print(c("  [*] None", C.DIM))
    out = ask("Save diff JSON (Enter to skip)", "")
    if out:
        try:
            with open(out, "w", encoding="utf-8") as f:
                json.dump(d, f, indent=2)
            print(c(f"  [✔] Diff saved → {out}", C.GREEN))
        except OSError as e:
            print(c(f"  [✘] Save failed: {e}", C.RED))


