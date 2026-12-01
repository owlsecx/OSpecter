from __future__ import annotations

import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List

from . import scapy_compat
from .palette import C, c, is_root
from .servicedata import SERVICE_MAP
from .scanengines import SCAN_ENGINES, connect_scan
from .bannergrab import grab_banner
from .sslaudit import ssl_audit

# ════════════════════════════════════════════════════════════════════════════
#   SCAN RUNNER
# ════════════════════════════════════════════════════════════════════════════

def run_scan(
    target:        str,
    ports:         List[int],
    scan_type:     str   = "syn",
    threads:       int   = 200,
    timeout:       float = 1.5,
    banner_grab:   bool  = True,
    show_closed:   bool  = False,
    show_filtered: bool  = False,
) -> List[Dict[str, Any]]:

    root   = is_root()
    raw_ok = root and scapy_compat.SCAPY_AVAILABLE

    if scan_type == "syn" and not root:
        print(c("  [!] SYN requires root — falling back to connect.", C.YELLOW))
        scan_type = "connect"
    elif scan_type in ("udp", "null", "fin", "xmas") and not raw_ok:
        reason = "root" if not root else "Scapy"
        print(c(f"  [!] {scan_type.upper()} requires {reason} — falling back to connect.", C.YELLOW))
        scan_type = "connect"

    scan_fn = SCAN_ENGINES.get(scan_type, connect_scan)
    results:    List[Dict[str, Any]] = []
    done        = 0
    total       = len(ports)
    open_count  = 0
    lock        = threading.Lock()
    t_start     = time.time()

    def scan_port(port: int) -> Dict[str, Any]:
        state = scan_fn(target, port, timeout)
        entry = {
            "port":    port,
            "state":   state,
            "service": SERVICE_MAP.get(port, "unknown"),
            "banner":  None,
            "ssl":     None,
        }
        if state in ("open", "open|filtered") and banner_grab:
            entry["banner"] = grab_banner(target, port, min(timeout + 0.5, 3.0))
        if state in ("open", "open|filtered") and port in (443, 8443, 636, 993, 995):
            entry["ssl"] = ssl_audit(target, port)
        return entry

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(scan_port, p): p for p in ports}
        for future in as_completed(futures):
            try:
                result = future.result()
            except Exception:
                port   = futures[future]
                result = {"port": port, "state": "filtered",
                          "service": SERVICE_MAP.get(port, "unknown"),
                          "banner": None, "ssl": None}

            with lock:
                done += 1
                results.append(result)
                state = result["state"]
                port  = result["port"]
                svc   = result["service"]

                if "open" in state:
                    open_count += 1

                elapsed = time.time() - t_start
                rate    = done / elapsed if elapsed > 0 else 0
                pct     = int(done / total * 40)
                bar     = c("█" * pct, C.MAGENTA) + c("░" * (40 - pct), C.DIM)
                eta     = (total - done) / rate if rate > 0 else 0
                sys.stdout.write(
                    f"\r  [{bar}] {done}/{total}  "
                    f"{c(f'{rate:.0f} p/s', C.GRAY)}  "
                    f"ETA {c(f'{eta:.0f}s', C.GRAY)}  "
                    f"Open: {c(str(open_count), C.GREEN)}  "
                )
                sys.stdout.flush()

                if "open" in state:
                    bnr     = f" → {result['banner']}" if result.get("banner") else ""
                    ssl_tag = c(" [TLS]", C.TEAL) if result.get("ssl", {}) and \
                        result["ssl"].get("supported") else ""
                    print(
                        f"\r  {c('[' + state.upper() + ']', C.GREEN + C.BOLD):<26} "
                        f"{c(str(port), C.WHITE):<8} "
                        f"{c(svc, C.CYAN):<22}"
                        f"{ssl_tag}"
                        f"{c(bnr[:60], C.DIM)}" + " " * 8
                    )
                elif state == "closed" and show_closed:
                    print(f"\r  {c('[CLOSED]', C.GRAY):<26} "
                          f"{c(str(port), C.DIM):<8} {svc}" + " " * 10)
                elif state == "filtered" and show_filtered:
                    print(f"\r  {c('[FILT]', C.YELLOW):<26} "
                          f"{c(str(port), C.DIM):<8} {svc}" + " " * 10)
    print()
    return results

