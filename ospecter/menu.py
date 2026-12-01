from __future__ import annotations

import sys

from .palette import C, c, clr, pause
from .banner import banner
from .helptext import show_help
from .modules import (
    module_http_headers,
    module_new_scan,
    module_scan_diff,
    module_scripted_probes,
    module_ssl_audit,
    module_sweep,
    module_traceroute,
)

# ════════════════════════════════════════════════════════════════════════════
#   MAIN MENU
# ════════════════════════════════════════════════════════════════════════════

def main_menu():
    while True:
        clr()
        banner()

        items = [
            ("[1]", C.GREEN,  "New Scan",       "Configure & launch a port scan"),
            ("[2]", C.TEAL,   "Network Sweep",  "ICMP/ARP ping a CIDR range"),
            ("[3]", C.BLUE,   "Traceroute",     "Hop-by-hop path to target"),
            ("[4]", C.CYAN,   "SSL/TLS Audit",  "Certificate & cipher inspection"),
            ("[5]", C.PURPLE, "Scripted Probes","HTTP methods, FTP anon, Redis, SMB"),
            ("[6]", C.ORANGE, "HTTP Headers",   "Security header presence audit"),
            ("[7]", C.YELLOW, "Scan Diff",      "Compare two JSON scan reports"),
        ]
        for key, col, name, desc in items:
            print(f"  {c(key, col)}  {c(name + ' ' * (18 - len(name)), C.WHITE)}"
                  f"{c('─ ' + desc, C.DIM)}")
        print()
        print(f"  {c('[H]', C.YELLOW)}  {c('Help', C.WHITE)}               {c('─ Reference & usage guide', C.DIM)}")
        print(f"  {c('[0]', C.RED)}  {c('Exit', C.WHITE)}")
        print()
        print(c("─" * 66, C.MAGENTA))

        choice = input(c("\n  [»] Select option: ", C.CYAN)).strip().upper()

        dispatch = {
            "0": lambda: sys.exit(print(c("\n  [✔] OSpecter stopped. — owlsec.org\n", C.GREEN)) or 0),
            "H": lambda: (clr(), banner(), show_help(), pause()),
            "1": lambda: (module_new_scan(), pause()),
            "2": lambda: (module_sweep(), pause()),
            "3": lambda: (module_traceroute(), pause()),
            "4": lambda: (module_ssl_audit(), pause()),
            "5": lambda: (module_scripted_probes(), pause()),
            "6": lambda: (module_http_headers(), pause()),
            "7": lambda: (module_scan_diff(), pause()),
        }

        fn = dispatch.get(choice)
        if fn:
            fn()
        else:
            print(c("  [✘] Invalid option. Type H for help.", C.RED))
            pause()

# ─── ENTRY POINT ─────────────────────────────────────────────────────────────
