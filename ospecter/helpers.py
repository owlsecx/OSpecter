from __future__ import annotations

import socket
from typing import Any, Dict, List, Optional

from .palette import C, c
from .servicedata import CVE_HINTS
from .riskscore import compute_risk_score

# ════════════════════════════════════════════════════════════════════════════
#   HELPERS
# ════════════════════════════════════════════════════════════════════════════

def print_header(title: str):
    print()
    print(c("─" * 66, C.MAGENTA))
    print(c(f"  {title}", C.BOLD + C.MAGENTA))
    print(c("─" * 66, C.MAGENTA))

def sec(title: str):
    print()
    print(c(f"  ┌─ {title}", C.YELLOW + C.BOLD))

def ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    return input(c(f"  [»] {prompt}{suffix}: ", C.CYAN)).strip() or default

def ask_yn(prompt: str, default: bool = True) -> bool:
    d = "y" if default else "n"
    return (ask(prompt + " (y/n)", d).lower() != "n")

def resolve(target: str) -> Optional[str]:
    try:
        ip = socket.gethostbyname(target)
        if ip != target:
            print(c(f"  [*] Resolved: {target} → {ip}", C.DIM))
        return ip
    except socket.gaierror:
        print(c(f"  [✘] Cannot resolve: {target}", C.RED))
        return None

def print_open_summary(open_ports: List[Dict[str, Any]]):
    if not open_ports:
        return
    sec("Open Ports — Summary")
    print(f"  {c('PORT', C.DIM):<10} {c('STATE', C.DIM):<16} "
          f"{c('SERVICE', C.DIM):<22} {c('BANNER', C.DIM)}")
    print(c("  " + "─" * 68, C.DIM))
    for r in sorted(open_ports, key=lambda x: x["port"]):
        bnr   = (r.get("banner") or "")[:55]
        ssl_t = c(" [TLS]", C.TEAL) if r.get("ssl", {}) and \
            r["ssl"].get("supported") else ""
        print(f"  {c(str(r['port']), C.WHITE):<10} "
              f"{c(r['state'].upper(), C.GREEN):<22} "
              f"{c(r['service'], C.CYAN):<22}"
              f"{ssl_t} {c(bnr, C.DIM)}")
        for hint in CVE_HINTS.get(r.get("service",""), []):
            print(f"  {c('│', C.DIM)}  {c('⚑ ' + hint, C.YELLOW)}")

    # Risk score (v1.1)
    risk = compute_risk_score(open_ports)
    print()
    print(f"  {c('Risk Score:', C.WHITE)} {c(str(risk['score']), risk['color'] + C.BOLD)}/100  "
          f"[{c(risk['tier'], risk['color'] + C.BOLD)}]")
    if risk["findings"][:8]:
        for fnd in risk["findings"][:8]:
            print(c(f"    · {fnd}", C.DIM))
        if len(risk["findings"]) > 8:
            print(c(f"    · … +{len(risk['findings'])-8} more", C.DIM))



