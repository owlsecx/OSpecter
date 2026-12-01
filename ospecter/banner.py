from __future__ import annotations

from . import scapy_compat
from .palette import C, c, is_root

# ════════════════════════════════════════════════════════════════════════════
#   BANNER
# ════════════════════════════════════════════════════════════════════════════

BANNER_ART = r"""
  ███████╗██████╗ ███████╗ ██████╗████████╗███████╗██████╗
  ██╔════╝██╔══██╗██╔════╝██╔════╝╚══██╔══╝██╔════╝██╔══██╗
  ███████╗██████╔╝█████╗  ██║        ██║   █████╗  ██████╔╝
  ╚════██║██╔═══╝ ██╔══╝  ██║        ██║   ██╔══╝  ██╔══██╗
  ███████║██║     ███████╗╚██████╗   ██║   ███████╗██║  ██║
  ╚══════╝╚═╝     ╚══════╝ ╚═════╝   ╚═╝   ╚══════╝╚═╝  ╚═╝"""

VERSION   = "v1.1"
DEVELOPER = "khaled.s.haddad"
WEBSITE   = "owlsec.org"

def banner():
    print(c(BANNER_ART, C.MAGENTA))
    print(c(f"       Tactical Port Scanner & Service Fingerprinter  {VERSION}", C.CYAN))
    print(c("   SYN · Connect · UDP · NULL · FIN · XMAS · Risk · Headers · Diff", C.WHITE))
    print()
    print(c("  Author  : ", C.DIM, C.WHITE) + c(DEVELOPER, C.CYAN) +
          c("   |   Website : ", C.DIM, C.WHITE) + c(WEBSITE, C.CYAN) +
          c(f"   |   {VERSION}", C.GRAY))
    print(c("─" * 66, C.MAGENTA))
    if not scapy_compat.SCAPY_AVAILABLE:
        print(c("  [!] Scapy not found — SYN/UDP/NULL/FIN/XMAS/Sweep/Traceroute disabled.", C.YELLOW))
    if not is_root():
        print(c("  [!] Not running as root — SYN/raw scans will fall back to connect.", C.YELLOW))
    print()

