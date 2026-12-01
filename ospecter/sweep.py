from __future__ import annotations

import ipaddress
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List

from . import scapy_compat

# ════════════════════════════════════════════════════════════════════════════
#   NETWORK SWEEP
# ════════════════════════════════════════════════════════════════════════════

def arp_sweep(cidr: str, timeout: float = 2.0) -> List[Dict[str, str]]:
    if not scapy_compat.SCAPY_AVAILABLE:
        return []
    try:
        net    = ipaddress.IPv4Network(cidr, strict=False)
        pkt    = scapy_compat.Ether(dst="ff:ff:ff:ff:ff:ff") / scapy_compat.ARP(pdst=str(net))
        ans, _ = scapy_compat.srp(pkt, timeout=timeout, verbose=0)
        return sorted(
            [{"ip": rcv[scapy_compat.ARP].psrc, "mac": rcv[scapy_compat.Ether].src} for _, rcv in ans],
            key=lambda x: ipaddress.IPv4Address(x["ip"])
        )
    except Exception:
        return []


def icmp_sweep(cidr: str, timeout: float = 2.0) -> List[str]:
    if not scapy_compat.SCAPY_AVAILABLE:
        return []
    try:
        net   = ipaddress.IPv4Network(cidr, strict=False)
        hosts = [str(h) for h in net.hosts()]
        live  = []
        lock  = threading.Lock()

        def ping(ip):
            try:
                reply = scapy_compat.sr1(scapy_compat.IP(dst=ip) / scapy_compat.ICMP(), timeout=timeout, verbose=0)
                if reply:
                    with lock:
                        live.append(ip)
            except Exception:
                pass

        with ThreadPoolExecutor(max_workers=min(50, len(hosts))) as ex:
            list(ex.map(ping, hosts))
        return sorted(live, key=lambda x: ipaddress.IPv4Address(x))
    except Exception:
        return []

