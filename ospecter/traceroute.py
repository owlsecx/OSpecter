from __future__ import annotations

import socket
import time
from typing import Any, Dict, List

from . import scapy_compat

# ════════════════════════════════════════════════════════════════════════════
#   TRACEROUTE
# ════════════════════════════════════════════════════════════════════════════

def traceroute_host(target: str, max_hops: int = 30,
                    timeout: float = 2.0) -> List[Dict[str, Any]]:
    if not scapy_compat.SCAPY_AVAILABLE:
        return []
    hops = []
    for ttl in range(1, max_hops + 1):
        try:
            pkt   = scapy_compat.IP(dst=target, ttl=ttl) / scapy_compat.ICMP()
            t0    = time.time()
            reply = scapy_compat.sr1(pkt, timeout=timeout, verbose=0)
            rtt   = round((time.time() - t0) * 1000, 2)
            if reply is None:
                hops.append({"ttl": ttl, "ip": "*", "rtt_ms": None})
            else:
                hop_ip = reply[scapy_compat.IP].src
                try:
                    hostname = socket.gethostbyaddr(hop_ip)[0]
                except Exception:
                    hostname = hop_ip
                hops.append({"ttl": ttl, "ip": hop_ip,
                             "hostname": hostname, "rtt_ms": rtt})
                if hop_ip == target:
                    break
        except Exception:
            hops.append({"ttl": ttl, "ip": "error", "rtt_ms": None})
    return hops


