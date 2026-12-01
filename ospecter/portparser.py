from __future__ import annotations

from typing import List

from .servicedata import SERVICE_MAP

# ════════════════════════════════════════════════════════════════════════════
#   PORT PARSER
# ════════════════════════════════════════════════════════════════════════════

TOP_100  = sorted(SERVICE_MAP.keys())[:100]
TOP_1000 = sorted(set(list(SERVICE_MAP.keys()) + list(range(1, 1025))))[:1000]
ALL_PORTS = list(range(1, 65536))

def parse_ports(port_str: str) -> List[int]:
    port_str = port_str.strip().lower()
    if port_str in ("top100", ""):   return TOP_100
    if port_str == "top1000":        return TOP_1000
    if port_str in ("all", "1-65535"): return ALL_PORTS
    ports: set = set()
    for part in port_str.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo_s, hi_s = part.split("-", 1)
            lo, hi = int(lo_s), int(hi_s)
            if lo < 1 or hi > 65535 or lo > hi:
                raise ValueError(f"Invalid range: {part}")
            ports.update(range(lo, hi + 1))
        else:
            p = int(part)
            if not (1 <= p <= 65535):
                raise ValueError(f"Invalid port: {p}")
            ports.add(p)
    if not ports:
        raise ValueError("No valid ports.")
    return sorted(ports)

