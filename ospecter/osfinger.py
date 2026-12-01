from __future__ import annotations

from typing import Optional

from . import scapy_compat

# ════════════════════════════════════════════════════════════════════════════
#   OS FINGERPRINTING
# ════════════════════════════════════════════════════════════════════════════

TTL_OS_MAP = [
    (64,  "Linux / Android / macOS"),
    (128, "Windows"),
    (254, "Solaris / Network Device"),
    (255, "Cisco IOS / Solaris / Network Device"),
]

TCP_WINDOW_OS = {
    5840:  "Linux (kernel 2.4)",
    14600: "Linux (kernel 2.6+)",
    65535: "macOS / FreeBSD / Windows",
    8192:  "Windows (older)",
    29200: "Linux (kernel 3.x+)",
    64240: "Linux (recent)",
}

def guess_os_from_ttl(ttl: int) -> str:
    for threshold, name in TTL_OS_MAP:
        if ttl <= threshold:
            return name
    return "Unknown"

def probe_ttl(target: str, timeout: float = 2.0) -> Optional[int]:
    if not scapy_compat.SCAPY_AVAILABLE:
        return None
    try:
        pkt   = scapy_compat.IP(dst=target) / scapy_compat.ICMP()
        reply = scapy_compat.sr1(pkt, timeout=timeout, verbose=0)
        if reply and reply.haslayer(scapy_compat.IP):
            return reply[scapy_compat.IP].ttl
    except Exception:
        pass
    return None

def probe_tcp_window(target: str, port: int, timeout: float = 2.0) -> Optional[int]:
    if not scapy_compat.SCAPY_AVAILABLE:
        return None
    try:
        pkt   = scapy_compat.IP(dst=target) / scapy_compat.TCP(sport=scapy_compat.RandShort(), dport=port, flags="S")
        reply = scapy_compat.sr1(pkt, timeout=timeout, verbose=0)
        if reply and reply.haslayer(scapy_compat.TCP):
            flags = reply[scapy_compat.TCP].flags
            if flags & 0x12:
                rst = scapy_compat.IP(dst=target) / scapy_compat.TCP(
                    sport=reply[scapy_compat.TCP].dport, dport=port,
                    flags="R", seq=reply[scapy_compat.TCP].ack)
                scapy_compat.sr1(rst, timeout=0.5, verbose=0)
                return reply[scapy_compat.TCP].window
    except Exception:
        pass
    return None

