from __future__ import annotations

import socket

from . import scapy_compat

# ════════════════════════════════════════════════════════════════════════════
#   SCAN ENGINES
# ════════════════════════════════════════════════════════════════════════════

def syn_scan(target: str, port: int, timeout: float = 1.5) -> str:
    if not scapy_compat.SCAPY_AVAILABLE:
        return connect_scan(target, port, timeout)
    try:
        pkt   = scapy_compat.IP(dst=target) / scapy_compat.TCP(sport=scapy_compat.RandShort(), dport=port, flags="S")
        reply = scapy_compat.sr1(pkt, timeout=timeout, verbose=0)
        if reply is None:
            return "filtered"
        if reply.haslayer(scapy_compat.TCP):
            flags = reply[scapy_compat.TCP].flags
            if flags & 0x12:
                rst = scapy_compat.IP(dst=target) / scapy_compat.TCP(
                    sport=reply[scapy_compat.TCP].dport, dport=port,
                    flags="R", seq=reply[scapy_compat.TCP].ack)
                scapy_compat.sr1(rst, timeout=0.5, verbose=0)
                return "open"
            elif flags & 0x04:
                return "closed"
        if reply.haslayer(scapy_compat.ICMP):
            icmp = reply[scapy_compat.ICMP]
            if icmp.type == 3 and icmp.code in (1, 2, 3, 9, 10, 13):
                return "filtered"
        return "filtered"
    except Exception:
        return "filtered"


def connect_scan(target: str, port: int, timeout: float = 1.5) -> str:
    try:
        with socket.create_connection((target, port), timeout=timeout):
            return "open"
    except ConnectionRefusedError:
        return "closed"
    except (socket.timeout, OSError):
        return "filtered"
    except Exception:
        return "filtered"


def udp_scan(target: str, port: int, timeout: float = 2.0) -> str:
    if not scapy_compat.SCAPY_AVAILABLE:
        return "unknown"
    try:
        pkt   = scapy_compat.IP(dst=target) / scapy_compat.UDP(dport=port) / b"\x00" * 8
        reply = scapy_compat.sr1(pkt, timeout=timeout, verbose=0)
        if reply is None:
            return "open|filtered"
        if reply.haslayer(scapy_compat.UDP):
            return "open"
        if reply.haslayer(scapy_compat.ICMP):
            icmp = reply[scapy_compat.ICMP]
            if icmp.type == 3 and icmp.code == 3:
                return "closed"
            if icmp.type == 3 and icmp.code in (1, 2, 9, 10, 13):
                return "filtered"
        return "open|filtered"
    except Exception:
        return "unknown"


def null_scan(target: str, port: int, timeout: float = 1.5) -> str:
    if not scapy_compat.SCAPY_AVAILABLE:
        return "unknown"
    try:
        pkt   = scapy_compat.IP(dst=target) / scapy_compat.TCP(sport=scapy_compat.RandShort(), dport=port, flags=0)
        reply = scapy_compat.sr1(pkt, timeout=timeout, verbose=0)
        if reply is None:
            return "open|filtered"
        if reply.haslayer(scapy_compat.TCP) and reply[scapy_compat.TCP].flags & 0x04:
            return "closed"
        return "open|filtered"
    except Exception:
        return "unknown"


def fin_scan(target: str, port: int, timeout: float = 1.5) -> str:
    if not scapy_compat.SCAPY_AVAILABLE:
        return "unknown"
    try:
        pkt   = scapy_compat.IP(dst=target) / scapy_compat.TCP(sport=scapy_compat.RandShort(), dport=port, flags="F")
        reply = scapy_compat.sr1(pkt, timeout=timeout, verbose=0)
        if reply is None:
            return "open|filtered"
        if reply.haslayer(scapy_compat.TCP) and reply[scapy_compat.TCP].flags & 0x04:
            return "closed"
        return "open|filtered"
    except Exception:
        return "unknown"


def xmas_scan(target: str, port: int, timeout: float = 1.5) -> str:
    if not scapy_compat.SCAPY_AVAILABLE:
        return "unknown"
    try:
        pkt   = scapy_compat.IP(dst=target) / scapy_compat.TCP(sport=scapy_compat.RandShort(), dport=port, flags="FPU")
        reply = scapy_compat.sr1(pkt, timeout=timeout, verbose=0)
        if reply is None:
            return "open|filtered"
        if reply.haslayer(scapy_compat.TCP) and reply[scapy_compat.TCP].flags & 0x04:
            return "closed"
        return "open|filtered"
    except Exception:
        return "unknown"


SCAN_ENGINES = {
    "syn":     syn_scan,
    "connect": connect_scan,
    "udp":     udp_scan,
    "null":    null_scan,
    "fin":     fin_scan,
    "xmas":    xmas_scan,
}

