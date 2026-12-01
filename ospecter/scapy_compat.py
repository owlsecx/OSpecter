from __future__ import annotations

try:
    from scapy.all import (
        IP, TCP, UDP, ICMP, Ether, ARP,
        sr1, srp, conf, RandShort, send
    )
    conf.verb = 0
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
