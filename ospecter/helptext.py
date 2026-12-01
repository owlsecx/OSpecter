from __future__ import annotations

from .palette import C, c

# ════════════════════════════════════════════════════════════════════════════
#   HELP
# ════════════════════════════════════════════════════════════════════════════

def show_help():
    W = 70
    def box_line(text="", color_code=C.WHITE):
        content = f"  {text}"
        pad = W - len(content) - 2
        print(c("║", C.MAGENTA) + c(content, color_code) +
              " " * max(pad, 0) + c("║", C.MAGENTA))

    print()
    print(c("╔" + "═" * W + "╗", C.MAGENTA))
    box_line("OSpecter v1.0 — Help & Reference", C.BOLD + C.CYAN)
    print(c("╠" + "═" * W + "╣", C.MAGENTA))

    sections = [
        ("SCAN MODES", [
            "syn      Stealth SYN scan (root + Scapy required)",
            "connect  Full TCP handshake — no root needed",
            "udp      UDP scan (root + Scapy required)",
            "null     NULL flags — RFC 793 FW bypass heuristic",
            "fin      FIN scan — stealthy vs stateless firewalls",
            "xmas     XMAS scan (FIN+PSH+URG flags)",
        ]),
        ("MENU OPTIONS", [
            "[1]  New Scan          — Configure & launch a port scan",
            "[2]  Network Sweep     — ICMP/ARP ping a CIDR range",
            "[3]  Traceroute        — Hop-by-hop path to target",
            "[4]  SSL/TLS Audit     — Certificate & cipher inspection",
            "[5]  Scripted Probes   — HTTP methods, FTP anon, Redis, SMB",
            "[H]  Help              — This page",
            "[0]  Exit",
        ]),
        ("PORT SPECS", [
            "top100     100 most common ports (default)",
            "top1000    1000 most common ports",
            "all        All 65535 ports",
            "1-1024     Port range",
            "22,80,443  Comma-separated list",
        ]),
        ("OS DETECTION", [
            "ICMP TTL:  <=64=Linux/macOS  <=128=Windows  <=255=Cisco",
            "TCP window size used as secondary indicator",
        ]),
        ("OUTPUTS", [
            "HTML  Dark-themed report with CVE hints & SSL audit",
            "JSON  Machine-readable — suitable for CI/CD pipelines",
            "CSV   Spreadsheet-compatible port list",
        ]),
        ("DISCLAIMER", [
            "SYN/NULL/FIN/XMAS/UDP require root + Scapy.",
            "Use ONLY on systems you own or have written authorization.",
            "Unauthorized scanning may violate computer crime laws.",
        ]),
    ]
    for title, lines in sections:
        print(c("║", C.MAGENTA) + " " * (W + 2) + c("║", C.MAGENTA))
        box_line(f"┌─ {title}", C.YELLOW + C.BOLD)
        for line in lines:
            box_line(f"│  {line}", C.WHITE)
    print(c("╚" + "═" * W + "╝", C.MAGENTA))
    print()

