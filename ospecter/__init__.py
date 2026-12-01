# ╔══════════════════════════════════════════════════════════════════════════╗
#  Tool       : OSpecter — Advanced Tactical Port Scanner
#  Category   : ONetwork / Reconnaissance & Fingerprinting
#  Purpose    : Multi-mode port scanning, service fingerprinting,
#               OS detection, CVE hints, scripted probes, network sweep,
#               traceroute, WAF detection, SSL/TLS audit, JSON/HTML/CSV export
#  Developer  : khaled.s.haddad
#  Website    : owlsec.org
#  Version    : v1.1
#  Year       : 2026
#  License    : GPL-3.0
# ╠══════════════════════════════════════════════════════════════════════════╣
#  Features   :
#    ▸ Scan modes  : SYN (stealth/root) · Connect · UDP · NULL · FIN · XMAS
#    ▸ OS detection: TTL heuristics + TCP window fingerprinting
#    ▸ Banner grab : Protocol-aware probes (HTTP/FTP/SSH/SMTP/Redis…)
#    ▸ SSL/TLS audit: certificate expiry, weak ciphers, protocol versions
#    ▸ WAF/CDN detection via HTTP headers
#    ▸ Service version detection via banner parsing
#    ▸ CVE hints  : 70+ services with curated vulnerability references
#    ▸ Risk Score : weighted open-port / CVE / dangerous-service scoring
#    ▸ HTTP Security Headers audit (HSTS, CSP, XFO, XCTO…)
#    ▸ Scan Diff  : compare two JSON reports for delta ports
#    ▸ MAC OUI vendor lookup on ARP sweep
#    ▸ Network sweep (ICMP/ARP ping, CIDR range)
#    ▸ Traceroute  : hop-by-hop TTL probe via Scapy
#    ▸ Scripted probes: HTTP methods, anonymous FTP, Redis ping, SMB enum
#    ▸ Export : HTML · JSON · CSV — all with dark-themed reports
#    ▸ Live progress bar + rate-of-fire display
#    ▸ Fully threaded — ThreadPoolExecutor with adaptive concurrency
#  Requires   : python3 (stdlib), optional: scapy, ssl
# ╚══════════════════════════════════════════════════════════════════════════╝

