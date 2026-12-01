from __future__ import annotations

import socket
import ssl
from typing import Dict, Optional

# ════════════════════════════════════════════════════════════════════════════
#   WAF DETECTION
# ════════════════════════════════════════════════════════════════════════════

WAF_SIGNATURES: Dict[str, str] = {
    "cloudflare":    "Cloudflare",
    "cf-ray":        "Cloudflare",
    "__cfduid":      "Cloudflare",
    "x-sucuri":      "Sucuri",
    "x-akamai":      "Akamai",
    "x-cache":       "CDN/Proxy (generic)",
    "x-cdn":         "CDN (generic)",
    "incapsula":     "Imperva Incapsula",
    "x-iinfo":       "Imperva Incapsula",
    "server: bigip": "F5 BIG-IP",
    "x-dynatrace":   "Dynatrace APM",
    "server: awselb":"AWS ELB",
    "x-amzn":        "AWS",
    "fastly":        "Fastly CDN",
    "x-distil":      "Distil Networks",
    "barracuda":     "Barracuda WAF",
}

def detect_waf(target: str, port: int = 80, timeout: float = 5.0) -> Optional[str]:
    try:
        use_ssl = port in (443, 8443)
        if use_ssl:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode    = ssl.CERT_NONE
            raw = socket.create_connection((target, port), timeout=timeout)
            s   = ctx.wrap_socket(raw, server_hostname=target)
        else:
            s = socket.create_connection((target, port), timeout=timeout)
        with s:
            s.settimeout(timeout)
            req = (f"GET /?x=<script>alert(1)</script> HTTP/1.0\r\n"
                   f"Host: {target}\r\n"
                   f"User-Agent: OSpecter-WAF-Probe/2.0\r\n\r\n")
            s.sendall(req.encode())
            resp = b""
            while True:
                try:
                    chunk = s.recv(4096)
                    if not chunk: break
                    resp += chunk
                    if len(resp) > 8192: break
                except socket.timeout:
                    break
        resp_lower = resp.decode("utf-8", errors="ignore").lower()
        for sig, name in WAF_SIGNATURES.items():
            if sig.lower() in resp_lower:
                return name
        if b"HTTP/1" in resp[:20] and (b" 403 " in resp[:50] or b" 406 " in resp[:50]):
            if any(w in resp_lower for w in ["blocked", "forbidden", "firewall", "waf"]):
                return "Generic WAF (blocked request)"
    except Exception:
        pass
    return None

