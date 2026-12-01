from __future__ import annotations

import socket
import ssl
from typing import Any, Dict

# ════════════════════════════════════════════════════════════════════════════
#   HTTP SECURITY HEADERS  (NEW v1.1)
# ════════════════════════════════════════════════════════════════════════════

SECURITY_HEADERS = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
)

def probe_http_security_headers(target: str, port: int = 443,
                                timeout: float = 5.0) -> Dict[str, Any]:
    """Fetch response headers and report missing security headers."""
    use_ssl = port in (443, 8443, 9443)
    result: Dict[str, Any] = {
        "port": port, "present": {}, "missing": [], "server": None, "status": None
    }
    try:
        if use_ssl:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            raw = socket.create_connection((target, port), timeout=timeout)
            sock = ctx.wrap_socket(raw, server_hostname=target)
        else:
            sock = socket.create_connection((target, port), timeout=timeout)
        req = (
            f"GET / HTTP/1.1\r\nHost: {target}\r\n"
            f"User-Agent: OSpecter/1.1\r\nConnection: close\r\n\r\n"
        )
        sock.settimeout(timeout)
        sock.sendall(req.encode())
        data = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
            if len(data) > 65536 or b"\r\n\r\n" in data:
                break
        sock.close()
        header_blob = data.split(b"\r\n\r\n", 1)[0].decode("latin-1", errors="replace")
        lines = header_blob.split("\r\n")
        if lines:
            parts = lines[0].split(" ", 2)
            if len(parts) >= 2 and parts[1].isdigit():
                result["status"] = int(parts[1])
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        result["server"] = headers.get("server")
        for h in SECURITY_HEADERS:
            val = headers.get(h.lower())
            if val:
                result["present"][h] = val[:120]
            else:
                result["missing"].append(h)
    except Exception as e:
        result["error"] = str(e)
    return result


