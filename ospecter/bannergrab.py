from __future__ import annotations

import socket
import ssl
from typing import Dict, Optional

# ════════════════════════════════════════════════════════════════════════════
#   BANNER GRAB  (protocol-aware)
# ════════════════════════════════════════════════════════════════════════════

BANNER_PROBES: Dict[int, bytes] = {
    21:    b"",
    22:    b"",
    25:    b"EHLO ospecter\r\n",
    80:    b"HEAD / HTTP/1.0\r\nHost: ospecter\r\n\r\n",
    110:   b"",
    143:   b"",
    443:   None,
    3306:  b"",
    5432:  b"",
    6379:  b"PING\r\n",
    9200:  b"GET / HTTP/1.0\r\nHost: ospecter\r\n\r\n",
    27017: b"",
    8080:  b"HEAD / HTTP/1.0\r\nHost: ospecter\r\n\r\n",
    8443:  None,
    11211: b"stats\r\n",
}

def grab_banner(target: str, port: int, timeout: float = 2.0) -> Optional[str]:
    try:
        probe = BANNER_PROBES.get(port, b"")
        if probe is None:
            return _grab_ssl_banner(target, port, timeout)
        with socket.create_connection((target, port), timeout=timeout) as s:
            s.settimeout(timeout)
            if probe:
                s.sendall(probe)
            try:
                data = s.recv(2048)
            except socket.timeout:
                return None
            if not data:
                return None
            decoded = data.decode("utf-8", errors="ignore").strip()
            for line in decoded.splitlines():
                line = line.strip()
                if line:
                    return line[:140]
    except Exception:
        pass
    return None


def _grab_ssl_banner(target: str, port: int, timeout: float = 2.0) -> Optional[str]:
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode    = ssl.CERT_NONE
        with socket.create_connection((target, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=target) as s:
                s.settimeout(timeout)
                s.sendall(b"HEAD / HTTP/1.0\r\nHost: ospecter\r\n\r\n")
                try:
                    data = s.recv(2048)
                    if data:
                        line = data.decode("utf-8", errors="ignore").strip().splitlines()[0]
                        return f"[TLS] {line[:120]}"
                except socket.timeout:
                    pass
                ver = s.version()
                return f"[TLS] {ver}" if ver else "[TLS] connected"
    except Exception:
        return None

