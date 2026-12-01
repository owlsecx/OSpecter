from __future__ import annotations

import socket
import ssl
from typing import List, Optional

# ════════════════════════════════════════════════════════════════════════════
#   SCRIPTED PROBES
# ════════════════════════════════════════════════════════════════════════════

def probe_http_methods(target: str, port: int, timeout: float = 5.0) -> List[str]:
    allowed = []
    methods = ["GET", "HEAD", "POST", "OPTIONS", "PUT", "DELETE", "TRACE", "PATCH"]
    try:
        use_ssl = port in (443, 8443)
        for method in methods:
            try:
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
                    req = f"{method} / HTTP/1.0\r\nHost: {target}\r\n\r\n"
                    s.sendall(req.encode())
                    resp = s.recv(512).decode("utf-8", errors="ignore")
                    code = resp[9:12] if len(resp) > 12 else "???"
                    if code not in ("405", "501"):
                        allowed.append(f"{method} → {code}")
            except Exception:
                pass
    except Exception:
        pass
    return allowed


def probe_ftp_anonymous(target: str, port: int = 21, timeout: float = 5.0) -> bool:
    try:
        with socket.create_connection((target, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.recv(1024)
            s.sendall(b"USER anonymous\r\n")
            s.recv(512)
            s.sendall(b"PASS ospecter@owlsec.org\r\n")
            r2 = s.recv(512).decode("utf-8", errors="ignore")
            return "230" in r2
    except Exception:
        return False


def probe_redis_info(target: str, port: int = 6379, timeout: float = 3.0) -> Optional[str]:
    try:
        with socket.create_connection((target, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(b"INFO server\r\n")
            data = s.recv(4096).decode("utf-8", errors="ignore")
            for line in data.splitlines():
                if line.startswith("redis_version"):
                    return line.strip()
    except Exception:
        pass
    return None


def probe_smb_null_session(target: str, timeout: float = 5.0) -> bool:
    try:
        with socket.create_connection((target, 445), timeout=timeout) as s:
            s.settimeout(timeout)
            neg = (
                b"\x00\x00\x00\x2f"
                b"\xff\x53\x4d\x42"
                b"\x72"
                b"\x00\x00\x00\x00"
                b"\x00\x00\x00\x00\x00\x00\x00\x00"
                b"\x00\x00\x00\x00\x00\x00"
                b"\xff\xff\x00\x00\x00\x00"
                b"\x00\x0c\x00\x02\x4e\x54\x20\x4c\x4d\x20\x30\x2e\x31\x32\x00"
            )
            s.sendall(neg)
            resp = s.recv(512)
            return len(resp) > 32 and b"\xff\x53\x4d\x42" in resp
    except Exception:
        return False

