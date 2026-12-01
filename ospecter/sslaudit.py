from __future__ import annotations

import datetime
import socket
import ssl
from typing import Any, Dict

# ════════════════════════════════════════════════════════════════════════════
#   SSL/TLS AUDITOR
# ════════════════════════════════════════════════════════════════════════════

def ssl_audit(target: str, port: int, timeout: float = 5.0) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "supported": False,
        "version":   None,
        "cipher":    None,
        "cert_cn":   None,
        "cert_exp":  None,
        "cert_expired": False,
        "issues":    [],
    }
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode    = ssl.CERT_NONE
        with socket.create_connection((target, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=target) as s:
                result["supported"] = True
                result["version"]   = s.version()
                result["cipher"]    = s.cipher()[0] if s.cipher() else None
                cert = s.getpeercert()
                if cert:
                    for field in cert.get("subject", []):
                        for k, v in field:
                            if k == "commonName":
                                result["cert_cn"] = v
                    not_after = cert.get("notAfter")
                    if not_after:
                        result["cert_exp"] = not_after
                        exp_dt = datetime.datetime.strptime(
                            not_after, "%b %d %H:%M:%S %Y %Z")
                        if exp_dt < datetime.datetime.utcnow():
                            result["cert_expired"] = True
                            result["issues"].append("Certificate EXPIRED")
                        elif exp_dt < datetime.datetime.utcnow() + datetime.timedelta(days=30):
                            result["issues"].append("Certificate expires in <30 days")
                ver = s.version()
                if ver in ("SSLv2", "SSLv3"):
                    result["issues"].append(f"Insecure protocol: {ver}")
                elif ver == "TLSv1":
                    result["issues"].append("Deprecated: TLS 1.0")
                elif ver == "TLSv1.1":
                    result["issues"].append("Deprecated: TLS 1.1")
                cipher_name = result["cipher"] or ""
                if any(w in cipher_name for w in ("RC4", "NULL", "EXPORT")):
                    result["issues"].append(f"Weak cipher: {cipher_name}")
    except ssl.SSLError as e:
        result["issues"].append(f"SSL error: {e.reason}")
    except Exception:
        pass
    return result

