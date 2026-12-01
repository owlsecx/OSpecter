from __future__ import annotations

from typing import Any, Dict, List

from .palette import C
from .servicedata import CVE_HINTS

# ════════════════════════════════════════════════════════════════════════════
#   RISK SCORE ENGINE  (NEW v1.1)
# ════════════════════════════════════════════════════════════════════════════

RISK_WEIGHTS: Dict[int, int] = {
    21: 40, 23: 50, 445: 70, 3389: 65, 5900: 55, 6379: 60,
    27017: 60, 9200: 55, 2375: 80, 10250: 75, 11211: 50,
    1433: 55, 3306: 45, 5432: 45, 161: 40, 2049: 55,
    4444: 70, 7001: 65, 8080: 20, 80: 10, 443: 10, 22: 15,
    25: 25, 110: 20, 143: 20, 389: 35, 636: 30, 873: 40,
    50000: 50, 61616: 55, 15672: 45, 8500: 50, 6443: 60,
}

def compute_risk_score(open_results: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Aggregate a 0-100 risk score from open ports + CVE hint presence."""
    score = 0
    findings: List[str] = []
    for r in open_results:
        port = r.get("port", 0)
        svc  = r.get("service", "unknown")
        w = RISK_WEIGHTS.get(port, 12 if svc != "unknown" else 5)
        score += w
        if CVE_HINTS.get(svc):
            score += 8
            findings.append(f":{port}/{svc} (+{w}+CVE)")
        else:
            findings.append(f":{port}/{svc} (+{w})")
    score = min(100, score)
    if score >= 75:
        tier, color = "CRITICAL", C.RED
    elif score >= 50:
        tier, color = "HIGH", C.ORANGE
    elif score >= 25:
        tier, color = "MEDIUM", C.YELLOW
    elif score > 0:
        tier, color = "LOW", C.GREEN
    else:
        tier, color = "NONE", C.DIM
    return {"score": score, "tier": tier, "color": color, "findings": findings}


