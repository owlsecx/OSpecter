from __future__ import annotations

import json
from typing import Any, Dict

# ════════════════════════════════════════════════════════════════════════════
#   SCAN DIFF  (NEW v1.1)
# ════════════════════════════════════════════════════════════════════════════

def diff_scan_reports(path_a: str, path_b: str) -> Dict[str, Any]:
    """Compare two OSpecter JSON reports; return added/removed/changed ports."""
    with open(path_a, "r", encoding="utf-8") as f:
        a = json.load(f)
    with open(path_b, "r", encoding="utf-8") as f:
        b = json.load(f)

    def open_map(data: Dict[str, Any]) -> Dict[int, Dict[str, Any]]:
        out = {}
        for r in data.get("results", []):
            if "open" in str(r.get("state", "")):
                out[int(r["port"])] = r
        return out

    ma, mb = open_map(a), open_map(b)
    added   = sorted(set(mb) - set(ma))
    removed = sorted(set(ma) - set(mb))
    common  = sorted(set(ma) & set(mb))
    changed = []
    for port in common:
        sa, sb = ma[port].get("service"), mb[port].get("service")
        ba = (ma[port].get("banner") or "")[:80]
        bb = (mb[port].get("banner") or "")[:80]
        if sa != sb or ba != bb:
            changed.append({"port": port, "old_service": sa, "new_service": sb,
                            "old_banner": ba, "new_banner": bb})
    return {
        "target_a": a.get("target"), "target_b": b.get("target"),
        "added": [{"port": port, "service": mb[port].get("service"),
                   "banner": mb[port].get("banner")} for port in added],
        "removed": [{"port": port, "service": ma[port].get("service"),
                     "banner": ma[port].get("banner")} for port in removed],
        "changed": changed,
    }


