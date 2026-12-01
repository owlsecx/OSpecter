from __future__ import annotations

from typing import Dict

# ════════════════════════════════════════════════════════════════════════════
#   MAC OUI VENDOR LOOKUP  (NEW v1.1)
# ════════════════════════════════════════════════════════════════════════════

OUI_VENDORS: Dict[str, str] = {
    "00:50:56": "VMware", "00:0C:29": "VMware", "00:05:69": "VMware",
    "08:00:27": "VirtualBox", "52:54:00": "QEMU/KVM",
    "00:1C:42": "Parallels", "00:15:5D": "Hyper-V / Microsoft",
    "00:16:3E": "Xen", "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi", "E4:5F:01": "Raspberry Pi",
    "F0:18:98": "Apple", "AC:DE:48": "Apple", "3C:22:FB": "Apple",
    "00:1E:C2": "Apple", "28:CF:E9": "Apple", "00:26:BB": "Apple",
    "A4:83:E7": "Apple", "F4:F5:D8": "Google", "3C:5A:B4": "Google",
    "00:1A:11": "Google", "18:B4:30": "Nest",
    "00:E0:4C": "Realtek", "00:0D:3A": "Microsoft Azure",
    "D8:9D:67": "Huawei", "00:E0:FC": "Huawei",
    "00:1D:7E": "Cisco-Linksys", "00:0F:66": "Cisco-Linksys",
    "00:1A:A1": "Cisco", "00:1B:0D": "Cisco", "00:1C:0E": "Cisco",
    "00:23:04": "Cisco", "00:25:45": "Cisco", "68:86:A7": "Cisco",
    "00:24:D7": "Intel", "00:1E:67": "Intel", "3C:97:0E": "Intel",
    "A0:36:9F": "Intel", "00:25:90": "Super Micro",
}

def mac_vendor(mac: str) -> str:
    if not mac:
        return "Unknown"
    oui = mac.upper().replace("-", ":")[:8]
    return OUI_VENDORS.get(oui, "Unknown")


