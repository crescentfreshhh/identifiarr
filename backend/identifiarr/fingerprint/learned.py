"""Learn from the user's manual labels.

When you label a device, we store a signature of its observable features.
Other devices sharing at least two of those features get strong evidence
for the same identity ("Looks like 'Kitchen plug', which you identified").
"""
from __future__ import annotations

import re
from typing import Any

FEATURE_LABELS = {
    "oui": "MAC vendor", "prl": "DHCP fingerprint", "vendor_class": "DHCP vendor class",
    "hostname": "hostname pattern", "ports": "open ports", "mdns": "mDNS services",
    "http_title": "web page", "favicon": "web icon", "fingerbank": "Fingerbank ID", "upnp_model": "UPnP model",
    "vendor_model": "discovery model",
}
_HEX = re.compile(r"[0-9a-f]{4,}", re.I)
_DIGITS = re.compile(r"\d+")


def hostname_pattern(h: str | None) -> str | None:
    if not h:
        return None
    short = h.split(".")[0].lower()
    pat = _DIGITS.sub("#", _HEX.sub("*", short))
    # A pattern made only of placeholders tells us nothing.
    return pat if len(re.sub(r"[#*\-_]", "", pat)) >= 3 else None


def extract(mac: str | None, hostname: str | None, obs: dict[str, dict[str, Any]],
            ports: list[int]) -> dict[str, str]:
    f: dict[str, str | None] = {
        "oui": mac[:8].upper() if mac and not obs.get("_random_mac") else None,
        "prl": (obs.get("dhcp") or {}).get("prl"),
        "vendor_class": (obs.get("dhcp") or {}).get("vendor_class"),
        "hostname": hostname_pattern(hostname),
        "ports": ",".join(str(p) for p in sorted(set(ports))) if ports else None,
        "mdns": ",".join(sorted((obs.get("mdns") or {}).get("services") or [])) or None,
        "http_title": (obs.get("http") or {}).get("title"),
        "favicon": (obs.get("http") or {}).get("favicon_md5"),
        "fingerbank": str((obs.get("fingerbank") or {}).get("id") or "") or None,
        "upnp_model": (obs.get("ssdp") or {}).get("model_name"),
        "vendor_model": next((v.get("model") for v in (obs.get("vendor") or {}).values()
                              if isinstance(v, dict) and v.get("model")), None),
    }
    return {k: str(v) for k, v in f.items() if v}


def match(features: dict[str, str], rules: list[dict[str, Any]], exclude_device: int | None = None,
          min_shared: int = 2) -> list[dict[str, Any]]:
    """rules: [{"device_id", "label", "features", "values"}]. Returns best matches first."""
    out = []
    for r in rules:
        if r["device_id"] == exclude_device:
            continue
        shared = [k for k, v in (r.get("features") or {}).items() if features.get(k) == v]
        strong = [k for k in shared if k != "oui"]
        if len(shared) >= min_shared and strong:
            out.append({"device_id": r["device_id"], "label": r["label"], "values": r["values"],
                        "features": [FEATURE_LABELS.get(k, k) for k in shared], "score": len(shared)})
    return sorted(out, key=lambda m: -m["score"])[:2]
