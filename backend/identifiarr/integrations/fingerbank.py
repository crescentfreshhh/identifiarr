"""Opt-in Fingerbank lookups (https://fingerbank.org, free API key).

Only sent: the MAC vendor prefix (first 3 bytes, rest zeroed), the DHCP
option-55 fingerprint, the DHCP vendor class and the hostname. Used only for
devices that are still unknown or low-confidence.
"""
from __future__ import annotations

import logging
from typing import Any

import httpx

log = logging.getLogger(__name__)
API = "https://api.fingerbank.org/api/v2/combinations/interrogate"


def oui_only(mac: str | None) -> str | None:
    if not mac:
        return None
    h = "".join(c for c in mac if c.isalnum()).lower()
    if len(h) != 12:
        return None
    return ":".join([h[0:2], h[2:4], h[4:6], "00", "00", "00"])


def build_query(mac: str | None, dhcp: dict[str, Any], hostname: str | None,
                random_mac: bool = False) -> dict[str, str]:
    q = {
        # A randomized (private) MAC's prefix isn't a manufacturer, so it's useless to send.
        "mac": None if random_mac else oui_only(mac),
        "dhcp_fingerprint": dhcp.get("prl"),
        "dhcp_vendor": dhcp.get("vendor_class"),
        "hostname": hostname,
    }
    return {k: v for k, v in q.items() if v}


def parse(data: dict[str, Any]) -> dict[str, Any] | None:
    dev = data.get("device") or {}
    name = data.get("device_name") or dev.get("name")
    if not name:
        return None
    path = [p.get("name") for p in reversed(dev.get("parents") or []) if p.get("name")]
    path.append(dev.get("name") or name)
    return {
        "name": dev.get("name") or name,
        "path": path,
        "score": data.get("score"),
        "manufacturer": (data.get("manufacturer") or {}).get("name"),
        "id": dev.get("id"),
    }


async def interrogate(api_key: str, query: dict[str, str]) -> dict[str, Any] | None:
    if not query:  # nothing to ask
        return None
    async with httpx.AsyncClient(timeout=20) as client:
        r = await client.request("GET", API, params={"key": api_key}, json=query)
        if r.status_code == 404:
            return None
        if r.status_code == 401:
            raise PermissionError("Fingerbank rejected the API key")
        r.raise_for_status()
        return parse(r.json())
