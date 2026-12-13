"""Runtime settings edited from the web UI and persisted in SQLite."""
from __future__ import annotations

import copy
from typing import Any

from sqlalchemy import select

from .crypto import decrypt, encrypt
from .db.models import Setting
from .db.session import sessionmaker

SECRET_KEYS = {"pushbullet.token", "webhook.secret", "mqtt.password", "nvd.api_key", "pihole.password",
               "fingerbank.api_key"}

DEFAULTS: dict[str, Any] = {
    "scan.arp_interval": 300,
    "scan.offline_after": 900,  # seconds without being seen before marking offline
    "scan.quick_ports_on_new": True,
    "scan.quick_ports": "top100",
    "scan.deep_scan_hour": 3,  # local hour for nightly deep scans
    "scan.deep_scan_enabled": True,
    "scan.os_detection": True,
    "scan.mdns_enabled": True,
    "scan.ssdp_enabled": True,
    "scan.netbios_enabled": True,
    "scan.passive_enabled": True,
    "scan.snmp_interval": 300,
    "scan.max_concurrency": 64,
    "scan.http_probe": True,
    "scan.vendor_probes": True,
    "scan.unicast_mdns": True,
    "scan.os_hints": True,
    "scan.snmp_public": True,
    "scan.enrich_interval": 1800,
    "pihole.enabled": False,
    "pihole.url": "",
    "pihole.password": "",
    "fingerbank.enabled": False,
    "fingerbank.scope": "all",  # all | uncertain | unknown
    "fingerbank.api_key": "",
    "security.cve_enabled": True,
    "nvd.api_key": "",
    "pushbullet.enabled": False,
    "pushbullet.token": "",
    "pushbullet.device_iden": "",
    "webhook.enabled": False,
    "webhook.url": "",
    "webhook.secret": "",
    "mqtt.enabled": False,
    "mqtt.host": "",
    "mqtt.port": 1883,
    "mqtt.username": "",
    "mqtt.password": "",
    "mqtt.base_topic": "identifiarr",
    "mqtt.ha_discovery": True,
    "mqtt.ha_prefix": "homeassistant",
    "ui.setup_complete": False,
    "alerts.defaults_v2": False,
    "retention.events_days": 90,
    "retention.presence_days": 30,
}

_cache: dict[str, Any] | None = None


async def load() -> dict[str, Any]:
    global _cache
    values = copy.deepcopy(DEFAULTS)
    async with sessionmaker()() as s:
        for row in (await s.execute(select(Setting))).scalars():
            v = row.value
            if row.key in SECRET_KEYS and isinstance(v, str):
                v = decrypt(v) or ""
            values[row.key] = v
    _cache = values
    return values


async def get_all() -> dict[str, Any]:
    if _cache is None:
        return await load()
    return _cache


async def get(key: str) -> Any:
    return (await get_all()).get(key, DEFAULTS.get(key))


async def update(changes: dict[str, Any]) -> dict[str, Any]:
    async with sessionmaker()() as s:
        for key, value in changes.items():
            if key not in DEFAULTS:
                continue
            stored = encrypt(value) if key in SECRET_KEYS and value else value
            row = await s.get(Setting, key)
            if row is None:
                s.add(Setting(key=key, value=stored))
            else:
                row.value = stored
        await s.commit()
    return await load()


def public_view(values: dict[str, Any]) -> dict[str, Any]:
    """Settings safe to send to the browser: secrets replaced by a 'set' marker."""
    out = {}
    for k, v in values.items():
        if k in SECRET_KEYS:
            out[k] = "••••••••" if v else ""
        else:
            out[k] = v
    return out
