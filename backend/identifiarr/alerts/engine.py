"""Turn events into notifications according to alert rules."""
from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

from sqlalchemy import select

from .. import settings_store
from ..db.models import AlertRule, Device, Event
from ..db.session import sessionmaker
from . import notifiers

log = logging.getLogger(__name__)
SEV = ["info", "warning", "critical"]
TITLES = {
    "new_device": "🆕 New device on your network",
    "offline": "🔴 Device offline",
    "online": "🟢 Device online",
    "ip_change": "🔀 IP address changed",
    "new_port": "🚪 New open port",
    "new_cve": "⚠️ Vulnerability detected",
}
DEFAULT_RULES = [
    {"name": "New device discovered", "event_kinds": ["new_device"], "channels": ["pushbullet"], "enabled": True},
    {"name": "Devices I'm tracking go offline / come online", "event_kinds": ["offline", "online"],
     "channels": ["pushbullet"], "only_watched": True, "cooldown_s": 300, "enabled": True},
    {"name": "New vulnerabilities", "event_kinds": ["new_cve"], "channels": ["pushbullet"], "min_severity": "warning",
     "enabled": False},
]
_last_fired: dict[tuple[int, int | None], float] = {}


async def ensure_default_rules() -> None:
    async with sessionmaker()() as s:
        rules = list((await s.execute(select(AlertRule))).scalars())
        if not rules:
            for r in DEFAULT_RULES:
                s.add(AlertRule(**r))
        else:
            # One-time upgrade of the original defaults (v0.1.0).
            for r in rules:
                if r.name == "Trusted devices go offline" and r.only_trusted:
                    r.name, r.event_kinds = DEFAULT_RULES[1]["name"], ["offline", "online"]
                    r.only_trusted, r.only_watched, r.cooldown_s = False, True, 300
                elif r.name == "New vulnerabilities" and r.min_severity == "warning" and r.enabled \
                        and not await settings_store.get("alerts.defaults_v2"):
                    r.enabled = False
                elif r.name == "New devices" and r.event_kinds == ["new_device"]:
                    r.name = DEFAULT_RULES[0]["name"]
        await s.commit()
    await settings_store.update({"alerts.defaults_v2": True})


def _matches(rule: AlertRule, ev: Event, dev: Device | None) -> bool:
    if not rule.enabled or ev.kind not in (rule.event_kinds or []):
        return False
    if SEV.index(ev.severity if ev.severity in SEV else "info") < SEV.index(rule.min_severity if rule.min_severity in SEV else "info"):
        return False
    if dev is None and (rule.only_watched or rule.only_trusted):
        return False
    if dev is not None:
        if rule.only_trusted and not dev.trusted:
            return False
        if rule.only_untrusted and dev.trusted:
            return False
        if rule.only_watched and not dev.notify:
            return False
        if rule.network_ids and dev.network_id not in rule.network_ids:
            return False
    return True


async def send(channels: list[str], title: str, body: str, payload: dict[str, Any]) -> list[str]:
    cfg = await settings_store.get_all()
    errors = []
    for ch in channels:
        try:
            if ch == "pushbullet" and cfg.get("pushbullet.enabled") and cfg.get("pushbullet.token"):
                await notifiers.pushbullet(cfg["pushbullet.token"], title, body, cfg.get("pushbullet.device_iden") or None)
            elif ch == "webhook" and cfg.get("webhook.enabled") and cfg.get("webhook.url"):
                await notifiers.webhook(cfg["webhook.url"], {"title": title, "body": body, **payload},
                                        cfg.get("webhook.secret") or None)
        except Exception as exc:
            log.warning("Notification via %s failed: %s", ch, exc)
            errors.append(f"{ch}: {exc}")
    return errors


def _body(ev: Event, dev: Device | None) -> str:
    lines = [ev.message]
    if dev:
        ident = " · ".join(filter(None, [dev.user_vendor or dev.vendor, dev.user_model or dev.model, dev.os]))
        if ident:
            lines.append(ident)
        lines.append(" · ".join(filter(None, [dev.ip, dev.mac])))
    return "\n".join(lines)


async def process(event_ids: list[int]) -> None:
    if not event_ids:
        return
    async with sessionmaker()() as s:
        rules = list((await s.execute(select(AlertRule).where(AlertRule.enabled.is_(True)))).scalars())
        if not rules:
            return
        events = list((await s.execute(select(Event).where(Event.id.in_(event_ids)))).scalars())
        jobs = []
        for ev in events:
            dev = await s.get(Device, ev.device_id) if ev.device_id else None
            for rule in rules:
                if not _matches(rule, ev, dev):
                    continue
                key = (rule.id, ev.device_id)
                if rule.cooldown_s and time.monotonic() - _last_fired.get(key, -1e9) < rule.cooldown_s:
                    continue
                _last_fired[key] = time.monotonic()
                payload = {"event": {"id": ev.id, "kind": ev.kind, "severity": ev.severity, "ts": ev.ts,
                                     "message": ev.message, "data": ev.data},
                           "device": {"id": dev.id, "name": dev.name or dev.hostname, "ip": dev.ip, "mac": dev.mac,
                                      "vendor": dev.vendor, "type": dev.user_type or dev.device_type} if dev else None}
                jobs.append(send(rule.channels or [], TITLES.get(ev.kind, "Identifiarr"), _body(ev, dev), payload))
    if jobs:
        await asyncio.gather(*jobs)
