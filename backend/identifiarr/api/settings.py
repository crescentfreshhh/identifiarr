from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import settings_store
from ..alerts import engine as alerts
from ..alerts import notifiers
from ..auth.security import require_user
from ..bus import bus
from ..db.models import AlertRule
from ..db.session import get_session
from ..integrations.mqtt import bridge

router = APIRouter(prefix="/api", tags=["settings"], dependencies=[Depends(require_user)])


@router.get("/settings")
async def get_settings():
    return settings_store.public_view(await settings_store.get_all())


@router.put("/settings")
async def put_settings(changes: dict[str, Any]):
    clean = {}
    for k, v in changes.items():
        if k in settings_store.SECRET_KEYS and v == "••••••••":
            continue  # unchanged secret placeholder
        clean[k] = v
    values = await settings_store.update(clean)
    if any(k.startswith("mqtt.") for k in clean):
        await bridge.restart()
    if any(k.startswith("fingerbank.") for k in clean) and values.get("fingerbank.enabled") \
            and values.get("fingerbank.api_key"):
        import asyncio

        from ..scheduler import scanner

        asyncio.create_task(scanner.fingerbank_pass())
    bus.publish("settings", {})
    return settings_store.public_view(values)


class TestBody(BaseModel):
    channel: str


@router.post("/notifications/test")
async def test_notification(body: TestBody):
    cfg = await settings_store.get_all()
    if body.channel == "pushbullet" and not cfg.get("pushbullet.token"):
        raise HTTPException(400, "Add your Pushbullet access token first")
    if body.channel == "webhook" and not cfg.get("webhook.url"):
        raise HTTPException(400, "Add a webhook URL first")
    try:
        if body.channel == "pushbullet":
            await notifiers.pushbullet(cfg["pushbullet.token"], "✅ Identifiarr test",
                                       "Notifications are working.", cfg.get("pushbullet.device_iden") or None)
        elif body.channel == "webhook":
            await notifiers.webhook(cfg["webhook.url"], {"title": "Identifiarr test", "body": "Webhooks are working.",
                                                         "event": {"kind": "test"}}, cfg.get("webhook.secret") or None)
        else:
            raise HTTPException(400, "Unknown channel")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(502, str(exc))
    return {"ok": True}


@router.get("/notifications/pushbullet/devices")
async def pushbullet_devices():
    token = await settings_store.get("pushbullet.token")
    if not token:
        return []
    try:
        return await notifiers.pushbullet_devices(token)
    except Exception as exc:
        raise HTTPException(502, str(exc))


class RuleBody(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    event_kinds: list[str]
    min_severity: str = "info"
    only_trusted: bool = False
    only_untrusted: bool = False
    only_watched: bool = False
    network_ids: list[int] = []
    channels: list[str] = ["pushbullet"]
    enabled: bool = True
    cooldown_s: int = 0


def rule_dict(r: AlertRule) -> dict:
    return {"id": r.id, "name": r.name, "event_kinds": r.event_kinds, "min_severity": r.min_severity,
            "only_trusted": r.only_trusted, "only_untrusted": r.only_untrusted, "only_watched": r.only_watched, "network_ids": r.network_ids or [],
            "channels": r.channels, "enabled": r.enabled, "cooldown_s": r.cooldown_s}


@router.get("/alerts/rules")
async def list_rules(session: AsyncSession = Depends(get_session)):
    return [rule_dict(r) for r in (await session.execute(select(AlertRule).order_by(AlertRule.id))).scalars()]


@router.post("/alerts/rules")
async def create_rule(body: RuleBody, session: AsyncSession = Depends(get_session)):
    r = AlertRule(**body.model_dump())
    session.add(r)
    await session.commit()
    return rule_dict(r)


@router.put("/alerts/rules/{rule_id}")
async def update_rule(rule_id: int, body: RuleBody, session: AsyncSession = Depends(get_session)):
    r = await session.get(AlertRule, rule_id)
    if not r:
        raise HTTPException(404)
    for k, v in body.model_dump().items():
        setattr(r, k, v)
    await session.commit()
    return rule_dict(r)


@router.delete("/alerts/rules/{rule_id}")
async def delete_rule(rule_id: int, session: AsyncSession = Depends(get_session)):
    r = await session.get(AlertRule, rule_id)
    if r:
        await session.delete(r)
        await session.commit()
    return {"ok": True}


@router.get("/alerts/kinds")
async def alert_kinds():
    return [{"id": k, "label": v} for k, v in alerts.TITLES.items()]


class PiholeTest(BaseModel):
    url: str
    password: str | None = None


@router.post("/integrations/pihole/test")
async def pihole_test(body: PiholeTest):
    from ..integrations.pihole import Pihole

    password = body.password
    if not password or password == "••••••••":
        password = await settings_store.get("pihole.password")
    return await Pihole(body.url, password).test()


@router.post("/integrations/pihole/poll")
async def pihole_poll_now():
    from ..scheduler import scanner

    return await scanner.pihole_poll(since_s=86400)


class FingerbankTest(BaseModel):
    api_key: str | None = None


@router.post("/integrations/fingerbank/test")
async def fingerbank_test(body: FingerbankTest):
    from ..integrations import fingerbank

    key = body.api_key
    if not key or key == "••••••••":
        key = await settings_store.get("fingerbank.api_key")
    if not key:
        raise HTTPException(400, "Add your Fingerbank API key first")
    # A harmless sample query: an iPhone-like DHCP fingerprint, no data about your devices.
    try:
        res = await fingerbank.interrogate(key, {"dhcp_fingerprint": "1,121,3,6,15,108,114,119,252",
                                                 "hostname": "iPhone"})
    except PermissionError as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{exc.__class__.__name__}: {exc}"}
    return {"ok": True, "sample": res}


@router.post("/integrations/fingerbank/run")
async def fingerbank_run():
    from ..scheduler import scanner

    await scanner.fingerbank_pass()
    return scanner.fingerbank_status
