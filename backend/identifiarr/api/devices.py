from __future__ import annotations

import asyncio

from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..auth.security import require_user
from ..bus import bus
from ..db.models import Address, Device, Event, Link, Observation, PresenceSample, Service, utcnow
from ..db.session import get_session
from ..fingerprint.types import DEVICE_TYPES, INFRASTRUCTURE_TYPES
from ..inventory import _lock, device_dict, learn_from, reidentify_all, similar_devices
from ..scheduler import scanner
from ..security import remediation

router = APIRouter(prefix="/api/devices", tags=["devices"], dependencies=[Depends(require_user)])


@router.get("")
async def list_devices(session: AsyncSession = Depends(get_session)):
    devs = (await session.execute(select(Device).order_by(Device.ip))).scalars().all()
    svc_counts: dict[int, int] = {}
    for sv in (await session.execute(select(Service.device_id))).scalars():
        svc_counts[sv] = svc_counts.get(sv, 0) + 1
    fb: dict[int, dict] = {}
    for o in (await session.execute(select(Observation).where(Observation.source == "fingerbank"))).scalars():
        fb.setdefault(o.device_id, {})[o.key] = o.value
    out = []
    for d in devs:
        dd = device_dict(d)
        dd["open_ports"] = svc_counts.get(d.id, 0)
        dd["fingerbank"] = fingerbank_state(fb.get(d.id))
        out.append(dd)
    return out


def fingerbank_state(obs: dict | None) -> dict | None:
    """matched / no_match / None (never looked up)."""
    if not obs or not obs.get("queried"):
        return None
    if obs.get("name"):
        return {"state": "matched", "name": obs["name"], "score": obs.get("score"), "path": obs.get("path"),
                "checked_at": obs.get("checked_at")}
    return {"state": "no_match", "checked_at": obs.get("checked_at")}


@router.get("/types")
async def device_types():
    return [{"id": k, "label": v} for k, v in DEVICE_TYPES.items()]


@router.get("/{device_id}")
async def get_device(device_id: int, session: AsyncSession = Depends(get_session)):
    d = await session.get(Device, device_id)
    if not d:
        raise HTTPException(404, "Device not found")
    out: dict[str, Any] = device_dict(d)
    out["evidence"] = d.evidence or []
    out["os"] = d.os
    out["services"] = [
        {"port": s.port, "protocol": s.protocol, "name": s.name, "product": s.product, "version": s.version,
         "risk": s.risk, "risk_reason": s.risk_reason, "cves": s.cves or [], "first_seen": s.first_seen,
         "last_seen": s.last_seen,
         "remediation": remediation.guide_for(
             {"port": s.port, "name": s.name, "product": s.product, "version": s.version, "risk": s.risk,
              "cves": s.cves}, d.os, d.user_type or d.device_type, d.user_vendor or d.vendor)}
        for s in (await session.execute(select(Service).where(Service.device_id == d.id).order_by(Service.port))).scalars()
    ]
    out["addresses"] = [
        {"kind": a.kind, "value": a.value, "first_seen": a.first_seen, "last_seen": a.last_seen}
        for a in (await session.execute(select(Address).where(Address.device_id == d.id)
                                         .order_by(Address.last_seen.desc()))).scalars()
    ]
    obs: dict[str, dict[str, Any]] = {}
    for o in (await session.execute(select(Observation).where(Observation.device_id == d.id))).scalars():
        obs.setdefault(o.source, {})[o.key] = o.value
    out["observations"] = obs
    out["fingerbank"] = fingerbank_state(obs.get("fingerbank"))
    events = (await session.execute(select(Event).where(Event.device_id == d.id).order_by(Event.ts.desc()).limit(50))).scalars()
    out["events"] = [{"id": e.id, "ts": e.ts, "kind": e.kind, "severity": e.severity, "message": e.message} for e in events]
    out["last_port_scan"] = d.last_port_scan
    out["last_deep_scan"] = d.last_deep_scan
    out["uptime"] = await _uptime(session, d)
    return out


async def _uptime(session: AsyncSession, d: Device, days: int = 7) -> dict[str, Any]:
    start = utcnow() - timedelta(days=days)
    samples = list((await session.execute(
        select(PresenceSample).where(PresenceSample.device_id == d.id).order_by(PresenceSample.ts))).scalars())
    state = False
    segments = []
    cur_start = start
    for s in samples:
        if s.ts <= start:
            state = s.online
            continue
        if s.online != state:
            segments.append({"from": cur_start, "to": s.ts, "online": state})
            cur_start, state = s.ts, s.online
    now = utcnow()
    segments.append({"from": cur_start, "to": now, "online": d.online if samples else d.online})
    total = (now - start).total_seconds()
    up = sum((seg["to"] - seg["from"]).total_seconds() for seg in segments if seg["online"])
    return {"days": days, "percent": round(100 * up / total, 1) if total else 0, "segments": segments}


class DevicePatch(BaseModel):
    name: str | None = None
    user_type: str | None = None
    user_vendor: str | None = None
    user_model: str | None = None
    notes: str | None = None
    tags: list[str] | None = None
    trusted: bool | None = None
    ha_tracking: bool | None = None
    notify: bool | None = None
    pos: dict[str, float] | None = None


@router.patch("/{device_id}")
async def update_device(device_id: int, body: DevicePatch, session: AsyncSession = Depends(get_session)):
    async with _lock:
        d = await session.get(Device, device_id)
        if not d:
            raise HTTPException(404, "Device not found")
        data = body.model_dump(exclude_unset=True)
        for k, v in data.items():
            if k == "pos":
                d.pos_x, d.pos_y = (v or {}).get("x"), (v or {}).get("y")
            elif k == "user_type":
                if v and v not in DEVICE_TYPES:
                    raise HTTPException(400, "Unknown device type")
                d.user_type = v or None
                d.is_infrastructure = (d.user_type or d.device_type) in INFRASTRUCTURE_TYPES
            elif isinstance(v, str):
                setattr(d, k, v.strip() or None)
            else:
                setattr(d, k, v)
        labelled = bool({"user_type", "user_vendor", "user_model"} & data.keys())
        if labelled:
            await learn_from(session, d)
        await session.commit()
        payload = device_dict(d)
        similar = await similar_devices(session, d) if labelled and (d.user_type or d.user_vendor or d.user_model) else []
    bus.publish("device_update", payload)
    if labelled:
        asyncio.create_task(_relearn())
    payload["similar"] = [{"id": x["id"], "display_name": x["display_name"], "shared": x["shared"]}
                          for x in similar][:50]
    return payload


async def _relearn() -> None:
    """Re-run identification so look-alikes pick up the new learned rule."""
    await reidentify_all()
    bus.publish("devices_changed", {"reason": "learned"})


@router.get("/{device_id}/similar")
async def get_similar(device_id: int, session: AsyncSession = Depends(get_session)):
    d = await session.get(Device, device_id)
    if not d:
        raise HTTPException(404, "Device not found")
    return await similar_devices(session, d)


class BulkBody(BaseModel):
    ids: list[int]
    trusted: bool | None = None
    notify: bool | None = None
    add_tags: list[str] | None = None
    remove_tags: list[str] | None = None
    user_type: str | None = None
    user_vendor: str | None = None
    user_model: str | None = None
    delete: bool = False


@router.post("/bulk")
async def bulk(body: BulkBody, session: AsyncSession = Depends(get_session)):
    async with _lock:
        devs = list((await session.execute(select(Device).where(Device.id.in_(body.ids)))).scalars())
        for d in devs:
            if body.delete:
                await session.delete(d)
                continue
            if body.trusted is not None:
                d.trusted = body.trusted
            if body.notify is not None:
                d.notify = body.notify
            if body.user_type is not None:
                d.user_type = body.user_type or None
                d.is_infrastructure = (d.user_type or d.device_type) in INFRASTRUCTURE_TYPES
            if body.user_vendor is not None:
                d.user_vendor = body.user_vendor or None
            if body.user_model is not None:
                d.user_model = body.user_model or None
            tags = set(d.tags or [])
            tags |= set(body.add_tags or [])
            tags -= set(body.remove_tags or [])
            d.tags = sorted(tags)
        await session.commit()
    bus.publish("devices_changed", {"ids": body.ids})
    return {"updated": len(devs)}


@router.delete("/{device_id}")
async def delete_device(device_id: int, session: AsyncSession = Depends(get_session)):
    async with _lock:
        d = await session.get(Device, device_id)
        if d:
            await session.delete(d)
            await session.commit()
    bus.publish("devices_changed", {"ids": [device_id]})
    return {"ok": True}


@router.post("/{device_id}/scan")
async def scan_device(device_id: int, deep: bool = True, session: AsyncSession = Depends(get_session)):
    d = await session.get(Device, device_id)
    if not d or not d.ip:
        raise HTTPException(400, "Device has no IP address to scan")
    queued = scanner.queue_port_scan(device_id, deep)
    return {"queued": queued}


class LinkBody(BaseModel):
    src_device_id: int
    dst_device_id: int
    src_port: str | None = None
    dst_port: str | None = None


@router.post("/links")
async def add_link(body: LinkBody, session: AsyncSession = Depends(get_session)):
    """Manually declare a physical connection (e.g. a dumb switch you know about)."""
    link = (await session.execute(select(Link).where(Link.src_device_id == body.src_device_id,
                                                      Link.dst_device_id == body.dst_device_id))).scalar_one_or_none()
    if link is None:
        link = Link(src_device_id=body.src_device_id, dst_device_id=body.dst_device_id, source="manual")
        session.add(link)
    link.src_port, link.dst_port = body.src_port, body.dst_port
    await session.commit()
    bus.publish("topology", {"changed": True})
    return {"id": link.id}


@router.delete("/links/{link_id}")
async def delete_link(link_id: int, session: AsyncSession = Depends(get_session)):
    link = await session.get(Link, link_id)
    if link:
        await session.delete(link)
        await session.commit()
    bus.publish("topology", {"changed": True})
    return {"ok": True}
