from __future__ import annotations

import asyncio
from collections import Counter
from datetime import timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..auth.security import require_user
from ..db.models import Device, Event, Network, Service, StatSample, utcnow
from ..db.session import get_session
from ..inventory import device_dict, display_name
from ..scheduler import scanner

router = APIRouter(prefix="/api", tags=["dashboard"], dependencies=[Depends(require_user)])


@router.get("/dashboard")
async def dashboard(session: AsyncSession = Depends(get_session)):
    devs = list((await session.execute(select(Device))).scalars())
    day_ago = utcnow() - timedelta(hours=24)
    types = Counter((d.user_type or d.device_type or "unknown") for d in devs)
    vendors = Counter((d.user_vendor or d.vendor) for d in devs if (d.user_vendor or d.vendor))
    nets = list((await session.execute(select(Network).order_by(Network.id))).scalars())
    per_net = []
    for n in nets:
        nd = [d for d in devs if d.network_id == n.id]
        per_net.append({"id": n.id, "name": n.name, "cidr": n.cidr, "vlan_id": n.vlan_id, "color": n.color,
                        "total": len(nd), "online": sum(d.online for d in nd), "last_sweep": n.last_sweep,
                        "at_risk": sum(d.risk_score >= 30 for d in nd), "enabled": n.enabled})
    recent = sorted(devs, key=lambda d: d.first_seen, reverse=True)[:8]
    risky = sorted((d for d in devs if d.risk_score > 0), key=lambda d: d.risk_score, reverse=True)[:6]
    stats = list((await session.execute(select(StatSample).where(StatSample.ts > utcnow() - timedelta(days=2))
                                        .order_by(StatSample.ts))).scalars())
    cve_count = 0
    for sv in (await session.execute(select(Service).where(Service.cves.is_not(None)))).scalars():
        cve_count += len(sv.cves or [])
    identified = sum(1 for d in devs if (d.user_type or d.device_type) not in (None, "unknown") and
                     (d.confidence >= 0.5 or d.user_type))
    return {
        "totals": {
            "devices": len(devs),
            "online": sum(d.online for d in devs),
            "new_24h": sum(d.first_seen > day_ago for d in devs),
            "at_risk": sum(d.risk_score >= 30 for d in devs),
            "untrusted_online": sum(d.online and not d.trusted for d in devs),
            "identified_pct": round(100 * identified / len(devs)) if devs else 0,
            "unknown": sum(1 for d in devs if not d.user_type and ((d.device_type or "unknown") == "unknown"
                                                                    or d.confidence < 0.5)),
            "cves": cve_count,
        },
        "types": [{"type": t, "count": c} for t, c in types.most_common()],
        "vendors": [{"vendor": v, "count": c} for v, c in vendors.most_common(8)],
        "networks": per_net,
        "recent": [device_dict(d) for d in recent],
        "risky": [device_dict(d) for d in risky],
        "history": [{"ts": s.ts, "online": s.online, "total": s.total} for s in stats],
        "scanner": scanner.status(),
    }


@router.get("/events")
async def events(
    session: AsyncSession = Depends(get_session),
    limit: int = Query(100, le=500),
    before: int | None = None,
    kind: str | None = None,
    device_id: int | None = None,
):
    q = select(Event).order_by(Event.id.desc()).limit(limit)
    if before:
        q = q.where(Event.id < before)
    if kind:
        q = q.where(Event.kind.in_(kind.split(",")))
    if device_id:
        q = q.where(Event.device_id == device_id)
    rows = list((await session.execute(q)).scalars())
    names = {}
    ids = {e.device_id for e in rows if e.device_id}
    if ids:
        for d in (await session.execute(select(Device).where(Device.id.in_(ids)))).scalars():
            names[d.id] = {"name": display_name(d), "type": d.user_type or d.device_type}
    return [{"id": e.id, "ts": e.ts, "kind": e.kind, "severity": e.severity, "message": e.message,
             "device_id": e.device_id, "device": names.get(e.device_id), "data": e.data} for e in rows]


@router.post("/scan")
async def scan_now(network_id: int | None = None):
    asyncio.create_task(scanner.sweep_all(network_id))
    return {"started": True}


@router.post("/scan/deep")
async def deep_scan_all():
    return {"queued": await scanner.queue_deep_all()}


@router.post("/scan/snmp")
async def snmp_now():
    asyncio.create_task(scanner.poll_snmp())
    return {"started": True}


@router.post("/scan/ssdp")
async def ssdp_now():
    asyncio.create_task(scanner.ssdp_discover())
    return {"started": True}


@router.get("/status")
async def status():
    return scanner.status()


@router.post("/scan/refingerprint")
async def refingerprint():
    """Re-run every identification method on unknown / low-confidence devices."""
    return await scanner.refingerprint_unknowns()
