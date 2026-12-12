from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..auth.security import require_user
from ..db.models import Device, Link, Network, Setting, SnmpTarget
from ..db.session import get_session
from ..inventory import device_dict
from ..scheduler import scanner
from ..topology.builder import build_logical, build_physical

router = APIRouter(prefix="/api/topology", tags=["topology"], dependencies=[Depends(require_user)])


@router.get("")
async def topology(view: str = "physical", session: AsyncSession = Depends(get_session)):
    devices = [device_dict(d) for d in (await session.execute(select(Device))).scalars()]
    networks = [
        {"id": n.id, "name": n.name, "cidr": n.cidr, "vlan_id": n.vlan_id, "gateway": n.gateway, "color": n.color}
        for n in (await session.execute(select(Network).where(Network.enabled.is_(True)))).scalars()
    ]
    if view == "logical":
        graph = build_logical(devices, networks)
    else:
        snaps = [{"device_id": t.device_id, "snapshot": t.snapshot}
                 for t in (await session.execute(select(SnmpTarget).where(SnmpTarget.enabled.is_(True)))).scalars()]
        links = [{"id": l.id, "src_device_id": l.src_device_id, "dst_device_id": l.dst_device_id,
                  "src_port": l.src_port, "dst_port": l.dst_port}
                 for l in (await session.execute(select(Link))).scalars()]
        neighbor = scanner.sniffer.lldp_neighbor if scanner.sniffer else None
        graph = build_physical(devices, networks, snaps, links, neighbor, scanner.self_device_id)
        graph["manual_links"] = links
    layout = await session.get(Setting, f"layout.{view}")
    graph["layout"] = layout.value if layout else {}
    graph["networks"] = networks
    graph["managed_switches"] = sum(1 for _ in (await session.execute(select(SnmpTarget.id))).scalars())
    return graph


class LayoutBody(BaseModel):
    positions: dict[str, dict[str, float]]


@router.put("/layout/{view}")
async def save_layout(view: str, body: LayoutBody, session: AsyncSession = Depends(get_session)):
    key = f"layout.{view}"
    row = await session.get(Setting, key)
    if row is None:
        session.add(Setting(key=key, value=body.positions))
    else:
        row.value = body.positions
    await session.commit()
    return {"ok": True}


@router.delete("/layout/{view}")
async def reset_layout(view: str, session: AsyncSession = Depends(get_session)):
    row = await session.get(Setting, f"layout.{view}")
    if row:
        await session.delete(row)
        await session.commit()
    return {"ok": True}
