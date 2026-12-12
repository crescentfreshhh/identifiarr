from __future__ import annotations

import asyncio
import ipaddress

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..auth.security import require_user
from ..crypto import encrypt
from ..db.models import Device, Network, SnmpTarget
from ..db.session import get_session
from ..discovery import snmp
from ..netinfo import local_networks
from ..scheduler import scanner

router = APIRouter(prefix="/api", tags=["networks"], dependencies=[Depends(require_user)])


def net_dict(n: Network, total: int = 0, online: int = 0) -> dict:
    return {"id": n.id, "name": n.name, "cidr": n.cidr, "vlan_id": n.vlan_id, "interface": n.interface,
            "gateway": n.gateway, "color": n.color, "enabled": n.enabled, "auto_detected": n.auto_detected,
            "sweep_interval": n.sweep_interval, "deep_scan": n.deep_scan, "last_sweep": n.last_sweep,
            "devices": total, "online": online, "mode": "layer2" if n.interface else "routed"}


@router.get("/networks")
async def list_networks(session: AsyncSession = Depends(get_session)):
    counts = {r[0]: (r[1], r[2] or 0) for r in (await session.execute(
        select(Device.network_id, func.count(Device.id),
               func.sum(case((Device.online.is_(True), 1), else_=0))).group_by(Device.network_id))).all()}
    return [net_dict(n, *counts.get(n.id, (0, 0)))
            for n in (await session.execute(select(Network).order_by(Network.id))).scalars()]


@router.get("/networks/interfaces")
async def interfaces():
    return [ln.__dict__ for ln in local_networks()]


class NetworkBody(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    cidr: str
    vlan_id: int | None = None
    interface: str | None = None
    gateway: str | None = None
    color: str = "#6366f1"
    enabled: bool = True
    deep_scan: bool = True


def _validate(body: NetworkBody) -> str:
    try:
        net = ipaddress.ip_network(body.cidr, strict=False)
    except ValueError:
        raise HTTPException(400, "Invalid CIDR")
    if net.num_addresses > 65536:
        raise HTTPException(400, "Networks larger than /16 are not supported")
    if body.gateway:
        try:
            ipaddress.ip_address(body.gateway)
        except ValueError:
            raise HTTPException(400, "Invalid gateway address")
    return str(net)


@router.post("/networks")
async def create_network(body: NetworkBody, session: AsyncSession = Depends(get_session)):
    cidr = _validate(body)
    if (await session.execute(select(Network).where(Network.cidr == cidr))).first():
        raise HTTPException(400, "That network already exists")
    n = Network(**{**body.model_dump(), "cidr": cidr, "interface": body.interface or None})
    if not n.gateway:
        n.gateway = str(next(ipaddress.ip_network(cidr).hosts()))
    session.add(n)
    await session.commit()
    return net_dict(n)


@router.put("/networks/{network_id}")
async def update_network(network_id: int, body: NetworkBody, session: AsyncSession = Depends(get_session)):
    n = await session.get(Network, network_id)
    if not n:
        raise HTTPException(404)
    cidr = _validate(body)
    for k, v in body.model_dump().items():
        setattr(n, k, v)
    n.cidr = cidr
    n.interface = body.interface or None
    await session.commit()
    return net_dict(n)


@router.delete("/networks/{network_id}")
async def delete_network(network_id: int, session: AsyncSession = Depends(get_session)):
    n = await session.get(Network, network_id)
    if n:
        await session.delete(n)
        await session.commit()
    return {"ok": True}


# ---------------------------------------------------------------- SNMP targets
class SnmpBody(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    host: str
    port: int = 161
    version: str = "2c"
    community: str | None = None
    v3_user: str | None = None
    v3_auth_proto: str | None = None
    v3_auth_key: str | None = None
    v3_priv_proto: str | None = None
    v3_priv_key: str | None = None
    role: str = "switch"
    enabled: bool = True


def snmp_dict(t: SnmpTarget) -> dict:
    snap = t.snapshot or {}
    return {"id": t.id, "name": t.name, "host": t.host, "port": t.port, "version": t.version, "role": t.role,
            "enabled": t.enabled, "v3_user": t.v3_user, "v3_auth_proto": t.v3_auth_proto,
            "v3_priv_proto": t.v3_priv_proto, "has_community": bool(t.community_enc),
            "last_poll": t.last_poll, "last_status": t.last_status, "sys_descr": t.sys_descr, "sys_name": t.sys_name,
            "device_id": t.device_id, "stats": {"macs": len(snap.get("fdb", [])), "arp": len(snap.get("arp", [])),
                                                "neighbors": len(snap.get("lldp", [])) + len(snap.get("cdp", [])),
                                                "ports": len(snap.get("interfaces", {}))}}


def _apply_snmp(t: SnmpTarget, body: SnmpBody) -> None:
    t.name, t.host, t.port, t.version, t.role, t.enabled = body.name, body.host, body.port, body.version, body.role, body.enabled
    t.v3_user, t.v3_auth_proto, t.v3_priv_proto = body.v3_user, body.v3_auth_proto, body.v3_priv_proto
    if body.community:
        t.community_enc = encrypt(body.community)
    if body.v3_auth_key:
        t.v3_auth_key_enc = encrypt(body.v3_auth_key)
    if body.v3_priv_key:
        t.v3_priv_key_enc = encrypt(body.v3_priv_key)


@router.get("/snmp")
async def list_snmp(session: AsyncSession = Depends(get_session)):
    return [snmp_dict(t) for t in (await session.execute(select(SnmpTarget).order_by(SnmpTarget.id))).scalars()]


@router.post("/snmp")
async def create_snmp(body: SnmpBody, session: AsyncSession = Depends(get_session)):
    t = SnmpTarget()
    _apply_snmp(t, body)
    if not t.community_enc and body.version != "3":
        t.community_enc = encrypt("public")
    session.add(t)
    await session.commit()
    asyncio.create_task(scanner.poll_snmp(t.id))
    return snmp_dict(t)


@router.put("/snmp/{target_id}")
async def update_snmp(target_id: int, body: SnmpBody, session: AsyncSession = Depends(get_session)):
    t = await session.get(SnmpTarget, target_id)
    if not t:
        raise HTTPException(404)
    _apply_snmp(t, body)
    await session.commit()
    return snmp_dict(t)


@router.delete("/snmp/{target_id}")
async def delete_snmp(target_id: int, session: AsyncSession = Depends(get_session)):
    t = await session.get(SnmpTarget, target_id)
    if t:
        await session.delete(t)
        await session.commit()
    return {"ok": True}


@router.post("/snmp/test")
async def test_snmp(body: SnmpBody):
    creds = snmp.SnmpCreds(host=body.host, port=body.port, version=body.version, community=body.community or "public",
                           user=body.v3_user, auth_proto=body.v3_auth_proto, auth_key=body.v3_auth_key,
                           priv_proto=body.v3_priv_proto, priv_key=body.v3_priv_key)
    return await snmp.test(creds)


@router.post("/snmp/{target_id}/test")
async def test_saved_snmp(target_id: int, session: AsyncSession = Depends(get_session)):
    t = await session.get(SnmpTarget, target_id)
    if not t:
        raise HTTPException(404)
    return await snmp.test(scanner.creds_for(t))
