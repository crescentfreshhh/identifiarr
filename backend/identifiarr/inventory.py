"""Central device registry. Every discovery source reports *sightings* here."""
from __future__ import annotations

import asyncio
import ipaddress
import logging
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .bus import bus
from .db.models import (
    Address, Device, Event, LearnedRule, Network, Observation, PresenceSample, Service, utcnow,
)
from .db.session import sessionmaker
from .fingerprint import engine, learned, oui
from .fingerprint.types import INFRASTRUCTURE_TYPES

log = logging.getLogger(__name__)

# Serialize writers: SQLite + lots of concurrent sightings.
_lock = asyncio.Lock()
# Callback hooks (set by scheduler / alerts) — avoids import cycles.
new_device_hooks: list = []


@dataclass
class Sighting:
    source: str
    mac: str | None = None
    ip: str | None = None
    hostname: str | None = None
    data: dict[str, Any] = field(default_factory=dict)  # merged into observations[source]
    alive: bool = True  # this sighting proves the device is currently online


def display_name(d: Device) -> str:
    if d.name:
        return d.name
    if d.hostname:
        return d.hostname
    dtype = d.user_type or d.device_type
    vendor = d.user_vendor or d.vendor
    model = d.user_model or d.model
    if model and vendor and vendor.lower() not in model.lower():
        return f"{vendor} {model}"[:64]
    if model:
        return model[:64]
    if vendor and dtype and dtype != "unknown":
        from .fingerprint.types import DEVICE_TYPES

        return f"{vendor} {DEVICE_TYPES.get(dtype, dtype)}"[:64]
    return d.ip or d.mac or f"Device {d.id}"


async def reidentify_all() -> None:
    async with _lock:
        async with sessionmaker()() as session:
            for dev in list((await session.execute(select(Device))).scalars()):
                await reidentify(session, dev)
            await session.commit()


def device_dict(d: Device, network: Network | None = None) -> dict[str, Any]:
    return {
        "id": d.id,
        "mac": d.mac,
        "ip": d.ip,
        "hostname": d.hostname,
        "name": d.name,
        "display_name": display_name(d),
        "vendor": d.user_vendor or d.vendor,
        "os": d.os,
        "device_type": d.user_type or d.device_type or "unknown",
        "model": d.user_model or d.model,
        "auto": {"vendor": d.vendor, "device_type": d.device_type, "model": d.model},
        "confidence": d.confidence,
        "network_id": d.network_id,
        "online": d.online,
        "trusted": d.trusted,
        "tags": d.tags or [],
        "notes": d.notes,
        "random_mac": d.random_mac,
        "is_infrastructure": d.is_infrastructure,
        "ha_tracking": d.ha_tracking,
        "notify": d.notify,
        "sources": sorted({e.get("source") for e in (d.evidence or []) if e.get("source")}),
        "first_seen": d.first_seen,
        "last_seen": d.last_seen,
        "risk_score": d.risk_score,
        "pos": {"x": d.pos_x, "y": d.pos_y} if d.pos_x is not None else None,
    }


async def _networks(session: AsyncSession) -> list[Network]:
    return list((await session.execute(select(Network))).scalars())


def network_for_ip(ip: str | None, networks: list[Network]) -> Network | None:
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    best: Network | None = None
    for n in networks:
        try:
            net = ipaddress.ip_network(n.cidr, strict=False)
        except ValueError:
            continue
        if addr in net and (best is None or net.prefixlen > ipaddress.ip_network(best.cidr).prefixlen):
            best = n
    return best


async def _find_device(session: AsyncSession, mac: str | None, ip: str | None) -> Device | None:
    if mac:
        dev = (await session.execute(select(Device).where(Device.mac == mac))).scalar_one_or_none()
        if dev:
            return dev
        # A MAC-less (routed) record with this IP gets adopted by the real MAC.
        if ip:
            return (
                await session.execute(select(Device).where(Device.mac.is_(None), Device.ip == ip))
            ).scalar_one_or_none()
        return None
    if ip:
        return (
            await session.execute(select(Device).where(Device.ip == ip).order_by(Device.last_seen.desc()).limit(1))
        ).scalars().first()
    return None


async def _set_obs(session: AsyncSession, dev: Device, source: str, data: dict[str, Any]) -> bool:
    """Merge observation data. Returns True if anything changed."""
    changed = False
    for key, value in data.items():
        if value in (None, "", [], {}):
            continue
        row = (
            await session.execute(
                select(Observation).where(
                    Observation.device_id == dev.id, Observation.source == source, Observation.key == key
                )
            )
        ).scalar_one_or_none()
        if isinstance(value, list) and row is not None and isinstance(row.value, list) and key == "services":
            merged = sorted(set(row.value) | set(value))
            if merged != row.value:
                row.value = merged
                row.updated_at = utcnow()
                changed = True
            continue
        if isinstance(value, dict) and row is not None and isinstance(row.value, dict):
            merged = {**row.value, **value}
            if merged != row.value:
                row.value = merged
                row.updated_at = utcnow()
                changed = True
            continue
        if row is None:
            session.add(Observation(device_id=dev.id, source=source, key=key, value=value))
            changed = True
        elif row.value != value:
            row.value = value
            row.updated_at = utcnow()
            changed = True
    return changed


async def _touch_address(session: AsyncSession, dev: Device, kind: str, value: str | None) -> bool:
    if not value:
        return False
    row = (
        await session.execute(
            select(Address).where(Address.device_id == dev.id, Address.kind == kind, Address.value == value)
        )
    ).scalar_one_or_none()
    if row:
        row.last_seen = utcnow()
        return False
    session.add(Address(device_id=dev.id, kind=kind, value=value))
    return True


def add_event(session: AsyncSession, kind: str, message: str, device: Device | None = None,
              severity: str = "info", data: dict | None = None) -> Event:
    ev = Event(kind=kind, message=message, device_id=device.id if device else None, severity=severity, data=data)
    session.add(ev)
    return ev


async def observations_for(session: AsyncSession, dev: Device) -> dict[str, dict[str, Any]]:
    obs: dict[str, dict[str, Any]] = {}
    for row in (await session.execute(select(Observation).where(Observation.device_id == dev.id))).scalars():
        obs.setdefault(row.source, {})[row.key] = row.value
    return obs


async def reidentify(session: AsyncSession, dev: Device) -> None:
    obs = await observations_for(session, dev)
    if dev.mac and "oui" not in obs:
        vendor = oui.lookup(dev.mac)
        if vendor:
            obs["oui"] = {"vendor": vendor}
            session.add(Observation(device_id=dev.id, source="oui", key="vendor", value=vendor))
    if dev.hostname:
        obs.setdefault("user", {})["hostname"] = dev.hostname
    services = [
        {"port": s.port, "protocol": s.protocol, "name": s.name, "product": s.product, "version": s.version,
         "cpe": s.cpe or []}
        for s in (await session.execute(select(Service).where(Service.device_id == dev.id))).scalars()
    ]
    rules = await learned_rules(session)
    if rules:
        feats = device_features(dev, obs, [s["port"] for s in services])
        matches = learned.match(feats, rules, exclude_device=dev.id)
        if matches:
            obs["learned"] = {"matches": matches}
    ident = engine.identify(dev.mac, obs, services)
    dev.device_type = ident.device_type
    dev.vendor = ident.vendor
    dev.os = ident.os
    dev.model = ident.model
    dev.confidence = ident.confidence
    dev.evidence = ident.evidence
    dev.is_infrastructure = (dev.user_type or dev.device_type) in INFRASTRUCTURE_TYPES


_learned_cache: list[dict[str, Any]] | None = None


async def learned_rules(session: AsyncSession) -> list[dict[str, Any]]:
    global _learned_cache
    if _learned_cache is None:
        _learned_cache = [
            {"device_id": r.device_id, "label": r.label, "features": r.features, "values": r.values}
            for r in (await session.execute(select(LearnedRule))).scalars()
        ]
    return _learned_cache


def invalidate_learned() -> None:
    global _learned_cache
    _learned_cache = None


def device_features(dev: Device, obs: dict[str, dict[str, Any]], ports: list[int]) -> dict[str, str]:
    return learned.extract(dev.mac, dev.hostname, {**obs, "_random_mac": dev.random_mac}, ports)  # type: ignore[dict-item]


async def features_for(session: AsyncSession, dev: Device) -> dict[str, str]:
    obs = await observations_for(session, dev)
    ports = list((await session.execute(select(Service.port).where(Service.device_id == dev.id))).scalars())
    return device_features(dev, obs, ports)


async def learn_from(session: AsyncSession, dev: Device) -> None:
    """Store (or remove) the learned signature for a device the user labelled."""
    existing = (await session.execute(select(LearnedRule).where(LearnedRule.device_id == dev.id))).scalar_one_or_none()
    values = {k: v for k, v in (("device_type", dev.user_type), ("vendor", dev.user_vendor),
                                 ("model", dev.user_model)) if v}
    if not values:
        if existing:
            await session.delete(existing)
        invalidate_learned()
        return
    feats = await features_for(session, dev)
    label = dev.name or dev.hostname or display_name(dev)
    if existing:
        existing.features, existing.values, existing.label = feats, values, label
    else:
        session.add(LearnedRule(device_id=dev.id, label=label, features=feats, values=values))
    invalidate_learned()


async def similar_devices(session: AsyncSession, dev: Device) -> list[dict[str, Any]]:
    target = await features_for(session, dev)
    if not target:
        return []
    probe = [{"device_id": dev.id, "label": "", "features": target, "values": {}}]
    out = []
    for other in (await session.execute(select(Device).where(Device.id != dev.id))).scalars():
        m = learned.match(await features_for(session, other), probe)
        if m:
            out.append({**device_dict(other), "shared": m[0]["features"]})
    return sorted(out, key=lambda d: -len(d["shared"]))


_HOST_PRIORITY = ["user", "dhcp", "mdns", "netbios", "llmnr", "smb", "pihole", "dns", "snmp", "lldp", "vendor",
                  "ssdp", "nmap"]


def _better_hostname(current_source: str | None, new_source: str) -> bool:
    try:
        return current_source is None or _HOST_PRIORITY.index(new_source) <= _HOST_PRIORITY.index(current_source)
    except ValueError:
        return current_source is None


async def record(sighting: Sighting) -> Device | None:
    mac = oui.normalize_mac(sighting.mac)
    if mac and (oui.is_multicast(mac) or mac in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF")):
        return None
    ip = sighting.ip
    if ip:
        try:
            a = ipaddress.ip_address(ip)
            if a.is_unspecified or a.is_multicast or a.is_loopback or a.is_link_local:
                ip = None
        except ValueError:
            ip = None
    if not mac and not ip:
        return None

    async with _lock:
        async with sessionmaker()() as session:
            networks = await _networks(session)
            net = network_for_ip(ip, networks)
            if ip and not net and sighting.source not in ("snmp",):
                # Ignore addresses outside watched networks (e.g. public IPs).
                if not mac:
                    return None
            dev = await _find_device(session, mac, ip)
            now = utcnow()
            created = False
            if dev is None:
                dev = Device(mac=mac, ip=ip, network_id=net.id if net else None, first_seen=now, last_seen=now,
                             online=sighting.alive, random_mac=bool(mac and oui.is_locally_administered(mac)),
                             evidence=[], tags=[])
                session.add(dev)
                await session.flush()
                created = True
            changed = created
            if not created and mac and dev.mac is None:
                dev.mac = mac
                dev.random_mac = oui.is_locally_administered(mac)
                changed = True
            if ip and dev.ip != ip and (sighting.alive or dev.ip is None):
                if dev.ip and not created:
                    add_event(session, "ip_change", f"{dev.name or dev.hostname or mac} moved {dev.ip} → {ip}",
                              dev, "info", {"old": dev.ip, "new": ip})
                # Release the IP from any stale record that held it.
                for other in (await session.execute(
                        select(Device).where(Device.ip == ip, Device.id != dev.id))).scalars():
                    if other.mac is None:
                        await _merge_into(session, other, dev)
                    else:
                        other.ip = None
                dev.ip = ip
                dev.network_id = net.id if net else dev.network_id
                changed = True
            await _touch_address(session, dev, "ip", ip)

            if sighting.hostname:
                hn = sighting.hostname.strip().rstrip(".")
                if hn and hn.lower() not in ("localhost", "unknown", "*"):
                    prev = await observations_for(session, dev)
                    cur_src = None
                    if dev.hostname:
                        cur_src = next((s for s in _HOST_PRIORITY
                                        if prev.get(s, {}).get("hostname") == dev.hostname), "nmap")
                    if dev.hostname != hn and _better_hostname(cur_src, sighting.source):
                        dev.hostname = hn
                        changed = True
                    await _touch_address(session, dev, "hostname", hn)
                    sighting.data.setdefault("hostname", hn)

            if await _set_obs(session, dev, sighting.source, sighting.data):
                changed = True

            went_online = False
            if sighting.alive:
                dev.last_seen = now
                if not dev.online:
                    dev.online = True
                    went_online = not created
                    session.add(PresenceSample(device_id=dev.id, online=True, ts=now))
                    if went_online:
                        add_event(session, "online", f"{dev.name or dev.hostname or dev.ip or mac} came online", dev)
                elif created:
                    session.add(PresenceSample(device_id=dev.id, online=True, ts=now))

            if changed:
                await reidentify(session, dev)
            if created:
                label = dev.hostname or dev.vendor or ip or mac
                add_event(session, "new_device", f"New device: {label} ({ip or 'no IP'})", dev,
                          "warning", {"mac": mac, "ip": ip, "vendor": dev.vendor})
            await session.commit()
            payload = device_dict(dev)
        if created:
            bus.publish("device_new", payload)
            for hook in new_device_hooks:
                try:
                    hook(payload)
                except Exception:  # pragma: no cover
                    log.exception("new device hook failed")
        elif changed or went_online:
            bus.publish("device_update", payload)
        return dev


async def _merge_into(session: AsyncSession, src: Device, dst: Device) -> None:
    """Fold a MAC-less record into a real device."""
    for row in (await session.execute(select(Observation).where(Observation.device_id == src.id))).scalars():
        exists = (await session.execute(select(Observation).where(
            Observation.device_id == dst.id, Observation.source == row.source, Observation.key == row.key))).scalar_one_or_none()
        if exists is None:
            row.device_id = dst.id
    for svc in (await session.execute(select(Service).where(Service.device_id == src.id))).scalars():
        exists = (await session.execute(select(Service).where(
            Service.device_id == dst.id, Service.port == svc.port, Service.protocol == svc.protocol))).scalar_one_or_none()
        if exists is None:
            svc.device_id = dst.id
    for attr in ("name", "notes", "user_type", "user_vendor", "user_model"):
        if getattr(dst, attr) is None and getattr(src, attr) is not None:
            setattr(dst, attr, getattr(src, attr))
    dst.first_seen = min(dst.first_seen, src.first_seen)
    dst.trusted = dst.trusted or src.trusted
    dst.notify = dst.notify or src.notify
    await session.flush()
    await session.delete(src)


async def mark_offline(offline_after_s: int) -> list[dict[str, Any]]:
    cutoff = utcnow() - timedelta(seconds=offline_after_s)
    went: list[dict[str, Any]] = []
    async with _lock:
        async with sessionmaker()() as session:
            rows = (await session.execute(select(Device).where(Device.online.is_(True), Device.last_seen < cutoff))).scalars()
            for dev in rows:
                dev.online = False
                session.add(PresenceSample(device_id=dev.id, online=False))
                add_event(session, "offline", f"{display_name(dev)} went offline", dev,
                          "warning" if dev.notify else "info")
                went.append(device_dict(dev))
            await session.commit()
    for d in went:
        bus.publish("device_update", d)
    return went
