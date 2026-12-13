"""Orchestrates every discovery source on a schedule and exposes manual triggers."""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import random
import socket
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, select

from . import inventory, netinfo, settings_store
from .alerts import engine as alerts
from .bus import bus
from .config import get_settings
from .crypto import decrypt
from .db.models import (
    Device, Event, Network, Observation, PresenceSample, Service, SnmpTarget, StatSample, utcnow,
)
from .db.session import sessionmaker
from .discovery import arp, http_probe, nmap_scan, os_hints, snmp, ssdp, unicast_mdns, vendor_probes
from .discovery.mdns import MdnsWatcher
from .discovery.netbios import query as nbstat
from .discovery.netbios import reverse_dns
from .fingerprint import oui
from .integrations import fingerbank
from .integrations.mqtt import bridge as mqtt_bridge
from .integrations.pihole import Pihole, PiholeError
from .inventory import Sighting
from .passive.sniffer import PassiveSniffer
from .security import cve, exposure

log = logging.getLogger(__name__)

PALETTE = ["#6366f1", "#22c55e", "#f59e0b", "#ec4899", "#06b6d4", "#a855f7", "#ef4444", "#84cc16", "#14b8a6", "#f97316"]


class Scanner:
    def __init__(self) -> None:
        self.tasks: list[asyncio.Task] = []
        self.jobs: dict[str, dict[str, Any]] = {}
        self.port_queue: asyncio.Queue[tuple[int, bool]] = asyncio.Queue()
        self._queued: set[int] = set()
        self.mdns: MdnsWatcher | None = None
        self.sniffer: PassiveSniffer | None = None
        self._last_event_id = 0
        self._sweep_lock = asyncio.Lock()
        self._snmp_lock = asyncio.Lock()
        self.self_device_id: int | None = None
        self._enriched: dict[int, float] = {}
        self._snmp_public_done: dict[int, float] = {}
        self._enrich_lock = asyncio.Lock()
        self._fingerbank_lock = asyncio.Lock()
        self.pihole_status: dict[str, Any] = {}
        self.fingerbank_status: dict[str, Any] = {}

    # ------------------------------------------------------------------ jobs
    def _job(self, name: str, status: str, progress: float | None = None, message: str = "") -> None:
        job = self.jobs.setdefault(name, {"name": name})
        if status == "running" and job.get("status") != "running":
            job["started"] = utcnow()
        job.update({"status": status, "progress": progress, "message": message, "updated": utcnow()})
        if status != "running":
            job["finished"] = utcnow()
        bus.publish("job", job)

    def _spawn(self, coro) -> asyncio.Task:
        t = asyncio.create_task(coro)
        self.tasks.append(t)
        return t

    # ---------------------------------------------------------------- startup
    async def start(self) -> None:
        await self.sync_networks()
        await alerts.ensure_default_rules()
        await inventory.reidentify_all()
        async with sessionmaker()() as s:
            self._last_event_id = (await s.execute(select(func.max(Event.id)))).scalar() or 0
        inventory.new_device_hooks.append(self._on_new_device)
        cfg = await settings_store.get_all()

        if cfg.get("scan.mdns_enabled"):
            try:
                self.mdns = MdnsWatcher(inventory.record)
                await self.mdns.start()
            except Exception as exc:
                log.warning("mDNS unavailable: %s", exc)
        if cfg.get("scan.passive_enabled"):
            ifaces = sorted({n.interface for n in await self._networks() if n.interface})
            self.sniffer = PassiveSniffer(ifaces, inventory.record)
            await self.sniffer.start()
        mqtt_bridge.start()

        self._spawn(self._loop("sweep", self.sweep_all, lambda c: c["scan.arp_interval"], initial_delay=2))
        self._spawn(self._loop("snmp", self.poll_snmp, lambda c: c["scan.snmp_interval"], initial_delay=8))
        self._spawn(self._loop("ssdp", self.ssdp_discover, lambda c: 900, initial_delay=15))
        self._spawn(self._loop("maintenance", self.maintenance, lambda c: 300, initial_delay=60))
        self._spawn(self._loop("enrich", self.enrich_all, lambda c: c["scan.enrich_interval"], initial_delay=45))
        self._spawn(self._loop("vendor", self.vendor_sweep, lambda c: 300, initial_delay=20))
        self._spawn(self._loop("pihole", self.pihole_poll, lambda c: 900, initial_delay=30))
        self._spawn(self._deep_scan_scheduler())
        self._spawn(self._event_pump())
        for i in range(2):
            self._spawn(self._port_worker(i))
        self._spawn(self._daily())

    async def stop(self) -> None:
        for t in self.tasks:
            t.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)
        self.tasks.clear()
        if self.mdns:
            await self.mdns.stop()
        if self.sniffer:
            await self.sniffer.stop()
        if self._on_new_device in inventory.new_device_hooks:
            inventory.new_device_hooks.remove(self._on_new_device)

    async def _loop(self, name: str, fn, interval, initial_delay: float = 0) -> None:
        await asyncio.sleep(initial_delay)
        while True:
            try:
                await fn()
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("%s failed", name)
                self._job(name, "error", message="failed, see logs")
            cfg = await settings_store.get_all()
            await asyncio.sleep(max(30, int(interval(cfg))) + random.uniform(0, 5))

    # --------------------------------------------------------------- networks
    async def _networks(self) -> list[Network]:
        async with sessionmaker()() as s:
            return list((await s.execute(select(Network).order_by(Network.id))).scalars())

    async def sync_networks(self) -> None:
        settings = get_settings()
        local = await asyncio.to_thread(netinfo.local_networks, settings.interface_list or None)
        async with sessionmaker()() as s:
            existing = {n.cidr: n for n in (await s.execute(select(Network))).scalars()}
            i = len(existing)
            for ln in local:
                n = existing.get(ln.cidr)
                if n is None:
                    name = f"VLAN {ln.vlan_id}" if ln.vlan_id else ("LAN" if not existing else ln.interface)
                    s.add(Network(name=name, cidr=ln.cidr, vlan_id=ln.vlan_id, interface=ln.interface,
                                  gateway=ln.gateway, color=PALETTE[i % len(PALETTE)], auto_detected=True))
                    i += 1
                    existing[ln.cidr] = None  # type: ignore[assignment]
                else:
                    n.interface = ln.interface
                    n.gateway = n.gateway or ln.gateway
                    if n.vlan_id is None:
                        n.vlan_id = ln.vlan_id
            for cidr in settings.subnet_list:
                try:
                    cidr = str(ipaddress.ip_network(cidr, strict=False))
                except ValueError:
                    continue
                if cidr not in existing:
                    net = ipaddress.ip_network(cidr)
                    s.add(Network(name=f"Subnet {cidr}", cidr=cidr, gateway=str(next(net.hosts())),
                                  color=PALETTE[i % len(PALETTE)]))
                    i += 1
                    existing[cidr] = None  # type: ignore[assignment]
            await s.commit()
        self._local = local

    # ----------------------------------------------------------------- sweeps
    async def sweep_all(self, network_id: int | None = None) -> None:
        if self._sweep_lock.locked():
            return
        async with self._sweep_lock:
            nets = [n for n in await self._networks() if n.enabled and (network_id is None or n.id == network_id)]
            self._job("sweep", "running", 0, "Starting network sweep")
            await self._record_self()
            for i, n in enumerate(nets):
                self._job("sweep", "running", i / max(len(nets), 1), f"Sweeping {n.name} ({n.cidr})")
                try:
                    found = await self.sweep_network(n)
                    self._job("sweep", "running", (i + 1) / max(len(nets), 1), f"{n.name}: {found} hosts responded")
                except Exception:
                    log.exception("Sweep of %s failed", n.cidr)
            self._job("sweep", "running", 0.95, "Resolving names")
            await self.enrich_names()
            cfg = await settings_store.get_all()
            await inventory.mark_offline(int(cfg["scan.offline_after"]))
            self._job("sweep", "done", 1, f"Swept {len(nets)} network(s)")

    async def _record_self(self) -> None:
        for ln in getattr(self, "_local", []):
            dev = await inventory.record(Sighting(source="self", mac=ln.mac, ip=ln.address, hostname=socket.gethostname(),
                                                  data={"is_self": True, "interface": ln.interface}))
            if dev and self.self_device_id is None:
                self.self_device_id = dev.id

    async def sweep_network(self, n: Network) -> int:
        count = 0
        if n.interface:
            results = await arp.sweep(n.interface, n.cidr)
            for ip, mac in results:
                await inventory.record(Sighting(source="arp", mac=mac, ip=ip))
            count = len(results)
        else:
            hosts = await nmap_scan.run([n.cidr], nmap_scan.PING_ARGS, timeout=900)
            for h in hosts:
                if h.up:
                    await inventory.record(Sighting(source="ping", mac=h.mac, ip=h.ip))
                    count += 1
        if n.gateway:
            async with sessionmaker()() as s:
                gw = (await s.execute(select(Device).where(Device.ip == n.gateway))).scalars().first()
            if gw:
                await inventory.record(Sighting(source="net", mac=gw.mac, ip=gw.ip, data={"is_gateway": True},
                                                alive=False))
        async with sessionmaker()() as s:
            net = await s.get(Network, n.id)
            if net:
                net.last_sweep = utcnow()
                await s.commit()
        return count

    async def enrich_names(self) -> None:
        cfg = await settings_store.get_all()
        async with sessionmaker()() as s:
            devs = list((await s.execute(select(Device).where(Device.online.is_(True), Device.ip.is_not(None)))).scalars())
        sem = asyncio.Semaphore(32)

        async def one(d: Device) -> None:
            async with sem:
                ptr = await reverse_dns(d.ip)
                if ptr and not ptr.startswith(d.ip.replace(".", "-")):
                    await inventory.record(Sighting(source="dns", ip=d.ip, mac=d.mac, hostname=ptr,
                                                    data={"ptr": ptr}, alive=False))
                if cfg.get("scan.netbios_enabled") and not d.hostname:
                    nb = await nbstat(d.ip)
                    if nb:
                        mac = nb.pop("mac", None)
                        await inventory.record(Sighting(source="netbios", ip=d.ip, mac=d.mac or mac,
                                                        hostname=nb.get("name"), data=nb, alive=False))

        await asyncio.gather(*(one(d) for d in devs))

    async def ssdp_discover(self) -> None:
        cfg = await settings_store.get_all()
        if not cfg.get("scan.ssdp_enabled"):
            return
        self._job("ssdp", "running", None, "Searching for UPnP devices")
        bind = [ln.address for ln in getattr(self, "_local", [])] or [None]
        found = await ssdp.discover(bind)
        for ip, data in found.items():
            await inventory.record(Sighting(source="ssdp", ip=ip, data={k: v for k, v in data.items() if k != "usn"}))
        self._job("ssdp", "done", 1, f"{len(found)} UPnP devices answered")

    # ------------------------------------------------------------------- SNMP
    async def poll_snmp(self, target_id: int | None = None) -> None:
        if self._snmp_lock.locked():
            return
        async with self._snmp_lock:
            async with sessionmaker()() as s:
                q = select(SnmpTarget).where(SnmpTarget.enabled.is_(True))
                if target_id:
                    q = q.where(SnmpTarget.id == target_id)
                targets = list((await s.execute(q)).scalars())
            if not targets:
                return
            self._job("snmp", "running", 0, "Polling switches")
            for i, t in enumerate(targets):
                self._job("snmp", "running", i / len(targets), f"Polling {t.name}")
                await self._poll_one(t)
            self._job("snmp", "done", 1, f"Polled {len(targets)} device(s)")
            bus.publish("topology", {"changed": True})

    @staticmethod
    def creds_for(t: SnmpTarget) -> snmp.SnmpCreds:
        return snmp.SnmpCreds(host=t.host, port=t.port, version=t.version, community=decrypt(t.community_enc),
                              user=t.v3_user, auth_proto=t.v3_auth_proto, auth_key=decrypt(t.v3_auth_key_enc),
                              priv_proto=t.v3_priv_proto, priv_key=decrypt(t.v3_priv_key_enc))

    async def _poll_one(self, t: SnmpTarget) -> None:
        try:
            snap = await asyncio.wait_for(snmp.poll(self.creds_for(t)), 180)
            status = f"OK: {len(snap.get('fdb', []))} MACs, {len(snap.get('lldp', [])) + len(snap.get('cdp', []))} neighbors"
        except Exception as exc:
            log.warning("SNMP poll of %s failed: %s", t.host, exc)
            async with sessionmaker()() as s:
                row = await s.get(SnmpTarget, t.id)
                if row:
                    row.last_poll, row.last_status = utcnow(), f"Error: {exc or exc.__class__.__name__}"
                    await s.commit()
            return
        # the switch itself
        host_ip = t.host
        mac = next((a["mac"] for a in snap.get("arp", []) if a["ip"] == host_ip), None)
        dev = await inventory.record(Sighting(
            source="snmp", ip=host_ip, mac=mac, hostname=snap["sys"].get("name"),
            data={"sys_descr": snap["sys"].get("descr"), "sys_name": snap["sys"].get("name"),
                  "object_id": snap["sys"].get("object_id"), "bridge": bool(snap.get("fdb")), "role": t.role},
        ))
        # ARP tables bind MAC <-> IP for routed subnets
        for a in snap.get("arp", []):
            await inventory.record(Sighting(source="snmp_arp", ip=a["ip"], mac=a["mac"], alive=False))
        # LLDP neighbor details as observations
        for nb in snap.get("lldp", []):
            if nb.get("remote_chassis") or nb.get("mgmt_ip"):
                chassis = nb.get("remote_chassis") if oui.normalize_mac(nb.get("remote_chassis")) else None
                if chassis or nb.get("mgmt_ip"):
                    await inventory.record(Sighting(
                        source="lldp", mac=chassis, ip=nb.get("mgmt_ip"), hostname=nb.get("remote_sys_name"),
                        data={"sys_name": nb.get("remote_sys_name"), "sys_descr": nb.get("remote_sys_desc"),
                              "capabilities": nb.get("caps")}, alive=False))
        async with sessionmaker()() as s:
            row = await s.get(SnmpTarget, t.id)
            if row:
                row.snapshot = snap
                row.last_poll = utcnow()
                row.last_status = status
                row.sys_descr = snap["sys"].get("descr")
                row.sys_name = snap["sys"].get("name")
                row.device_id = dev.id if dev else row.device_id
                await s.commit()

    # ------------------------------------------------------------- port scans
    def _on_new_device(self, payload: dict[str, Any]) -> None:
        asyncio.get_running_loop().create_task(self._maybe_quick_scan(payload["id"]))

    async def _maybe_quick_scan(self, device_id: int) -> None:
        if await settings_store.get("scan.quick_ports_on_new"):
            self.queue_port_scan(device_id, deep=False)
        await asyncio.sleep(5)
        try:
            await self.enrich_device(device_id, force=True)
        except Exception:
            log.exception("Enrichment of new device %s failed", device_id)

    def queue_port_scan(self, device_id: int, deep: bool) -> bool:
        if device_id in self._queued:
            return False
        self._queued.add(device_id)
        self.port_queue.put_nowait((device_id, deep))
        return True

    async def _port_worker(self, n: int) -> None:
        while True:
            device_id, deep = await self.port_queue.get()
            try:
                await self.port_scan(device_id, deep)
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("Port scan of device %s failed", device_id)
            finally:
                self._queued.discard(device_id)

    async def port_scan(self, device_id: int, deep: bool) -> None:
        async with sessionmaker()() as s:
            dev = await s.get(Device, device_id)
            if not dev or not dev.ip:
                return
            ip, had_scan = dev.ip, dev.last_port_scan is not None
        cfg = await settings_store.get_all()
        args = list(nmap_scan.DEEP_ARGS if deep else nmap_scan.QUICK_ARGS)
        if deep and not cfg.get("scan.os_detection"):
            args.remove("-O")
            args.remove("--osscan-guess")
        job = f"portscan:{device_id}"
        self._job(job, "running", None, f"{'Deep' if deep else 'Quick'} scan of {ip}")
        results = await nmap_scan.run([ip], args, timeout=900 if deep else 300)
        res = next((r for r in results if r.ip == ip), None)
        if res is None:
            self._job(job, "done", 1, f"{ip}: no response")
            return
        await self.apply_port_results(device_id, res, deep, had_scan)
        self._job(job, "done", 1, f"{ip}: {len(res.ports)} open ports")
        try:
            await self.enrich_device(device_id, force=True)
        except Exception:
            log.exception("Post-scan enrichment of %s failed", device_id)
        if deep and cfg.get("security.cve_enabled"):
            await self.cve_check(device_id)

    async def apply_port_results(self, device_id: int, res: nmap_scan.HostResult, deep: bool, had_scan: bool) -> None:
        async with inventory._lock:
            async with sessionmaker()() as s:
                dev = await s.get(Device, device_id)
                if not dev:
                    return
                existing = {(sv.port, sv.protocol): sv for sv in
                            (await s.execute(select(Service).where(Service.device_id == device_id))).scalars()}
                seen = set()
                for p in res.ports:
                    key = (p["port"], p["protocol"])
                    seen.add(key)
                    risk, reason = exposure.assess_service(p)
                    sv = existing.get(key)
                    if sv is None:
                        sv = Service(device_id=device_id, port=p["port"], protocol=p["protocol"], cves=[])
                        s.add(sv)
                        if had_scan:
                            inventory.add_event(s, "new_port", f"{dev.name or dev.hostname or dev.ip}: port "
                                                f"{p['port']}/{p['protocol']} ({p.get('name') or '?'}) opened", dev,
                                                "warning" if risk in ("high", "critical") else "info",
                                                {"port": p["port"], "service": p.get("name")})
                    sv.name, sv.product, sv.version = p.get("name"), p.get("product"), p.get("version")
                    sv.cpe = p.get("cpe") or []
                    sv.risk, sv.risk_reason = risk, reason
                    sv.last_seen = utcnow()
                # Deep scans cover more ports, so only they may close ports a quick scan never checked.
                for key, sv in existing.items():
                    if key not in seen and (deep or sv.port in _TOP100):
                        await s.delete(sv)
                nmap_obs = {"mac_vendor": res.mac_vendor, "uptime_s": res.uptime_s}
                if res.osmatch:
                    nmap_obs["osmatch"] = res.osmatch[:5]
                for sv in res.ports:
                    if sv.get("devicetype"):
                        nmap_obs["service_devicetype"] = sv["devicetype"]
                await inventory._set_obs(s, dev, "nmap", nmap_obs)
                if res.mac and not dev.mac:
                    dev.mac = oui.normalize_mac(res.mac)
                dev.last_port_scan = utcnow()
                if deep:
                    dev.last_deep_scan = utcnow()
                await s.flush()
                await inventory.reidentify(s, dev)
                svcs = [{"risk": sv.risk, "cves": sv.cves} for sv in
                        (await s.execute(select(Service).where(Service.device_id == device_id))).scalars()]
                dev.risk_score = exposure.risk_score(svcs)
                await s.commit()
                payload = inventory.device_dict(dev)
        bus.publish("device_update", payload)

    async def cve_check(self, device_id: int) -> None:
        api_key = await settings_store.get("nvd.api_key")
        async with sessionmaker()() as s:
            svcs = list((await s.execute(select(Service).where(Service.device_id == device_id))).scalars())
        for sv in svcs:
            found: list[dict[str, Any]] = []
            for c in sv.cpe or []:
                if c.startswith("cpe:/a:") or c.startswith("cpe:/o:") or c.startswith("cpe:/h:"):
                    found.extend(await cve.lookup(c, api_key or None))
            uniq = {c["id"]: c for c in found if c.get("id")}
            async with inventory._lock:
                async with sessionmaker()() as s:
                    row = await s.get(Service, sv.id)
                    dev = await s.get(Device, device_id)
                    if not row or not dev:
                        continue
                    old = {c["id"] for c in row.cves or []}
                    new = [c for cid, c in uniq.items() if cid not in old]
                    row.cves = sorted(uniq.values(), key=lambda c: c.get("cvss") or 0, reverse=True)[:25]
                    if new:
                        worst = max(new, key=lambda c: c.get("cvss") or 0)
                        sev = "critical" if (worst.get("cvss") or 0) >= 9 else "warning"
                        inventory.add_event(s, "new_cve", f"{dev.name or dev.hostname or dev.ip}: {len(new)} known "
                                            f"vulnerabilit{'y' if len(new) == 1 else 'ies'} in {row.product or row.name} "
                                            f"{row.version or ''} (worst {worst['id']}, CVSS {worst.get('cvss')})",
                                            dev, sev, {"cves": [c["id"] for c in new][:20], "port": row.port})
                    await s.flush()
                    svcs_all = [{"risk": x.risk, "cves": x.cves} for x in
                                (await s.execute(select(Service).where(Service.device_id == device_id))).scalars()]
                    dev.risk_score = exposure.risk_score(svcs_all)
                    await s.commit()

    async def _deep_scan_scheduler(self) -> None:
        last_run_date = None
        while True:
            await asyncio.sleep(120)
            cfg = await settings_store.get_all()
            if not cfg.get("scan.deep_scan_enabled"):
                continue
            now = datetime.now()
            if now.hour == int(cfg.get("scan.deep_scan_hour", 3)) and last_run_date != now.date():
                last_run_date = now.date()
                await self.queue_deep_all()

    async def queue_deep_all(self) -> int:
        cutoff = utcnow() - timedelta(hours=20)
        async with sessionmaker()() as s:
            excluded = {n.id for n in (await s.execute(select(Network))).scalars() if not n.deep_scan or not n.enabled}
            ids = [d.id for d in (await s.execute(select(Device).where(
                Device.online.is_(True), Device.ip.is_not(None),
                (Device.last_deep_scan.is_(None)) | (Device.last_deep_scan < cutoff)))).scalars()
                if d.network_id not in excluded]
        n = sum(self.queue_port_scan(i, deep=True) for i in ids)
        self._job("deep", "done", 1, f"Queued {n} device(s) for deep scans")
        return n

    # ------------------------------------------------------------ enrichment
    async def enrich_all(self, only_unknown: bool = False) -> int:
        async with sessionmaker()() as s:
            q = select(Device).where(Device.online.is_(True), Device.ip.is_not(None))
            devs = list((await s.execute(q)).scalars())
        if only_unknown:
            devs = [d for d in devs if not d.user_type and ((d.device_type or "unknown") == "unknown" or d.confidence < 0.5)]
        if not devs:
            return 0
        self._job("enrich", "running", 0, f"Fingerprinting {len(devs)} devices")
        sem = asyncio.Semaphore(16)
        done = 0

        async def one(d: Device) -> None:
            nonlocal done
            async with sem:
                try:
                    await self.enrich_device(d.id, force=only_unknown)
                except Exception:
                    log.exception("Enrichment of %s failed", d.ip)
                done += 1
                if done % 10 == 0:
                    self._job("enrich", "running", done / len(devs), f"Fingerprinted {done}/{len(devs)} devices")

        await asyncio.gather(*(one(d) for d in devs))
        await self.fingerbank_pass()
        self._job("enrich", "done", 1, f"Fingerprinted {len(devs)} devices")
        return len(devs)

    async def enrich_device(self, device_id: int, force: bool = False) -> None:
        loop = asyncio.get_running_loop()
        if not force and loop.time() - self._enriched.get(device_id, -1e9) < 6 * 3600:
            return
        self._enriched[device_id] = loop.time()
        cfg = await settings_store.get_all()
        async with sessionmaker()() as s:
            dev = await s.get(Device, device_id)
            if not dev or not dev.ip:
                return
            ip, mac = dev.ip, dev.mac
            ports = set((await s.execute(select(Service.port).where(Service.device_id == device_id))).scalars())
            scanned = dev.last_port_scan is not None
            is_snmp_target = (await s.execute(select(SnmpTarget.id).where(SnmpTarget.host == ip))).first() is not None

        async def rec(source: str, data: dict[str, Any], hostname: str | None = None) -> None:
            data = {k: v for k, v in data.items() if v not in (None, "", [], {})}
            if data or hostname:
                await inventory.record(Sighting(source=source, ip=ip, mac=mac, hostname=hostname, data=data,
                                                alive=False))

        tasks = []
        if cfg.get("scan.unicast_mdns"):
            async def mdns_job():
                res = await unicast_mdns.query_mdns(ip)
                if res:
                    await rec("mdns", {k: res[k] for k in ("services", "txt", "instances") if k in res},
                              res.get("hostname"))
                name = await unicast_mdns.query_llmnr(ip)
                if name:
                    await rec("llmnr", {"name": name}, name)
            tasks.append(mdns_job())
        if cfg.get("scan.os_hints"):
            async def ttl_job():
                ttl = await os_hints.ping_ttl(ip)
                if ttl:
                    await rec("ttl", {"ttl": ttl, "initial": os_hints.initial_ttl(ttl)})
                if 445 in ports or (not scanned and 139 in ports):
                    info = await os_hints.smb_info(ip)
                    if info:
                        await rec("smb", info, info.get("netbios_name") or info.get("dns_name"))
            tasks.append(ttl_job())
        if cfg.get("scan.http_probe"):
            http_ports = [p for p in http_probe.HTTP_PORTS if p in ports] if scanned else [80, 443]
            if http_ports:
                async def http_job():
                    data = await http_probe.probe(ip, http_ports)
                    if data:
                        await rec("http", data)
                tasks.append(http_job())
        if cfg.get("scan.vendor_probes"):
            async def vendor_http_job():
                for info in await vendor_probes.probe_http_endpoints(ip, ports):
                    proto = info.pop("protocol")
                    await rec("vendor", {proto: info}, None)
            tasks.append(vendor_http_job())
        now = loop.time()
        if cfg.get("scan.snmp_public") and not is_snmp_target and now - self._snmp_public_done.get(device_id, -1e9) > 86400:
            self._snmp_public_done[device_id] = now

            async def snmp_job():
                res = await snmp.test(snmp.SnmpCreds(host=ip, community="public", version="2c"), timeout=1.5)
                if res.get("ok"):
                    await rec("snmp", {"sys_descr": res.get("sys_descr"), "sys_name": res.get("sys_name"),
                                       "object_id": res.get("object_id"), "public_community": True},
                              res.get("sys_name"))
            tasks.append(snmp_job())
        await asyncio.gather(*tasks, return_exceptions=True)

    async def vendor_sweep(self) -> None:
        if not await settings_store.get("scan.vendor_probes"):
            return
        targets = []
        for ln in getattr(self, "_local", []):
            try:
                bcast = str(ipaddress.ip_network(ln.cidr, strict=False).broadcast_address)
            except ValueError:
                continue
            targets.append((ln.address, bcast))
        found = await vendor_probes.broadcast_sweep(targets)
        for ip, infos in found.items():
            for info in infos:
                proto = info.pop("protocol", "vendor")
                mac = info.pop("mac", None)
                await inventory.record(Sighting(source="vendor", ip=ip, mac=mac, hostname=info.get("name"),
                                                data={proto: info}))
        if found:
            self._job("vendor", "done", 1, f"{len(found)} devices answered vendor discovery")

    async def pihole_poll(self, since_s: int | None = None) -> dict[str, Any]:
        cfg = await settings_store.get_all()
        if not cfg.get("pihole.enabled") or not cfg.get("pihole.url"):
            return {}
        first = not self.pihole_status.get("last_ok")
        client = Pihole(cfg["pihole.url"], cfg.get("pihole.password"))
        try:
            res = await client.fetch(since_s=since_s or (86400 if first else 1800))
        except (PiholeError, Exception) as exc:  # noqa: BLE001
            self.pihole_status = {**self.pihole_status, "error": str(exc), "last_attempt": utcnow()}
            log.warning("Pi-hole poll failed: %s", exc)
            return self.pihole_status
        matched = 0
        async with sessionmaker()() as s:
            known = {d.ip: d for d in (await s.execute(select(Device).where(Device.ip.is_not(None)))).scalars()}
        for ip, domains in res["clients"].items():
            if ip not in known:
                continue
            matched += 1
            await inventory.record(Sighting(source="pihole", ip=ip, mac=known[ip].mac,
                                            hostname=res["names"].get(ip), data={"domains": domains}, alive=False))
        for ip, name in res["names"].items():
            if ip in known and ip not in res["clients"]:
                await inventory.record(Sighting(source="pihole", ip=ip, mac=known[ip].mac, hostname=name, alive=False))
        self.pihole_status = {"last_ok": utcnow(), "error": None, "version": res["version"],
                              "clients": len(res["clients"]), "matched": matched, "queries": res["queries"]}
        return self.pihole_status

    async def fingerbank_pass(self, limit: int = 100) -> int:
        """Look up still-unknown devices on Fingerbank. Safe to call often: results are cached 30 days."""
        if self._fingerbank_lock.locked():
            return 0
        async with self._fingerbank_lock:
            return await self._fingerbank_pass(limit)

    async def _fingerbank_pass(self, limit: int) -> int:
        cfg = await settings_store.get_all()
        key = cfg.get("fingerbank.api_key")
        interval = int(cfg.get("scan.enrich_interval") or 1800)
        if not key:
            self.fingerbank_status = {"state": "no_key"}
            return 0
        if not cfg.get("fingerbank.enabled"):
            self.fingerbank_status = {"state": "disabled"}
            return 0
        cutoff = utcnow() - timedelta(days=30)
        eligible = skipped_no_mac = skipped_private = cached = 0
        todo = []
        scope = cfg.get("fingerbank.scope") or "all"
        async with sessionmaker()() as s:
            devs = [d for d in (await s.execute(select(Device))).scalars()
                    if not d.user_type and fingerbank_eligible(d, scope)]
            # Most in need first, so the per-pass limit is spent where it helps most.
            devs.sort(key=lambda d: ((d.device_type or "unknown") not in ("unknown", "iot"), d.confidence))
            for d in devs:
                eligible += 1
                if not d.mac:
                    skipped_no_mac += 1
                    continue
                prev = {o.key: o.value for o in (await s.execute(select(Observation).where(
                    Observation.device_id == d.id, Observation.source == "fingerbank",
                    Observation.updated_at > cutoff))).scalars()}
                if prev.get("queried"):  # entries without "queried" were never really sent (pre-fix)
                    cached += 1
                    continue
                dhcp = {o.key: o.value for o in (await s.execute(select(Observation).where(
                    Observation.device_id == d.id, Observation.source == "dhcp"))).scalars()}
                query = fingerbank.build_query(d.mac, dhcp, d.hostname, random_mac=d.random_mac)
                if not query:
                    skipped_private += 1
                    continue
                todo.append((d.ip, d.mac, query))
        status = {"state": "running", "scope": scope, "eligible": eligible, "skipped_no_mac": skipped_no_mac,
                  "skipped_private": skipped_private, "cached": cached,
                  "queued": len(todo), "lookups": 0, "matched": 0, "no_match": 0, "error": None,
                  "last_run": utcnow()}
        self.fingerbank_status = status
        bus.publish("fingerbank", status)
        for ip, mac, query in todo[:limit]:
            try:
                res = await fingerbank.interrogate(key, query)
            except PermissionError as exc:
                status.update(state="error", error=str(exc))
                break
            except Exception as exc:  # noqa: BLE001
                status["error"] = f"{exc.__class__.__name__}: {exc}"
                continue
            status["lookups"] += 1
            status["matched" if res else "no_match"] += 1
            data = {**(res or {}), "queried": True, "checked_at": utcnow().isoformat()}
            await inventory.record(Sighting(source="fingerbank", ip=ip, mac=mac, data=data, alive=False))
            await asyncio.sleep(1.0)
        if status["state"] == "running":
            status["state"] = "ok"
        status["last_ok"] = utcnow() if status["state"] == "ok" else None
        status["next_run"] = utcnow() + timedelta(seconds=interval)
        status["remaining"] = max(0, len(todo) - limit)
        self.fingerbank_status = status
        bus.publish("fingerbank", status)
        return status["lookups"]

    async def refingerprint_unknowns(self) -> dict[str, int]:
        async with sessionmaker()() as s:
            ids = [d.id for d in (await s.execute(select(Device).where(Device.online.is_(True), Device.ip.is_not(None))))
                   .scalars() if not d.user_type and ((d.device_type or "unknown") == "unknown" or d.confidence < 0.5)]
        queued = sum(self.queue_port_scan(i, deep=True) for i in ids)
        asyncio.create_task(self.fingerbank_pass())  # right away; enrich_all runs it again afterwards
        asyncio.create_task(self.enrich_all(only_unknown=True))
        asyncio.create_task(self.vendor_sweep())
        return {"devices": len(ids), "deep_scans": queued}

    # ----------------------------------------------------------- maintenance
    async def maintenance(self) -> None:
        cfg = await settings_store.get_all()
        await inventory.mark_offline(int(cfg["scan.offline_after"]))
        async with sessionmaker()() as s:
            total = (await s.execute(select(func.count(Device.id)))).scalar_one()
            online = (await s.execute(select(func.count(Device.id)).where(Device.online.is_(True)))).scalar_one()
            s.add(StatSample(total=total, online=online))
            await s.commit()
        bus.publish("stats", {"total": total, "online": online})

    async def _daily(self) -> None:
        await asyncio.sleep(300)
        while True:
            try:
                cfg = await settings_store.get_all()
                async with sessionmaker()() as s:
                    await s.execute(delete(Event).where(Event.ts < utcnow() - timedelta(days=int(cfg["retention.events_days"]))))
                    await s.execute(delete(PresenceSample).where(
                        PresenceSample.ts < utcnow() - timedelta(days=int(cfg["retention.presence_days"]))))
                    await s.execute(delete(StatSample).where(StatSample.ts < utcnow() - timedelta(days=90)))
                    await s.commit()
                await oui.refresh()
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("daily maintenance failed")
            await asyncio.sleep(86400)

    async def _event_pump(self) -> None:
        while True:
            await asyncio.sleep(3)
            try:
                async with sessionmaker()() as s:
                    rows = list((await s.execute(select(Event).where(Event.id > self._last_event_id)
                                                 .order_by(Event.id).limit(200))).scalars())
                if not rows:
                    continue
                self._last_event_id = rows[-1].id
                for ev in rows:
                    bus.publish("event", {"id": ev.id, "ts": ev.ts, "kind": ev.kind, "severity": ev.severity,
                                          "message": ev.message, "device_id": ev.device_id, "data": ev.data})
                await alerts.process([ev.id for ev in rows])
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("event pump failed")

    def status(self) -> dict[str, Any]:
        return {
            "jobs": list(self.jobs.values()),
            "port_queue": self.port_queue.qsize(),
            "passive": {"running": bool(self.sniffer and self.sniffer.running),
                        "packets": self.sniffer.packets if self.sniffer else 0,
                        "interfaces": self.sniffer.interfaces if self.sniffer else []},
            "mdns": {"running": self.mdns is not None,
                     "service_types": len(self.mdns.browsers) if self.mdns else 0},
            "mqtt": {"connected": mqtt_bridge.connected, "error": mqtt_bridge.last_error},
            "nmap": nmap_scan.available(),
            "pihole": self.pihole_status,
            "fingerbank": self.fingerbank_status,
            "oui": {"prefixes": len(oui.get_db()), "source": oui.get_db().loaded_from},
        }


# nmap's top-100 TCP ports (quick scans only close ports from this set)
_TOP100 = {7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143, 144, 179,
           199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995,
           1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000,
           3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900,
           6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000, 32768, 49152,
           49153, 49154, 49155, 49156, 49157}

def fingerbank_eligible(d: Device, scope: str) -> bool:
    dtype = d.device_type or "unknown"
    if scope == "unknown":
        return dtype == "unknown" or d.confidence < 0.5
    if scope == "uncertain":
        return dtype in ("unknown", "iot") or d.confidence < 0.75
    return True  # "all": every device you haven't labelled yourself


scanner = Scanner()
