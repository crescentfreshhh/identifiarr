"""Passive traffic listener.

Runs scapy's AsyncSniffer (its own thread) with a narrow BPF filter, so only
broadcast/multicast discovery chatter is captured: DHCP, ARP, mDNS, SSDP, LLDP,
CDP and NetBIOS. Parsed results are handed to the asyncio loop as Sightings.
"""
from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from typing import Any

from ..inventory import Sighting

log = logging.getLogger(__name__)

BPF = (
    "arp or (udp and (port 67 or port 68 or port 5353 or port 1900 or port 137)) "
    "or ether proto 0x88cc or ether dst 01:00:0c:cc:cc:cc"
)


def _opt(options: list, name: str) -> Any:
    for o in options:
        if isinstance(o, tuple) and o[0] == name:
            return o[1] if len(o) == 2 else o[1:]
    return None


def _txt(v: Any) -> str | None:
    if v is None:
        return None
    if isinstance(v, bytes):
        return v.decode("utf-8", "replace").strip("\x00 ")
    return str(v)


def parse_packet(pkt) -> list[Sighting]:  # noqa: C901 - protocol dispatch
    from scapy.layers.dhcp import BOOTP, DHCP
    from scapy.layers.dns import DNS
    from scapy.layers.inet import IP, UDP
    from scapy.layers.l2 import ARP, Ether

    out: list[Sighting] = []
    src_mac = pkt[Ether].src.upper() if pkt.haslayer(Ether) else None

    if pkt.haslayer(ARP):
        a = pkt[ARP]
        if a.op in (1, 2) and a.psrc and a.psrc != "0.0.0.0":
            out.append(Sighting(source="arp", mac=a.hwsrc, ip=a.psrc))
        return out

    if pkt.haslayer(DHCP) and pkt.haslayer(BOOTP):
        opts = pkt[DHCP].options
        msg = _opt(opts, "message-type")
        boot = pkt[BOOTP]
        chaddr = ":".join(f"{b:02X}" for b in bytes(boot.chaddr)[:6])
        if msg in (1, 3, 8):  # discover, request, inform -> client fingerprint
            prl = _opt(opts, "param_req_list")
            data: dict[str, Any] = {}
            if prl:
                data["prl"] = ",".join(str(x) for x in (prl if isinstance(prl, (list, tuple)) else [prl]))
            vc = _txt(_opt(opts, "vendor_class_id"))
            if vc:
                data["vendor_class"] = vc
            ip = _txt(_opt(opts, "requested_addr")) or (boot.ciaddr if boot.ciaddr != "0.0.0.0" else None)
            hostname = _txt(_opt(opts, "hostname"))
            fqdn = _opt(opts, "client_FQDN")
            if not hostname and fqdn:
                raw = fqdn[-1] if isinstance(fqdn, tuple) else fqdn
                hostname = _txt(raw)
            if hostname:
                data["hostname"] = hostname
            out.append(Sighting(source="dhcp", mac=chaddr, ip=ip, hostname=hostname, data=data))
        elif msg in (2, 5):  # offer/ack from a server: learn the DHCP server + lease
            server = _txt(_opt(opts, "server_id"))
            router = _opt(opts, "router")
            if boot.yiaddr and boot.yiaddr != "0.0.0.0":
                out.append(Sighting(source="dhcp", mac=chaddr, ip=boot.yiaddr, alive=False))
            if server and pkt.haslayer(IP) and pkt[IP].src == server:
                out.append(Sighting(source="dhcp", mac=src_mac, ip=server, data={"is_dhcp_server": True}))
            if router:
                rt = router[0] if isinstance(router, (list, tuple)) else router
                out.append(Sighting(source="dhcp", ip=_txt(rt), data={"is_router": True}, alive=False))
        return out

    if pkt.haslayer(UDP) and pkt.haslayer(IP):
        udp, ip = pkt[UDP], pkt[IP]
        if udp.sport == 5353 and pkt.haslayer(DNS):
            dns = pkt[DNS]
            if dns.qr == 1:
                hostname, services, txt = None, set(), {}
                for rr in _records(dns):
                    rname = _txt(getattr(rr, "rrname", b"")) or ""
                    if rr.type == 1 and rname.endswith(".local."):  # A
                        if _txt(rr.rdata) == ip.src:
                            hostname = rname[:-7]
                    elif rr.type == 12:  # PTR: service instance
                        parts = rname.rstrip(".").split(".")
                        if len(parts) >= 3 and parts[-3].startswith("_") and parts[0] != "_services":
                            services.add(".".join(parts[-3:-1]))
                    elif rr.type == 16:  # TXT
                        for item in getattr(rr, "rdata", []) or []:
                            s = _txt(item) or ""
                            if "=" in s:
                                k, v = s.split("=", 1)
                                if k.lower() in ("md", "model", "am", "ty", "fn", "manufacturer", "mf", "ci"):
                                    txt[k.lower()] = v[:120]
                if hostname or services or txt:
                    out.append(Sighting(source="mdns", mac=src_mac, ip=ip.src, hostname=hostname,
                                        data={"services": sorted(services), "txt": txt}))
        elif udp.sport == 1900 or udp.dport == 1900:
            payload = bytes(udp.payload)
            if payload.startswith(b"NOTIFY") or payload.startswith(b"HTTP/1.1 200"):
                headers = {}
                for line in payload.decode(errors="replace").split("\r\n")[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        headers[k.strip().lower()] = v.strip()
                data = {k: headers[k] for k in ("server", "location") if headers.get(k)}
                out.append(Sighting(source="ssdp", mac=src_mac, ip=ip.src, data=data))
        elif udp.sport == 137 and udp.dport == 137:
            out.append(Sighting(source="netbios", mac=src_mac, ip=ip.src))
        return out

    # LLDP
    try:
        from scapy.contrib.lldp import (
            LLDPDU,
            LLDPDUChassisID,
            LLDPDUPortDescription,
            LLDPDUPortID,
            LLDPDUSystemCapabilities,
            LLDPDUSystemDescription,
            LLDPDUSystemName,
        )

        if pkt.haslayer(LLDPDU):
            data: dict[str, Any] = {}
            if pkt.haslayer(LLDPDUSystemName):
                data["sys_name"] = _txt(pkt[LLDPDUSystemName].system_name)
            if pkt.haslayer(LLDPDUSystemDescription):
                data["sys_descr"] = _txt(pkt[LLDPDUSystemDescription].description)
            if pkt.haslayer(LLDPDUPortID):
                data["port_id"] = _txt(pkt[LLDPDUPortID].id)
            if pkt.haslayer(LLDPDUPortDescription):
                data["port_descr"] = _txt(pkt[LLDPDUPortDescription].description)
            if pkt.haslayer(LLDPDUChassisID):
                cid = pkt[LLDPDUChassisID].id
                data["chassis_id"] = cid.upper() if isinstance(cid, str) else _txt(cid)
            if pkt.haslayer(LLDPDUSystemCapabilities):
                c = pkt[LLDPDUSystemCapabilities]
                caps = []
                for attr, label in (("bridge_enabled", "bridge"), ("router_enabled", "router"),
                                    ("wlan_access_point_enabled", "wlan-ap"), ("telephone_enabled", "telephone"),
                                    ("station_only_enabled", "station")):
                    if getattr(c, attr, 0):
                        caps.append(label)
                data["capabilities"] = caps
            data["direct_neighbor"] = True  # the switch port this host is plugged into
            out.append(Sighting(source="lldp", mac=src_mac, hostname=data.get("sys_name"), data=data))
            return out
    except ImportError:  # pragma: no cover
        pass
    try:
        from scapy.contrib.cdp import CDPMsgDeviceID, CDPMsgPlatform, CDPMsgPortID, CDPv2_HDR

        if pkt.haslayer(CDPv2_HDR):
            data = {"direct_neighbor": True}
            if pkt.haslayer(CDPMsgDeviceID):
                data["sys_name"] = _txt(pkt[CDPMsgDeviceID].val)
            if pkt.haslayer(CDPMsgPlatform):
                data["sys_descr"] = _txt(pkt[CDPMsgPlatform].val)
            if pkt.haslayer(CDPMsgPortID):
                data["port_id"] = _txt(pkt[CDPMsgPortID].iface)
            out.append(Sighting(source="lldp", mac=src_mac, hostname=data.get("sys_name"), data=data))
    except ImportError:  # pragma: no cover
        pass
    return out


def _records(dns) -> list:
    recs = []
    for section in ("an", "ar"):
        rr = getattr(dns, section, None)
        if rr is None:
            continue
        if isinstance(rr, list):
            recs.extend(rr)
            continue
        i = 0
        while True:
            try:
                r = rr[i]
            except (IndexError, TypeError):
                break
            recs.append(r)
            i += 1
            if i > 64:
                break
    return recs


class PassiveSniffer:
    def __init__(self, interfaces: list[str], on_sighting: Callable[[Sighting], Awaitable[object]]) -> None:
        self.interfaces = interfaces
        self.on_sighting = on_sighting
        self.sniffer = None
        self.loop: asyncio.AbstractEventLoop | None = None
        self.queue: asyncio.Queue[Sighting] = asyncio.Queue(maxsize=5000)
        self._consumer: asyncio.Task | None = None
        self.packets = 0
        self.lldp_neighbor: dict[str, Any] | None = None

    def _handle(self, pkt) -> None:
        self.packets += 1
        try:
            sightings = parse_packet(pkt)
        except Exception as exc:  # malformed packets are normal
            log.debug("parse error: %s", exc)
            return
        if self.loop:
            for s in sightings:
                self.loop.call_soon_threadsafe(self._enqueue, s)

    def _enqueue(self, s: Sighting) -> None:
        try:
            self.queue.put_nowait(s)
        except asyncio.QueueFull:
            pass

    async def _consume(self) -> None:
        while True:
            s = await self.queue.get()
            try:
                if s.source == "lldp" and s.data.get("direct_neighbor"):
                    self.lldp_neighbor = s.data
                await self.on_sighting(s)
            except Exception:
                log.exception("Failed to record passive sighting")

    async def start(self) -> None:
        from scapy.all import AsyncSniffer, conf  # type: ignore

        conf.verb = 0
        self.loop = asyncio.get_running_loop()
        try:
            self.sniffer = AsyncSniffer(iface=self.interfaces or None, filter=BPF, prn=self._handle, store=False)
            self.sniffer.start()
        except Exception as exc:
            log.warning("Passive sniffing unavailable (needs NET_RAW/NET_ADMIN + host networking): %s", exc)
            self.sniffer = None
            return
        self._consumer = asyncio.create_task(self._consume())
        log.info("Passive sniffer listening on %s", ", ".join(self.interfaces) or "all interfaces")

    async def stop(self) -> None:
        if self.sniffer is not None:
            try:
                self.sniffer.stop()
            except Exception:
                pass
        if self._consumer:
            self._consumer.cancel()

    @property
    def running(self) -> bool:
        return self.sniffer is not None and getattr(self.sniffer, "running", False)
