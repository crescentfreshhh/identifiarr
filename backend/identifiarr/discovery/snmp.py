"""SNMP poller: system info, interfaces, ARP, bridge FDB (MAC→port), LLDP and CDP neighbors."""
from __future__ import annotations

import ipaddress
import logging
from dataclasses import dataclass
from typing import Any

from pysnmp.hlapi.v3arch.asyncio import (
    CommunityData,
    ContextData,
    ObjectIdentity,
    ObjectType,
    SnmpEngine,
    UdpTransportTarget,
    UsmUserData,
    bulk_walk_cmd,
    get_cmd,
    walk_cmd,
)
from pysnmp.hlapi.v3arch.asyncio import (
    usmAesCfb128Protocol,
    usmAesCfb256Protocol,
    usmDESPrivProtocol,
    usmHMACMD5AuthProtocol,
    usmHMACSHAAuthProtocol,
    usmHMAC192SHA256AuthProtocol,
    usmHMAC384SHA512AuthProtocol,
    usmNoAuthProtocol,
    usmNoPrivProtocol,
)

log = logging.getLogger(__name__)

OID = {
    "sysDescr": "1.3.6.1.2.1.1.1.0",
    "sysObjectID": "1.3.6.1.2.1.1.2.0",
    "sysName": "1.3.6.1.2.1.1.5.0",
    "ifDescr": "1.3.6.1.2.1.2.2.1.2",
    "ifPhysAddress": "1.3.6.1.2.1.2.2.1.6",
    "ifOperStatus": "1.3.6.1.2.1.2.2.1.8",
    "ifName": "1.3.6.1.2.1.31.1.1.1.1",
    "ifHighSpeed": "1.3.6.1.2.1.31.1.1.1.15",
    "ifAlias": "1.3.6.1.2.1.31.1.1.1.18",
    "ipNetToMediaPhysAddress": "1.3.6.1.2.1.4.22.1.2",
    "dot1dBaseBridgeAddress": "1.3.6.1.2.1.17.1.1.0",
    "dot1dBasePortIfIndex": "1.3.6.1.2.1.17.1.4.1.2",
    "dot1dTpFdbPort": "1.3.6.1.2.1.17.4.3.1.2",
    "dot1qTpFdbPort": "1.3.6.1.2.1.17.7.1.2.2.1.2",
    "dot1qPvid": "1.3.6.1.2.1.17.7.1.4.5.1.1",
    "lldpLocChassisId": "1.0.8802.1.1.2.1.3.2.0",
    "lldpLocPortId": "1.0.8802.1.1.2.1.3.7.1.3",
    "lldpLocPortDesc": "1.0.8802.1.1.2.1.3.7.1.4",
    "lldpRemChassisIdSubtype": "1.0.8802.1.1.2.1.4.1.1.4",
    "lldpRemChassisId": "1.0.8802.1.1.2.1.4.1.1.5",
    "lldpRemPortIdSubtype": "1.0.8802.1.1.2.1.4.1.1.6",
    "lldpRemPortId": "1.0.8802.1.1.2.1.4.1.1.7",
    "lldpRemPortDesc": "1.0.8802.1.1.2.1.4.1.1.8",
    "lldpRemSysName": "1.0.8802.1.1.2.1.4.1.1.9",
    "lldpRemSysDesc": "1.0.8802.1.1.2.1.4.1.1.10",
    "lldpRemSysCapEnabled": "1.0.8802.1.1.2.1.4.1.1.12",
    "lldpRemManAddrIfSubtype": "1.0.8802.1.1.2.1.4.2.1.3",
    "cdpCacheAddress": "1.3.6.1.4.1.9.9.23.1.2.1.1.4",
    "cdpCacheDeviceId": "1.3.6.1.4.1.9.9.23.1.2.1.1.6",
    "cdpCacheDevicePort": "1.3.6.1.4.1.9.9.23.1.2.1.1.7",
    "cdpCachePlatform": "1.3.6.1.4.1.9.9.23.1.2.1.1.8",
    "cdpCacheCapabilities": "1.3.6.1.4.1.9.9.23.1.2.1.1.9",
}

LLDP_CAP_BITS = ["other", "repeater", "bridge", "wlan-ap", "router", "telephone", "docsis", "station"]

AUTH_PROTOS = {
    None: usmNoAuthProtocol, "": usmNoAuthProtocol, "none": usmNoAuthProtocol,
    "md5": usmHMACMD5AuthProtocol, "sha": usmHMACSHAAuthProtocol,
    "sha256": usmHMAC192SHA256AuthProtocol, "sha512": usmHMAC384SHA512AuthProtocol,
}
PRIV_PROTOS = {
    None: usmNoPrivProtocol, "": usmNoPrivProtocol, "none": usmNoPrivProtocol,
    "des": usmDESPrivProtocol, "aes": usmAesCfb128Protocol, "aes128": usmAesCfb128Protocol,
    "aes256": usmAesCfb256Protocol,
}


@dataclass
class SnmpCreds:
    host: str
    port: int = 161
    version: str = "2c"
    community: str | None = "public"
    user: str | None = None
    auth_proto: str | None = None
    auth_key: str | None = None
    priv_proto: str | None = None
    priv_key: str | None = None


class SnmpClient:
    def __init__(self, creds: SnmpCreds, timeout: float = 2.0, retries: int = 1) -> None:
        self.c = creds
        self.timeout = timeout
        self.retries = retries
        self.engine = SnmpEngine()
        self._target = None

    def _auth(self):
        if self.c.version == "3":
            return UsmUserData(
                self.c.user or "",
                authKey=self.c.auth_key or None,
                privKey=self.c.priv_key or None,
                authProtocol=AUTH_PROTOS.get((self.c.auth_proto or "").lower(), usmHMACSHAAuthProtocol)
                if self.c.auth_key else usmNoAuthProtocol,
                privProtocol=PRIV_PROTOS.get((self.c.priv_proto or "").lower(), usmAesCfb128Protocol)
                if self.c.priv_key else usmNoPrivProtocol,
            )
        return CommunityData(self.c.community or "public", mpModel=0 if self.c.version == "1" else 1)

    async def target(self):
        if self._target is None:
            self._target = await UdpTransportTarget.create((self.c.host, self.c.port), timeout=self.timeout,
                                                           retries=self.retries)
        return self._target

    async def get(self, *oids: str) -> dict[str, Any]:
        err, status, _idx, binds = await get_cmd(
            self.engine, self._auth(), await self.target(), ContextData(),
            *(ObjectType(ObjectIdentity(o)) for o in oids),
        )
        if err:
            raise ConnectionError(str(err))
        if status:
            raise ConnectionError(status.prettyPrint())
        return {str(name): val for name, val in binds}

    async def walk(self, oid: str, limit: int = 20000) -> list[tuple[tuple[int, ...], Any]]:
        base = tuple(int(x) for x in oid.split("."))
        out: list[tuple[tuple[int, ...], Any]] = []
        if self.c.version == "1":
            gen = walk_cmd(self.engine, self._auth(), await self.target(), ContextData(),
                           ObjectType(ObjectIdentity(oid)), lexicographicMode=False)
        else:
            gen = bulk_walk_cmd(self.engine, self._auth(), await self.target(), ContextData(), 0, 40,
                                ObjectType(ObjectIdentity(oid)), lexicographicMode=False)
        async for err, status, _idx, binds in gen:
            if err or status:
                break
            for name, val in binds:
                t = tuple(name.asTuple())
                if t[: len(base)] != base:
                    return out
                if val.__class__.__name__ in ("NoSuchObject", "NoSuchInstance", "EndOfMibView"):
                    continue
                out.append((t[len(base):], val))
                if len(out) >= limit:
                    return out
        return out

    def close(self) -> None:
        try:
            self.engine.close_dispatcher()
        except Exception:
            pass


def _octets(val: Any) -> bytes:
    try:
        return bytes(val.asOctets())
    except AttributeError:
        return str(val).encode()


def _str(val: Any) -> str:
    b = _octets(val)
    try:
        s = b.decode("utf-8")
        if s.isprintable():
            return s.strip("\x00 ").strip()
    except UnicodeDecodeError:
        pass
    return val.prettyPrint() if hasattr(val, "prettyPrint") else str(val)


def _mac(b: bytes) -> str | None:
    if len(b) == 6:
        return ":".join(f"{x:02X}" for x in b)
    s = b.decode("ascii", "ignore").strip()
    h = "".join(c for c in s if c in "0123456789abcdefABCDEF")
    if len(h) == 12:
        return ":".join(h[i : i + 2] for i in range(0, 12, 2)).upper()
    return None


def _caps(b: bytes) -> list[str]:
    out = []
    if b:
        for i, name in enumerate(LLDP_CAP_BITS):
            if b[0] & (0x80 >> i):
                out.append(name)
    return out


async def poll(creds: SnmpCreds) -> dict[str, Any]:
    cl = SnmpClient(creds)
    try:
        sysv = await cl.get(OID["sysDescr"], OID["sysObjectID"], OID["sysName"])
        vals = list(sysv.values())
        snap: dict[str, Any] = {
            "sys": {"descr": _str(vals[0]), "object_id": str(vals[1].prettyPrint()), "name": _str(vals[2])},
        }
        # Interfaces
        ifs: dict[int, dict[str, Any]] = {}
        for key, field, conv in (
            ("ifName", "name", _str), ("ifDescr", "descr", _str), ("ifAlias", "alias", _str),
            ("ifHighSpeed", "speed", int), ("ifOperStatus", "oper", int),
            ("ifPhysAddress", "mac", lambda v: _mac(_octets(v))),
        ):
            for idx, val in await cl.walk(OID[key]):
                try:
                    ifs.setdefault(idx[0], {})[field] = conv(val)
                except (ValueError, TypeError):
                    pass
        for i in ifs.values():
            i.setdefault("name", i.get("descr") or "")
        snap["interfaces"] = {str(k): v for k, v in ifs.items()}

        def ifname(if_index: int | None) -> str | None:
            if if_index is None:
                return None
            i = ifs.get(if_index)
            return (i.get("name") or i.get("descr")) if i else str(if_index)

        # Chassis MAC (bridge address or LLDP local chassis)
        chassis = None
        try:
            v = await cl.get(OID["dot1dBaseBridgeAddress"])
            chassis = _mac(_octets(next(iter(v.values()))))
        except Exception:
            pass
        try:
            v = await cl.get(OID["lldpLocChassisId"])
            chassis = chassis or _mac(_octets(next(iter(v.values()))))
        except Exception:
            pass
        snap["chassis_mac"] = chassis
        snap["if_macs"] = sorted({i["mac"] for i in ifs.values() if i.get("mac")})

        # ARP
        arp = []
        for idx, val in await cl.walk(OID["ipNetToMediaPhysAddress"]):
            if len(idx) >= 5:
                mac = _mac(_octets(val))
                ip = ".".join(str(x) for x in idx[1:5])
                if mac:
                    arp.append({"ip": ip, "mac": mac, "if_index": idx[0], "port": ifname(idx[0])})
        snap["arp"] = arp

        # Bridge FDB
        bp_if = {idx[0]: int(val) for idx, val in await cl.walk(OID["dot1dBasePortIfIndex"])}
        pvid: dict[str, int] = {}
        for idx, val in await cl.walk(OID["dot1qPvid"]):
            name = ifname(bp_if.get(idx[0], idx[0]))
            if name:
                pvid[name] = int(val)
        snap["port_vlan"] = pvid
        fdb: dict[tuple[str, str], dict[str, Any]] = {}
        for idx, val in await cl.walk(OID["dot1qTpFdbPort"]):
            if len(idx) >= 7:
                vlan, mac = idx[0], ":".join(f"{x:02X}" for x in idx[1:7])
                bp = int(val)
                if bp == 0:
                    continue
                if_index = bp_if.get(bp, bp)
                fdb[(mac, ifname(if_index) or "")] = {"mac": mac, "vlan": vlan, "if_index": if_index,
                                                       "port": ifname(if_index)}
        if not fdb:
            for idx, val in await cl.walk(OID["dot1dTpFdbPort"]):
                if len(idx) >= 6:
                    mac = ":".join(f"{x:02X}" for x in idx[-6:])
                    bp = int(val)
                    if bp == 0:
                        continue
                    if_index = bp_if.get(bp, bp)
                    fdb[(mac, ifname(if_index) or "")] = {"mac": mac, "vlan": None, "if_index": if_index,
                                                           "port": ifname(if_index)}
        snap["fdb"] = list(fdb.values())

        # LLDP
        loc_ports = {idx[0]: _str(v) for idx, v in await cl.walk(OID["lldpLocPortDesc"])}
        loc_port_ids = {idx[0]: _str(v) for idx, v in await cl.walk(OID["lldpLocPortId"])}
        rem: dict[tuple[int, int], dict[str, Any]] = {}
        subtypes = {(idx[1], idx[2]): int(v) for idx, v in await cl.walk(OID["lldpRemChassisIdSubtype"]) if len(idx) >= 3}
        for key, field in (("lldpRemChassisId", "chassis"), ("lldpRemPortId", "remote_port"),
                           ("lldpRemPortDesc", "remote_port_desc"), ("lldpRemSysName", "remote_sys_name"),
                           ("lldpRemSysDesc", "remote_sys_desc"), ("lldpRemSysCapEnabled", "caps")):
            for idx, val in await cl.walk(OID[key]):
                if len(idx) < 3:
                    continue
                k = (idx[1], idx[2])
                e = rem.setdefault(k, {"local_port_num": idx[1]})
                if field == "chassis":
                    b = _octets(val)
                    e["remote_chassis"] = _mac(b) if subtypes.get(k) == 4 or len(b) == 6 else _str(val)
                elif field == "caps":
                    e["caps"] = _caps(_octets(val))
                elif field == "remote_port":
                    b = _octets(val)
                    e[field] = _mac(b) if len(b) == 6 and not b.isascii() else _str(val)
                else:
                    e[field] = _str(val)
        for idx, _val in await cl.walk(OID["lldpRemManAddrIfSubtype"]):
            # index: timeMark.localPort.remIndex.addrSubtype.addrLen.addr...
            if len(idx) >= 9 and idx[3] == 1 and idx[4] == 4:
                e = rem.get((idx[1], idx[2]))
                if e is not None:
                    e["mgmt_ip"] = ".".join(str(x) for x in idx[5:9])
        lldp = []
        for e in rem.values():
            n = e.pop("local_port_num")
            e["local_port"] = _match_port(loc_ports.get(n) or loc_port_ids.get(n) or str(n), ifs, n)
            lldp.append(e)
        snap["lldp"] = lldp

        # CDP (Cisco and some others)
        cdp: dict[tuple[int, int], dict[str, Any]] = {}
        for key, field in (("cdpCacheDeviceId", "remote_sys_name"), ("cdpCacheDevicePort", "remote_port"),
                           ("cdpCachePlatform", "remote_sys_desc"), ("cdpCacheAddress", "mgmt_ip")):
            for idx, val in await cl.walk(OID[key]):
                if len(idx) < 2:
                    continue
                e = cdp.setdefault((idx[0], idx[1]), {"local_port": ifname(idx[0])})
                if field == "mgmt_ip":
                    b = _octets(val)
                    if len(b) == 4:
                        e[field] = str(ipaddress.IPv4Address(b))
                else:
                    e[field] = _str(val)
        snap["cdp"] = list(cdp.values())
        return snap
    finally:
        cl.close()


def _match_port(label: str, ifs: dict[int, dict[str, Any]], num: int) -> str:
    """LLDP local port numbers don't always equal ifIndex; match on name/description."""
    for i in ifs.values():
        if label and label in (i.get("name"), i.get("descr"), i.get("alias")):
            return i.get("name") or label
    if num in ifs:
        return ifs[num].get("name") or label
    return label


async def test(creds: SnmpCreds, timeout: float = 3) -> dict[str, Any]:
    cl = SnmpClient(creds, timeout=timeout, retries=0)
    try:
        v = list((await cl.get(OID["sysDescr"], OID["sysName"], OID["sysObjectID"])).values())
        return {"ok": True, "sys_descr": _str(v[0]), "sys_name": _str(v[1]), "object_id": v[2].prettyPrint()}
    except Exception as exc:
        return {"ok": False, "error": str(exc) or exc.__class__.__name__}
    finally:
        cl.close()
