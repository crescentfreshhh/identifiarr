"""Ask a single device for its names/services directly (unicast).

Multicast mDNS never crosses VLANs, but most mDNS responders also answer
"legacy unicast" queries sent straight to <ip>:5353. Windows hosts answer
LLMNR (5355) the same way. This gives hostnames and service types for
devices on routed subnets too.
"""
from __future__ import annotations

import random
from typing import Any

from scapy.layers.dns import DNS, DNSQR

from .mdns import _decode_txt
from .udp import request


def _reverse(ip: str) -> str:
    return ".".join(reversed(ip.split("."))) + ".in-addr.arpa"


def _query(names: list[tuple[str, str]]) -> bytes:
    qd = None
    for name, qtype in names:
        q = DNSQR(qname=name, qtype=qtype)
        qd = q if qd is None else qd / q
    return bytes(DNS(id=random.randint(1, 0xFFFF), rd=0, qd=qd))


def _records(dns: DNS) -> list:
    out = []
    for section in ("an", "ar", "ns"):
        rr = getattr(dns, section, None)
        if rr is None:
            continue
        if isinstance(rr, list):
            out.extend(rr)
            continue
        i = 0
        while i < 64:
            try:
                out.append(rr[i])
            except (IndexError, TypeError):
                break
            i += 1
    return out


def _s(v: Any) -> str:
    if isinstance(v, bytes):
        return v.decode("utf-8", "replace")
    return str(v)


def parse_response(data: bytes, ip: str) -> dict[str, Any]:
    try:
        dns = DNS(data)
    except Exception:
        return {}
    out: dict[str, Any] = {"services": set(), "txt": {}, "instances": {}}
    for rr in _records(dns):
        rname = _s(getattr(rr, "rrname", b"")).rstrip(".")
        rtype = getattr(rr, "type", 0)
        rdata = getattr(rr, "rdata", None)
        if rtype == 12:  # PTR
            target = _s(rdata).rstrip(".")
            if rname.endswith(".in-addr.arpa"):
                out["hostname"] = target.removesuffix(".local")
            elif rname == "_services._dns-sd._udp.local":
                parts = target.split(".")
                if len(parts) >= 3:
                    out["services"].add(".".join(parts[:2]))
            elif rname.startswith("_"):
                parts = rname.split(".")
                out["services"].add(".".join(parts[:2]))
                out["instances"][".".join(parts[:2])] = target.split("._")[0]
        elif rtype == 16:  # TXT
            items = rdata if isinstance(rdata, list) else [rdata]
            props = {}
            for it in items:
                s = _s(it)
                if "=" in s:
                    k, v = s.split("=", 1)
                    props[k.encode()] = v.encode()
            out["txt"].update(_decode_txt(props))
        elif rtype == 1 and _s(rdata) == ip and rname.endswith(".local"):
            out.setdefault("hostname", rname.removesuffix(".local"))
    out["services"] = sorted(out["services"])
    return {k: v for k, v in out.items() if v not in ({}, [], set(), None)}


async def query_mdns(ip: str, timeout: float = 1.5) -> dict[str, Any]:
    """Unicast DNS-SD: service list + reverse name, then instances/TXT of interesting services."""
    data = await request(ip, 5353, _query([("_services._dns-sd._udp.local", "PTR"), (_reverse(ip), "PTR")]), timeout)
    if not data:
        return {}
    result = parse_response(data, ip)
    services = [s for s in result.get("services", []) if s not in ("_services._dns-sd",)][:6]
    if services:
        more = await request(ip, 5353, _query([(f"{s}.local", "PTR") for s in services]
                                                + [("_device-info._tcp.local", "PTR")]), timeout)
        if more:
            extra = parse_response(more, ip)
            result["txt"] = {**extra.get("txt", {}), **result.get("txt", {})}
            result["instances"] = {**result.get("instances", {}), **extra.get("instances", {})}
            result["services"] = sorted(set(result.get("services", [])) | set(extra.get("services", [])))
    return {k: v for k, v in result.items() if v}


async def query_llmnr(ip: str, timeout: float = 1.0) -> str | None:
    """LLMNR reverse lookup (Windows answers with its computer name)."""
    data = await request(ip, 5355, _query([(_reverse(ip), "PTR")]), timeout)
    if not data:
        return None
    try:
        dns = DNS(data)
    except Exception:
        return None
    for rr in _records(dns):
        if getattr(rr, "type", 0) == 12:
            return _s(rr.rdata).rstrip(".") or None
    return None
