"""SSDP / UPnP discovery: M-SEARCH, then fetch each device description XML."""
from __future__ import annotations

import asyncio
import logging
import socket
import xml.etree.ElementTree as ET
from urllib.parse import urlparse

import httpx

from .udp import open_endpoint

log = logging.getLogger(__name__)
MSEARCH = (
    "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 3\r\nST: {st}\r\n"
    "USER-AGENT: Identifiarr/1.0 UPnP/1.1\r\n\r\n"
)
TARGETS = ["ssdp:all", "upnp:rootdevice", "urn:dial-multiscreen-org:service:dial:1"]


def _parse_headers(data: bytes) -> dict[str, str]:
    lines = data.decode(errors="replace").split("\r\n")
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return headers


async def _search(bind_ip: str | None, wait: float) -> dict[str, dict[str, str]]:
    loop = asyncio.get_running_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    if bind_ip:
        try:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(bind_ip))
            sock.bind((bind_ip, 0))
        except OSError:
            pass
    sock.setblocking(False)
    transport, proto = await open_endpoint(sock)
    found: dict[str, dict[str, str]] = {}
    try:
        for st in TARGETS:
            for _ in range(2):
                transport.sendto(MSEARCH.format(st=st).encode(), ("239.255.255.250", 1900))
        end = loop.time() + wait
        while (remaining := end - loop.time()) > 0:
            try:
                data, (ip, _port) = await asyncio.wait_for(proto.queue.get(), remaining)
            except asyncio.TimeoutError:
                break
            h = _parse_headers(data)
            entry = found.setdefault(ip, {})
            for k in ("location", "server", "st", "usn"):
                if h.get(k) and k not in entry:
                    entry[k] = h[k]
    finally:
        transport.close()
    return found


def _text(el: ET.Element | None, tag: str) -> str | None:
    if el is None:
        return None
    for child in el.iter():
        if child.tag.split("}")[-1] == tag and child.text:
            return child.text.strip()
    return None


async def _describe(client: httpx.AsyncClient, location: str) -> dict[str, str]:
    try:
        r = await client.get(location)
        root = ET.fromstring(r.content)
    except Exception:
        return {}
    dev = next((e for e in root.iter() if e.tag.split("}")[-1] == "device"), None)
    return {k: v for k, v in {
        "friendly_name": _text(dev, "friendlyName"),
        "manufacturer": _text(dev, "manufacturer"),
        "model_name": _text(dev, "modelName"),
        "model_number": _text(dev, "modelNumber"),
        "model_description": _text(dev, "modelDescription"),
        "device_type": _text(dev, "deviceType"),
        "serial": _text(dev, "serialNumber"),
        "presentation_url": _text(dev, "presentationURL"),
    }.items() if v}


async def discover(bind_ips: list[str | None], wait: float = 5.0) -> dict[str, dict[str, str]]:
    results: dict[str, dict[str, str]] = {}
    for part in await asyncio.gather(*(_search(ip, wait) for ip in (bind_ips or [None])), return_exceptions=True):
        if isinstance(part, dict):
            for ip, h in part.items():
                results.setdefault(ip, {}).update({k: v for k, v in h.items() if k not in results.get(ip, {})})
    async with httpx.AsyncClient(timeout=4, follow_redirects=True, trust_env=False) as client:
        async def enrich(ip: str, h: dict[str, str]) -> None:
            loc = h.get("location")
            if loc and urlparse(loc).hostname == ip:
                h.update(await _describe(client, loc))
        await asyncio.gather(*(enrich(ip, h) for ip, h in results.items()))
    return results
