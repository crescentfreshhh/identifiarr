"""Continuous mDNS / DNS-SD browser (Bonjour, Chromecast, HomeKit, printers, ESPHome...)."""
from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable

from zeroconf import IPVersion, ServiceStateChange
from zeroconf.asyncio import AsyncServiceBrowser, AsyncServiceInfo, AsyncZeroconf

from ..inventory import Sighting

log = logging.getLogger(__name__)
META = "_services._dns-sd._udp.local."
TXT_KEYS = {"model", "md", "am", "ty", "ci", "fn", "manufacturer", "mf", "usb_mfg", "usb_mdl", "product",
            "rpmd", "osxvers", "vs", "srcvers", "version", "board", "platform", "project_name", "friendly_name",
            "deviceid", "id", "sf", "features", "pk", "name", "note", "rp", "mac", "app"}
BASELINE_TYPES = [
    "_googlecast._tcp.local.", "_airplay._tcp.local.", "_raop._tcp.local.", "_ipp._tcp.local.",
    "_printer._tcp.local.", "_hap._tcp.local.", "_esphomelib._tcp.local.", "_spotify-connect._tcp.local.",
    "_smb._tcp.local.", "_companion-link._tcp.local.", "_sonos._tcp.local.", "_hue._tcp.local.",
    "_workstation._tcp.local.", "_ssh._tcp.local.", "_http._tcp.local.", "_matter._tcp.local.",
    "_amzn-wplay._tcp.local.", "_androidtvremote2._tcp.local.", "_home-assistant._tcp.local.",
]


def _decode_txt(props: dict) -> dict[str, str]:
    out = {}
    for k, v in (props or {}).items():
        try:
            key = (k.decode() if isinstance(k, bytes) else str(k)).lower()
        except UnicodeDecodeError:
            continue
        if key not in TXT_KEYS:
            continue
        if isinstance(v, bytes):
            v = v.decode("utf-8", "replace")
        if v:
            out[key] = str(v)[:120]
    return out


class MdnsWatcher:
    def __init__(self, on_sighting: Callable[[Sighting], Awaitable[object]]) -> None:
        self.on_sighting = on_sighting
        self.azc: AsyncZeroconf | None = None
        self.browsers: dict[str, AsyncServiceBrowser] = {}
        self._tasks: set[asyncio.Task] = set()
        self._device_info_done: set[str] = set()

    async def start(self) -> None:
        self.azc = AsyncZeroconf(ip_version=IPVersion.V4Only)
        self._browse(META)
        for t in BASELINE_TYPES:
            self._browse(t)
        log.info("mDNS watcher started")

    def _browse(self, stype: str) -> None:
        if stype in self.browsers or self.azc is None:
            return
        self.browsers[stype] = AsyncServiceBrowser(self.azc.zeroconf, [stype], handlers=[self._on_change])

    def _on_change(self, zeroconf, service_type: str, name: str, state_change: ServiceStateChange) -> None:
        if state_change is ServiceStateChange.Removed:
            return
        if service_type == META:
            self._browse(name if name.endswith(".") else name + ".")
            return
        task = asyncio.ensure_future(self._resolve(service_type, name))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _resolve(self, stype: str, name: str) -> None:
        if self.azc is None:
            return
        info = AsyncServiceInfo(stype, name)
        try:
            if not await info.async_request(self.azc.zeroconf, 3000):
                return
        except Exception as exc:
            log.debug("mDNS resolve failed for %s: %s", name, exc)
            return
        txt = _decode_txt(info.properties)
        host = (info.server or "").rstrip(".")
        if host.endswith(".local"):
            host = host[:-6]
        base = stype.replace(".local.", "")
        instance = name.replace("." + stype, "")
        # Apple devices publish a _device-info record with their model identifier.
        if instance not in self._device_info_done:
            self._device_info_done.add(instance)
            di = AsyncServiceInfo("_device-info._tcp.local.", f"{instance}._device-info._tcp.local.")
            try:
                if await di.async_request(self.azc.zeroconf, 1500):
                    txt = {**_decode_txt(di.properties), **txt}
            except Exception:
                pass
        if base == "_googlecast._tcp" and txt.get("fn"):
            txt.setdefault("friendly_name", txt["fn"])
        for ip in info.parsed_addresses(IPVersion.V4Only):
            await self.on_sighting(Sighting(
                source="mdns", ip=ip, hostname=host or None,
                data={"services": [base], "txt": txt, "instances": {base: instance}},
            ))

    async def stop(self) -> None:
        for b in self.browsers.values():
            await b.async_cancel()
        self.browsers.clear()
        if self.azc:
            await self.azc.async_close()
            self.azc = None
