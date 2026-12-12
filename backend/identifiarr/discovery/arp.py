"""Layer-2 ARP sweep: arp-scan if available, otherwise scapy."""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import shutil

log = logging.getLogger(__name__)
MAX_HOSTS = 65536
_LINE = re.compile(r"^(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:]{17})")


async def sweep(interface: str, cidr: str) -> list[tuple[str, str]]:
    net = ipaddress.ip_network(cidr, strict=False)
    if net.num_addresses > MAX_HOSTS:
        log.info("Skipping ARP sweep of %s: too large", cidr)
        return []
    if shutil.which("arp-scan"):
        res = await _arp_scan(interface, cidr)
        if res is not None:
            return res
    return await asyncio.to_thread(_scapy_sweep, interface, cidr)


async def _arp_scan(interface: str, cidr: str) -> list[tuple[str, str]] | None:
    cmd = ["arp-scan", "-I", interface, "-q", "-x", "-g", "-r", "2", "-t", "300", "-B", "1M", cidr]
    try:
        proc = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, err = await asyncio.wait_for(proc.communicate(), 300)
    except (OSError, asyncio.TimeoutError) as exc:
        log.warning("arp-scan failed on %s: %s", interface, exc)
        return None
    if proc.returncode != 0:
        log.warning("arp-scan error on %s: %s", interface, err.decode(errors="replace")[:200])
        return None
    found = []
    for line in out.decode(errors="replace").splitlines():
        m = _LINE.match(line.strip())
        if m:
            found.append((m.group(1), m.group(2).upper()))
    return found


def _scapy_sweep(interface: str, cidr: str) -> list[tuple[str, str]]:
    try:
        from scapy.all import ARP, Ether, conf, srp  # type: ignore

        conf.verb = 0
        ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=cidr), iface=interface, timeout=3, retry=1, inter=0.002)
        return [(r.psrc, r.hwsrc.upper()) for _, r in ans]
    except Exception as exc:  # permission errors etc.
        log.warning("scapy ARP sweep failed on %s: %s", interface, exc)
        return []
