"""Async nmap runner with XML parsing (no python-nmap dependency)."""
from __future__ import annotations

import asyncio
import logging
import shutil
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any

log = logging.getLogger(__name__)

QUICK_ARGS = ["-sS", "-sV", "--version-light", "--top-ports", "100", "-T4", "--max-retries", "2", "--host-timeout", "120s"]
DEEP_ARGS = ["-sS", "-sV", "-O", "--osscan-guess", "--top-ports", "1000", "-T4", "--max-retries", "2",
             "--host-timeout", "600s", "--script", "banner,http-title,ssl-cert"]
PING_ARGS = ["-sn", "-PE", "-PP", "-PS21,22,23,25,53,80,135,139,443,445,554,3389,5000,8080,8443,62078",
             "-PA80,443", "-PU53,137,161,1900,5353", "-T4", "--max-retries", "1"]


@dataclass
class HostResult:
    ip: str
    up: bool = False
    mac: str | None = None
    mac_vendor: str | None = None
    hostname: str | None = None
    ports: list[dict[str, Any]] = field(default_factory=list)
    osmatch: list[dict[str, Any]] = field(default_factory=list)
    uptime_s: int | None = None


def available() -> bool:
    return shutil.which("nmap") is not None


async def run(targets: list[str], args: list[str], timeout: float = 1800) -> list[HostResult]:
    if not available() or not targets:
        return []
    cmd = ["nmap", "-oX", "-", "--privileged", "-n", *args, *targets]
    if "-n" in args or "-R" in args:
        cmd.remove("-n")
    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout)
    except asyncio.TimeoutError:
        proc.kill()
        log.warning("nmap timed out for %s", targets[:3])
        return []
    if proc.returncode != 0 and not out:
        log.warning("nmap failed: %s", err.decode(errors="replace")[:300])
        return []
    return parse_xml(out.decode(errors="replace"))


def parse_xml(xml: str) -> list[HostResult]:
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return []
    results: list[HostResult] = []
    for host in root.findall("host"):
        status = host.find("status")
        hr = HostResult(ip="", up=status is not None and status.get("state") == "up")
        for addr in host.findall("address"):
            t = addr.get("addrtype")
            if t in ("ipv4", "ipv6") and not hr.ip:
                hr.ip = addr.get("addr", "")
            elif t == "mac":
                hr.mac = addr.get("addr")
                hr.mac_vendor = addr.get("vendor")
        hn = host.find("hostnames/hostname")
        if hn is not None:
            hr.hostname = hn.get("name")
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            scripts = {s.get("id"): s.get("output") for s in port.findall("script")}
            entry: dict[str, Any] = {
                "port": int(port.get("portid", 0)),
                "protocol": port.get("protocol", "tcp"),
                "name": svc.get("name") if svc is not None else None,
                "product": svc.get("product") if svc is not None else None,
                "version": svc.get("version") if svc is not None else None,
                "extrainfo": svc.get("extrainfo") if svc is not None else None,
                "devicetype": svc.get("devicetype") if svc is not None else None,
                "ostype": svc.get("ostype") if svc is not None else None,
                "cpe": [c.text for c in svc.findall("cpe")] if svc is not None else [],
                "scripts": {k: (v or "")[:500] for k, v in scripts.items()},
            }
            if scripts.get("http-title"):
                entry["extrainfo"] = " ".join(filter(None, [entry["extrainfo"], scripts["http-title"][:120]]))
            hr.ports.append(entry)
        for om in host.findall("os/osmatch"):
            hr.osmatch.append({
                "name": om.get("name"),
                "accuracy": int(om.get("accuracy", 0)),
                "osclass": [
                    {"type": oc.get("type"), "vendor": oc.get("vendor"), "osfamily": oc.get("osfamily"),
                     "osgen": oc.get("osgen"), "cpe": [c.text for c in oc.findall("cpe")]}
                    for oc in om.findall("osclass")
                ],
            })
        up = host.find("uptime")
        if up is not None and up.get("seconds"):
            hr.uptime_s = int(up.get("seconds"))
        if hr.ip:
            results.append(hr)
    return results
