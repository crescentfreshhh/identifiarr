"""Discover the container's (host's) interfaces, subnets and gateways."""
from __future__ import annotations

import ipaddress
import json
import logging
import shutil
import subprocess
from dataclasses import dataclass

log = logging.getLogger(__name__)

SKIP_PREFIXES = ("lo", "docker", "veth", "br-", "virbr", "vnet", "tun", "tap", "wg", "tailscale", "zt", "shim-", "vhost")


@dataclass
class LocalNet:
    interface: str
    cidr: str
    address: str
    mac: str | None
    vlan_id: int | None
    gateway: str | None = None


def _run_json(args: list[str]):
    if not shutil.which(args[0]):
        return []
    try:
        out = subprocess.run(args, capture_output=True, text=True, timeout=5, check=True).stdout
        return json.loads(out or "[]")
    except (subprocess.SubprocessError, json.JSONDecodeError, OSError) as exc:
        log.debug("%s failed: %s", args, exc)
        return []


def _vlan_of(ifname: str, link: dict) -> int | None:
    info = (link.get("linkinfo") or {}).get("info_data") or {}
    if "id" in info and (link.get("linkinfo") or {}).get("info_kind") == "vlan":
        return int(info["id"])
    if "." in ifname:
        tail = ifname.rsplit(".", 1)[1]
        if tail.isdigit():
            return int(tail)
    return None


def local_networks(only: list[str] | None = None) -> list[LocalNet]:
    links = {l["ifname"]: l for l in _run_json(["ip", "-d", "-j", "link", "show"])}
    addrs = _run_json(["ip", "-j", "-4", "addr", "show"])
    routes = _run_json(["ip", "-j", "-4", "route", "show", "table", "all"])
    nets: list[LocalNet] = []
    for entry in addrs:
        name = entry.get("ifname", "")
        if only:
            if name not in only:
                continue
        elif name.startswith(SKIP_PREFIXES) or "UP" not in entry.get("flags", []):
            continue
        for a in entry.get("addr_info", []):
            if a.get("family") != "inet" or a.get("scope") != "global":
                continue
            try:
                iface = ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}")
            except ValueError:
                continue
            if iface.network.prefixlen >= 31 or iface.ip.is_loopback or iface.ip.is_link_local:
                continue
            nets.append(
                LocalNet(
                    interface=name,
                    cidr=str(iface.network),
                    address=str(iface.ip),
                    mac=entry.get("address"),
                    vlan_id=_vlan_of(name, links.get(name, {})),
                )
            )
    # Gateways: default routes per interface, or a route whose gateway lies in the subnet.
    for r in routes:
        gw, dev = r.get("gateway"), r.get("dev")
        if not gw:
            continue
        for n in nets:
            if n.gateway is None and n.interface == dev and ipaddress.ip_address(gw) in ipaddress.ip_network(n.cidr):
                n.gateway = gw
    for n in nets:
        if n.gateway is None:
            # Common convention: .1 is the gateway. Verified later by ARP/ping.
            n.gateway = str(next(ipaddress.ip_network(n.cidr).hosts()))
    # De-duplicate by CIDR (keep first / prefer VLAN sub-interface)
    uniq: dict[str, LocalNet] = {}
    for n in nets:
        uniq.setdefault(n.cidr, n)
    return list(uniq.values())


def own_addresses() -> set[str]:
    out: set[str] = set()
    for entry in _run_json(["ip", "-j", "addr", "show"]):
        for a in entry.get("addr_info", []):
            if a.get("local"):
                out.add(a["local"])
    return out


def own_macs() -> set[str]:
    return {
        (entry.get("address") or "").upper()
        for entry in _run_json(["ip", "-j", "link", "show"])
        if entry.get("address")
    }
