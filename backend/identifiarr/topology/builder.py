"""Build physical and logical topology graphs.

Pure functions (no DB access) so they are easy to test with fixture data.

Physical placement uses SNMP data from managed switches:
  * LLDP/CDP neighbor tables give exact switch↔device links.
  * Bridge forwarding tables (FDB) say which port each MAC was learned on.
    A port that also sees another managed switch's MAC is an *uplink*; a MAC is
    placed on the one non-uplink ("edge") port where it is seen.
  * Several end devices on one edge port means something unmanaged sits there:
    an access point (if one of them is an AP), a hypervisor (VMs behind a host)
    or an inferred unmanaged switch.
Devices that can't be placed hang off their VLAN's cloud node so nothing is lost.
"""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any

INFRA = {"router", "firewall", "switch", "access_point", "modem"}
HOSTS = {"hypervisor", "nas", "server"}
GUESTS = {"vm", "container"}


@dataclass
class Graph:
    nodes: dict[str, dict[str, Any]] = field(default_factory=dict)
    edges: dict[tuple[str, str], dict[str, Any]] = field(default_factory=dict)

    def add_node(self, nid: str, **data: Any) -> None:
        if nid not in self.nodes:
            self.nodes[nid] = {"id": nid, **data}
        else:
            self.nodes[nid].update({k: v for k, v in data.items() if v is not None})

    def add_edge(self, a: str, b: str, **data: Any) -> None:
        if a == b:
            return
        key = (a, b) if a < b else (b, a)
        if key in self.edges:
            existing = self.edges[key]
            # Prefer richer sources: manual > lldp > fdb > inferred > vlan
            rank = {"manual": 5, "lldp": 4, "cdp": 4, "fdb": 3, "inferred": 2, "gateway": 1, "vlan": 0}
            if rank.get(data.get("kind", ""), 0) <= rank.get(existing.get("kind", ""), 0):
                for k, v in data.items():
                    existing.setdefault(k, v)
                return
        ports = {a: data.pop("a_port", None), b: data.pop("b_port", None)}
        self.edges[key] = {"a": a, "b": b, "ports": ports, **data}

    def to_dict(self, root: str = "internet") -> dict[str, Any]:
        oriented = _orient(self, root)
        return {"nodes": list(self.nodes.values()), "edges": oriented}


def _orient(g: Graph, root: str) -> list[dict[str, Any]]:
    adj: dict[str, list[tuple[str, tuple[str, str]]]] = defaultdict(list)
    for key, e in g.edges.items():
        adj[e["a"]].append((e["b"], key))
        adj[e["b"]].append((e["a"], key))
    seen = {root}
    parent_edge: dict[tuple[str, str], tuple[str, str]] = {}
    order = deque([root])
    # also seed any disconnected components
    roots = [root] + [n for n in g.nodes if n != root]
    for r in roots:
        if r not in seen:
            seen.add(r)
            order.append(r)
        while order:
            cur = order.popleft()
            # Visit infrastructure first so trees hang from switches, not leaves.
            for nb, key in sorted(adj[cur], key=lambda t: (not g.nodes.get(t[0], {}).get("infra", False), t[0])):
                if nb not in seen:
                    seen.add(nb)
                    parent_edge[key] = (cur, nb)
                    order.append(nb)
    out = []
    for key, e in g.edges.items():
        src, dst = parent_edge.get(key, (e["a"], e["b"]))
        out.append({
            "id": f"{src}->{dst}",
            "source": src,
            "target": dst,
            "source_port": e["ports"].get(src),
            "target_port": e["ports"].get(dst),
            "redundant": key not in parent_edge,
            **{k: v for k, v in e.items() if k not in ("a", "b", "ports")},
        })
    return out


def _dnode(d: dict[str, Any]) -> dict[str, Any]:
    return {
        "kind": "device",
        "device_id": d["id"],
        "label": d.get("display_name") or d.get("ip") or d.get("mac"),
        "device_type": d.get("device_type") or "unknown",
        "ip": d.get("ip"),
        "mac": d.get("mac"),
        "vendor": d.get("vendor"),
        "online": d.get("online", False),
        "network_id": d.get("network_id"),
        "confidence": d.get("confidence", 0),
        "infra": (d.get("device_type") in INFRA) or d.get("is_infrastructure", False),
        "risk_score": d.get("risk_score", 0),
        "pos": d.get("pos"),
    }


def _norm_mac(m: str | None) -> str | None:
    if not m:
        return None
    h = "".join(c for c in m if c.isalnum()).upper()
    return ":".join(h[i : i + 2] for i in range(0, 12, 2)) if len(h) == 12 else None


def gateways(devices: list[dict[str, Any]], networks: list[dict[str, Any]]) -> dict[int, int]:
    """network_id -> gateway device id."""
    by_ip = {d["ip"]: d for d in devices if d.get("ip")}
    out = {}
    for n in networks:
        gw = by_ip.get(n.get("gateway") or "")
        if gw:
            out[n["id"]] = gw["id"]
    return out


def build_physical(
    devices: list[dict[str, Any]],
    networks: list[dict[str, Any]],
    snapshots: list[dict[str, Any]],
    manual_links: list[dict[str, Any]] | None = None,
    self_neighbor: dict[str, Any] | None = None,
    self_device_id: int | None = None,
) -> dict[str, Any]:
    g = Graph()
    g.add_node("internet", kind="internet", label="Internet", device_type="internet", infra=True)
    dev_by_id = {d["id"]: d for d in devices}
    by_mac = {_norm_mac(d.get("mac")): d for d in devices if d.get("mac")}
    by_ip = {d["ip"]: d for d in devices if d.get("ip")}
    by_name: dict[str, dict[str, Any]] = {}
    for d in devices:
        for n in (d.get("hostname"), d.get("name"), d.get("display_name")):
            if n:
                by_name[str(n).split(".")[0].lower()] = d
    for d in devices:
        g.add_node(f"d{d['id']}", **_dnode(d))

    # Managed switch identities: every MAC a switch owns points at it.
    switch_macs: dict[str, int] = {}
    snaps = [s for s in snapshots if s.get("device_id") in dev_by_id and s.get("snapshot")]
    for s in snaps:
        snap = s["snapshot"]
        for m in [snap.get("chassis_mac"), *(snap.get("if_macs") or [])]:
            nm = _norm_mac(m)
            if nm:
                switch_macs[nm] = s["device_id"]
        dmac = _norm_mac(dev_by_id[s["device_id"]].get("mac"))
        if dmac:
            switch_macs[dmac] = s["device_id"]
        g.nodes[f"d{s['device_id']}"]["infra"] = True
        g.nodes[f"d{s['device_id']}"]["managed"] = True
        name = (snap.get("sys") or {}).get("name")
        if name:
            by_name.setdefault(name.split(".")[0].lower(), dev_by_id[s["device_id"]])

    def resolve(chassis: str | None = None, ip: str | None = None, name: str | None = None):
        nm = _norm_mac(chassis)
        if nm and nm in switch_macs:
            return dev_by_id[switch_macs[nm]]
        if nm and nm in by_mac:
            return by_mac[nm]
        if ip and ip in by_ip:
            return by_ip[ip]
        if name:
            return by_name.get(name.split(".")[0].lower())
        return None

    placed: set[int] = set()
    lldp_ports: dict[int, set[str]] = defaultdict(set)

    def port_speed(snap: dict[str, Any], port: str | None) -> int | None:
        for i in (snap.get("interfaces") or {}).values():
            if port and port in (i.get("name"), i.get("descr")):
                return i.get("speed") or None
        return None

    # 1. LLDP / CDP neighbors
    for s in snaps:
        sid, snap = s["device_id"], s["snapshot"]
        for nb in [*(snap.get("lldp") or []), *(snap.get("cdp") or [])]:
            remote = resolve(nb.get("remote_chassis"), nb.get("mgmt_ip"), nb.get("remote_sys_name"))
            kind = "cdp" if "remote_chassis" not in nb and nb in (snap.get("cdp") or []) else "lldp"
            local_port = nb.get("local_port")
            if remote is None:
                label = nb.get("remote_sys_name") or nb.get("remote_chassis") or "LLDP neighbor"
                caps = nb.get("caps") or []
                dtype = ("access_point" if "wlan-ap" in caps else "router" if "router" in caps
                         else "switch" if "bridge" in caps else "voip" if "telephone" in caps else "unknown")
                nid = f"x:lldp:{label}"
                g.add_node(nid, kind="inferred", label=label, device_type=dtype, infra=dtype in INFRA,
                           description=nb.get("remote_sys_desc"))
                g.add_edge(f"d{sid}", nid, kind=kind, a_port=local_port, b_port=nb.get("remote_port_desc")
                           or nb.get("remote_port"), speed=port_speed(snap, local_port),
                           vlan=(snap.get("port_vlan") or {}).get(local_port or ""))
                lldp_ports[sid].add(local_port or "")
                continue
            if remote["id"] == sid:
                continue
            g.add_edge(f"d{sid}", f"d{remote['id']}", kind=kind, a_port=local_port,
                       b_port=nb.get("remote_port_desc") or nb.get("remote_port"),
                       speed=port_speed(snap, local_port), vlan=(snap.get("port_vlan") or {}).get(local_port or ""))
            placed.add(remote["id"])
            if remote["id"] in {x["device_id"] for x in snaps} or remote.get("device_type") in INFRA:
                lldp_ports[sid].add(local_port or "")

    # 2. FDB-based placement
    port_macs: dict[tuple[int, str], set[str]] = defaultdict(set)
    for s in snaps:
        for e in s["snapshot"].get("fdb") or []:
            nm = _norm_mac(e.get("mac"))
            if nm and e.get("port"):
                port_macs[(s["device_id"], e["port"])].add(nm)

    uplinks: set[tuple[int, str]] = set()
    for (sid, port), macs in port_macs.items():
        if port in lldp_ports[sid]:
            uplinks.add((sid, port))
            continue
        for m in macs:
            other = switch_macs.get(m)
            if other is not None and other != sid:
                uplinks.add((sid, port))
                break

    # 2a. Switch-to-switch links without LLDP: A–B direct if no managed X sits between them.
    switch_ids = [s["device_id"] for s in snaps]

    def port_seeing(a: int, b: int) -> str | None:
        b_macs = {m for m, sid in switch_macs.items() if sid == b}
        for (sid, port), macs in port_macs.items():
            if sid == a and macs & b_macs:
                return port
        return None

    for i, a in enumerate(switch_ids):
        for b in switch_ids[i + 1 :]:
            pa, pb = port_seeing(a, b), port_seeing(b, a)
            if pa is None and pb is None:
                continue
            between = False
            for x in switch_ids:
                if x in (a, b):
                    continue
                if pa is not None and port_seeing(a, x) == pa:
                    xa, xb = port_seeing(x, a), port_seeing(x, b)
                    if xa is not None and xb is not None and xa != xb:
                        between = True
                        break
            if not between:
                key = tuple(sorted((f"d{a}", f"d{b}")))
                if key not in g.edges:
                    g.add_edge(f"d{a}", f"d{b}", kind="fdb", a_port=pa, b_port=pb)
                placed.update({a, b})

    # 2b. End devices: the edge port where each MAC is learned.
    candidates: dict[str, list[tuple[int, str, int]]] = defaultdict(list)
    for (sid, port), macs in port_macs.items():
        if (sid, port) in uplinks:
            continue
        for m in macs:
            if m in switch_macs and switch_macs[m] == sid:
                continue
            candidates[m].append((sid, port, len(macs)))
    edge_ports: dict[tuple[int, str], list[dict[str, Any]]] = defaultdict(list)
    for m, cands in candidates.items():
        d = by_mac.get(m)
        if d is None or d["id"] in placed and d["id"] not in switch_ids:
            continue
        if d["id"] in switch_ids:
            continue
        sid, port, _n = min(cands, key=lambda c: c[2])
        edge_ports[(sid, port)].append(d)

    snap_by_id = {s["device_id"]: s["snapshot"] for s in snaps}
    for (sid, port), devs in edge_ports.items():
        snap = snap_by_id[sid]
        speed = port_speed(snap, port)
        vlan = (snap.get("port_vlan") or {}).get(port)
        if len(devs) == 1:
            g.add_edge(f"d{sid}", f"d{devs[0]['id']}", kind="fdb", a_port=port, speed=speed, vlan=vlan)
            placed.add(devs[0]["id"])
            continue
        aps = [d for d in devs if d.get("device_type") == "access_point"]
        hosts = [d for d in devs if d.get("device_type") in HOSTS]
        guests = [d for d in devs if d.get("device_type") in GUESTS]
        if aps:
            hub = aps[0]
            g.add_edge(f"d{sid}", f"d{hub['id']}", kind="fdb", a_port=port, speed=speed, vlan=vlan)
            hub_id = f"d{hub['id']}"
            rest = [d for d in devs if d is not hub]
            via = "inferred"
        elif len(hosts) == 1 and len(guests) == len(devs) - 1:
            hub = hosts[0]
            g.add_edge(f"d{sid}", f"d{hub['id']}", kind="fdb", a_port=port, speed=speed, vlan=vlan)
            hub_id = f"d{hub['id']}"
            rest = guests
            via = "virtual"
        else:
            sw_label = (snap.get("sys") or {}).get("name") or dev_by_id[sid].get("display_name") or "switch"
            hub_id = f"x:sw:{sid}:{port}"
            g.add_node(hub_id, kind="inferred", label=f"Unmanaged switch ({sw_label} {port})",
                       device_type="switch", infra=True)
            g.add_edge(f"d{sid}", hub_id, kind="inferred", a_port=port, speed=speed, vlan=vlan)
            rest = devs
            via = "inferred"
        placed.add(int(hub_id[1:]) if hub_id.startswith("d") else -1)
        for d in rest:
            g.add_edge(hub_id, f"d{d['id']}", kind=via)
            placed.add(d["id"])

    # 3. The host running Identifiarr learns its own switch port passively via LLDP/CDP.
    if self_neighbor and self_device_id in dev_by_id:
        remote = resolve(self_neighbor.get("chassis_id"), None, self_neighbor.get("sys_name"))
        if remote and remote["id"] != self_device_id:
            g.add_edge(f"d{remote['id']}", f"d{self_device_id}", kind="lldp",
                       a_port=self_neighbor.get("port_descr") or self_neighbor.get("port_id"))
            placed.add(self_device_id)

    # 4. Manual links always win.
    for link in manual_links or []:
        a, b = link["src_device_id"], link["dst_device_id"]
        if a in dev_by_id and b in dev_by_id:
            g.add_edge(f"d{a}", f"d{b}", kind="manual", a_port=link.get("src_port"), b_port=link.get("dst_port"))
            placed.add(b)
            placed.add(a)

    # 5. Gateways and VLAN clouds
    gws = gateways(devices, networks)
    gw_ids = set(gws.values())
    for gid in gw_ids:
        g.add_edge("internet", f"d{gid}", kind="gateway")
        g.nodes[f"d{gid}"]["infra"] = True
        g.nodes[f"d{gid}"]["gateway"] = True
    net_by_id = {n["id"]: n for n in networks}
    connected = _connected_to(g, "internet")
    for d in devices:
        nid = f"d{d['id']}"
        if nid in connected or d["id"] in gw_ids:
            continue
        if d["id"] in placed and _component_has_infra(g, nid):
            continue
        net = net_by_id.get(d.get("network_id"))
        cloud = f"vlan:{net['id']}" if net else "vlan:none"
        if cloud not in g.nodes:
            g.add_node(cloud, kind="vlan", label=(net["name"] if net else "Other devices"),
                       cidr=net.get("cidr") if net else None, vlan_id=net.get("vlan_id") if net else None,
                       color=net.get("color") if net else "#64748b", infra=True, network_id=net["id"] if net else None)
            parent = f"d{gws[net['id']]}" if net and net["id"] in gws else "internet"
            g.add_edge(parent, cloud, kind="vlan")
        g.add_edge(cloud, nid, kind="vlan")

    # Attach any infra component not yet connected (e.g. switches whose uplink is unknown).
    connected = _connected_to(g, "internet")
    for nid, node in list(g.nodes.items()):
        if nid not in connected and node.get("infra"):
            net_id = node.get("network_id")
            parent = f"d{gws[net_id]}" if net_id in gws else "internet"
            g.add_edge(parent, nid, kind="inferred", unknown_path=True)
            connected |= _connected_to(g, nid)
    return g.to_dict()


def _connected_to(g: Graph, start: str) -> set[str]:
    adj: dict[str, set[str]] = defaultdict(set)
    for e in g.edges.values():
        adj[e["a"]].add(e["b"])
        adj[e["b"]].add(e["a"])
    seen = {start}
    stack = [start]
    while stack:
        cur = stack.pop()
        for nb in adj[cur]:
            if nb not in seen:
                seen.add(nb)
                stack.append(nb)
    return seen


def _component_has_infra(g: Graph, nid: str) -> bool:
    return any(g.nodes.get(n, {}).get("infra") for n in _connected_to(g, nid) if n != nid)


def build_logical(devices: list[dict[str, Any]], networks: list[dict[str, Any]]) -> dict[str, Any]:
    g = Graph()
    g.add_node("internet", kind="internet", label="Internet", device_type="internet", infra=True)
    gws = gateways(devices, networks)
    for d in devices:
        g.add_node(f"d{d['id']}", **_dnode(d))
    for gid in set(gws.values()):
        g.add_edge("internet", f"d{gid}", kind="gateway")
        g.nodes[f"d{gid}"]["gateway"] = True
        g.nodes[f"d{gid}"]["infra"] = True
    for n in networks:
        cloud = f"vlan:{n['id']}"
        g.add_node(cloud, kind="vlan", label=n["name"], cidr=n.get("cidr"), vlan_id=n.get("vlan_id"),
                   color=n.get("color"), infra=True, network_id=n["id"])
        g.add_edge(f"d{gws[n['id']]}" if n["id"] in gws else "internet", cloud, kind="vlan")
    gw_ids = set(gws.values())
    for d in devices:
        if d["id"] in gw_ids:
            continue
        cloud = f"vlan:{d['network_id']}" if d.get("network_id") in {n["id"] for n in networks} else "vlan:none"
        if cloud == "vlan:none" and cloud not in g.nodes:
            g.add_node(cloud, kind="vlan", label="Other devices", color="#64748b", infra=True)
            g.add_edge("internet", cloud, kind="vlan")
        g.add_edge(cloud, f"d{d['id']}", kind="vlan")
    return g.to_dict()
