from identifiarr.topology.builder import build_logical, build_physical


def mac(n: int) -> str:
    return f"00:00:00:00:00:{n:02X}"


def dev(i, t="desktop", ip=None, **kw):
    return {"id": i, "mac": mac(i), "ip": ip or f"192.168.1.{i}", "device_type": t, "network_id": 1,
            "display_name": f"dev{i}", "online": True, **kw}


DEVICES = [
    dev(1, "router", ip="192.168.1.1"),
    dev(2, "switch"), dev(3, "switch"),
    dev(10), dev(11), dev(12, "phone"), dev(13, "phone"),
    dev(14, "access_point"), dev(15, "phone"),
    dev(16, "hypervisor"), dev(17, "vm"), dev(18, "vm"),
    dev(19, "tv"),  # not placed anywhere -> VLAN cloud
]
NETWORKS = [{"id": 1, "name": "LAN", "cidr": "192.168.1.0/24", "gateway": "192.168.1.1", "vlan_id": None, "color": "#fff"}]


def fdb(entries):
    return [{"mac": mac(m), "port": p} for m, p in entries]


SNAPSHOTS = [
    {"device_id": 2, "snapshot": {"sys": {"name": "core"}, "chassis_mac": mac(2), "fdb": fdb([
        (1, "p1"), (10, "p3"), (3, "p24"), (11, "p24"), (12, "p24"), (13, "p24"), (14, "p24"), (15, "p24"),
        (16, "p9"), (17, "p9"), (18, "p9"),
    ])}},
    {"device_id": 3, "snapshot": {"sys": {"name": "edge"}, "chassis_mac": mac(3), "fdb": fdb([
        (1, "g1"), (2, "g1"), (10, "g1"), (11, "g5"), (12, "g7"), (13, "g7"), (14, "g8"), (15, "g8"),
    ])}},
]


def edges(graph):
    return {(e["source"], e["target"]): e for e in graph["edges"]}


def test_physical_placement():
    g = build_physical(DEVICES, NETWORKS, SNAPSHOTS)
    e = edges(g)
    assert ("internet", "d1") in e
    assert ("d1", "d2") in e and e[("d1", "d2")]["target_port"] == "p1"
    assert ("d2", "d3") in e and e[("d2", "d3")]["source_port"] == "p24"
    assert e[("d2", "d10")]["source_port"] == "p3"
    assert e[("d3", "d11")]["source_port"] == "g5"
    # two phones on one port -> unmanaged switch
    hub = "x:sw:3:g7"
    assert (("d3", hub) in e) and ((hub, "d12") in e) and ((hub, "d13") in e)
    # AP absorbs its wireless client
    assert ("d3", "d14") in e and ("d14", "d15") in e
    # VMs hang off the hypervisor
    assert ("d2", "d16") in e and ("d16", "d17") in e and ("d16", "d18") in e
    # unplaced device goes to VLAN cloud under the gateway
    assert ("d1", "vlan:1") in e and ("vlan:1", "d19") in e
    assert not any(x["redundant"] for x in g["edges"])


def test_lldp_links():
    snaps = [{"device_id": 2, "snapshot": {"chassis_mac": mac(2), "fdb": [], "lldp": [
        {"local_port": "p24", "remote_chassis": mac(3), "remote_port": "g1", "caps": ["bridge"]},
        {"local_port": "p20", "remote_sys_name": "mystery-ap", "remote_chassis": "aa:aa:aa:aa:aa:aa", "caps": ["wlan-ap"]},
    ]}}, {"device_id": 3, "snapshot": {"chassis_mac": mac(3), "fdb": []}}]
    g = build_physical(DEVICES, NETWORKS, snaps)
    e = edges(g)
    assert ("d2", "d3") in e and e[("d2", "d3")]["kind"] == "lldp"
    assert e[("d2", "d3")]["target_port"] == "g1"
    node = next(n for n in g["nodes"] if n["id"] == "x:lldp:mystery-ap")
    assert node["device_type"] == "access_point"


def test_logical():
    g = build_logical(DEVICES, NETWORKS)
    e = edges(g)
    assert ("internet", "d1") in e and ("d1", "vlan:1") in e and ("vlan:1", "d10") in e
