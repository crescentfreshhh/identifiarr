from identifiarr.fingerprint import oui
from identifiarr.fingerprint.engine import identify
from identifiarr.discovery.nmap_scan import parse_xml
from identifiarr.discovery.netbios import parse_nbstat
from identifiarr.security.cve import cpe22_to_23
from identifiarr.security.exposure import assess_service


def test_oui():
    assert oui.lookup("B8:27:EB:00:00:00").startswith("Raspberry Pi")
    assert oui.lookup("52:54:00:12:34:56") == "QEMU/KVM virtual NIC"
    assert oui.is_locally_administered("DA:A1:19:00:00:01")
    assert oui.normalize_mac("aabb.ccdd.eeff") == "AA:BB:CC:DD:EE:FF"


def test_iphone():
    i = identify("DA:A1:19:00:00:01", {"dhcp": {"hostname": "Janes-iPhone", "prl": "1,121,3,6,15,108,114,119,252"}},
                 [{"port": 62078, "protocol": "tcp"}])
    assert (i.device_type, i.vendor, i.os) == ("phone", "Apple", "iOS")
    assert i.confidence > 0.8


def test_windows_desktop():
    i = identify(None, {"dhcp": {"vendor_class": "MSFT 5.0", "hostname": "DESKTOP-ABC1234",
                                 "prl": "1,3,6,15,31,33,43,44,46,47,119,121,249,252"}})
    assert i.os.startswith("Windows") and i.device_type == "desktop"


def test_chromecast_and_printer():
    i = identify(None, {"mdns": {"services": ["_googlecast._tcp"], "txt": {"md": "Chromecast", "fn": "Living Room"}}})
    assert i.device_type == "streaming" and i.model == "Chromecast"
    i = identify(None, {"mdns": {"services": ["_ipp._tcp", "_printer._tcp"], "txt": {"ty": "Brother HL-L2350DW"}}})
    assert i.device_type == "printer" and "Brother" in (i.model or "")


def test_apple_model_and_homekit():
    i = identify(None, {"mdns": {"services": ["_airplay._tcp"], "txt": {"model": "AppleTV11,1"}}})
    assert i.device_type == "streaming" and i.os == "tvOS"
    i = identify(None, {"mdns": {"services": ["_hap._tcp"], "txt": {"ci": "8", "md": "Eve Energy"}}})
    assert i.device_type == "plug"


def test_unknown_prl_fuzzy():
    i = identify(None, {"dhcp": {"prl": "1,3,6,15,26,28,51,58,59,43,114,108,999"}})
    assert i.os and i.os.startswith("Android")


NMAP_XML = """<?xml version="1.0"?><nmaprun><host><status state="up"/>
<address addr="192.168.1.5" addrtype="ipv4"/><address addr="00:11:32:AA:BB:CC" addrtype="mac" vendor="Synology"/>
<ports><port protocol="tcp" portid="5001"><state state="open"/><service name="http" product="Synology DSM httpd"><cpe>cpe:/a:synology:diskstation_manager:7.2</cpe></service></port>
<port protocol="tcp" portid="23"><state state="open"/><service name="telnet"/></port>
<port protocol="tcp" portid="80"><state state="closed"/></port></ports>
<os><osmatch name="Linux 4.15 - 5.19" accuracy="96"><osclass type="general purpose" vendor="Linux" osfamily="Linux"/></osmatch></os>
</host></nmaprun>"""


def test_nmap_parse_and_exposure():
    [h] = parse_xml(NMAP_XML)
    assert h.mac_vendor == "Synology" and len(h.ports) == 2 and h.osmatch[0]["accuracy"] == 96
    i = identify(h.mac, {"nmap": {"osmatch": h.osmatch}}, h.ports)
    assert i.device_type == "nas" and i.vendor == "Synology"
    assert assess_service({"port": 23})[0] == "high"
    assert cpe22_to_23("cpe:/a:openbsd:openssh:8.2p1") == "cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*"
    assert cpe22_to_23("cpe:/a:openbsd:openssh") is None


def test_nbstat_parse():
    import struct
    names = [(b"WORKSTATION1   ", 0x00, 0x0400), (b"WORKGROUP      ", 0x00, 0x8400), (b"WORKSTATION1   ", 0x20, 0x0400)]
    body = bytes([len(names)]) + b"".join(n + bytes([s]) + struct.pack(">H", f) for n, s, f in names) + bytes.fromhex("aabbccddeeff")
    pkt = struct.pack(">HHHHHH", 1, 0x8400, 0, 1, 0, 0) + b"\xc0\x0c" + struct.pack(">HHIH", 0x21, 1, 0, len(body)) + body
    r = parse_nbstat(pkt)
    assert r["name"] == "WORKSTATION1" and r["workgroup"] == "WORKGROUP" and r["mac"] == "AA:BB:CC:DD:EE:FF"
    assert r["server_service"]


def test_generic_iot_supports_specific_type():
    obs = {"oui": {"vendor": "Espressif Inc."},
           "fingerbank": {"name": "Sonoff Basic", "path": ["Internet of Things (IoT)", "Smart Plug", "Sonoff Basic"],
                          "score": 73}}
    i = identify("A4:CF:12:AB:CD:01", obs)
    assert i.device_type == "plug" and i.field_confidence["device_type"] > 0.8
    assert identify("A4:CF:12:AB:CD:01", {"oui": {"vendor": "Espressif Inc."}}).device_type == "iot"
