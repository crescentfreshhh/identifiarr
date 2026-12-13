import asyncio
import json
import struct

import httpx
import pytest

from identifiarr.discovery import http_probe, os_hints, unicast_mdns, vendor_probes as vp
from identifiarr.fingerprint.engine import identify
from identifiarr.fingerprint.learned import extract, hostname_pattern, match
from identifiarr.integrations import fingerbank, pihole
from identifiarr.inventory import Sighting, record


# ----------------------------------------------------------------- vendor parsers
def test_kasa_roundtrip():
    payload = vp.kasa_encrypt(json.dumps({"system": {"get_sysinfo": {
        "model": "KL130(US)", "alias": "Desk lamp", "type": "IOT.SMARTBULB", "sw_ver": "1.8"}}}).encode())
    info = vp.parse_kasa(payload)
    assert info["device_type"] == "light" and info["model"] == "Kasa KL130" and info["name"] == "Desk lamp"


def test_tuya_plain_broadcast():
    body = json.dumps({"ip": "10.0.0.7", "gwId": "abc", "productKey": "keyx", "version": "3.3"}).encode()
    pkt = b"\x00\x00\x55\xaa" + b"\0" * 16 + body + b"\0" * 4 + b"\x00\x00\xaa\x55"
    info = vp.parse_tuya(pkt)
    assert info["vendor"] == "Tuya" and info["ip"] == "10.0.0.7"


def test_wsd_onvif_and_windows():
    cam = b"""<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery">
    <e:Body><d:ProbeMatches><d:ProbeMatch><d:Types>dn:NetworkVideoTransmitter</d:Types>
    <d:Scopes>onvif://www.onvif.org/hardware/DS-2CD2043G2 onvif://www.onvif.org/name/HIKVISION%20Cam</d:Scopes>
    </d:ProbeMatch></d:ProbeMatches></e:Body></e:Envelope>"""
    info = vp.parse_wsd(cam)
    assert info["device_type"] == "camera" and info["model"] == "DS-2CD2043G2" and info["vendor"] == "HIKVISION"
    pc = cam.replace(b"dn:NetworkVideoTransmitter", b"wsdp:Device pub:Computer").replace(b"onvif://", b"x://")
    assert vp.parse_wsd(pc)["os"] == "Windows"


def test_sadp_roku_cast_ubnt():
    sadp = b"<ProbeMatch><DeviceType>139</DeviceType><DeviceDescription>DS-7608NI-K2</DeviceDescription>" \
           b"<MAC>44-19-b6-00-00-01</MAC><IPv4Address>10.0.0.9</IPv4Address></ProbeMatch>"
    assert vp.parse_sadp(sadp)["device_type"] == "nvr"
    roku = b"<device-info><vendor-name>TCL</vendor-name><model-name>55R635</model-name><is-tv>true</is-tv></device-info>"
    r = vp.parse_roku(roku)
    assert r["device_type"] == "tv" and r["vendor"] == "TCL"
    cast = vp.parse_cast({"name": "Kitchen", "device_info": {"model_name": "Google Nest Mini", "manufacturer": "Google"}})
    assert cast["device_type"] == "smart_speaker"
    tlv = b"\x01\x00\x00\x00" + b"\x01\x00\x06" + bytes(6) + b"\x0c\x00\x04U6LR" + b"\x0b\x00\x03ap1"
    u = vp.parse_ubnt(tlv)
    assert u["model"] == "Ubiquiti U6LR" and u["device_type"] == "access_point"


# ---------------------------------------------------------------- other parsers
def test_http_parse_and_cert():
    page = b"<html><head><title>Synology&nbsp;DiskStation</title></head></html>"
    out = http_probe.parse_page(page, {"server": "nginx", "www-authenticate": 'Basic realm="DS920+"'})
    assert out["title"] == "Synology DiskStation" and out["realm"] == "DS920+"
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "UniFi"),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Ubiquiti Inc.")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    info = http_probe.parse_cert(cert.public_bytes(serialization.Encoding.DER))
    assert "UniFi" in info["cert_subject"] and info["cert_self_signed"]
    ident = identify(None, {"http": {**out, **info}})
    assert ident.vendor in ("Synology", "Ubiquiti")


def test_ntlm_challenge_parse():
    def av(i, s):
        b = s.encode("utf-16-le")
        return struct.pack("<HH", i, len(b)) + b
    ti = av(1, "DESKTOP-7Q") + av(4, "home.lan") + struct.pack("<HH", 0, 0)
    header = b"NTLMSSP\x00\x02\x00\x00\x00" + struct.pack("<HHI", 0, 0, 56) + struct.pack("<I", 0x02000000) \
        + bytes(16) + struct.pack("<HHI", len(ti), len(ti), 56) + bytes([10, 0]) + struct.pack("<H", 22631) + bytes(4)
    out = os_hints.parse_ntlm_challenge(b"junk" + header + ti)
    assert out["netbios_name"] == "DESKTOP-7Q" and out["os_build"] == 22631
    assert os_hints.windows_version(10, 0, 22631) == "Windows 11"
    assert os_hints.initial_ttl(117) == 128 and os_hints.initial_ttl(63) == 64


def test_unicast_mdns_parse():
    from scapy.layers.dns import DNS, DNSRR

    resp = DNS(qr=1, an=[
        DNSRR(rrname="_services._dns-sd._udp.local.", type="PTR", rdata="_airplay._tcp.local."),
        DNSRR(rrname="9.0.0.10.in-addr.arpa.", type="PTR", rdata="Living-Room.local."),
        DNSRR(rrname="Living Room._airplay._tcp.local.", type="TXT", rdata=[b"model=AppleTV11,1"]),
    ])
    out = unicast_mdns.parse_response(bytes(resp), "10.0.0.9")
    assert out["hostname"] == "Living-Room" and "_airplay._tcp" in out["services"]
    assert out["txt"]["model"] == "AppleTV11,1"


# ---------------------------------------------------------------- engine rules
def test_domain_ttl_snmp_fingerbank_rules():
    assert identify(None, {"pihole": {"domains": {"tuyaus.com": 40}}}).vendor == "Tuya"
    assert identify(None, {"pihole": {"domains": {"playstation.net": 10}}}).device_type == "game_console"
    assert identify(None, {"snmp": {"object_id": "1.3.6.1.4.1.318.1.3.27"}}).device_type == "ups"
    i = identify(None, {"fingerbank": {"name": "Roku", "path": ["Video Electronics", "Media Player", "Roku"],
                                       "score": 87}})
    assert i.device_type == "streaming"
    assert pihole.registrable("a2.tuyaus.com") == "tuyaus.com"
    assert pihole.registrable("x.bbc.co.uk") == "bbc.co.uk"
    assert fingerbank.oui_only("AA:BB:CC:DD:EE:FF") == "aa:bb:cc:00:00:00"


# ---------------------------------------------------------------- learned rules
def test_learned_matching():
    assert hostname_pattern("ESP_A1B2C3") == "esp_*"
    assert hostname_pattern("12345") is None
    a = extract("AA:BB:CC:00:00:01", "plug-01", {"dhcp": {"prl": "1,3,28,6"}}, [80, 6668])
    b = extract("AA:BB:CC:00:00:02", "plug-02", {"dhcp": {"prl": "1,3,28,6"}}, [80, 6668])
    m = match(b, [{"device_id": 1, "label": "Kitchen plug", "features": a, "values": {"device_type": "plug"}}])
    assert m and m[0]["values"]["device_type"] == "plug"
    # OUI alone is not enough
    c = extract("AA:BB:CC:00:00:03", None, {}, [])
    assert not match(c, [{"device_id": 1, "label": "x", "features": a, "values": {}}])


async def test_learning_api(authed):
    await authed.post("/api/networks", json={"name": "LAN", "cidr": "10.6.0.0/24"})
    a = await record(Sighting(source="dhcp", mac="AA:BB:CC:00:00:01", ip="10.6.0.11", hostname="smartplug-a1f3",
                              data={"prl": "1,3,6,12,15,28,42", "vendor_class": "udhcp 1.24.2"}))
    b = await record(Sighting(source="dhcp", mac="AA:BB:CC:00:00:02", ip="10.6.0.12", hostname="smartplug-77c2",
                              data={"prl": "1,3,6,12,15,28,42", "vendor_class": "udhcp 1.24.2"}))
    r = (await authed.patch(f"/api/devices/{a.id}", json={"user_type": "plug", "user_vendor": "Gosund"})).json()
    assert r["device_type"] == "plug" and [s["id"] for s in r["similar"]] == [b.id]
    import asyncio

    await asyncio.sleep(0.3)  # background re-identification
    other = (await authed.get(f"/api/devices/{b.id}")).json()
    assert other["device_type"] == "plug" and other["vendor"] == "Gosund"
    assert any(e["source"] == "learned" for e in other["evidence"])
    assert other["auto"]["device_type"] == "plug"  # auto, not a manual override
    sim = (await authed.get(f"/api/devices/{a.id}/similar")).json()
    assert [d["id"] for d in sim] == [b.id]


# ---------------------------------------------------------------- integrations
async def test_pihole_v6_and_fingerbank(monkeypatch):
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/api/auth" and req.method == "POST":
            return httpx.Response(200, json={"session": {"valid": True, "sid": "abc"}})
        if req.url.path == "/api/queries":
            assert req.headers["X-FTL-SID"] == "abc"
            return httpx.Response(200, json={"queries": [
                {"domain": "a1.tuyaus.com", "client": {"ip": "10.0.0.5"}},
                {"domain": "a2.tuyaus.com", "client": {"ip": "10.0.0.5"}},
                {"domain": "www.roku.com", "client": {"ip": "10.0.0.6"}},
            ]})
        if req.url.path == "/api/network/devices":
            return httpx.Response(200, json={"devices": [{"ips": [{"ip": "10.0.0.6", "name": "roku-tv"}]}]})
        if req.url.path == "/api/auth" and req.method == "DELETE":
            return httpx.Response(204)
        if req.url.host == "api.fingerbank.org":
            assert json.loads(req.content)["mac"] == "aa:bb:cc:00:00:00"
            return httpx.Response(200, json={"device": {"id": 33, "name": "Roku", "parents": [{"name": "Media Player"}]},
                                             "score": 87})
        return httpx.Response(404)

    real = httpx.AsyncClient

    def fake_client(*a, **kw):
        kw["transport"] = httpx.MockTransport(handler)
        return real(*a, **kw)

    monkeypatch.setattr(httpx, "AsyncClient", fake_client)
    res = await pihole.Pihole("http://pi.hole", "pw").fetch()
    assert res["version"] == 6 and res["clients"]["10.0.0.5"] == {"tuyaus.com": 2} and res["names"]["10.0.0.6"] == "roku-tv"
    fb = await fingerbank.interrogate("key", fingerbank.build_query("AA:BB:CC:DD:EE:FF", {"prl": "1,3"}, "roku"))
    assert fb["name"] == "Roku" and fb["path"] == ["Media Player", "Roku"]


@pytest.mark.parametrize("secret", ["pihole.password", "fingerbank.api_key"])
async def test_new_secrets_masked(authed, secret):
    r = await authed.put("/api/settings", json={secret: "hunter2"})
    assert r.json()[secret] == "••••••••"


async def test_fingerbank_pass_mac_only_and_caching(authed, monkeypatch):
    from identifiarr import settings_store
    from identifiarr.scheduler import scanner

    calls = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content)
        calls.append(body)
        if body.get("hostname") == "nomatch":
            return httpx.Response(404)
        return httpx.Response(200, json={"device": {"id": 1, "name": "Espressif ESP8266",
                                                    "parents": [{"name": "Internet of Things (IoT)"}]}, "score": 60})

    real = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: real(*a, **{**kw, "transport": httpx.MockTransport(handler)}))
    monkeypatch.setattr(asyncio, "sleep", _no_sleep)

    await authed.post("/api/networks", json={"name": "LAN", "cidr": "10.5.0.0/24"})
    await record(Sighting(source="arp", mac="A4:CF:12:00:00:01", ip="10.5.0.20"))           # MAC only
    await record(Sighting(source="arp", mac="A4:CF:12:00:00:02", ip="10.5.0.21", hostname="nomatch"))
    await record(Sighting(source="ping", ip="10.5.0.22"))                                     # no MAC

    await settings_store.update({"fingerbank.api_key": "k", "fingerbank.enabled": False})
    assert await scanner.fingerbank_pass() == 0 and not calls  # switch off -> nothing sent

    await settings_store.update({"fingerbank.enabled": True})
    assert await scanner.fingerbank_pass() == 2
    st = scanner.fingerbank_status
    assert (st["matched"], st["no_match"], st["skipped_no_mac"]) == (1, 1, 1)
    assert {"mac": "a4:cf:12:00:00:00"} in calls  # only the vendor prefix is sent

    n_calls = len(calls)
    assert await scanner.fingerbank_pass() == 0  # no-match is cached for 30 days; the match is now identified
    assert scanner.fingerbank_status["cached"] >= 1 and len(calls) == n_calls
    devs = (await authed.get("/api/devices")).json()
    esp = next(d for d in devs if d["mac"] == "A4:CF:12:00:00:01")
    assert esp["device_type"] == "iot"
    assert "fingerbank" in esp["sources"] and esp["fingerbank"]["state"] == "matched"
    assert esp["fingerbank"]["name"] == "Espressif ESP8266"
    nomatch = next(d for d in devs if d["mac"] == "A4:CF:12:00:00:02")
    assert nomatch["fingerbank"]["state"] == "no_match"
    assert next(d for d in devs if d["mac"] is None)["fingerbank"] is None
    detail = (await authed.get(f"/api/devices/{esp['id']}")).json()
    assert detail["fingerbank"]["state"] == "matched"
    assert any(e["source"] == "fingerbank" and e["field"] == "device_type" for e in detail["evidence"])


_real_sleep = asyncio.sleep


async def _no_sleep(*_a, **_k):
    await _real_sleep(0)


async def test_fingerbank_scope_and_private_macs(authed, monkeypatch):
    from identifiarr import settings_store
    from identifiarr.scheduler import scanner

    calls = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(json.loads(req.content))
        return httpx.Response(404)

    real = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: real(*a, **{**kw, "transport": httpx.MockTransport(handler)}))
    monkeypatch.setattr(asyncio, "sleep", _no_sleep)
    await authed.post("/api/networks", json={"name": "LAN", "cidr": "10.3.0.0/24"})
    # Well identified device (Raspberry Pi with DHCP) and two private-MAC IoT devices.
    await record(Sighting(source="dhcp", mac="B8:27:EB:00:00:01", ip="10.3.0.10", hostname="raspberrypi",
                          data={"prl": "1,28,2,3,15,6,119,12,44,47,26,121,42"}))
    await record(Sighting(source="dhcp", mac="DA:A1:19:00:00:02", ip="10.3.0.11", hostname="ESP_ABC123",
                          data={"prl": "1,3,28,6"}))
    await record(Sighting(source="arp", mac="DA:A1:19:00:00:03", ip="10.3.0.12"))  # private MAC, no clues

    await settings_store.update({"fingerbank.api_key": "k", "fingerbank.enabled": True, "fingerbank.scope": "unknown"})
    await scanner.fingerbank_pass()
    assert scanner.fingerbank_status["eligible"] < 3  # the Raspberry Pi is confidently identified

    calls.clear()
    await settings_store.update({"fingerbank.scope": "all"})
    await scanner.fingerbank_pass()
    st = scanner.fingerbank_status
    assert st["eligible"] == 3 and st["skipped_private"] == 1
    assert any(c.get("mac") == "b8:27:eb:00:00:00" for c in calls)
    priv = next(c for c in calls if c.get("hostname") == "ESP_ABC123")
    assert "mac" not in priv  # randomized MAC prefix is never sent
