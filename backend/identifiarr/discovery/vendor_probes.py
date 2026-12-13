"""Vendor-specific discovery protocols that reveal exact make/model.

Broadcast/multicast "who's there?" protocols (run per L2 network):
  TP-Link Kasa, Tuya (passive), Xiaomi miio, LIFX, Yeelight, Ubiquiti, Hikvision SADP, WS-Discovery.
HTTP info endpoints (run per device when the right port is open):
  Roku ECP, Google Cast, Shelly, WLED, Philips Hue, Sonos, Samsung Tizen TV.

Every parser returns a dict shaped like
  {"protocol", "vendor", "model", "name", "device_type", "firmware", "os"} (missing keys omitted).
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import socket
import struct
import uuid
import xml.etree.ElementTree as ET
from collections.abc import Callable
from typing import Any

import httpx
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .udp import open_endpoint

log = logging.getLogger(__name__)


def _clean(d: dict[str, Any]) -> dict[str, Any]:
    return {k: (v.strip() if isinstance(v, str) else v) for k, v in d.items() if v not in (None, "", [], {})}


# ---------------------------------------------------------------- TP-Link Kasa
def kasa_encrypt(data: bytes) -> bytes:
    key, out = 171, bytearray()
    for b in data:
        key = key ^ b
        out.append(key)
    return bytes(out)


def kasa_decrypt(data: bytes) -> bytes:
    key, out = 171, bytearray()
    for b in data:
        out.append(key ^ b)
        key = b
    return bytes(out)


KASA_QUERY = kasa_encrypt(b'{"system":{"get_sysinfo":{}}}')


def parse_kasa(data: bytes) -> dict[str, Any] | None:
    try:
        info = json.loads(kasa_decrypt(data))["system"]["get_sysinfo"]
    except (ValueError, KeyError, TypeError):
        return None
    t = (info.get("type") or info.get("mic_type") or "").upper()
    dtype = "light" if "BULB" in t or "LIGHT" in t else "plug" if "PLUG" in t or "SWITCH" in t else "iot"
    model = info.get("model", "").split("(")[0]
    return _clean({"protocol": "kasa", "vendor": "TP-Link", "model": f"Kasa {model}".strip(),
                   "name": info.get("alias"), "device_type": dtype, "firmware": info.get("sw_ver"),
                   "mac": info.get("mac") or info.get("mic_mac")})


# ---------------------------------------------------------------------- Tuya
_TUYA_KEY = hashlib.md5(b"yGAdlopoPVldABfn").digest()


def parse_tuya(data: bytes) -> dict[str, Any] | None:
    if len(data) < 28 or data[:4] != b"\x00\x00\x55\xaa":
        return None
    payload = data[20:-8]
    try:
        text = payload.decode()
        if not text.lstrip().startswith("{"):
            raise UnicodeDecodeError("x", b"", 0, 1, "encrypted")
    except UnicodeDecodeError:
        dec = Cipher(algorithms.AES(_TUYA_KEY), modes.ECB()).decryptor()
        raw = dec.update(payload) + dec.finalize()
        raw = raw[: -raw[-1]] if raw and raw[-1] <= 16 else raw
        text = raw.decode("utf-8", "replace")
    try:
        info = json.loads(text[text.index("{"):])
    except ValueError:
        return None
    return _clean({"protocol": "tuya", "vendor": "Tuya", "device_type": "iot", "ip": info.get("ip"),
                   "model": f"Tuya ({info.get('productKey')})" if info.get("productKey") else None,
                   "firmware": info.get("version")})


# --------------------------------------------------------------- Xiaomi miio
MIIO_HELLO = bytes.fromhex("21310020" + "ff" * 28)


def parse_miio(data: bytes) -> dict[str, Any] | None:
    if len(data) < 32 or data[:2] != b"\x21\x31":
        return None
    dev_id = struct.unpack(">I", data[8:12])[0]
    return {"protocol": "miio", "vendor": "Xiaomi", "device_type": "iot", "model": f"Xiaomi Mi Home device ({dev_id})"}


# ----------------------------------------------------------------------- LIFX
LIFX_GETSERVICE = struct.pack("<HHI", 36, 0x3400, 0x1D1D1D1D) + b"\0" * 8 + b"\0" * 6 + b"\x00\x00" + b"\0" * 8 + \
    struct.pack("<HH", 2, 0)


def parse_lifx(data: bytes) -> dict[str, Any] | None:
    if len(data) < 36 or struct.unpack("<H", data[32:34])[0] != 3:
        return None
    mac = ":".join(f"{b:02X}" for b in data[8:14])
    return {"protocol": "lifx", "vendor": "LIFX", "device_type": "light", "model": "LIFX bulb", "mac": mac}


# ------------------------------------------------------------------- Yeelight
YEELIGHT_SEARCH = b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1982\r\nMAN: "ssdp:discover"\r\nST: wifi_bulb\r\n\r\n'


def parse_yeelight(data: bytes) -> dict[str, Any] | None:
    text = data.decode("utf-8", "replace")
    if "yeelight" not in text.lower():
        return None
    h = {k.strip().lower(): v.strip() for k, v in (line.split(":", 1) for line in text.split("\r\n") if ":" in line)}
    return _clean({"protocol": "yeelight", "vendor": "Yeelight", "device_type": "light",
                   "model": f"Yeelight {h.get('model', '')}".strip(), "name": h.get("name"), "firmware": h.get("fw_ver")})


# ------------------------------------------------------------------ Ubiquiti
UBNT_DISCOVER = b"\x01\x00\x00\x00"


def parse_ubnt(data: bytes) -> dict[str, Any] | None:
    if len(data) < 4 or data[0] not in (1, 2):
        return None
    out: dict[str, Any] = {"protocol": "ubiquiti", "vendor": "Ubiquiti"}
    i = 4
    while i + 3 <= len(data):
        t, ln = data[i], struct.unpack(">H", data[i + 1:i + 3])[0]
        v = data[i + 3:i + 3 + ln]
        i += 3 + ln
        if t == 0x01 and ln == 6:
            out["mac"] = ":".join(f"{b:02X}" for b in v)
        elif t == 0x03:
            out["firmware"] = v.decode("utf-8", "replace")
        elif t == 0x0B:
            out["name"] = v.decode("utf-8", "replace")
        elif t in (0x0C, 0x14, 0x15):
            out["model"] = v.decode("utf-8", "replace")
    if "model" not in out and "firmware" not in out:
        return None
    m = (out.get("model", "") + " " + out.get("firmware", "")).upper()
    out["device_type"] = ("switch" if re.search(r"\bUS|USW|ES-|EDGESWITCH", m) else
                          "router" if re.search(r"UDM|USG|UXG|UCG|ER-|EDGEROUTER|UDR", m) else
                          "camera" if re.search(r"UVC|G[345]|AI ", m) else "access_point")
    out["model"] = f"Ubiquiti {out.get('model', '')}".strip()
    return _clean(out)


# ---------------------------------------------------------- Hikvision SADP
def sadp_probe() -> bytes:
    return (f'<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>{str(uuid.uuid4()).upper()}</Uuid>'
            "<Types>inquiry</Types></Probe>").encode()


def parse_sadp(data: bytes) -> dict[str, Any] | None:
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        return None
    if root.tag != "ProbeMatch":
        return None
    g = lambda t: (root.findtext(t) or "").strip()  # noqa: E731
    desc = g("DeviceDescription") or g("DeviceType")
    dtype = "nvr" if re.search(r"NVR|DVR|HVR|^DS-[789]\d{3}|^iDS-[789]", desc, re.I) else "camera"
    return _clean({"protocol": "sadp", "vendor": "Hikvision", "model": desc, "device_type": dtype,
                   "firmware": g("SoftwareVersion"), "mac": g("MAC").replace("-", ":").upper() or None,
                   "ip": g("IPv4Address")})


# ------------------------------------------------------------- WS-Discovery
def wsd_probe() -> bytes:
    mid = uuid.uuid4()
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
        'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery">'
        f"<e:Header><w:MessageID>uuid:{mid}</w:MessageID>"
        "<w:To e:mustUnderstand=\"true\">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>"
        "<w:Action e:mustUnderstand=\"true\">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>"
        "</e:Header><e:Body><d:Probe/></e:Body></e:Envelope>"
    ).encode()


def parse_wsd(data: bytes) -> dict[str, Any] | None:
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        return None
    texts: dict[str, str] = {}
    for el in root.iter():
        tag = el.tag.split("}")[-1]
        if tag in ("Types", "Scopes", "XAddrs") and el.text:
            texts[tag] = texts.get(tag, "") + " " + el.text.strip()
    if not texts:
        return None
    types, scopes = texts.get("Types", ""), texts.get("Scopes", "")
    out: dict[str, Any] = {"protocol": "ws-discovery", "wsd_types": types.strip()}
    if re.search(r"NetworkVideoTransmitter", types, re.I) or "onvif://" in scopes:
        out["device_type"] = "camera"
    elif re.search(r"Print|Scan", types, re.I):
        out["device_type"] = "printer"
    elif re.search(r"pub:Computer|Computer", types):
        out["device_type"] = "desktop"
        out["os"] = "Windows"
    for scope in scopes.split():
        m = re.match(r"onvif://www\.onvif\.org/(hardware|name|mac|type)/(.+)", scope)
        if m:
            key, val = m.group(1), re.sub(r"%20", " ", m.group(2))
            if key == "hardware":
                out["model"] = val
            elif key == "name":
                out["name"] = val
                out.setdefault("vendor", val.split()[0] if val else None)
            elif key == "type" and val.lower() in ("nvr", "network_video_recorder"):
                out["device_type"] = "nvr"
    return _clean(out)


# ------------------------------------------------------------- broadcast sweep
BROADCAST_PROBES: list[tuple[str, int, bytes | Callable[[], bytes], Callable[[bytes], dict | None], bool]] = [
    # name, port, payload, parser, multicast?
    ("kasa", 9999, KASA_QUERY, parse_kasa, False),
    ("miio", 54321, MIIO_HELLO, parse_miio, False),
    ("lifx", 56700, LIFX_GETSERVICE, parse_lifx, False),
    ("ubiquiti", 10001, UBNT_DISCOVER, parse_ubnt, False),
    ("yeelight", 1982, YEELIGHT_SEARCH, parse_yeelight, True),
    ("sadp", 37020, sadp_probe, parse_sadp, True),
    ("ws-discovery", 3702, wsd_probe, parse_wsd, True),
]


async def _broadcast_one(bind_ip: str | None, dest: str, port: int, payload: bytes,
                         parser: Callable[[bytes], dict | None], wait: float) -> dict[str, dict]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    if bind_ip:
        try:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(bind_ip))
            sock.bind((bind_ip, 0))
        except OSError:
            pass
    sock.setblocking(False)
    transport, proto = await open_endpoint(sock)
    found: dict[str, dict] = {}
    loop = asyncio.get_running_loop()
    try:
        for _ in range(2):
            try:
                transport.sendto(payload, (dest, port))
            except OSError:
                pass
        end = loop.time() + wait
        while (remaining := end - loop.time()) > 0:
            try:
                data, (ip, _p) = await asyncio.wait_for(proto.queue.get(), remaining)
            except asyncio.TimeoutError:
                break
            try:
                parsed = parser(data)
            except Exception:  # malformed vendor replies are common
                parsed = None
            if parsed:
                found[parsed.pop("ip", None) or ip] = parsed
    finally:
        transport.close()
    return found


async def listen_tuya(wait: float = 7.0) -> dict[str, dict]:
    """Tuya devices broadcast themselves every ~5s on UDP 6666/6667."""
    found: dict[str, dict] = {}
    socks = []
    for port in (6666, 6667):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            s.bind(("", port))
        except OSError:
            s.close()
            continue
        s.setblocking(False)
        socks.append(await open_endpoint(s))
    if not socks:
        return found
    loop = asyncio.get_running_loop()
    end = loop.time() + wait

    async def drain(proto):
        while (remaining := end - loop.time()) > 0:
            try:
                data, (ip, _p) = await asyncio.wait_for(proto.queue.get(), remaining)
            except asyncio.TimeoutError:
                return
            parsed = parse_tuya(data)
            if parsed:
                found[parsed.pop("ip", None) or ip] = parsed

    try:
        await asyncio.gather(*(drain(p) for _t, p in socks))
    finally:
        for t, _p in socks:
            t.close()
    return found


async def broadcast_sweep(networks: list[tuple[str | None, str]], wait: float = 3.0) -> dict[str, list[dict]]:
    """networks: [(local_ip, broadcast_address)]. Returns {ip: [vendor info, ...]}."""
    tasks = []
    for bind_ip, bcast in networks or [(None, "255.255.255.255")]:
        for _name, port, payload, parser, multicast in BROADCAST_PROBES:
            data = payload() if callable(payload) else payload
            dest = "239.255.255.250" if multicast else bcast
            tasks.append(_broadcast_one(bind_ip, dest, port, data, parser, wait))
    tasks.append(listen_tuya(wait + 4))
    results: dict[str, list[dict]] = {}
    for part in await asyncio.gather(*tasks, return_exceptions=True):
        if isinstance(part, dict):
            for ip, info in part.items():
                results.setdefault(ip, []).append(info)
    return results


# ---------------------------------------------------------------- HTTP endpoints
def parse_roku(xml: bytes) -> dict[str, Any] | None:
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return None
    g = lambda t: (root.findtext(t) or "").strip()  # noqa: E731
    if root.tag != "device-info":
        return None
    return _clean({"protocol": "roku", "vendor": g("vendor-name") or "Roku", "model": g("model-name"),
                   "name": g("user-device-name") or g("friendly-device-name"),
                   "device_type": "tv" if g("is-tv") == "true" else "streaming", "os": "Roku OS",
                   "firmware": g("software-version")})


def parse_cast(data: dict[str, Any]) -> dict[str, Any] | None:
    info = data.get("device_info") or {}
    model = info.get("model_name") or data.get("model_name")
    if not model and not data.get("name"):
        return None
    dtype = ("smart_speaker" if re.search(r"home|nest (mini|audio)|speaker", model or "", re.I)
             else "tv" if re.search(r"tv|bravia|shield|vizio", model or "", re.I) else "streaming")
    return _clean({"protocol": "googlecast", "vendor": info.get("manufacturer") or "Google", "model": model,
                   "name": data.get("name"), "device_type": dtype, "firmware": data.get("cast_build_revision")})


def parse_shelly(data: dict[str, Any]) -> dict[str, Any] | None:
    model = data.get("model") or data.get("type") or data.get("app")
    if not model or not ("mac" in data or "gen" in data or "fw" in data or "ver" in data):
        return None
    return _clean({"protocol": "shelly", "vendor": "Shelly", "model": f"Shelly {data.get('app') or model}",
                   "name": data.get("name"), "device_type": "light" if "dim" in str(model).lower() or "bulb" in str(model).lower() else "plug",
                   "firmware": data.get("fw") or data.get("ver"), "mac": data.get("mac")})


def parse_wled(data: dict[str, Any]) -> dict[str, Any] | None:
    if data.get("brand") != "WLED" and "leds" not in data:
        return None
    return _clean({"protocol": "wled", "vendor": "WLED", "model": f"WLED on {data.get('arch', 'ESP')}",
                   "name": data.get("name"), "device_type": "light", "os": "WLED", "firmware": data.get("ver")})


def parse_hue(data: dict[str, Any]) -> dict[str, Any] | None:
    if "bridgeid" not in data and "modelid" not in data:
        return None
    return _clean({"protocol": "hue", "vendor": "Philips Hue", "model": f"Hue Bridge {data.get('modelid', '')}".strip(),
                   "name": data.get("name"), "device_type": "hub", "firmware": data.get("swversion")})


def parse_samsung(data: dict[str, Any]) -> dict[str, Any] | None:
    dev = data.get("device") or {}
    if not dev:
        return None
    return _clean({"protocol": "samsung-tv", "vendor": "Samsung", "model": dev.get("modelName"),
                   "name": dev.get("name"), "device_type": "tv", "os": dev.get("OS") or "Tizen",
                   "firmware": dev.get("firmwareVersion")})


def parse_sonos(xml: bytes) -> dict[str, Any] | None:
    text = xml.decode("utf-8", "replace")
    if "sonos" not in text.lower():
        return None
    model = re.search(r"<modelName>([^<]+)</modelName>", text)
    name = re.search(r"<roomName>([^<]+)</roomName>", text)
    return _clean({"protocol": "sonos", "vendor": "Sonos", "model": model.group(1) if model else None,
                   "name": name.group(1) if name else None, "device_type": "speaker"})


# (port, path, parser, is_json, required_open_port)
HTTP_ENDPOINTS: list[tuple[int, str, Callable[[Any], dict | None], bool]] = [
    (8060, "/query/device-info", parse_roku, False),
    (8008, "/setup/eureka_info?params=name,device_info,build_info", parse_cast, True),
    (80, "/shelly", parse_shelly, True),
    (80, "/json/info", parse_wled, True),
    (80, "/api/config", parse_hue, True),
    (1400, "/xml/device_description.xml", parse_sonos, False),
    (8001, "/api/v2/", parse_samsung, True),
]


async def _port_open(ip: str, port: int, timeout: float = 0.8) -> bool:
    try:
        _r, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return False
    w.close()
    return True


async def probe_http_endpoints(ip: str, open_ports: set[int] | None = None, timeout: float = 3.0) -> list[dict]:
    """Try vendor info endpoints. Ports not already known open get a quick connect check
    (quick nmap scans don't cover 8060/8008/1400/8001)."""
    found: list[dict] = []
    known = set(open_ports or ())
    candidates = {p for p, *_ in HTTP_ENDPOINTS} - known
    checks = await asyncio.gather(*(_port_open(ip, p) for p in candidates))
    known |= {p for p, ok in zip(candidates, checks) if ok}
    async with httpx.AsyncClient(timeout=timeout, verify=False, follow_redirects=False, trust_env=False) as client:
        for port, path, parser, is_json in HTTP_ENDPOINTS:
            if port not in known:
                continue
            try:
                r = await client.get(f"http://{ip}:{port}{path}")
                if r.status_code != 200:
                    continue
                payload = r.json() if is_json else r.content
                if is_json and not isinstance(payload, dict):
                    continue
                parsed = parser(payload)
            except (httpx.HTTPError, ValueError, OSError):
                continue
            if parsed:
                found.append(parsed)
    return found
