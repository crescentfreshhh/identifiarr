"""Weighted-evidence fingerprint engine.

Every discovery source stores *observations* (raw facts) for a device. This
module turns those observations into *evidence* (field, value, weight, source,
reason), then merges evidence into a final identity with a confidence score and
a human-readable explanation of how the identification was reached.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import asdict, dataclass
from functools import lru_cache
from typing import Any

from . import signatures as sig
from .oui import is_locally_administered
from .types import OS_TYPE_HINTS

FIELDS = ("device_type", "vendor", "os", "model")


@dataclass
class Evidence:
    field: str
    value: str
    weight: float
    source: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Identity:
    device_type: str | None = None
    vendor: str | None = None
    os: str | None = None
    model: str | None = None
    confidence: float = 0.0
    field_confidence: dict[str, float] | None = None
    evidence: list[dict[str, Any]] | None = None


@lru_cache(maxsize=4096)
def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


def _apply(rules, text: str, source: str, label: str, out: list[Evidence]) -> None:
    for pattern, items in rules:
        m = _rx(pattern).search(text)
        if not m:
            continue
        for field, value, weight in items:
            if "{1}" in value and m.groups():
                value = value.replace("{1}", m.group(1))
            out.append(Evidence(field, value, weight, source, f"{label} '{text[:60]}' suggests {_label(field, value)}"))


def _label(field: str, value: str) -> str:
    if field == "device_type":
        from .types import DEVICE_TYPES

        label = DEVICE_TYPES.get(value, value)
        return f"{'an' if label[:1].lower() in 'aeiou' else 'a'} {label}"
    if field == "vendor":
        return f"made by {value}"
    if field == "os":
        return f"running {value}"
    return f"model {value}"


def _vendor_evidence(oui_vendor: str, out: list[Evidence]) -> None:
    matched = False
    for pattern, norm, items in sig.VENDOR_RULES:
        if _rx(pattern).search(oui_vendor):
            out.append(Evidence("vendor", norm or _tidy_vendor(oui_vendor), 0.55, "oui",
                                f"MAC prefix registered to {oui_vendor}"))
            for field, value, weight in items:
                out.append(Evidence(field, value, weight, "oui", f"{_tidy_vendor(oui_vendor)} hardware is usually {_label(field, value)}"
                                    if field == "device_type" else f"{_tidy_vendor(oui_vendor)} hardware usually runs {value}"))
            matched = True
            break
    if not matched:
        out.append(Evidence("vendor", _tidy_vendor(oui_vendor), 0.5, "oui", f"MAC prefix registered to {oui_vendor}"))


_SUFFIXES = re.compile(
    r"[,.]?\s+(inc|incorporated|corp|corporation|co|ltd|limited|llc|gmbh|ag|sa|bv|b\.v|s\.a|plc|"
    r"technologies|technology|electronics|communications|international|company|co\.,? ?ltd)\.?$",
    re.I,
)


def _tidy_vendor(v: str) -> str:
    v = v.strip()
    for _ in range(3):
        nv = _SUFFIXES.sub("", v).strip(" ,.")
        if nv == v:
            break
        v = nv
    return v[:64]


def _apple_model(model: str, source: str, out: list[Evidence]) -> None:
    for prefix, dtype, os_name in sig.APPLE_MODELS:
        if model.startswith(prefix):
            out.append(Evidence("device_type", dtype, 0.9, source, f"Apple model identifier {model}"))
            out.append(Evidence("os", os_name, 0.75, source, f"Apple model identifier {model}"))
            out.append(Evidence("vendor", "Apple", 0.9, source, f"Apple model identifier {model}"))
            out.append(Evidence("model", model, 0.85, source, "Reported by device over mDNS"))
            return


def evidence_from_observations(
    mac: str | None, obs: dict[str, dict[str, Any]], services: list[dict[str, Any]] | None = None
) -> list[Evidence]:
    """obs is {source: {key: value}}; services is a list of {port, protocol, name, product, version}."""
    out: list[Evidence] = []
    services = services or []

    # --- MAC / OUI --------------------------------------------------------
    is_self = bool(obs.get("self", {}).get("is_self"))
    if is_self:
        out.append(Evidence("device_type", "nas", 0.8, "self", "This is the server running Identifiarr"))
        out.append(Evidence("os", "Unraid", 0.4, "self", "Identifiarr is built for Unraid"))
    if mac and is_locally_administered(mac) and not mac.upper().startswith("02:42") and not is_self:
        out.append(Evidence("device_type", "phone", 0.2, "mac",
                            "Randomized (private) MAC address: typical of modern phones, tablets and laptops"))
    oui_vendor = obs.get("oui", {}).get("vendor")
    if oui_vendor:
        _vendor_evidence(oui_vendor, out)

    # --- Hostnames from every source -------------------------------------
    hostnames: dict[str, str] = {}
    for source, key in (("dhcp", "hostname"), ("mdns", "hostname"), ("netbios", "name"), ("dns", "ptr"),
                        ("snmp", "sys_name"), ("lldp", "sys_name"), ("user", "hostname"), ("llmnr", "name"),
                        ("smb", "netbios_name"), ("pihole", "hostname")):
        v = obs.get(source, {}).get(key)
        if v:
            hostnames[source] = str(v)
    seen_hosts: set[str] = set()
    for source, h in hostnames.items():
        short = h.split(".")[0]
        if short.lower() in seen_hosts:
            continue
        seen_hosts.add(short.lower())
        _apply(sig.HOSTNAME_RULES, short, source, "Hostname", out)

    # --- DHCP --------------------------------------------------------------
    dhcp = obs.get("dhcp", {})
    if dhcp.get("vendor_class"):
        _apply(sig.DHCP_VENDOR_CLASS, str(dhcp["vendor_class"]), "dhcp", "DHCP vendor class", out)
    prl = dhcp.get("prl")
    if prl:
        items = sig.DHCP_PRL.get(prl)
        if items:
            for field, value, weight in items:
                out.append(Evidence(field, value, weight, "dhcp", f"DHCP option 55 fingerprint {prl}"))
        else:
            best = _closest_prl(prl)
            if best:
                key, score = best
                for field, value, weight in sig.DHCP_PRL[key]:
                    out.append(Evidence(field, value, round(weight * score * 0.8, 3), "dhcp",
                                        f"DHCP option 55 fingerprint resembles {value} ({int(score * 100)}% similar)"))

    # --- mDNS -------------------------------------------------------------
    mdns = obs.get("mdns", {})
    for stype in mdns.get("services", []) or []:
        base = stype.rstrip(".").replace(".local", "")
        for field, value, weight in sig.MDNS_SERVICES.get(base, []):
            out.append(Evidence(field, value, weight, "mdns", f"Advertises {base} over mDNS"))
    txt: dict[str, str] = mdns.get("txt", {}) or {}
    model = txt.get("model") or txt.get("am") or txt.get("md")
    if model:
        if re.match(r"^(iPhone|iPad|iPod|MacBook|iMac|Macmini|MacPro|Mac\d|AppleTV|AudioAccessory|Watch)", model):
            _apple_model(model, "mdns", out)
        else:
            out.append(Evidence("model", model, 0.75, "mdns", "Model reported in mDNS TXT record"))
            _apply(sig.HOSTNAME_RULES, model, "mdns", "mDNS model", out)
            _apply(sig.PRODUCT_RULES, model, "mdns", "mDNS model", out)
    if txt.get("ci") and txt["ci"] in sig.HOMEKIT_CATEGORIES:
        out.append(Evidence("device_type", sig.HOMEKIT_CATEGORIES[txt["ci"]], 0.8, "mdns",
                            f"HomeKit accessory category {txt['ci']}"))
    for k in ("manufacturer", "mf", "usb_MFG", "vendor"):
        if txt.get(k):
            out.append(Evidence("vendor", _tidy_vendor(txt[k]), 0.7, "mdns", f"Manufacturer '{txt[k]}' in mDNS TXT"))
            break
    if txt.get("ty"):
        out.append(Evidence("model", txt["ty"], 0.7, "mdns", "Printer model from mDNS TXT"))
        out.append(Evidence("device_type", "printer", 0.6, "mdns", "Printer type record in mDNS TXT"))
    if txt.get("fn"):
        _apply(sig.HOSTNAME_RULES, txt["fn"], "mdns", "Friendly name", out)

    # --- SSDP / UPnP --------------------------------------------------------
    ssdp = obs.get("ssdp", {})
    if ssdp.get("manufacturer"):
        out.append(Evidence("vendor", _tidy_vendor(ssdp["manufacturer"]), 0.7, "ssdp",
                            f"UPnP description manufacturer '{ssdp['manufacturer']}'"))
        _apply(sig.PRODUCT_RULES, ssdp["manufacturer"], "ssdp", "UPnP manufacturer", out)
    if ssdp.get("model_name"):
        mn = ssdp["model_name"]
        if ssdp.get("model_number") and ssdp["model_number"] not in mn:
            mn = f"{mn} {ssdp['model_number']}"
        out.append(Evidence("model", mn, 0.75, "ssdp", "UPnP description model"))
        _apply(sig.PRODUCT_RULES, mn, "ssdp", "UPnP model", out)
        _apply(sig.HOSTNAME_RULES, mn, "ssdp", "UPnP model", out)
    if ssdp.get("device_type"):
        for frag, (dtype, w) in sig.UPNP_DEVICE_TYPES.items():
            if frag.lower() in ssdp["device_type"].lower():
                out.append(Evidence("device_type", dtype, w, "ssdp", f"UPnP device type {ssdp['device_type']}"))
                break
    if ssdp.get("server"):
        _apply(sig.PRODUCT_RULES, ssdp["server"], "ssdp", "SSDP server header", out)
        m = re.search(r"(Linux|Windows|Darwin|FreeBSD)[/ ]?([\w.\-]*)", ssdp["server"], re.I)
        if m:
            out.append(Evidence("os", {"darwin": "macOS"}.get(m.group(1).lower(), m.group(1).title()), 0.3,
                                "ssdp", f"SSDP server header '{ssdp['server']}'"))
    if ssdp.get("friendly_name"):
        _apply(sig.HOSTNAME_RULES, ssdp["friendly_name"], "ssdp", "UPnP friendly name", out)

    # --- nmap OS detection --------------------------------------------------
    nmap = obs.get("nmap", {})
    for i, match in enumerate(nmap.get("osmatch", [])[:3]):
        acc = float(match.get("accuracy", 0)) / 100.0
        w = acc * (0.85 if i == 0 else 0.4)
        if acc < 0.85:
            w *= 0.5
        out.append(Evidence("os", _simplify_nmap_os(match.get("name", "")), round(w, 3), "nmap",
                            f"nmap OS detection: {match.get('name')} ({match.get('accuracy')}%)"))
        for cls in (match.get("osclass", [])[:1] if i == 0 else []):
            ctype = sig.NMAP_DEVICE_CLASS.get(str(cls.get("type", "")).lower())
            if ctype:
                out.append(Evidence("device_type", ctype, round(w * 0.6, 3), "nmap",
                                    f"nmap classifies it as '{cls.get('type')}'"))
            if cls.get("vendor") and cls.get("vendor") not in ("Linux", "Microsoft", "Apple", "FreeBSD", "OpenBSD"):
                out.append(Evidence("vendor", cls["vendor"], round(w * 0.5, 3), "nmap",
                                    f"nmap OS vendor {cls['vendor']}"))
    if nmap.get("mac_vendor") and not oui_vendor:
        out.append(Evidence("vendor", _tidy_vendor(nmap["mac_vendor"]), 0.45, "nmap", "nmap MAC vendor"))

    # --- Open services -----------------------------------------------------
    for svc in services:
        port = int(svc.get("port", 0))
        for field, value, weight in sig.PORT_RULES.get(port, []):
            out.append(Evidence(field, value, weight, "ports", f"Port {port}/{svc.get('protocol', 'tcp')} is open"))
        banner = " ".join(str(svc.get(k) or "") for k in ("product", "version", "extrainfo")).strip()
        if banner:
            _apply(sig.PRODUCT_RULES, banner, "ports", f"Service on port {port}:", out)
        for cpe in svc.get("cpe") or []:
            if cpe.startswith("cpe:/o:"):
                parts = cpe.split(":")
                if len(parts) >= 4:
                    osname = f"{parts[2].replace('_', ' ').title()} {parts[3].replace('_', ' ').title()}".strip()
                    out.append(Evidence("os", _simplify_nmap_os(osname), 0.45, "ports", f"Service CPE {cpe}"))
    if len(services) >= 15:
        out.append(Evidence("device_type", "server", 0.3, "ports", f"{len(services)} open ports"))

    # --- SNMP / LLDP --------------------------------------------------------
    snmp = obs.get("snmp", {})
    if snmp.get("sys_descr"):
        d = snmp["sys_descr"]
        _apply(sig.PRODUCT_RULES, d, "snmp", "SNMP sysDescr", out)
        for pattern, label in (
            (r"cisco ios", "Cisco IOS"), (r"junos", "Junos"), (r"routeros", "RouterOS"),
            (r"edgeswitch|edgeos", "EdgeOS"), (r"procurve|arubaos", "ArubaOS"), (r"linux", "Linux"),
            (r"windows", "Windows"), (r"freebsd", "FreeBSD"), (r"jetstream|omada", "TP-Link JetStream"),
            (r"netgear", "Netgear"), (r"unifi|usw", "UniFi"), (r"synology", "Synology DSM"),
        ):
            if _rx(pattern).search(d):
                out.append(Evidence("os", label, 0.6, "snmp", f"SNMP sysDescr '{d[:80]}'"))
                break
    if snmp.get("bridge"):
        out.append(Evidence("device_type", "switch", 0.75, "snmp", "Exposes a bridge forwarding table over SNMP"))
    if snmp.get("role") in ("switch", "router", "access_point", "firewall"):
        out.append(Evidence("device_type", snmp["role"], 0.9, "snmp", "Configured as a managed SNMP device"))

    lldp = obs.get("lldp", {})
    for cap in lldp.get("capabilities", []) or []:
        hint = sig.LLDP_CAPS.get(str(cap).lower())
        if hint:
            out.append(Evidence("device_type", hint[0], hint[1], "lldp", f"LLDP capability '{cap}'"))
    if lldp.get("sys_descr"):
        _apply(sig.PRODUCT_RULES, lldp["sys_descr"], "lldp", "LLDP description", out)

    # --- NetBIOS ------------------------------------------------------------
    nb = obs.get("netbios", {})
    if nb.get("name"):
        out.append(Evidence("os", "Windows", 0.25, "netbios", "Responds to NetBIOS name queries"))
        if nb.get("server_service"):
            out.append(Evidence("device_type", "desktop", 0.15, "netbios", "Runs SMB file sharing"))

    # --- HTTP / TLS --------------------------------------------------------
    http = obs.get("http", {})
    for key, label in (("title", "Web page title"), ("server", "Web server header"), ("realm", "Login realm"),
                       ("generator", "Web page generator"), ("powered_by", "X-Powered-By header"),
                       ("cert_subject", "TLS certificate"), ("cert_issuer", "TLS certificate issuer")):
        text = http.get(key)
        if text:
            _apply(sig.HTTP_RULES, str(text), "http", label, out)
            _apply(sig.PRODUCT_RULES, str(text), "http", label, out)
    for name in http.get("cert_san") or []:
        _apply(sig.HOSTNAME_RULES, name.split(".")[0], "http", "Certificate name", out)

    # --- Vendor discovery protocols -----------------------------------------
    for proto, info in (obs.get("vendor") or {}).items():
        if not isinstance(info, dict):
            continue
        why = f"Answered the {proto} discovery protocol"
        if info.get("vendor"):
            out.append(Evidence("vendor", info["vendor"], 0.9, "vendor", why))
        if info.get("model"):
            out.append(Evidence("model", info["model"], 0.9, "vendor", f"{why} with model '{info['model']}'"))
        if info.get("device_type"):
            out.append(Evidence("device_type", info["device_type"], 0.85, "vendor", why))
        if info.get("os"):
            out.append(Evidence("os", info["os"], 0.7, "vendor", why))

    # --- TTL / SMB OS hints --------------------------------------------------
    ttl = obs.get("ttl", {}).get("initial")
    if ttl == 128:
        out.append(Evidence("os", "Windows", 0.3, "ttl", "Packets start with TTL 128, typical of Windows"))
    elif ttl == 255:
        out.append(Evidence("device_type", "router", 0.15, "ttl", "Packets start with TTL 255, typical of network gear"))
    smb = obs.get("smb", {})
    if smb.get("windows"):
        out.append(Evidence("os", smb["windows"], 0.9, "smb", f"SMB/NTLM handshake reports {smb['windows']} "
                                                              f"(build {smb.get('os_build')})"))
        if "Server" in smb["windows"] and smb.get("dns_domain"):
            out.append(Evidence("device_type", "server", 0.3, "smb", "Windows Server joined to a domain"))
    elif smb.get("dialect"):
        out.append(Evidence("os", "Linux", 0.3, "smb", "Runs Samba (SMB without a Windows build number)"))

    # --- SNMP enterprise -----------------------------------------------------
    oid = str(obs.get("snmp", {}).get("object_id") or "")
    m = re.match(r"^(?:1\.3\.6\.1\.4\.1|SNMPv2-SMI::enterprises)\.(\d+)", oid)
    if m and int(m.group(1)) in sig.SNMP_ENTERPRISES:
        ven, dtype = sig.SNMP_ENTERPRISES[int(m.group(1))]
        if ven != "Net-SNMP":
            out.append(Evidence("vendor", ven, 0.8, "snmp", f"SNMP object ID belongs to {ven}"))
        if dtype:
            out.append(Evidence("device_type", dtype, 0.6, "snmp", f"SNMP object ID belongs to {ven}"))

    # --- DNS domains (Pi-hole) -----------------------------------------------
    domains: dict[str, int] = obs.get("pihole", {}).get("domains") or {}
    if domains:
        seen_rules: set[str] = set()
        for domain, count in sorted(domains.items(), key=lambda kv: -kv[1]):
            for pattern, items in sig.DOMAIN_RULES:
                if pattern in seen_rules or not _rx(pattern).search(domain):
                    continue
                seen_rules.add(pattern)
                boost = 1.0 if count >= 5 else 0.85
                for field, value, weight in items:
                    out.append(Evidence(field, value, round(weight * boost, 3), "pihole",
                                        f"Looks up {domain} ({count}× recently): {_label(field, value)}"))

    # --- Fingerbank ------------------------------------------------------------
    fb = obs.get("fingerbank") or {}
    if fb.get("name"):
        score = min(max(float(fb.get("score") or 50) / 100, 0.3), 1.0)
        path = " / ".join(fb.get("path") or [fb["name"]])
        out.append(Evidence("model", fb["name"], round(0.7 * score, 3), "fingerbank", f"Fingerbank match: {path}"))
        for pattern, items in sig.FINGERBANK_PATH:
            if _rx(pattern).search(path):
                for field, value, weight in items:
                    out.append(Evidence(field, value, round(weight * score, 3), "fingerbank", f"Fingerbank: {path}"))
        _apply(sig.HOSTNAME_RULES, fb["name"], "fingerbank", "Fingerbank device", out)
        if fb.get("manufacturer"):
            out.append(Evidence("vendor", _tidy_vendor(fb["manufacturer"]), round(0.6 * score, 3), "fingerbank",
                                "Fingerbank manufacturer"))

    # --- Learned from your own labels ----------------------------------------
    for match in obs.get("learned", {}).get("matches") or []:
        why = f"Looks like '{match['label']}', which you identified ({', '.join(match['features'])} match)"
        w = round(min(0.95, 0.55 + 0.12 * len(match["features"])), 3)
        for field, value in (match.get("values") or {}).items():
            if value:
                out.append(Evidence(field, value, w, "learned", why))

    # --- Gateway -----------------------------------------------------------
    if obs.get("net", {}).get("is_gateway"):
        out.append(Evidence("device_type", "router", 0.9, "net", "Default gateway of its subnet"))

    # --- OS -> type hints (derived, low weight) ----------------------------
    os_vals = {e.value for e in out if e.field == "os"}
    for os_name in os_vals:
        for pattern, dtype, weight in OS_TYPE_HINTS:
            if _rx(pattern).search(os_name):
                out.append(Evidence("device_type", dtype, weight * 0.6, "inferred", f"{os_name} usually runs on {_label('device_type', dtype)}"))
                break

    return out


def _simplify_nmap_os(name: str) -> str:
    n = name.strip()
    rules = [
        (r"Microsoft Windows (Server )?(\d{4})", lambda m: f"Windows Server {m.group(2)}" if m.group(1) else f"Windows {m.group(2)}"),
        (r"Microsoft Windows (10|11|7|8\.1|8|XP|Vista)", lambda m: f"Windows {m.group(1)}"),
        (r"Apple (macOS|Mac OS X) ([\d.]+)", lambda m: f"macOS {m.group(2)}"),
        (r"Apple iOS ([\d.]+)", lambda m: f"iOS {m.group(1)}"),
        (r"Linux ([\d.]+)(?:\s*-\s*[\d.]+)?", lambda m: f"Linux {m.group(1)}"),
        (r"FreeBSD ([\d.]+)", lambda m: f"FreeBSD {m.group(1)}"),
    ]
    for pattern, fn in rules:
        m = re.search(pattern, n)
        if m:
            return fn(m)
    return n[:64]


def _prl_tokens(prl: str) -> list[str]:
    return [p for p in prl.split(",") if p]


def _closest_prl(prl: str) -> tuple[str, float] | None:
    a = _prl_tokens(prl)
    sa = set(a)
    best: tuple[str, float] | None = None
    for key in sig.DHCP_PRL:
        b = _prl_tokens(key)
        sb = set(b)
        jacc = len(sa & sb) / max(len(sa | sb), 1)
        # order similarity on the common prefix
        prefix = 0
        for x, y in zip(a, b):
            if x != y:
                break
            prefix += 1
        score = jacc * 0.75 + (prefix / max(len(a), len(b))) * 0.25
        if score >= 0.7 and (best is None or score > best[1]):
            best = (key, score)
    return best


def _norm(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.lower())


def resolve(evidence: list[Evidence]) -> Identity:
    """Merge evidence per field: the value with the most combined weight wins.

    Weights from independent sources combine like probabilities (noisy-OR) so
    many weak hints add up but never exceed 1.0.
    """
    ident = Identity(field_confidence={}, evidence=[])
    by_field: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    for ev in evidence:
        key = _norm(ev.value)
        if not key:
            continue
        slot = by_field[ev.field].setdefault(key, {"value": ev.value, "p_not": 1.0, "best": 0.0, "sources": set()})
        slot["p_not"] *= 1.0 - min(max(ev.weight, 0.0), 0.99)
        slot["sources"].add(ev.source)
        # prefer the most specific spelling seen with highest single weight
        if ev.weight > slot["best"] or (ev.weight == slot["best"] and len(ev.value) > len(slot["value"])):
            slot["best"] = ev.weight
            slot["value"] = ev.value

    # OS family merge: "Windows 10/11" and "Windows" support each other.
    if "os" in by_field:
        _merge_families(by_field["os"])
    # Generic "IoT device" evidence supports a more specific smart-home type instead of competing with it.
    if "device_type" in by_field:
        _merge_generic_iot(by_field["device_type"])

    total_conf = []
    for field in FIELDS:
        cands = by_field.get(field)
        if not cands:
            continue
        scored = sorted(((1 - c["p_not"], c) for c in cands.values()), key=lambda t: t[0], reverse=True)
        top_score, top = scored[0]
        runner = scored[1][0] if len(scored) > 1 else 0.0
        conf = top_score * (1 - 0.5 * runner)  # competing hypotheses reduce confidence
        setattr(ident, field, top["value"])
        ident.field_confidence[field] = round(conf, 3)
        if field in ("device_type", "vendor", "os"):
            total_conf.append(conf)

    ident.confidence = round(sum(total_conf) / 3, 3) if total_conf else 0.0
    ident.evidence = sorted((e.to_dict() for e in evidence), key=lambda d: d["weight"], reverse=True)[:60]
    return ident


IOT_SUBTYPES = {"plug", "light", "thermostat", "hub", "sensor", "lock", "vacuum", "appliance", "energy", "camera",
                "doorbell", "smart_speaker", "speaker"}


def _merge_generic_iot(cands: dict[str, dict[str, Any]]) -> None:
    generic = cands.get("iot")
    specifics = [k for k in cands if k in IOT_SUBTYPES and 1 - cands[k]["p_not"] >= 0.3]
    if generic and specifics:
        best = max(specifics, key=lambda k: 1 - cands[k]["p_not"])
        cands[best]["p_not"] *= generic["p_not"]
        cands[best]["sources"] |= generic["sources"]
        del cands["iot"]


def _merge_families(cands: dict[str, dict[str, Any]]) -> None:
    families = ("windows", "android", "linux", "macos", "ios")
    for fam in families:
        generic = cands.get(fam)
        specifics = [k for k in cands if k.startswith(fam) and k != fam]
        if generic and specifics:
            best = max(specifics, key=lambda k: 1 - cands[k]["p_not"])
            cands[best]["p_not"] *= generic["p_not"]
            cands[best]["sources"] |= generic["sources"]
            del cands[fam]


def identify(mac: str | None, obs: dict[str, dict[str, Any]], services: list[dict[str, Any]] | None = None) -> Identity:
    return resolve(evidence_from_observations(mac, obs, services))
