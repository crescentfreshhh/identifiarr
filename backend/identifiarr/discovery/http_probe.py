"""HTTP(S) fingerprinting: page title, server headers, auth realm, favicon and TLS certificate."""
from __future__ import annotations

import asyncio
import hashlib
import html
import logging
import re
import ssl
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID

log = logging.getLogger(__name__)

HTTP_PORTS = [80, 443, 8080, 8443, 8000, 8081, 5000, 5001, 8888, 9000, 7443]
TLS_PORTS = {443, 8443, 5001, 7443, 9443}
_TITLE = re.compile(rb"<title[^>]*>(.*?)</title>", re.I | re.S)
_GENERATOR = re.compile(rb'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', re.I)
_ICON = re.compile(rb'<link[^>]+rel=["\'][^"\']*icon[^"\']*["\'][^>]*href=["\']([^"\']+)', re.I)
_REALM = re.compile(r'realm="([^"]*)"', re.I)
_META_REFRESH = re.compile(rb'http-equiv=["\']refresh["\'][^>]+url=([^"\'>\s]+)', re.I)
_JS_REDIRECT = re.compile(rb'(?:window\.)?location(?:\.href)?\s*=\s*["\']([^"\']+)', re.I)


def _clean(b: bytes | str | None, limit: int = 120) -> str | None:
    if not b:
        return None
    s = b.decode("utf-8", "replace") if isinstance(b, bytes) else b
    s = re.sub(r"\s+", " ", html.unescape(s)).strip()
    return s[:limit] or None


def parse_cert(der: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {}
    try:
        cert = x509.load_der_x509_certificate(der)
    except ValueError:
        return out

    def name(n: x509.Name) -> str:
        parts = []
        for oid in (NameOID.COMMON_NAME, NameOID.ORGANIZATION_NAME, NameOID.ORGANIZATIONAL_UNIT_NAME):
            for a in n.get_attributes_for_oid(oid):
                parts.append(str(a.value))
        return ", ".join(parts)

    out["cert_subject"] = name(cert.subject)[:160] or None
    out["cert_issuer"] = name(cert.issuer)[:160] or None
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        out["cert_san"] = [str(v) for v in san.get_values_for_type(x509.DNSName)][:8]
    except x509.ExtensionNotFound:
        pass
    out["cert_self_signed"] = cert.subject == cert.issuer
    return {k: v for k, v in out.items() if v not in (None, [], "")}


async def fetch_cert(ip: str, port: int, timeout: float = 4) -> dict[str, Any]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        _r, w = await asyncio.wait_for(asyncio.open_connection(ip, port, ssl=ctx, server_hostname=None), timeout)
    except (OSError, asyncio.TimeoutError, ssl.SSLError):
        return {}
    try:
        der = w.get_extra_info("ssl_object").getpeercert(binary_form=True)
        return parse_cert(der) if der else {}
    finally:
        w.close()


def parse_page(body: bytes, headers: dict[str, str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    m = _TITLE.search(body[:65536])
    if m:
        out["title"] = _clean(m.group(1))
    m = _GENERATOR.search(body[:65536])
    if m:
        out["generator"] = _clean(m.group(1))
    for h, key in (("server", "server"), ("x-powered-by", "powered_by")):
        if headers.get(h):
            out[key] = _clean(headers[h])
    auth = headers.get("www-authenticate")
    if auth:
        m = _REALM.search(auth)
        out["realm"] = _clean(m.group(1) if m else auth)
    return {k: v for k, v in out.items() if v}


async def probe(ip: str, ports: list[int] | None = None, timeout: float = 4) -> dict[str, Any]:
    """Probe the given (or default) HTTP ports. Returns a merged observation dict."""
    ports = ports or HTTP_PORTS
    result: dict[str, Any] = {}
    async with httpx.AsyncClient(verify=False, timeout=timeout, follow_redirects=False, trust_env=False,
                                 headers={"User-Agent": "Mozilla/5.0 (Identifiarr)"}) as client:
        for port in ports:
            schemes = ["https"] if port in TLS_PORTS else ["http"]
            for scheme in schemes:
                url = f"{scheme}://{ip}:{port}/"
                page = await _get(client, url, ip)
                if page is None:
                    continue
                body, headers, final = page
                data = parse_page(body, headers)
                if scheme == "https" or final.startswith("https"):
                    data.update(await fetch_cert(ip, urlparse(final).port or port))
                fav = await _favicon(client, final, body, ip)
                if fav:
                    data["favicon_md5"] = fav
                data["ports"] = [port]
                for k, v in data.items():
                    if k == "ports":
                        result.setdefault("ports", [])
                        result["ports"] = sorted(set(result["ports"]) | set(v))
                    elif k not in result:
                        result[k] = v
    return result


async def _get(client: httpx.AsyncClient, url: str, ip: str) -> tuple[bytes, dict[str, str], str] | None:
    for _ in range(4):  # follow a few same-host redirects (HTTP, meta-refresh, JS)
        try:
            r = await client.get(url)
        except (httpx.HTTPError, OSError, ssl.SSLError):
            return None
        target = None
        if r.is_redirect and r.headers.get("location"):
            target = urljoin(url, r.headers["location"])
        elif r.status_code == 200 and len(r.content) < 2048:
            m = _META_REFRESH.search(r.content) or _JS_REDIRECT.search(r.content)
            if m:
                target = urljoin(url, m.group(1).decode("utf-8", "replace").strip("'\" ;"))
        if target and urlparse(target).hostname in (ip, None):
            url = target
            continue
        return r.content, {k.lower(): v for k, v in r.headers.items()}, url
    return None


async def _favicon(client: httpx.AsyncClient, base: str, body: bytes, ip: str) -> str | None:
    m = _ICON.search(body[:65536])
    href = urljoin(base, m.group(1).decode("utf-8", "replace")) if m else urljoin(base, "/favicon.ico")
    if urlparse(href).hostname not in (ip, None):
        return None
    try:
        r = await client.get(href)
    except (httpx.HTTPError, OSError, ssl.SSLError):
        return None
    if r.status_code != 200 or not r.content or len(r.content) > 500_000 or b"<html" in r.content[:200].lower():
        return None
    return hashlib.md5(r.content).hexdigest()
