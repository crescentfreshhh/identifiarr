"""Pi-hole client: which internet domains each LAN client looks up.

Supports Pi-hole v6 (REST API, /api/auth + /api/queries) and falls back to
the v5 api.php interface. Domains are aggregated per client IP to their
registrable domain (e.g. a1.tuyaus.com -> tuyaus.com) with counts.
"""
from __future__ import annotations

import logging
import time
from collections import Counter, defaultdict
from typing import Any

import httpx

log = logging.getLogger(__name__)
_TWO_LEVEL = {"co.uk", "com.au", "co.jp", "com.br", "co.nz", "com.cn", "co.kr", "com.tw", "co.in", "org.uk"}


def registrable(domain: str) -> str:
    parts = domain.lower().rstrip(".").split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    if ".".join(parts[-2:]) in _TWO_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def aggregate(rows: list[tuple[str, str]], top: int = 40) -> dict[str, dict[str, int]]:
    """rows: [(client_ip, domain)] -> {ip: {registrable_domain: count}}"""
    per: dict[str, Counter] = defaultdict(Counter)
    for ip, domain in rows:
        if not ip or not domain or domain.endswith((".arpa", ".local", ".lan", ".home")):
            continue
        per[ip][registrable(domain)] += 1
    return {ip: dict(c.most_common(top)) for ip, c in per.items()}


class PiholeError(Exception):
    pass


class Pihole:
    def __init__(self, url: str, password: str | None, timeout: float = 15) -> None:
        self.url = url.rstrip("/")
        if not self.url.startswith("http"):
            self.url = "http://" + self.url
        self.url = self.url.removesuffix("/admin")
        self.password = password or ""
        self.timeout = timeout
        self.version: int | None = None

    async def _v6_sid(self, client: httpx.AsyncClient) -> str | None:
        r = await client.post(f"{self.url}/api/auth", json={"password": self.password})
        if r.status_code == 404:
            raise FileNotFoundError
        if r.status_code in (401, 403):
            raise PiholeError("Pi-hole rejected the password (use the web password or an app password)")
        r.raise_for_status()
        session = r.json().get("session", {})
        if not session.get("valid"):
            raise PiholeError("Pi-hole rejected the password")
        return session.get("sid")

    async def fetch(self, since_s: int = 900, limit: int = 20000) -> dict[str, Any]:
        """Returns {"version", "clients": {ip: {domain: count}}, "names": {ip: hostname}}."""
        async with httpx.AsyncClient(timeout=self.timeout, verify=False, trust_env=False) as client:
            try:
                return await self._fetch_v6(client, since_s, limit)
            except FileNotFoundError:
                return await self._fetch_v5(client, since_s, limit)
            except httpx.HTTPError as exc:
                raise PiholeError(f"Can't reach Pi-hole at {self.url}: {exc}") from exc

    async def _fetch_v6(self, client: httpx.AsyncClient, since_s: int, limit: int) -> dict[str, Any]:
        sid = await self._v6_sid(client)
        headers = {"X-FTL-SID": sid} if sid else {}
        try:
            now = int(time.time())
            r = await client.get(f"{self.url}/api/queries", headers=headers,
                                 params={"from": now - since_s, "until": now, "length": limit})
            r.raise_for_status()
            rows = [((q.get("client") or {}).get("ip"), q.get("domain")) for q in r.json().get("queries", [])]
            names: dict[str, str] = {}
            try:
                d = await client.get(f"{self.url}/api/network/devices", headers=headers, params={"max_devices": 500})
                if d.status_code == 200:
                    for dev in d.json().get("devices", []):
                        for addr in dev.get("ips", []):
                            if addr.get("ip") and addr.get("name"):
                                names[addr["ip"]] = addr["name"]
            except (httpx.HTTPError, ValueError):
                pass
            self.version = 6
            return {"version": 6, "clients": aggregate(rows), "names": names, "queries": len(rows)}
        finally:
            if sid:
                try:
                    await client.delete(f"{self.url}/api/auth", headers=headers)
                except httpx.HTTPError:
                    pass

    async def _fetch_v5(self, client: httpx.AsyncClient, since_s: int, limit: int) -> dict[str, Any]:
        now = int(time.time())
        r = await client.get(f"{self.url}/admin/api.php",
                             params={"getAllQueries": limit, "from": now - since_s, "until": now, "auth": self.password})
        if r.status_code != 200:
            raise PiholeError(f"Pi-hole returned HTTP {r.status_code}")
        try:
            data = r.json()
        except ValueError as exc:
            raise PiholeError("Unexpected response: is this a Pi-hole?") from exc
        if isinstance(data, list) or "data" not in data:
            raise PiholeError("Pi-hole v5 needs the API token (Settings → API → Show API token)")
        rows = [(row[3], row[2]) for row in data["data"] if len(row) > 3]
        self.version = 5
        return {"version": 5, "clients": aggregate(rows), "names": {}, "queries": len(rows)}

    async def test(self) -> dict[str, Any]:
        try:
            res = await self.fetch(since_s=3600, limit=2000)
        except PiholeError as exc:
            return {"ok": False, "error": str(exc)}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{exc.__class__.__name__}: {exc}"}
        return {"ok": True, "version": res["version"], "clients": len(res["clients"]), "queries": res["queries"]}
