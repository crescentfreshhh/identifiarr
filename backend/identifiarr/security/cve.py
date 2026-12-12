"""CVE lookups against the NVD 2.0 API using CPEs that nmap reports, cached in SQLite."""
from __future__ import annotations

import asyncio
import logging
from datetime import timedelta
from typing import Any

import httpx

from ..db.models import CveCache, utcnow
from ..db.session import sessionmaker

log = logging.getLogger(__name__)
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_DAYS = 7


def cpe22_to_23(cpe: str) -> str | None:
    """'cpe:/a:openbsd:openssh:8.2p1' -> 'cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*'."""
    if cpe.startswith("cpe:2.3:"):
        return cpe
    if not cpe.startswith("cpe:/"):
        return None
    parts = cpe[5:].split(":")
    if len(parts) < 4 or not parts[3]:
        return None  # need a version to be meaningful
    parts = (parts + ["*"] * 11)[:11]
    return "cpe:2.3:" + ":".join(p or "*" for p in parts)


def _summarize(item: dict[str, Any]) -> dict[str, Any]:
    cve = item.get("cve", {})
    metrics = cve.get("metrics", {})
    score, severity = None, None
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            data = metrics[key][0].get("cvssData", {})
            score = data.get("baseScore")
            severity = data.get("baseSeverity") or metrics[key][0].get("baseSeverity")
            break
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    return {"id": cve.get("id"), "cvss": score, "severity": (severity or "").lower() or None,
            "summary": desc[:300], "kev": bool(cve.get("cisaExploitAdd"))}


async def lookup(cpe: str, api_key: str | None = None) -> list[dict[str, Any]]:
    cpe23 = cpe22_to_23(cpe)
    if not cpe23:
        return []
    async with sessionmaker()() as s:
        cached = await s.get(CveCache, cpe23)
        if cached and cached.fetched_at > utcnow() - timedelta(days=CACHE_DAYS):
            return cached.cves
    headers = {"User-Agent": "identifiarr"}
    if api_key:
        headers["apiKey"] = api_key
    try:
        async with httpx.AsyncClient(timeout=30, headers=headers) as client:
            r = await client.get(NVD_URL, params={"cpeName": cpe23, "resultsPerPage": 200})
            if r.status_code == 404:
                cves: list[dict[str, Any]] = []
            else:
                r.raise_for_status()
                cves = [_summarize(i) for i in r.json().get("vulnerabilities", [])]
    except Exception as exc:
        log.info("NVD lookup failed for %s: %s", cpe23, exc)
        return cached.cves if cached else []
    cves.sort(key=lambda c: c.get("cvss") or 0, reverse=True)
    cves = cves[:50]
    async with sessionmaker()() as s:
        row = await s.get(CveCache, cpe23)
        if row:
            row.cves, row.fetched_at = cves, utcnow()
        else:
            s.add(CveCache(cpe=cpe23, cves=cves))
        await s.commit()
    # NVD rate limits: 5 req / 30 s without a key, 50 with one.
    await asyncio.sleep(0.7 if api_key else 6.5)
    return cves
