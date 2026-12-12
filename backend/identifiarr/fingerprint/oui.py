"""MAC vendor (OUI) lookup with MA-L / MA-M / MA-S support.

Sources, in priority order:
  1. /config/oui.txt  - refreshed weekly from the IEEE registry (if reachable)
  2. bundled data/oui.txt.gz (IEEE data, as formatted by nmap's mac-prefixes)
"""
from __future__ import annotations

import csv
import gzip
import io
import logging
import re
import time
from functools import lru_cache
from importlib import resources
from pathlib import Path

import httpx

from ..config import get_settings

log = logging.getLogger(__name__)

IEEE_SOURCES = [
    "https://standards-oui.ieee.org/oui/oui.csv",
    "https://standards-oui.ieee.org/oui28/mam.csv",
    "https://standards-oui.ieee.org/oui36/oui36.csv",
]

# Well-known virtual / special prefixes not (or poorly) in the registry.
SPECIAL_PREFIXES = {
    "525400": "QEMU/KVM virtual NIC",
    "BC2411": "Proxmox virtual NIC",
    "000C29": "VMware",
    "005056": "VMware",
    "000569": "VMware",
    "00155D": "Microsoft Hyper-V",
    "080027": "Oracle VirtualBox",
    "00163E": "Xen virtual NIC",
    "0242": "Docker container",
}

_MAC_CLEAN = re.compile(r"[^0-9A-Fa-f]")


def normalize_mac(mac: str | None) -> str | None:
    if not mac:
        return None
    h = _MAC_CLEAN.sub("", mac).upper()
    if len(h) != 12:
        return None
    return ":".join(h[i : i + 2] for i in range(0, 12, 2))


def is_locally_administered(mac: str) -> bool:
    """Randomized/private MACs have the locally administered bit set (2nd hex digit 2,6,A,E)."""
    h = _MAC_CLEAN.sub("", mac).upper()
    return len(h) >= 2 and h[1] in "26AE"


def is_multicast(mac: str) -> bool:
    h = _MAC_CLEAN.sub("", mac)
    return len(h) >= 2 and int(h[1], 16) & 1 == 1


class OuiDB:
    def __init__(self) -> None:
        self.tables: dict[int, dict[str, str]] = {6: {}, 7: {}, 9: {}}
        self.loaded_from: str = ""

    def load_text(self, text: str) -> None:
        for line in text.splitlines():
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            prefix, vendor = parts[0].upper(), parts[1].strip()
            if len(prefix) in self.tables:
                self.tables[len(prefix)][prefix] = vendor

    def load_ieee_csv(self, text: str) -> None:
        reader = csv.DictReader(io.StringIO(text))
        for row in reader:
            prefix = (row.get("Assignment") or "").upper()
            vendor = (row.get("Organization Name") or "").strip()
            if len(prefix) in self.tables and vendor:
                self.tables[len(prefix)][prefix] = vendor

    def lookup(self, mac: str | None) -> str | None:
        if not mac:
            return None
        h = _MAC_CLEAN.sub("", mac).upper()
        if h.startswith("0242"):
            return SPECIAL_PREFIXES["0242"]
        if h[:6] in SPECIAL_PREFIXES:
            return SPECIAL_PREFIXES[h[:6]]
        for n in (9, 7, 6):
            v = self.tables[n].get(h[:n])
            if v:
                return v
        return None

    def __len__(self) -> int:
        return sum(len(t) for t in self.tables.values())


def _cache_path() -> Path:
    return get_settings().config_dir / "oui.txt"


@lru_cache
def get_db() -> OuiDB:
    db = OuiDB()
    with resources.files("identifiarr.data").joinpath("oui.txt.gz").open("rb") as fh:
        db.load_text(gzip.decompress(fh.read()).decode("utf-8", "replace"))
    db.loaded_from = "bundled"
    cache = _cache_path()
    if cache.exists():
        try:
            db.load_text(cache.read_text("utf-8", "replace"))
            db.loaded_from = "ieee"
        except OSError:
            pass
    return db


def lookup(mac: str | None) -> str | None:
    return get_db().lookup(mac)


async def refresh(max_age_days: int = 7) -> bool:
    """Download the latest IEEE registries into /config/oui.txt (nmap text format)."""
    cache = _cache_path()
    if cache.exists() and time.time() - cache.stat().st_mtime < max_age_days * 86400:
        return False
    tmp = OuiDB()
    try:
        async with httpx.AsyncClient(timeout=60, follow_redirects=True,
                                     headers={"User-Agent": "identifiarr"}) as client:
            for url in IEEE_SOURCES:
                r = await client.get(url)
                r.raise_for_status()
                tmp.load_ieee_csv(r.text)
    except Exception as exc:  # network optional
        log.info("OUI refresh skipped: %s", exc)
        return False
    if len(tmp) < 10000:
        return False
    lines = [f"{p} {v}" for table in tmp.tables.values() for p, v in table.items()]
    cache.write_text("\n".join(lines))
    get_db.cache_clear()
    log.info("OUI database refreshed: %d prefixes", len(tmp))
    return True
