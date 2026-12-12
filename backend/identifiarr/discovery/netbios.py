"""NetBIOS node status (NBSTAT) queries and reverse DNS."""
from __future__ import annotations

import asyncio
import random
import socket
import struct

from .udp import request


def _nbstat_packet() -> bytes:
    tid = random.randint(0, 0xFFFF)
    header = struct.pack(">HHHHHH", tid, 0, 1, 0, 0, 0)
    # Encoded wildcard name "*" padded with NULs
    name = b"*" + b"\x00" * 15
    enc = b"".join(bytes([0x41 + (c >> 4), 0x41 + (c & 0xF)]) for c in name)
    return header + bytes([32]) + enc + b"\x00" + struct.pack(">HH", 0x21, 1)


def parse_nbstat(data: bytes) -> dict | None:
    try:
        # Skip header (12) + question name (34) + type/class (4) + ttl(4)... locate answer
        off = 12
        # answer name (compressed or full)
        if data[off] & 0xC0 == 0xC0:
            off += 2
        else:
            while data[off] != 0:
                off += data[off] + 1
            off += 1
        off += 2 + 2 + 4  # type, class, ttl
        _rdlen = struct.unpack(">H", data[off : off + 2])[0]
        off += 2
        count = data[off]
        off += 1
        names = []
        for _ in range(count):
            raw = data[off : off + 15].decode("ascii", "replace").strip()
            suffix = data[off + 15]
            flags = struct.unpack(">H", data[off + 16 : off + 18])[0]
            names.append((raw, suffix, flags))
            off += 18
        mac = ":".join(f"{b:02X}" for b in data[off : off + 6])
    except (IndexError, struct.error):
        return None
    result: dict = {"names": [n[0] for n in names]}
    for raw, suffix, flags in names:
        is_group = bool(flags & 0x8000)
        if suffix == 0x00 and not is_group and "name" not in result:
            result["name"] = raw
        elif suffix == 0x00 and is_group and "workgroup" not in result:
            result["workgroup"] = raw
        elif suffix == 0x20:
            result["server_service"] = True
    if mac != "00:00:00:00:00:00":
        result["mac"] = mac
    return result if "name" in result else None


async def query(ip: str, timeout: float = 1.5) -> dict | None:
    data = await request(ip, 137, _nbstat_packet(), timeout)
    return parse_nbstat(data) if data else None


async def reverse_dns(ip: str) -> str | None:
    try:
        name, _, _ = await asyncio.wait_for(asyncio.to_thread(socket.gethostbyaddr, ip), 3)
        return name
    except (OSError, asyncio.TimeoutError):
        return None
