"""Cheap OS hints: initial IP TTL and SMB/NTLM negotiation.

* TTL: operating systems start packets at 64 (Linux, macOS, iOS, Android,
  most embedded), 128 (Windows) or 255 (many routers/switches, Solaris).
* SMB: an anonymous NTLMSSP handshake reveals the Windows version + build,
  NetBIOS/DNS computer name and domain, without credentials. Samba replies
  too (usually with build 0).
"""
from __future__ import annotations

import asyncio
import os
import re
import shutil
import struct
from typing import Any

_TTL = re.compile(r"ttl=(\d+)", re.I)


async def ping_ttl(ip: str, timeout: float = 2.0) -> int | None:
    if not shutil.which("ping"):
        return None
    try:
        proc = await asyncio.create_subprocess_exec(
            "ping", "-c", "1", "-W", str(int(max(1, timeout))), ip,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        out, _ = await asyncio.wait_for(proc.communicate(), timeout + 1)
    except (OSError, asyncio.TimeoutError):
        return None
    m = _TTL.search(out.decode(errors="replace"))
    return int(m.group(1)) if m else None


def initial_ttl(ttl: int) -> int:
    for start in (32, 64, 128, 255):
        if ttl <= start:
            return start
    return 255


# ---------------------------------------------------------------- SMB / NTLM
def _smb2_header(cmd: int, msg_id: int, session_id: int = 0) -> bytes:
    return struct.pack("<4sHHIHHIIQIIQ16s", b"\xfeSMB", 64, 0, 0, cmd, 31, 0, 0, msg_id, 0xFEFF, 0,
                       session_id, b"\0" * 16)


def _netbios(payload: bytes) -> bytes:
    return struct.pack(">I", len(payload)) + payload


def smb2_negotiate() -> bytes:
    dialects = [0x0202, 0x0210, 0x0300, 0x0302]
    body = struct.pack("<HHHHI16sQ", 36, len(dialects), 1, 0, 0, os.urandom(16), 0)
    body += b"".join(struct.pack("<H", d) for d in dialects)
    return _netbios(_smb2_header(0, 0) + body)


def _der(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        ln = bytes([n])
    elif n < 0x100:
        ln = b"\x81" + bytes([n])
    else:
        ln = b"\x82" + struct.pack(">H", n)
    return bytes([tag]) + ln + content


NTLM_NEGOTIATE = (b"NTLMSSP\x00" + struct.pack("<I", 1) + struct.pack("<I", 0xE2088297)
                  + b"\0" * 16 + b"\x06\x01\xb1\x1d\x00\x00\x00\x0f")


def _spnego(token: bytes) -> bytes:
    ntlm_oid = _der(0x06, bytes.fromhex("2b0601040182370202 0a".replace(" ", "")))
    mech_types = _der(0xA0, _der(0x30, ntlm_oid))
    mech_token = _der(0xA2, _der(0x04, token))
    neg_init = _der(0xA0, _der(0x30, mech_types + mech_token))
    return _der(0x60, _der(0x06, bytes.fromhex("2b0601050502")) + neg_init)


def smb2_session_setup() -> bytes:
    blob = _spnego(NTLM_NEGOTIATE)
    body = struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 64 + 24, len(blob), 0) + blob
    return _netbios(_smb2_header(1, 1) + body)


AV_NAMES = {1: "netbios_name", 2: "netbios_domain", 3: "dns_name", 4: "dns_domain", 5: "dns_forest"}


def parse_ntlm_challenge(data: bytes) -> dict[str, Any]:
    i = data.find(b"NTLMSSP\x00\x02\x00\x00\x00")
    if i < 0:
        return {}
    msg = data[i:]
    out: dict[str, Any] = {}
    try:
        ti_len, _ti_max, ti_off = struct.unpack("<HHI", msg[40:48])
        flags = struct.unpack("<I", msg[20:24])[0]
        if flags & 0x02000000 and len(msg) >= 56:
            major, minor, build = msg[48], msg[49], struct.unpack("<H", msg[50:52])[0]
            out.update({"os_major": major, "os_minor": minor, "os_build": build})
        ti = msg[ti_off:ti_off + ti_len]
        j = 0
        while j + 4 <= len(ti):
            av_id, av_len = struct.unpack("<HH", ti[j:j + 4])
            if av_id == 0:
                break
            if av_id in AV_NAMES:
                out[AV_NAMES[av_id]] = ti[j + 4:j + 4 + av_len].decode("utf-16-le", "replace")
            j += 4 + av_len
    except (struct.error, IndexError):
        return out
    return out


def windows_version(major: int, minor: int, build: int) -> str | None:
    if build == 0:
        return None  # Samba and appliances usually report build 0
    if major == 10:
        if build >= 26100:
            return "Windows 11 24H2 / Server 2025"
        if build >= 22000:
            return "Windows 11"
        if build in (20348,):
            return "Windows Server 2022"
        if build in (17763,):
            return "Windows 10 1809 / Server 2019"
        if build in (14393,):
            return "Windows 10 1607 / Server 2016"
        return "Windows 10"
    return {(6, 3): "Windows 8.1 / Server 2012 R2", (6, 2): "Windows 8 / Server 2012",
            (6, 1): "Windows 7 / Server 2008 R2", (6, 0): "Windows Vista / Server 2008",
            (5, 1): "Windows XP", (5, 2): "Windows Server 2003"}.get((major, minor))


async def smb_info(ip: str, timeout: float = 3.0) -> dict[str, Any]:
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(ip, 445), timeout)
    except (OSError, asyncio.TimeoutError):
        return {}
    out: dict[str, Any] = {}
    try:
        w.write(smb2_negotiate())
        await w.drain()
        hdr = await asyncio.wait_for(r.readexactly(4), timeout)
        resp = await asyncio.wait_for(r.readexactly(struct.unpack(">I", hdr)[0] & 0xFFFFFF), timeout)
        if resp[:4] != b"\xfeSMB" or len(resp) < 64 + 8:
            return {}
        out["dialect"] = f"{struct.unpack('<H', resp[68:70])[0]:#06x}"
        out["signing_required"] = bool(struct.unpack("<H", resp[66:68])[0] & 0x2)
        w.write(smb2_session_setup())
        await w.drain()
        hdr = await asyncio.wait_for(r.readexactly(4), timeout)
        resp = await asyncio.wait_for(r.readexactly(struct.unpack(">I", hdr)[0] & 0xFFFFFF), timeout)
        out.update(parse_ntlm_challenge(resp))
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, struct.error):
        pass
    finally:
        w.close()
    if "os_build" in out:
        ver = windows_version(out["os_major"], out["os_minor"], out["os_build"])
        if ver:
            out["windows"] = ver
    return out
