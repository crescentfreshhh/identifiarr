"""Small helpers for UDP request/response over asyncio (works with uvloop)."""
from __future__ import annotations

import asyncio
import socket


class _Collector(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.queue: asyncio.Queue[tuple[bytes, tuple[str, int]]] = asyncio.Queue()

    def datagram_received(self, data: bytes, addr) -> None:
        self.queue.put_nowait((data, addr))

    def error_received(self, exc: Exception) -> None:  # pragma: no cover - ICMP unreachable etc.
        pass


async def open_endpoint(sock: socket.socket) -> tuple[asyncio.DatagramTransport, _Collector]:
    loop = asyncio.get_running_loop()
    transport, proto = await loop.create_datagram_endpoint(_Collector, sock=sock)
    return transport, proto  # type: ignore[return-value]


async def request(ip: str, port: int, payload: bytes, timeout: float) -> bytes | None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)
    transport, proto = await open_endpoint(sock)
    try:
        transport.sendto(payload, (ip, port))
        data, _ = await asyncio.wait_for(proto.queue.get(), timeout)
        return data
    except (asyncio.TimeoutError, OSError):
        return None
    finally:
        transport.close()
