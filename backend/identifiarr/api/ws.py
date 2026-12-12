from __future__ import annotations

import asyncio

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from ..auth.security import ws_user
from ..bus import bus

router = APIRouter()


@router.websocket("/api/ws")
async def live(ws: WebSocket):
    user = await ws_user(ws)
    if user is None:
        await ws.close(code=4401)
        return
    await ws.accept()
    q = bus.subscribe()
    try:
        while True:
            try:
                msg = await asyncio.wait_for(q.get(), 25)
                await ws.send_text(msg)
            except asyncio.TimeoutError:
                await ws.send_text('{"type":"ping"}')
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        bus.unsubscribe(q)
