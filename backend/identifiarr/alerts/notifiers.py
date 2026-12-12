from __future__ import annotations

import hashlib
import hmac
import json
import logging
from typing import Any

import httpx

log = logging.getLogger(__name__)


async def pushbullet(token: str, title: str, body: str, device_iden: str | None = None, url: str | None = None) -> None:
    payload: dict[str, Any] = {"type": "link" if url else "note", "title": title, "body": body}
    if url:
        payload["url"] = url
    if device_iden:
        payload["device_iden"] = device_iden
    async with httpx.AsyncClient(timeout=15) as client:
        r = await client.post("https://api.pushbullet.com/v2/pushes", json=payload, headers={"Access-Token": token})
        if r.status_code >= 400:
            raise RuntimeError(f"Pushbullet returned {r.status_code}: {r.text[:200]}")


async def pushbullet_devices(token: str) -> list[dict[str, str]]:
    async with httpx.AsyncClient(timeout=15) as client:
        r = await client.get("https://api.pushbullet.com/v2/devices", headers={"Access-Token": token})
        r.raise_for_status()
        return [{"iden": d["iden"], "nickname": d.get("nickname") or d.get("model") or d["iden"]}
                for d in r.json().get("devices", []) if d.get("active") and d.get("pushable")]


async def webhook(url: str, payload: dict[str, Any], secret: str | None = None) -> None:
    body = json.dumps(payload, default=str).encode()
    headers = {"Content-Type": "application/json", "User-Agent": "identifiarr"}
    if secret:
        headers["X-Identifiarr-Signature"] = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    async with httpx.AsyncClient(timeout=15) as client:
        r = await client.post(url, content=body, headers=headers)
        if r.status_code >= 400:
            raise RuntimeError(f"Webhook returned {r.status_code}")
