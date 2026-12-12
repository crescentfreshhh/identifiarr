"""MQTT publisher with Home Assistant discovery.

Publishes device presence for devices with "Track in Home Assistant" enabled,
network-wide sensors and every event.
"""
from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

import aiomqtt
from sqlalchemy import func, select

from .. import settings_store
from ..bus import bus
from ..db.models import Device
from ..db.session import sessionmaker

log = logging.getLogger(__name__)


def _uid(d: dict[str, Any]) -> str:
    return (d.get("mac") or f"id{d['id']}").replace(":", "").lower()


class MqttBridge:
    def __init__(self) -> None:
        self.task: asyncio.Task | None = None
        self.connected = False
        self.last_error: str | None = None

    def start(self) -> None:
        if self.task is None or self.task.done():
            self.task = asyncio.create_task(self._run())

    async def restart(self) -> None:
        if self.task:
            self.task.cancel()
            try:
                await self.task
            except (asyncio.CancelledError, Exception):
                pass
        self.task = None
        self.start()

    async def _run(self) -> None:
        while True:
            cfg = await settings_store.get_all()
            if not cfg.get("mqtt.enabled") or not cfg.get("mqtt.host"):
                self.connected = False
                await asyncio.sleep(30)
                continue
            base = cfg.get("mqtt.base_topic") or "identifiarr"
            q = bus.subscribe()
            try:
                async with aiomqtt.Client(
                    hostname=cfg["mqtt.host"], port=int(cfg.get("mqtt.port") or 1883),
                    username=cfg.get("mqtt.username") or None, password=cfg.get("mqtt.password") or None,
                    identifier="identifiarr",
                    will=aiomqtt.Will(f"{base}/status", "offline", retain=True),
                ) as client:
                    self.connected, self.last_error = True, None
                    log.info("MQTT connected to %s", cfg["mqtt.host"])
                    await client.publish(f"{base}/status", "online", retain=True)
                    await self._publish_all(client, cfg)
                    while True:
                        try:
                            msg = json.loads(await asyncio.wait_for(q.get(), 60))
                        except asyncio.TimeoutError:
                            await self._publish_summary(client, base)
                            continue
                        kind, data = msg["type"], msg["data"]
                        if kind in ("device_new", "device_update"):
                            await self._publish_device(client, cfg, data)
                        elif kind == "event":
                            await client.publish(f"{base}/events", json.dumps(data, default=str))
                        elif kind == "settings":
                            break  # reconnect with new settings
            except aiomqtt.MqttError as exc:
                self.connected, self.last_error = False, str(exc)
                log.warning("MQTT error: %s", exc)
                await asyncio.sleep(15)
            finally:
                bus.unsubscribe(q)

    async def _publish_all(self, client: aiomqtt.Client, cfg: dict[str, Any]) -> None:
        from ..inventory import device_dict

        base = cfg.get("mqtt.base_topic") or "identifiarr"
        prefix = cfg.get("mqtt.ha_prefix") or "homeassistant"
        if cfg.get("mqtt.ha_discovery"):
            for key, name, icon in (("online", "Devices online", "mdi:lan-connect"),
                                    ("total", "Devices known", "mdi:devices"),
                                    ("new_24h", "New devices (24h)", "mdi:new-box")):
                await client.publish(f"{prefix}/sensor/identifiarr_{key}/config", json.dumps({
                    "name": name, "unique_id": f"identifiarr_{key}", "state_topic": f"{base}/summary",
                    "value_template": f"{{{{ value_json.{key} }}}}", "icon": icon,
                    "availability_topic": f"{base}/status",
                    "device": {"identifiers": ["identifiarr"], "name": "Identifiarr", "manufacturer": "Identifiarr"},
                }), retain=True)
        async with sessionmaker()() as s:
            for dev in (await s.execute(select(Device))).scalars():
                await self._publish_device(client, cfg, device_dict(dev))
        await self._publish_summary(client, base)

    async def _publish_summary(self, client: aiomqtt.Client, base: str) -> None:
        from datetime import timedelta

        from ..db.models import utcnow

        async with sessionmaker()() as s:
            total = (await s.execute(select(func.count(Device.id)))).scalar_one()
            online = (await s.execute(select(func.count(Device.id)).where(Device.online.is_(True)))).scalar_one()
            new = (await s.execute(select(func.count(Device.id)).where(
                Device.first_seen > utcnow() - timedelta(hours=24)))).scalar_one()
        await client.publish(f"{base}/summary", json.dumps({"total": total, "online": online, "new_24h": new}),
                             retain=True)

    async def _publish_device(self, client: aiomqtt.Client, cfg: dict[str, Any], d: dict[str, Any]) -> None:
        base = cfg.get("mqtt.base_topic") or "identifiarr"
        prefix = cfg.get("mqtt.ha_prefix") or "homeassistant"
        uid = _uid(d)
        state_topic = f"{base}/device/{uid}"
        await client.publish(state_topic, json.dumps({
            "state": "home" if d.get("online") else "not_home", **{k: d.get(k) for k in (
                "id", "display_name", "ip", "mac", "hostname", "vendor", "device_type", "model", "os", "online",
                "last_seen")}}, default=str), retain=True)
        topic = f"{prefix}/device_tracker/identifiarr_{uid}/config"
        if cfg.get("mqtt.ha_discovery") and d.get("ha_tracking"):
            await client.publish(topic, json.dumps({
                "name": None, "unique_id": f"identifiarr_{uid}", "state_topic": state_topic,
                "value_template": "{{ value_json.state }}", "json_attributes_topic": state_topic,
                "payload_home": "home", "payload_not_home": "not_home", "source_type": "router",
                "availability_topic": f"{base}/status",
                "device": {"identifiers": [f"identifiarr_{uid}"], "name": d.get("display_name"),
                           "manufacturer": d.get("vendor"), "model": d.get("model"),
                           "connections": [["mac", d["mac"].lower()]] if d.get("mac") else []},
            }), retain=True)
        elif cfg.get("mqtt.ha_discovery"):
            await client.publish(topic, b"", retain=True)


bridge = MqttBridge()
