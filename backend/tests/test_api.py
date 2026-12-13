from identifiarr.inventory import Sighting, record


async def test_auth_flow(client):
    assert (await client.get("/api/auth/status")).json() == {"setup_required": True}
    assert (await client.get("/api/devices")).status_code == 401
    r = await client.post("/api/auth/setup", json={"username": "admin", "password": "supersecret"})
    assert r.status_code == 200
    assert (await client.get("/api/devices")).status_code == 200
    # second setup is refused
    assert (await client.post("/api/auth/setup", json={"username": "xyz", "password": "yyyyyyyy"})).status_code == 403
    await client.post("/api/auth/logout")
    client.cookies.clear()
    assert (await client.get("/api/devices")).status_code == 401
    assert (await client.post("/api/auth/login", json={"username": "admin", "password": "wrong"})).status_code == 401
    assert (await client.post("/api/auth/login", json={"username": "admin", "password": "supersecret"})).status_code == 200
    tok = (await client.post("/api/auth/tokens", json={"name": "ha"})).json()["token"]
    client.cookies.clear()
    assert (await client.get("/api/devices", headers={"Authorization": f"Bearer {tok}"})).status_code == 200


async def test_inventory_and_identification(authed):
    r = await authed.post("/api/networks", json={"name": "LAN", "cidr": "192.168.50.0/24", "gateway": "192.168.50.1"})
    assert r.status_code == 200
    await record(Sighting(source="arp", mac="b8:27:eb:12:34:56", ip="192.168.50.20"))
    await record(Sighting(source="dhcp", mac="B8:27:EB:12:34:56", ip="192.168.50.20", hostname="pihole",
                          data={"prl": "1,28,2,3,15,6,119,12,44,47,26,121,42"}))
    # routed sighting without MAC is adopted by the real device later
    await record(Sighting(source="ping", ip="192.168.50.30"))
    await record(Sighting(source="arp", mac="00:11:32:aa:bb:cc", ip="192.168.50.30"))
    devs = (await authed.get("/api/devices")).json()
    assert len(devs) == 2
    pi = next(d for d in devs if d["mac"] == "B8:27:EB:12:34:56")
    assert pi["device_type"] == "sbc" and pi["vendor"] == "Raspberry Pi"
    assert pi["hostname"] == "pihole"
    nas = next(d for d in devs if d["ip"] == "192.168.50.30")
    assert nas["mac"] == "00:11:32:AA:BB:CC" and nas["device_type"] == "nas"
    detail = (await authed.get(f"/api/devices/{pi['id']}")).json()
    assert detail["evidence"] and detail["observations"]["dhcp"]["prl"]
    # IP change event
    await record(Sighting(source="arp", mac="b8:27:eb:12:34:56", ip="192.168.50.21"))
    events = (await authed.get("/api/events")).json()
    kinds = [e["kind"] for e in events]
    assert kinds.count("new_device") == 2 and "ip_change" in kinds
    # user override wins
    r = await authed.patch(f"/api/devices/{pi['id']}", json={"name": "Pi-hole", "user_type": "server", "trusted": True})
    assert r.json()["device_type"] == "server" and r.json()["display_name"] == "Pi-hole"
    dash = (await authed.get("/api/dashboard")).json()
    assert dash["totals"]["devices"] == 2
    topo = (await authed.get("/api/topology?view=logical")).json()
    assert any(n["id"] == f"d{pi['id']}" for n in topo["nodes"])
    topo = (await authed.get("/api/topology")).json()
    assert any(e["target"] == f"d{pi['id']}" for e in topo["edges"])


async def test_settings_secret_masking(authed):
    r = await authed.put("/api/settings", json={"pushbullet.token": "o.abc123", "pushbullet.enabled": True})
    assert r.json()["pushbullet.token"] == "••••••••"
    # placeholder doesn't overwrite
    await authed.put("/api/settings", json={"pushbullet.token": "••••••••"})
    from identifiarr import settings_store
    assert await settings_store.get("pushbullet.token") == "o.abc123"
    rules = (await authed.get("/api/alerts/rules")).json()
    assert isinstance(rules, list)


async def test_delete_and_merge(authed):
    await authed.post("/api/networks", json={"name": "LAN", "cidr": "10.9.0.0/24"})
    await record(Sighting(source="ping", ip="10.9.0.5"))
    await record(Sighting(source="mdns", ip="10.9.0.5", hostname="printer", data={"services": ["_ipp._tcp"]}))
    await record(Sighting(source="arp", mac="00:11:22:33:44:55", ip="10.9.0.6"))
    # real MAC device moves onto the MAC-less device's IP -> merge
    await record(Sighting(source="arp", mac="00:11:22:33:44:55", ip="10.9.0.5"))
    devs = (await authed.get("/api/devices")).json()
    assert len(devs) == 1 and devs[0]["device_type"] == "printer"
    r = await authed.delete(f"/api/devices/{devs[0]['id']}")
    assert r.status_code == 200
    assert (await authed.get("/api/devices")).json() == []


async def test_default_alert_rules_and_notify(authed):
    from identifiarr.alerts import engine
    from identifiarr.db.models import AlertRule, Device, Event
    from identifiarr.db.session import sessionmaker

    await engine.ensure_default_rules()
    rules = (await authed.get("/api/alerts/rules")).json()
    enabled = {r["name"]: r["enabled"] for r in rules}
    assert enabled == {"New device discovered": True, "Devices I'm tracking go offline / come online": True,
                       "New vulnerabilities": False}

    await authed.post("/api/networks", json={"name": "LAN", "cidr": "10.8.0.0/24"})
    dev = await record(Sighting(source="arp", mac="00:11:22:33:44:66", ip="10.8.0.9"))
    d = (await authed.get(f"/api/devices/{dev.id}")).json()
    assert d["notify"] is False  # off by default

    async with sessionmaker()() as s:
        rules = list((await s.execute(engine.select(AlertRule))).scalars())
        dbdev = await s.get(Device, dev.id)
        new_ev = Event(kind="new_device", message="x", device_id=dev.id)
        off_ev = Event(kind="offline", message="x", device_id=dev.id)
        assert any(engine._matches(r, new_ev, dbdev) for r in rules)
        assert not any(engine._matches(r, off_ev, dbdev) for r in rules)

    r = await authed.patch(f"/api/devices/{dev.id}", json={"notify": True})
    assert r.json()["notify"] is True
    async with sessionmaker()() as s:
        rules = list((await s.execute(engine.select(AlertRule))).scalars())
        dbdev = await s.get(Device, dev.id)
        assert any(engine._matches(r, Event(kind="offline", message="x", device_id=dev.id), dbdev) for r in rules)


async def test_migration_adds_missing_columns(tmp_path):
    import sqlite3

    from sqlalchemy import create_engine

    from identifiarr.db import models  # noqa: F401
    from identifiarr.db.session import Base, _add_missing_columns

    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE devices (id INTEGER PRIMARY KEY, mac VARCHAR(17))")
    con.commit()
    con.close()
    eng = create_engine(f"sqlite:///{path}")
    with eng.begin() as conn:
        Base.metadata.create_all(conn)
        _add_missing_columns(conn)
    cols = {r[1]: r[4] for r in sqlite3.connect(path).execute("PRAGMA table_info(devices)")}
    assert "notify" in cols and cols["notify"] == "0"
