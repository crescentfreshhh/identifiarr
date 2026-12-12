import os
import tempfile

import pytest

_tmp = tempfile.mkdtemp(prefix="identifiarr-test-")
os.environ["CONFIG_DIR"] = _tmp
os.environ["DISABLE_WORKERS"] = "true"


@pytest.fixture
async def client():
    import httpx

    from identifiarr import settings_store
    from identifiarr.db import session as dbs
    from identifiarr.db.session import Base, get_engine
    from identifiarr.main import create_app

    await dbs.dispose()
    from identifiarr.db import models  # noqa: F401

    async with get_engine().begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    settings_store._cache = None
    await settings_store.load()
    app = create_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        yield c
    await dbs.dispose()


@pytest.fixture
async def authed(client):
    r = await client.post("/api/auth/setup", json={"username": "admin", "password": "supersecret"})
    assert r.status_code == 200
    return client
