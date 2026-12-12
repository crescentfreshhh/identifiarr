from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import __version__, settings_store
from .api import auth, dashboard, devices, networks, settings, topology, ws
from .config import get_settings
from .db.session import dispose, init_db
from .scheduler import scanner

log = logging.getLogger("identifiarr")


@asynccontextmanager
async def lifespan(app: FastAPI):
    cfg = get_settings()
    logging.basicConfig(level=cfg.log_level.upper(), format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    await init_db()
    await settings_store.load()
    if not cfg.disable_workers:
        await scanner.start()
    log.info("Identifiarr %s listening on port %s", __version__, cfg.webui_port)
    yield
    if not cfg.disable_workers:
        await scanner.stop()
    await dispose()


def create_app() -> FastAPI:
    app = FastAPI(title="Identifiarr", version=__version__, lifespan=lifespan, docs_url="/api/docs",
                  openapi_url="/api/openapi.json", redoc_url=None)
    for r in (auth.router, devices.router, networks.router, topology.router, dashboard.router, settings.router,
              ws.router):
        app.include_router(r)

    @app.get("/healthz", include_in_schema=False)
    async def healthz():
        return {"ok": True, "version": __version__}

    static = get_settings().static_dir
    if (static / "index.html").exists():
        app.mount("/assets", StaticFiles(directory=static / "assets"), name="assets")

        @app.get("/{path:path}", include_in_schema=False)
        async def spa(path: str, request: Request):
            if path.startswith("api/"):
                return JSONResponse({"detail": "Not found"}, status_code=404)
            candidate = (static / path).resolve()
            if path and candidate.is_file() and static.resolve() in candidate.parents:
                return FileResponse(candidate)
            return FileResponse(static / "index.html", headers={"Cache-Control": "no-cache"})

    return app


app = create_app()


def run() -> None:
    import uvicorn

    cfg = get_settings()
    uvicorn.run("identifiarr.main:app", host=cfg.host, port=cfg.webui_port, proxy_headers=True,
                log_level=cfg.log_level.lower())


if __name__ == "__main__":
    run()
