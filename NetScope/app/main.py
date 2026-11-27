"""NetScope FastAPI application entry point."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.responses import FileResponse, HTMLResponse, Response
from fastapi.staticfiles import StaticFiles

from . import __version__
from .config import STATIC_DIR
from .database import init_db
from .errors import install_error_handlers
from .logging_conf import configure_logging
from .routers import devices, reports, scans, system, traffic

log = logging.getLogger("netscope")


@asynccontextmanager
async def lifespan(_: FastAPI):
    configure_logging()
    init_db()
    log.info("NetScope %s prêt", __version__)
    yield
    log.info("NetScope arrêté")


app = FastAPI(
    title="NetScope",
    description="Analyse et surveillance du réseau local (usage local autorisé uniquement).",
    version=__version__,
    lifespan=lifespan,
)

install_error_handlers(app)

for router in (system.router, scans.router, devices.router, traffic.router, reports.router):
    app.include_router(router)

STATIC_DIR.mkdir(parents=True, exist_ok=True)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/favicon.svg", include_in_schema=False)
def favicon() -> Response:
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
        '<rect width="64" height="64" rx="14" fill="#0b1220"/>'
        '<circle cx="32" cy="32" r="19" fill="none" stroke="#38bdf8" stroke-width="3"/>'
        '<path d="M13 32h38M32 13c8 8 8 30 0 38M32 13c-8 8-8 30 0 38" '
        'fill="none" stroke="#38bdf8" stroke-width="2.5" opacity=".8"/>'
        '<circle cx="32" cy="32" r="5" fill="#34d399"/></svg>'
    )
    return Response(content=svg, media_type="image/svg+xml")
