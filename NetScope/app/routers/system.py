"""Health, network discovery, configuration and OUI endpoints."""

from __future__ import annotations

import platform
import sys
from typing import Any

from fastapi import APIRouter

from .. import __version__
from .. import database as db
from .. import oui
from ..config import DB_FILE
from ..errors import ConfigurationError
from ..models import OuiUpdateRequest
from ..scanners import hosts
from ..state import scan_manager, settings

router = APIRouter(prefix="/api", tags=["système"])


@router.get("/health")
def health() -> dict:
    return {
        "status": "ok",
        "version": __version__,
        "platform": platform.platform(),
        "python": sys.version.split()[0],
        "database": str(DB_FILE.name),
        "oui_source": oui.status()["source"],
        "scan_running": scan_manager.status()["running"],
    }


@router.get("/network")
def network() -> dict:
    interfaces = hosts.detect_interfaces()
    detected = list(dict.fromkeys(iface.network for iface in interfaces))
    allowed = settings.allowed_networks(detected)
    gateway = next((iface.gateway for iface in interfaces if iface.gateway), None)
    return {
        "interfaces": [iface.as_dict() for iface in interfaces],
        "detected_networks": [str(net) for net in detected],
        "allowed_networks": [str(net) for net in allowed],
        "authorisation_mode": "explicit" if settings.get("allowed_networks") else "local_interfaces",
        "suggested_target": str(allowed[0]) if allowed else None,
        "gateway": gateway,
    }


@router.get("/config")
def get_config() -> dict:
    return settings.snapshot()


@router.put("/config")
def update_config(payload: dict[str, Any]) -> dict:
    return settings.update(payload)


@router.get("/oui/status")
def oui_status() -> dict:
    return oui.status()


@router.post("/oui/update")
def oui_update(payload: OuiUpdateRequest) -> dict:
    if not payload.confirm:
        raise ConfigurationError(
            "Confirmation requise : envoyez {\"confirm\": true} pour télécharger la base IEEE OUI."
        )
    return oui.import_ieee_oui()
