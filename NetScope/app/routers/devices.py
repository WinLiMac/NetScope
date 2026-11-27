"""Device inventory and history endpoints."""

from __future__ import annotations

from fastapi import APIRouter

from .. import database as db

router = APIRouter(prefix="/api", tags=["appareils"])


@router.get("/devices")
def list_devices() -> dict:
    devices = db.get_latest_devices()
    return {
        "devices": devices,
        "total": len(devices),
        "new": sum(1 for device in devices if device["is_new"]),
    }


@router.get("/devices/{device_key}/history")
def device_history(device_key: str) -> dict:
    observations = db.get_device_history(device_key)
    if not observations:
        from ..errors import NotFoundError

        raise NotFoundError(f"Aucun historique pour {device_key!r}.")
    return {"device_key": device_key, "observations": observations}


@router.get("/stats")
def stats() -> dict:
    return db.get_stats()
