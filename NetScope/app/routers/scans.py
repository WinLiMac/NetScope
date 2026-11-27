"""Scan lifecycle endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Query

from .. import database as db
from ..models import ScanRequest
from ..services import topology as topology_service
from ..state import scan_manager

router = APIRouter(prefix="/api", tags=["analyses"])


@router.post("/scans", status_code=202)
def start_scan(payload: ScanRequest) -> dict:
    return scan_manager.start(payload)


@router.get("/scans/status")
def scan_status() -> dict:
    return scan_manager.status()


@router.post("/scans/cancel")
def cancel_scan() -> dict:
    return scan_manager.cancel()


@router.get("/scans")
def list_scans(limit: int = Query(default=50, ge=1, le=500)) -> dict:
    scans = db.list_scans(limit)
    stats = db.get_stats()
    return {"scans": scans, "stats": stats}


@router.get("/scans/{scan_id}")
def get_scan(scan_id: int) -> dict:
    scan = db.get_scan(scan_id)
    traffic = db.get_scan_traffic(scan_id)
    return {
        **scan,
        "devices": db.get_scan_observations(scan_id),
        "traffic": traffic[-1] if traffic else None,
        "traffic_history": traffic,
    }


@router.get("/scans/{scan_id}/topology")
def get_topology(scan_id: int) -> dict:
    return topology_service.build_topology(scan_id)


@router.delete("/scans/{scan_id}")
def remove_scan(scan_id: int) -> dict:
    db.delete_scan(scan_id)
    return {"message": f"Analyse {scan_id} supprimée."}
