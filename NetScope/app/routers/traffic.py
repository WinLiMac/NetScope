"""Live traffic counters and socket analysis endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Query

from .. import database as db
from ..errors import ScanError
from ..scanners import traffic as traffic_scanner

router = APIRouter(prefix="/api", tags=["trafic"])


@router.get("/traffic")
def live_traffic(
    sample_ms: int = Query(default=1000, ge=100, le=5000),
    max_records: int = Query(default=200, ge=1, le=5000),
) -> dict:
    return traffic_scanner.capture_traffic(sample_ms, max_records)


@router.get("/traffic/history")
def traffic_history(scan_id: int) -> dict:
    snapshots = db.get_scan_traffic(scan_id)
    if not snapshots:
        raise ScanError(f"Aucune mesure de trafic pour l'analyse {scan_id}.")
    return {"scan_id": scan_id, "snapshots": snapshots}
