"""Scan orchestration: one background scan at a time, with live progress."""

from __future__ import annotations

import logging
import threading
import time
from typing import Any

from .. import database as db
from .. import oui
from ..config import Settings
from ..errors import ConflictError, ScanError
from ..models import ScanRequest
from ..scanners import hosts, traffic

log = logging.getLogger("netscope")


class ScanManager:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._lock = threading.RLock()
        self._active: dict[str, Any] | None = None

    # ------------------------------------------------------------------ status
    def status(self) -> dict:
        with self._lock:
            active = self._active
        if active:
            scan = db.get_scan(active["id"])
            return {
                "running": True,
                "scan_id": active["id"],
                "target": active["target"],
                "progress": scan["progress"],
                "message": scan["message"],
                "status": scan["status"],
            }
        latest = db.list_scans(1)
        return {
            "running": False,
            "scan_id": latest[0]["id"] if latest else None,
            "scan": latest[0] if latest else None,
        }

    def cancel(self) -> dict:
        with self._lock:
            if not self._active:
                return {"cancelled": False, "message": "Aucune analyse en cours."}
            self._active["cancel"].set()
            scan_id = self._active["id"]
        db.set_scan_status(scan_id, "cancelling", "Annulation demandée")
        return {"cancelled": True, "scan_id": scan_id, "message": "Annulation demandée."}

    # ------------------------------------------------------------------- start
    def start(self, request: ScanRequest) -> dict:
        with self._lock:
            if self._active:
                raise ConflictError(
                    f"Une analyse est déjà en cours (id {self._active['id']}). "
                    "Attendez la fin ou annulez-la."
                )

        interfaces = hosts.detect_interfaces()
        detected_networks = list(dict.fromkeys(iface.network for iface in interfaces))
        network = self.settings.validate_target(request.target, detected_networks)

        gateway = None
        for iface in interfaces:
            if iface.network == network or iface.network.overlaps(network):
                gateway = iface.gateway
                break
        if gateway is None:
            gateway = next((iface.gateway for iface in interfaces if iface.gateway), None)

        options = {
            "target": str(network),
            "gateway": gateway,
            "timeout_ms": request.timeout_ms
            if request.timeout_ms is not None
            else int(self.settings.get("ping_timeout_ms")),
            "max_workers": request.max_workers
            if request.max_workers is not None
            else int(self.settings.get("max_workers")),
            "resolve_hostnames": request.resolve_hostnames
            if request.resolve_hostnames is not None
            else bool(self.settings.get("resolve_hostnames")),
            "sample_ms": request.sample_ms
            if request.sample_ms is not None
            else int(self.settings.get("traffic_sample_ms")),
            "max_records": request.max_records
            if request.max_records is not None
            else int(self.settings.get("max_connections_stored")),
            "local_interfaces": [iface.as_dict() for iface in interfaces],
        }
        scan_id = db.create_scan(str(network), gateway, options)
        cancel_event = threading.Event()
        with self._lock:
            self._active = {"id": scan_id, "target": str(network), "cancel": cancel_event}

        worker = threading.Thread(
            target=self._run,
            args=(scan_id, network, interfaces, options, cancel_event),
            name=f"netscope-scan-{scan_id}",
            daemon=True,
        )
        worker.start()
        return {
            "scan_id": scan_id,
            "target": str(network),
            "gateway": gateway,
            "status": "queued",
        }

    # ------------------------------------------------------------------- worker
    def _run(self, scan_id, network, interfaces, options, cancel_event: threading.Event) -> None:
        started = time.monotonic()
        try:
            db.set_scan_status(scan_id, "running", "Analyse démarrée")
            local_ips = {iface.ip for iface in interfaces}

            def progress(done: int, total: int, message: str) -> None:
                percent = 5 + int((done / max(total, 1)) * 78) if total else 5
                db.update_progress(scan_id, percent, message)

            devices = hosts.sweep_network(
                network,
                timeout_ms=int(options["timeout_ms"]),
                max_workers=int(options["max_workers"]),
                resolve_hostnames=bool(options["resolve_hostnames"]),
                hostname_timeout_s=float(self.settings.get("hostname_timeout_s")),
                local_ips=local_ips,
                progress=progress,
                cancel=cancel_event,
            )
            if cancel_event.is_set():
                raise ScanError("Analyse annulée par l'utilisateur.")

            db.update_progress(scan_id, 88, "Résolution des fabricants (OUI)")
            new_count = 0
            for device in devices:
                vendor, source = oui.lookup_vendor(device.get("mac"))
                device["vendor"] = vendor
                device["vendor_source"] = source
                device["is_local"] = device["ip"] in local_ips
                if db.save_observation(scan_id, device):
                    new_count += 1

            db.update_progress(scan_id, 93, "Collecte des compteurs et connexions")
            snapshot = traffic.capture_traffic(
                sample_ms=int(options["sample_ms"]),
                max_records=int(options["max_records"]),
            )
            db.save_traffic(scan_id, snapshot)
            db.save_connections(scan_id, snapshot.get("connections", {}))

            if cancel_event.is_set():
                raise ScanError("Analyse annulée par l'utilisateur.")

            duration_ms = int((time.monotonic() - started) * 1000)
            db.finish_scan(
                scan_id,
                "completed",
                device_count=len(devices),
                new_device_count=new_count,
                duration_ms=duration_ms,
                message=f"{len(devices)} appareil(s) détecté(s)",
            )
            log.info(
                "Scan %d completed: %d devices, %d new, %d ms",
                scan_id, len(devices), new_count, duration_ms,
            )
        except Exception as exc:
            cancelled = cancel_event.is_set() and isinstance(exc, ScanError)
            if cancelled:
                log.info("Scan %d annulé", scan_id)
            else:
                log.exception("Scan %d failed: %s", scan_id, exc)
            db.finish_scan(
                scan_id,
                "cancelled" if cancelled else "failed",
                error=str(exc),
                duration_ms=int((time.monotonic() - started) * 1000),
                message="Analyse interrompue" if cancelled else "Analyse en échec",
            )
        finally:
            with self._lock:
                if self._active and self._active["id"] == scan_id:
                    self._active = None
