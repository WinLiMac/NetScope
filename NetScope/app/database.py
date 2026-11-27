"""SQLite persistence for scans, devices, observations, traffic and reports."""

from __future__ import annotations

import ipaddress
import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

from .config import DB_FILE
from .errors import NotFoundError

_init_lock = threading.Lock()
_initialised = False


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@contextmanager
def connection() -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(str(DB_FILE), timeout=15, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=15000")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    global _initialised
    with _init_lock:
        if _initialised and DB_FILE.exists():
            return
        DB_FILE.parent.mkdir(parents=True, exist_ok=True)
        with connection() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
                    started_at          TEXT NOT NULL,
                    finished_at         TEXT,
                    status              TEXT NOT NULL,
                    target              TEXT NOT NULL,
                    gateway             TEXT,
                    options             TEXT NOT NULL DEFAULT '{}',
                    progress            INTEGER NOT NULL DEFAULT 0,
                    message             TEXT NOT NULL DEFAULT '',
                    device_count        INTEGER NOT NULL DEFAULT 0,
                    new_device_count    INTEGER NOT NULL DEFAULT 0,
                    duration_ms         INTEGER,
                    error               TEXT,
                    connections_summary TEXT
                );

                CREATE TABLE IF NOT EXISTS devices (
                    device_key  TEXT PRIMARY KEY,
                    mac         TEXT,
                    first_seen  TEXT NOT NULL,
                    last_seen   TEXT NOT NULL,
                    ip          TEXT NOT NULL,
                    hostname    TEXT,
                    vendor      TEXT
                );

                CREATE TABLE IF NOT EXISTS observations (
                    id               INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id          INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                    device_key       TEXT NOT NULL,
                    mac              TEXT,
                    ip               TEXT NOT NULL,
                    hostname         TEXT,
                    vendor           TEXT,
                    vendor_source    TEXT,
                    is_local         INTEGER NOT NULL DEFAULT 0,
                    response_ms      REAL,
                    discovery_method TEXT,
                    is_new           INTEGER NOT NULL DEFAULT 0,
                    observed_at      TEXT NOT NULL,
                    UNIQUE(scan_id, device_key)
                );

                CREATE TABLE IF NOT EXISTS traffic_snapshots (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                    captured_at TEXT NOT NULL,
                    source      TEXT,
                    data        TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS connections (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id         INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                    captured_at     TEXT NOT NULL,
                    transport       TEXT,
                    local_address   TEXT,
                    local_port      INTEGER,
                    remote_address  TEXT,
                    remote_port     INTEGER,
                    state           TEXT,
                    pid             INTEGER,
                    service         TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_observations_scan ON observations(scan_id);
                CREATE INDEX IF NOT EXISTS idx_observations_device ON observations(device_key);
                CREATE INDEX IF NOT EXISTS idx_connections_scan ON connections(scan_id);
                CREATE INDEX IF NOT EXISTS idx_scans_started ON scans(started_at DESC);
                """
            )
        _initialised = True


def _row_to_dict(row: sqlite3.Row | None) -> dict | None:
    return dict(row) if row is not None else None


def _json_load(value: str | None, fallback):
    if not value:
        return fallback
    try:
        return json.loads(value)
    except ValueError:
        return fallback


def create_scan(target: str, gateway: str | None, options: dict) -> int:
    with connection() as conn:
        cursor = conn.execute(
            "INSERT INTO scans (started_at, status, target, gateway, options, progress, message) "
            "VALUES (?, 'queued', ?, ?, ?, 0, 'Analyse initialisée')",
            (utc_now(), target, gateway, json.dumps(options, ensure_ascii=False)),
        )
        return int(cursor.lastrowid)


def set_scan_status(scan_id: int, status: str, message: str | None = None) -> None:
    with connection() as conn:
        conn.execute(
            "UPDATE scans SET status=?, message=COALESCE(?, message) WHERE id=?",
            (status, message, scan_id),
        )


def update_progress(scan_id: int, progress: int, message: str) -> None:
    with connection() as conn:
        conn.execute(
            "UPDATE scans SET progress=?, message=? WHERE id=?",
            (int(max(0, min(100, progress))), message[:300], scan_id),
        )


def finish_scan(
    scan_id: int,
    status: str,
    *,
    device_count: int = 0,
    new_device_count: int = 0,
    duration_ms: int = 0,
    error: str | None = None,
    message: str = "",
) -> None:
    with connection() as conn:
        conn.execute(
            "UPDATE scans SET finished_at=?, status=?, progress=100, message=?, "
            "device_count=?, new_device_count=?, duration_ms=?, error=? WHERE id=?",
            (
                utc_now(), status, message[:300], device_count, new_device_count,
                duration_ms, error, scan_id,
            ),
        )


def save_observation(scan_id: int, device: dict) -> bool:
    """Persist an observation and return True when the device is newly seen."""
    mac = device.get("mac")
    device_key = mac or f"ip:{device['ip']}"
    timestamp = utc_now()
    with connection() as conn:
        existing = conn.execute(
            "SELECT device_key FROM devices WHERE device_key=?", (device_key,)
        ).fetchone()
        is_new = existing is None
        if is_new:
            conn.execute(
                "INSERT INTO devices (device_key, mac, first_seen, last_seen, ip, hostname, vendor) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    device_key, mac, timestamp, timestamp, device["ip"],
                    device.get("hostname"), device.get("vendor"),
                ),
            )
        else:
            conn.execute(
                "UPDATE devices SET last_seen=?, ip=?, "
                "hostname=COALESCE(?, hostname), vendor=COALESCE(?, vendor) WHERE device_key=?",
                (timestamp, device["ip"], device.get("hostname"), device.get("vendor"), device_key),
            )
        conn.execute(
            "INSERT OR REPLACE INTO observations "
            "(scan_id, device_key, mac, ip, hostname, vendor, vendor_source, is_local, "
            " response_ms, discovery_method, is_new, observed_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                scan_id, device_key, mac, device["ip"], device.get("hostname"),
                device.get("vendor"), device.get("vendor_source"),
                1 if device.get("is_local") else 0, device.get("response_ms"),
                device.get("discovery_method"), 1 if is_new else 0, timestamp,
            ),
        )
    return is_new


def save_traffic(scan_id: int, snapshot: dict) -> None:
    with connection() as conn:
        conn.execute(
            "INSERT INTO traffic_snapshots (scan_id, captured_at, source, data) VALUES (?, ?, ?, ?)",
            (
                scan_id, snapshot.get("captured_at") or utc_now(), snapshot.get("source"),
                json.dumps(snapshot, ensure_ascii=False, default=str),
            ),
        )


def save_connections(scan_id: int, analysis: dict) -> None:
    summary = {key: value for key, value in analysis.items() if key != "records"}
    with connection() as conn:
        conn.execute(
            "UPDATE scans SET connections_summary=? WHERE id=?",
            (json.dumps(summary, ensure_ascii=False, default=str), scan_id),
        )
        conn.executemany(
            "INSERT INTO connections (scan_id, captured_at, transport, local_address, "
            "local_port, remote_address, remote_port, state, pid, service) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    scan_id, analysis.get("captured_at") or utc_now(),
                    item.get("transport"), item.get("local_address"), item.get("local_port"),
                    item.get("remote_address"), item.get("remote_port"), item.get("state"),
                    item.get("pid"), item.get("service"),
                )
                for item in analysis.get("records", [])
            ],
        )


def get_scan(scan_id: int) -> dict:
    with connection() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    if row is None:
        raise NotFoundError(f"Analyse {scan_id} introuvable.")
    scan = _row_to_dict(row) or {}
    scan["options"] = _json_load(scan.get("options"), {})
    scan["connections_summary"] = _json_load(scan.get("connections_summary"), None)
    return scan


def list_scans(limit: int = 50) -> list[dict]:
    with connection() as conn:
        rows = conn.execute(
            "SELECT id, started_at, finished_at, status, target, device_count, "
            "new_device_count, duration_ms, error, message FROM scans "
            "ORDER BY id DESC LIMIT ?",
            (max(1, min(limit, 500)),),
        ).fetchall()
    return [_row_to_dict(row) or {} for row in rows]


def delete_scan(scan_id: int) -> None:
    with connection() as conn:
        cursor = conn.execute("DELETE FROM scans WHERE id=?", (scan_id,))
    if cursor.rowcount == 0:
        raise NotFoundError(f"Analyse {scan_id} introuvable.")


def get_scan_observations(scan_id: int) -> list[dict]:
    with connection() as conn:
        rows = conn.execute(
            "SELECT * FROM observations WHERE scan_id=? ORDER BY ip", (scan_id,)
        ).fetchall()
    devices = [_row_to_dict(row) or {} for row in rows]
    for device in devices:
        device["is_local"] = bool(device["is_local"])
        device["is_new"] = bool(device["is_new"])
    return _sort_devices(devices)


def get_scan_traffic(scan_id: int) -> list[dict]:
    with connection() as conn:
        rows = conn.execute(
            "SELECT * FROM traffic_snapshots WHERE scan_id=? ORDER BY id", (scan_id,)
        ).fetchall()
    return [_json_load(row["data"], {}) for row in rows]


def _sort_devices(devices: list[dict]) -> list[dict]:
    def key(device: dict):
        try:
            return (0, int(ipaddress.IPv4Address(device["ip"])))
        except (ValueError, KeyError):
            return (1, 0)
    return sorted(devices, key=key)


def get_latest_devices() -> list[dict]:
    with connection() as conn:
        rows = conn.execute(
            """
            SELECT o.*, d.first_seen AS device_first_seen, d.last_seen AS device_last_seen,
                   (SELECT COUNT(*) FROM observations x WHERE x.device_key=o.device_key) AS sightings
            FROM observations o
            JOIN (SELECT device_key, MAX(id) AS latest_id FROM observations GROUP BY device_key) last
              ON last.latest_id = o.id
            JOIN devices d ON d.device_key = o.device_key
            """
        ).fetchall()
    devices = [_row_to_dict(row) or {} for row in rows]
    for device in devices:
        device["is_local"] = bool(device["is_local"])
        device["is_new"] = bool(device["is_new"])
    return _sort_devices(devices)


def get_device_history(device_key: str) -> list[dict]:
    with connection() as conn:
        rows = conn.execute(
            "SELECT o.*, s.started_at FROM observations o "
            "JOIN scans s ON s.id=o.scan_id WHERE o.device_key=? ORDER BY o.id DESC",
            (device_key,),
        ).fetchall()
    return [_row_to_dict(row) or {} for row in rows]


def get_stats() -> dict:
    with connection() as conn:
        scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        devices = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
        new_devices = conn.execute(
            "SELECT COUNT(*) FROM devices WHERE strftime('%Y-%m-%d', first_seen) = "
            "strftime('%Y-%m-%d', 'now')"
        ).fetchone()[0]
        last = conn.execute(
            "SELECT id, started_at, status FROM scans ORDER BY id DESC LIMIT 1"
        ).fetchone()
    return {
        "scans": scans,
        "devices": devices,
        "new_devices_today": new_devices,
        "last_scan": _row_to_dict(last),
    }
