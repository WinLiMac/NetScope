"""OUI vendor resolution.

A small, curated seed list ships with NetScope. The complete IEEE OUI registry
can be imported explicitly by the user from the Settings page; no external
request is ever made automatically.
"""

from __future__ import annotations

import csv
import io
import logging
import os
import re
import tempfile
import threading
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from .config import OUI_FILE, OUI_SEED_FILE
from .errors import ExternalServiceError
from .scanners.hosts import normalise_mac

log = logging.getLogger("netscope")

IEEE_OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"
_HEX6 = re.compile(r"^[0-9a-f]{6}$", re.I)

_lock = threading.RLock()
_cache: dict[str, str] = {}
_cache_key: tuple[str, int] | None = None


def _normalise_prefix(value: str) -> str | None:
    compact = value.strip().replace(":", "").replace("-", "").replace(".", "").upper()
    if not _HEX6.match(compact):
        return None
    return ":".join(compact[i : i + 2] for i in range(0, 6, 2))


def _parse_csv(text: str) -> dict[str, str]:
    vendors: dict[str, str] = {}
    reader = csv.reader(io.StringIO(text))
    for row in reader:
        if len(row) < 2:
            continue
        prefix = _normalise_prefix(row[0])
        vendor = row[1].strip()
        if prefix and vendor and prefix not in vendors:
            vendors[prefix] = vendor
    return vendors


def _source_file() -> Path:
    return OUI_FILE if OUI_FILE.exists() else OUI_SEED_FILE


def _load() -> dict[str, str]:
    global _cache, _cache_key
    path = _source_file()
    try:
        stat = path.stat()
        key: tuple[str, int] = (str(path), stat.st_mtime_ns)
    except OSError as exc:
        raise ExternalServiceError(f"Base OUI indisponible : {exc}") from exc
    with _lock:
        if _cache_key != key:
            try:
                text = path.read_text(encoding="utf-8-sig", errors="replace")
            except OSError as exc:
                raise ExternalServiceError(f"Lecture de la base OUI impossible : {exc}") from exc
            _cache = _parse_csv(text)
            _cache_key = key
            log.info("Loaded %d OUI entries from %s", len(_cache), path.name)
        return _cache


def lookup_vendor(mac: str | None) -> tuple[str | None, str | None]:
    """Return (vendor, source) for a MAC address, or (None, None)."""
    normalised = normalise_mac(mac)
    if not normalised:
        return None, None
    prefix = ":".join(normalised.split(":")[:3]).upper()
    vendors = _load()
    source = "ieee" if OUI_FILE.exists() else "seed"
    return vendors.get(prefix), source


def status() -> dict:
    path = _source_file()
    vendors = _load()
    try:
        updated = datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc).isoformat()
    except OSError:
        updated = None
    return {
        "source": "ieee" if OUI_FILE.exists() else "seed_partial",
        "entries": len(vendors),
        "file": path.name,
        "updated_at": updated,
        "url": IEEE_OUI_URL,
    }


def import_ieee_oui(timeout: float = 45.0) -> dict:
    """Download the official IEEE OUI registry. Must be triggered explicitly."""
    request = urllib.request.Request(
        IEEE_OUI_URL,
        headers={"User-Agent": "NetScope/1.0 (local network tool; user-initiated update)"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(8_000_000)
    except Exception as exc:
        raise ExternalServiceError(
            f"Téléchargement de la base IEEE impossible : {exc}. "
            "Vérifiez la connexion Internet ou réessayez plus tard."
        ) from exc

    text = raw.decode("utf-8-sig", errors="replace")
    vendors = _parse_csv(text)
    if len(vendors) < 1000:
        raise ExternalServiceError(
            "Le fichier IEEE reçu est incomplet ou invalide ; la base locale n'a pas été modifiée."
        )

    OUI_FILE.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix="oui-", suffix=".csv", dir=str(OUI_FILE.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
        os.replace(tmp_name, OUI_FILE)
    except OSError as exc:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise ExternalServiceError(f"Écriture de la base OUI impossible : {exc}") from exc

    with _lock:
        _cache_key = None
    return status()
