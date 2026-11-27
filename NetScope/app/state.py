"""Shared application singletons."""

from __future__ import annotations

from .config import Settings
from .services.scan_service import ScanManager

settings = Settings()
scan_manager = ScanManager(settings)
