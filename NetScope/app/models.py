"""Pydantic request/response models for the HTTP API."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    target: str | None = Field(
        default=None,
        description="Réseau CIDR à analyser. Par défaut, le réseau local autorisé.",
        max_length=64,
    )
    timeout_ms: int | None = Field(default=None, ge=50, le=5000)
    max_workers: int | None = Field(default=None, ge=1, le=128)
    resolve_hostnames: bool | None = None
    sample_ms: int | None = Field(default=None, ge=100, le=5000)
    max_records: int | None = Field(default=None, ge=1, le=5000)


class OuiUpdateRequest(BaseModel):
    confirm: bool = Field(default=False, description="Doit être true pour autoriser le téléchargement.")


class HealthResponse(BaseModel):
    status: str
    version: str
    platform: str
    python: str
    database: str
    oui_source: str
    scan_running: bool


class MessageResponse(BaseModel):
    message: str
    data: dict[str, Any] | None = None
