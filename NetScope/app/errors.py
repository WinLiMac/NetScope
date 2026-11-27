"""Centralised error types and FastAPI error handlers."""

from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

log = logging.getLogger("netscope")


class NetScopeError(Exception):
    """Base class for all expected NetScope failures."""

    code = "netscope_error"
    status_code = 500

    def __init__(self, message: str, details: object | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details

    def as_dict(self) -> dict:
        payload: dict = {"code": self.code, "message": self.message}
        if self.details is not None:
            payload["details"] = self.details
        return payload


class ConfigurationError(NetScopeError):
    code = "configuration_error"
    status_code = 400


class NetworkNotAllowedError(NetScopeError):
    code = "network_not_allowed"
    status_code = 403


class ScanError(NetScopeError):
    code = "scan_error"
    status_code = 400


class ConflictError(NetScopeError):
    code = "conflict"
    status_code = 409


class NotFoundError(NetScopeError):
    code = "not_found"
    status_code = 404


class ExternalServiceError(NetScopeError):
    code = "external_service_error"
    status_code = 503


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(NetScopeError)
    async def netscope_error_handler(_: Request, exc: NetScopeError) -> JSONResponse:
        log.warning("%s: %s", exc.code, exc.message)
        return JSONResponse(status_code=exc.status_code, content={"error": exc.as_dict()})

    @app.exception_handler(Exception)
    async def unexpected_error_handler(_: Request, exc: Exception) -> JSONResponse:
        log.exception("Unhandled error: %s", exc)
        return JSONResponse(
            status_code=500,
            content={
                "error": {
                    "code": "internal_error",
                    "message": "Une erreur interne est survenue. Consultez data/netscope.log.",
                }
            },
        )
