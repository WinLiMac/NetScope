"""Report generation and download endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Query
from fastapi.responses import HTMLResponse, PlainTextResponse

from ..services import report_service

router = APIRouter(prefix="/api", tags=["rapports"])


@router.get("/scans/{scan_id}/report/json")
def json_report(scan_id: int) -> PlainTextResponse:
    report = report_service.build_report(scan_id)
    content = report_service.render_json(report)
    return PlainTextResponse(
        content=content,
        media_type="application/json; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="netscope-scan-{scan_id}.json"',
        },
    )


@router.get("/scans/{scan_id}/report/html", response_class=HTMLResponse)
def html_report(
    scan_id: int, download: bool = Query(default=False)
) -> HTMLResponse:
    report = report_service.build_report(scan_id)
    content = report_service.render_html(report)
    headers = {}
    if download:
        headers["Content-Disposition"] = (
            f'attachment; filename="netscope-scan-{scan_id}.html"'
        )
    return HTMLResponse(content=content, headers=headers)
