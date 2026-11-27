"""JSON and standalone HTML report generation from persisted scans."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from typing import Any

from .. import database as db
from .. import __version__

PALETTE = [
    "#38bdf8", "#a78bfa", "#34d399", "#fbbf24", "#f472b6", "#22d3ee",
    "#fb923c", "#818cf8", "#4ade80", "#e879f9",
]


def build_report(scan_id: int) -> dict:
    scan = db.get_scan(scan_id)
    devices = db.get_scan_observations(scan_id)
    snapshots = db.get_scan_traffic(scan_id)
    snapshot = snapshots[-1] if snapshots else None
    connections = scan.get("connections_summary")
    if connections is None and snapshot:
        connections = {
            key: value for key, value in (snapshot.get("connections") or {}).items()
            if key != "records"
        }
    return {
        "report_type": "netscope-scan",
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "tool": {"name": "NetScope", "version": __version__},
        "scan": {
            key: scan.get(key)
            for key in (
                "id", "started_at", "finished_at", "status", "target", "gateway",
                "progress", "device_count", "new_device_count", "duration_ms", "error",
            )
        },
        "options": scan.get("options", {}),
        "devices": devices,
        "traffic": snapshot,
        "connections": connections or {},
        "topology_summary": {
            "devices": len(devices),
            "new_devices": sum(1 for device in devices if device["is_new"]),
            "gateway": scan.get("gateway"),
        },
    }


def render_json(report: dict) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False, default=str)


def _escape(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _donut(items: list[dict], name_key: str = "name") -> str:
    total = sum(int(item.get("count", 0)) for item in items)
    if not total:
        return '<p class="empty">Aucune donnée disponible.</p>'
    radius = 64.0
    circumference = 2 * 3.141592653589793 * radius
    offset = 0.0
    parts: list[str] = []
    for index, item in enumerate(items):
        count = int(item.get("count", 0))
        if not count:
            continue
        length = circumference * count / total
        color = PALETTE[index % len(PALETTE)]
        parts.append(
            f'<circle cx="90" cy="90" r="{radius}" fill="none" stroke="{color}" '
            f'stroke-width="20" stroke-dasharray="{length:.2f} {circumference:.2f}" '
            f'stroke-dashoffset="{-offset:.2f}" transform="rotate(-90 90 90)"/>'
        )
        offset += length
    legend = "".join(
        f'<li><span class="dot" style="background:{PALETTE[i % len(PALETTE)]}"></span>'
        f'{_escape(item.get(name_key))} — {int(item.get("count", 0))}</li>'
        for i, item in enumerate(items)
    )
    return (
        '<div class="chart"><svg viewBox="0 0 180 180" role="img" aria-label="Répartition">'
        + "".join(parts)
        + f'<text x="90" y="96" text-anchor="middle" class="total">{total}</text>'
        + '</svg><ul class="legend">'
        + legend
        + "</ul></div>"
    )


def _table(headers: list[str], rows: list[list[Any]]) -> str:
    head = "".join(f"<th>{_escape(header)}</th>" for header in headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{_escape(cell)}</td>" for cell in row) + "</tr>"
        for row in rows
    )
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def render_html(report: dict) -> str:
    scan = report["scan"]
    devices = report["devices"]
    traffic = report.get("traffic") or {}
    connections = report.get("connections") or {}
    totals = traffic.get("totals") or {}
    rates = traffic.get("rates") or {}
    services = connections.get("by_service") or []

    device_rows = [
        [
            device.get("ip"), device.get("mac") or "—", device.get("hostname") or "—",
            device.get("vendor") or "—",
            f"{device['response_ms']:.1f} ms" if device.get("response_ms") is not None else "—",
            "Nouveau" if device.get("is_new") else "Connu",
            device.get("discovery_method") or "—",
        ]
        for device in devices
    ]

    css = """
    :root{color-scheme:dark;--bg:#080d16;--panel:#101a29;--line:#1e3048;--text:#dce8f7;--muted:#8296af;--accent:#38bdf8;--green:#34d399;--amber:#fbbf24}
    *{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.55 "Segoe UI",system-ui,sans-serif}
    header{padding:28px 40px;border-bottom:1px solid var(--line);background:linear-gradient(120deg,#0d1727,#101a29)}
    header h1{margin:0;font-size:26px;letter-spacing:.5px}header p{margin:6px 0 0;color:var(--muted)}
    main{max-width:1180px;margin:0 auto;padding:32px 24px 60px}
    .brand{color:var(--accent);font-weight:700}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px;margin:24px 0}
    .card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px}.card b{display:block;font-size:24px;margin-top:6px}.card span{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.08em}
    section{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:22px;margin-bottom:22px}
    h2{font-size:15px;text-transform:uppercase;letter-spacing:.1em;color:var(--accent);margin:0 0 16px}
    table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top}
    th{color:var(--muted);font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.06em}tbody tr:hover{background:#152237}
    .chart{display:flex;align-items:center;gap:24px;flex-wrap:wrap}.chart svg{width:180px;height:180px}.chart .total{fill:var(--text);font-size:26px;font-weight:700}
    .legend{list-style:none;margin:0;padding:0;color:var(--muted)}.legend li{padding:3px 0}.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:8px}
    .empty{color:var(--muted)}footer{text-align:center;color:var(--muted);padding:20px;font-size:12px}
    @media print{body{background:#fff;color:#111}.card,section{background:#fff;border-color:#ccc}th,td{border-color:#ddd}header{background:#fff}}
    """

    body = f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Rapport NetScope — Analyse #{_escape(scan.get('id'))}</title>
<style>{css}</style></head><body>
<header>
  <h1><span class="brand">NetScope</span> — Rapport d'analyse réseau</h1>
  <p>Analyse #{_escape(scan.get('id'))} · {_escape(scan.get('target'))} ·
  {_escape(scan.get('started_at'))} · statut : {_escape(scan.get('status'))}</p>
</header>
<main>
  <div class="grid">
    <div class="card"><span>Appareils détectés</span><b>{len(devices)}</b></div>
    <div class="card"><span>Nouveaux appareils</span><b style="color:var(--green)">{sum(1 for d in devices if d['is_new'])}</b></div>
    <div class="card"><span>Passerelle</span><b style="font-size:18px">{_escape(scan.get('gateway') or '—')}</b></div>
    <div class="card"><span>Durée</span><b style="font-size:18px">{_escape(scan.get('duration_ms') or 0)} ms</b></div>
  </div>
  <section><h2>Appareils observés</h2>
    {_table(['IP', 'MAC', 'Nom d’hôte', 'Fabricant', 'RTT', 'Statut', 'Méthode'], device_rows) if device_rows else '<p class="empty">Aucun appareil détecté.</p>'}
  </section>
  <section><h2>Protocoles actifs (connexions observées)</h2>{_donut(services)}
    <p class="empty">Répartition issue de la table des sockets du système (ports/TCP/UDP), pas d'inspection de paquets.</p>
  </section>
  <section><h2>Statistiques de trafic</h2>
    {_table(['Métrique', 'Valeur'], [
        ['Source des compteurs', traffic.get('source') or '—'],
        ['Octets reçus (cumul)', totals.get('bytes_recv', '—')],
        ['Octets envoyés (cumul)', totals.get('bytes_sent', '—')],
        ['Paquets reçus (cumul)', totals.get('packets_recv', '—')],
        ['Paquets envoyés (cumul)', totals.get('packets_sent', '—')],
        ['Réception (octets/s)', rates.get('bytes_received_per_s', '—')],
        ['Envoi (octets/s)', rates.get('bytes_sent_per_s', '—')],
        ['Erreurs / rejets', f"{traffic.get('errors', '—')} / {traffic.get('discards', '—')}"],
        ['Connexions actives', connections.get('total', '—')],
    ])}
  </section>
  {f'<section><h2>Incident</h2><p>{_escape(scan.get("error"))}</p></section>' if scan.get('error') else ''}
</main>
<footer>Généré par NetScope {_escape(report['tool']['version'])} · {_escape(report['generated_at'])} · usage local et autorisé uniquement</footer>
</body></html>"""
    return body
