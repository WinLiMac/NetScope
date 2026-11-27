"""Build a device graph from observed ARP/ICMP results and real sockets."""

from __future__ import annotations

import ipaddress

from .. import database as db
from ..scanners.traffic import is_ipv4


def _ip_or_none(value: str | None) -> str | None:
    if is_ipv4(value):
        return str(ipaddress.IPv4Address(value))
    return None


def build_topology(scan_id: int) -> dict:
    scan = db.get_scan(scan_id)
    devices = db.get_scan_observations(scan_id)
    snapshots = db.get_scan_traffic(scan_id)
    gateway = scan.get("gateway")
    known_ips = {device["ip"] for device in devices}

    nodes: list[dict] = []
    for device in devices:
        ip = device["ip"]
        node_type = "local" if device["is_local"] else "device"
        if gateway and ip == gateway:
            node_type = "gateway"
        nodes.append(
            {
                "id": ip,
                "ip": ip,
                "label": device.get("hostname") or ip,
                "mac": device.get("mac"),
                "vendor": device.get("vendor"),
                "type": node_type,
                "is_new": bool(device["is_new"]),
                "response_ms": device.get("response_ms"),
                "discovery_method": device.get("discovery_method"),
            }
        )

    if gateway and gateway not in known_ips:
        nodes.append(
            {
                "id": gateway,
                "ip": gateway,
                "label": gateway,
                "mac": None,
                "vendor": None,
                "type": "gateway",
                "is_new": False,
                "response_ms": None,
                "discovery_method": "system_gateway",
            }
        )

    edges: dict[tuple[str, str], dict] = {}
    if gateway:
        for device in devices:
            if device["ip"] != gateway:
                key = tuple(sorted((gateway, device["ip"])))
                edges[key] = {
                    "source": gateway,
                    "target": device["ip"],
                    "kind": "lan",
                    "label": "LAN / ARP",
                }

    records: list[dict] = []
    if snapshots:
        records = (snapshots[-1].get("connections") or {}).get("records") or []
    for record in records:
        local_ip = _ip_or_none(record.get("local_address"))
        remote_ip = _ip_or_none(record.get("remote_address"))
        if not local_ip or not remote_ip or local_ip == remote_ip:
            continue
        if local_ip not in known_ips or remote_ip not in known_ips:
            continue
        key = tuple(sorted((local_ip, remote_ip)))
        if key not in edges:
            edges[key] = {
                "source": local_ip,
                "target": remote_ip,
                "kind": "connection",
                "label": record.get("service") or "TCP/UDP",
                "transport": record.get("transport"),
            }

    edge_list = list(edges.values())
    return {
        "scan_id": scan_id,
        "target": scan.get("target"),
        "gateway": gateway,
        "nodes": nodes,
        "edges": edge_list,
        "stats": {
            "nodes": len(nodes),
            "lan_links": sum(1 for edge in edge_list if edge["kind"] == "lan"),
            "observed_links": sum(1 for edge in edge_list if edge["kind"] == "connection"),
        },
    }
