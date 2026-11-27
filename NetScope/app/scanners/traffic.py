"""Real traffic counters and active-connection analysis.

Counter values come from Windows `Get-NetAdapterStatistics` (with `netstat -e`
as fallback). Connection data comes from the OS socket table (`netstat -ano`).
Protocol labels are derived from the port numbers actually in use; NetScope
does NOT perform deep packet inspection and says so in its reports.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import time
from collections import Counter
from datetime import datetime, timezone

from .hosts import IS_WINDOWS, run_command, run_powershell

log = logging.getLogger("netscope")

PS_ADAPTER_STATS = r"""
$ErrorActionPreference='Stop'
Get-NetAdapterStatistics |
  ForEach-Object {
    [pscustomobject]@{
      Name              = $_.Name
      ReceivedBytes     = [int64]$_.ReceivedBytes
      SentBytes         = [int64]$_.SentBytes
      ReceivedPackets   = [int64]($_.ReceivedUnicastPackets + $_.ReceivedMulticastPackets + $_.ReceivedBroadcastPackets)
      SentPackets       = [int64]($_.SentUnicastPackets + $_.SentMulticastPackets + $_.SentBroadcastPackets)
      ReceivedErrors    = [int64]$_.ReceivedPacketErrors
      SentErrors        = [int64]$_.OutboundPacketErrors
      ReceivedDiscards  = [int64]$_.ReceivedDiscardedPackets
      SentDiscards      = [int64]$_.OutboundDiscardedPackets
    }
  } | ConvertTo-Json -Depth 3 -Compress
"""

SERVICE_PORTS: dict[int, str] = {
    20: "FTP", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP", 88: "Kerberos",
    110: "POP3", 123: "NTP", 135: "MS-RPC", 137: "NetBIOS", 138: "NetBIOS",
    139: "NetBIOS", 143: "IMAP", 161: "SNMP", 162: "SNMP", 389: "LDAP",
    443: "HTTPS", 445: "SMB", 465: "SMTPS", 500: "IKE", 514: "Syslog",
    587: "SMTP", 631: "IPP", 636: "LDAPS", 993: "IMAPS", 995: "POP3S",
    1080: "SOCKS", 1194: "OpenVPN", 1433: "MSSQL", 1521: "Oracle DB",
    1883: "MQTT", 2049: "NFS", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 5985: "WinRM", 6379: "Redis", 8080: "HTTP-alt",
    8443: "HTTPS-alt", 8883: "MQTT-TLS", 9200: "Elasticsearch",
}

LISTENING_STATES = {"LISTENING", "LISTEN", "ÉCOUTE", "ECOUTE", "EN ATTENTE"}
NETSTAT_LABELS = {
    "bytes": ("bytes", "octets"),
    "packets": ("unicast packets", "paquets unicast", "paquets de monodiffusion"),
    "non_unicast": ("non-unicast packets", "paquets non unicast"),
    "discards": ("discards", "rejets", "abandonnés"),
    "errors": ("errors", "erreurs"),
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _adapter_counters() -> dict[str, int] | None:
    raw = run_powershell(PS_ADAPTER_STATS, 12)
    if not raw.strip():
        return None
    try:
        adapters = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(adapters, list) or not adapters:
        return None
    keys = (
        "ReceivedBytes", "SentBytes", "ReceivedPackets", "SentPackets",
        "ReceivedErrors", "SentErrors", "ReceivedDiscards", "SentDiscards",
    )
    totals = {key: 0 for key in keys}
    for adapter in adapters:
        for key in keys:
            try:
                totals[key] += int(adapter.get(key) or 0)
            except (TypeError, ValueError):
                continue
    return totals


def parse_netstat_e(text: str) -> dict[str, int] | None:
    """Parse `netstat -e` (English or French Windows labels)."""
    result: dict[str, int] = {
        "bytes_recv": 0, "bytes_sent": 0, "packets_recv": 0,
        "packets_sent": 0, "errors": 0, "discards": 0,
    }
    found = False
    for line in text.splitlines():
        lowered = line.strip().lower()
        parts = lowered.split()
        if len(parts) < 2:
            continue
        label = " ".join(parts[:2])
        numeric = [part for part in parts[1:] if part.isdigit()]
        if len(numeric) < 2:
            continue
        mapping = None
        for key, aliases in NETSTAT_LABELS.items():
            if any(label.startswith(alias) for alias in aliases):
                mapping = key
                break
        if mapping is None:
            continue
        found = True
        recv, sent = int(numeric[0]), int(numeric[1])
        if mapping == "bytes":
            result["bytes_recv"], result["bytes_sent"] = recv, sent
        elif mapping == "packets":
            result["packets_recv"], result["packets_sent"] = recv, sent
        elif mapping == "errors":
            result["errors"] = recv + sent
        elif mapping == "discards":
            result["discards"] = recv + sent
    return result if found else None


def _netstat_counters() -> dict[str, int] | None:
    return parse_netstat_e(run_command(["netstat", "-e"], 10))


def _to_os_counter(totals: dict[str, int] | None) -> dict[str, int] | None:
    if totals is None:
        return None
    return {
        "bytes_recv": totals.get("ReceivedBytes", 0),
        "bytes_sent": totals.get("SentBytes", 0),
        "packets_recv": totals.get("ReceivedPackets", 0),
        "packets_sent": totals.get("SentPackets", 0),
        "errors": totals.get("ReceivedErrors", 0) + totals.get("SentErrors", 0),
        "discards": totals.get("ReceivedDiscards", 0) + totals.get("SentDiscards", 0),
    }


def _rate(later: int, earlier: int, elapsed: float) -> float:
    if elapsed <= 0 or later < earlier:
        return 0.0
    return round((later - earlier) / elapsed, 2)


def capture_interface_stats(sample_ms: int = 1000) -> dict:
    """Sample real OS counters twice and compute per-second deltas."""
    source = "Get-NetAdapterStatistics"
    first = _to_os_counter(_adapter_counters())
    if first is None:
        source = "netstat -e"
        first = _netstat_counters()
    if first is None:
        return {
            "source": None,
            "available": False,
            "error": "Compteurs réseau indisponibles sur ce système.",
            "captured_at": _utc_now(),
        }

    elapsed = sample_ms / 1000.0
    time.sleep(elapsed)
    second = _to_os_counter(_adapter_counters()) if source == "Get-NetAdapterStatistics" else _netstat_counters()
    if second is None:
        second = first
        elapsed = 0.0

    return {
        "source": source,
        "available": True,
        "captured_at": _utc_now(),
        "sample_ms": sample_ms,
        "totals": first,
        "rates": {
            "bytes_received_per_s": _rate(second["bytes_recv"], first["bytes_recv"], elapsed),
            "bytes_sent_per_s": _rate(second["bytes_sent"], first["bytes_sent"], elapsed),
            "packets_received_per_s": _rate(second["packets_recv"], first["packets_recv"], elapsed),
            "packets_sent_per_s": _rate(second["packets_sent"], first["packets_sent"], elapsed),
        },
        "errors": second["errors"],
        "discards": second["discards"],
    }


def _split_endpoint(endpoint: str) -> tuple[str, int | None]:
    address, separator, port = endpoint.rpartition(":")
    if not separator:
        return endpoint, None
    try:
        return address.strip("[]"), int(port)
    except ValueError:
        return address.strip("[]"), None


def parse_connections(text: str) -> list[dict]:
    """Parse the OS socket table into structured records."""
    records: list[dict] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        protocol = parts[0].upper()
        if protocol not in {"TCP", "UDP", "TCPV6", "UDPV6"}:
            continue
        local_address, local_port = _split_endpoint(parts[1])
        remote_address, remote_port = _split_endpoint(parts[2])
        state = None
        pid = None
        for token in parts[3:]:
            if token.isdigit() and pid is None:
                pid = int(token)
            elif not token.isdigit() and state is None:
                state = token.upper()
        service_port = remote_port
        if service_port is None or (state and state in LISTENING_STATES):
            service_port = local_port
        records.append(
            {
                "transport": "TCP" if protocol.startswith("TCP") else "UDP",
                "local_address": local_address,
                "local_port": local_port,
                "remote_address": remote_address,
                "remote_port": remote_port,
                "state": state,
                "pid": pid,
                "service": SERVICE_PORTS.get(service_port or -1, "Autre"),
            }
        )
    return records


def analyze_connections(max_records: int = 500) -> dict:
    """Read active sockets and aggregate real protocol/port statistics."""
    records: list[dict] = []
    if IS_WINDOWS:
        for protocol in ("TCP", "UDP"):
            records.extend(
                parse_connections(run_command(["netstat", "-ano", "-p", protocol], 12))
            )
    else:
        records.extend(parse_connections(run_command(["netstat", "-an"], 12)))

    # Deduplicate identical socket rows (netstat can repeat entries).
    seen: set[tuple] = set()
    unique: list[dict] = []
    for record in records:
        key = (
            record["transport"], record["local_address"], record["local_port"],
            record["remote_address"], record["remote_port"], record["state"], record["pid"],
        )
        if key not in seen:
            seen.add(key)
            unique.append(record)

    service_counts = Counter(item["service"] for item in unique)
    state_counts = Counter(item["state"] or "N/A" for item in unique)
    transport_counts = Counter(item["transport"] for item in unique)
    remote_counts = Counter(
        item["remote_address"]
        for item in unique
        if item["remote_address"] not in {"*", "0.0.0.0", "::", "[::]"}
    )
    total = len(unique)

    def as_percent(count: int) -> float:
        return round(count * 100 / total, 1) if total else 0.0

    return {
        "captured_at": _utc_now(),
        "source": "netstat (table des sockets du système)",
        "total": total,
        "by_transport": [
            {"name": name, "count": count, "percent": as_percent(count)}
            for name, count in transport_counts.most_common()
        ],
        "by_service": [
            {"name": name, "count": count, "percent": as_percent(count)}
            for name, count in service_counts.most_common()
        ],
        "by_state": [
            {"name": name, "count": count, "percent": as_percent(count)}
            for name, count in state_counts.most_common()
        ],
        "top_remote_hosts": [
            {"address": address, "connections": count}
            for address, count in remote_counts.most_common(10)
        ],
        "records": unique[:max_records],
        "truncated": len(unique) > max_records,
    }


def capture_traffic(sample_ms: int = 1000, max_records: int = 500) -> dict:
    """Full live traffic snapshot: interface counters + socket analysis."""
    snapshot = capture_interface_stats(sample_ms)
    snapshot["connections"] = analyze_connections(max_records)
    return snapshot


def is_ipv4(value: str | None) -> bool:
    if not value:
        return False
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False
