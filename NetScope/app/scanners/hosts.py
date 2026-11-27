"""Local interface detection, ICMP sweep, ARP cache and reverse DNS.

Everything in this module reads real state from the operating system. No
addresses, names or MACs are invented: a host is reported only if it answered
an ICMP echo or is present in the system ARP cache / local interface list.
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import logging
import os
import re
import socket
import subprocess
import threading
from dataclasses import dataclass, replace
from typing import Callable

log = logging.getLogger("netscope")

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
IS_WINDOWS = os.name == "nt"

PS_INTERFACES = r"""
$ErrorActionPreference='Stop'
Get-CimInstance Win32_NetworkAdapterConfiguration |
  Where-Object { $_.IPEnabled -eq $true -and $_.IPAddress } |
  ForEach-Object {
    [pscustomobject]@{
      Index      = $_.InterfaceIndex
      Description= $_.Description
      Mac        = $_.MacAddress
      IPs        = @($_.IPAddress | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' })
      Masks      = @($_.IPSubnet | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' })
      Gateways   = @($_.DefaultGateway | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' })
    }
  } | ConvertTo-Json -Depth 5 -Compress
"""

PS_IPV4_ROUTE = r"""
$ErrorActionPreference='SilentlyContinue'
Get-NetRoute -DestinationPrefix '0.0.0.0/0' |
  Where-Object { $_.NextHop -match '^\d+\.\d+\.\d+\.\d+$' } |
  Select-Object -First 1 -ExpandProperty NextHop
"""

PS_NEIGHBOURS = r"""
$ErrorActionPreference='SilentlyContinue'
Get-NetNeighbor -AddressFamily IPv4 |
  Where-Object { $_.LinkLayerAddress -and $_.LinkLayerAddress -ne '00-00-00-00-00-00' } |
  ForEach-Object {
    [pscustomobject]@{
      IP   = $_.IPAddress
      Mac  = $_.LinkLayerAddress
      State= $_.State.ToString()
    }
  } | ConvertTo-Json -Depth 3 -Compress
"""

MAC_RE = re.compile(r"^([0-9a-f]{2})[:\-.]([0-9a-f]{2})[:\-.]([0-9a-f]{2})[:\-.]([0-9a-f]{2})[:\-.]([0-9a-f]{2})[:\-.]([0-9a-f]{2})$", re.I)
ARP_ENTRY_RE = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"([0-9a-f]{2}(?:[:\-][0-9a-f]{2}){5})\s+(\w+)",
    re.I,
)


@dataclass(frozen=True)
class Interface:
    index: int
    description: str
    mac: str | None
    ip: str
    mask: str
    network: ipaddress.IPv4Network
    gateway: str | None

    def as_dict(self) -> dict:
        return {
            "index": self.index,
            "description": self.description,
            "mac": self.mac,
            "ip": self.ip,
            "netmask": self.mask,
            "network": str(self.network),
            "gateway": self.gateway,
        }


def run_command(args: list[str], timeout: float = 10.0) -> str:
    """Run a system command without opening a console window on Windows."""
    kwargs: dict = {}
    if IS_WINDOWS:
        kwargs["creationflags"] = CREATE_NO_WINDOW
    try:
        result = subprocess.run(
            args,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            **kwargs,
        )
    except subprocess.TimeoutExpired:
        log.debug("Command timed out: %s", " ".join(args))
        return ""
    except OSError as exc:
        log.warning("Cannot run %s: %s", args[0], exc)
        return ""
    return result.stdout or ""


def run_powershell(script: str, timeout: float = 15.0) -> str:
    return run_command(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script], timeout
    )


def _apply_route_gateway(interfaces: list[Interface]) -> None:
    """Fall back to the IPv4 default route when WMI exposes no IPv4 gateway."""
    if any(iface.gateway for iface in interfaces):
        return
    raw = run_powershell(PS_IPV4_ROUTE, 8).strip()
    if not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", raw):
        return
    for position, iface in enumerate(interfaces):
        try:
            if ipaddress.IPv4Address(raw) in iface.network:
                interfaces[position] = replace(iface, gateway=raw)
                return
        except ValueError:
            continue


def normalise_mac(value: str | None) -> str | None:
    if not value:
        return None
    candidate = value.strip().replace("-", ":")
    if len(candidate.split(":")) == 6:
        candidate = ":".join(part.lower() for part in candidate.split(":"))
    else:
        # Cisco style: aabb.ccdd.eeff
        compact = value.strip().replace(".", "")
        if re.fullmatch(r"[0-9a-f]{12}", compact, re.I):
            candidate = ":".join(compact[i : i + 2].lower() for i in range(0, 12, 2))
        else:
            return None
    return candidate if MAC_RE.match(candidate) else None


def _as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def detect_interfaces() -> list[Interface]:
    """Return active IPv4 interfaces with mask, network and default gateway."""
    interfaces: list[Interface] = []
    if IS_WINDOWS:
        raw = run_powershell(PS_INTERFACES)
        if raw.strip():
            try:
                import json

                payload = json.loads(raw)
                for entry in _as_list(payload):
                    ips = _as_list(entry.get("IPs"))
                    masks = _as_list(entry.get("Masks"))
                    gateways = _as_list(entry.get("Gateways"))
                    gateway = str(gateways[0]) if gateways else None
                    for position, ip in enumerate(ips):
                        mask = masks[position] if position < len(masks) else (
                            masks[0] if masks else None
                        )
                        if not ip or not mask:
                            continue
                        try:
                            network = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
                        except ValueError:
                            continue
                        interfaces.append(
                            Interface(
                                index=int(entry.get("Index") or 0),
                                description=str(entry.get("Description") or "Interface"),
                                mac=normalise_mac(entry.get("Mac")),
                                ip=str(ip),
                                mask=str(mask),
                                network=network,
                                gateway=gateway,
                            )
                        )
                if interfaces:
                    _apply_route_gateway(interfaces)
                    return interfaces
            except (ValueError, TypeError) as exc:
                log.warning("PowerShell interface parsing failed: %s", exc)

        # Fallback: ipconfig /all
        interfaces = _interfaces_from_ipconfig(run_command(["ipconfig", "/all"], 12))
        if interfaces:
            _apply_route_gateway(interfaces)
            return interfaces

    return _interfaces_from_ip_route()


def _interfaces_from_ipconfig(text: str) -> list[Interface]:
    interfaces: list[Interface] = []
    for block in re.split(r"\n\s*\n", text):
        ip_match = re.search(r"IPv4 Address[^\n:]*:\s*(\d+\.\d+\.\d+\.\d+)", block, re.I)
        mask_match = re.search(r"Subnet Mask[^\n:]*:\s*(\d+\.\d+\.\d+\.\d+)", block, re.I)
        if not (ip_match and mask_match):
            continue
        gateway_match = re.search(
            r"(?:Default Gateway|Passerelle par défaut)[^\n:]*:\s*(\d+\.\d+\.\d+\.\d+)",
            block, re.I,
        )
        mac_match = re.search(r"Physical Address[^\n:]*:\s*([0-9A-Fa-f\-]{17})", block, re.I)
        name_match = re.search(r"Description[^\n:]*:\s*(.+)", block, re.I)
        try:
            network = ipaddress.IPv4Network(
                f"{ip_match.group(1)}/{mask_match.group(1)}", strict=False
            )
        except ValueError:
            continue
        interfaces.append(
            Interface(
                index=len(interfaces) + 1,
                description=name_match.group(1).strip() if name_match else "Interface",
                mac=normalise_mac(mac_match.group(1)) if mac_match else None,
                ip=ip_match.group(1),
                mask=mask_match.group(1),
                network=network,
                gateway=gateway_match.group(1) if gateway_match else None,
            )
        )
    return interfaces


def _interfaces_from_ip_route() -> list[Interface]:
    """Non-Windows fallback using `ip -j address` when available."""
    import json

    raw = run_command(["ip", "-j", "-4", "addr"], 8)
    if not raw.strip():
        return []
    try:
        entries = json.loads(raw)
    except ValueError:
        return []
    interfaces: list[Interface] = []
    for entry in entries:
        for address in entry.get("addr_info", []):
            ip = address.get("local")
            prefix = address.get("prefixlen")
            if not ip or prefix is None:
                continue
            try:
                network = ipaddress.IPv4Network(f"{ip}/{prefix}", strict=False)
            except ValueError:
                continue
            interfaces.append(
                Interface(
                    index=int(entry.get("ifindex") or 0),
                    description=str(entry.get("ifname") or "Interface"),
                    mac=normalise_mac(entry.get("address")),
                    ip=str(ip),
                    mask=str(network.netmask),
                    network=network,
                    gateway=None,
                )
            )
    return interfaces


def read_arp_cache() -> dict[str, dict[str, str]]:
    """Return {ip: {mac, state}} from the live OS neighbour/ARP table."""
    entries: dict[str, dict[str, str]] = {}
    if IS_WINDOWS:
        raw = run_powershell(PS_NEIGHBOURS)
        if raw.strip():
            try:
                import json

                for item in _as_list(json.loads(raw)):
                    mac = normalise_mac(item.get("Mac"))
                    ip = str(item.get("IP") or "")
                    if mac and ip:
                        entries[ip] = {"mac": mac, "state": str(item.get("State") or "")}
                if entries:
                    return entries
            except (ValueError, TypeError) as exc:
                log.debug("Get-NetNeighbor parse failed: %s", exc)

    return parse_arp_text(run_command(["arp", "-a"], 8))


def parse_arp_text(text: str) -> dict[str, dict[str, str]]:
    """Parse the textual output of `arp -a` (Windows and Linux formats)."""
    entries: dict[str, dict[str, str]] = {}
    for line in text.splitlines():
        match = ARP_ENTRY_RE.match(line)
        if match:
            mac = normalise_mac(match.group(2))
            if mac:
                entries[match.group(1)] = {"mac": mac, "state": match.group(3)}
    return entries


def ping_host(ip: str, timeout_ms: int) -> float | None:
    """Return ICMP round-trip time in ms, or None when no reply was received."""
    if IS_WINDOWS:
        args = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    else:
        args = ["ping", "-c", "1", "-W", str(max(1, int(timeout_ms / 1000))), ip]
    output = run_command(args, timeout=max(2.0, timeout_ms / 1000 + 2.0))
    if not output:
        return None
    pattern = re.compile(
        rf"(?:Reply from|64 bytes from)\s+{re.escape(ip)}[^\n]*?"
        r"(?:bytes=\d+[^\n]*?time[=<]\s*([\d.]+)\s*ms|time[=<]\s*([\d.]+)\s*ms)",
        re.I,
    )
    match = pattern.search(output)
    if not match:
        return None
    value = match.group(1) or match.group(2)
    try:
        return float(value)
    except ValueError:
        return 0.0


def _resolve_hostname(ip: str) -> tuple[str, str | None]:
    try:
        name = socket.gethostbyaddr(ip)[0]
        return ip, name if name and name != ip else None
    except (socket.herror, socket.gaierror, OSError):
        return ip, None


def sweep_network(
    network: ipaddress.IPv4Network,
    *,
    timeout_ms: int,
    max_workers: int,
    resolve_hostnames: bool,
    hostname_timeout_s: float,
    local_ips: set[str] | None = None,
    progress: Callable[[int, int, str], None] | None = None,
    cancel: threading.Event | None = None,
) -> list[dict]:
    """Discover devices using ICMP echo + ARP cache + local interfaces."""
    local_ips = local_ips or set()
    hosts = [str(host) for host in network.hosts()]
    total = len(hosts)
    arp_before = read_arp_cache()
    if progress:
        progress(0, total, "Lecture de la table ARP initiale")

    replies: dict[str, float | None] = {}
    if cancel is None or not cancel.is_set():
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {
                pool.submit(ping_host, ip, timeout_ms): ip
                for ip in hosts
                if cancel is None or not cancel.is_set()
            }
            done_count = 0
            for future in concurrent.futures.as_completed(futures):
                ip = futures[future]
                done_count += 1
                if cancel is not None and cancel.is_set():
                    for pending in futures:
                        pending.cancel()
                    break
                try:
                    rtt = future.result()
                except Exception as exc:  # pragma: no cover - defensive
                    log.debug("Ping %s failed: %s", ip, exc)
                    rtt = None
                if rtt is not None:
                    replies[ip] = rtt
                if progress and (done_count % 8 == 0 or done_count == len(futures)):
                    progress(done_count, len(futures), f"Analyse ICMP : {done_count}/{len(futures)}")

    arp_after = read_arp_cache()
    merged_arp = dict(arp_before)
    merged_arp.update(arp_after)

    candidates: dict[str, dict] = {}
    for ip in local_ips:
        try:
            if ipaddress.IPv4Address(ip) in network:
                candidates[ip] = {
                    "ip": ip,
                    "mac": None,
                    "response_ms": None,
                    "discovery_method": "local_interface",
                }
        except ValueError:
            continue

    for ip, rtt in replies.items():
        candidates[ip] = {
            "ip": ip,
            "mac": merged_arp.get(ip, {}).get("mac"),
            "response_ms": rtt,
            "discovery_method": "icmp",
        }

    for ip, info in merged_arp.items():
        try:
            if ipaddress.IPv4Address(ip) not in network:
                continue
        except ValueError:
            continue
        if ip in candidates:
            candidates[ip]["mac"] = candidates[ip]["mac"] or info.get("mac")
        elif info.get("state", "").lower() not in {"stale", "failed"}:
            candidates[ip] = {
                "ip": ip,
                "mac": info.get("mac"),
                "response_ms": None,
                "discovery_method": "arp",
            }

    if progress:
        progress(total, total, f"Résolution des noms ({len(candidates)} hôtes)")

    if resolve_hostnames and candidates:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, max_workers)) as pool:
            futures = {
                pool.submit(_resolve_hostname, ip): ip
                for ip in candidates
                if ip not in local_ips
            }
            try:
                for future in concurrent.futures.as_completed(
                    futures, timeout=max(2.0, hostname_timeout_s * 3)
                ):
                    try:
                        _, name = future.result()
                    except Exception:
                        name = None
                    if name:
                        candidates[futures[future]]["hostname"] = name
            except concurrent.futures.TimeoutError:
                for future in futures:
                    future.cancel()
            for ip in local_ips:
                if ip in candidates:
                    try:
                        candidates[ip]["hostname"] = socket.gethostname()
                    except OSError:
                        candidates[ip]["hostname"] = None

    for device in candidates.values():
        device.setdefault("hostname", None)
        device["vendor"] = None
        device["vendor_source"] = None

    return sorted(
        candidates.values(),
        key=lambda item: int(ipaddress.IPv4Address(item["ip"])),
    )
