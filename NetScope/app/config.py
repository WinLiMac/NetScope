"""Configuration loading, validation and network authorisation rules.

NetScope never scans an arbitrary address range: a target must be a subnet of
either an explicitly configured allow-list or one of the local interfaces
detected at runtime.
"""

from __future__ import annotations

import ipaddress
import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Any

from .errors import ConfigurationError, NetworkNotAllowedError, ScanError

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
STATIC_DIR = ROOT / "static"
CONFIG_FILE = ROOT / "config.json"
DB_FILE = DATA_DIR / "netscope.db"
LOG_FILE = DATA_DIR / "netscope.log"
OUI_FILE = DATA_DIR / "oui.csv"
OUI_SEED_FILE = DATA_DIR / "oui_seed.csv"

DEFAULTS: dict[str, Any] = {
    "host": "127.0.0.1",
    "port": 8765,
    "allowed_networks": [],
    "allow_private_only": True,
    "max_hosts_per_scan": 512,
    "ping_timeout_ms": 800,
    "max_workers": 32,
    "resolve_hostnames": True,
    "hostname_timeout_s": 1.5,
    "traffic_sample_ms": 1000,
    "max_connections_stored": 500,
}

_RANGES: dict[str, tuple[int, int]] = {
    "port": (1, 65535),
    "max_hosts_per_scan": (1, 4096),
    "ping_timeout_ms": (50, 5000),
    "max_workers": (1, 128),
    "hostname_timeout_s": (0.2, 5.0),
    "traffic_sample_ms": (100, 5000),
    "max_connections_stored": (1, 5000),
}


def normalise_network(value: str) -> ipaddress.IPv4Network:
    try:
        return ipaddress.IPv4Network(str(value).strip(), strict=False)
    except (ValueError, ipaddress.AddressValueError) as exc:
        raise ConfigurationError(f"Réseau CIDR invalide : {value!r}") from exc


def is_safe_network(network: ipaddress.IPv4Network) -> bool:
    return bool(network.is_private or network.is_link_local)


class Settings:
    """Thread-safe view over config.json with defaults."""

    def __init__(self, path: Path = CONFIG_FILE) -> None:
        self.path = Path(path)
        self._lock = threading.RLock()
        self.values: dict[str, Any] = dict(DEFAULTS)
        self.load()

    # ---------------------------------------------------------------- loading
    def load(self) -> None:
        if not self.path.exists():
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ConfigurationError(f"Impossible de lire config.json : {exc}") from exc
        if not isinstance(data, dict):
            raise ConfigurationError("config.json doit contenir un objet JSON.")
        unknown = sorted(set(data) - set(DEFAULTS))
        if unknown:
            raise ConfigurationError(f"Clés de configuration inconnues : {', '.join(unknown)}")
        with self._lock:
            for key, value in data.items():
                self.values[key] = value
            self._validate(self.values)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            values = dict(self.values)
        values["allowed_networks"] = [
            str(normalise_network(item)) for item in values["allowed_networks"]
        ]
        return values

    def get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            return self.values.get(key, default)

    # --------------------------------------------------------------- updating
    def update(self, patch: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(patch, dict):
            raise ConfigurationError("La configuration doit être un objet JSON.")
        unknown = sorted(set(patch) - set(DEFAULTS))
        if unknown:
            raise ConfigurationError(f"Clés de configuration inconnues : {', '.join(unknown)}")
        with self._lock:
            candidate = dict(self.values)
            candidate.update(patch)
            self._validate(candidate)
            self.values = candidate
            payload = dict(candidate)
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                fd, tmp_name = tempfile.mkstemp(
                    prefix="config-", suffix=".json", dir=str(self.path.parent)
                )
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as handle:
                        json.dump(payload, handle, indent=2, ensure_ascii=False)
                        handle.write("\n")
                    os.replace(tmp_name, self.path)
                except Exception:
                    if os.path.exists(tmp_name):
                        os.unlink(tmp_name)
                    raise
            except OSError as exc:
                raise ConfigurationError(f"Impossible d'écrire config.json : {exc}") from exc
        return self.snapshot()

    def _validate(self, values: dict[str, Any]) -> None:
        for key, (low, high) in _RANGES.items():
            value = values.get(key)
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ConfigurationError(f"{key} doit être un nombre.")
            if not low <= value <= high:
                raise ConfigurationError(f"{key} doit être compris entre {low} et {high}.")
        for key in ("max_hosts_per_scan", "port", "max_workers", "max_connections_stored"):
            if int(values[key]) != values[key]:
                raise ConfigurationError(f"{key} doit être un entier.")
        if not isinstance(values["host"], str) or not values["host"].strip():
            raise ConfigurationError("host doit être une chaîne non vide.")
        if not isinstance(values["allow_private_only"], bool):
            raise ConfigurationError("allow_private_only doit être un booléen.")
        if not isinstance(values["resolve_hostnames"], bool):
            raise ConfigurationError("resolve_hostnames doit être un booléen.")
        networks = values["allowed_networks"]
        if not isinstance(networks, list):
            raise ConfigurationError("allowed_networks doit être une liste de CIDR.")
        normalised: list[str] = []
        for item in networks:
            network = normalise_network(str(item))
            if values["allow_private_only"] and not is_safe_network(network):
                raise NetworkNotAllowedError(
                    f"Le réseau {network} n'est pas privé. "
                    "Désactivez allow_private_only uniquement si vous êtes autorisé."
                )
            normalised.append(str(network))
        values["allowed_networks"] = normalised

    # --------------------------------------------------------------- scanning
    def allowed_networks(
        self, detected: list[ipaddress.IPv4Network]
    ) -> list[ipaddress.IPv4Network]:
        explicit = [normalise_network(item) for item in self.get("allowed_networks", [])]
        if explicit:
            return explicit
        return [net for net in detected if is_safe_network(net)]

    def validate_target(
        self, target: str | None, detected: list[ipaddress.IPv4Network]
    ) -> ipaddress.IPv4Network:
        if target is None or not str(target).strip():
            candidates = self.allowed_networks(detected)
            if not candidates:
                raise ScanError(
                    "Aucun réseau local autorisé détecté. Ajoutez un CIDR dans les paramètres."
                )
            return candidates[0]

        network = normalise_network(target)
        if self.get("allow_private_only") and not is_safe_network(network):
            raise NetworkNotAllowedError(
                f"Le réseau {network} n'est pas privé ou link-local ; analyse refusée."
            )
        allowed = self.allowed_networks(detected)
        if not allowed:
            raise NetworkNotAllowedError(
                "Aucun réseau autorisé : vérifiez les paramètres ou les interfaces locales."
            )
        if not any(network.subnet_of(parent) for parent in allowed):
            raise NetworkNotAllowedError(
                f"{network} n'est pas contenu dans les réseaux autorisés : "
                + ", ".join(str(item) for item in allowed)
            )
        limit = int(self.get("max_hosts_per_scan"))
        if network.num_addresses > limit:
            raise ScanError(
                f"Le réseau contient {network.num_addresses} adresses ; limite configurée : {limit}."
            )
        return network
