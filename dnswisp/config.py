"""Typed configuration loading and validation.

The configuration file is strict on purpose: unknown keys are rejected so a
typo can never silently weaken a security-relevant default.  Limits that are
not exposed here are documented constants in the module that owns them.
"""

from __future__ import annotations

import ipaddress
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

__all__ = [
    "DEFAULT_CONFIG_PATH",
    "AdminConfig",
    "Config",
    "ConfigError",
    "DnsConfig",
    "ServerConfig",
    "UpdateConfig",
    "load_config",
    "parse_config",
]

DEFAULT_CONFIG_PATH = Path("/etc/dnswisp/config.toml")

_AUTHORITY_RE = re.compile(r"^[a-z0-9.-]+(?::[0-9]{1,5})?$")
_AUTHORITY_V6_RE = re.compile(r"^\[[0-9a-f:.]+\](?::[0-9]{1,5})?$")


class ConfigError(Exception):
    """Raised when the configuration is missing, invalid or unsafe."""


@dataclass(frozen=True, slots=True)
class ServerConfig:
    """Process-wide settings and storage limits."""

    data_dir: Path
    audit_max_rows: int
    max_zones: int
    max_hosts: int
    max_tokens_per_host: int

    @property
    def database_path(self) -> Path:
        return self.data_dir / "dnswisp.db"

    @property
    def secret_path(self) -> Path:
        return self.data_dir / "secret"

    @property
    def lock_path(self) -> Path:
        return self.data_dir / "dnswisp.lock"


@dataclass(frozen=True, slots=True)
class DnsConfig:
    listen: tuple[str, ...]
    port: int
    udp_max_payload: int
    max_tcp_connections: int
    tcp_timeout_seconds: float
    axfr_allow: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class AdminConfig:
    bind: str
    port: int
    allowed_hosts: tuple[str, ...]
    allow_non_loopback: bool
    require_https: bool
    trusted_proxy_ips: frozenset[str]
    session_lifetime_hours: int


@dataclass(frozen=True, slots=True)
class UpdateConfig:
    bind: str
    port: int
    allowed_hosts: tuple[str, ...]
    require_https: bool
    trusted_proxy_ips: frozenset[str]
    allow_peer_ip_detection: bool
    allow_private_addresses: bool


@dataclass(frozen=True, slots=True)
class Config:
    path: Path
    server: ServerConfig
    dns: DnsConfig
    admin: AdminConfig
    update: UpdateConfig


def load_config(path: str | Path | None = None) -> Config:
    """Load and validate a TOML configuration file."""
    config_path = Path(path) if path is not None else DEFAULT_CONFIG_PATH
    try:
        raw = config_path.read_bytes()
    except FileNotFoundError as exc:
        raise ConfigError(f"configuration file not found: {config_path}") from exc
    except OSError as exc:
        raise ConfigError(f"cannot read configuration file {config_path}: {exc}") from exc
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"invalid TOML in {config_path}: {exc}") from exc
    return parse_config(data, path=config_path)


def parse_config(data: dict[str, Any], *, path: Path | str = DEFAULT_CONFIG_PATH) -> Config:
    """Validate an already parsed TOML document."""
    if not isinstance(data, dict):
        raise ConfigError("top level must be a table")
    _check_unknown(data, {"server", "dns", "admin", "update"}, "configuration")
    server = _parse_server(_table(data, "server", "configuration"))
    dns = _parse_dns(_table(data, "dns", "configuration"))
    admin = _parse_admin(_table(data, "admin", "configuration"))
    update = _parse_update(_table(data, "update", "configuration"))
    if (admin.bind, admin.port) == (update.bind, update.port):
        raise ConfigError("admin and update listeners must not share bind address and port")
    return Config(path=Path(path), server=server, dns=dns, admin=admin, update=update)


def _check_unknown(table: dict[str, Any], allowed: set[str], where: str) -> None:
    unknown = sorted(set(table) - allowed)
    if unknown:
        raise ConfigError(f"{where}: unknown key(s): {', '.join(unknown)}")


def _table(data: dict[str, Any], name: str, where: str) -> dict[str, Any]:
    value = data.get(name)
    if value is None:
        raise ConfigError(f"{where}: missing required table [{name}]")
    if not isinstance(value, dict):
        raise ConfigError(f"{where}: [{name}] must be a table")
    return value


def _as_int(
    table: dict[str, Any], key: str, where: str, *, default: int, low: int, high: int
) -> int:
    value = table.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{where}.{key}: must be an integer")
    if not low <= value <= high:
        raise ConfigError(f"{where}.{key}: must be between {low} and {high}")
    return value


def _as_float(
    table: dict[str, Any], key: str, where: str, *, default: float, low: float, high: float
) -> float:
    value = table.get(key, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"{where}.{key}: must be a number")
    result = float(value)
    if not low <= result <= high:
        raise ConfigError(f"{where}.{key}: must be between {low} and {high}")
    return result


def _as_bool(table: dict[str, Any], key: str, where: str, *, default: bool) -> bool:
    value = table.get(key, default)
    if not isinstance(value, bool):
        raise ConfigError(f"{where}.{key}: must be a boolean")
    return value


def _as_str(table: dict[str, Any], key: str, where: str, *, default: str | None = None) -> str:
    value = table.get(key, default)
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{where}.{key}: must be a non-empty string")
    return value.strip()


def _as_str_list(
    table: dict[str, Any], key: str, where: str, *, default: list[str] | None = None
) -> list[str]:
    value = table.get(key, default)
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ConfigError(f"{where}.{key}: must be a list of strings")
    return [item.strip() for item in value]


def _ip_address(value: str, where: str) -> str:
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ConfigError(f"{where}: {value!r} is not an IP address") from exc
    return str(address)


def _normalize_authority(value: str, where: str) -> str:
    authority = value.strip().lower()
    if not authority or any(ch in authority for ch in "*/\\ @?#"):
        raise ConfigError(f"{where}: {value!r} is not a plain host[:port] authority")
    if not (_AUTHORITY_RE.match(authority) or _AUTHORITY_V6_RE.match(authority)):
        raise ConfigError(f"{where}: {value!r} is not a valid host[:port] authority")
    if authority.startswith("["):
        host, _, rest = authority.partition("]")
        host = host[1:]
        port = rest[1:] if rest.startswith(":") else ""
        try:
            ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise ConfigError(f"{where}: {value!r} has an invalid IPv6 host") from exc
    else:
        host, sep, port = authority.partition(":")
        if not sep:
            port = ""
    if not host:
        raise ConfigError(f"{where}: {value!r} is missing a host")
    if port and not (1 <= int(port) <= 65535):
        raise ConfigError(f"{where}: {value!r} has an invalid port")
    return authority


def _loopback(address: str) -> bool:
    return ipaddress.ip_address(address).is_loopback


def _parse_server(table: dict[str, Any]) -> ServerConfig:
    _check_unknown(
        table,
        {"data_dir", "audit_max_rows", "max_zones", "max_hosts", "max_tokens_per_host"},
        "[server]",
    )
    data_dir = Path(_as_str(table, "data_dir", "[server]")).expanduser()
    if not data_dir.is_absolute():
        raise ConfigError("[server].data_dir: must be an absolute path")
    return ServerConfig(
        data_dir=data_dir,
        audit_max_rows=_as_int(
            table, "audit_max_rows", "[server]", default=5000, low=100, high=100_000
        ),
        max_zones=_as_int(table, "max_zones", "[server]", default=50, low=1, high=10_000),
        max_hosts=_as_int(table, "max_hosts", "[server]", default=5000, low=1, high=100_000),
        max_tokens_per_host=_as_int(
            table, "max_tokens_per_host", "[server]", default=10, low=1, high=100
        ),
    )


def _parse_dns(table: dict[str, Any]) -> DnsConfig:
    _check_unknown(
        table,
        {
            "listen",
            "port",
            "udp_max_payload",
            "max_tcp_connections",
            "tcp_timeout_seconds",
            "axfr_allow",
        },
        "[dns]",
    )
    if "listen" not in table:
        raise ConfigError("[dns].listen: at least one listen address is required")
    listen_raw = _as_str_list(table, "listen", "[dns]")
    if not listen_raw:
        raise ConfigError("[dns].listen: at least one listen address is required")
    listen = tuple(_ip_address(item, "[dns].listen") for item in listen_raw)
    if len(set(listen)) != len(listen):
        raise ConfigError("[dns].listen: duplicate addresses are not allowed")
    axfr_allow: list[str] = []
    for item in _as_str_list(table, "axfr_allow", "[dns]", default=[]):
        address = _ip_address(item, "[dns].axfr_allow")
        parsed = ipaddress.ip_address(address)
        if parsed.is_unspecified or parsed.is_multicast:
            raise ConfigError(
                "[dns].axfr_allow: unspecified and multicast addresses are not allowed"
            )
        if address not in axfr_allow:
            axfr_allow.append(address)
    return DnsConfig(
        listen=listen,
        port=_as_int(table, "port", "[dns]", default=53, low=1, high=65535),
        udp_max_payload=_as_int(
            table, "udp_max_payload", "[dns]", default=1232, low=512, high=4096
        ),
        max_tcp_connections=_as_int(
            table, "max_tcp_connections", "[dns]", default=64, low=1, high=1024
        ),
        tcp_timeout_seconds=_as_float(
            table, "tcp_timeout_seconds", "[dns]", default=5.0, low=0.5, high=60.0
        ),
        axfr_allow=tuple(axfr_allow),
    )


def _http_common(
    table: dict[str, Any], where: str, *, default_port: int
) -> tuple[str, int, tuple[str, ...], bool, frozenset[str]]:
    bind = _ip_address(_as_str(table, "bind", where, default="127.0.0.1"), f"{where}.bind")
    port = _as_int(table, "port", where, default=default_port, low=1, high=65535)
    if "allowed_hosts" not in table:
        raise ConfigError(f"{where}.allowed_hosts: at least one authority is required")
    hosts_raw = _as_str_list(table, "allowed_hosts", where)
    if not hosts_raw:
        raise ConfigError(f"{where}.allowed_hosts: at least one authority is required")
    allowed_hosts = tuple(
        _normalize_authority(item, f"{where}.allowed_hosts") for item in hosts_raw
    )
    if len(set(allowed_hosts)) != len(allowed_hosts):
        raise ConfigError(f"{where}.allowed_hosts: duplicate authorities are not allowed")
    require_https = _as_bool(table, "require_https", where, default=True)
    trusted: set[str] = set()
    for item in _as_str_list(table, "trusted_proxy_ips", where, default=[]):
        address = _ip_address(item, f"{where}.trusted_proxy_ips")
        parsed = ipaddress.ip_address(address)
        if parsed.is_unspecified or parsed.is_multicast:
            raise ConfigError(
                f"{where}.trusted_proxy_ips: {item!r} must be a concrete unicast address"
            )
        trusted.add(address)
    if require_https and not trusted:
        raise ConfigError(
            f"{where}.require_https: true needs at least one exact trusted_proxy_ips entry "
            "(TLS is terminated by a reverse proxy)"
        )
    return bind, port, allowed_hosts, require_https, frozenset(trusted)


def _parse_admin(table: dict[str, Any]) -> AdminConfig:
    _check_unknown(
        table,
        {
            "bind",
            "port",
            "allowed_hosts",
            "allow_non_loopback",
            "require_https",
            "trusted_proxy_ips",
            "session_lifetime_hours",
        },
        "[admin]",
    )
    bind, port, allowed_hosts, require_https, trusted = _http_common(
        table, "[admin]", default_port=8080
    )
    allow_non_loopback = _as_bool(table, "allow_non_loopback", "[admin]", default=False)
    if not _loopback(bind) and not allow_non_loopback:
        raise ConfigError(
            "[admin].bind: a non-loopback admin listener requires allow_non_loopback = true"
        )
    if not _loopback(bind) and not require_https:
        raise ConfigError("[admin].require_https: a non-loopback admin listener must require HTTPS")
    return AdminConfig(
        bind=bind,
        port=port,
        allowed_hosts=allowed_hosts,
        allow_non_loopback=allow_non_loopback,
        require_https=require_https,
        trusted_proxy_ips=trusted,
        session_lifetime_hours=_as_int(
            table, "session_lifetime_hours", "[admin]", default=8, low=1, high=168
        ),
    )


def _parse_update(table: dict[str, Any]) -> UpdateConfig:
    _check_unknown(
        table,
        {
            "bind",
            "port",
            "allowed_hosts",
            "require_https",
            "trusted_proxy_ips",
            "allow_peer_ip_detection",
            "allow_private_addresses",
        },
        "[update]",
    )
    bind, port, allowed_hosts, require_https, trusted = _http_common(
        table, "[update]", default_port=8081
    )
    if not _loopback(bind) and not require_https:
        raise ConfigError(
            "[update].bind: a non-loopback update listener must require HTTPS via a trusted proxy"
        )
    return UpdateConfig(
        bind=bind,
        port=port,
        allowed_hosts=allowed_hosts,
        require_https=require_https,
        trusted_proxy_ips=trusted,
        allow_peer_ip_detection=_as_bool(
            table, "allow_peer_ip_detection", "[update]", default=False
        ),
        allow_private_addresses=_as_bool(
            table, "allow_private_addresses", "[update]", default=False
        ),
    )
