"""Small, admin-editable runtime settings for the public update endpoint.

The public update URL, the update listener bind address, source-IP detection
and the private/ULA opt-in are mutable at runtime.  TLS, the listener port,
trusted proxies, Host policy and other listeners remain in the TOML
configuration and need a restart.  Settings live in SQLite next to the DNS
state, are changed by administrators only and are audited.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from .config import Config
from .database import Store, ValidationError

__all__ = [
    "RuntimeSettings",
    "effective_update_base_url",
    "listener_authority",
    "load_runtime_settings",
    "parse_update_bind",
    "save_runtime_settings",
    "without_port",
]

_BOOLEAN_TRUE = {"1", "true", "yes", "on"}
_BOOLEAN_FALSE = {"0", "false", "no", "off"}
_UNSET = object()


@dataclass(frozen=True, slots=True)
class RuntimeSettings:
    """Effective values after stored overrides and configuration defaults."""

    update_bind: str
    allow_peer_ip_detection: bool
    allow_private_addresses: bool
    update_bind_is_custom: bool


def listener_authority(bind: str, port: int) -> str:
    """Format ``bind:port`` with brackets for IPv6 literals."""
    return f"[{bind}]:{port}" if ":" in bind else f"{bind}:{port}"


def without_port(authority: str) -> str | None:
    """Return the host part of an authority if it contains an explicit port."""
    if authority.startswith("["):
        end = authority.find("]")
        return authority[: end + 1] if end != -1 and end + 1 < len(authority) else None
    host, separator, port = authority.rpartition(":")
    if separator and port.isdigit():
        return host
    return None


def _authority_is_loopback(authority: str) -> bool:
    if authority.startswith("["):
        host = authority[1 : authority.find("]")].lower()
    else:
        host = authority.rsplit(":", 1)[0].lower()
    if host in {"localhost", "::1"}:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def effective_update_base_url(config: Config, bind: str) -> str:
    """Return the base URL shown in examples for the configured listener.

    A concrete bind address is directly usable in examples.  For a wildcard
    bind, prefer a non-loopback configured update authority; dnswisp cannot
    discover an external hostname from a wildcard socket.
    """
    scheme = "https" if config.update.require_https else "http"
    address = ipaddress.ip_address(bind)
    if address.is_unspecified:
        authority = next(
            (
                candidate
                for candidate in config.update.allowed_hosts
                if not _authority_is_loopback(candidate)
            ),
            config.update.allowed_hosts[0],
        )
    else:
        authority = listener_authority(bind, config.update.port)
    return f"{scheme}://{authority}"


def parse_update_bind(value: str) -> str:
    """Validate a listener bind address; wildcard and concrete IPs are allowed."""
    raw = value.strip()
    if not raw:
        raise ValidationError("Update listener bind address is required.")
    try:
        address = ipaddress.ip_address(raw)
    except ValueError as exc:
        raise ValidationError("Update listener bind address must be an IP address.") from exc
    if address.is_multicast:
        raise ValidationError("Multicast addresses cannot be used as a listener bind.")
    return str(address)


def _parse_bool(value: str, *, default: bool) -> bool:
    normalized = value.strip().lower()
    if normalized in _BOOLEAN_TRUE:
        return True
    if normalized in _BOOLEAN_FALSE:
        return False
    return default


def load_runtime_settings(store: Store, config: Config) -> RuntimeSettings:
    stored = store.get_settings()
    stored_bind = stored.get("update_bind")
    bind_custom = bool(stored_bind)
    try:
        update_bind = parse_update_bind(stored_bind or config.update.bind)
    except ValidationError:
        update_bind = parse_update_bind(config.update.bind)
        bind_custom = False
    return RuntimeSettings(
        update_bind=update_bind,
        allow_peer_ip_detection=_parse_bool(
            stored.get("allow_peer_ip_detection", ""),
            default=config.update.allow_peer_ip_detection,
        ),
        allow_private_addresses=_parse_bool(
            stored.get("allow_private_addresses", ""),
            default=config.update.allow_private_addresses,
        ),
        update_bind_is_custom=bind_custom,
    )


def save_runtime_settings(
    store: Store,
    config: Config,
    *,
    allow_peer_ip_detection: bool,
    allow_private_addresses: bool,
    actor: str,
    update_bind: str | object | None = _UNSET,
) -> RuntimeSettings:
    values: dict[str, str | None] = {
        "allow_peer_ip_detection": "true" if allow_peer_ip_detection else "false",
        "allow_private_addresses": "true" if allow_private_addresses else "false",
    }
    if update_bind is not _UNSET:
        if update_bind is None:
            values["update_bind"] = None
        elif isinstance(update_bind, str) and update_bind.strip():
            values["update_bind"] = parse_update_bind(update_bind)
        else:
            values["update_bind"] = None
    store.set_settings(values, actor=actor)
    return load_runtime_settings(store, config)
