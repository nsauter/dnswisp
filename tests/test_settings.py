"""Runtime update settings: validation, defaults and persistence."""

from __future__ import annotations

import pytest

from dnswisp.database import ValidationError
from dnswisp.settings import (
    effective_update_base_url,
    listener_authority,
    load_runtime_settings,
    parse_update_bind,
    save_runtime_settings,
    without_port,
)


def test_effective_update_base_url(config):
    port = config.update.port
    assert effective_update_base_url(config, "127.0.0.1") == f"http://127.0.0.1:{port}"
    assert effective_update_base_url(config, "::1") == f"http://[::1]:{port}"
    assert effective_update_base_url(config, "0.0.0.0").endswith(config.update.allowed_hosts[0])
    assert listener_authority("2001:db8::1", 8081) == "[2001:db8::1]:8081"
    assert without_port("192.0.2.10:8081") == "192.0.2.10"
    assert without_port("[2001:db8::1]:8081") == "[2001:db8::1]"
    assert without_port("router.example.com") is None


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("127.0.0.1", "127.0.0.1"),
        ("0.0.0.0", "0.0.0.0"),
        ("::", "::"),
        ("203.0.113.10", "203.0.113.10"),
    ],
)
def test_parse_update_bind(value, expected):
    assert parse_update_bind(value) == expected


@pytest.mark.parametrize("value", ["", "localhost", "999.1.1.1", "224.0.0.1"])
def test_parse_update_bind_rejects_invalid(value):
    with pytest.raises(ValidationError):
        parse_update_bind(value)


def test_runtime_defaults_and_save(store, config):
    defaults = load_runtime_settings(store, config)
    assert defaults.update_bind == config.update.bind
    assert defaults.allow_peer_ip_detection is False
    assert defaults.allow_private_addresses is False
    assert defaults.update_bind_is_custom is False

    saved = save_runtime_settings(
        store,
        config,
        update_bind="0.0.0.0",
        allow_peer_ip_detection=True,
        allow_private_addresses=True,
        actor="admin",
    )
    assert saved.update_bind == "0.0.0.0"
    assert saved.update_bind_is_custom is True
    assert saved.allow_peer_ip_detection is True
    assert saved.allow_private_addresses is True
    assert store.get_settings()["allow_peer_ip_detection"] == "true"

    reset = save_runtime_settings(
        store,
        config,
        update_bind=None,
        allow_peer_ip_detection=False,
        allow_private_addresses=False,
        actor="admin",
    )
    assert reset.update_bind == config.update.bind
    assert reset.update_bind_is_custom is False
    assert "update_bind" not in store.get_settings()
