"""Configuration is strict: unsafe or contradictory settings never load."""

from __future__ import annotations

import pytest

from dnswisp.config import ConfigError, load_config, parse_config


def base_config(**overrides):
    data = {
        "server": {"data_dir": "/var/lib/dnswisp"},
        "dns": {"listen": ["0.0.0.0", "::"], "port": 53},
        "admin": {
            "bind": "127.0.0.1",
            "port": 8080,
            "allowed_hosts": ["127.0.0.1:8080", "localhost:8080"],
            "require_https": False,
        },
        "update": {
            "bind": "127.0.0.1",
            "port": 8081,
            "allowed_hosts": ["localhost:8081"],
            "require_https": False,
        },
    }
    for section, values in overrides.items():
        data[section] = {**data.get(section, {}), **values}
    return data


def test_minimal_config_defaults():
    config = parse_config(base_config())
    assert config.dns.port == 53
    assert config.dns.udp_max_payload == 1232
    assert config.dns.max_tcp_connections == 64
    assert config.dns.axfr_allow == ()
    assert config.admin.session_lifetime_hours == 8
    assert config.update.allow_peer_ip_detection is False
    assert config.update.allow_private_addresses is False
    assert config.server.database_path.name == "dnswisp.db"


def test_load_config_roundtrip(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text(
        """
[server]
data_dir = "/tmp/dnswisp-test"

[dns]
listen = ["127.0.0.1"]
port = 5353

[admin]
bind = "127.0.0.1"
port = 8090
allowed_hosts = ["127.0.0.1:8090"]
require_https = false

[update]
bind = "127.0.0.1"
port = 8091
allowed_hosts = ["127.0.0.1:8091"]
require_https = false
"""
    )
    config = load_config(path)
    assert config.dns.port == 5353
    assert config.update.port == 8091
    assert config.path == path


def test_missing_file_is_config_error(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "missing.toml")


def test_invalid_toml_is_config_error(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text("[server\ndata_dir = 1")
    with pytest.raises(ConfigError, match="invalid TOML"):
        load_config(path)


@pytest.mark.parametrize(
    "mutate, message",
    [
        (lambda data: data.update({"extra": {}}), "unknown key"),
        (lambda data: data["server"].update({"bogus": 1}), "unknown key"),
        (lambda data: data["dns"].update({"port": 0}), "between"),
        (lambda data: data["dns"].update({"listen": []}), "at least one"),
        (lambda data: data["dns"].update({"listen": ["name.example"]}), "not an IP"),
        (lambda data: data["dns"].update({"listen": ["127.0.0.1", "127.0.0.1"]}), "duplicate"),
        (lambda data: data["dns"].update({"udp_max_payload": 100}), "between"),
        (lambda data: data["dns"].update({"max_tcp_connections": 0}), "between"),
        (lambda data: data["dns"].update({"tcp_timeout_seconds": 0.1}), "between"),
        (lambda data: data["dns"].update({"axfr_allow": ["0.0.0.0"]}), "unspecified"),
        (lambda data: data["dns"].update({"axfr_allow": ["224.0.0.1"]}), "multicast"),
        (lambda data: data["dns"].update({"axfr_allow": ["secondary.example"]}), "not an IP"),
        (lambda data: data["server"].update({"data_dir": "relative/path"}), "absolute"),
        (lambda data: data["admin"].update({"allowed_hosts": []}), "at least one"),
        (lambda data: data["admin"].update({"allowed_hosts": ["*.example.com"]}), "plain"),
        (lambda data: data["admin"].update({"allowed_hosts": ["a.example.com:0"]}), "invalid port"),
        (lambda data: data["admin"].update({"allowed_hosts": ["a.example.com:"]}), "not a valid"),
        (lambda data: data["admin"].update({"trusted_proxy_ips": ["0.0.0.0"]}), "unicast"),
        (lambda data: data["admin"].update({"allowed_hosts": ["[::1]:8080"]}), None),
        (lambda data: data["admin"].update({"session_lifetime_hours": 0}), "between"),
        (lambda data: data["update"].update({"port": 99999}), "between"),
        (lambda data: data["update"].update({"allow_private_addresses": "yes"}), "boolean"),
    ],
)
def test_field_validation(mutate, message):
    data = base_config()
    mutate(data)
    if message is None:
        assert parse_config(data).admin.allowed_hosts == ("[::1]:8080",)
        return
    with pytest.raises(ConfigError, match=message):
        parse_config(data)


def test_require_https_needs_trusted_proxy():
    with pytest.raises(ConfigError, match="trusted_proxy_ips"):
        parse_config(base_config(update={"require_https": True}))


def test_require_https_with_proxy_is_accepted():
    config = parse_config(
        base_config(
            update={
                "require_https": True,
                "trusted_proxy_ips": ["127.0.0.1"],
                "allowed_hosts": ["dyn.example.com"],
            }
        )
    )
    assert config.update.require_https
    assert "127.0.0.1" in config.update.trusted_proxy_ips


def test_non_loopback_admin_needs_explicit_opt_in():
    with pytest.raises(ConfigError, match="allow_non_loopback"):
        parse_config(base_config(admin={"bind": "0.0.0.0"}))


def test_non_loopback_admin_with_https_is_accepted():
    config = parse_config(
        base_config(
            admin={
                "bind": "10.0.0.5",
                "allow_non_loopback": True,
                "require_https": True,
                "trusted_proxy_ips": ["10.0.0.6"],
                "allowed_hosts": ["admin.example.com"],
            }
        )
    )
    assert config.admin.bind == "10.0.0.5"


def test_non_loopback_admin_without_https_rejected():
    with pytest.raises(ConfigError, match="require_https"):
        parse_config(
            base_config(
                admin={
                    "bind": "10.0.0.5",
                    "allow_non_loopback": True,
                    "require_https": False,
                    "trusted_proxy_ips": [],
                }
            )
        )


def test_non_loopback_update_without_https_rejected():
    with pytest.raises(ConfigError, match="non-loopback update"):
        parse_config(base_config(update={"bind": "0.0.0.0"}))


def test_colliding_http_listeners_rejected():
    with pytest.raises(ConfigError, match="share"):
        parse_config(base_config(update={"port": 8080}))


def test_ipv6_authority_and_proxy():
    config = parse_config(
        base_config(
            admin={
                "bind": "::1",
                "allowed_hosts": ["[::1]:8080"],
                "require_https": False,
            }
        )
    )
    assert config.admin.bind == "::1"


def test_bool_is_not_int():
    with pytest.raises(ConfigError, match="integer"):
        parse_config(base_config(dns={"port": True}))


def test_missing_section_rejected():
    data = base_config()
    del data["update"]
    with pytest.raises(ConfigError, match="missing required table"):
        parse_config(data)


def test_axfr_allowlist_is_canonical():
    config = parse_config(base_config(dns={"axfr_allow": ["127.0.0.1", "::1", "127.0.0.1"]}))
    assert config.dns.axfr_allow == ("127.0.0.1", "::1")
