"""Shared fixtures: isolated data dirs, stores, Flask clients and DNS ports."""

from __future__ import annotations

import base64
import re
import socket
from dataclasses import dataclass

import pytest

from dnswisp.admin import create_app as create_admin_app
from dnswisp.auth import hash_password, new_session_secret
from dnswisp.config import Config, parse_config
from dnswisp.database import Store
from dnswisp.update import create_app as create_update_app

ADMIN_PASSWORD = "correct horse battery staple"
ADMIN_PASSWORD_HASH = hash_password(ADMIN_PASSWORD)


def free_ports(count: int) -> list[int]:
    """Reserve ``count`` distinct loopback ports simultaneously."""
    sockets = []
    try:
        for _ in range(count):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(("127.0.0.1", 0))
            sockets.append(sock)
        return [int(sock.getsockname()[1]) for sock in sockets]
    finally:
        for sock in sockets:
            sock.close()


def free_port() -> int:
    return free_ports(1)[0]


def csrf_token(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match, html[:600]
    return match.group(1)


def basic_auth(token_id: str, secret: str) -> str:
    return "Basic " + base64.b64encode(f"{token_id}:{secret}".encode()).decode()


@dataclass
class Seeded:
    store: Store
    zone_id: int
    host_id: int
    token_id: str
    secret: str
    hostname: str


@pytest.fixture
def data_dir(tmp_path):
    path = tmp_path / "data"
    path.mkdir(mode=0o700)
    return path


@pytest.fixture
def config_data(data_dir):
    dns_port, admin_port, update_port = free_ports(3)
    return {
        "server": {"data_dir": str(data_dir)},
        "dns": {"listen": ["127.0.0.1"], "port": dns_port},
        "admin": {
            "bind": "127.0.0.1",
            "port": admin_port,
            "allowed_hosts": [
                "localhost",
                f"localhost:{admin_port}",
                f"127.0.0.1:{admin_port}",
            ],
            "require_https": False,
        },
        "update": {
            "bind": "127.0.0.1",
            "port": update_port,
            "allowed_hosts": [
                "localhost",
                f"localhost:{update_port}",
                f"127.0.0.1:{update_port}",
            ],
            "require_https": False,
        },
    }


@pytest.fixture
def config(config_data, data_dir) -> Config:
    (data_dir / "secret").write_text(new_session_secret() + "\n")
    return parse_config(config_data)


@pytest.fixture
def store(config) -> Store:
    instance = Store(
        config.server.database_path,
        audit_max_rows=config.server.audit_max_rows,
        max_zones=config.server.max_zones,
        max_hosts=config.server.max_hosts,
        max_tokens_per_host=config.server.max_tokens_per_host,
    )
    instance.initialize()
    instance.create_admin(ADMIN_PASSWORD_HASH)
    instance.refresh()
    return instance


@pytest.fixture
def seeded(store) -> Seeded:
    zone_id = store.create_zone(name="dyn.example.com", ns=["ns1.example.net"])
    host_id = store.create_host(name="home.dyn.example.com", zone_id=zone_id, ipv4="203.0.113.5")
    token, secret = store.create_token(host_id)
    return Seeded(
        store=store,
        zone_id=zone_id,
        host_id=host_id,
        token_id=token.id,
        secret=secret,
        hostname="home.dyn.example.com",
    )


@pytest.fixture
def update_app(store, config):
    app = create_update_app(store, config)
    app.config.update(TESTING=True)
    return app


@pytest.fixture
def update_client(update_app):
    return update_app.test_client()


@pytest.fixture
def admin_app(store, config):
    app = create_admin_app(store, config)
    app.config.update(TESTING=True)
    return app


@pytest.fixture
def admin_client(admin_app):
    return admin_app.test_client()


@pytest.fixture
def logged_in_client(admin_client):
    page = admin_client.get("/login")
    response = admin_client.post(
        "/login",
        data={
            "csrf_token": csrf_token(page.get_data(as_text=True)),
            "username": "admin",
            "password": ADMIN_PASSWORD,
        },
    )
    assert response.status_code == 302
    return admin_client


@pytest.fixture
def host_header(config) -> dict[str, str]:
    return {"Host": f"127.0.0.1:{config.update.port}"}
