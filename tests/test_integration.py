"""End-to-end: real process, real sockets, CLI lifecycle and isolation."""

from __future__ import annotations

import base64
import http.client
import os
import re
import signal
import socket
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

import dns.message
import dns.query
import dns.rcode
import pytest

from dnswisp.__main__ import (
    EXIT_STATE,
    CliError,
    cmd_admin_create,
    cmd_admin_reset,
    cmd_backup,
    cmd_init,
    cmd_restore,
)
from dnswisp.auth import verify_password
from dnswisp.config import load_config
from dnswisp.database import Store

ROOT = Path(__file__).resolve().parents[1]


def free_ports(count: int) -> list[int]:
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


def write_config(tmp_path: Path) -> Path:
    dns_port, admin_port, update_port = free_ports(3)
    path = tmp_path / "config.toml"
    path.write_text(
        f"""
[server]
data_dir = "{tmp_path / "data"}"

[dns]
listen = ["127.0.0.1"]
port = {dns_port}
max_tcp_connections = 8
tcp_timeout_seconds = 1.0

[admin]
bind = "127.0.0.1"
port = {admin_port}
allowed_hosts = ["127.0.0.1:{admin_port}", "localhost:{admin_port}"]
require_https = false

[update]
bind = "127.0.0.1"
port = {update_port}
allowed_hosts = ["127.0.0.1:{update_port}", "localhost:{update_port}"]
require_https = false
"""
    )
    return path


def wait_for_port(port: int, *, timeout: float = 20.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise AssertionError(f"port {port} did not open")


class Serve:
    def __init__(self, config_path: Path) -> None:
        self.config_path = config_path
        self.process: subprocess.Popen[str] | None = None

    def __enter__(self) -> Serve:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT)
        self.process = subprocess.Popen(
            [sys.executable, "-m", "dnswisp", "-c", str(self.config_path), "serve"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=env,
        )
        config = load_config(self.config_path)
        wait_for_port(config.admin.port)
        wait_for_port(config.update.port)
        wait_for_port(config.dns.port)
        return self

    def stop(self, *, expect: int = 0) -> str:
        assert self.process is not None
        if self.process.poll() is None:
            self.process.send_signal(signal.SIGTERM)
        try:
            code = self.process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.process.kill()
            code = self.process.wait(timeout=5)
        output = self.process.stdout.read() if self.process.stdout else ""
        assert code == expect, f"exit code {code}\n{output}"
        return output

    def __exit__(self, exc_type, exc, tb) -> None:
        if self.process is not None and self.process.poll() is None:
            self.process.send_signal(signal.SIGTERM)
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:  # pragma: no cover
                self.process.kill()
                self.process.wait()


def http_request(
    port: int, method: str, path: str, *, body=None, headers=None, cookie=None
) -> tuple[int, dict[str, str], bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    merged = {"Host": f"127.0.0.1:{port}"}
    merged.update(headers or {})
    if cookie:
        merged["Cookie"] = cookie
    connection.request(method, path, body=body, headers=merged)
    response = connection.getresponse()
    data = response.read()
    result = (response.status, dict(response.getheaders()), data)
    connection.close()
    return result


def extract_cookie(headers: dict[str, str]) -> str:
    raw = headers.get("Set-Cookie", "")
    return raw.split(";", 1)[0] if raw else ""


def extract_csrf(html: bytes) -> str:
    match = re.search(rb'name="csrf_token" value="([^"]+)"', html)
    assert match, html[:400]
    return match.group(1).decode()


def admin_login(port: int, password: str = "correct horse battery staple") -> str:
    status, headers, page = http_request(port, "GET", "/login")
    assert status == 200
    cookie = extract_cookie(headers)
    token = extract_csrf(page)
    body = urllib.parse.urlencode({"csrf_token": token, "username": "admin", "password": password})
    status, headers, _ = http_request(
        port,
        "POST",
        "/login",
        body=body,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        cookie=cookie,
    )
    assert status == 302
    cookies = headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookies and "SameSite=Strict" in cookies
    return extract_cookie(headers)


def seed_instance(config_path: Path):
    config = load_config(config_path)
    store = Store(config.server.database_path)
    store.initialize()
    zone_id = store.create_zone(name="dyn.example.com", ns=["ns1.example.net"])
    host_id = store.create_host(name="home.dyn.example.com", zone_id=zone_id, ipv4="203.0.113.5")
    token, secret = store.create_token(host_id)
    return store, zone_id, host_id, token.id, secret


@pytest.fixture
def instance(tmp_path):
    config_path = write_config(tmp_path)
    config = load_config(config_path)
    assert cmd_init(config) == 0
    assert cmd_admin_create(config, read=lambda _prompt: "correct horse battery staple") == 0
    store, zone_id, host_id, token_id, secret = seed_instance(config_path)
    return config, store, token_id, secret


def test_full_lifecycle(instance):
    config, store, token_id, secret = instance
    with Serve(config.path) as serve:
        message = dns.message.make_query("home.dyn.example.com", "A")
        response = dns.query.udp(message, "127.0.0.1", port=config.dns.port, timeout=3)
        assert str(response.answer[0][0]) == "203.0.113.5"
        response = dns.query.tcp(message, "127.0.0.1", port=config.dns.port, timeout=3)
        assert str(response.answer[0][0]) == "203.0.113.5"

        basic = base64.b64encode(f"{token_id}:{secret}".encode()).decode()
        status, headers, body = http_request(
            config.update.port,
            "GET",
            "/nic/update?hostname=home.dyn.example.com&myip=198.51.100.88",
            headers={"Authorization": f"Basic {basic}"},
        )
        assert status == 200
        assert body == b"good 198.51.100.88\n"

        response = dns.query.udp(message, "127.0.0.1", port=config.dns.port, timeout=3)
        assert str(response.answer[0][0]) == "198.51.100.88"
        response = dns.query.tcp(message, "127.0.0.1", port=config.dns.port, timeout=3)
        assert str(response.answer[0][0]) == "198.51.100.88"

        cookie = admin_login(config.admin.port)
        status, _, page = http_request(config.admin.port, "GET", "/hosts", cookie=cookie)
        assert status == 200
        assert b"home.dyn.example.com" in page
        assert b"198.51.100.88" in page

        # The two Flask surfaces are disjoint.
        assert http_request(config.update.port, "GET", "/")[0] == 404
        assert http_request(config.update.port, "GET", "/hosts")[0] == 404
        assert http_request(config.update.port, "GET", "/static/app.css")[0] == 404
        assert http_request(config.admin.port, "GET", "/nic/update")[0] == 404
        assert http_request(config.admin.port, "GET", "/api/v1/update")[0] == 404
        assert http_request(config.update.port, "GET", "/login")[0] == 404

        output = serve.stop()
        assert "ready" in output
        assert "Traceback" not in output

    # Persistence: a restart serves the committed address.
    with Serve(config.path):
        response = dns.query.udp(
            dns.message.make_query("home.dyn.example.com", "A"),
            "127.0.0.1",
            port=config.dns.port,
            timeout=3,
        )
        assert str(response.answer[0][0]) == "198.51.100.88"


def test_second_instance_is_locked_out(instance):
    config, _store, _token, _secret = instance
    with Serve(config.path):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT)
        second = subprocess.run(
            [sys.executable, "-m", "dnswisp", "-c", str(config.path), "serve"],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        assert second.returncode == EXIT_STATE
        assert "instance lock" in second.stderr


def test_restore_requires_stopped_service(instance):
    config, _store, _token, _secret = instance
    with Serve(config.path):
        with pytest.raises(CliError) as error:
            cmd_restore(config, str(config.server.database_path), assume_yes=True)
        assert error.value.code == EXIT_STATE


def test_backup_restore_roundtrip_cli(instance, tmp_path):
    config, store, token_id, secret = instance
    backup_path = tmp_path / "backup.db"
    switch = store.apply_update(
        token_id=token_id,
        secret=secret,
        hostname="home.dyn.example.com",
        ipv4="198.51.100.99",
    )
    assert switch.status == "good"
    generation = store.admin_state()[1]
    with Serve(config.path) as serve:
        assert cmd_backup(config, str(backup_path)) == 0
        assert "Traceback" not in serve.stop()
    assert cmd_restore(config, str(backup_path), assume_yes=True) == 0
    restored = Store(config.server.database_path)
    assert restored.is_initialized()
    assert restored.admin_state()[1] == generation + 1


def test_restore_requires_confirmation(instance, tmp_path):
    config, _store, _token, _secret = instance
    backup_path = tmp_path / "backup.db"
    assert cmd_backup(config, str(backup_path)) == 0
    with pytest.raises(CliError, match="cancelled"):
        cmd_restore(config, str(backup_path), read=lambda _prompt: "no")


def test_serve_refuses_without_admin(tmp_path):
    config_path = write_config(tmp_path)
    config = load_config(config_path)
    assert cmd_init(config) == 0
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    result = subprocess.run(
        [sys.executable, "-m", "dnswisp", "-c", str(config_path), "serve"],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert result.returncode == EXIT_STATE
    assert "administrator" in result.stderr


def test_serve_refuses_without_database(tmp_path):
    config_path = write_config(tmp_path)
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    result = subprocess.run(
        [sys.executable, "-m", "dnswisp", "-c", str(config_path), "serve"],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert result.returncode == EXIT_STATE
    assert "not initialized" in result.stderr


def test_cli_creates_custom_username(tmp_path):
    config_path = write_config(tmp_path)
    config = load_config(config_path)
    assert cmd_init(config) == 0
    password = "custom admin password"
    assert cmd_admin_create(config, read=lambda _prompt: password, username="ops") == 0
    store = Store(config.server.database_path)
    record = store.get_user_by_username("ops")
    assert record is not None and record.role == "admin"
    replacement = "replacement admin password"
    assert cmd_admin_reset(config, read=lambda _prompt: replacement, username="ops") == 0
    assert verify_password(replacement, store.user_auth("ops")[1])


def test_admin_create_validates_username_before_prompt(tmp_path):
    config_path = write_config(tmp_path)
    config = load_config(config_path)
    assert cmd_init(config) == 0

    def should_not_prompt(_prompt: str) -> str:
        raise AssertionError("password prompt must not run for an invalid username")

    with pytest.raises(CliError):
        cmd_admin_create(config, read=should_not_prompt, username="x")


def test_admin_create_refuses_second(instance):
    config, _store, _token, _secret = instance
    with pytest.raises(CliError) as error:
        cmd_admin_create(config, read=lambda _prompt: "another long password")
    assert error.value.code == EXIT_STATE


def test_init_is_idempotent(instance):
    config, _store, _token, _secret = instance
    secret_before = config.server.secret_path.read_text()
    assert cmd_init(config) == 0
    assert config.server.secret_path.read_text() == secret_before


def test_cli_exit_codes(tmp_path):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    version = subprocess.run(
        [sys.executable, "-m", "dnswisp", "--version"],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert version.returncode == 0
    assert "dnswisp 1.0.0" in version.stdout
    missing = subprocess.run(
        [sys.executable, "-m", "dnswisp", "-c", str(tmp_path / "missing.toml"), "init"],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert missing.returncode == 3
    assert "configuration error" in missing.stderr
    usage = subprocess.run(
        [sys.executable, "-m", "dnswisp", "nonsense"],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert usage.returncode == 2


def test_backup_destination_failure_is_reported(instance, tmp_path):
    config, _store, _token, _secret = instance
    with pytest.raises(Exception, match="directory"):
        cmd_backup(config, str(tmp_path / "missing" / "backup.db"))
