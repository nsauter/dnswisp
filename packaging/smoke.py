"""End-to-end smoke test for a packaged dnswisp binary (stdlib only).

Creates an isolated instance, logs in through the real admin UI, creates a
zone, a host and a token, performs an update over HTTP and verifies the new
address through UDP and TCP DNS queries built by this harness (the server
itself never parses wire data by hand).
"""

from __future__ import annotations

import base64
import http.client
import http.cookiejar
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


class Failure(Exception):
    pass


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_for(port: int, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise Failure(f"port {port} did not open")


def csrf(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    if not match:
        raise Failure("no CSRF token in page")
    return match.group(1)


def encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        out += bytes([len(label)]) + label.encode("ascii")
    return out + b"\x00"


def decode_name(data: bytes, offset: int) -> tuple[str, int]:
    labels = []
    while True:
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0:
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            target, _ = decode_name(data, pointer)
            labels.append(target)
            offset += 2
            break
        labels.append(data[offset + 1 : offset + 1 + length].decode("ascii"))
        offset += 1 + length
    return ".".join(labels), offset


def dns_query(port: int, name: str, *, tcp: bool) -> list[str]:
    query_id = 0x4242
    header = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    question = encode_name(name) + struct.pack("!HH", 1, 1)
    payload = header + question
    if tcp:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.sendall(struct.pack("!H", len(payload)) + payload)
            length = struct.unpack("!H", sock.recv(2))[0]
            data = b""
            while len(data) < length:
                chunk = sock.recv(length - len(data))
                if not chunk:
                    raise Failure("short TCP DNS read")
                data += chunk
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(5)
            sock.sendto(payload, ("127.0.0.1", port))
            data, _ = sock.recvfrom(4096)
    rid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", data[:12])
    if rid != query_id:
        raise Failure("DNS transaction ID mismatch")
    if flags & 0x000F:
        raise Failure(f"DNS error rcode {flags & 0x000F}")
    if ancount < 1:
        raise Failure("DNS answer missing")
    offset = 12
    for _ in range(qdcount):
        _, offset = decode_name(data, offset)
        offset += 4
    answers = []
    for _ in range(ancount):
        _, offset = decode_name(data, offset)
        rrtype, _rrclass, _ttl, rdlength = struct.unpack("!HHIH", data[offset : offset + 10])
        offset += 10
        if rrtype == 1 and rdlength == 4:
            answers.append(socket.inet_ntoa(data[offset : offset + 4]))
        offset += rdlength
    return answers


class Admin:
    def __init__(self, port: int) -> None:
        self.base = f"http://127.0.0.1:{port}"
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def get(self, path: str) -> str:
        with self.opener.open(self.base + path, timeout=10) as response:
            if response.status != 200:
                raise Failure(f"GET {path} -> {response.status}")
            return response.read().decode("utf-8")

    def post(self, path: str, data: dict[str, str]) -> tuple[str, str]:
        body = urllib.parse.urlencode(data).encode()
        request = urllib.request.Request(
            self.base + path,
            data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        try:
            with self.opener.open(request, timeout=10) as response:
                status, text, url = (
                    response.status,
                    response.read().decode("utf-8"),
                    response.geturl(),
                )
        except urllib.error.HTTPError as error:
            status, text, url = error.code, error.read().decode("utf-8"), error.geturl()
        if status != 200:
            raise Failure(f"POST {path} -> {status}\n{text[:400]}")
        return url, text


def run(binary: str) -> None:
    binary = str(Path(binary).resolve())
    with tempfile.TemporaryDirectory(prefix="dnswisp-smoke-") as tmp:
        root = Path(tmp)
        dns_port, admin_port, update_port = free_port(), free_port(), free_port()
        config = root / "config.toml"
        config.write_text(
            "[server]\n"
            f'data_dir = "{root / "data"}"\n\n'
            "[dns]\n"
            'listen = ["127.0.0.1"]\n'
            f"port = {dns_port}\n\n"
            "[admin]\n"
            'bind = "127.0.0.1"\n'
            f"port = {admin_port}\n"
            'allowed_hosts = ["127.0.0.1:'
            f'{admin_port}", "localhost:{admin_port}"]\n'
            "require_https = false\n\n"
            "[update]\n"
            'bind = "127.0.0.1"\n'
            f"port = {update_port}\n"
            'allowed_hosts = ["127.0.0.1:'
            f'{update_port}", "localhost:{update_port}"]\n'
            "require_https = false\n"
        )

        def cli(*args: str, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [binary, "-c", str(config), *args],
                input=stdin,
                capture_output=True,
                text=True,
                timeout=120,
            )

        init = cli("init")
        if init.returncode != 0:
            raise Failure(f"init failed: {init.stderr}")
        password = "smoke test password"
        created = cli("admin", "create", stdin=f"{password}\n{password}\n")
        if created.returncode != 0:
            raise Failure(f"admin create failed: {created.stderr}")

        serve = subprocess.Popen(
            [binary, "-c", str(config), "serve"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            wait_for(admin_port)
            wait_for(update_port)
            wait_for(dns_port)

            admin = Admin(admin_port)
            login_page = admin.get("/login")
            url, text = admin.post(
                "/login",
                {"csrf_token": csrf(login_page), "username": "admin", "password": password},
            )
            if not url.endswith("/hosts") or "DNS" not in text:
                raise Failure(f"login failed (final URL {url})")
            zones_page = admin.get("/zones/new")
            url, text = admin.post(
                "/zones/new",
                {
                    "csrf_token": csrf(zones_page),
                    "name": "dyn.example.com",
                    "ns": "ns1.example.net",
                    "default_ttl": "60",
                    "negative_ttl": "60",
                    "refresh": "3600",
                    "retry": "600",
                    "expire": "604800",
                },
            )
            if "dyn.example.com" not in text:
                raise Failure("zone was not created")
            hosts_page = admin.get("/hosts/new")
            url, text = admin.post(
                "/hosts/new",
                {
                    "csrf_token": csrf(hosts_page),
                    "label": "home",
                    "zone_id": "1",
                    "ttl": "60",
                    "ipv4": "",
                    "ipv6": "",
                },
            )
            if not url.endswith("/hosts") or "home.dyn.example.com" not in text:
                raise Failure("host was not created")
            tokens_page = admin.get("/hosts/1/tokens")
            url, secret_page = admin.post("/hosts/1/tokens/new", {"csrf_token": csrf(tokens_page)})
            secret_match = re.search(r'id="token-secret">([^<]+)<', secret_page)
            token_match = re.search(r'id="token-id">([^<]+)<', secret_page)
            if not secret_match or not token_match:
                raise Failure(f"token secret page missing credentials ({url})")
            token_id, secret = token_match.group(1), secret_match.group(1)
            credentials = base64.b64encode(f"{token_id}:{secret}".encode()).decode()

            connection = http.client.HTTPConnection("127.0.0.1", update_port, timeout=10)
            connection.request(
                "GET",
                "/nic/update?hostname=home.dyn.example.com&myip=203.0.113.7",
                headers={"Authorization": f"Basic {credentials}"},
            )
            response = connection.getresponse()
            body = response.read().decode()
            connection.close()
            if response.status != 200 or not body.startswith("good 203.0.113.7"):
                raise Failure(f"update failed: {response.status} {body!r}")

            for tcp in (False, True):
                answers = dns_query(dns_port, "home.dyn.example.com", tcp=tcp)
                if answers != ["203.0.113.7"]:
                    raise Failure(f"DNS answer over TCP={tcp}: {answers}")
        finally:
            serve.send_signal(signal.SIGTERM)
            try:
                code = serve.wait(timeout=20)
            except subprocess.TimeoutExpired:
                serve.kill()
                code = serve.wait()
            output = serve.stdout.read() if serve.stdout else ""
            if code != 0:
                raise Failure(f"serve exited with {code}\n{output}")
        print("smoke test passed: init, login, zone, host, token, update, UDP+TCP DNS, shutdown")


if __name__ == "__main__":
    try:
        run(sys.argv[1])
    except Failure as failure:
        print(f"smoke test failed: {failure}", file=sys.stderr)
        sys.exit(1)
