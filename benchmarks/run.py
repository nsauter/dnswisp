"""Measure DNS latency, throughput, idle CPU/RSS and optional binary size.

Usage:
    python benchmarks/run.py --hosts 1000 --seconds 5
    python benchmarks/run.py --binary dist/dnswisp --hosts 1000

The workload is synthetic but realistic for a small authoritative server: one
A query per request against a snapshot with ``--hosts`` names.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import dns.message
import dns.query

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dnswisp.auth import hash_password, new_session_secret  # noqa: E402
from dnswisp.database import Store  # noqa: E402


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


def wait_for(port: int, timeout: float = 60.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"port {port} did not open")


def write_config(root: Path, hosts: int) -> tuple[Path, dict[str, int]]:
    dns_port, admin_port, update_port = free_ports(3)
    data = root / "data"
    config = root / "config.toml"
    config.write_text(
        "[server]\n"
        f'data_dir = "{data}"\n\n'
        "[dns]\n"
        'listen = ["127.0.0.1"]\n'
        f"port = {dns_port}\n"
        "udp_max_payload = 1232\n"
        "max_tcp_connections = 128\n\n"
        "[admin]\n"
        'bind = "127.0.0.1"\n'
        f"port = {admin_port}\n"
        f'allowed_hosts = ["127.0.0.1:{admin_port}", "localhost:{admin_port}"]\n'
        "require_https = false\n\n"
        "[update]\n"
        'bind = "127.0.0.1"\n'
        f"port = {update_port}\n"
        f'allowed_hosts = ["127.0.0.1:{update_port}", "localhost:{update_port}"]\n'
        "require_https = false\n"
    )
    return config, {"dns": dns_port, "admin": admin_port, "update": update_port}


def seed(data_dir: Path, hosts: int) -> tuple[str, str, str]:
    data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    secret_file = data_dir / "secret"
    secret_file.write_text(new_session_secret() + "\n")
    secret_file.chmod(0o600)
    store = Store(data_dir / "dnswisp.db")
    store.initialize()
    store.create_admin(hash_password("benchmark password"))
    zone_count = max(1, min(10, hosts // 100 or 1))
    per_zone = max(1, hosts // zone_count)
    for zone_index in range(zone_count):
        zone_name = f"zone{zone_index}.example.com"
        zone_id = store.create_zone(name=zone_name, ns=["ns1.example.net"])
        for host_index in range(per_zone):
            store.create_host(
                name=f"host{host_index}.{zone_name}",
                zone_id=zone_id,
                ipv4=f"198.51.100.{(host_index % 254) + 1}",
                ipv6=f"2001:db8::{host_index + 1:x}",
                ttl=60,
            )
    zone_id = store.list_zones()[0]["id"]
    host_id = store.list_hosts()[0].id
    token, secret = store.create_token(host_id)
    hostname = store.list_hosts()[0].name
    return token.id, secret, hostname


def parse_cpu_seconds(text: str) -> float:
    match = re.match(r"(?:(\d+):)?(\d+):(\d+(?:\.\d+)?)$", text.strip())
    if not match:
        return 0.0
    hours, minutes, seconds = match.groups()
    return int(hours or 0) * 3600 + int(minutes) * 60 + float(seconds)


def process_tree_metrics(pid: int) -> dict[str, float]:
    """RSS and CPU of a process and all of its descendants (PyInstaller re-exec)."""
    output = subprocess.run(
        ["ps", "-eo", "pid=,ppid=,rss=,time="],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    rows: dict[int, tuple[int, int, str]] = {}
    for line in output.splitlines():
        parts = line.split(None, 3)
        if len(parts) != 4:
            continue
        try:
            child, parent, rss = int(parts[0]), int(parts[1]), int(parts[2])
        except ValueError:
            continue
        rows[child] = (parent, rss, parts[3])
    tree = {pid}
    changed = True
    while changed:
        changed = False
        for child, (parent, _, _) in rows.items():
            if parent in tree and child not in tree:
                tree.add(child)
                changed = True
    return {
        "rss_kib": sum(rows[item][1] for item in tree if item in rows),
        "cpu_seconds": sum(parse_cpu_seconds(rows[item][2]) for item in tree if item in rows),
        "processes": len(tree),
    }


def percentile(values: list[float], fraction: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, round(fraction * (len(ordered) - 1)))
    return ordered[index]


def benchmark_latency(port: int, name: str, seconds: float) -> dict[str, float]:
    latencies: list[float] = []
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        query = dns.message.make_query(name, "A")
        started = time.perf_counter()
        response = dns.query.udp(query, "127.0.0.1", port=port, timeout=3)
        latencies.append((time.perf_counter() - started) * 1000)
        assert response.answer
    total = sum(latencies) / 1000
    return {
        "samples": len(latencies),
        "mean_ms": statistics.fmean(latencies),
        "p50_ms": percentile(latencies, 0.50),
        "p95_ms": percentile(latencies, 0.95),
        "p99_ms": percentile(latencies, 0.99),
        "max_ms": max(latencies),
        "qps": len(latencies) / total,
    }


def benchmark_latency_paced(
    port: int, name: str, *, qps: int = 100, seconds: float = 5.0
) -> dict[str, float]:
    interval = 1.0 / qps
    latencies: list[float] = []
    started = time.monotonic()
    deadline = started + seconds
    next_send = started
    while time.monotonic() < deadline:
        now = time.monotonic()
        if now < next_send:
            time.sleep(next_send - now)
        request = dns.message.make_query(name, "A")
        begin = time.perf_counter()
        response = dns.query.udp(request, "127.0.0.1", port=port, timeout=3)
        latencies.append((time.perf_counter() - begin) * 1000)
        assert response.answer
        next_send += interval
    return {
        "target_qps": qps,
        "samples": len(latencies),
        "mean_ms": statistics.fmean(latencies),
        "p50_ms": percentile(latencies, 0.50),
        "p95_ms": percentile(latencies, 0.95),
        "p99_ms": percentile(latencies, 0.99),
        "max_ms": max(latencies),
    }


def benchmark_throughput(port: int, name: str, seconds: float, workers: int) -> dict[str, float]:
    counts = [0] * workers
    errors: list[BaseException] = []

    def worker(index: int) -> None:
        try:
            wire = dns.message.make_query(name, "A").to_wire()
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(3)
            deadline = time.monotonic() + seconds
            counter = 0
            while time.monotonic() < deadline:
                sock.sendto(wire, ("127.0.0.1", port))
                sock.recvfrom(2048)
                counter += 1
            counts[index] = counter
            sock.close()
        except BaseException as exc:  # pragma: no cover - failure reporting
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(index,)) for index in range(workers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    if errors:
        raise errors[0]
    return {"workers": workers, "queries": sum(counts), "qps": sum(counts) / seconds}


def benchmark_update_visibility(
    port: int, dns_port: int, token_id: str, secret: str, hostname: str
) -> dict[str, float]:
    import base64
    import http.client

    credentials = base64.b64encode(f"{token_id}:{secret}".encode()).decode()
    samples: list[float] = []
    for index in range(20):
        address = f"198.51.100.{100 + index}"
        started = time.perf_counter()
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        connection.request(
            "GET",
            f"/nic/update?hostname={hostname}&myip={address}",
            headers={"Authorization": f"Basic {credentials}"},
        )
        response = connection.getresponse()
        response.read()
        connection.close()
        assert response.status == 200
        answer = dns.query.udp(
            dns.message.make_query(hostname, "A"), "127.0.0.1", port=dns_port, timeout=3
        )
        assert str(answer.answer[0][0]) == address
        samples.append((time.perf_counter() - started) * 1000)
    return {
        "samples": len(samples),
        "mean_ms": statistics.fmean(samples),
        "p95_ms": percentile(samples, 0.95),
        "max_ms": max(samples),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hosts", type=int, default=1000)
    parser.add_argument("--seconds", type=float, default=5.0)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--binary", help="packaged binary to measure instead of -m dnswisp")
    parser.add_argument("--json", help="write the results as JSON")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="dnswisp-bench-") as tmp:
        root = Path(tmp)
        config, ports = write_config(root, args.hosts)
        started = time.perf_counter()
        token_id, secret, hostname = seed(root / "data", args.hosts)
        seed_seconds = time.perf_counter() - started

        if args.binary:
            command = [str(Path(args.binary).resolve())]
        else:
            command = [sys.executable, "-m", "dnswisp"]
        command += ["-c", str(config), "serve"]
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT)
        log_file = (root / "server.log").open("w")
        server = subprocess.Popen(command, stdout=log_file, stderr=subprocess.STDOUT, env=env)
        try:
            wait_for(ports["dns"])
            wait_for(ports["admin"])
            for _ in range(200):
                dns.query.udp(
                    dns.message.make_query(hostname, "A"),
                    "127.0.0.1",
                    port=ports["dns"],
                    timeout=3,
                )
            latency = benchmark_latency(ports["dns"], hostname, args.seconds)
            paced = benchmark_latency_paced(
                ports["dns"], hostname, qps=100, seconds=min(5.0, args.seconds)
            )
            throughput = benchmark_throughput(
                ports["dns"], hostname, min(3.0, args.seconds), args.workers
            )
            update = benchmark_update_visibility(
                ports["update"], ports["dns"], token_id, secret, hostname
            )
            loaded = process_tree_metrics(server.pid)
            time.sleep(5)
            before = process_tree_metrics(server.pid)
            time.sleep(5)
            after = process_tree_metrics(server.pid)
            idle = {
                "rss_mib": after["rss_kib"] / 1024,
                "cpu_percent_one_core": (after["cpu_seconds"] - before["cpu_seconds"])
                / 5.0
                * 100.0,
                "processes": after["processes"],
            }
        except BaseException:
            log_file.close()
            print((root / "server.log").read_text()[-4000:], file=sys.stderr)
            raise
        finally:
            server.terminate()
            try:
                server.wait(timeout=20)
            except subprocess.TimeoutExpired:  # pragma: no cover
                server.kill()
                server.wait()
            log_file.close()

        results = {
            "platform": platform.platform(),
            "harness_python": platform.python_version(),
            "server": args.binary or f"{sys.executable} -m dnswisp",
            "hosts": args.hosts,
            "seed_seconds": seed_seconds,
            "latency": latency,
            "latency_at_100qps": paced,
            "throughput": throughput,
            "update_visibility": update,
            "memory": {"rss_after_load_mib": loaded["rss_kib"] / 1024, **idle},
            "binary_size_mib": (
                Path(args.binary).stat().st_size / 1024 / 1024 if args.binary else None
            ),
        }
        if args.json:
            Path(args.json).write_text(json.dumps(results, indent=2))
        print(json.dumps(results, indent=2))
        print(
            f"\nDNS p50 {latency['p50_ms']:.2f} ms, p95 {latency['p95_ms']:.2f} ms, "
            f"p99 {latency['p99_ms']:.2f} ms at {latency['qps']:.0f} qps (sequential); "
            f"throughput {throughput['qps']:.0f} qps with {throughput['workers']} workers; "
            f"idle RSS {idle['rss_mib']:.1f} MiB, "
            f"CPU {idle['cpu_percent_one_core']:.2f}% of one core"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
