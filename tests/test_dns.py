"""Authoritative DNS semantics on the wire, UDP/TCP transports and limits."""

from __future__ import annotations

import asyncio
import socket
import threading
import time

import dns.edns
import dns.flags
import dns.message
import dns.opcode
import dns.query
import dns.rcode
import dns.rdatatype
import dns.rrset
import dns.update
import pytest

from dnswisp.config import DnsConfig
from dnswisp.database import Store
from dnswisp.dns import DnsServer, answer_query, build_view


@pytest.fixture
def dns_store(store):
    zone_id = store.create_zone(
        name="dyn.example.com",
        ns=["ns1.example.net", "ns2.example.net"],
        default_ttl=60,
        negative_ttl=45,
    )
    store.create_host(name="home.dyn.example.com", zone_id=zone_id, ipv4="203.0.113.5", ttl=120)
    store.create_host(name="v6.dyn.example.com", zone_id=zone_id, ipv6="2001:db8::1", ttl=120)
    store.create_host(name="empty.dyn.example.com", zone_id=zone_id)
    store.create_host(name="deep.branch.dyn.example.com", zone_id=zone_id)
    return store


@pytest.fixture
def view(dns_store):
    return build_view(dns_store.snapshot)


def query(name, rdtype="A", **kwargs):
    return dns.message.make_query(name, rdtype, **kwargs)


def ask(view, name, rdtype="A", *, udp=True, max_payload=1232, **kwargs):
    message = query(name, rdtype, **kwargs)
    wire = answer_query(view, message.to_wire(), udp=udp, max_payload=max_payload)
    assert wire is not None
    return message, dns.message.from_wire(wire)


# --- positive answers -------------------------------------------------------


def test_a_answer_flags_and_rdata(view):
    message, response = ask(view, "home.dyn.example.com", "A")
    assert response.id == message.id
    assert response.flags & dns.flags.QR
    assert response.flags & dns.flags.AA
    assert response.flags & dns.flags.RD  # preserved from the query
    assert not response.flags & dns.flags.RA
    assert not response.flags & dns.flags.AD
    assert response.rcode() == dns.rcode.NOERROR
    assert response.question[0].name == message.question[0].name
    assert len(response.answer) == 1
    rrset = response.answer[0]
    assert rrset.rdtype == dns.rdatatype.A
    assert rrset.ttl == 120
    assert [str(rdata) for rdata in rrset] == ["203.0.113.5"]
    assert response.edns == -1


def test_aaaa_answer(view):
    _, response = ask(view, "v6.dyn.example.com", "AAAA")
    assert str(response.answer[0][0]) == "2001:db8::1"


def test_case_and_trailing_dot_are_canonicalized(view):
    _, response = ask(view, "HOME.Dyn.Example.COM.", "A")
    assert response.rcode() == dns.rcode.NOERROR
    assert str(response.answer[0][0]) == "203.0.113.5"


def test_soa_at_apex_uses_negative_ttl_and_serial(view):
    _, response = ask(view, "dyn.example.com", "SOA")
    rrset = response.answer[0]
    soa = rrset[0]
    assert rrset.ttl == 45
    assert soa.minimum == 45
    assert soa.serial == view.snapshot.zones["dyn.example.com"].serial
    assert str(soa.mname) == "ns1.example.net."


def test_ns_at_apex(view):
    _, response = ask(view, "dyn.example.com", "NS")
    targets = sorted(str(rdata.target) for rdata in response.answer[0])
    assert targets == ["ns1.example.net.", "ns2.example.net."]
    assert response.additional == []


def test_glue_only_for_in_zone_nameservers(store):
    zone_id = store.create_zone(
        name="glue.example.com", ns=["ns1.glue.example.com", "ns.other.example.net"]
    )
    store.create_host(name="ns1.glue.example.com", zone_id=zone_id, ipv4="203.0.113.53")
    dns_view = build_view(store.snapshot)
    _, response = ask(dns_view, "glue.example.com", "NS")
    glue = {(str(rrset.name), rrset.rdtype, str(rrset[0])) for rrset in response.additional}
    assert glue == {("ns1.glue.example.com.", dns.rdatatype.A, "203.0.113.53")}


def test_any_is_minimal_rfc8482(view):
    _, response = ask(view, "home.dyn.example.com", "ANY")
    assert len(response.answer) == 1
    assert response.answer[0].rdtype == dns.rdatatype.HINFO
    assert response.answer[0].ttl == 0
    assert response.answer[0][0].cpu == b"RFC8482"


# --- negative answers -------------------------------------------------------


def test_nodata_for_missing_family(view):
    _, response = ask(view, "home.dyn.example.com", "AAAA")
    assert response.rcode() == dns.rcode.NOERROR
    assert response.answer == []
    assert response.authority[0].rdtype == dns.rdatatype.SOA
    assert response.authority[0].ttl == 45
    assert response.flags & dns.flags.AA


def test_nxdomain_for_unknown_name(view):
    _, response = ask(view, "nope.dyn.example.com", "A")
    assert response.rcode() == dns.rcode.NXDOMAIN
    assert response.authority[0].rdtype == dns.rdatatype.SOA
    assert response.flags & dns.flags.AA


def test_empty_nonterminal_is_nodata(view):
    _, response = ask(view, "branch.dyn.example.com", "A")
    assert response.rcode() == dns.rcode.NOERROR
    assert response.answer == []
    assert response.authority[0].rdtype == dns.rdatatype.SOA


def test_existing_host_without_addresses_is_nodata(view):
    _, response = ask(view, "empty.dyn.example.com", "A")
    assert response.rcode() == dns.rcode.NOERROR
    assert response.answer == []


def test_unsupported_type_is_nodata_or_nxdomain(view):
    _, response = ask(view, "home.dyn.example.com", "TXT")
    assert response.rcode() == dns.rcode.NOERROR
    assert response.answer == []
    assert response.authority[0].rdtype == dns.rdatatype.SOA
    _, response = ask(view, "absent.dyn.example.com", "TXT")
    assert response.rcode() == dns.rcode.NXDOMAIN


def test_out_of_zone_is_refused_without_aa(view):
    _, response = ask(view, "home.example.org", "A")
    assert response.rcode() == dns.rcode.REFUSED
    assert not response.flags & dns.flags.AA
    assert response.authority == []


def test_zone_transfer_refused(view):
    for rdtype in ("AXFR", "IXFR"):
        _, response = ask(view, "dyn.example.com", rdtype)
        assert response.rcode() == dns.rcode.REFUSED


def test_meta_types_not_implemented(view):
    _, response = ask(view, "dyn.example.com", "OPT")
    assert response.rcode() == dns.rcode.NOTIMP


# --- protocol edge cases ----------------------------------------------------


def test_unsupported_opcode_notimp(view):
    message = dns.message.make_query("home.dyn.example.com", "A")
    message.set_opcode(dns.opcode.NOTIFY)
    wire = answer_query(view, message.to_wire(), udp=True, max_payload=1232)
    response = dns.message.from_wire(wire)
    assert response.rcode() == dns.rcode.NOTIMP
    assert response.flags & dns.flags.QR


def test_update_opcode_notimp(view):
    message = dns.update.UpdateMessage("dyn.example.com")
    message.present("host", "A")
    response = dns.message.from_wire(
        answer_query(view, message.to_wire(), udp=True, max_payload=1232)
    )
    assert response.rcode() == dns.rcode.NOTIMP
    assert response.flags & dns.flags.QR


def test_chaos_class_refused(view):
    message = dns.message.make_query("version.bind", "TXT", rdclass="CH")
    response = dns.message.from_wire(
        answer_query(view, message.to_wire(), udp=True, max_payload=1232)
    )
    assert response.rcode() == dns.rcode.REFUSED


def test_zero_questions_formerr(view):
    message = dns.message.Message(id=4711)
    response = dns.message.from_wire(
        answer_query(view, message.to_wire(), udp=True, max_payload=1232)
    )
    assert response.rcode() == dns.rcode.FORMERR
    assert response.id == 4711


def test_multiple_questions_formerr(view):
    message = dns.message.Message(id=4712)
    message.question.append(
        dns.rrset.RRset(
            dns.name.from_text("home.dyn.example.com."),
            dns.rdataclass.IN,
            dns.rdatatype.A,
        )
    )
    message.question.append(
        dns.rrset.RRset(
            dns.name.from_text("v6.dyn.example.com."),
            dns.rdataclass.IN,
            dns.rdatatype.AAAA,
        )
    )
    response = dns.message.from_wire(
        answer_query(view, message.to_wire(), udp=True, max_payload=1232)
    )
    assert response.rcode() == dns.rcode.FORMERR


def test_incoming_response_is_dropped(view):
    message = query("home.dyn.example.com", "A")
    message.flags |= dns.flags.QR
    assert answer_query(view, message.to_wire(), udp=True, max_payload=1232) is None


def test_truncation_flag_in_query_is_dropped(view):
    message = query("home.dyn.example.com", "A")
    message.flags |= dns.flags.TC
    assert answer_query(view, message.to_wire(), udp=True, max_payload=1232) is None


@pytest.mark.parametrize("payload", [b"", b"x", b"garbage", b"\x00" * 11, b"\xff" * 200])
def test_malformed_wire_is_dropped(view, payload):
    assert answer_query(view, payload, udp=True, max_payload=1232) is None


def test_edns_version_mismatch_is_badvers(view):
    message = query("home.dyn.example.com", "A", use_edns=1)
    response = dns.message.from_wire(
        answer_query(view, message.to_wire(), udp=True, max_payload=1232)
    )
    assert response.rcode() == dns.rcode.BADVERS
    assert response.edns == 0
    assert response.payload == 1232


def test_edns_payload_advertised_and_capped():
    from dnswisp.dns import _response_limit

    plain = query("home.dyn.example.com", "A")
    assert _response_limit(plain, udp=True, max_payload=1232) == 512
    assert _response_limit(plain, udp=False, max_payload=1232) == 65535
    small = query("home.dyn.example.com", "A", use_edns=0, payload=600)
    assert _response_limit(small, udp=True, max_payload=1232) == 600
    large = query("home.dyn.example.com", "A", use_edns=0, payload=4096)
    assert _response_limit(large, udp=True, max_payload=1232) == 1232
    tiny = query("home.dyn.example.com", "A", use_edns=0, payload=100)
    assert _response_limit(tiny, udp=True, max_payload=1232) == 512


def test_edns_response_advertises_server_payload(view):
    _, response = ask(view, "home.dyn.example.com", "A", use_edns=0, payload=600)
    assert response.edns == 0
    assert response.payload == 1232


def test_udp_truncation_for_oversized_answers(store):
    long_targets = [f"{'a' * 55}{index}.example.net" for index in range(8)]
    zone_id = store.create_zone(name="large.example.com", ns=long_targets)
    store.create_host(name="home.large.example.com", zone_id=zone_id, ipv4="203.0.113.9")
    large_view = build_view(store.snapshot)
    message = query("large.example.com", "NS")
    wire = answer_query(large_view, message.to_wire(), udp=True, max_payload=1232)
    assert wire is not None
    assert len(wire) <= 512
    truncated = dns.message.from_wire(wire)
    assert truncated.flags & dns.flags.TC
    assert truncated.answer == []
    # TCP carries the complete answer.
    wire = answer_query(large_view, message.to_wire(), udp=False, max_payload=1232)
    assert wire is not None
    assert not dns.message.from_wire(wire).flags & dns.flags.TC


# --- live sockets -----------------------------------------------------------


def free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class RunningDns:
    def __init__(self, store: Store, config: DnsConfig) -> None:
        self.store = store
        self.config = config
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.ready = threading.Event()
        self.error: BaseException | None = None
        self.loop: asyncio.AbstractEventLoop | None = None
        self.stop_event: asyncio.Event | None = None
        self.server: DnsServer | None = None

    def _run(self) -> None:
        try:
            asyncio.run(self._main())
        except BaseException as exc:  # pragma: no cover - failure reporting
            self.error = exc
            self.ready.set()

    async def _main(self) -> None:
        self.loop = asyncio.get_running_loop()
        self.stop_event = asyncio.Event()
        self.server = DnsServer(self.store, self.config)
        await self.server.start()
        self.ready.set()
        await self.stop_event.wait()
        await self.server.close()

    def start(self) -> RunningDns:
        self.thread.start()
        assert self.ready.wait(10), "dns server did not start"
        if self.error is not None:
            raise self.error
        return self

    def stop(self) -> None:
        assert self.loop is not None and self.stop_event is not None
        self.loop.call_soon_threadsafe(self.stop_event.set)
        self.thread.join(timeout=10)
        assert not self.thread.is_alive()


@pytest.fixture
def running_dns(dns_store):
    config = DnsConfig(
        listen=("127.0.0.1",),
        port=free_tcp_port(),
        udp_max_payload=1232,
        max_tcp_connections=4,
        tcp_timeout_seconds=0.5,
    )
    runner = RunningDns(dns_store, config).start()
    yield runner
    runner.stop()


def recv_exact(sock: socket.socket, count: int) -> bytes:
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            return data
        data += chunk
    return data


def tcp_exchange(sock: socket.socket, message: dns.message.Message) -> dns.message.Message:
    wire = message.to_wire()
    sock.sendall(len(wire).to_bytes(2, "big") + wire)
    header = recv_exact(sock, 2)
    assert len(header) == 2
    length = int.from_bytes(header, "big")
    return dns.message.from_wire(recv_exact(sock, length))


def test_live_udp_and_tcp(running_dns):
    message = query("home.dyn.example.com", "A")
    response = dns.query.udp(message, "127.0.0.1", port=running_dns.config.port, timeout=3)
    assert str(response.answer[0][0]) == "203.0.113.5"
    response = dns.query.tcp(message, "127.0.0.1", port=running_dns.config.port, timeout=3)
    assert str(response.answer[0][0]) == "203.0.113.5"


def test_live_update_is_visible_immediately(running_dns, dns_store):
    host = next(h for h in dns_store.list_hosts() if h.name == "home.dyn.example.com")
    token, secret = dns_store.create_token(host.id)
    running_dns.store.apply_update(
        token_id=token.id,
        secret=secret,
        hostname=host.name,
        ipv4="198.51.100.44",
    )
    message = query("home.dyn.example.com", "A")
    response = dns.query.udp(message, "127.0.0.1", port=running_dns.config.port, timeout=3)
    assert str(response.answer[0][0]) == "198.51.100.44"


def test_multiple_queries_on_one_tcp_connection(running_dns):
    with socket.create_connection(("127.0.0.1", running_dns.config.port), timeout=3) as sock:
        for name, expected in (
            ("home.dyn.example.com", "203.0.113.5"),
            ("v6.dyn.example.com", None),
            ("home.dyn.example.com", "203.0.113.5"),
        ):
            response = tcp_exchange(sock, query(name, "A"))
            if expected is None:
                assert response.rcode() == dns.rcode.NOERROR
                assert response.answer == []
            else:
                assert str(response.answer[0][0]) == expected


def test_tcp_short_length_prefix_closes_connection(running_dns):
    with socket.create_connection(("127.0.0.1", running_dns.config.port), timeout=3) as sock:
        sock.sendall((5).to_bytes(2, "big") + b"short")
        sock.settimeout(3)
        assert sock.recv(1) == b""


def test_tcp_incomplete_message_times_out(running_dns):
    with socket.create_connection(("127.0.0.1", running_dns.config.port), timeout=3) as sock:
        sock.sendall((500).to_bytes(2, "big") + b"partial")
        sock.settimeout(3)
        assert sock.recv(1) == b""


def test_tcp_idle_connection_times_out(running_dns):
    with socket.create_connection(("127.0.0.1", running_dns.config.port), timeout=3) as sock:
        sock.settimeout(4)
        started = time.monotonic()
        assert sock.recv(1) == b""
        assert time.monotonic() - started < 4
    # The server is still healthy.
    message = query("home.dyn.example.com", "A")
    assert dns.query.tcp(message, "127.0.0.1", port=running_dns.config.port, timeout=3)


def test_tcp_connection_limit(dns_store):
    config = DnsConfig(
        listen=("127.0.0.1",),
        port=free_tcp_port(),
        udp_max_payload=1232,
        max_tcp_connections=1,
        tcp_timeout_seconds=0.5,
    )
    runner = RunningDns(dns_store, config).start()
    try:
        first = socket.create_connection(("127.0.0.1", config.port), timeout=3)
        time.sleep(0.2)
        second = socket.create_connection(("127.0.0.1", config.port), timeout=3)
        second.settimeout(3)
        assert second.recv(1) == b""
        second.close()
        first.close()
        time.sleep(0.2)
        message = query("dyn.example.com", "SOA")
        response = dns.query.tcp(message, "127.0.0.1", port=config.port, timeout=3)
        assert response.rcode() == dns.rcode.NOERROR
    finally:
        runner.stop()


def test_udp_garbage_and_responses_are_ignored(running_dns):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(0.7)
        sock.sendto(b"garbage", ("127.0.0.1", running_dns.config.port))
        with pytest.raises(socket.timeout):
            sock.recvfrom(4096)
        message = query("home.dyn.example.com", "A")
        message.flags |= dns.flags.QR
        sock.sendto(message.to_wire(), ("127.0.0.1", running_dns.config.port))
        with pytest.raises(socket.timeout):
            sock.recvfrom(4096)
    response = dns.query.udp(
        query("home.dyn.example.com", "A"),
        "127.0.0.1",
        port=running_dns.config.port,
        timeout=3,
    )
    assert response.answer


def test_udp_burst_bounded(running_dns):
    for index in range(150):
        message = query("home.dyn.example.com", "A")
        message.id = index
        response = dns.query.udp(message, "127.0.0.1", port=running_dns.config.port, timeout=3)
        assert response.id == index
        assert str(response.answer[0][0]) == "203.0.113.5"


def test_ipv6_listener(dns_store):
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as probe:
            probe.bind(("::1", 0))
            port = probe.getsockname()[1]
    except OSError:
        pytest.skip("IPv6 loopback is unavailable")
    config = DnsConfig(
        listen=("::1",),
        port=port,
        udp_max_payload=1232,
        max_tcp_connections=4,
        tcp_timeout_seconds=1.0,
    )
    runner = RunningDns(dns_store, config).start()
    try:
        response = dns.query.udp(query("dyn.example.com", "SOA"), "::1", port=port, timeout=3)
        assert response.rcode() == dns.rcode.NOERROR
    finally:
        runner.stop()


def test_bind_conflict_fails_startup(store):
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    blocker.bind(("127.0.0.1", 0))
    blocker.listen(1)
    port = blocker.getsockname()[1]
    config = DnsConfig(
        listen=("127.0.0.1",),
        port=port,
        udp_max_payload=1232,
        max_tcp_connections=4,
        tcp_timeout_seconds=1.0,
    )

    async def attempt():
        server = DnsServer(store, config)
        with pytest.raises(OSError):
            await server.start()

    try:
        asyncio.run(attempt())
    finally:
        blocker.close()


def test_close_releases_port(dns_store):
    config = DnsConfig(
        listen=("127.0.0.1",),
        port=free_tcp_port(),
        udp_max_payload=1232,
        max_tcp_connections=4,
        tcp_timeout_seconds=1.0,
    )
    runner = RunningDns(dns_store, config).start()
    runner.stop()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", config.port))


# --- fuzz and regression corpus --------------------------------------------


def test_random_datagrams_never_raise(view):
    import random

    rng = random.Random(1234)
    for _ in range(250):
        size = rng.randrange(0, 120)
        payload = bytes(rng.randrange(256) for _ in range(size))
        wire = answer_query(view, payload, udp=True, max_payload=1232)
        assert wire is None or isinstance(wire, bytes)


def test_mutated_queries_never_produce_invalid_wire(view):
    import random

    rng = random.Random(99)
    base = query("home.dyn.example.com", "A").to_wire()
    for _ in range(300):
        mutated = bytearray(base)
        for _ in range(rng.randrange(1, 7)):
            mutated[rng.randrange(len(mutated))] = rng.randrange(256)
        wire = answer_query(view, bytes(mutated), udp=True, max_payload=1232)
        if wire is not None:
            parsed = dns.message.from_wire(wire)
            assert len(wire) <= 1232
            assert parsed.flags & dns.flags.QR


def test_compression_pointer_loop_is_dropped(view):
    # Header + question whose QNAME is a pointer to itself (offset 12).
    payload = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c\x00\x01\x00\x01"
    assert answer_query(view, payload, udp=True, max_payload=1232) is None


def test_trailing_garbage_is_dropped(view):
    message = query("home.dyn.example.com", "A")
    payload = message.to_wire() + b"trailing-bytes"
    assert answer_query(view, payload, udp=True, max_payload=1232) is None


# --- zone transfers ---------------------------------------------------------


def test_axfr_requires_tcp_and_allowlist(view):
    message = query("dyn.example.com", "AXFR")
    denied = answer_query(
        view,
        message.to_wire(),
        udp=False,
        max_payload=1232,
        peer="127.0.0.1",
        axfr_allow=frozenset(),
    )
    assert isinstance(denied, bytes)
    assert dns.message.from_wire(denied).rcode() == dns.rcode.REFUSED
    over_udp = answer_query(
        view,
        message.to_wire(),
        udp=True,
        max_payload=1232,
        peer="127.0.0.1",
        axfr_allow=frozenset({"127.0.0.1"}),
    )
    assert isinstance(over_udp, bytes)
    assert dns.message.from_wire(over_udp).rcode() == dns.rcode.REFUSED
    child = answer_query(
        view,
        query("home.dyn.example.com", "AXFR").to_wire(),
        udp=False,
        max_payload=1232,
        peer="127.0.0.1",
        axfr_allow=frozenset({"127.0.0.1"}),
    )
    assert isinstance(child, bytes)
    assert dns.message.from_wire(child).rcode() == dns.rcode.REFUSED


def test_axfr_returns_zone(dns_store):
    zone_id = dns_store.list_zones()[0]["id"]
    dns_store.create_record(zone_id=zone_id, name="@", rtype="TXT", ttl=60, values=["v=spf1 -all"])
    dns_store.create_record(zone_id=zone_id, name="@", rtype="MX", ttl=60, values=["10 mail"])
    config = DnsConfig(
        listen=("127.0.0.1",),
        port=free_tcp_port(),
        udp_max_payload=1232,
        max_tcp_connections=4,
        tcp_timeout_seconds=2.0,
        axfr_allow=("127.0.0.1",),
    )
    runner = RunningDns(dns_store, config).start()
    try:
        messages = list(
            dns.query.xfr(
                "127.0.0.1",
                "dyn.example.com",
                port=config.port,
                timeout=3,
                lifetime=5,
                relativize=False,
            )
        )
    finally:
        runner.stop()
    assert messages
    answers = [rrset for message in messages for rrset in message.answer]
    assert answers[0].rdtype == dns.rdatatype.SOA
    assert answers[-1].rdtype == dns.rdatatype.SOA
    types = {rrset.rdtype for rrset in answers}
    assert {
        dns.rdatatype.SOA,
        dns.rdatatype.NS,
        dns.rdatatype.A,
        dns.rdatatype.TXT,
        dns.rdatatype.MX,
    } <= types
    assert any(str(rrset.name) == "home.dyn.example.com." for rrset in answers)


def test_axfr_splits_large_zones(dns_store):
    zone_id = dns_store.list_zones()[0]["id"]
    for index in range(15):
        dns_store.create_record(
            zone_id=zone_id,
            name=f"big{index}",
            rtype="TXT",
            ttl=60,
            values=[f"{'x' * 240}{index}-{n}" for n in range(20)],
        )
    config = DnsConfig(
        listen=("127.0.0.1",),
        port=free_tcp_port(),
        udp_max_payload=1232,
        max_tcp_connections=4,
        tcp_timeout_seconds=2.0,
        axfr_allow=("127.0.0.1",),
    )
    runner = RunningDns(dns_store, config).start()
    try:
        messages = list(
            dns.query.xfr(
                "127.0.0.1",
                "dyn.example.com",
                port=config.port,
                timeout=3,
                lifetime=5,
                relativize=False,
            )
        )
    finally:
        runner.stop()
    assert len(messages) >= 2
    assert messages[0].answer[0].rdtype == dns.rdatatype.SOA
    assert messages[-1].answer[-1].rdtype == dns.rdatatype.SOA


def test_axfr_does_not_leak_other_zones(dns_store):
    other_zone = dns_store.create_zone(name="other.example.net", ns=["ns1.example.net"])
    dns_store.create_host(name="secret.other.example.net", zone_id=other_zone, ipv4="203.0.113.99")
    dns_store.create_record(
        zone_id=other_zone, name="secret", rtype="TXT", ttl=60, values=["do-not-leak"]
    )
    config = DnsConfig(
        listen=("127.0.0.1",),
        port=free_tcp_port(),
        udp_max_payload=1232,
        max_tcp_connections=4,
        tcp_timeout_seconds=2.0,
        axfr_allow=("127.0.0.1",),
    )
    runner = RunningDns(dns_store, config).start()
    try:
        messages = list(
            dns.query.xfr(
                "127.0.0.1",
                "dyn.example.com",
                port=config.port,
                timeout=3,
                lifetime=5,
                relativize=False,
            )
        )
    finally:
        runner.stop()
    text = " ".join(str(rrset) for message in messages for rrset in message.answer)
    assert "secret.other.example.net" not in text
    assert "do-not-leak" not in text
