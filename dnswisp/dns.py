"""Authoritative DNS engine: dnspython semantics plus asyncio transports.

Answers come exclusively from an immutable in-memory snapshot.  There is no
recursion, no forwarding, no zone transfer, no DNSSEC and no outbound query.
Malformed datagrams are dropped without a response (no reflection, no log
noise); anything that parses is answered or refused through dnspython's public
wire APIs.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import socket
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from .config import DnsConfig
from .database import Snapshot, Store, ZoneRecord

__all__ = ["DnsServer", "DnsView", "answer_query", "build_view"]

log = logging.getLogger(__name__)

MAX_TCP_LIFETIME_SECONDS = 30.0
MAX_TCP_QUERIES_PER_CONNECTION = 100
MAX_UDP_QUERY_SIZE = 4096
TCP_BACKLOG = 32


def _fqdn(name: str) -> str:
    return name if name.endswith(".") else name + "."


@dataclass(frozen=True, slots=True)
class ZoneView:
    zone: ZoneRecord
    soa: dns.rrset.RRset
    ns: dns.rrset.RRset


@dataclass(frozen=True, slots=True)
class DnsView:
    """Pre-built record objects for one committed snapshot generation."""

    generation: int
    snapshot: Snapshot
    zones: Mapping[str, ZoneView]
    static: Mapping[str, Mapping[int, dns.rrset.RRset]]


def build_view(snapshot: Snapshot) -> DnsView:
    zones: dict[str, ZoneView] = {}
    for zone in snapshot.zones.values():
        apex = _fqdn(zone.name)
        soa = dns.rrset.from_text(
            apex,
            zone.negative_ttl,
            "IN",
            "SOA",
            f"{_fqdn(zone.soa_mname)} {_fqdn(zone.soa_rname)} {zone.serial} "
            f"{zone.refresh} {zone.retry} {zone.expire} {zone.negative_ttl}",
        )
        ns = dns.rrset.from_text(
            apex, zone.default_ttl, "IN", "NS", *(_fqdn(name) for name in zone.ns)
        )
        zones[zone.name] = ZoneView(zone=zone, soa=soa, ns=ns)
    static: dict[str, dict[int, dns.rrset.RRset]] = {}
    for name, records in snapshot.static_records.items():
        by_type: dict[int, dns.rrset.RRset] = {}
        for record in records:
            rdtype = dns.rdatatype.from_text(record.rtype)
            by_type[rdtype] = dns.rrset.from_text(
                _fqdn(name),
                record.ttl,
                "IN",
                record.rtype,
                *record.values,
            )
        static[name] = by_type
    return DnsView(
        generation=snapshot.generation,
        snapshot=snapshot,
        zones=zones,
        static=MappingProxyType(
            {name: MappingProxyType(by_type) for name, by_type in static.items()}
        ),
    )


def _parse_query(wire: bytes) -> dns.message.Message | None:
    try:
        return dns.message.from_wire(wire)
    except (dns.exception.DNSException, ValueError):
        return None


def _response_limit(query: dns.message.Message, *, udp: bool, max_payload: int) -> int:
    if not udp:
        return 65535
    if query.edns < 0:
        return 512
    return min(max(int(query.payload), 512), max_payload)


def _add_soa_authority(response: dns.message.Message, zone: ZoneView) -> None:
    response.authority.append(zone.soa.copy())


def _negative(
    response: dns.message.Message, zone: ZoneView, *, nxdomain: bool
) -> dns.message.Message:
    if nxdomain:
        response.set_rcode(dns.rcode.NXDOMAIN)
    _add_soa_authority(response, zone)
    return response


def _add_glue(response: dns.message.Message, view: DnsView, ns_rrset: dns.rrset.RRset) -> None:
    """Add address records for in-zone nameserver targets we actually serve."""
    for rdata in ns_rrset:
        target = str(rdata.target).lower().rstrip(".")
        if view.snapshot.zone_for(target) is None:
            continue
        host = view.snapshot.records.get(target)
        if host is None:
            continue
        if host.ipv4:
            response.additional.append(
                dns.rrset.from_text(_fqdn(target), host.ttl, "IN", "A", host.ipv4)
            )
        if host.ipv6:
            response.additional.append(
                dns.rrset.from_text(_fqdn(target), host.ttl, "IN", "AAAA", host.ipv6)
            )


def _axfr_messages(view: DnsView, query: dns.message.Message, zone_name: str) -> list[bytes]:
    """Build a complete AXFR response, split into TCP-sized messages."""
    zone_view = view.zones[zone_name]
    rrsets: list[dns.rrset.RRset] = [zone_view.ns]
    for name in sorted(view.static):
        records = view.snapshot.static_records.get(name, ())
        if not any(record.zone == zone_name for record in records):
            continue
        for rdtype in sorted(view.static[name]):
            rrsets.append(view.static[name][rdtype])
    for name in sorted(view.snapshot.records):
        host = view.snapshot.records[name]
        if host.zone != zone_name:
            continue
        if host.ipv4:
            rrsets.append(dns.rrset.from_text(_fqdn(name), host.ttl, "IN", "A", host.ipv4))
        if host.ipv6:
            rrsets.append(dns.rrset.from_text(_fqdn(name), host.ttl, "IN", "AAAA", host.ipv6))

    def build(parts: list[dns.rrset.RRset]) -> dns.message.Message:
        message = dns.message.make_response(query)
        message.flags |= dns.flags.AA
        for rrset in parts:
            message.answer.append(rrset.copy())
        return message

    chunks: list[list[dns.rrset.RRset]] = []
    current: list[dns.rrset.RRset] = []
    for rrset in rrsets:
        current.append(rrset)
        if len(build([zone_view.soa, *current]).to_wire()) > 60000 and len(current) > 1:
            current.pop()
            chunks.append(current)
            current = [rrset]
    chunks.append(current)

    messages: list[bytes] = []
    for index, chunk in enumerate(chunks):
        parts: list[dns.rrset.RRset] = []
        if index == 0:
            parts.append(zone_view.soa)
        parts.extend(chunk)
        if index == len(chunks) - 1:
            parts.append(zone_view.soa)
        messages.append(build(parts).to_wire(max_size=65535))
    return messages


def answer_query(
    view: DnsView,
    wire: bytes,
    *,
    udp: bool,
    max_payload: int,
    peer: str | None = None,
    axfr_allow: frozenset[str] = frozenset(),
) -> bytes | list[bytes] | None:
    """Return the authoritative response for one wire query.

    ``None`` means the datagram must be dropped without a response.
    """
    query = _parse_query(wire)
    if query is None:
        return None
    if query.flags & dns.flags.QR:
        return None
    if query.flags & dns.flags.TC:
        return None
    if query.opcode() != dns.opcode.QUERY:
        response = dns.message.make_response(query, our_payload=max_payload)
        response.set_rcode(dns.rcode.NOTIMP)
        return response.to_wire(max_size=_response_limit(query, udp=udp, max_payload=max_payload))
    if len(query.question) != 1:
        response = dns.message.make_response(query, our_payload=max_payload)
        response.set_rcode(dns.rcode.FORMERR)
        return response.to_wire(max_size=_response_limit(query, udp=udp, max_payload=max_payload))
    if query.edns > 0:
        response = dns.message.make_response(query, our_payload=max_payload)
        response.set_rcode(dns.rcode.BADVERS)
        return response.to_wire(max_size=_response_limit(query, udp=udp, max_payload=max_payload))

    question = query.question[0]
    if question.rdclass != dns.rdataclass.IN:
        response = dns.message.make_response(query, our_payload=max_payload)
        response.set_rcode(dns.rcode.REFUSED)
        return response.to_wire(max_size=_response_limit(query, udp=udp, max_payload=max_payload))

    qname_key = question.name.canonicalize().to_text().rstrip(".")
    zone = view.snapshot.zone_for(qname_key)
    if zone is None:
        response = dns.message.make_response(query, our_payload=max_payload)
        response.set_rcode(dns.rcode.REFUSED)
        return response.to_wire(max_size=_response_limit(query, udp=udp, max_payload=max_payload))

    zone_view = view.zones[zone.name]
    response = dns.message.make_response(query, our_payload=max_payload)
    response.flags |= dns.flags.AA
    qtype = question.rdtype
    exists = view.snapshot.exists(qname_key)
    static = view.static.get(qname_key, {})
    cname = static.get(dns.rdatatype.CNAME)

    if qtype == dns.rdatatype.AXFR:
        if udp or peer is None or peer not in axfr_allow or qname_key != zone.name:
            response.set_rcode(dns.rcode.REFUSED)
        else:
            return _axfr_messages(view, query, zone.name)
    elif qtype == dns.rdatatype.IXFR:
        response.set_rcode(dns.rcode.REFUSED)
    elif dns.rdatatype.is_metatype(qtype) and qtype != dns.rdatatype.ANY:
        response.set_rcode(dns.rcode.NOTIMP)
    elif qtype == dns.rdatatype.ANY:
        if not exists:
            _negative(response, zone_view, nxdomain=True)
        else:
            response.answer.append(
                dns.rrset.from_text(_fqdn(qname_key), 0, "IN", "HINFO", '"RFC8482" ""')
            )
    elif qtype in (dns.rdatatype.SOA, dns.rdatatype.NS) and qname_key == zone.name:
        if qtype == dns.rdatatype.SOA:
            response.answer.append(zone_view.soa.copy())
        else:
            ns_rrset = zone_view.ns.copy()
            response.answer.append(ns_rrset)
            _add_glue(response, view, ns_rrset)
    elif cname is not None:
        response.answer.append(cname.copy())
    elif qtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
        host = view.snapshot.records.get(qname_key)
        value = None
        if host is not None:
            value = host.ipv4 if qtype == dns.rdatatype.A else host.ipv6
        static_rrset = static.get(qtype)
        if not exists:
            _negative(response, zone_view, nxdomain=True)
        elif value is not None:
            rrtype = "A" if qtype == dns.rdatatype.A else "AAAA"
            response.answer.append(
                dns.rrset.from_text(_fqdn(qname_key), host.ttl, "IN", rrtype, value)
            )
        elif static_rrset is not None:
            response.answer.append(static_rrset.copy())
        else:
            _negative(response, zone_view, nxdomain=False)
    elif qtype in static:
        response.answer.append(static[qtype].copy())
    elif not exists:
        _negative(response, zone_view, nxdomain=True)
    else:
        _negative(response, zone_view, nxdomain=False)

    limit = _response_limit(query, udp=udp, max_payload=max_payload)
    return response.to_wire(max_size=limit, prefer_truncation=True)


class _UdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, server: DnsServer, max_payload: int) -> None:
        self._server = server
        self._max_payload = max_payload
        self._transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if len(data) < 12 or len(data) > MAX_UDP_QUERY_SIZE:
            return
        transport = self._transport
        if transport is None:
            return
        try:
            response = answer_query(
                self._server.view(), data, udp=True, max_payload=self._max_payload
            )
        except Exception:
            log.debug("udp query handling failed", exc_info=True)
            return
        if response is not None:
            transport.sendto(response, addr)

    def error_received(self, exc: Exception) -> None:
        log.debug("udp transport error: %s", exc)


class DnsServer:
    """Asyncio UDP/TCP listeners answering from the store snapshot."""

    def __init__(self, store: Store, config: DnsConfig) -> None:
        self._store = store
        self._config = config
        self._axfr_allow = frozenset(config.axfr_allow)
        self._view: DnsView | None = None
        self._udp: list[asyncio.DatagramTransport] = []
        self._tcp: list[asyncio.AbstractServer] = []
        self._tcp_connections: set[asyncio.Task[None]] = set()

    @property
    def addresses(self) -> list[tuple[str, int]]:
        return [(address, self._config.port) for address in self._config.listen]

    def view(self) -> DnsView:
        snapshot = self._store.snapshot
        cached = self._view
        if cached is None or cached.generation != snapshot.generation:
            cached = build_view(snapshot)
            self._view = cached
        return cached

    @staticmethod
    def _bind(address: str, port: int, *, udp: bool) -> socket.socket:
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        socktype = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
        sock = socket.socket(family, socktype)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.bind((address, port))
            if not udp:
                sock.listen(TCP_BACKLOG)
            sock.setblocking(False)
        except BaseException:
            sock.close()
            raise
        return sock

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        try:
            for address in self._config.listen:
                udp_sock = self._bind(address, self._config.port, udp=True)
                try:
                    transport, _ = await loop.create_datagram_endpoint(
                        lambda: _UdpProtocol(self, self._config.udp_max_payload),
                        sock=udp_sock,
                    )
                except BaseException:
                    udp_sock.close()
                    raise
                self._udp.append(transport)
                tcp_sock = self._bind(address, self._config.port, udp=False)
                try:
                    server = await asyncio.start_server(
                        self._handle_tcp, sock=tcp_sock, limit=65536
                    )
                except BaseException:
                    tcp_sock.close()
                    raise
                self._tcp.append(server)
        except BaseException:
            await self.close()
            raise

    async def close(self) -> None:
        for transport in self._udp:
            transport.close()
        self._udp.clear()
        for server in self._tcp:
            server.close()
        for server in self._tcp:
            with contextlib.suppress(Exception):
                await server.wait_closed()
        self._tcp.clear()
        tasks = list(self._tcp_connections)
        for task in tasks:
            task.cancel()
        for task in tasks:
            with contextlib.suppress(BaseException):
                await task
        self._tcp_connections.clear()

    async def _handle_tcp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        loop = asyncio.get_running_loop()
        if len(self._tcp_connections) >= self._config.max_tcp_connections:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
            return
        task = asyncio.current_task()
        if task is not None:
            self._tcp_connections.add(task)
        timeout = self._config.tcp_timeout_seconds
        deadline = loop.time() + MAX_TCP_LIFETIME_SECONDS
        try:
            for _ in range(MAX_TCP_QUERIES_PER_CONNECTION):
                remaining = deadline - loop.time()
                if remaining <= 0:
                    break
                wait = min(timeout, remaining)
                header = await asyncio.wait_for(reader.readexactly(2), wait)
                length = int.from_bytes(header, "big")
                if not 12 <= length <= 65535:
                    break
                data = await asyncio.wait_for(reader.readexactly(length), wait)
                peer = writer.get_extra_info("peername")
                peer_ip = str(peer[0]) if peer else None
                result = answer_query(
                    self.view(),
                    data,
                    udp=False,
                    max_payload=self._config.udp_max_payload,
                    peer=peer_ip,
                    axfr_allow=self._axfr_allow,
                )
                if result is None:
                    break
                responses = result if isinstance(result, list) else [result]
                for response in responses:
                    writer.write(len(response).to_bytes(2, "big") + response)
                await asyncio.wait_for(writer.drain(), wait)
        except (TimeoutError, asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        except asyncio.CancelledError:
            raise
        except Exception:
            log.debug("tcp connection failed", exc_info=True)
        finally:
            if task is not None:
                self._tcp_connections.discard(task)
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
