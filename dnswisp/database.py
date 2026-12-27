"""SQLite durable state, serialized mutations and the immutable DNS snapshot.

One process owns one database.  All mutations run through :class:`Store`
under a single lock, so token checks, host changes, zone serial bumps and the
snapshot rebuild happen in one serialized critical section.  DNS reads use the
current immutable snapshot; the admin UI uses short read-only connections.

Timestamps are stored as UTC epoch seconds (REAL); the presentation layer
formats them.
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import logging
import os
import re
import sqlite3
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

import dns.exception
import dns.name
import dns.rdata
import dns.rdataclass

from .auth import digest_matches, new_token_id, new_token_secret, token_digest

__all__ = [
    "CHECKIN_COALESCE_SECONDS",
    "RECORD_TYPES",
    "ROLES",
    "ROLE_ADMIN",
    "ROLE_ZONE_ADMIN",
    "SCHEMA_VERSION",
    "UNSET",
    "AuthorizationError",
    "ConflictError",
    "HostRecord",
    "HostScopeError",
    "LimitError",
    "NotFoundError",
    "Principal",
    "RecordRecord",
    "Snapshot",
    "StateError",
    "Store",
    "StoreError",
    "TokenAuthError",
    "TokenRecord",
    "UpdateOutcome",
    "UserRecord",
    "ValidationError",
    "ZoneRecord",
    "backup_database",
    "canonical_ipv4",
    "canonical_ipv6",
    "canonical_name",
    "normalize_username",
    "restore_database",
]

log = logging.getLogger(__name__)

SCHEMA_VERSION = 5

# A no-op check-in writes metadata at most once per this window.
CHECKIN_COALESCE_SECONDS = 30.0

MIN_TTL = 30
MAX_TTL = 86400

ROLE_ADMIN = "admin"
ROLE_ZONE_ADMIN = "zone_admin"
ROLES = frozenset({ROLE_ADMIN, ROLE_ZONE_ADMIN})

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")
_RECORD_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
_SETTING_KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
MAX_SETTING_VALUE_LENGTH = 2048

RECORD_TYPES = frozenset({"A", "AAAA", "TXT", "MX", "CNAME", "SRV", "CAA"})
MAX_RECORD_VALUES = 20
MAX_RECORD_VALUE_LENGTH = 2048
MAX_RECORD_TOTAL_LENGTH = 30000


class StoreError(Exception):
    """Base class for storage-layer failures."""


class ValidationError(ValueError):
    """Raised when user or protocol input is not acceptable."""


class NotFoundError(StoreError):
    """The requested object does not exist."""


class ConflictError(StoreError):
    """The change conflicts with existing state."""


class LimitError(StoreError):
    """A documented resource limit would be exceeded."""


class StateError(StoreError):
    """The store is not initialized or a required state is missing."""


class TokenAuthError(StoreError):
    """Unknown, revoked or incorrectly authenticated token (generic)."""


class HostScopeError(StoreError):
    """A valid token was used for a hostname outside its scope."""


class AuthorizationError(StoreError):
    """The authenticated user may not perform this operation."""


class _Unset:
    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "UNSET"


UNSET: Any = _Unset()


@dataclass(frozen=True, slots=True)
class ZoneRecord:
    id: int
    name: str
    ns: tuple[str, ...]
    soa_mname: str
    soa_rname: str
    serial: int
    refresh: int
    retry: int
    expire: int
    default_ttl: int
    negative_ttl: int


@dataclass(frozen=True, slots=True)
class HostRecord:
    id: int
    zone_id: int
    zone: str
    name: str
    ipv4: str | None
    ipv6: str | None
    ttl: int
    last_checkin: float | None
    last_change: float | None
    created_at: float


@dataclass(frozen=True, slots=True)
class RecordRecord:
    id: int
    zone_id: int
    zone: str
    name: str
    rtype: str
    ttl: int
    values: tuple[str, ...]
    created_at: float


@dataclass(frozen=True, slots=True)
class TokenRecord:
    id: str
    host_id: int | None
    record_id: int | None
    created_at: float
    revoked_at: float | None
    last_used_at: float | None


@dataclass(frozen=True, slots=True)
class UserRecord:
    id: int
    username: str
    role: str
    zone_ids: frozenset[int]
    created_at: float
    updated_at: float


@dataclass(frozen=True, slots=True)
class Principal:
    """Authenticated administrator or zone administrator."""

    id: int
    username: str
    role: str
    zone_ids: frozenset[int]

    @property
    def is_admin(self) -> bool:
        return self.role == ROLE_ADMIN

    def can_manage_zone(self, zone_id: int) -> bool:
        return self.is_admin or int(zone_id) in self.zone_ids


@dataclass(frozen=True, slots=True)
class Snapshot:
    """Immutable DNS view served without touching SQLite."""

    generation: int
    zones: Mapping[str, ZoneRecord]
    records: Mapping[str, HostRecord]
    static_records: Mapping[str, tuple[RecordRecord, ...]]
    existing: frozenset[str]

    def zone_for(self, name: str) -> ZoneRecord | None:
        """Longest-suffix zone match walked label by label."""
        current = name
        while True:
            zone = self.zones.get(current)
            if zone is not None:
                return zone
            head, sep, _ = current.partition(".")
            if not sep:
                return None
            current = current[len(head) + 1 :]

    def exists(self, name: str) -> bool:
        return name in self.existing


@dataclass(frozen=True, slots=True)
class RecordUpdateOutcome:
    status: str
    name: str
    rtype: str
    values: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class UpdateOutcome:
    status: str
    hostname: str
    ipv4: str | None
    ipv6: str | None

    @property
    def changed(self) -> bool:
        return self.status == "good"


# --- input canonicalization -------------------------------------------------


def canonical_name(value: str, *, where: str = "name") -> str:
    """Canonicalize a DNS hostname to lowercase ASCII without trailing dot."""
    if not isinstance(value, str):
        raise ValidationError(f"{where}: must be a string")
    text = value.strip().lower()
    if text.endswith("."):
        text = text[:-1]
    if not text:
        raise ValidationError(f"{where}: must not be empty")
    if not text.isascii():
        raise ValidationError(
            f"{where}: only ASCII A-labels are accepted; convert IDNA names first"
        )
    if len(text) > 253:
        raise ValidationError(f"{where}: name is longer than 253 characters")
    for label in text.split("."):
        if not _LABEL_RE.match(label):
            raise ValidationError(
                f"{where}: {label!r} is not a valid host label "
                "(letters, digits and inner hyphens only)"
            )
    return text


def normalize_username(value: str) -> str:
    """Canonicalize and validate an administrator username."""
    if not isinstance(value, str):
        raise ValidationError("username must be a string")
    text = value.strip().lower()
    if not _USERNAME_RE.match(text):
        raise ValidationError(
            "username must be 3-32 characters: lowercase letters, digits, dot, underscore or hyphen"
        )
    return text


def validate_role(value: str) -> str:
    if value not in ROLES:
        raise ValidationError("role must be 'admin' or 'zone_admin'")
    return value


def validate_record_type(value: str) -> str:
    rtype = str(value).strip().upper()
    if rtype not in RECORD_TYPES:
        raise ValidationError("record type must be one of: " + ", ".join(sorted(RECORD_TYPES)))
    return rtype


def canonical_record_name(value: str, zone: str) -> str:
    """Canonicalize a static record owner name (underscores allowed)."""
    if not isinstance(value, str):
        raise ValidationError("record name must be a string")
    text = value.strip().lower()
    if text in {"", "@"}:
        text = zone
    absolute = text.endswith(".")
    if absolute:
        text = text[:-1]
    if text != zone and not text.endswith("." + zone):
        if absolute:
            raise ValidationError("absolute record name must be inside the zone")
        text = f"{text}.{zone}"
    if not text.isascii() or len(text) > 253:
        raise ValidationError("record name must be ASCII and at most 253 characters")
    for label in text.split("."):
        if not _RECORD_LABEL_RE.match(label):
            raise ValidationError(
                f"{label!r} is not a valid record label "
                "(letters, digits, underscore and inner hyphens)"
            )
    return text


def normalize_record_values(rtype: str, values: object, zone: str) -> tuple[str, ...]:
    """Parse and canonicalize RDATA values with dnspython."""
    if isinstance(values, str):
        values = [values]
    if not isinstance(values, (list, tuple)):
        raise ValidationError("record values must be a list")
    cleaned: list[str] = []
    for raw in values:
        if not isinstance(raw, str):
            raise ValidationError("record values must be strings")
        text = raw.strip()
        if not text:
            continue
        if len(text) > MAX_RECORD_VALUE_LENGTH:
            raise ValidationError(
                f"a record value may be at most {MAX_RECORD_VALUE_LENGTH} characters"
            )
        cleaned.append(text)
    if not cleaned:
        raise ValidationError("at least one record value is required")
    if len(cleaned) > MAX_RECORD_VALUES:
        raise ValidationError(f"at most {MAX_RECORD_VALUES} values per record")
    if sum(len(item) for item in cleaned) > MAX_RECORD_TOTAL_LENGTH:
        raise ValidationError("record values are too large")
    origin = dns.name.from_text(zone)
    result: list[str] = []
    for text in cleaned:
        if rtype == "A":
            value = canonical_ipv4(text)
        elif rtype == "AAAA":
            value = canonical_ipv6(text)
        else:
            try:
                if rtype == "TXT":
                    if text.startswith('"'):
                        rdata = dns.rdata.from_text(dns.rdataclass.IN, "TXT", text, origin=origin)
                    else:
                        escaped = text.replace("\\", "\\\\").replace('"', '\\"')
                        rdata = dns.rdata.from_text(
                            dns.rdataclass.IN, "TXT", f'"{escaped}"', origin=origin
                        )
                else:
                    rdata = dns.rdata.from_text(
                        dns.rdataclass.IN,
                        rtype,
                        text,
                        origin=origin,
                        relativize=False,
                    )
            except (dns.exception.DNSException, ValueError) as exc:
                raise ValidationError(f"invalid {rtype} value: {text}") from exc
            value = rdata.to_text()
        if value not in result:
            result.append(value)
    if rtype == "CNAME" and len(result) != 1:
        raise ValidationError("CNAME needs exactly one target")
    return tuple(result)


def require_zone_name(value: str) -> str:
    name = canonical_name(value, where="zone name")
    if len(name.split(".")) < 2:
        raise ValidationError("zone name needs at least two labels, e.g. dyn.example.com")
    return name


def require_host_name(value: str, zone: str) -> str:
    name = canonical_name(value, where="hostname")
    if name == zone or not name.endswith("." + zone):
        raise ValidationError(f"hostname must be below the zone apex {zone}")
    if len(name.split(".")) <= len(zone.split(".")):
        raise ValidationError(f"hostname must be a name below {zone}")
    return name


def canonical_ipv4(value: str) -> str:
    try:
        address = ipaddress.IPv4Address(value.strip())
    except (ValueError, AttributeError) as exc:
        raise ValidationError("invalid IPv4 address") from exc
    return str(address)


def canonical_ipv6(value: str) -> str:
    text = value.strip()
    if "%" in text:
        raise ValidationError("zone-scoped IPv6 addresses are not accepted")
    try:
        address = ipaddress.IPv6Address(text)
    except (ValueError, AttributeError) as exc:
        raise ValidationError("invalid IPv6 address") from exc
    if address.ipv4_mapped is not None:
        raise ValidationError("IPv4-mapped IPv6 addresses are not accepted")
    return address.compressed


def validate_ttl(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError("TTL must be an integer")
    if not MIN_TTL <= value <= MAX_TTL:
        raise ValidationError(f"TTL must be between {MIN_TTL} and {MAX_TTL} seconds")
    return value


def validate_zone_timers(*, refresh: int, retry: int, expire: int, negative_ttl: int) -> None:
    if not 60 <= refresh <= 2_419_200:
        raise ValidationError("SOA refresh must be between 60 and 2419200 seconds")
    if not 60 <= retry <= 2_419_200:
        raise ValidationError("SOA retry must be between 60 and 2419200 seconds")
    if not 300 <= expire <= 6_048_000:
        raise ValidationError("SOA expire must be between 300 and 6048000 seconds")
    if not MIN_TTL <= negative_ttl <= 3600:
        raise ValidationError("negative TTL must be between 30 and 3600 seconds")


def next_serial(serial: int) -> int:
    """RFC 1982 serial arithmetic on a 32-bit space."""
    return (serial + 1) & 0xFFFFFFFF


# --- schema -----------------------------------------------------------------

_SCHEMA_V1 = (
    """
    CREATE TABLE zones (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE,
        ns TEXT NOT NULL,
        soa_mname TEXT NOT NULL,
        soa_rname TEXT NOT NULL,
        serial INTEGER NOT NULL,
        refresh INTEGER NOT NULL,
        retry INTEGER NOT NULL,
        expire INTEGER NOT NULL,
        default_ttl INTEGER NOT NULL,
        negative_ttl INTEGER NOT NULL,
        created_at REAL NOT NULL,
        updated_at REAL NOT NULL
    )
    """,
    """
    CREATE TABLE hosts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        zone_id INTEGER NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
        name TEXT NOT NULL UNIQUE,
        ipv4 TEXT,
        ipv6 TEXT,
        ttl INTEGER NOT NULL,
        last_checkin REAL,
        last_change REAL,
        created_at REAL NOT NULL,
        updated_at REAL NOT NULL
    )
    """,
    "CREATE INDEX hosts_zone_id ON hosts(zone_id)",
    """
    CREATE TABLE tokens (
        id TEXT PRIMARY KEY,
        host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
        digest TEXT NOT NULL,
        created_at REAL NOT NULL,
        revoked_at REAL,
        last_used_at REAL
    )
    """,
    "CREATE INDEX tokens_host_id ON tokens(host_id)",
    """
    CREATE TABLE admin (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        password_hash TEXT NOT NULL,
        session_generation INTEGER NOT NULL DEFAULT 1,
        created_at REAL NOT NULL,
        updated_at REAL NOT NULL
    )
    """,
    """
    CREATE TABLE audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts REAL NOT NULL,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        detail TEXT NOT NULL
    )
    """,
)

_SCHEMA_V2 = (
    """
    CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE COLLATE NOCASE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('admin', 'zone_admin')),
        session_generation INTEGER NOT NULL DEFAULT 1,
        created_at REAL NOT NULL,
        updated_at REAL NOT NULL
    )
    """,
    """
    CREATE TABLE user_zones (
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        zone_id INTEGER NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
        PRIMARY KEY (user_id, zone_id)
    )
    """,
    "CREATE INDEX user_zones_zone_id ON user_zones(zone_id)",
    """
    INSERT INTO users (username, password_hash, role, session_generation, created_at, updated_at)
    SELECT 'admin', password_hash, 'admin', session_generation, created_at, updated_at
    FROM admin WHERE id = 1
    """,
    "DROP TABLE admin",
)

_SCHEMA_V3 = (
    """
    CREATE TABLE records (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        zone_id INTEGER NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        rtype TEXT NOT NULL,
        ttl INTEGER NOT NULL,
        values_json TEXT NOT NULL,
        created_at REAL NOT NULL,
        updated_at REAL NOT NULL,
        UNIQUE (zone_id, name, rtype)
    )
    """,
    "CREATE INDEX records_zone_id ON records(zone_id)",
    "CREATE INDEX records_name ON records(name)",
)

_SCHEMA_V4 = (
    """
    CREATE TABLE tokens_v4 (
        id TEXT PRIMARY KEY,
        host_id INTEGER REFERENCES hosts(id) ON DELETE CASCADE,
        record_id INTEGER REFERENCES records(id) ON DELETE CASCADE,
        digest TEXT NOT NULL,
        created_at REAL NOT NULL,
        revoked_at REAL,
        last_used_at REAL,
        CHECK ((host_id IS NOT NULL) + (record_id IS NOT NULL) = 1)
    )
    """,
    """
    INSERT INTO tokens_v4 (id, host_id, record_id, digest, created_at, revoked_at, last_used_at)
    SELECT id, host_id, NULL, digest, created_at, revoked_at, last_used_at FROM tokens
    """,
    "DROP TABLE tokens",
    "ALTER TABLE tokens_v4 RENAME TO tokens",
    "CREATE INDEX tokens_host_id ON tokens(host_id)",
    "CREATE INDEX tokens_record_id ON tokens(record_id)",
)

_SCHEMA_V5 = (
    """
    CREATE TABLE settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL,
        updated_at REAL NOT NULL
    )
    """,
)

_MIGRATIONS: dict[int, tuple[str, ...]] = {
    1: _SCHEMA_V1,
    2: _SCHEMA_V2,
    3: _SCHEMA_V3,
    4: _SCHEMA_V4,
    5: _SCHEMA_V5,
}

# --- store ------------------------------------------------------------------


class Store:
    """Owns the database, the write serialization and the DNS snapshot."""

    def __init__(
        self,
        database_path: Path | str,
        *,
        audit_max_rows: int = 5000,
        max_zones: int = 50,
        max_hosts: int = 5000,
        max_tokens_per_host: int = 10,
    ) -> None:
        self.path = Path(database_path)
        self.audit_max_rows = audit_max_rows
        self.max_zones = max_zones
        self.max_hosts = max_hosts
        self.max_tokens_per_host = max_tokens_per_host
        self._write_lock = threading.RLock()
        self._snapshot = Snapshot(
            generation=0,
            zones=MappingProxyType({}),
            records=MappingProxyType({}),
            static_records=MappingProxyType({}),
            existing=frozenset(),
        )
        self._generation = 0

    def _connect(self, *, create: bool = False) -> sqlite3.Connection:
        if not create and not self.path.exists():
            raise StateError(f"database is not initialized: {self.path}")
        conn = sqlite3.connect(self.path, timeout=5.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 5000")
        conn.execute("PRAGMA synchronous = FULL")
        return conn

    def is_initialized(self) -> bool:
        if not self.path.exists():
            return False
        try:
            return self.schema_version() == SCHEMA_VERSION
        except (sqlite3.DatabaseError, StateError):
            return False

    def schema_version(self) -> int:
        conn = self._connect()
        try:
            return int(conn.execute("PRAGMA user_version").fetchone()[0])
        finally:
            conn.close()

    def initialize(self) -> bool:
        """Create the schema if needed.  Safe to repeat.  Returns True if new."""
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.path.exists() and self.path.stat().st_size > 0:
            version = self.schema_version()
            if version == 0:
                raise StateError(f"{self.path} exists but is not a dnswisp database")
            self._migrate()
            return False
        conn = self._connect(create=True)
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("BEGIN IMMEDIATE")
            try:
                for statement in _SCHEMA_V1:
                    conn.execute(statement)
                conn.execute("PRAGMA user_version = 1")
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
        finally:
            conn.close()
        with contextlib.suppress(OSError):  # pragma: no cover - non-POSIX filesystems
            os.chmod(self.path, 0o600)
        self._migrate()
        return True

    def _migrate(self) -> None:
        conn = self._connect()
        try:
            current = int(conn.execute("PRAGMA user_version").fetchone()[0])
            if current > SCHEMA_VERSION:
                raise StateError(
                    f"database schema version {current} is newer than supported {SCHEMA_VERSION}"
                )
            while current < SCHEMA_VERSION:
                target = current + 1
                statements = _MIGRATIONS.get(target)
                if statements is None:
                    raise StateError(f"no migration path to schema version {target}")
                conn.execute("BEGIN IMMEDIATE")
                try:
                    for statement in statements:
                        conn.execute(statement)
                    conn.execute(f"PRAGMA user_version = {target}")
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
                current = target
        finally:
            conn.close()

    # -- snapshot ----------------------------------------------------------

    @property
    def snapshot(self) -> Snapshot:
        return self._snapshot

    @property
    def generation(self) -> int:
        return self._generation

    def refresh(self) -> Snapshot:
        """Rebuild the snapshot from committed state (startup and restore)."""
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN")
                snapshot = self._build_snapshot(conn, self._generation + 1)
                conn.execute("COMMIT")
            finally:
                conn.close()
            self._publish(snapshot)
            return snapshot

    def _build_snapshot(self, conn: sqlite3.Connection, generation: int) -> Snapshot:
        zones: dict[str, ZoneRecord] = {}
        existing: set[str] = set()
        for row in conn.execute("SELECT * FROM zones ORDER BY name"):
            zone = _zone_from_row(row)
            zones[zone.name] = zone
            existing.add(zone.name)
        records: dict[str, HostRecord] = {}
        query = (
            "SELECT h.*, z.name AS zone_name FROM hosts h "
            "JOIN zones z ON z.id = h.zone_id ORDER BY h.name"
        )
        for row in conn.execute(query):
            host = _host_from_row(row)
            records[host.name] = host
            existing.add(host.name)
            labels = host.name.split(".")
            zone_labels = host.zone.split(".")
            for index in range(1, len(labels) - len(zone_labels) + 1):
                existing.add(".".join(labels[index:]))
        static: dict[str, list[RecordRecord]] = {}
        static_query = (
            "SELECT r.*, z.name AS zone_name FROM records r "
            "JOIN zones z ON z.id = r.zone_id ORDER BY r.name, r.rtype"
        )
        for row in conn.execute(static_query):
            record = _record_from_row(row)
            static.setdefault(record.name, []).append(record)
            existing.add(record.name)
            labels = record.name.split(".")
            zone_labels = record.zone.split(".")
            for index in range(1, len(labels) - len(zone_labels) + 1):
                existing.add(".".join(labels[index:]))
        return Snapshot(
            generation=generation,
            zones=MappingProxyType(dict(zones)),
            records=MappingProxyType(dict(records)),
            static_records=MappingProxyType({name: tuple(items) for name, items in static.items()}),
            existing=frozenset(existing),
        )

    def _publish(self, snapshot: Snapshot) -> None:
        """Publish a committed snapshot; never acknowledge divergent state."""
        try:
            self._snapshot = snapshot
            self._generation = snapshot.generation
            if self._snapshot is not snapshot:  # pragma: no cover - defensive
                raise RuntimeError("snapshot publication failed")
        except BaseException:  # pragma: no cover - defensive
            log.critical("state publication failed after commit; terminating", exc_info=True)
            os._exit(70)

    # -- audit -------------------------------------------------------------

    def _audit(self, conn: sqlite3.Connection, actor: str, action: str, detail: str) -> None:
        conn.execute(
            "INSERT INTO audit (ts, actor, action, detail) VALUES (?, ?, ?, ?)",
            (time.time(), actor, action, detail[:500]),
        )
        count = int(conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0])
        if count > self.audit_max_rows:
            excess = count - self.audit_max_rows + max(1, self.audit_max_rows // 10)
            conn.execute(
                "DELETE FROM audit WHERE id IN (SELECT id FROM audit ORDER BY id LIMIT ?)",
                (excess,),
            )

    def add_audit(self, actor: str, action: str, detail: str) -> None:
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                self._audit(conn, actor, action, detail)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def list_audit(self, *, limit: int = 100, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT id, ts, actor, action, detail FROM audit ORDER BY id DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
            total = int(conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0])
        finally:
            conn.close()
        return [dict(row) for row in rows], total

    # -- runtime settings --------------------------------------------------

    def get_settings(self) -> dict[str, str]:
        """Return all stored runtime settings as a plain mapping."""
        conn = self._connect()
        try:
            rows = conn.execute("SELECT key, value FROM settings ORDER BY key").fetchall()
        finally:
            conn.close()
        return {str(row["key"]): str(row["value"]) for row in rows}

    def set_settings(self, values: Mapping[str, str | None], *, actor: str) -> None:
        """Store or delete runtime settings in one transaction.

        ``None`` deletes a key so the compiled configuration default applies
        again.  Only short, lower-case identifiers are accepted; the caller
        remains responsible for semantic validation of the values.
        """
        cleaned: dict[str, str | None] = {}
        for key, value in values.items():
            if not isinstance(key, str) or not _SETTING_KEY_RE.fullmatch(key):
                raise ValidationError("invalid setting name")
            if value is None:
                cleaned[key] = None
                continue
            if not isinstance(value, str):
                raise ValidationError("setting values must be strings")
            if len(value) > MAX_SETTING_VALUE_LENGTH:
                raise ValidationError("setting value is too long")
            if "\x00" in value:
                raise ValidationError("setting value contains a NUL byte")
            cleaned[key] = value
        if not cleaned:
            return
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                now = time.time()
                for key, value in cleaned.items():
                    if value is None:
                        conn.execute("DELETE FROM settings WHERE key = ?", (key,))
                    else:
                        conn.execute(
                            "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) "
                            "ON CONFLICT(key) DO UPDATE SET value = excluded.value, "
                            "updated_at = excluded.updated_at",
                            (key, value, now),
                        )
                self._audit(
                    conn,
                    actor,
                    "settings.update",
                    ", ".join(f"{key}={value!r}" for key, value in sorted(cleaned.items())),
                )
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    # -- users and sessions -------------------------------------------------

    @staticmethod
    def _user_row(conn: sqlite3.Connection, user_id: int) -> sqlite3.Row:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if row is None:
            raise NotFoundError("user not found")
        return row

    @staticmethod
    def _zone_ids_for(conn: sqlite3.Connection, user_id: int) -> frozenset[int]:
        return frozenset(
            int(row[0])
            for row in conn.execute("SELECT zone_id FROM user_zones WHERE user_id = ?", (user_id,))
        )

    def _user_record(self, conn: sqlite3.Connection, row: sqlite3.Row) -> UserRecord:
        return UserRecord(
            id=int(row["id"]),
            username=str(row["username"]),
            role=str(row["role"]),
            zone_ids=self._zone_ids_for(conn, int(row["id"])),
            created_at=float(row["created_at"]),
            updated_at=float(row["updated_at"]),
        )

    @staticmethod
    def _validated_zone_ids(conn: sqlite3.Connection, zone_ids: object) -> frozenset[int]:
        try:
            wanted = {int(zone_id) for zone_id in zone_ids}  # type: ignore[union-attr]
        except (TypeError, ValueError) as exc:
            raise ValidationError("invalid zone assignment") from exc
        if not wanted:
            return frozenset()
        placeholders = ",".join("?" for _ in wanted)
        rows = conn.execute(
            f"SELECT id FROM zones WHERE id IN ({placeholders})",  # noqa: S608
            tuple(wanted),
        ).fetchall()
        if len(rows) != len(wanted):
            raise ValidationError("unknown zone assignment")
        return frozenset(wanted)

    @staticmethod
    def _admin_count(conn: sqlite3.Connection) -> int:
        return int(conn.execute("SELECT COUNT(*) FROM users WHERE role = 'admin'").fetchone()[0])

    def list_users(self) -> list[UserRecord]:
        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM users ORDER BY username").fetchall()
            return [self._user_record(conn, row) for row in rows]
        finally:
            conn.close()

    def get_user(self, user_id: int) -> UserRecord:
        conn = self._connect()
        try:
            return self._user_record(conn, self._user_row(conn, user_id))
        finally:
            conn.close()

    def get_user_by_username(self, username: str) -> UserRecord | None:
        try:
            normalized = normalize_username(username)
        except ValidationError:
            return None
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM users WHERE username = ?", (normalized,)).fetchone()
            return self._user_record(conn, row) if row is not None else None
        finally:
            conn.close()

    def create_user(
        self,
        *,
        username: str,
        password_hash: str,
        role: str,
        zone_ids: object = (),
        actor: str = "admin",
    ) -> int:
        normalized = normalize_username(username)
        role = validate_role(role)
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                assignments = self._validated_zone_ids(conn, zone_ids)
                if role == ROLE_ADMIN:
                    assignments = frozenset()
                elif not assignments:
                    raise ValidationError("zone administrators need at least one zone")
                now = time.time()
                try:
                    conn.execute(
                        "INSERT INTO users (username, password_hash, role, "
                        "session_generation, created_at, updated_at) "
                        "VALUES (?, ?, ?, 1, ?, ?)",
                        (normalized, password_hash, role, now, now),
                    )
                except sqlite3.IntegrityError as exc:
                    raise ConflictError(f"user {normalized} already exists") from exc
                user_id = int(conn.execute("SELECT last_insert_rowid()").fetchone()[0])
                for zone_id in sorted(assignments):
                    conn.execute(
                        "INSERT INTO user_zones (user_id, zone_id) VALUES (?, ?)",
                        (user_id, zone_id),
                    )
                self._audit(conn, actor, "user.create", f"{normalized} ({role})")
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
        return user_id

    def update_user(
        self,
        user_id: int,
        *,
        role: str,
        zone_ids: object = (),
        actor: str = "admin",
    ) -> None:
        role = validate_role(role)
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = self._user_row(conn, user_id)
                assignments = self._validated_zone_ids(conn, zone_ids)
                if role == ROLE_ADMIN:
                    assignments = frozenset()
                elif not assignments:
                    raise ValidationError("zone administrators need at least one zone")
                if (
                    row["role"] == ROLE_ADMIN
                    and role != ROLE_ADMIN
                    and self._admin_count(conn) <= 1
                ):
                    raise ConflictError("at least one administrator must remain")
                conn.execute(
                    "UPDATE users SET role = ?, updated_at = ? WHERE id = ?",
                    (role, time.time(), user_id),
                )
                conn.execute("DELETE FROM user_zones WHERE user_id = ?", (user_id,))
                for zone_id in sorted(assignments):
                    conn.execute(
                        "INSERT INTO user_zones (user_id, zone_id) VALUES (?, ?)",
                        (user_id, zone_id),
                    )
                self._audit(conn, actor, "user.update", f"{row['username']} ({role})")
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def delete_user(self, user_id: int, *, actor: str = "admin") -> None:
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = self._user_row(conn, user_id)
                if row["role"] == ROLE_ADMIN and self._admin_count(conn) <= 1:
                    raise ConflictError("at least one administrator must remain")
                conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
                self._audit(conn, actor, "user.delete", str(row["username"]))
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def reset_user_password(
        self, user_id: int, password_hash: str, *, actor: str = "admin"
    ) -> None:
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = self._user_row(conn, user_id)
                conn.execute(
                    "UPDATE users SET password_hash = ?, session_generation = "
                    "session_generation + 1, updated_at = ? WHERE id = ?",
                    (password_hash, time.time(), user_id),
                )
                self._audit(conn, actor, "user.password_reset", str(row["username"]))
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def rehash_user_password(self, user_id: int, password_hash: str) -> None:
        """Upgrade a stored hash in place without invalidating sessions."""
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                self._user_row(conn, user_id)
                conn.execute(
                    "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
                    (password_hash, time.time(), user_id),
                )
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def user_auth(self, username: str) -> tuple[int, str, int] | None:
        """Return (id, password hash, session generation) for a login attempt."""
        try:
            normalized = normalize_username(username)
        except ValidationError:
            return None
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT id, password_hash, session_generation FROM users WHERE username = ?",
                (normalized,),
            ).fetchone()
        finally:
            conn.close()
        if row is None:
            return None
        return int(row["id"]), str(row["password_hash"]), int(row["session_generation"])

    def user_session(self, user_id: object) -> tuple[Principal, int] | None:
        if not isinstance(user_id, int):
            return None
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT id, username, role, session_generation FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
            if row is None:
                return None
            principal = Principal(
                id=int(row["id"]),
                username=str(row["username"]),
                role=str(row["role"]),
                zone_ids=self._zone_ids_for(conn, int(row["id"])),
            )
            return principal, int(row["session_generation"])
        finally:
            conn.close()

    def principal(self, user_id: int) -> Principal | None:
        session = self.user_session(user_id)
        return session[0] if session is not None else None

    def bump_all_user_generations(self, *, actor: str = "cli") -> None:
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "UPDATE users SET session_generation = session_generation + 1, updated_at = ?",
                    (time.time(),),
                )
                self._audit(conn, actor, "user.sessions_invalidated", "all sessions")
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    # -- bootstrap compatibility helpers -----------------------------------

    def admin_exists(self) -> bool:
        conn = self._connect()
        try:
            return (
                conn.execute("SELECT 1 FROM users WHERE role = 'admin' LIMIT 1").fetchone()
                is not None
            )
        finally:
            conn.close()

    def admin_state(self) -> tuple[str, int] | None:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT password_hash, session_generation FROM users "
                "WHERE role = 'admin' ORDER BY id LIMIT 1"
            ).fetchone()
        finally:
            conn.close()
        if row is None:
            return None
        return str(row["password_hash"]), int(row["session_generation"])

    def create_admin(
        self, password_hash: str, *, username: str = "admin", actor: str = "cli"
    ) -> None:
        if self.admin_exists():
            raise ConflictError("an administrator already exists")
        self.create_user(
            username=username,
            password_hash=password_hash,
            role=ROLE_ADMIN,
            actor=actor,
        )

    def reset_admin_password(
        self, password_hash: str, *, username: str = "admin", actor: str = "cli"
    ) -> None:
        record = self.get_user_by_username(username)
        if record is None:
            raise NotFoundError("administrator not found")
        self.reset_user_password(record.id, password_hash, actor=actor)

    def rehash_admin_password(self, password_hash: str, *, username: str = "admin") -> None:
        record = self.get_user_by_username(username)
        if record is None:
            raise NotFoundError("administrator not found")
        self.rehash_user_password(record.id, password_hash)

    def bump_admin_generation(self, *, actor: str = "cli") -> int:
        """Invalidate every session (restore, password reset workflows)."""
        self.bump_all_user_generations(actor=actor)
        state = self.admin_state()
        if state is None:
            raise NotFoundError("no administrator exists")
        return state[1]

    # -- zones -------------------------------------------------------------

    @staticmethod
    def _zone_row(conn: sqlite3.Connection, zone_id: int) -> sqlite3.Row:
        row = conn.execute("SELECT * FROM zones WHERE id = ?", (zone_id,)).fetchone()
        if row is None:
            raise NotFoundError("zone not found")
        return row

    def list_zones(self) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT z.*, (SELECT COUNT(*) FROM hosts h WHERE h.zone_id = z.id) "
                "AS host_count, (SELECT COUNT(*) FROM records r WHERE r.zone_id = z.id) "
                "AS record_count FROM zones z ORDER BY z.name"
            ).fetchall()
        finally:
            conn.close()
        result = []
        for row in rows:
            item = dict(row)
            item["ns"] = json.loads(item["ns"])
            result.append(item)
        return result

    def get_zone(self, zone_id: int) -> ZoneRecord:
        conn = self._connect()
        try:
            return _zone_from_row(self._zone_row(conn, zone_id))
        finally:
            conn.close()

    def create_zone(
        self,
        *,
        name: str,
        ns: list[str],
        soa_mname: str | None = None,
        soa_rname: str | None = None,
        default_ttl: int = 60,
        negative_ttl: int = 60,
        refresh: int = 3600,
        retry: int = 600,
        expire: int = 604800,
        actor: str = "admin",
    ) -> int:
        zone_name = require_zone_name(name)
        nameservers = tuple(canonical_name(item, where="nameserver") for item in ns)
        if not nameservers:
            raise ValidationError("at least one nameserver is required")
        if len(nameservers) > 8:
            raise ValidationError("at most 8 nameservers are supported")
        if len(set(nameservers)) != len(nameservers):
            raise ValidationError("nameservers must be unique")
        mname = (
            canonical_name(soa_mname, where="SOA primary nameserver")
            if soa_mname
            else nameservers[0]
        )
        rname = (
            canonical_name(soa_rname, where="SOA contact")
            if soa_rname
            else f"hostmaster.{zone_name}"
        )
        ttl = validate_ttl(default_ttl)
        validate_zone_timers(refresh=refresh, retry=retry, expire=expire, negative_ttl=negative_ttl)
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                count = int(conn.execute("SELECT COUNT(*) FROM zones").fetchone()[0])
                if count >= self.max_zones:
                    raise LimitError(f"zone limit of {self.max_zones} reached")
                for row in conn.execute("SELECT name FROM zones"):
                    existing = str(row["name"])
                    if (
                        zone_name == existing
                        or zone_name.endswith("." + existing)
                        or existing.endswith("." + zone_name)
                    ):
                        raise ConflictError(
                            f"zone {zone_name} overlaps the managed zone {existing}"
                        )
                now = time.time()
                conn.execute(
                    "INSERT INTO zones (name, ns, soa_mname, soa_rname, serial, refresh, "
                    "retry, expire, default_ttl, negative_ttl, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        zone_name,
                        json.dumps(list(nameservers)),
                        mname,
                        rname,
                        refresh,
                        retry,
                        expire,
                        ttl,
                        negative_ttl,
                        now,
                        now,
                    ),
                )
                zone_id = int(conn.execute("SELECT last_insert_rowid()").fetchone()[0])
                self._audit(conn, actor, "zone.create", zone_name)
                snapshot = self._build_snapshot(conn, self._generation + 1)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
            self._publish(snapshot)
        return zone_id

    def update_zone(
        self,
        zone_id: int,
        *,
        ns: list[str],
        soa_mname: str,
        soa_rname: str,
        default_ttl: int,
        negative_ttl: int,
        refresh: int,
        retry: int,
        expire: int,
        actor: str = "admin",
    ) -> bool:
        nameservers = tuple(canonical_name(item, where="nameserver") for item in ns)
        if not nameservers or len(nameservers) > 8:
            raise ValidationError("between 1 and 8 nameservers are required")
        if len(set(nameservers)) != len(nameservers):
            raise ValidationError("nameservers must be unique")
        mname = canonical_name(soa_mname, where="SOA primary nameserver")
        rname = canonical_name(soa_rname, where="SOA contact")
        ttl = validate_ttl(default_ttl)
        validate_zone_timers(refresh=refresh, retry=retry, expire=expire, negative_ttl=negative_ttl)
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                current = _zone_from_row(self._zone_row(conn, zone_id))
                unchanged = (
                    nameservers == current.ns
                    and mname == current.soa_mname
                    and rname == current.soa_rname
                    and ttl == current.default_ttl
                    and negative_ttl == current.negative_ttl
                    and refresh == current.refresh
                    and retry == current.retry
                    and expire == current.expire
                )
                if unchanged:
                    conn.execute("COMMIT")
                    return False
                conn.execute(
                    "UPDATE zones SET ns = ?, soa_mname = ?, soa_rname = ?, serial = ?, "
                    "refresh = ?, retry = ?, expire = ?, default_ttl = ?, "
                    "negative_ttl = ?, updated_at = ? WHERE id = ?",
                    (
                        json.dumps(list(nameservers)),
                        mname,
                        rname,
                        next_serial(current.serial),
                        refresh,
                        retry,
                        expire,
                        ttl,
                        negative_ttl,
                        time.time(),
                        zone_id,
                    ),
                )
                self._audit(conn, actor, "zone.update", current.name)
                snapshot = self._build_snapshot(conn, self._generation + 1)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
            self._publish(snapshot)
        return True

    def delete_zone(self, zone_id: int, *, cascade: bool = False, actor: str = "admin") -> int:
        """Delete a zone; returns the number of removed hosts."""
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = self._zone_row(conn, zone_id)
                zone_name = str(row["name"])
                hosts = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM hosts WHERE zone_id = ?", (zone_id,)
                    ).fetchone()[0]
                )
                if hosts and not cascade:
                    raise ConflictError(
                        f"zone {zone_name} still contains {hosts} host(s); confirm deletion"
                    )
                conn.execute("DELETE FROM zones WHERE id = ?", (zone_id,))
                detail = f"{zone_name} ({hosts} host(s) removed)" if hosts else zone_name
                self._audit(conn, actor, "zone.delete", detail)
                snapshot = self._build_snapshot(conn, self._generation + 1)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
            self._publish(snapshot)
        return hosts

    # -- hosts -------------------------------------------------------------

    @staticmethod
    def _host_row(conn: sqlite3.Connection, host_id: int) -> sqlite3.Row:
        row = conn.execute(
            "SELECT h.*, z.name AS zone_name FROM hosts h "
            "JOIN zones z ON z.id = h.zone_id WHERE h.id = ?",
            (host_id,),
        ).fetchone()
        if row is None:
            raise NotFoundError("host not found")
        return row

    def list_hosts(self) -> list[HostRecord]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT h.*, z.name AS zone_name FROM hosts h "
                "JOIN zones z ON z.id = h.zone_id ORDER BY h.name"
            ).fetchall()
        finally:
            conn.close()
        return [_host_from_row(row) for row in rows]

    def get_host(self, host_id: int) -> HostRecord:
        conn = self._connect()
        try:
            return _host_from_row(self._host_row(conn, host_id))
        finally:
            conn.close()

    def _bump_serial(self, conn: sqlite3.Connection, zone_id: int) -> None:
        conn.execute(
            "UPDATE zones SET serial = (serial + 1) % 4294967296, updated_at = ? WHERE id = ?",
            (time.time(), zone_id),
        )

    def _check_host_limit(self, conn: sqlite3.Connection) -> None:
        count = int(conn.execute("SELECT COUNT(*) FROM hosts").fetchone()[0])
        if count >= self.max_hosts:
            raise LimitError(f"host limit of {self.max_hosts} reached")

    @staticmethod
    def _static_host_conflict(conn: sqlite3.Connection, name: str) -> bool:
        row = conn.execute(
            "SELECT 1 FROM records WHERE name = ? AND rtype IN ('A', 'AAAA', 'CNAME') LIMIT 1",
            (name,),
        ).fetchone()
        return row is not None

    def create_host(
        self,
        *,
        name: str,
        zone_id: int,
        ttl: int | None = None,
        ipv4: str | None = None,
        ipv6: str | None = None,
        actor: str = "admin",
    ) -> int:
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                zone = self._zone_row(conn, zone_id)
                host_name = require_host_name(name, str(zone["name"]))
                if self._static_host_conflict(conn, host_name):
                    raise ValidationError("static A/AAAA or CNAME records exist at this name")
                ttl_value = validate_ttl(ttl if ttl is not None else int(zone["default_ttl"]))
                v4 = canonical_ipv4(ipv4) if ipv4 else None
                v6 = canonical_ipv6(ipv6) if ipv6 else None
                self._check_host_limit(conn)
                now = time.time()
                try:
                    conn.execute(
                        "INSERT INTO hosts (zone_id, name, ipv4, ipv6, ttl, "
                        "last_checkin, last_change, created_at, updated_at) "
                        "VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?)",
                        (
                            zone_id,
                            host_name,
                            v4,
                            v6,
                            ttl_value,
                            now if (v4 or v6) else None,
                            now,
                            now,
                        ),
                    )
                except sqlite3.IntegrityError as exc:
                    raise ConflictError(f"host {host_name} already exists") from exc
                host_id = int(conn.execute("SELECT last_insert_rowid()").fetchone()[0])
                self._bump_serial(conn, zone_id)
                self._audit(conn, actor, "host.create", host_name)
                snapshot = self._build_snapshot(conn, self._generation + 1)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
            self._publish(snapshot)
        return host_id

    def update_host(
        self,
        host_id: int,
        *,
        name: str,
        zone_id: int,
        ttl: int,
        ipv4: str | None,
        ipv6: str | None,
        actor: str = "admin",
    ) -> bool:
        """Replace all editable host fields; returns True if DNS state changed."""
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                current = _host_from_row(self._host_row(conn, host_id))
                zone = self._zone_row(conn, zone_id)
                host_name = require_host_name(name, str(zone["name"]))
                if self._static_host_conflict(conn, host_name):
                    raise ValidationError("static A/AAAA or CNAME records exist at this name")
                ttl_value = validate_ttl(ttl)
                v4 = canonical_ipv4(ipv4) if ipv4 else None
                v6 = canonical_ipv6(ipv6) if ipv6 else None
                changed = (
                    host_name != current.name
                    or v4 != current.ipv4
                    or v6 != current.ipv6
                    or ttl_value != current.ttl
                    or int(zone["id"]) != current.zone_id
                )
                if not changed:
                    conn.execute("COMMIT")
                    return False
                now = time.time()
                try:
                    conn.execute(
                        "UPDATE hosts SET zone_id = ?, name = ?, ipv4 = ?, ipv6 = ?, "
                        "ttl = ?, last_change = ?, updated_at = ? WHERE id = ?",
                        (zone["id"], host_name, v4, v6, ttl_value, now, now, host_id),
                    )
                except sqlite3.IntegrityError as exc:
                    raise ConflictError(f"host {host_name} already exists") from exc
                if current.zone_id != int(zone["id"]):
                    self._bump_serial(conn, current.zone_id)
                self._bump_serial(conn, int(zone["id"]))
                self._audit(conn, actor, "host.update", f"{current.name} -> {host_name}")
                snapshot = self._build_snapshot(conn, self._generation + 1)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
            self._publish(snapshot)
        return True

    def delete_host(self, host_id: int, *, actor: str = "admin") -> None:
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                current = _host_from_row(self._host_row(conn, host_id))
                conn.execute("DELETE FROM hosts WHERE id = ?", (host_id,))
                self._bump_serial(conn, current.zone_id)
                self._audit(conn, actor, "host.delete", current.name)
                snapshot = self._build_snapshot(conn, self._generation + 1)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
            self._publish(snapshot)

    # -- static records ----------------------------------------------------

    @staticmethod
    def _record_row(conn: sqlite3.Connection, record_id: int) -> sqlite3.Row:
        row = conn.execute(
            "SELECT r.*, z.name AS zone_name FROM records r "
            "JOIN zones z ON z.id = r.zone_id WHERE r.id = ?",
            (record_id,),
        ).fetchone()
        if row is None:
            raise NotFoundError("record not found")
        return row

    def list_records(self, zone_id: int) -> list[RecordRecord]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT r.*, z.name AS zone_name FROM records r "
                "JOIN zones z ON z.id = r.zone_id WHERE r.zone_id = ? "
                "ORDER BY r.name, r.rtype",
                (zone_id,),
            ).fetchall()
        finally:
            conn.close()
        return [_record_from_row(row) for row in rows]

    def get_record(self, record_id: int) -> RecordRecord:
        conn = self._connect()
        try:
            return _record_from_row(self._record_row(conn, record_id))
        finally:
            conn.close()

    def _record_conflicts(
        self,
        conn: sqlite3.Connection,
        zone_name: str,
        name: str,
        rtype: str,
        *,
        exclude_id: int | None = None,
    ) -> None:
        rows = conn.execute(
            "SELECT id, rtype FROM records WHERE zone_id = "
            "(SELECT id FROM zones WHERE name = ?) AND name = ?",
            (zone_name, name),
        ).fetchall()
        others = [row for row in rows if exclude_id is None or int(row["id"]) != int(exclude_id)]
        for row in others:
            if str(row["rtype"]) == rtype:
                raise ConflictError("a record with this name and type already exists")
        has_cname = any(str(row["rtype"]) == "CNAME" for row in others)
        host = conn.execute("SELECT 1 FROM hosts WHERE name = ? LIMIT 1", (name,)).fetchone()
        if rtype == "CNAME":
            if name == zone_name:
                raise ValidationError("CNAME is not allowed at the zone apex")
            if others:
                raise ValidationError("CNAME cannot coexist with other records at this name")
            if host is not None:
                raise ValidationError("CNAME cannot coexist with a dynamic host at this name")
        else:
            if has_cname:
                raise ValidationError("CNAME cannot coexist with other records at this name")
            if rtype in {"A", "AAAA"} and host is not None:
                raise ValidationError(
                    "A/AAAA records cannot coexist with a dynamic host at this name"
                )

    def create_record(
        self,
        *,
        zone_id: int,
        name: str,
        rtype: str,
        ttl: int,
        values: object,
        actor: str = "admin",
    ) -> int:
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                zone = self._zone_row(conn, zone_id)
                zone_name = str(zone["name"])
                record_name = canonical_record_name(name, zone_name)
                record_type = validate_record_type(rtype)
                ttl_value = validate_ttl(ttl)
                normalized = normalize_record_values(record_type, values, zone_name)
                self._record_conflicts(conn, zone_name, record_name, record_type)
                now = time.time()
                conn.execute(
                    "INSERT INTO records (zone_id, name, rtype, ttl, values_json, "
                    "created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        zone_id,
                        record_name,
                        record_type,
                        ttl_value,
                        json.dumps(list(normalized)),
                        now,
                        now,
                    ),
                )
                record_id = int(conn.execute("SELECT last_insert_rowid()").fetchone()[0])
                self._bump_serial(conn, zone_id)
                self._audit(conn, actor, "record.create", f"{record_name} {record_type}")
                snapshot = self._build_snapshot(conn, self._generation + 1)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
            self._publish(snapshot)
        return record_id

    def update_record(
        self,
        record_id: int,
        *,
        name: str,
        rtype: str,
        ttl: int,
        values: object,
        actor: str = "admin",
    ) -> None:
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                current = _record_from_row(self._record_row(conn, record_id))
                record_name = canonical_record_name(name, current.zone)
                record_type = validate_record_type(rtype)
                ttl_value = validate_ttl(ttl)
                normalized = normalize_record_values(record_type, values, current.zone)
                self._record_conflicts(
                    conn,
                    current.zone,
                    record_name,
                    record_type,
                    exclude_id=record_id,
                )
                conn.execute(
                    "UPDATE records SET name = ?, rtype = ?, ttl = ?, values_json = ?, "
                    "updated_at = ? WHERE id = ?",
                    (
                        record_name,
                        record_type,
                        ttl_value,
                        json.dumps(list(normalized)),
                        time.time(),
                        record_id,
                    ),
                )
                self._bump_serial(conn, current.zone_id)
                self._audit(conn, actor, "record.update", f"{record_name} {record_type}")
                snapshot = self._build_snapshot(conn, self._generation + 1)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
            self._publish(snapshot)

    def delete_record(self, record_id: int, *, actor: str = "admin") -> None:
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                current = _record_from_row(self._record_row(conn, record_id))
                conn.execute("DELETE FROM records WHERE id = ?", (record_id,))
                self._bump_serial(conn, current.zone_id)
                self._audit(conn, actor, "record.delete", f"{current.name} {current.rtype}")
                snapshot = self._build_snapshot(conn, self._generation + 1)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
            self._publish(snapshot)

    def stats(self) -> dict[str, int]:
        conn = self._connect()
        try:
            counts = {
                table: int(
                    conn.execute(
                        f"SELECT COUNT(*) FROM {table}"  # noqa: S608 - fixed names
                    ).fetchone()[0]
                )
                for table in ("zones", "hosts", "records", "users", "tokens", "audit")
            }
        finally:
            conn.close()
        counts["database_bytes"] = self.path.stat().st_size if self.path.exists() else 0
        counts["schema_version"] = self.schema_version()
        return counts

    # -- tokens ------------------------------------------------------------

    def list_tokens(self, host_id: int) -> list[TokenRecord]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT id, host_id, record_id, created_at, revoked_at, last_used_at "
                "FROM tokens WHERE host_id = ? ORDER BY created_at",
                (host_id,),
            ).fetchall()
        finally:
            conn.close()
        return [_token_from_row(row) for row in rows]

    def list_record_tokens(self, record_id: int) -> list[TokenRecord]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT id, host_id, record_id, created_at, revoked_at, last_used_at "
                "FROM tokens WHERE record_id = ? ORDER BY created_at",
                (record_id,),
            ).fetchall()
        finally:
            conn.close()
        return [_token_from_row(row) for row in rows]

    def count_active_record_tokens(self, record_id: int) -> int:
        conn = self._connect()
        try:
            return int(
                conn.execute(
                    "SELECT COUNT(*) FROM tokens WHERE record_id = ? AND revoked_at IS NULL",
                    (record_id,),
                ).fetchone()[0]
            )
        finally:
            conn.close()

    def count_active_tokens(self, host_id: int) -> int:
        conn = self._connect()
        try:
            return int(
                conn.execute(
                    "SELECT COUNT(*) FROM tokens WHERE host_id = ? AND revoked_at IS NULL",
                    (host_id,),
                ).fetchone()[0]
            )
        finally:
            conn.close()

    def active_token_counts(self) -> dict[int, int]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT host_id, COUNT(*) FROM tokens "
                "WHERE host_id IS NOT NULL AND revoked_at IS NULL GROUP BY host_id"
            ).fetchall()
        finally:
            conn.close()
        return {int(row[0]): int(row[1]) for row in rows}

    def active_record_token_counts(self) -> dict[int, int]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT record_id, COUNT(*) FROM tokens "
                "WHERE record_id IS NOT NULL AND revoked_at IS NULL GROUP BY record_id"
            ).fetchall()
        finally:
            conn.close()
        return {int(row[0]): int(row[1]) for row in rows}

    def create_token(self, host_id: int, *, actor: str = "admin") -> tuple[TokenRecord, str]:
        """Create a token; the returned secret is the only copy that ever exists."""
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                self._host_row(conn, host_id)
                active = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM tokens WHERE host_id = ? AND revoked_at IS NULL",
                        (host_id,),
                    ).fetchone()[0]
                )
                if active >= self.max_tokens_per_host:
                    raise LimitError(
                        f"host already has {active} active token(s); "
                        f"limit is {self.max_tokens_per_host}"
                    )
                secret = new_token_secret()
                token_id = self._insert_token(conn, host_id=host_id, secret=secret)
                self._audit(conn, actor, "token.create", f"token {token_id} for host {host_id}")
                row = conn.execute(
                    "SELECT id, host_id, record_id, created_at, revoked_at, last_used_at "
                    "FROM tokens WHERE id = ?",
                    (token_id,),
                ).fetchone()
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
        return _token_from_row(row), secret

    def _insert_token(
        self,
        conn: sqlite3.Connection,
        *,
        host_id: int | None = None,
        record_id: int | None = None,
        secret: str,
    ) -> str:
        digest = token_digest(secret)
        for _ in range(5):
            token_id = new_token_id()
            try:
                conn.execute(
                    "INSERT INTO tokens (id, host_id, record_id, digest, created_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (token_id, host_id, record_id, digest, time.time()),
                )
            except sqlite3.IntegrityError:
                continue
            return token_id
        raise StoreError("could not allocate a unique token identifier")

    def create_record_token(
        self, record_id: int, *, actor: str = "admin"
    ) -> tuple[TokenRecord, str]:
        """Create a token that can replace the values of one static record."""
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                self._record_row(conn, record_id)
                active = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM tokens WHERE record_id = ? AND revoked_at IS NULL",
                        (record_id,),
                    ).fetchone()[0]
                )
                if active >= self.max_tokens_per_host:
                    raise LimitError(
                        f"record already has {active} active token(s); "
                        f"limit is {self.max_tokens_per_host}"
                    )
                secret = new_token_secret()
                token_id = self._insert_token(conn, record_id=record_id, secret=secret)
                self._audit(
                    conn, actor, "record_token.create", f"token {token_id} for record {record_id}"
                )
                row = conn.execute(
                    "SELECT id, host_id, record_id, created_at, revoked_at, last_used_at "
                    "FROM tokens WHERE id = ?",
                    (token_id,),
                ).fetchone()
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
        return _token_from_row(row), secret

    def rotate_token(self, token_id: str, *, actor: str = "admin") -> str:
        """Replace the secret of an existing active token; returns the new secret."""
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT revoked_at FROM tokens WHERE id = ?", (token_id,)
                ).fetchone()
                if row is None:
                    raise NotFoundError("token not found")
                if row["revoked_at"] is not None:
                    raise ConflictError("token is revoked and cannot be rotated")
                secret = new_token_secret()
                conn.execute(
                    "UPDATE tokens SET digest = ?, created_at = ?, last_used_at = NULL "
                    "WHERE id = ?",
                    (token_digest(secret), time.time(), token_id),
                )
                self._audit(conn, actor, "token.rotate", f"token {token_id}")
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
        return secret

    def revoke_token(self, token_id: str, *, actor: str = "admin") -> None:
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT revoked_at FROM tokens WHERE id = ?", (token_id,)
                ).fetchone()
                if row is None:
                    raise NotFoundError("token not found")
                if row["revoked_at"] is None:
                    conn.execute(
                        "UPDATE tokens SET revoked_at = ? WHERE id = ?",
                        (time.time(), token_id),
                    )
                    self._audit(conn, actor, "token.revoke", f"token {token_id}")
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def get_token(self, token_id: str) -> TokenRecord | None:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT id, host_id, record_id, created_at, revoked_at, last_used_at "
                "FROM tokens WHERE id = ?",
                (token_id,),
            ).fetchone()
        finally:
            conn.close()
        return _token_from_row(row) if row else None

    def get_record_for_token(self, token_id: str) -> RecordRecord | None:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT r.*, z.name AS zone_name FROM tokens t "
                "JOIN records r ON r.id = t.record_id "
                "JOIN zones z ON z.id = r.zone_id WHERE t.id = ?",
                (token_id,),
            ).fetchone()
        finally:
            conn.close()
        return _record_from_row(row) if row else None

    def get_host_for_token(self, token_id: str) -> HostRecord | None:
        """Return the host a token belongs to (for the token management page)."""
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT h.*, z.name AS zone_name FROM tokens t "
                "JOIN hosts h ON h.id = t.host_id "
                "JOIN zones z ON z.id = h.zone_id WHERE t.id = ?",
                (token_id,),
            ).fetchone()
        finally:
            conn.close()
        return _host_from_row(row) if row else None

    def get_host_status_for_token(self, token_id: str, secret: str) -> HostRecord:
        """Authenticate a host token and return its current host status."""
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT t.digest, t.revoked_at, h.*, z.name AS zone_name "
                "FROM tokens t JOIN hosts h ON h.id = t.host_id "
                "JOIN zones z ON z.id = h.zone_id WHERE t.id = ?",
                (token_id,),
            ).fetchone()
        finally:
            conn.close()
        if row is None or row["revoked_at"] is not None:
            raise TokenAuthError("invalid credentials")
        if not digest_matches(secret, str(row["digest"])):
            raise TokenAuthError("invalid credentials")
        return _host_from_row(row)

    # -- dynamic updates ---------------------------------------------------

    def apply_record_update(
        self,
        *,
        token_id: str,
        secret: str,
        values: object,
    ) -> RecordUpdateOutcome:
        """Authenticate a record token and atomically replace one RRset's values."""
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT t.digest, t.revoked_at, r.id, r.zone_id, r.name, r.rtype, "
                    "r.values_json, z.name AS zone_name FROM tokens t "
                    "JOIN records r ON r.id = t.record_id "
                    "JOIN zones z ON z.id = r.zone_id "
                    "WHERE t.id = ? AND t.record_id IS NOT NULL",
                    (token_id,),
                ).fetchone()
                if row is None or row["revoked_at"] is not None:
                    raise TokenAuthError("invalid credentials")
                if not digest_matches(secret, str(row["digest"])):
                    raise TokenAuthError("invalid credentials")
                rtype = str(row["rtype"])
                normalized = normalize_record_values(rtype, values, str(row["zone_name"]))
                current = tuple(json.loads(row["values_json"]))
                changed = normalized != current
                now = time.time()
                if changed:
                    conn.execute(
                        "UPDATE records SET values_json = ?, updated_at = ? WHERE id = ?",
                        (json.dumps(list(normalized)), now, int(row["id"])),
                    )
                    self._bump_serial(conn, int(row["zone_id"]))
                    self._audit(
                        conn,
                        f"token:{token_id}",
                        "record.update",
                        f"{row['name']} {rtype}",
                    )
                    snapshot = self._build_snapshot(conn, self._generation + 1)
                else:
                    snapshot = None
                conn.execute("UPDATE tokens SET last_used_at = ? WHERE id = ?", (now, token_id))
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
            if snapshot is not None:
                self._publish(snapshot)
        return RecordUpdateOutcome(
            status="good" if changed else "nochg",
            name=str(row["name"]),
            rtype=rtype,
            values=normalized,
        )

    def apply_update(
        self,
        *,
        token_id: str,
        secret: str,
        hostname: str,
        ipv4: Any = UNSET,
        ipv6: Any = UNSET,
    ) -> UpdateOutcome:
        """Authenticate a token and atomically apply an address update.

        ``ipv4``/``ipv6`` accept a string (set), ``None`` (clear) or ``UNSET``
        (leave unchanged).  Token validity and host scope are verified inside
        the same serialized write transaction as the mutation.
        """
        name = canonical_name(hostname, where="hostname")
        v4 = UNSET if ipv4 is UNSET else (canonical_ipv4(ipv4) if ipv4 is not None else None)
        v6 = UNSET if ipv6 is UNSET else (canonical_ipv6(ipv6) if ipv6 is not None else None)
        with self._write_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT t.digest, t.revoked_at, h.id AS host_id, h.zone_id, h.name, "
                    "h.ipv4, h.ipv6, h.last_checkin FROM tokens t "
                    "JOIN hosts h ON h.id = t.host_id WHERE t.id = ?",
                    (token_id,),
                ).fetchone()
                if row is None or row["revoked_at"] is not None:
                    raise TokenAuthError("invalid credentials")
                if not digest_matches(secret, str(row["digest"])):
                    raise TokenAuthError("invalid credentials")
                if str(row["name"]) != name:
                    raise HostScopeError("token is not valid for this hostname")
                new_v4 = row["ipv4"] if v4 is UNSET else v4
                new_v6 = row["ipv6"] if v6 is UNSET else v6
                changed = new_v4 != row["ipv4"] or new_v6 != row["ipv6"]
                now = time.time()
                last_checkin = row["last_checkin"]
                checkin_due = last_checkin is None or now - float(last_checkin) >= (
                    CHECKIN_COALESCE_SECONDS
                )
                if changed:
                    conn.execute(
                        "UPDATE hosts SET ipv4 = ?, ipv6 = ?, last_checkin = ?, "
                        "last_change = ?, updated_at = ? WHERE id = ?",
                        (new_v4, new_v6, now, now, now, row["host_id"]),
                    )
                    self._bump_serial(conn, int(row["zone_id"]))
                    self._audit(
                        conn,
                        f"token:{token_id}",
                        "host.update",
                        f"{name} A={new_v4 or '-'} AAAA={new_v6 or '-'}",
                    )
                    snapshot = self._build_snapshot(conn, self._generation + 1)
                else:
                    snapshot = None
                    if checkin_due:
                        conn.execute(
                            "UPDATE hosts SET last_checkin = ?, updated_at = ? WHERE id = ?",
                            (now, now, row["host_id"]),
                        )
                if checkin_due:
                    conn.execute("UPDATE tokens SET last_used_at = ? WHERE id = ?", (now, token_id))
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
            if snapshot is not None:
                self._publish(snapshot)
        return UpdateOutcome(
            status="good" if changed else "nochg",
            hostname=name,
            ipv4=new_v4,
            ipv6=new_v6,
        )


# --- row mapping ------------------------------------------------------------


def _zone_from_row(row: sqlite3.Row) -> ZoneRecord:
    return ZoneRecord(
        id=int(row["id"]),
        name=str(row["name"]),
        ns=tuple(json.loads(row["ns"])),
        soa_mname=str(row["soa_mname"]),
        soa_rname=str(row["soa_rname"]),
        serial=int(row["serial"]),
        refresh=int(row["refresh"]),
        retry=int(row["retry"]),
        expire=int(row["expire"]),
        default_ttl=int(row["default_ttl"]),
        negative_ttl=int(row["negative_ttl"]),
    )


def _host_from_row(row: sqlite3.Row) -> HostRecord:
    return HostRecord(
        id=int(row["id"]),
        zone_id=int(row["zone_id"]),
        zone=str(row["zone_name"]),
        name=str(row["name"]),
        ipv4=row["ipv4"],
        ipv6=row["ipv6"],
        ttl=int(row["ttl"]),
        last_checkin=row["last_checkin"],
        last_change=row["last_change"],
        created_at=float(row["created_at"]),
    )


def _record_from_row(row: sqlite3.Row) -> RecordRecord:
    return RecordRecord(
        id=int(row["id"]),
        zone_id=int(row["zone_id"]),
        zone=str(row["zone_name"]),
        name=str(row["name"]),
        rtype=str(row["rtype"]),
        ttl=int(row["ttl"]),
        values=tuple(json.loads(row["values_json"])),
        created_at=float(row["created_at"]),
    )


def _token_from_row(row: sqlite3.Row) -> TokenRecord:
    host_id = row["host_id"]
    record_id = row["record_id"]
    return TokenRecord(
        id=str(row["id"]),
        host_id=int(host_id) if host_id is not None else None,
        record_id=int(record_id) if record_id is not None else None,
        created_at=float(row["created_at"]),
        revoked_at=row["revoked_at"],
        last_used_at=row["last_used_at"],
    )


# --- backup and restore -----------------------------------------------------


def _readonly_connection(path: Path) -> sqlite3.Connection:
    if not path.is_file():
        raise StateError(f"database file not found: {path}")
    return sqlite3.connect(f"file:{path}?mode=ro", uri=True)


def _integrity_ok(conn: sqlite3.Connection) -> bool:
    try:
        row = conn.execute("PRAGMA integrity_check").fetchone()
    except sqlite3.DatabaseError:
        return False
    return bool(row) and row[0] == "ok"


def _schema_ok(conn: sqlite3.Connection) -> int:
    version = int(conn.execute("PRAGMA user_version").fetchone()[0])
    if not 1 <= version <= SCHEMA_VERSION:
        raise StateError(
            f"database schema version {version} cannot be restored (supported: 1..{SCHEMA_VERSION})"
        )
    tables = {
        str(row[0]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
    }
    required = {"zones", "hosts", "tokens", "audit"}
    if version == 1:
        required |= {"admin"}
    else:
        required |= {"users", "user_zones"}
    if version >= 3:
        required.add("records")
    if version >= 5:
        required.add("settings")
    if not required <= tables:
        raise StateError("database file is missing required tables")
    return version


def _copy_into_new_file(source: sqlite3.Connection, target: Path) -> None:
    fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    destination = sqlite3.connect(target)
    try:
        source.backup(destination)
    finally:
        destination.close()
    _remove_sidecars(target)
    with contextlib.suppress(OSError):  # pragma: no cover - non-POSIX filesystems
        os.chmod(target, 0o600)


def _remove_sidecars(path: Path) -> None:
    for suffix in ("-wal", "-shm"):
        with contextlib.suppress(FileNotFoundError):
            path.with_name(path.name + suffix).unlink()


def backup_database(source: Path, destination: Path) -> int:
    """Copy a live database with the SQLite backup API; returns the size in bytes.

    The backup is written to a temporary file with mode 0600 and moved into
    place atomically, so a partial backup never replaces an existing one.
    """
    source = Path(source)
    destination = Path(destination)
    if not destination.parent.is_dir():
        raise StateError(f"backup directory does not exist: {destination.parent}")
    if destination.is_dir():
        raise StateError(f"backup destination is a directory: {destination}")
    if destination.exists() and destination.samefile(source):
        raise StateError("backup destination must differ from the live database")
    holder = _readonly_connection(source)
    try:
        if not _integrity_ok(holder):
            raise StateError("live database failed the integrity check")
        _schema_ok(holder)
        temp = destination.with_name(f".{destination.name}.tmp-{os.getpid()}")
        try:
            _copy_into_new_file(holder, temp)
            check = sqlite3.connect(f"file:{temp}?mode=ro", uri=True)
            try:
                if not _integrity_ok(check):
                    raise StateError("backup copy failed the integrity check")
            finally:
                check.close()
            os.replace(temp, destination)
        finally:
            if temp.exists():
                temp.unlink()
            _remove_sidecars(temp)
    finally:
        holder.close()
    return destination.stat().st_size


def restore_database(database_path: Path, source: Path) -> int:
    """Replace an offline database with a validated backup; returns the version.

    The caller must guarantee that no server is running (the CLI holds the
    instance lock) and must invalidate admin sessions afterwards.
    """
    database_path = Path(database_path)
    source = Path(source)
    if not database_path.parent.is_dir():
        raise StateError(f"data directory does not exist: {database_path.parent}")
    if database_path.exists() and database_path.samefile(source):
        raise StateError("restore source must differ from the live database")
    holder = _readonly_connection(source)
    try:
        if not _integrity_ok(holder):
            raise StateError("restore source failed the integrity check")
        version = _schema_ok(holder)
        temp = database_path.with_name(f".{database_path.name}.restore-{os.getpid()}")
        try:
            _copy_into_new_file(holder, temp)
            for suffix in ("-wal", "-shm"):
                stale = database_path.with_name(database_path.name + suffix)
                if stale.exists():
                    stale.unlink()
            os.replace(temp, database_path)
        finally:
            if temp.exists():
                temp.unlink()
            _remove_sidecars(temp)
    finally:
        holder.close()
    return version
