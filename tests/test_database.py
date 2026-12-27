"""Store behaviour: transactions, serials, snapshots, tokens, backups."""

from __future__ import annotations

import sqlite3
import threading

import pytest

from dnswisp.auth import hash_password, new_token_secret, token_digest
from dnswisp.database import (
    ConflictError,
    HostScopeError,
    LimitError,
    NotFoundError,
    StateError,
    Store,
    TokenAuthError,
    ValidationError,
    backup_database,
    next_serial,
    restore_database,
)


def make_store(path, **kwargs) -> Store:
    store = Store(path, **kwargs)
    store.initialize()
    store.create_admin(hash_password("correct horse battery staple"))
    return store


# --- schema -----------------------------------------------------------------


def test_initialize_creates_schema(tmp_path):
    path = tmp_path / "dnswisp.db"
    store = Store(path)
    assert store.initialize() is True
    assert store.schema_version() == 5
    assert store.is_initialized()
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    conn = sqlite3.connect(path)
    try:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        tables = {
            row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
    finally:
        conn.close()
    assert {
        "zones",
        "hosts",
        "tokens",
        "users",
        "user_zones",
        "records",
        "settings",
        "audit",
    } <= tables


def test_initialize_is_idempotent(tmp_path):
    store = make_store(tmp_path / "dnswisp.db")
    zone = store.create_zone(name="dyn.example.com", ns=["ns1.example.net"])
    assert store.initialize() is False
    assert store.get_zone(zone).name == "dyn.example.com"


def test_settings_roundtrip_and_audit(tmp_path):
    store = make_store(tmp_path / "dnswisp.db")
    assert store.get_settings() == {}
    store.set_settings(
        {"update_base_url": "https://dns.example.com", "allow_peer_ip_detection": "true"},
        actor="tester",
    )
    assert store.get_settings() == {
        "allow_peer_ip_detection": "true",
        "update_base_url": "https://dns.example.com",
    }
    store.set_settings({"update_base_url": None}, actor="tester")
    assert store.get_settings() == {"allow_peer_ip_detection": "true"}
    entries, _total = store.list_audit()
    settings_entries = [entry for entry in entries if entry["action"] == "settings.update"]
    assert len(settings_entries) == 2
    assert settings_entries[0]["actor"] == "tester"
    with pytest.raises(ValidationError):
        store.set_settings({"Bad Key": "value"}, actor="tester")
    with pytest.raises(ValidationError):
        store.set_settings({"empty": "x" * 2049}, actor="tester")


def test_initialize_rejects_foreign_file(tmp_path):
    path = tmp_path / "dnswisp.db"
    path.write_bytes(b"not a database" * 100)
    with pytest.raises((StateError, sqlite3.DatabaseError)):
        Store(path).initialize()


def test_schema_version_future_rejected(tmp_path):
    path = tmp_path / "dnswisp.db"
    store = Store(path)
    store.initialize()
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA user_version = 99")
    conn.commit()
    conn.close()
    with pytest.raises(StateError, match="newer"):
        Store(path).initialize()


# --- administrator ----------------------------------------------------------


def test_admin_lifecycle(store):
    assert store.admin_exists()
    with pytest.raises(ConflictError):
        store.create_admin(hash_password("another long password"))
    _, generation = store.admin_state()
    store.reset_admin_password(hash_password("replacement password"))
    _, bumped = store.admin_state()
    assert bumped == generation + 1
    store.rehash_admin_password(hash_password("replacement password"))
    _, after_rehash = store.admin_state()
    assert after_rehash == bumped
    assert store.bump_admin_generation() == after_rehash + 1


def test_admin_requires_initialization(tmp_path):
    store = Store(tmp_path / "missing.db")
    with pytest.raises(StateError):
        store.reset_admin_password(hash_password("another long password"))


# --- zones ------------------------------------------------------------------


def test_zone_validation(store):
    with pytest.raises(ValidationError):
        store.create_zone(name="singlelabel", ns=["ns1.example.net"])
    with pytest.raises(ValidationError):
        store.create_zone(name="dyn.example.com", ns=[])
    with pytest.raises(ValidationError):
        store.create_zone(name="dyn.example.com", ns=["ns1.example.net", "ns1.example.net"])
    with pytest.raises(ValidationError):
        store.create_zone(name="dyn.example.com", ns=["bad_name.example.net"])
    with pytest.raises(ValidationError):
        store.create_zone(name="dyn.example.com", ns=["ns1.example.net"], default_ttl=5)
    with pytest.raises(ValidationError):
        store.create_zone(name="dyn.example.com", ns=["ns1.example.net"], negative_ttl=99999)


def test_zone_overlap_rejected(store):
    store.create_zone(name="example.com", ns=["ns1.example.net"])
    with pytest.raises(ConflictError):
        store.create_zone(name="dyn.example.com", ns=["ns1.example.net"])
    with pytest.raises(ConflictError):
        store.create_zone(name="example.com", ns=["ns1.example.net"])


def test_zone_limit(tmp_path):
    store = make_store(tmp_path / "dnswisp.db", max_zones=1)
    store.create_zone(name="one.example.com", ns=["ns1.example.net"])
    with pytest.raises(LimitError):
        store.create_zone(name="two.example.com", ns=["ns1.example.net"])


def test_zone_serial_lifecycle(store):
    zone_id = store.create_zone(name="dyn.example.com", ns=["ns1.example.net"])
    assert store.get_zone(zone_id).serial == 1
    host_id = store.create_host(name="home.dyn.example.com", zone_id=zone_id)
    assert store.get_zone(zone_id).serial == 2
    assert (
        store.update_zone(
            zone_id,
            ns=["ns1.example.net"],
            soa_mname="ns1.example.net",
            soa_rname="hostmaster.dyn.example.com",
            default_ttl=60,
            negative_ttl=60,
            refresh=3600,
            retry=600,
            expire=604800,
        )
        is False
    )
    assert store.get_zone(zone_id).serial == 2
    assert (
        store.update_zone(
            zone_id,
            ns=["ns1.example.net", "ns2.example.net"],
            soa_mname="ns1.example.net",
            soa_rname="hostmaster.dyn.example.com",
            default_ttl=60,
            negative_ttl=60,
            refresh=3600,
            retry=600,
            expire=604800,
        )
        is True
    )
    assert store.get_zone(zone_id).serial == 3
    store.delete_host(host_id)
    assert store.get_zone(zone_id).serial == 4


def test_serial_wraparound():
    assert next_serial(0xFFFFFFFF) == 0
    assert next_serial(1) == 2


def test_zone_delete_requires_cascade(store):
    zone_id = store.create_zone(name="dyn.example.com", ns=["ns1.example.net"])
    store.create_host(name="home.dyn.example.com", zone_id=zone_id)
    with pytest.raises(ConflictError):
        store.delete_zone(zone_id)
    assert store.delete_zone(zone_id, cascade=True) == 1
    assert store.list_zones() == []
    assert store.snapshot.records == {}


# --- hosts ------------------------------------------------------------------


def test_host_validation_and_limits(store):
    zone_id = store.create_zone(name="dyn.example.com", ns=["ns1.example.net"])
    with pytest.raises(ValidationError):
        store.create_host(name="dyn.example.com", zone_id=zone_id)
    with pytest.raises(ValidationError):
        store.create_host(name="home.other.example", zone_id=zone_id)
    with pytest.raises(ValidationError):
        store.create_host(name="home.dyn.example.com", zone_id=zone_id, ttl=5)
    store.create_host(name="home.dyn.example.com", zone_id=zone_id)
    with pytest.raises(ConflictError):
        store.create_host(name="home.dyn.example.com", zone_id=zone_id)
    with pytest.raises(NotFoundError):
        store.create_host(name="other.dyn.example.com", zone_id=999)


def test_host_limit(tmp_path):
    store = make_store(tmp_path / "dnswisp.db", max_hosts=1)
    zone_id = store.create_zone(name="dyn.example.com", ns=["ns1.example.net"])
    store.create_host(name="one.dyn.example.com", zone_id=zone_id)
    with pytest.raises(LimitError):
        store.create_host(name="two.dyn.example.com", zone_id=zone_id)


def test_host_update_noop_and_change(store):
    zone_id = store.create_zone(name="dyn.example.com", ns=["ns1.example.net"])
    host_id = store.create_host(
        name="home.dyn.example.com", zone_id=zone_id, ipv4="203.0.113.5", ttl=60
    )
    serial = store.get_zone(zone_id).serial
    assert (
        store.update_host(
            host_id,
            name="home.dyn.example.com",
            zone_id=zone_id,
            ttl=60,
            ipv4="203.0.113.5",
            ipv6=None,
        )
        is False
    )
    assert store.get_zone(zone_id).serial == serial
    assert (
        store.update_host(
            host_id,
            name="home.dyn.example.com",
            zone_id=zone_id,
            ttl=300,
            ipv4="203.0.113.5",
            ipv6=None,
        )
        is True
    )
    assert store.get_zone(zone_id).serial == serial + 1
    assert store.get_host(host_id).ttl == 300
    with pytest.raises(ConflictError):
        store.create_host(name="other.dyn.example.com", zone_id=zone_id)
        store.update_host(
            host_id,
            name="other.dyn.example.com",
            zone_id=zone_id,
            ttl=300,
            ipv4=None,
            ipv6=None,
        )


def test_host_move_between_zones_bumps_both(store):
    one = store.create_zone(name="one.example.com", ns=["ns1.example.net"])
    two = store.create_zone(name="two.example.com", ns=["ns1.example.net"])
    host_id = store.create_host(name="home.one.example.com", zone_id=one)
    serial_one = store.get_zone(one).serial
    serial_two = store.get_zone(two).serial
    store.update_host(
        host_id, name="home.two.example.com", zone_id=two, ttl=60, ipv4=None, ipv6=None
    )
    assert store.get_zone(one).serial == serial_one + 1
    assert store.get_zone(two).serial == serial_two + 1
    assert store.get_host(host_id).zone == "two.example.com"


def test_host_delete_cascades_tokens(store):
    zone_id = store.create_zone(name="dyn.example.com", ns=["ns1.example.net"])
    host_id = store.create_host(name="home.dyn.example.com", zone_id=zone_id)
    token, _ = store.create_token(host_id)
    store.delete_host(host_id)
    assert store.list_tokens(host_id) == []
    with pytest.raises(TokenAuthError):
        store.apply_update(
            token_id=token.id, secret=new_token_secret(), hostname="home.dyn.example.com"
        )


# --- tokens -----------------------------------------------------------------


def test_token_secret_not_stored(store):
    zone_id = store.create_zone(name="dyn.example.com", ns=["ns1.example.net"])
    host_id = store.create_host(name="home.dyn.example.com", zone_id=zone_id)
    token, secret = store.create_token(host_id)
    conn = sqlite3.connect(store.path)
    try:
        row = conn.execute("SELECT digest FROM tokens WHERE id = ?", (token.id,)).fetchone()
    finally:
        conn.close()
    assert row[0] != secret
    assert row[0] == token_digest(secret)
    assert len(row[0]) == 64


def test_token_limit_and_rotation(store, seeded):
    with pytest.raises(LimitError):
        for _ in range(store.max_tokens_per_host):
            store.create_token(seeded.host_id)
    new_secret = store.rotate_token(seeded.token_id)
    assert new_secret != seeded.secret
    with pytest.raises(TokenAuthError):
        store.apply_update(token_id=seeded.token_id, secret=seeded.secret, hostname=seeded.hostname)
    outcome = store.apply_update(
        token_id=seeded.token_id, secret=new_secret, hostname=seeded.hostname
    )
    assert outcome.status == "nochg"


def test_revoked_token_cannot_rotate(store, seeded):
    store.revoke_token(seeded.token_id)
    with pytest.raises(ConflictError):
        store.rotate_token(seeded.token_id)
    with pytest.raises(NotFoundError):
        store.revoke_token("0" * 16)


def test_token_owner_lookup(store, seeded):
    host = store.get_host_for_token(seeded.token_id)
    assert host is not None and host.id == seeded.host_id
    assert store.get_host_for_token("0" * 16) is None


# --- dynamic updates --------------------------------------------------------


def test_apply_update_good_nochg_and_serial(store, seeded):
    serial = store.get_zone(seeded.zone_id).serial
    generation = store.generation
    outcome = store.apply_update(
        token_id=seeded.token_id,
        secret=seeded.secret,
        hostname=seeded.hostname,
        ipv4="198.51.100.7",
    )
    assert outcome.status == "good"
    assert outcome.ipv4 == "198.51.100.7"
    assert store.get_zone(seeded.zone_id).serial == serial + 1
    assert store.generation == generation + 1
    assert store.snapshot.records[seeded.hostname].ipv4 == "198.51.100.7"

    unchanged = store.apply_update(
        token_id=seeded.token_id,
        secret=seeded.secret,
        hostname=seeded.hostname,
        ipv4="198.51.100.7",
    )
    assert unchanged.status == "nochg"
    assert store.get_zone(seeded.zone_id).serial == serial + 1
    assert store.generation == generation + 1


def test_apply_update_family_semantics(store, seeded):
    store.apply_update(
        token_id=seeded.token_id,
        secret=seeded.secret,
        hostname=seeded.hostname,
        ipv4="198.51.100.7",
        ipv6="2001:db8::7",
    )
    record = store.get_host(seeded.host_id)
    assert record.ipv4 == "198.51.100.7" and record.ipv6 == "2001:db8::7"
    # Omitted family stays unchanged.
    store.apply_update(
        token_id=seeded.token_id,
        secret=seeded.secret,
        hostname=seeded.hostname,
        ipv4="198.51.100.8",
    )
    record = store.get_host(seeded.host_id)
    assert record.ipv4 == "198.51.100.8" and record.ipv6 == "2001:db8::7"
    # Explicit None clears one family only.
    store.apply_update(
        token_id=seeded.token_id,
        secret=seeded.secret,
        hostname=seeded.hostname,
        ipv6=None,
    )
    record = store.get_host(seeded.host_id)
    assert record.ipv4 == "198.51.100.8" and record.ipv6 is None


def test_apply_update_auth_scope_and_revocation(store, seeded, monkeypatch):
    with pytest.raises(TokenAuthError):
        store.apply_update(token_id="0" * 16, secret=seeded.secret, hostname=seeded.hostname)
    with pytest.raises(TokenAuthError):
        store.apply_update(token_id=seeded.token_id, secret="A" * 43, hostname=seeded.hostname)
    with pytest.raises(HostScopeError):
        store.apply_update(
            token_id=seeded.token_id, secret=seeded.secret, hostname="other.dyn.example.com"
        )
    store.revoke_token(seeded.token_id)
    with pytest.raises(TokenAuthError):
        store.apply_update(token_id=seeded.token_id, secret=seeded.secret, hostname=seeded.hostname)


def test_apply_update_checkin_coalescing(store, seeded, monkeypatch):
    monkeypatch.setattr("dnswisp.database.CHECKIN_COALESCE_SECONDS", 3600.0)
    store.apply_update(
        token_id=seeded.token_id,
        secret=seeded.secret,
        hostname=seeded.hostname,
        ipv4="198.51.100.7",
    )
    first = store.get_host(seeded.host_id).last_checkin
    assert first is not None
    store.apply_update(token_id=seeded.token_id, secret=seeded.secret, hostname=seeded.hostname)
    assert store.get_host(seeded.host_id).last_checkin == first
    monkeypatch.setattr("dnswisp.database.CHECKIN_COALESCE_SECONDS", -1.0)
    store.apply_update(token_id=seeded.token_id, secret=seeded.secret, hostname=seeded.hostname)
    assert store.get_host(seeded.host_id).last_checkin >= first


def test_last_change_only_on_dns_change(store, seeded):
    store.apply_update(
        token_id=seeded.token_id,
        secret=seeded.secret,
        hostname=seeded.hostname,
        ipv4="198.51.100.7",
    )
    changed = store.get_host(seeded.host_id).last_change
    store.apply_update(token_id=seeded.token_id, secret=seeded.secret, hostname=seeded.hostname)
    assert store.get_host(seeded.host_id).last_change == changed


def test_serial_wraps_in_database(store, seeded):
    conn = sqlite3.connect(store.path)
    conn.execute("UPDATE zones SET serial = 4294967295 WHERE id = ?", (seeded.zone_id,))
    conn.commit()
    conn.close()
    store.refresh()
    store.apply_update(
        token_id=seeded.token_id,
        secret=seeded.secret,
        hostname=seeded.hostname,
        ipv4="198.51.100.9",
    )
    assert store.get_zone(seeded.zone_id).serial == 0


def test_unknown_hostname_does_not_leak(store, seeded):
    with pytest.raises(HostScopeError):
        store.apply_update(
            token_id=seeded.token_id,
            secret=seeded.secret,
            hostname="does-not-exist.example.org",
            ipv4="198.51.100.7",
        )
    with pytest.raises(ValidationError):
        store.apply_update(token_id=seeded.token_id, secret=seeded.secret, hostname="bad host!")


# --- snapshots and concurrency ---------------------------------------------


def test_snapshot_is_immutable(store, seeded):
    before = store.snapshot
    store.apply_update(
        token_id=seeded.token_id,
        secret=seeded.secret,
        hostname=seeded.hostname,
        ipv4="198.51.100.7",
    )
    after = store.snapshot
    assert before is not after
    assert before.generation < after.generation
    assert before.records[seeded.hostname].ipv4 == "203.0.113.5"
    assert after.records[seeded.hostname].ipv4 == "198.51.100.7"
    with pytest.raises(TypeError):
        after.records[seeded.hostname] = None  # type: ignore[index]


def test_snapshot_empty_nonterminals(store):
    zone_id = store.create_zone(name="dyn.example.com", ns=["ns1.example.net"])
    store.create_host(name="deep.branch.dyn.example.com", zone_id=zone_id)
    snapshot = store.snapshot
    assert snapshot.exists("deep.branch.dyn.example.com")
    assert snapshot.exists("branch.dyn.example.com")
    assert snapshot.exists("dyn.example.com")
    assert not snapshot.exists("other.dyn.example.com")
    assert snapshot.zone_for("deep.branch.dyn.example.com").name == "dyn.example.com"
    assert snapshot.zone_for("example.com") is None


def test_snapshot_generation_changes_on_metadata_writes(store, seeded):
    generation = store.generation
    store.create_token(seeded.host_id)
    # Token metadata does not change DNS state, so no snapshot rebuild happens.
    assert store.generation == generation
    store.add_audit("admin", "test", "entry")
    assert store.generation == generation


def test_concurrent_updates_are_serialized(store, seeded):
    extra_hosts = []
    for index in range(8):
        host_id = store.create_host(name=f"host{index}.dyn.example.com", zone_id=seeded.zone_id)
        token, secret = store.create_token(host_id)
        extra_hosts.append((host_id, token.id, secret, f"host{index}.dyn.example.com"))
    errors = []

    def worker(index, host_id, token_id, secret, hostname):
        try:
            for attempt in range(5):
                store.apply_update(
                    token_id=token_id,
                    secret=secret,
                    hostname=hostname,
                    ipv4=f"198.51.100.{index * 10 + attempt}",
                )
        except Exception as exc:  # pragma: no cover - failure reporting
            errors.append(exc)

    threads = [
        threading.Thread(target=worker, args=(index, *entry))
        for index, entry in enumerate(extra_hosts)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert errors == []
    for index, (host_id, _, _, hostname) in enumerate(extra_hosts):
        assert store.get_host(host_id).ipv4 == f"198.51.100.{index * 10 + 4}"
        assert store.snapshot.records[hostname].ipv4 == f"198.51.100.{index * 10 + 4}"
    serial = store.get_zone(seeded.zone_id).serial
    assert serial == 1 + 9 + 8 * 5


def test_failed_mutation_leaves_state_unchanged(store, seeded):
    snapshot = store.snapshot
    serial = store.get_zone(seeded.zone_id).serial
    with pytest.raises(TokenAuthError):
        store.apply_update(token_id=seeded.token_id, secret="A" * 43, hostname=seeded.hostname)
    with pytest.raises(HostScopeError):
        store.apply_update(
            token_id=seeded.token_id, secret=seeded.secret, hostname="nope.dyn.example.com"
        )
    assert store.snapshot is snapshot
    assert store.get_zone(seeded.zone_id).serial == serial
    assert store.get_host(seeded.host_id).ipv4 == "203.0.113.5"


# --- audit ------------------------------------------------------------------


def test_audit_is_bounded(tmp_path):
    store = make_store(tmp_path / "dnswisp.db", audit_max_rows=100)
    for index in range(400):
        store.add_audit("admin", "test.entry", f"detail {index}")
    entries, total = store.list_audit(limit=1000)
    assert 1 <= total <= 110
    assert len(entries) == total
    assert entries[0]["detail"] == "detail 399"


def test_audit_records_no_secrets(store, seeded):
    store.apply_update(
        token_id=seeded.token_id,
        secret=seeded.secret,
        hostname=seeded.hostname,
        ipv4="198.51.100.7",
    )
    entries, _ = store.list_audit(limit=100)
    joined = "\n".join(entry["detail"] for entry in entries)
    assert seeded.secret not in joined
    assert any(entry["action"] == "host.update" for entry in entries)


# --- backup and restore -----------------------------------------------------


def test_backup_restore_roundtrip(store, seeded, tmp_path):
    backup_path = tmp_path / "backup.db"
    size = backup_database(store.path, backup_path)
    assert size > 0
    assert oct(backup_path.stat().st_mode & 0o777) == "0o600"
    leftovers = [
        p.name for p in backup_path.parent.iterdir() if p.name.startswith(f".{backup_path.name}")
    ]
    assert leftovers == []
    store.apply_update(
        token_id=seeded.token_id,
        secret=seeded.secret,
        hostname=seeded.hostname,
        ipv4="198.51.100.7",
    )
    assert store.get_host(seeded.host_id).ipv4 == "198.51.100.7"
    restore_database(store.path, backup_path)
    store.refresh()
    assert store.get_host(seeded.host_id).ipv4 == "203.0.113.5"
    assert store.snapshot.records[seeded.hostname].ipv4 == "203.0.113.5"
    assert oct(store.path.stat().st_mode & 0o777) == "0o600"


def test_backup_rejects_missing_source(tmp_path):
    with pytest.raises(StateError):
        backup_database(tmp_path / "missing.db", tmp_path / "out.db")


def test_backup_rejects_missing_directory(store, tmp_path):
    with pytest.raises(StateError, match="directory"):
        backup_database(store.path, tmp_path / "nope" / "out.db")


def test_restore_rejects_invalid_and_newer(tmp_path, store):
    garbage = tmp_path / "garbage.db"
    garbage.write_bytes(b"not sqlite" * 100)
    with pytest.raises((StateError, sqlite3.DatabaseError)):
        restore_database(store.path, garbage)
    newer = tmp_path / "newer.db"
    backup_database(store.path, newer)
    conn = sqlite3.connect(newer)
    conn.execute("PRAGMA user_version = 42")
    conn.commit()
    conn.close()
    with pytest.raises(StateError, match="cannot be restored"):
        restore_database(store.path, newer)


def test_restore_removes_stale_wal(tmp_path):
    source_dir = tmp_path / "source"
    source_dir.mkdir()
    store = make_store(source_dir / "dnswisp.db")
    backup_path = tmp_path / "backup.db"
    backup_database(store.path, backup_path)
    target_dir = tmp_path / "target"
    target_dir.mkdir()
    target = target_dir / "dnswisp.db"
    stale = target_dir / "dnswisp.db-wal"
    stale.write_bytes(b"stale")
    restore_database(target, backup_path)
    assert not stale.exists()
    assert Store(target).is_initialized()


def test_connection_pragmas(store):
    conn = store._connect()
    try:
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert conn.execute("PRAGMA busy_timeout").fetchone()[0] == 5000
        assert conn.execute("PRAGMA synchronous").fetchone()[0] == 2  # FULL
    finally:
        conn.close()


def test_foreign_keys_are_enforced(store):
    conn = sqlite3.connect(store.path)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO hosts (zone_id, name, ttl, created_at, updated_at) "
                "VALUES (999, 'x.example.com', 60, 0, 0)"
            )
    finally:
        conn.close()
