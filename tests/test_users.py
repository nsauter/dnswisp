"""Multi-user administration: roles, zone scope, migration and UI."""

from __future__ import annotations

import sqlite3
import time

import pytest

from conftest import csrf_token
from dnswisp import access
from dnswisp.access import AccessDenied
from dnswisp.auth import hash_password
from dnswisp.database import (
    _SCHEMA_V1,
    ROLE_ADMIN,
    ROLE_ZONE_ADMIN,
    ConflictError,
    Store,
    ValidationError,
)

ZONE_ADMIN_PASSWORD = "zone admin password"


def make_store(path, **kwargs) -> Store:
    store = Store(path, **kwargs)
    store.initialize()
    store.create_admin(hash_password("correct horse battery staple"))
    return store


def seed_two_zones(store: Store) -> dict[str, int]:
    first = store.create_zone(name="one.example.com", ns=["ns1.example.net"])
    second = store.create_zone(name="two.example.com", ns=["ns1.example.net"])
    store.create_host(name="a.one.example.com", zone_id=first, ipv4="203.0.113.1")
    store.create_host(name="b.two.example.com", zone_id=second, ipv4="203.0.113.2")
    return {"one": first, "two": second}


def zone_admin(store: Store, zones, username="zoneadmin"):
    return store.create_user(
        username=username,
        password_hash=hash_password(ZONE_ADMIN_PASSWORD),
        role=ROLE_ZONE_ADMIN,
        zone_ids=zones,
        actor="admin",
    )


# --- migration --------------------------------------------------------------


def test_migrates_v1_database(tmp_path):
    path = tmp_path / "dnswisp.db"
    password_hash = hash_password("correct horse battery staple")
    conn = sqlite3.connect(path)
    for statement in _SCHEMA_V1:
        conn.execute(statement)
    conn.execute("PRAGMA user_version = 1")
    conn.execute(
        "INSERT INTO admin (id, password_hash, session_generation, created_at, updated_at) "
        "VALUES (1, ?, 7, ?, ?)",
        (password_hash, time.time(), time.time()),
    )
    conn.commit()
    conn.close()

    store = Store(path)
    assert store.initialize() is False
    assert store.schema_version() == 5
    record = store.get_user_by_username("admin")
    assert record is not None and record.role == ROLE_ADMIN
    assert store.admin_state() == (password_hash, 7)
    tables = {
        row[0]
        for row in sqlite3.connect(path).execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )
    }
    assert {"users", "user_zones", "records"} <= tables and "admin" not in tables


def test_migrates_v1_without_admin(tmp_path):
    path = tmp_path / "dnswisp.db"
    conn = sqlite3.connect(path)
    for statement in _SCHEMA_V1:
        conn.execute(statement)
    conn.execute("PRAGMA user_version = 1")
    conn.commit()
    conn.close()
    store = Store(path)
    store.initialize()
    assert store.list_users() == []
    assert not store.admin_exists()


# --- user store -------------------------------------------------------------


def test_user_validation_and_normalization(store):
    with pytest.raises(ValidationError):
        store.create_user(username="ab", password_hash="x", role=ROLE_ADMIN)
    with pytest.raises(ValidationError):
        store.create_user(username="bad name", password_hash="x", role=ROLE_ADMIN)
    with pytest.raises(ValidationError):
        store.create_user(username="validname", password_hash="x", role="owner")
    with pytest.raises(ValidationError):
        store.create_user(username="zoneuser", password_hash="x", role=ROLE_ZONE_ADMIN, zone_ids=())
    zone_id = store.create_zone(name="dyn.example.com", ns=["ns1.example.net"])
    with pytest.raises(ValidationError):
        store.create_user(
            username="zoneuser", password_hash="x", role=ROLE_ZONE_ADMIN, zone_ids=[999]
        )
    user_id = store.create_user(
        username="Zone.Admin",
        password_hash="hash",
        role=ROLE_ZONE_ADMIN,
        zone_ids=[zone_id],
    )
    record = store.get_user(user_id)
    assert record.username == "zone.admin"
    assert record.zone_ids == frozenset({zone_id})
    with pytest.raises(ConflictError):
        store.create_user(username="zone.admin", password_hash="hash", role=ROLE_ADMIN)


def test_last_admin_protection(store):
    admin = store.get_user_by_username("admin")
    zone_id = store.create_zone(name="dyn.example.com", ns=["ns1.example.net"])
    with pytest.raises(ConflictError):
        store.update_user(admin.id, role=ROLE_ZONE_ADMIN, zone_ids=[zone_id])
    with pytest.raises(ConflictError):
        store.delete_user(admin.id)
    second = store.create_user(
        username="secondadmin",
        password_hash=hash_password("second admin password"),
        role=ROLE_ADMIN,
    )
    store.update_user(admin.id, role=ROLE_ZONE_ADMIN, zone_ids=[zone_id])
    assert store.get_user(admin.id).role == ROLE_ZONE_ADMIN
    # ``second`` is now the only administrator and may not be deleted.
    with pytest.raises(ConflictError):
        store.delete_user(second)


def test_delete_user_cascades_zone_assignments(store):
    zone_id = store.create_zone(name="dyn.example.com", ns=["ns1.example.net"])
    user_id = zone_admin(store, [zone_id])
    assert store.user_session(user_id) is not None
    store.delete_user(user_id)
    assert store.user_session(user_id) is None
    assert store.get_user_by_username("zoneadmin") is None


def test_password_reset_only_invalidates_target(store):
    zone_id = store.create_zone(name="dyn.example.com", ns=["ns1.example.net"])
    user_id = zone_admin(store, [zone_id])
    admin = store.get_user_by_username("admin")
    admin_generation = store.user_session(admin.id)[1]
    user_generation = store.user_session(user_id)[1]
    store.reset_user_password(user_id, hash_password("new zone password"))
    assert store.user_session(admin.id)[1] == admin_generation
    assert store.user_session(user_id)[1] == user_generation + 1
    from dnswisp.auth import verify_password

    assert verify_password("new zone password", store.user_auth("zoneadmin")[1])


def test_user_auth_and_session(store):
    assert store.user_auth("missing") is None
    assert store.user_auth("bad name") is None
    record = store.user_auth("admin")
    assert record is not None
    principal, generation = store.user_session(record[0])
    assert principal.username == "admin" and principal.is_admin
    assert principal.can_manage_zone(123)
    assert store.user_session("not-an-int") is None


# --- access control ---------------------------------------------------------


def test_zone_scope_filters_and_denies(store):
    zones = seed_two_zones(store)
    user_id = zone_admin(store, [zones["one"]])
    principal = store.principal(user_id)

    assert [zone["name"] for zone in access.visible_zones(store, principal)] == ["one.example.com"]
    hosts = access.visible_hosts(store, principal)
    assert [host.name for host in hosts] == ["a.one.example.com"]

    allowed = next(host for host in store.list_hosts() if host.name == "a.one.example.com")
    denied = next(host for host in store.list_hosts() if host.name == "b.two.example.com")
    assert access.require_host(store, principal, allowed.id).name == allowed.name
    with pytest.raises(AccessDenied):
        access.require_host(store, principal, denied.id)
    with pytest.raises(AccessDenied):
        access.require_zone(store, principal, zones["two"])
    with pytest.raises(AccessDenied):
        access.create_host(
            store,
            principal,
            name="c.two.example.com",
            zone_id=zones["two"],
            ttl=60,
        )
    with pytest.raises(AccessDenied):
        access.update_host(
            store,
            principal,
            allowed.id,
            name="a.two.example.com",
            zone_id=zones["two"],
            ttl=60,
            ipv4=None,
            ipv6=None,
        )
    token, _secret = store.create_token(denied.id)
    with pytest.raises(AccessDenied):
        access.require_host_for_token(store, principal, token.id)
    with pytest.raises(AccessDenied):
        access.require_admin(principal)

    created = access.create_host(
        store,
        principal,
        name="c.one.example.com",
        zone_id=zones["one"],
        ttl=60,
    )
    assert store.get_host(created).name == "c.one.example.com"


def test_admin_sees_everything(store):
    zones = seed_two_zones(store)
    principal = store.principal(store.get_user_by_username("admin").id)
    assert len(access.visible_zones(store, principal)) == 2
    assert len(access.visible_hosts(store, principal)) == 2
    access.require_admin(principal)
    access.require_zone(store, principal, zones["two"])


# --- UI ---------------------------------------------------------------------


def test_users_page_is_admin_only(admin_client, logged_in_client, store):
    page = logged_in_client.get("/users")
    assert page.status_code == 200
    assert b"New user" in page.data
    assert b"admin" in page.data
    assert b'href="/users"' in page.data


def test_zone_admin_login_and_scope(admin_client, store):
    zones = seed_two_zones(store)
    zone_admin(store, [zones["one"]])
    page = admin_client.get("/login")
    token = csrf_token(page.get_data(as_text=True))
    response = admin_client.post(
        "/login",
        data={
            "csrf_token": token,
            "username": "zoneadmin",
            "password": ZONE_ADMIN_PASSWORD,
        },
    )
    assert response.status_code == 302

    hosts = admin_client.get("/hosts")
    assert hosts.status_code == 200
    assert b"a.one.example.com" in hosts.data
    assert b"b.two.example.com" not in hosts.data
    assert b'href="/users"' not in hosts.data
    assert b"Zone administrator" in hosts.data

    allowed = next(host for host in store.list_hosts() if host.name == "a.one.example.com")
    denied = next(host for host in store.list_hosts() if host.name == "b.two.example.com")
    assert admin_client.get(f"/hosts/{allowed.id}").status_code == 200
    assert admin_client.get(f"/hosts/{denied.id}").status_code == 403
    assert admin_client.get(f"/hosts/{allowed.id}/tokens").status_code == 200
    assert admin_client.get(f"/hosts/{denied.id}/tokens").status_code == 403

    zones_page = admin_client.get("/zones")
    assert b"one.example.com" in zones_page.data
    assert b"two.example.com" not in zones_page.data
    assert b"New zone" not in zones_page.data
    assert admin_client.get("/zones/new").status_code == 403
    assert admin_client.get("/users").status_code == 403
    assert admin_client.get("/activity").status_code == 403
    assert admin_client.get("/settings").status_code == 403
    assert b'href="/settings"' not in hosts.data

    # A crafted POST cannot place a host in an unassigned zone.
    new_page = admin_client.get("/hosts/new")
    token = csrf_token(new_page.get_data(as_text=True))
    crafted = admin_client.post(
        "/hosts/new",
        data={
            "csrf_token": token,
            "label": "evil",
            "zone_id": str(zones["two"]),
            "ttl": "60",
            "ipv4": "",
            "ipv6": "",
        },
    )
    assert crafted.status_code == 400
    assert all(host.name != "evil.two.example.com" for host in store.list_hosts())

    new_page = admin_client.get("/hosts/new")
    token = csrf_token(new_page.get_data(as_text=True))
    created = admin_client.post(
        "/hosts/new",
        data={
            "csrf_token": token,
            "label": "ok",
            "zone_id": str(zones["one"]),
            "ttl": "60",
            "ipv4": "",
            "ipv6": "",
        },
    )
    assert created.status_code == 302
    entries, _total = store.list_audit(limit=20)
    assert any(entry["actor"] == "zoneadmin" for entry in entries)


def test_user_crud_through_ui(logged_in_client, store):
    zone_id = store.create_zone(name="dyn.example.com", ns=["ns1.example.net"])
    page = logged_in_client.get("/users/new")
    assert page.status_code == 200
    token = csrf_token(page.get_data(as_text=True))
    created = logged_in_client.post(
        "/users/new",
        data={
            "csrf_token": token,
            "username": "helpdesk",
            "role": ROLE_ZONE_ADMIN,
            "zone_ids": [str(zone_id)],
            "password": "helpdesk password",
            "password2": "helpdesk password",
        },
    )
    assert created.status_code == 302
    record = store.get_user_by_username("helpdesk")
    assert record is not None and record.zone_ids == frozenset({zone_id})

    edit = logged_in_client.get(f"/users/{record.id}")
    token = csrf_token(edit.get_data(as_text=True))
    promoted = logged_in_client.post(
        f"/users/{record.id}",
        data={"csrf_token": token, "role": ROLE_ADMIN, "zone_ids": []},
    )
    assert promoted.status_code == 302
    assert store.get_user(record.id).role == ROLE_ADMIN

    password_page = logged_in_client.get(f"/users/{record.id}/password")
    token = csrf_token(password_page.get_data(as_text=True))
    reset = logged_in_client.post(
        f"/users/{record.id}/password",
        data={
            "csrf_token": token,
            "password": "replacement password",
            "password2": "replacement password",
        },
    )
    assert reset.status_code == 302

    confirm = logged_in_client.get(f"/users/{record.id}/delete")
    token = csrf_token(confirm.get_data(as_text=True))
    deleted = logged_in_client.post(
        f"/users/{record.id}/delete", data={"csrf_token": token, "confirm": "yes"}
    )
    assert deleted.status_code == 302
    assert store.get_user_by_username("helpdesk") is None


def test_user_ui_validation(logged_in_client, store):
    page = logged_in_client.get("/users/new")
    token = csrf_token(page.get_data(as_text=True))
    invalid = logged_in_client.post(
        "/users/new",
        data={
            "csrf_token": token,
            "username": "ab",
            "role": ROLE_ADMIN,
            "password": "short",
            "password2": "short",
        },
    )
    assert invalid.status_code == 400
    assert b"3-32 characters" in invalid.data
    zone_admin_without_zones = logged_in_client.post(
        "/users/new",
        data={
            "csrf_token": token,
            "username": "nozones",
            "role": ROLE_ZONE_ADMIN,
            "password": "valid password 123",
            "password2": "valid password 123",
        },
    )
    assert zone_admin_without_zones.status_code == 400
    assert b"at least one zone" in zone_admin_without_zones.data


def test_cannot_delete_own_account(logged_in_client, store):
    admin = store.get_user_by_username("admin")
    assert logged_in_client.get(f"/users/{admin.id}/delete").status_code == 400
    page = logged_in_client.get("/users")
    token = csrf_token(page.get_data(as_text=True))
    response = logged_in_client.post(
        f"/users/{admin.id}/delete",
        data={"csrf_token": token, "confirm": "yes"},
    )
    assert response.status_code == 400


def test_zone_admin_cannot_see_users_page(admin_client, store):
    zone_id = store.create_zone(name="dyn.example.com", ns=["ns1.example.net"])
    zone_admin(store, [zone_id])
    page = admin_client.get("/login")
    token = csrf_token(page.get_data(as_text=True))
    admin_client.post(
        "/login",
        data={
            "csrf_token": token,
            "username": "zoneadmin",
            "password": ZONE_ADMIN_PASSWORD,
        },
    )
    assert admin_client.get("/users").status_code == 403
    assert admin_client.get("/users/new").status_code == 403
