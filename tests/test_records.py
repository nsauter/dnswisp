"""Static DNS records, zone-scoped UI, host filters and the info page."""

from __future__ import annotations

import sqlite3
import time

import dns.message
import dns.rdatatype
import pytest

from conftest import csrf_token
from dnswisp import access
from dnswisp.access import AccessDenied
from dnswisp.auth import hash_password
from dnswisp.database import (
    _SCHEMA_V1,
    _SCHEMA_V2,
    _SCHEMA_V3,
    ROLE_ZONE_ADMIN,
    ConflictError,
    Store,
    TokenAuthError,
    ValidationError,
    canonical_record_name,
    normalize_record_values,
)
from dnswisp.dns import answer_query, build_view


def make_store(path, **kwargs) -> Store:
    store = Store(path, **kwargs)
    store.initialize()
    store.create_admin(hash_password("correct horse battery staple"))
    return store


def ask(view, name: str, rdtype: str) -> dns.message.Message:
    message = dns.message.make_query(name, rdtype)
    wire = answer_query(view, message.to_wire(), udp=True, max_payload=1232)
    assert isinstance(wire, bytes)
    return dns.message.from_wire(wire)


def login(client, username: str, password: str) -> None:
    page = client.get("/login")
    response = client.post(
        "/login",
        data={
            "csrf_token": csrf_token(page.get_data(as_text=True)),
            "username": username,
            "password": password,
        },
    )
    assert response.status_code == 302


# --- storage and validation -------------------------------------------------


def test_record_crud_serial_and_snapshot(tmp_path):
    store = make_store(tmp_path / "dnswisp.db")
    zone_id = store.create_zone(name="example.com", ns=["ns1.example.net"])
    serial = store.get_zone(zone_id).serial
    txt_id = store.create_record(
        zone_id=zone_id,
        name="_acme-challenge",
        rtype="TXT",
        ttl=60,
        values=["hello world"],
    )
    txt = store.get_record(txt_id)
    assert txt.name == "_acme-challenge.example.com"
    assert txt.values == ('"hello world"',)
    assert store.get_zone(zone_id).serial == serial + 1
    assert "_acme-challenge.example.com" in store.snapshot.static_records

    mx_id = store.create_record(zone_id=zone_id, name="@", rtype="MX", ttl=300, values=["10 mail"])
    assert store.get_record(mx_id).values == ("10 mail.example.com.",)
    store.update_record(
        txt_id,
        name="_acme-challenge",
        rtype="TXT",
        ttl=120,
        values=["replaced"],
    )
    updated = store.get_record(txt_id)
    assert updated.ttl == 120 and updated.values == ('"replaced"',)
    store.delete_record(mx_id)
    assert all(record.id != mx_id for record in store.list_records(zone_id))
    assert store.snapshot.static_records["_acme-challenge.example.com"][0].ttl == 120


def test_record_validation_and_conflicts(tmp_path):
    store = make_store(tmp_path / "dnswisp.db")
    zone_id = store.create_zone(name="example.com", ns=["ns1.example.net"])
    store.create_host(name="home.example.com", zone_id=zone_id, ipv4="203.0.113.5")

    with pytest.raises(ValidationError, match="apex"):
        store.create_record(zone_id=zone_id, name="@", rtype="CNAME", ttl=60, values=["x"])
    with pytest.raises(ValidationError, match="inside the zone"):
        store.create_record(
            zone_id=zone_id, name="www.other.example.", rtype="TXT", ttl=60, values=["x"]
        )
    with pytest.raises(ValidationError, match="dynamic host"):
        store.create_record(zone_id=zone_id, name="home", rtype="A", ttl=60, values=["203.0.113.6"])
    with pytest.raises(ValidationError, match="dynamic host"):
        store.create_record(
            zone_id=zone_id, name="home", rtype="CNAME", ttl=60, values=["example.com."]
        )
    cname_id = store.create_record(
        zone_id=zone_id, name="www", rtype="CNAME", ttl=60, values=["example.com."]
    )
    with pytest.raises(ValidationError, match="coexist"):
        store.create_record(zone_id=zone_id, name="www", rtype="TXT", ttl=60, values=["x"])
    with pytest.raises(ValidationError, match="CNAME"):
        store.create_host(name="www.example.com", zone_id=zone_id)
    with pytest.raises(ConflictError, match="already exists"):
        store.create_record(
            zone_id=zone_id, name="www", rtype="CNAME", ttl=60, values=["example.net."]
        )
    with pytest.raises(ValidationError, match="TTL"):
        store.create_record(zone_id=zone_id, name="ttl", rtype="TXT", ttl=1, values=["x"])
    with pytest.raises(ValidationError, match="invalid MX"):
        store.create_record(zone_id=zone_id, name="mx", rtype="MX", ttl=60, values=["mail"])
    # TXT at a dynamic host name is allowed; CNAME may not exist there.
    txt_id = store.create_record(
        zone_id=zone_id, name="home", rtype="TXT", ttl=60, values=["v=spf1 -all"]
    )
    assert store.get_record(txt_id).name == "home.example.com"
    assert store.get_record(cname_id).name == "www.example.com"


def test_record_name_and_value_normalization():
    assert canonical_record_name("@", "example.com") == "example.com"
    assert canonical_record_name("www", "example.com") == "www.example.com"
    assert canonical_record_name("_sip._tcp", "example.com") == "_sip._tcp.example.com"
    with pytest.raises(ValidationError):
        canonical_record_name("*.example.com", "example.com")
    assert normalize_record_values("MX", ["10 mail"], "example.com") == ("10 mail.example.com.",)
    assert normalize_record_values("TXT", ["v=spf1 -all"], "example.com") == ('"v=spf1 -all"',)
    assert normalize_record_values("TXT", ['"a" "b"'], "example.com") == ('"a" "b"',)
    with pytest.raises(ValidationError, match="exactly one"):
        normalize_record_values("CNAME", ["a", "b"], "example.com")


def test_zone_delete_cascades_records(tmp_path):
    store = make_store(tmp_path / "dnswisp.db")
    zone_id = store.create_zone(name="example.com", ns=["ns1.example.net"])
    store.create_record(zone_id=zone_id, name="@", rtype="TXT", ttl=60, values=["x"])
    store.delete_zone(zone_id)
    assert store.list_records(zone_id) == []
    assert store.snapshot.static_records == {}


def test_migrates_v2_to_v3(tmp_path):
    path = tmp_path / "dnswisp.db"
    conn = sqlite3.connect(path)
    for statement in _SCHEMA_V1:
        conn.execute(statement)
    for statement in _SCHEMA_V2:
        conn.execute(statement)
    conn.execute("PRAGMA user_version = 2")
    conn.commit()
    conn.close()
    store = Store(path)
    assert store.initialize() is False
    assert store.schema_version() == 5
    tables = {
        row[0]
        for row in sqlite3.connect(path).execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )
    }
    assert "records" in tables


# --- DNS answers ------------------------------------------------------------


def test_static_records_are_answered(store, seeded):
    zone = seeded.zone_id
    store.create_record(zone_id=zone, name="@", rtype="MX", ttl=300, values=["10 mail"])
    store.create_record(zone_id=zone, name="@", rtype="TXT", ttl=60, values=["v=spf1 -all"])
    store.create_record(
        zone_id=zone, name="@", rtype="CAA", ttl=60, values=['0 issue "letsencrypt.org"']
    )
    store.create_record(
        zone_id=zone, name="_acme-challenge", rtype="TXT", ttl=60, values=["hello world"]
    )
    store.create_record(
        zone_id=zone, name="www", rtype="CNAME", ttl=60, values=["dyn.example.com."]
    )
    store.create_record(
        zone_id=zone, name="_sip._tcp", rtype="SRV", ttl=60, values=["10 5 443 target"]
    )
    store.create_record(zone_id=zone, name="static", rtype="A", ttl=60, values=["203.0.113.9"])
    store.create_record(zone_id=zone, name="home", rtype="TXT", ttl=60, values=["router"])
    view = build_view(store.snapshot)

    assert str(ask(view, "dyn.example.com", "MX").answer[0][0]) == "10 mail.dyn.example.com."
    assert str(ask(view, "dyn.example.com", "TXT").answer[0][0]) == '"v=spf1 -all"'
    assert "letsencrypt.org" in str(ask(view, "dyn.example.com", "CAA").answer[0][0])
    assert str(ask(view, "_acme-challenge.dyn.example.com", "TXT").answer[0][0]) == (
        '"hello world"'
    )
    cname = ask(view, "www.dyn.example.com", "A")
    assert cname.answer[0].rdtype == dns.rdatatype.CNAME
    assert str(cname.answer[0][0]) == "dyn.example.com."
    assert ask(view, "www.dyn.example.com", "TXT").answer[0].rdtype == dns.rdatatype.CNAME
    assert str(ask(view, "_sip._tcp.dyn.example.com", "SRV").answer[0][0]) == (
        "10 5 443 target.dyn.example.com."
    )
    assert str(ask(view, "static.dyn.example.com", "A").answer[0][0]) == "203.0.113.9"
    assert str(ask(view, "home.dyn.example.com", "A").answer[0][0]) == "203.0.113.5"
    assert str(ask(view, "home.dyn.example.com", "TXT").answer[0][0]) == '"router"'
    assert ask(view, "home.dyn.example.com", "MX").rcode() == 0
    assert ask(view, "home.dyn.example.com", "MX").answer == []
    assert ask(view, "missing.dyn.example.com", "TXT").rcode() == 3


# --- UI, scope and filters --------------------------------------------------


def test_record_ui_lifecycle(logged_in_client, seeded):
    zone = seeded.zone_id
    page = logged_in_client.get(f"/zones/{zone}/records/new")
    token = csrf_token(page.get_data(as_text=True))
    created = logged_in_client.post(
        f"/zones/{zone}/records/new",
        data={
            "csrf_token": token,
            "name": "@",
            "rtype": "TXT",
            "ttl": "60",
            "values": "v=spf1 -all",
        },
    )
    assert created.status_code == 302
    listing = logged_in_client.get(f"/zones/{zone}/records")
    assert b"v=spf1 -all" in listing.data
    record = seeded.store.list_records(zone)[0]
    edit = logged_in_client.get(f"/records/{record.id}")
    token = csrf_token(edit.get_data(as_text=True))
    changed = logged_in_client.post(
        f"/records/{record.id}",
        data={
            "csrf_token": token,
            "name": "@",
            "rtype": "TXT",
            "ttl": "120",
            "values": "updated",
        },
    )
    assert changed.status_code == 302
    assert seeded.store.get_record(record.id).values == ('"updated"',)
    confirm = logged_in_client.get(f"/records/{record.id}/delete")
    token = csrf_token(confirm.get_data(as_text=True))
    deleted = logged_in_client.post(
        f"/records/{record.id}/delete", data={"csrf_token": token, "confirm": "yes"}
    )
    assert deleted.status_code == 302
    assert seeded.store.list_records(zone) == []


def test_record_ui_validation(logged_in_client, seeded):
    page = logged_in_client.get(f"/zones/{seeded.zone_id}/records/new")
    token = csrf_token(page.get_data(as_text=True))
    invalid = logged_in_client.post(
        f"/zones/{seeded.zone_id}/records/new",
        data={
            "csrf_token": token,
            "name": "@",
            "rtype": "CNAME",
            "ttl": "60",
            "values": "example.com.",
        },
    )
    assert invalid.status_code == 400
    assert b"apex" in invalid.data


def test_zone_admin_record_scope(store, seeded, admin_app):
    other_zone = store.create_zone(name="other.example.com", ns=["ns1.example.net"])
    user_id = store.create_user(
        username="zoneadmin",
        password_hash=hash_password("zone admin password"),
        role=ROLE_ZONE_ADMIN,
        zone_ids=[seeded.zone_id],
        actor="admin",
    )
    principal = store.principal(user_id)
    assert principal is not None
    access.list_records(store, principal, seeded.zone_id)
    with pytest.raises(AccessDenied):
        access.list_records(store, principal, other_zone)
    access.create_record(
        store,
        principal,
        seeded.zone_id,
        name="txt",
        rtype="TXT",
        ttl=60,
        values=["ok"],
    )
    with pytest.raises(AccessDenied):
        access.create_record(
            store,
            principal,
            other_zone,
            name="txt",
            rtype="TXT",
            ttl=60,
            values=["no"],
        )
    foreign_record = store.create_record(
        zone_id=other_zone, name="foreign", rtype="TXT", ttl=60, values=["x"]
    )
    with pytest.raises(AccessDenied):
        access.update_record(
            store,
            principal,
            foreign_record,
            name="foreign",
            rtype="TXT",
            ttl=60,
            values=["y"],
        )

    client = admin_app.test_client()
    login(client, "zoneadmin", "zone admin password")
    assert client.get(f"/zones/{seeded.zone_id}/records").status_code == 200
    assert client.get(f"/zones/{other_zone}/records").status_code == 403
    assert client.get("/users").status_code == 403
    overview = client.get("/records", follow_redirects=True)
    assert overview.status_code == 200
    assert b"other.example.com" not in overview.data
    assert client.get(f"/records?zone={other_zone}", follow_redirects=True).status_code == 403
    chooser = client.get("/records/new")
    assert chooser.status_code == 302
    assert f"/zones/{seeded.zone_id}/records/new" in chooser.headers["Location"]
    page = client.get(f"/zones/{seeded.zone_id}/records/new")
    token = csrf_token(page.get_data(as_text=True))
    allowed = client.post(
        f"/zones/{seeded.zone_id}/records/new",
        data={
            "csrf_token": token,
            "name": "allowed",
            "rtype": "TXT",
            "ttl": "60",
            "values": "yes",
        },
    )
    assert allowed.status_code == 302
    assert (
        client.post(
            f"/zones/{other_zone}/records/new",
            data={
                "csrf_token": token,
                "name": "x",
                "rtype": "TXT",
                "ttl": "60",
                "values": "x",
            },
        ).status_code
        == 403
    )


def test_host_filters_and_zone_scope(logged_in_client, seeded):
    store = seeded.store
    other_host = store.create_host(
        name="other.dyn.example.com", zone_id=seeded.zone_id, ipv4="203.0.113.6"
    )
    other_zone = store.create_zone(name="other.example.com", ns=["ns1.example.net"])
    store.create_host(name="x.other.example.com", zone_id=other_zone, ipv4="203.0.113.7")

    page = logged_in_client.get("/hosts?q=HOME")
    assert b"home.dyn.example.com" in page.data
    assert b"other.dyn.example.com" not in page.data
    page = logged_in_client.get("/hosts?q=203.0.113.5")
    assert b"home.dyn.example.com" in page.data
    assert b"other.dyn.example.com" not in page.data
    page = logged_in_client.get(f"/hosts?zone={other_zone}")
    assert b"x.other.example.com" in page.data
    assert b"home.dyn.example.com" not in page.data
    assert logged_in_client.get("/hosts?zone=9999").status_code == 403
    page = logged_in_client.get("/hosts?updated=never")
    assert b"home.dyn.example.com" in page.data and b"x.other.example.com" in page.data
    page = logged_in_client.get("/hosts?updated=1d")
    assert b"home.dyn.example.com" not in page.data
    assert b"No DNS entries match" in page.data
    assert logged_in_client.get("/hosts?q=nope").status_code == 200
    assert b"No DNS entries match" in logged_in_client.get("/hosts?q=nope").data

    store.apply_update(
        token_id=seeded.token_id,
        secret=seeded.secret,
        hostname=seeded.hostname,
        ipv4="203.0.113.8",
    )
    page = logged_in_client.get("/hosts?updated=1d")
    assert b"home.dyn.example.com" in page.data
    page = logged_in_client.get("/hosts?updated=never")
    assert b"home.dyn.example.com" not in page.data
    assert b"x.other.example.com" in page.data
    page = logged_in_client.get("/hosts?updated=stale")
    assert b"home.dyn.example.com" not in page.data
    assert b"x.other.example.com" in page.data
    assert other_host > 0


def test_info_page_is_scoped(logged_in_client, seeded, admin_app):
    page = logged_in_client.get("/info")
    assert page.status_code == 200
    assert b"dnswisp" in page.data
    assert b"Database file" in page.data
    assert b"Schema" in page.data
    assert b"Python" in page.data
    user_form = logged_in_client.get("/users/new")
    assert b"data-zone-assignment" in user_form.data

    store = seeded.store
    store.create_user(
        username="zoneadmin",
        password_hash=hash_password("zone admin password"),
        role=ROLE_ZONE_ADMIN,
        zone_ids=[seeded.zone_id],
        actor="admin",
    )
    client = admin_app.test_client()
    login(client, "zoneadmin", "zone admin password")
    page = client.get("/info")
    assert page.status_code == 200
    assert b"Runtime" in page.data
    assert b"Database file" not in page.data
    assert b"Audit entries" not in page.data


def test_type_specific_record_forms(logged_in_client, seeded):
    zone = seeded.zone_id

    page = logged_in_client.get(f"/zones/{zone}/records/new?rtype=MX")
    html = page.get_data(as_text=True)
    assert 'name="mx_priority"' in html and 'name="mx_host"' in html
    token = csrf_token(html)
    created = logged_in_client.post(
        f"/zones/{zone}/records/new",
        data={
            "csrf_token": token,
            "rtype": "MX",
            "name": "@",
            "ttl": "60",
            "mx_priority": "10",
            "mx_host": "mail",
            "extra_values": "20 mail2",
        },
    )
    assert created.status_code == 302
    mx = next(record for record in seeded.store.list_records(zone) if record.rtype == "MX")
    assert mx.values == ("10 mail.dyn.example.com.", "20 mail2.dyn.example.com.")
    edit = logged_in_client.get(f"/records/{mx.id}")
    assert 'name="mx_priority"' in edit.get_data(as_text=True)
    token = csrf_token(edit.get_data(as_text=True))
    changed = logged_in_client.post(
        f"/records/{mx.id}",
        data={
            "csrf_token": token,
            "rtype": "MX",
            "name": "@",
            "ttl": "120",
            "mx_priority": "5",
            "mx_host": "mx1",
            "extra_values": "",
        },
    )
    assert changed.status_code == 302
    assert seeded.store.get_record(mx.id).values == ("5 mx1.dyn.example.com.",)

    page = logged_in_client.get(f"/zones/{zone}/records/new?rtype=SRV")
    html = page.get_data(as_text=True)
    assert 'name="srv_priority"' in html and 'name="srv_target"' in html
    token = csrf_token(html)
    assert (
        logged_in_client.post(
            f"/zones/{zone}/records/new",
            data={
                "csrf_token": token,
                "rtype": "SRV",
                "name": "_sip._tcp",
                "ttl": "60",
                "srv_priority": "10",
                "srv_weight": "5",
                "srv_port": "443",
                "srv_target": "target",
            },
        ).status_code
        == 302
    )
    srv = next(record for record in seeded.store.list_records(zone) if record.rtype == "SRV")
    assert srv.values == ("10 5 443 target.dyn.example.com.",)

    page = logged_in_client.get(f"/zones/{zone}/records/new?rtype=CNAME")
    html = page.get_data(as_text=True)
    assert 'name="target"' in html
    token = csrf_token(html)
    assert (
        logged_in_client.post(
            f"/zones/{zone}/records/new",
            data={
                "csrf_token": token,
                "rtype": "CNAME",
                "name": "www",
                "ttl": "60",
                "target": "dyn.example.com.",
            },
        ).status_code
        == 302
    )
    cname = next(record for record in seeded.store.list_records(zone) if record.rtype == "CNAME")
    assert cname.values == ("dyn.example.com.",)

    page = logged_in_client.get(f"/zones/{zone}/records/new?rtype=CAA")
    html = page.get_data(as_text=True)
    assert 'name="caa_flags"' in html and 'name="caa_tag"' in html
    token = csrf_token(html)
    assert (
        logged_in_client.post(
            f"/zones/{zone}/records/new",
            data={
                "csrf_token": token,
                "rtype": "CAA",
                "name": "@",
                "ttl": "60",
                "caa_flags": "0",
                "caa_tag": "issue",
                "caa_value": '"letsencrypt.org"',
            },
        ).status_code
        == 302
    )
    caa = next(record for record in seeded.store.list_records(zone) if record.rtype == "CAA")
    assert caa.values == ('0 issue "letsencrypt.org"',)


def test_records_overview_and_zone_chooser(logged_in_client, seeded):
    zone = seeded.zone_id
    seeded.store.create_record(zone_id=zone, name="only-dyn", rtype="TXT", ttl=60, values=["hello"])
    page = logged_in_client.get("/records", follow_redirects=True)
    assert page.status_code == 200
    assert b"dyn.example.com" in page.data and b"TXT" in page.data

    # One visible zone: the generic chooser redirects straight to its form.
    response = logged_in_client.get("/records/new")
    assert response.status_code == 302
    assert f"/zones/{zone}/records/new" in response.headers["Location"]

    other = seeded.store.create_zone(name="other.example.com", ns=["ns1.example.net"])
    seeded.store.create_record(
        zone_id=other, name="only-other", rtype="TXT", ttl=60, values=["other"]
    )
    page = logged_in_client.get("/records/new")
    assert page.status_code == 200
    assert b"dyn.example.com" in page.data and b"other.example.com" in page.data
    page = logged_in_client.get(f"/records?zone={other}", follow_redirects=True)
    assert b"only-other.other.example.com" in page.data
    assert b"only-dyn.dyn.example.com" not in page.data
    assert logged_in_client.get("/records?zone=9999", follow_redirects=True).status_code == 403


def test_unified_dns_table_and_source_filter(logged_in_client, seeded):
    zone = seeded.zone_id
    record_id = seeded.store.create_record(
        zone_id=zone, name="txt-entry", rtype="TXT", ttl=60, values=["hello"]
    )
    page = logged_in_client.get("/hosts")
    assert b"home.dyn.example.com" in page.data
    assert b"txt-entry.dyn.example.com" in page.data
    assert b"dynamic-mark" in page.data
    assert b"Static" not in page.data
    assert f"/records/{record_id}".encode() in page.data
    assert b"/hosts/" in page.data and b"/tokens" in page.data

    no_token = seeded.store.create_host(
        name="no-token.dyn.example.com", zone_id=zone, ipv4="203.0.113.9"
    )
    assert no_token
    dynamic = logged_in_client.get("/hosts?source=dynamic")
    assert b"home.dyn.example.com" in dynamic.data
    assert b"txt-entry.dyn.example.com" not in dynamic.data
    assert b"no-token.dyn.example.com" not in dynamic.data

    static = logged_in_client.get("/hosts?source=static")
    assert b"txt-entry.dyn.example.com" in static.data
    assert b"no-token.dyn.example.com" in static.data
    assert b"home.dyn.example.com" not in static.data

    typed = logged_in_client.get("/hosts?q=TXT")
    assert b"txt-entry.dyn.example.com" in typed.data
    assert b"home.dyn.example.com" not in typed.data

    stale = logged_in_client.get("/hosts?updated=never")
    assert b"txt-entry.dyn.example.com" not in stale.data

    redirect = logged_in_client.get("/records")
    assert redirect.status_code == 302
    assert "source=static" in redirect.headers["Location"]


def test_new_entry_form(logged_in_client, seeded):
    page = logged_in_client.get("/new")
    assert page.status_code == 200
    assert b'name="zone_id"' in page.data
    assert b"type-picker" in page.data
    assert b'name="create_token"' in page.data
    assert b"Create entry" in page.data


def test_new_entry_static_record(logged_in_client, seeded):
    page = logged_in_client.get("/new")
    token = csrf_token(page.get_data(as_text=True))
    response = logged_in_client.post(
        "/new",
        data={
            "csrf_token": token,
            "zone_id": str(seeded.zone_id),
            "name": "new-static",
            "rtype": "TXT",
            "ttl": "60",
            "values": "hello",
        },
    )
    assert response.status_code == 302
    assert "source=static" in response.headers["Location"]
    record = next(
        item
        for item in seeded.store.list_records(seeded.zone_id)
        if item.name == "new-static.dyn.example.com"
    )
    assert record.values == ('"hello"',)


def test_new_entry_dynamic_host_token(logged_in_client, seeded):
    page = logged_in_client.get("/new")
    token = csrf_token(page.get_data(as_text=True))
    response = logged_in_client.post(
        "/new",
        data={
            "csrf_token": token,
            "zone_id": str(seeded.zone_id),
            "name": "new-dynamic",
            "rtype": "A",
            "ttl": "60",
            "values": "203.0.113.55",
            "create_token": "yes",
        },
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert b"/nic/update" in response.data
    host = next(
        item for item in seeded.store.list_hosts() if item.name == "new-dynamic.dyn.example.com"
    )
    assert seeded.store.count_active_tokens(host.id) == 1


def test_new_entry_record_token(logged_in_client, seeded):
    page = logged_in_client.get("/new")
    token = csrf_token(page.get_data(as_text=True))
    response = logged_in_client.post(
        "/new",
        data={
            "csrf_token": token,
            "zone_id": str(seeded.zone_id),
            "name": "mail",
            "rtype": "MX",
            "ttl": "60",
            "mx_priority": "10",
            "mx_host": "mail",
            "create_token": "yes",
        },
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert b"/api/v1/record" in response.data
    record = next(
        item
        for item in seeded.store.list_records(seeded.zone_id)
        if item.name == "mail.dyn.example.com"
    )
    assert seeded.store.count_active_record_tokens(record.id) == 1


def test_new_entry_token_validation(logged_in_client, seeded):
    page = logged_in_client.get("/new")
    token = csrf_token(page.get_data(as_text=True))
    response = logged_in_client.post(
        "/new",
        data={
            "csrf_token": token,
            "zone_id": str(seeded.zone_id),
            "name": "multi",
            "rtype": "A",
            "ttl": "60",
            "values": "203.0.113.1\n203.0.113.2",
            "create_token": "yes",
        },
    )
    assert response.status_code == 400
    assert b"at most one address" in response.data


def test_new_entry_dynamic_host_without_address(logged_in_client, seeded):
    page = logged_in_client.get("/new")
    token = csrf_token(page.get_data(as_text=True))
    response = logged_in_client.post(
        "/new",
        data={
            "csrf_token": token,
            "zone_id": str(seeded.zone_id),
            "name": "no-ip",
            "rtype": "A",
            "ttl": "60",
            "values": "",
            "create_token": "yes",
        },
        follow_redirects=True,
    )
    assert response.status_code == 200
    host = next(item for item in seeded.store.list_hosts() if item.name == "no-ip.dyn.example.com")
    assert host.ipv4 is None and host.ipv6 is None
    assert seeded.store.count_active_tokens(host.id) == 1


def test_new_entry_ip_inputs_not_textarea(logged_in_client, seeded):
    page = logged_in_client.get("/new?rtype=A")
    html = page.get_data(as_text=True)
    assert "data-ip-list" in html
    assert 'name="values"' in html
    assert "One value per line" not in html


def test_new_entry_static_a_without_address_is_rejected(logged_in_client, seeded):
    page = logged_in_client.get("/new")
    token = csrf_token(page.get_data(as_text=True))
    response = logged_in_client.post(
        "/new",
        data={
            "csrf_token": token,
            "zone_id": str(seeded.zone_id),
            "name": "static-no-ip",
            "rtype": "A",
            "ttl": "60",
            "values": "",
        },
    )
    assert response.status_code == 400
    assert b"at least one record value" in response.data


def test_new_entry_dynamic_apex_is_rejected(logged_in_client, seeded):
    page = logged_in_client.get("/new")
    token = csrf_token(page.get_data(as_text=True))
    response = logged_in_client.post(
        "/new",
        data={
            "csrf_token": token,
            "zone_id": str(seeded.zone_id),
            "name": "@",
            "rtype": "A",
            "ttl": "60",
            "values": "203.0.113.1",
            "create_token": "yes",
        },
    )
    assert response.status_code == 400


def test_migrates_v3_tokens_to_record_target(tmp_path):
    path = tmp_path / "dnswisp.db"
    conn = sqlite3.connect(path)
    for statement in _SCHEMA_V1:
        conn.execute(statement)
    for statement in _SCHEMA_V2:
        conn.execute(statement)
    for statement in _SCHEMA_V3:
        conn.execute(statement)
    conn.execute("PRAGMA user_version = 3")
    now = time.time()
    conn.execute(
        "INSERT INTO zones (name, ns, soa_mname, soa_rname, serial, refresh, "
        "retry, expire, default_ttl, negative_ttl, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "example.com",
            '["ns1.example.net"]',
            "ns1.example.net",
            "hostmaster.example.com",
            1,
            3600,
            600,
            604800,
            60,
            60,
            now,
            now,
        ),
    )
    conn.execute(
        "INSERT INTO hosts (zone_id, name, ipv4, ipv6, ttl, last_checkin, "
        "last_change, created_at, updated_at) VALUES (1, ?, ?, NULL, 60, NULL, ?, ?, ?)",
        ("home.example.com", "203.0.113.5", now, now, now),
    )
    conn.execute(
        "INSERT INTO tokens (id, host_id, digest, created_at) VALUES (?, 1, ?, ?)",
        ("token1234567890", "digest", now),
    )
    conn.commit()
    conn.close()
    store = Store(path)
    assert store.initialize() is False
    assert store.schema_version() == 5
    token = store.get_token("token1234567890")
    assert token is not None and token.host_id == 1 and token.record_id is None


def test_record_tokens_update_rotate_and_revoke(tmp_path):
    store = make_store(tmp_path / "dnswisp.db")
    zone_id = store.create_zone(name="example.com", ns=["ns1.example.net"])
    record_id = store.create_record(
        zone_id=zone_id, name="@", rtype="MX", ttl=60, values=["10 mail"]
    )
    token, secret = store.create_record_token(record_id)
    assert token.host_id is None and token.record_id == record_id
    assert store.list_record_tokens(record_id)[0].id == token.id
    assert store.count_active_record_tokens(record_id) == 1
    assert store.active_record_token_counts() == {record_id: 1}
    outcome = store.apply_record_update(token_id=token.id, secret=secret, values=["20 mail2"])
    assert outcome.status == "good" and outcome.rtype == "MX"
    assert store.get_record(record_id).values == ("20 mail2.example.com.",)
    assert store.snapshot.static_records["example.com"][0].values == ("20 mail2.example.com.",)
    again = store.apply_record_update(token_id=token.id, secret=secret, values=["20 mail2"])
    assert again.status == "nochg"
    new_secret = store.rotate_token(token.id)
    with pytest.raises(TokenAuthError):
        store.apply_record_update(token_id=token.id, secret=secret, values=["30 mail3"])
    assert (
        store.apply_record_update(token_id=token.id, secret=new_secret, values=["30 mail3"]).status
        == "good"
    )
    store.revoke_token(token.id)
    with pytest.raises(TokenAuthError):
        store.apply_record_update(token_id=token.id, secret=new_secret, values=["40 mail4"])


def test_record_and_host_tokens_are_not_interchangeable(seeded):
    record_id = seeded.store.create_record(
        zone_id=seeded.zone_id, name="@", rtype="TXT", ttl=60, values=["hello"]
    )
    record_token, record_secret = seeded.store.create_record_token(record_id)
    with pytest.raises(TokenAuthError):
        seeded.store.apply_update(
            token_id=record_token.id,
            secret=record_secret,
            hostname=seeded.hostname,
            ipv4="203.0.113.9",
        )
    with pytest.raises(TokenAuthError):
        seeded.store.apply_record_update(
            token_id=seeded.token_id,
            secret=seeded.secret,
            values=["changed"],
        )


def test_record_token_cascade_on_record_delete(tmp_path):
    store = make_store(tmp_path / "dnswisp.db")
    zone_id = store.create_zone(name="example.com", ns=["ns1.example.net"])
    record_id = store.create_record(
        zone_id=zone_id, name="txt", rtype="TXT", ttl=60, values=["hello"]
    )
    token, _ = store.create_record_token(record_id)
    store.delete_record(record_id)
    assert store.get_token(token.id) is None


def test_record_token_ui_and_zone_scope(logged_in_client, seeded, admin_app):
    record_id = seeded.store.create_record(
        zone_id=seeded.zone_id, name="tokenized", rtype="TXT", ttl=60, values=["hello"]
    )
    page = logged_in_client.get(f"/records/{record_id}/tokens")
    assert page.status_code == 200
    assert b"No tokens yet" in page.data
    token = csrf_token(page.get_data(as_text=True))
    created = logged_in_client.post(
        f"/records/{record_id}/tokens/new",
        data={"csrf_token": token},
        follow_redirects=True,
    )
    assert created.status_code == 200
    assert b"Record token created" in created.data
    assert b"/api/v1/record" in created.data
    assert b"token-id" in created.data and b"token-secret" in created.data
    record_tokens = seeded.store.list_record_tokens(record_id)
    assert len(record_tokens) == 1
    hosts = logged_in_client.get("/hosts")
    assert hosts.data.count(b"dynamic-mark") >= 2
    dynamic = logged_in_client.get("/hosts?source=dynamic")
    assert b"tokenized.dyn.example.com" in dynamic.data
    static = logged_in_client.get("/hosts?source=static")
    assert b"tokenized.dyn.example.com" not in static.data

    rotated = logged_in_client.post(
        f"/tokens/{record_tokens[0].id}/rotate",
        data={"csrf_token": csrf_token(created.get_data(as_text=True))},
        follow_redirects=True,
    )
    assert rotated.status_code == 200
    assert b"Record token created" in rotated.data
    revoked = logged_in_client.post(
        f"/tokens/{record_tokens[0].id}/revoke",
        data={"csrf_token": csrf_token(rotated.get_data(as_text=True))},
        follow_redirects=True,
    )
    assert revoked.status_code == 200
    assert seeded.store.list_record_tokens(record_id)[0].revoked_at is not None

    other_zone = seeded.store.create_zone(name="other.example.com", ns=["ns1.example.net"])
    other_record = seeded.store.create_record(
        zone_id=other_zone, name="other", rtype="TXT", ttl=60, values=["x"]
    )
    seeded.store.create_user(
        username="zoneadmin",
        password_hash=hash_password("zone admin password"),
        role=ROLE_ZONE_ADMIN,
        zone_ids=[seeded.zone_id],
        actor="admin",
    )
    client = admin_app.test_client()
    login(client, "zoneadmin", "zone admin password")
    assert client.get(f"/records/{record_id}/tokens").status_code == 200
    assert client.get(f"/records/{other_record}/tokens").status_code == 403
