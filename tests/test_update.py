"""Public update API: authentication, scope, semantics and HTTP hardening."""

from __future__ import annotations

import copy
import json
import logging

import pytest

from conftest import basic_auth
from dnswisp.auth import RateLimiter
from dnswisp.config import parse_config
from dnswisp.update import create_app


def nic(client, query, auth=None, headers=None, method="GET"):
    merged = dict(headers or {})
    if auth is not None:
        merged["Authorization"] = basic_auth(*auth)
    return client.open(f"/nic/update?{query}", method=method, headers=merged)


def status(client, auth=None):
    headers = {}
    if auth is not None:
        headers["Authorization"] = f"Bearer {auth[0]}.{auth[1]}"
    return client.get("/api/v1/status", headers=headers)


def json_update(
    client, payload, auth=None, headers=None, raw=None, content_type="application/json"
):
    merged = dict(headers or {})
    if auth is not None:
        merged["Authorization"] = f"Bearer {auth[0]}.{auth[1]}"
    body = raw if raw is not None else json.dumps(payload)
    return client.post("/api/v1/update", data=body, headers=merged, content_type=content_type)


def json_record_update(
    client, payload, auth=None, headers=None, raw=None, content_type="application/json"
):
    merged = dict(headers or {})
    if auth is not None:
        merged["Authorization"] = f"Bearer {auth[0]}.{auth[1]}"
    body = raw if raw is not None else json.dumps(payload)
    return client.post("/api/v1/record", data=body, headers=merged, content_type=content_type)


def build_app(store, config_data, **update_overrides):
    data = copy.deepcopy(config_data)
    data["update"].update(update_overrides)
    app = create_app(store, parse_config(data))
    app.config.update(TESTING=True)
    return app


# --- DynDNS2 endpoint -------------------------------------------------------


def test_good_and_nochg(update_client, seeded):
    response = nic(
        update_client,
        f"hostname={seeded.hostname}&myip=198.51.100.7",
        auth=(seeded.token_id, seeded.secret),
    )
    assert response.status_code == 200
    assert response.get_data(as_text=True) == "good 198.51.100.7\n"
    assert response.mimetype == "text/plain"
    assert response.headers["Cache-Control"] == "no-store"
    assert "Access-Control-Allow-Origin" not in response.headers
    again = nic(
        update_client,
        f"hostname={seeded.hostname}&myip=198.51.100.7",
        auth=(seeded.token_id, seeded.secret),
    )
    assert again.get_data(as_text=True) == "nochg 198.51.100.7\n"
    assert seeded.store.get_host(seeded.host_id).ipv4 == "198.51.100.7"


def test_status_reports_checkin_and_change(update_client, seeded):
    initial = status(update_client, (seeded.token_id, seeded.secret))
    assert initial.status_code == 200
    initial_body = initial.get_json()
    assert initial_body["status"] == "ok"
    assert initial_body["hostname"] == seeded.hostname
    assert initial_body["last_checkin"] is None
    last_change = initial_body["last_change"]
    assert last_change is not None

    # A no-op update still records the check-in but does not move last_change.
    response = nic(
        update_client,
        f"hostname={seeded.hostname}&myip=203.0.113.5",
        auth=(seeded.token_id, seeded.secret),
    )
    assert response.get_data(as_text=True) == "nochg 203.0.113.5\n"
    checked = status(update_client, (seeded.token_id, seeded.secret)).get_json()
    assert checked["last_checkin"] is not None
    assert checked["last_change"] == last_change

    # An address change moves both timestamps.
    nic(
        update_client,
        f"hostname={seeded.hostname}&myip=203.0.113.60",
        auth=(seeded.token_id, seeded.secret),
    )
    changed = status(update_client, (seeded.token_id, seeded.secret)).get_json()
    assert changed["ipv4"] == "203.0.113.60"
    assert changed["last_checkin"] is not None
    assert changed["last_change"] is not None
    assert changed["last_change"] >= last_change


def test_status_auth_errors(update_client, seeded):
    assert status(update_client).status_code == 401
    assert status(update_client, (seeded.token_id, "A" * 43)).status_code == 401
    seeded.store.revoke_token(seeded.token_id)
    assert status(update_client, (seeded.token_id, seeded.secret)).status_code == 401


def test_hostname_is_canonicalized(update_client, seeded):
    response = nic(
        update_client,
        "hostname=HOME.Dyn.Example.COM.&myip=198.51.100.8",
        auth=(seeded.token_id, seeded.secret),
    )
    assert response.status_code == 200
    assert seeded.store.get_host(seeded.host_id).ipv4 == "198.51.100.8"


def test_dual_stack_dyndns(update_client, seeded):
    response = nic(
        update_client,
        f"hostname={seeded.hostname}&myip=198.51.100.9&myipv6=2001:db8::9",
        auth=(seeded.token_id, seeded.secret),
    )
    assert response.get_data(as_text=True) == "good 198.51.100.9 2001:db8::9\n"
    record = seeded.store.get_host(seeded.host_id)
    assert record.ipv4 == "198.51.100.9" and record.ipv6 == "2001:db8::9"


def test_ipv6_only_update(update_client, seeded):
    response = nic(
        update_client,
        f"hostname={seeded.hostname}&myip=2001:db8::10",
        auth=(seeded.token_id, seeded.secret),
    )
    assert response.get_data(as_text=True) == "good 2001:db8::10\n"
    record = seeded.store.get_host(seeded.host_id)
    assert record.ipv6 == "2001:db8::10" and record.ipv4 == "203.0.113.5"


def test_badauth_challenge(update_client, seeded):
    response = nic(update_client, f"hostname={seeded.hostname}&myip=198.51.100.7")
    assert response.status_code == 401
    assert response.get_data(as_text=True) == "badauth\n"
    assert response.headers["WWW-Authenticate"].startswith("Basic realm=")
    wrong = nic(
        update_client,
        f"hostname={seeded.hostname}&myip=198.51.100.7",
        auth=(seeded.token_id, "A" * 43),
    )
    assert wrong.status_code == 401
    unknown = nic(
        update_client,
        f"hostname={seeded.hostname}&myip=198.51.100.7",
        auth=("0" * 16, seeded.secret),
    )
    assert unknown.status_code == 401
    malformed = nic(
        update_client,
        f"hostname={seeded.hostname}&myip=198.51.100.7",
        headers={"Authorization": "Basic not-base64"},
    )
    assert malformed.status_code == 401
    seeded.store.revoke_token(seeded.token_id)
    revoked = nic(
        update_client,
        f"hostname={seeded.hostname}&myip=198.51.100.7",
        auth=(seeded.token_id, seeded.secret),
    )
    assert revoked.status_code == 401


def test_nohost_and_notfqdn(update_client, seeded, store):
    other = store.create_host(name="other.dyn.example.com", zone_id=seeded.zone_id)
    other_token, other_secret = store.create_token(other)
    response = nic(
        update_client,
        f"hostname={seeded.hostname}&myip=198.51.100.7",
        auth=(other_token.id, other_secret),
    )
    assert response.status_code == 404
    assert response.get_data(as_text=True) == "nohost\n"
    unknown = nic(
        update_client,
        "hostname=missing.dyn.example.com&myip=198.51.100.7",
        auth=(seeded.token_id, seeded.secret),
    )
    assert unknown.status_code == 404
    invalid = nic(
        update_client,
        "hostname=bad%20host!&myip=198.51.100.7",
        auth=(seeded.token_id, seeded.secret),
    )
    assert invalid.status_code == 400
    assert invalid.get_data(as_text=True) == "notfqdn\n"


@pytest.mark.parametrize(
    "query",
    [
        "hostname=home.dyn.example.com&hostname=home.dyn.example.com&myip=198.51.100.7",
        "hostname=home.dyn.example.com&myip=198.51.100.7&myip=198.51.100.8",
        "hostname=home.dyn.example.com&myip=198.51.100.7&unknown=1",
        "hostname=home.dyn.example.com&myip=",
        "hostname=home.dyn.example.com&myip=not-an-ip",
        "hostname=home.dyn.example.com&myip=2001:db8::1&myipv6=2001:db8::2",
        "hostname=home.dyn.example.com&myip=198.51.100.7&myipv6=198.51.100.8",
        "hostname=home.dyn.example.com&myipv6=2001:db8::1&myipv6=2001:db8::2",
        "myip=198.51.100.7",
        "hostname=&myip=198.51.100.7",
    ],
)
def test_malformed_requests_are_rejected(update_client, seeded, query):
    response = nic(update_client, query, auth=(seeded.token_id, seeded.secret))
    assert response.status_code == 400
    assert response.get_data(as_text=True) in {"badagent\n", "notfqdn\n"}
    assert seeded.store.get_host(seeded.host_id).ipv4 == "203.0.113.5"


@pytest.mark.parametrize(
    "address", ["127.0.0.1", "0.0.0.0", "169.254.1.1", "224.0.0.1", "fe80::1", "::1"]
)
def test_blocked_addresses(update_client, seeded, address):
    response = nic(
        update_client,
        f"hostname={seeded.hostname}&myip={address}",
        auth=(seeded.token_id, seeded.secret),
    )
    assert response.status_code == 400
    assert seeded.store.get_host(seeded.host_id).ipv4 == "203.0.113.5"


def test_private_addresses_need_opt_in(store, config_data, seeded):
    app = build_app(store, config_data)
    client = app.test_client()
    response = nic(
        client,
        f"hostname={seeded.hostname}&myip=192.168.1.10",
        auth=(seeded.token_id, seeded.secret),
    )
    assert response.status_code == 400
    open_app = build_app(store, config_data, allow_private_addresses=True)
    response = nic(
        open_app.test_client(),
        f"hostname={seeded.hostname}&myip=192.168.1.10",
        auth=(seeded.token_id, seeded.secret),
    )
    assert response.status_code == 200
    response = nic(
        open_app.test_client(),
        f"hostname={seeded.hostname}&myip=fd00::10",
        auth=(seeded.token_id, seeded.secret),
    )
    assert response.status_code == 200
    response = nic(
        open_app.test_client(),
        f"hostname={seeded.hostname}&myip=fe80::10",
        auth=(seeded.token_id, seeded.secret),
    )
    assert response.status_code == 400


def test_peer_ip_detection(store, config_data, seeded):
    disabled = build_app(store, config_data).test_client()
    response = nic(
        disabled,
        f"hostname={seeded.hostname}",
        auth=(seeded.token_id, seeded.secret),
        headers={"X-Forwarded-For": "198.51.100.20"},
    )
    assert response.status_code == 400
    enabled_app = build_app(store, config_data, allow_peer_ip_detection=True)
    enabled = enabled_app.test_client()
    response = enabled.get(
        f"/nic/update?hostname={seeded.hostname}",
        headers={"Authorization": basic_auth(seeded.token_id, seeded.secret)},
        environ_base={"REMOTE_ADDR": "203.0.113.20"},
    )
    assert response.status_code == 200
    assert response.get_data(as_text=True) == "good 203.0.113.20\n"
    # Forwarding headers from an untrusted peer are ignored.
    response = enabled.get(
        f"/nic/update?hostname={seeded.hostname}",
        headers={
            "Authorization": basic_auth(seeded.token_id, seeded.secret),
            "X-Forwarded-For": "198.51.100.99",
        },
        environ_base={"REMOTE_ADDR": "203.0.113.21"},
    )
    assert response.get_data(as_text=True) == "good 203.0.113.21\n"


def test_runtime_settings_override_peer_and_private(store, config_data, seeded):
    store.set_settings(
        {"allow_peer_ip_detection": "true", "allow_private_addresses": "true"},
        actor="admin",
    )
    client = build_app(store, config_data).test_client()
    response = client.get(
        f"/nic/update?hostname={seeded.hostname}",
        headers={"Authorization": basic_auth(seeded.token_id, seeded.secret)},
        environ_base={"REMOTE_ADDR": "203.0.113.30"},
    )
    assert response.status_code == 200
    assert response.get_data(as_text=True) == "good 203.0.113.30\n"
    response = nic(
        client,
        f"hostname={seeded.hostname}&myip=192.168.1.20",
        auth=(seeded.token_id, seeded.secret),
    )
    assert response.status_code == 200
    assert seeded.store.get_host(seeded.host_id).ipv4 == "192.168.1.20"
    for placeholder in ("", "%3Cipaddr%3E"):
        response = client.get(
            f"/nic/update?hostname={seeded.hostname}&myip={placeholder}",
            headers={"Authorization": basic_auth(seeded.token_id, seeded.secret)},
            environ_base={"REMOTE_ADDR": "203.0.113.30"},
        )
        assert response.status_code == 200, placeholder
    assert seeded.store.get_host(seeded.host_id).ipv4 == "203.0.113.30"


def test_runtime_settings_api_peer_detection(store, config_data, seeded):
    store.set_settings({"allow_peer_ip_detection": "true"}, actor="admin")
    client = build_app(store, config_data).test_client()
    response = client.post(
        "/api/v1/update",
        data=json.dumps({"hostname": seeded.hostname}),
        headers={"Authorization": f"Bearer {seeded.token_id}.{seeded.secret}"},
        content_type="application/json",
        environ_base={"REMOTE_ADDR": "203.0.113.31"},
    )
    assert response.status_code == 200
    assert response.get_json()["ipv4"] == "203.0.113.31"


def test_concrete_update_bind_authority_is_allowed(store, config_data, seeded):
    store.set_settings({"update_bind": "203.0.113.10"}, actor="admin")
    client = build_app(store, config_data).test_client()
    port = config_data["update"]["port"]
    response = client.get(
        f"/nic/update?hostname={seeded.hostname}&myip=198.51.100.32",
        headers={
            "Host": f"203.0.113.10:{port}",
            "Authorization": basic_auth(seeded.token_id, seeded.secret),
        },
    )
    assert response.status_code == 200


def test_trusted_proxy_peer_detection(store, config_data, seeded):
    app = build_app(
        store,
        config_data,
        allow_peer_ip_detection=True,
        trusted_proxy_ips=["127.0.0.1"],
    )
    response = app.test_client().get(
        f"/nic/update?hostname={seeded.hostname}",
        headers={
            "Authorization": basic_auth(seeded.token_id, seeded.secret),
            "X-Forwarded-For": "198.51.100.30, 203.0.113.31",
        },
    )
    assert response.get_data(as_text=True) == "good 203.0.113.31\n"


# --- JSON endpoint ----------------------------------------------------------


def test_json_good_nochg_and_clear(update_client, seeded):
    response = json_update(
        update_client,
        {"hostname": seeded.hostname, "ipv4": "198.51.100.40", "ipv6": "2001:db8::40"},
        auth=(seeded.token_id, seeded.secret),
    )
    assert response.status_code == 200
    payload = response.get_json()
    assert payload == {
        "status": "good",
        "hostname": seeded.hostname,
        "ipv4": "198.51.100.40",
        "ipv6": "2001:db8::40",
    }
    assert response.headers["Cache-Control"] == "no-store"
    again = json_update(
        update_client,
        {"hostname": seeded.hostname, "ipv4": "198.51.100.40"},
        auth=(seeded.token_id, seeded.secret),
    )
    assert again.get_json()["status"] == "nochg"
    assert again.get_json()["ipv6"] == "2001:db8::40"
    cleared = json_update(
        update_client,
        {"hostname": seeded.hostname, "ipv6": None},
        auth=(seeded.token_id, seeded.secret),
    )
    payload = cleared.get_json()
    assert payload["status"] == "good"
    assert payload["ipv4"] == "198.51.100.40"
    assert payload["ipv6"] is None


def test_json_requires_bearer(update_client, seeded):
    response = json_update(update_client, {"hostname": seeded.hostname, "ipv4": "198.51.100.40"})
    assert response.status_code == 401
    assert response.get_json() == {"status": "badauth"}
    assert response.headers["WWW-Authenticate"].startswith("Bearer")
    invalid = update_client.post(
        "/api/v1/update",
        data=json.dumps({"hostname": seeded.hostname, "ipv4": "198.51.100.40"}),
        headers={"Authorization": "Bearer bad-credentials", "Content-Type": "application/json"},
    )
    assert invalid.status_code == 401


def test_json_scope_is_generic(update_client, seeded, store):
    other = store.create_host(name="other.dyn.example.com", zone_id=seeded.zone_id)
    other_token, other_secret = store.create_token(other)
    response = json_update(
        update_client,
        {"hostname": seeded.hostname, "ipv4": "198.51.100.40"},
        auth=(other_token.id, other_secret),
    )
    assert response.status_code == 403
    assert response.get_json() == {"status": "forbidden"}
    unknown = json_update(
        update_client,
        {"hostname": "nope.dyn.example.com", "ipv4": "198.51.100.40"},
        auth=(seeded.token_id, seeded.secret),
    )
    assert unknown.status_code == 403
    assert seeded.store.get_host(seeded.host_id).ipv4 == "203.0.113.5"


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"hostname": "home.dyn.example.com"},
        {"hostname": "home.dyn.example.com", "ipv4": "198.51.100.1", "extra": 1},
        {"hostname": 42, "ipv4": "198.51.100.1"},
        {"hostname": "home.dyn.example.com", "ipv4": 5},
        {"hostname": "home.dyn.example.com", "ipv4": "2001:db8::1"},
        {"hostname": "home.dyn.example.com", "ipv6": "198.51.100.1"},
        {"hostname": "home.dyn.example.com", "ipv6": "fe80::1%eth0"},
        {"hostname": "home.dyn.example.com", "ipv6": "::ffff:198.51.100.1"},
        ["not", "an", "object"],
    ],
)
def test_json_invalid_payloads(update_client, seeded, payload):
    response = json_update(update_client, payload, auth=(seeded.token_id, seeded.secret))
    assert response.status_code == 400
    assert response.get_json()["status"] == "error"
    assert seeded.store.get_host(seeded.host_id).ipv4 == "203.0.113.5"


def test_json_duplicate_and_unknown_keys(update_client, seeded):
    duplicate = json_update(
        update_client,
        None,
        auth=(seeded.token_id, seeded.secret),
        raw='{"hostname":"home.dyn.example.com","ipv4":"198.51.100.1","ipv4":"198.51.100.2"}',
    )
    assert duplicate.status_code == 400
    invalid_json = json_update(
        update_client, None, auth=(seeded.token_id, seeded.secret), raw="{not json"
    )
    assert invalid_json.status_code == 400
    assert seeded.store.get_host(seeded.host_id).ipv4 == "203.0.113.5"


def test_json_deeply_nested_body_is_rejected(update_client, seeded):
    response = json_update(
        update_client,
        None,
        auth=(seeded.token_id, seeded.secret),
        raw="[" * 600 + "]" * 600,
    )
    assert response.status_code == 400
    assert response.get_json()["status"] == "error"


def test_json_content_type_and_body_limit(update_client, seeded):
    response = json_update(
        update_client,
        {"hostname": seeded.hostname, "ipv4": "198.51.100.1"},
        auth=(seeded.token_id, seeded.secret),
        content_type="text/plain",
    )
    assert response.status_code == 415
    oversized = update_client.post(
        "/api/v1/update",
        data='{"hostname":"' + "a" * 6000 + '"}',
        headers={"Authorization": f"Bearer {seeded.token_id}.{seeded.secret}"},
        content_type="application/json",
    )
    assert oversized.status_code == 413


def test_json_charset_content_type_accepted(update_client, seeded):
    response = update_client.post(
        "/api/v1/update",
        data=json.dumps({"hostname": seeded.hostname, "ipv4": "198.51.100.41"}),
        headers={
            "Authorization": f"Bearer {seeded.token_id}.{seeded.secret}",
            "Content-Type": "application/json; charset=utf-8",
        },
    )
    assert response.status_code == 200


# --- HTTP hardening ---------------------------------------------------------


def test_host_header_allowlist(update_client, seeded):
    response = update_client.get(
        f"/nic/update?hostname={seeded.hostname}&myip=198.51.100.1",
        headers={"Host": "evil.example.com"},
    )
    assert response.status_code == 400
    suffix = update_client.get(
        f"/nic/update?hostname={seeded.hostname}&myip=198.51.100.1",
        headers={"Host": "localhost.evil.example"},
    )
    assert suffix.status_code == 400
    # Some routers send the configured host without the explicit port.
    accepted = update_client.get(
        f"/nic/update?hostname={seeded.hostname}&myip=198.51.100.1",
        headers={"Host": "127.0.0.1"},
    )
    assert accepted.status_code == 401


def test_methods_and_unknown_routes(update_client, seeded):
    auth = {"Authorization": basic_auth(seeded.token_id, seeded.secret)}
    query = f"/nic/update?hostname={seeded.hostname}&myip=198.51.100.1"
    for method in ("HEAD", "OPTIONS", "POST", "PUT", "DELETE"):
        response = update_client.open(query, method=method, headers=auth)
        assert response.status_code == 405, method
    response = update_client.get("/api/v1/update", headers=auth)
    assert response.status_code == 405
    assert seeded.store.get_host(seeded.host_id).ipv4 == "203.0.113.5"
    for path in ("/", "/admin", "/hosts", "/static/app.css", "/metrics", "/api"):
        assert update_client.get(path).status_code == 404, path


def test_https_enforced_through_trusted_proxy(store, config_data, seeded):
    app = build_app(
        store,
        config_data,
        require_https=True,
        trusted_proxy_ips=["127.0.0.1"],
        allowed_hosts=["dyn.example.com"],
    )
    client = app.test_client()
    plaintext = client.get(
        f"/nic/update?hostname={seeded.hostname}&myip=198.51.100.1",
        headers={
            "Host": "dyn.example.com",
            "Authorization": basic_auth(seeded.token_id, seeded.secret),
        },
    )
    assert plaintext.status_code == 403
    proxied = client.get(
        f"/nic/update?hostname={seeded.hostname}&myip=198.51.100.1",
        headers={
            "Host": "dyn.example.com",
            "X-Forwarded-Proto": "https",
            "Authorization": basic_auth(seeded.token_id, seeded.secret),
        },
    )
    assert proxied.status_code == 200
    untrusted = client.get(
        f"/nic/update?hostname={seeded.hostname}&myip=198.51.100.2",
        headers={
            "Host": "dyn.example.com",
            "X-Forwarded-Proto": "https",
            "Authorization": basic_auth(seeded.token_id, seeded.secret),
        },
        environ_base={"REMOTE_ADDR": "10.0.0.9"},
    )
    assert untrusted.status_code == 403


# --- throttling and logging -------------------------------------------------


def test_per_source_rate_limit(update_app, update_client, seeded):
    update_app.extensions["dnswisp"]["limiters"]["ip"] = RateLimiter(capacity=2, per_second=0.0001)
    auth = {"Authorization": basic_auth(seeded.token_id, seeded.secret)}
    url = f"/nic/update?hostname={seeded.hostname}&myip=198.51.100.1"
    assert update_client.get(url, headers=auth).status_code == 200
    assert update_client.get(url, headers=auth).status_code in {200, 429}
    response = update_client.get(url, headers=auth)
    assert response.status_code == 429
    assert response.headers["Retry-After"] == "60"
    assert response.get_data(as_text=True) == "abuse\n"


def test_per_token_rate_limit(update_app, update_client, seeded):
    update_app.extensions["dnswisp"]["limiters"]["token"] = RateLimiter(
        capacity=1, per_second=0.0001
    )
    auth = {"Authorization": basic_auth(seeded.token_id, seeded.secret)}
    url = f"/nic/update?hostname={seeded.hostname}&myip=198.51.100.1"
    assert update_client.get(url, headers=auth).status_code == 200
    response = update_client.get(url, headers=auth)
    assert response.status_code == 429


def test_failed_auth_rate_limit(update_app, update_client, seeded):
    update_app.extensions["dnswisp"]["limiters"]["failed"] = RateLimiter(
        capacity=1, per_second=0.0001
    )
    url = f"/nic/update?hostname={seeded.hostname}&myip=198.51.100.1"
    first = update_client.get(url)
    assert first.status_code == 401
    second = update_client.get(url)
    assert second.status_code == 429


def test_head_never_mutates(update_client, seeded):
    response = update_client.head(
        f"/nic/update?hostname={seeded.hostname}&myip=198.51.100.1",
        headers={"Authorization": basic_auth(seeded.token_id, seeded.secret)},
    )
    assert response.status_code == 405
    assert seeded.store.get_host(seeded.host_id).ipv4 == "203.0.113.5"


def test_logs_contain_no_credentials(update_client, seeded, caplog):
    caplog.set_level(logging.INFO, logger="dnswisp.update")
    update_client.get(
        f"/nic/update?hostname={seeded.hostname}&myip=198.51.100.50",
        headers={"Authorization": basic_auth(seeded.token_id, seeded.secret)},
    )
    json_update(
        update_client,
        {"hostname": seeded.hostname, "ipv4": "198.51.100.51"},
        auth=(seeded.token_id, seeded.secret),
    )
    text = caplog.text
    assert seeded.secret not in text
    assert "198.51.100.50" not in text
    assert "Authorization" not in text
    assert "myip" not in text
    assert "route=/nic/update" in text
    assert "route=/api/v1/update" in text


def test_error_responses_are_not_cached(update_client, seeded):
    for response in (
        update_client.get("/nic/update"),
        update_client.get("/missing"),
        update_client.post("/api/v1/update", data="{}", content_type="application/json"),
    ):
        assert response.headers["Cache-Control"] == "no-store"
        assert response.headers["X-Content-Type-Options"] == "nosniff"


def test_record_json_update_and_nochg(update_client, seeded):
    record_id = seeded.store.create_record(
        zone_id=seeded.zone_id, name="@", rtype="MX", ttl=60, values=["10 mail"]
    )
    token, secret = seeded.store.create_record_token(record_id)
    response = json_record_update(update_client, {"values": ["20 mail2"]}, auth=(token.id, secret))
    assert response.status_code == 200
    assert response.get_json() == {
        "status": "good",
        "name": "dyn.example.com",
        "type": "MX",
        "values": ["20 mail2.dyn.example.com."],
    }
    assert seeded.store.get_record(record_id).values == ("20 mail2.dyn.example.com.",)
    again = json_record_update(update_client, {"values": ["20 mail2"]}, auth=(token.id, secret))
    assert again.get_json()["status"] == "nochg"


def test_record_json_rejects_wrong_token_and_payloads(update_client, seeded):
    record_id = seeded.store.create_record(
        zone_id=seeded.zone_id, name="txt", rtype="TXT", ttl=60, values=["hello"]
    )
    token, secret = seeded.store.create_record_token(record_id)
    assert json_record_update(update_client, {"values": ["x"]}).status_code == 401
    assert (
        json_record_update(
            update_client,
            {"values": ["x"]},
            auth=(seeded.token_id, seeded.secret),
        ).status_code
        == 401
    )
    assert (
        json_record_update(update_client, {"values": []}, auth=(token.id, secret)).status_code
        == 400
    )
    assert (
        json_record_update(
            update_client, {"values": ["x"], "name": "other"}, auth=(token.id, secret)
        ).status_code
        == 400
    )
    assert (
        json_record_update(
            update_client,
            {"values": ["x"]},
            auth=(token.id, secret),
            content_type="text/plain",
        ).status_code
        == 415
    )
    assert (
        json_record_update(
            update_client, {"values": ["x" * 300]}, auth=(token.id, secret)
        ).status_code
        == 400
    )


def test_record_token_cannot_use_host_json_endpoint(update_client, seeded):
    record_id = seeded.store.create_record(
        zone_id=seeded.zone_id, name="txt", rtype="TXT", ttl=60, values=["hello"]
    )
    token, secret = seeded.store.create_record_token(record_id)
    response = json_update(
        update_client,
        {"hostname": seeded.hostname, "ipv4": "203.0.113.9"},
        auth=(token.id, secret),
    )
    assert response.status_code == 401
