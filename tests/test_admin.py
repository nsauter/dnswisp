"""Private admin UI: authentication, CSRF, CRUD, headers and escaping."""

from __future__ import annotations

import copy
import re
import time

import pytest

from conftest import ADMIN_PASSWORD, csrf_token
from dnswisp.admin import create_app as create_admin_app
from dnswisp.auth import SESSION_ISSUED_KEY, RateLimiter
from dnswisp.config import parse_config
from dnswisp.database import TokenAuthError


def login(client, password=ADMIN_PASSWORD, host=None, username="admin"):
    headers = {"Host": host} if host else None
    page = client.get("/login", headers=headers)
    token = csrf_token(page.get_data(as_text=True))
    return client.post(
        "/login",
        data={"csrf_token": token, "username": username, "password": password},
        headers=headers,
    )


def post_form(client, path, data, host=None):
    page = client.get(path, headers={"Host": host} if host else None)
    token = csrf_token(page.get_data(as_text=True))
    payload = {"csrf_token": token, **data}
    return client.post(path, data=payload, headers={"Host": host} if host else None)


def build_https_app(store, config_data):
    data = copy.deepcopy(config_data)
    data["admin"].update(
        {
            "require_https": True,
            "trusted_proxy_ips": ["127.0.0.1"],
            "allowed_hosts": ["admin.example.com"],
        }
    )
    app = create_admin_app(store, parse_config(data))
    app.config.update(TESTING=True)
    return app


# --- access control ---------------------------------------------------------


@pytest.mark.parametrize("path", ["/", "/hosts", "/zones", "/activity", "/hosts/new"])
def test_unauthenticated_requests_redirect(admin_client, path):
    response = admin_client.get(path)
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")


def test_login_page_and_static_are_public(admin_client):
    page = admin_client.get("/login")
    assert page.status_code == 200
    assert b"Sign in" in page.data
    assert b'name="csrf_token"' in page.data
    assert admin_client.get("/static/app.css").status_code == 200
    assert admin_client.get("/static/app.js").status_code == 200
    assert admin_client.get("/static/favicon.svg").status_code == 200


def test_login_rejects_missing_csrf(admin_client):
    response = admin_client.post("/login", data={"password": ADMIN_PASSWORD})
    assert response.status_code == 400


def test_login_rejects_wrong_password(admin_client):
    response = login(admin_client, password="wrong password value")
    assert response.status_code == 401
    assert b"Invalid username or password" in response.data


def test_login_sets_hardened_cookie(admin_client):
    response = login(admin_client)
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/hosts")
    cookie = "; ".join(response.headers.getlist("Set-Cookie"))
    assert "dnswisp_admin=" in cookie
    assert "HttpOnly" in cookie
    assert "SameSite=Strict" in cookie
    assert "Path=/" in cookie
    assert "Secure" not in cookie
    assert "Domain=" not in cookie


def test_https_mode_sets_secure_cookie(store, config_data):
    app = build_https_app(store, config_data)
    client = app.test_client()
    headers = {"Host": "admin.example.com", "X-Forwarded-Proto": "https"}
    page = client.get("/login", headers=headers)
    token = csrf_token(page.get_data(as_text=True))
    response = client.post(
        "/login",
        data={"csrf_token": token, "username": "admin", "password": ADMIN_PASSWORD},
        headers=headers,
    )
    assert response.status_code == 302
    cookie = "; ".join(response.headers.getlist("Set-Cookie"))
    assert "Secure" in cookie


def test_https_mode_rejects_plaintext(store, config_data):
    app = build_https_app(store, config_data)
    client = app.test_client()
    response = client.get("/login", headers={"Host": "admin.example.com"})
    assert response.status_code == 403


def test_login_accepts_null_origin_from_no_referrer_forms(admin_client):
    page = admin_client.get("/login")
    token = csrf_token(page.get_data(as_text=True))
    response = admin_client.post(
        "/login",
        data={"csrf_token": token, "username": "admin", "password": ADMIN_PASSWORD},
        headers={"Origin": "null", "Sec-Fetch-Site": "same-origin"},
    )
    assert response.status_code == 302
    assert admin_client.get("/hosts").status_code == 200


def test_pages_have_no_inline_styles(admin_client, logged_in_client, seeded):
    for path in (
        "/hosts",
        "/hosts/new",
        "/zones",
        "/activity",
        f"/hosts/{seeded.host_id}/tokens",
    ):
        response = logged_in_client.get(path)
        assert response.status_code == 200, path
        assert b'style="' not in response.data, path
    fresh = admin_client.get("/login")
    assert b'style="' not in fresh.data


def test_password_reset_invalidates_session(logged_in_client, store):
    assert logged_in_client.get("/hosts").status_code == 200
    store.bump_admin_generation()
    response = logged_in_client.get("/hosts")
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")


def test_session_expiry_is_absolute(logged_in_client):
    with logged_in_client.session_transaction() as session:
        session[SESSION_ISSUED_KEY] = int(time.time()) - 9 * 3600
    response = logged_in_client.get("/hosts")
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")


def test_logout_requires_post_and_csrf(logged_in_client):
    assert logged_in_client.get("/logout").status_code == 405
    assert logged_in_client.post("/logout", data={}).status_code == 400
    page = logged_in_client.get("/hosts")
    token = csrf_token(page.get_data(as_text=True))
    response = logged_in_client.post("/logout", data={"csrf_token": token})
    assert response.status_code == 302
    assert logged_in_client.get("/hosts").status_code == 302


def test_login_rate_limit(admin_app, admin_client):
    admin_app.extensions["dnswisp"]["login_limiter"] = RateLimiter(capacity=1, per_second=0.0001)
    assert login(admin_client, password="wrong password value").status_code == 401
    response = login(admin_client, password="wrong password value")
    assert response.status_code == 429


# --- security headers and browser checks ------------------------------------


def test_security_headers(admin_client):
    response = admin_client.get("/login")
    csp = response.headers["Content-Security-Policy"]
    assert "default-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "object-src 'none'" in csp
    assert "base-uri 'none'" in csp
    assert "form-action 'self'" in csp
    assert "unsafe-inline" not in csp
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Cache-Control"] == "no-store"
    assert "Strict-Transport-Security" not in response.headers


def test_hsts_in_https_mode(store, config_data):
    app = build_https_app(store, config_data)
    response = app.test_client().get(
        "/login", headers={"Host": "admin.example.com", "X-Forwarded-Proto": "https"}
    )
    assert response.headers["Strict-Transport-Security"] == "max-age=31536000"


def test_host_and_origin_checks(logged_in_client):
    bad_host = logged_in_client.get("/hosts", headers={"Host": "evil.example.com"})
    assert bad_host.status_code == 400
    page = logged_in_client.get("/hosts")
    token = csrf_token(page.get_data(as_text=True))
    bad_origin = logged_in_client.post(
        "/zones/new",
        data={"csrf_token": token, "name": "x.example.com", "ns": "ns1.example.net"},
        headers={"Origin": "https://evil.example.com"},
    )
    assert bad_origin.status_code == 403
    cross_site = logged_in_client.post(
        "/zones/new",
        data={"csrf_token": token, "name": "x.example.com", "ns": "ns1.example.net"},
        headers={"Sec-Fetch-Site": "cross-site"},
    )
    assert cross_site.status_code == 403


def test_error_pages_and_404(admin_client):
    response = admin_client.get("/does-not-exist")
    assert response.status_code == 404
    assert b"Page not found" in response.data
    login(admin_client)
    assert admin_client.get("/does-not-exist").status_code == 404


def test_layout_header_dark_default_and_signout(logged_in_client, seeded):
    page = logged_in_client.get("/hosts")
    html = page.get_data(as_text=True)
    assert 'data-theme="dark"' in html
    assert "data-theme-toggle" in html
    assert "user-signout" in html
    header = html.split('<header class="topbar">', 1)[1].split("</header>", 1)[0]
    assert "Administrator" not in header
    assert "badge-role" not in header
    assert "<span>Records</span>" not in html
    assert 'name="source"' in html
    assert 'name="q"' in html
    assert 'href="/new"' in html
    assert ">New entry</a>" not in html and ">New record</a>" not in html


# --- settings ---------------------------------------------------------------


def test_settings_page_and_save(logged_in_client, seeded):
    page = logged_in_client.get("/settings")
    assert page.status_code == 200
    assert b"Update listener bind address" in page.data
    assert b"Public update base URL" not in page.data
    assert b"Use the connection source IP" in page.data
    assert b'aria-current="page"' in page.data
    saved = post_form(
        logged_in_client,
        "/settings",
        {
            "allow_peer_ip_detection": "on",
            "allow_private_addresses": "on",
        },
    )
    assert saved.status_code == 302
    settings = seeded.store.get_settings()
    assert "update_base_url" not in settings
    assert settings["allow_peer_ip_detection"] == "true"
    assert settings["allow_private_addresses"] == "true"
    assert any(entry["action"] == "settings.update" for entry in seeded.store.list_audit()[0])

    token_page = logged_in_client.get(f"/hosts/{seeded.host_id}/tokens")
    token = csrf_token(token_page.get_data(as_text=True))
    created = logged_in_client.post(
        f"/hosts/{seeded.host_id}/tokens/new",
        data={"csrf_token": token},
        follow_redirects=True,
    )
    assert created.status_code == 200
    html = created.get_data(as_text=True)
    assert "/nic/update?hostname=home.dyn.example.com" in html
    assert "&amp;myip=" not in html
    assert "source IP of the request" in html


class FakeUpdateListener:
    def __init__(self, bind):
        self.bind = bind
        self.fail = False

    def rebind(self, bind):
        if self.fail:
            raise OSError("address is not available")
        self.bind = bind


def test_settings_rebind_update_listener(store, config, admin_client):
    listener = FakeUpdateListener(config.update.bind)
    app = create_admin_app(store, config, update_listener=listener)
    app.config.update(TESTING=True)
    client = app.test_client()
    page = client.get("/login")
    token = csrf_token(page.get_data(as_text=True))
    assert (
        client.post(
            "/login",
            data={"csrf_token": token, "username": "admin", "password": ADMIN_PASSWORD},
        ).status_code
        == 302
    )
    saved = post_form(client, "/settings", {})
    assert saved.status_code == 302
    assert listener.bind == config.update.bind
    saved = client.post(
        "/settings",
        data={
            "csrf_token": csrf_token(client.get("/settings").get_data(as_text=True)),
            "update_bind": "0.0.0.0",
        },
    )
    assert saved.status_code == 302
    assert listener.bind == "0.0.0.0"
    assert store.get_settings()["update_bind"] == "0.0.0.0"

    listener.fail = True
    failed = client.post(
        "/settings",
        data={
            "csrf_token": csrf_token(client.get("/settings").get_data(as_text=True)),
            "update_bind": "203.0.113.10",
        },
    )
    assert failed.status_code == 400
    assert b"address is not available" in failed.data
    assert store.get_settings()["update_bind"] == "0.0.0.0"


def test_settings_reject_invalid_bind(logged_in_client):
    response = post_form(
        logged_in_client,
        "/settings",
        {"update_bind": "not-an-ip"},
    )
    assert response.status_code == 400
    assert b"must be an IP address" in response.data


def test_docs_page_lists_update_endpoints(logged_in_client):
    page = logged_in_client.get("/docs")
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert "GET /nic/update" in html
    assert "GET /api/v1/status" in html
    assert "POST /api/v1/update" in html
    assert "POST /api/v1/record" in html
    assert "/nic/update?hostname=router.example.com" in html


def test_settings_default_preview_and_reset(logged_in_client):
    page = logged_in_client.get("/settings")
    assert b"configuration default" in page.data
    assert b"myip=&lt;ipaddr&gt;" in page.data
    reset = post_form(logged_in_client, "/settings", {})
    assert reset.status_code == 302


# --- hosts ------------------------------------------------------------------


def test_host_lifecycle_through_ui(logged_in_client, seeded):
    hosts_page = logged_in_client.get("/hosts")
    assert seeded.hostname.encode() in hosts_page.data
    new_page = logged_in_client.get("/hosts/new")
    token = csrf_token(new_page.get_data(as_text=True))
    created = logged_in_client.post(
        "/hosts/new",
        data={
            "csrf_token": token,
            "label": "office",
            "zone_id": str(seeded.zone_id),
            "ttl": "300",
            "ipv4": "203.0.113.77",
            "ipv6": "",
        },
    )
    assert created.status_code == 302
    assert created.headers["Location"].endswith("/hosts")
    hosts = seeded.store.list_hosts()
    office = next(host for host in hosts if host.name == "office.dyn.example.com")
    assert office.ttl == 300
    assert office.ipv4 == "203.0.113.77"

    edit_page = logged_in_client.get(f"/hosts/{office.id}")
    token = csrf_token(edit_page.get_data(as_text=True))
    edited = logged_in_client.post(
        f"/hosts/{office.id}",
        data={
            "csrf_token": token,
            "label": "office",
            "zone_id": str(seeded.zone_id),
            "ttl": "600",
            "ipv4": "",
            "ipv6": "2001:db8::77",
        },
    )
    assert edited.status_code == 302
    changed = seeded.store.get_host(office.id)
    assert changed.ttl == 600 and changed.ipv4 is None and changed.ipv6 == "2001:db8::77"

    confirm = logged_in_client.get(f"/hosts/{office.id}/delete")
    assert confirm.status_code == 200
    token = csrf_token(confirm.get_data(as_text=True))
    rejected = logged_in_client.post(f"/hosts/{office.id}/delete", data={"csrf_token": token})
    assert rejected.status_code == 400
    deleted = logged_in_client.post(
        f"/hosts/{office.id}/delete", data={"csrf_token": token, "confirm": "yes"}
    )
    assert deleted.status_code == 302
    assert all(host.id != office.id for host in seeded.store.list_hosts())


def test_host_validation_errors(logged_in_client, seeded):
    page = logged_in_client.get("/hosts/new")
    token = csrf_token(page.get_data(as_text=True))
    invalid = logged_in_client.post(
        "/hosts/new",
        data={
            "csrf_token": token,
            "label": "bad label!",
            "zone_id": str(seeded.zone_id),
            "ttl": "60",
            "ipv4": "",
            "ipv6": "",
        },
    )
    assert invalid.status_code == 400
    assert b"valid host label" in invalid.data or b"Labels must" in invalid.data
    duplicate = logged_in_client.post(
        "/hosts/new",
        data={
            "csrf_token": token,
            "label": "home",
            "zone_id": str(seeded.zone_id),
            "ttl": "60",
            "ipv4": "",
            "ipv6": "",
        },
    )
    assert duplicate.status_code == 400
    assert b"already exists" in duplicate.data
    bad_ttl = logged_in_client.post(
        "/hosts/new",
        data={
            "csrf_token": token,
            "label": "ttl",
            "zone_id": str(seeded.zone_id),
            "ttl": "1",
            "ipv4": "",
            "ipv6": "",
        },
    )
    assert bad_ttl.status_code == 400
    assert b"between 30 and 86400" in bad_ttl.data
    bad_ip = logged_in_client.post(
        "/hosts/new",
        data={
            "csrf_token": token,
            "label": "ip",
            "zone_id": str(seeded.zone_id),
            "ttl": "60",
            "ipv4": "999.1.1.1",
            "ipv6": "",
        },
    )
    assert bad_ip.status_code == 400
    assert b"valid IPv4" in bad_ip.data


def test_hostile_input_is_escaped(logged_in_client, seeded):
    page = logged_in_client.get("/hosts/new")
    token = csrf_token(page.get_data(as_text=True))
    response = logged_in_client.post(
        "/hosts/new",
        data={
            "csrf_token": token,
            "label": "<script>alert(1)</script>",
            "zone_id": str(seeded.zone_id),
            "ttl": "60",
            "ipv4": "",
            "ipv6": "",
        },
    )
    assert response.status_code == 400
    assert b"<script>alert(1)</script>" not in response.data
    assert b"&lt;script&gt;" in response.data


# --- zones ------------------------------------------------------------------


def test_zone_lifecycle_through_ui(logged_in_client, store):
    page = logged_in_client.get("/zones/new")
    token = csrf_token(page.get_data(as_text=True))
    created = logged_in_client.post(
        "/zones/new",
        data={
            "csrf_token": token,
            "name": "Dyn.Example.ORG",
            "ns": "ns1.example.net\nns2.example.net",
            "soa_mname": "",
            "soa_rname": "",
            "default_ttl": "120",
            "negative_ttl": "45",
            "refresh": "3600",
            "retry": "600",
            "expire": "604800",
        },
    )
    assert created.status_code == 302
    zone = next(z for z in store.list_zones() if z["name"] == "dyn.example.org")
    assert zone["ns"] == ["ns1.example.net", "ns2.example.net"]
    assert zone["default_ttl"] == 120 and zone["negative_ttl"] == 45
    serial = zone["serial"]

    edit = logged_in_client.get(f"/zones/{zone['id']}")
    assert edit.status_code == 200
    token = csrf_token(edit.get_data(as_text=True))
    updated = logged_in_client.post(
        f"/zones/{zone['id']}",
        data={
            "csrf_token": token,
            "ns": "ns1.example.net",
            "soa_mname": "ns1.example.net",
            "soa_rname": "hostmaster.dyn.example.org",
            "default_ttl": "300",
            "negative_ttl": "45",
            "refresh": "3600",
            "retry": "600",
            "expire": "604800",
        },
    )
    assert updated.status_code == 302
    assert store.get_zone(zone["id"]).serial == serial + 1
    assert store.get_zone(zone["id"]).default_ttl == 300


def test_zone_validation_errors(logged_in_client, store, seeded):
    page = logged_in_client.get("/zones/new")
    token = csrf_token(page.get_data(as_text=True))
    single = logged_in_client.post(
        "/zones/new",
        data={"csrf_token": token, "name": "single", "ns": "ns1.example.net"},
    )
    assert single.status_code == 400
    assert b"two labels" in single.data
    overlap = logged_in_client.post(
        "/zones/new",
        data={
            "csrf_token": token,
            "name": "sub.dyn.example.com",
            "ns": "ns1.example.net",
        },
    )
    assert overlap.status_code == 400
    assert b"overlaps" in overlap.data
    no_ns = logged_in_client.post(
        "/zones/new",
        data={"csrf_token": token, "name": "other.example.org", "ns": ""},
    )
    assert no_ns.status_code == 400


def test_zone_delete_requires_typed_confirmation(logged_in_client, seeded):
    zone = seeded.store.get_zone(seeded.zone_id)
    confirm = logged_in_client.get(f"/zones/{seeded.zone_id}/delete")
    assert confirm.status_code == 200
    assert zone.name.encode() in confirm.data
    token = csrf_token(confirm.get_data(as_text=True))
    rejected = logged_in_client.post(
        f"/zones/{seeded.zone_id}/delete",
        data={"csrf_token": token, "confirm": "wrong"},
    )
    assert rejected.status_code == 400
    assert seeded.store.list_hosts() != []
    deleted = logged_in_client.post(
        f"/zones/{seeded.zone_id}/delete",
        data={"csrf_token": token, "confirm": zone.name},
    )
    assert deleted.status_code == 302
    assert seeded.store.list_zones() == []
    assert seeded.store.list_hosts() == []


def test_empty_zone_delete_uses_checkbox(logged_in_client, store):
    zone_id = store.create_zone(name="empty.example.com", ns=["ns1.example.net"])
    confirm = logged_in_client.get(f"/zones/{zone_id}/delete")
    token = csrf_token(confirm.get_data(as_text=True))
    rejected = logged_in_client.post(f"/zones/{zone_id}/delete", data={"csrf_token": token})
    assert rejected.status_code == 400
    deleted = logged_in_client.post(
        f"/zones/{zone_id}/delete", data={"csrf_token": token, "confirm": "yes"}
    )
    assert deleted.status_code == 302
    assert store.list_zones() == []


# --- tokens -----------------------------------------------------------------


def test_token_secret_is_shown_once(logged_in_client, seeded):
    page = logged_in_client.get(f"/hosts/{seeded.host_id}/tokens")
    assert page.status_code == 200
    token = csrf_token(page.get_data(as_text=True))
    created = logged_in_client.post(
        f"/hosts/{seeded.host_id}/tokens/new", data={"csrf_token": token}
    )
    assert created.status_code == 302
    secret_page = logged_in_client.get(created.headers["Location"])
    assert secret_page.status_code == 200
    assert secret_page.headers["Cache-Control"] == "no-store"
    body = secret_page.get_data(as_text=True)
    assert "token-secret" in body
    assert "Copy the secret" in body
    assert "nic/update" in body
    assert "api/v1/update" in body
    assert body.count('class="breadcrumb"') == 1

    again = logged_in_client.get(created.headers["Location"])
    assert again.status_code == 302
    assert again.headers["Location"].endswith(f"/hosts/{seeded.host_id}/tokens")


def test_token_rotation_invalidates_old_secret(logged_in_client, seeded):
    page = logged_in_client.get(f"/hosts/{seeded.host_id}/tokens")
    token = csrf_token(page.get_data(as_text=True))
    rotated = logged_in_client.post(f"/tokens/{seeded.token_id}/rotate", data={"csrf_token": token})
    assert rotated.status_code == 302
    secret_page = logged_in_client.get(rotated.headers["Location"])
    body = secret_page.get_data(as_text=True)
    assert seeded.secret not in body
    with pytest.raises(TokenAuthError):
        seeded.store.apply_update(
            token_id=seeded.token_id, secret=seeded.secret, hostname=seeded.hostname
        )


def test_token_revocation_through_ui(logged_in_client, seeded):
    page = logged_in_client.get(f"/hosts/{seeded.host_id}/tokens")
    token = csrf_token(page.get_data(as_text=True))
    response = logged_in_client.post(
        f"/tokens/{seeded.token_id}/revoke", data={"csrf_token": token}
    )
    assert response.status_code == 302
    tokens = seeded.store.list_tokens(seeded.host_id)
    assert tokens[0].revoked_at is not None
    page = logged_in_client.get(f"/hosts/{seeded.host_id}/tokens")
    assert b"revoked" in page.data


def test_token_limit_message(logged_in_client, seeded, store):
    store.max_tokens_per_host = 1
    page = logged_in_client.get(f"/hosts/{seeded.host_id}/tokens")
    token = csrf_token(page.get_data(as_text=True))
    response = logged_in_client.post(
        f"/hosts/{seeded.host_id}/tokens/new",
        data={"csrf_token": token},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert b"active token" in response.data
    assert len(store.list_tokens(seeded.host_id)) == 1


def test_unknown_token_actions_return_404(logged_in_client):
    page = logged_in_client.get("/hosts")
    token = csrf_token(page.get_data(as_text=True))
    assert (
        logged_in_client.post(f"/tokens/{'0' * 16}/revoke", data={"csrf_token": token}).status_code
        == 404
    )
    assert (
        logged_in_client.post(f"/tokens/{'0' * 16}/rotate", data={"csrf_token": token}).status_code
        == 404
    )


# --- activity ---------------------------------------------------------------


def test_activity_page_and_pagination(logged_in_client, store):
    for index in range(120):
        store.add_audit("admin", "test.entry", f"detail {index}")
    first = logged_in_client.get("/activity")
    assert first.status_code == 200
    assert b"Page 1 of" in first.data
    second = logged_in_client.get("/activity?page=2")
    assert second.status_code == 200
    assert b"Page 2 of" in second.data
    invalid = logged_in_client.get("/activity?page=not-a-number")
    assert invalid.status_code == 200
    assert b"Page 1 of" in invalid.data


def test_activity_escapes_details(logged_in_client, store):
    store.add_audit("admin", "test.entry", "<img src=x onerror=alert(1)>")
    response = logged_in_client.get("/activity")
    assert b"<img src=x onerror=alert(1)>" not in response.data
    assert b"&lt;img" in response.data


def test_secret_never_appears_in_urls(logged_in_client, seeded):
    page = logged_in_client.get(f"/hosts/{seeded.host_id}/tokens")
    token = csrf_token(page.get_data(as_text=True))
    created = logged_in_client.post(
        f"/hosts/{seeded.host_id}/tokens/new", data={"csrf_token": token}
    )
    assert "?" not in created.headers["Location"]
    assert seeded.secret not in created.headers["Location"]
    secret_page = logged_in_client.get(created.headers["Location"])
    body = secret_page.get_data(as_text=True)
    match = re.search(r'id="token-secret">([^<]+)<', body)
    assert match
    assert match.group(1) not in created.headers["Location"]


def test_no_cors_and_isolated_cookie_name(admin_client):
    response = admin_client.get("/login")
    assert "Access-Control-Allow-Origin" not in response.headers
    assert response.headers.get("Set-Cookie", "").startswith("dnswisp_admin=")
