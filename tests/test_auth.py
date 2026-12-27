"""Security primitives: passwords, tokens, proxy trust, sessions, limits."""

from __future__ import annotations

import base64

import pytest
from flask import Flask, request

import dnswisp.auth as auth

# --- passwords --------------------------------------------------------------


def test_password_policy_boundaries():
    with pytest.raises(ValueError, match="at least"):
        auth.validate_password("short")
    with pytest.raises(ValueError, match="at most"):
        auth.validate_password("x" * (auth.MAX_PASSWORD_LENGTH + 1))
    with pytest.raises(ValueError, match="whitespace"):
        auth.validate_password(" padded password ")
    auth.validate_password("a" * auth.MIN_PASSWORD_LENGTH)
    auth.validate_password("correct horse battery staple")


def test_hash_and_verify():
    digest = auth.hash_password("correct horse battery staple")
    assert digest.startswith("$argon2id$")
    assert auth.verify_password("correct horse battery staple", digest)
    assert not auth.verify_password("wrong password value", digest)
    assert not auth.verify_password("", digest)
    assert not auth.verify_password("x" * 2000, digest)
    assert not auth.password_needs_rehash(digest)


def test_hash_rejects_short_password():
    with pytest.raises(ValueError):
        auth.hash_password("short")


def test_verify_invalid_hash_is_false():
    assert not auth.verify_password("correct horse battery staple", "not-a-hash")
    assert auth.password_needs_rehash("not-a-hash")


# --- tokens -----------------------------------------------------------------


def test_token_shapes():
    token_id = auth.new_token_id()
    secret = auth.new_token_secret()
    assert len(token_id) == 16
    assert len(secret) == 43
    assert auth.token_digest(secret) == auth.token_digest(secret)
    assert auth.digest_matches(secret, auth.token_digest(secret))
    assert not auth.digest_matches(secret + "x", auth.token_digest(secret))
    assert not auth.digest_matches("short", auth.token_digest(secret))


def test_basic_auth_parsing():
    token_id = auth.new_token_id()
    secret = auth.new_token_secret()
    header = "Basic " + base64.b64encode(f"{token_id}:{secret}".encode()).decode()
    assert auth.parse_basic_auth(header) == (token_id, secret)
    assert auth.parse_basic_auth(None) is None
    assert auth.parse_basic_auth("Bearer abc") is None
    assert auth.parse_basic_auth("Basic") is None
    assert auth.parse_basic_auth("Basic !!!") is None
    assert auth.parse_basic_auth("Basic " + base64.b64encode(b"nocolon").decode()) is None
    assert auth.parse_basic_auth("Basic " + base64.b64encode(b"bad:secret").decode()) is None
    assert auth.parse_basic_auth("Basic " + base64.b64encode(b"\xff\xfe").decode()) is None
    assert auth.parse_basic_auth("basic " + header.split(" ", 1)[1]) == (token_id, secret)


def test_bearer_auth_parsing():
    token_id = auth.new_token_id()
    secret = auth.new_token_secret()
    assert auth.parse_bearer_auth(f"Bearer {token_id}.{secret}") == (token_id, secret)
    assert auth.parse_bearer_auth(f"bearer {token_id}.{secret}") == (token_id, secret)
    assert auth.parse_bearer_auth(None) is None
    assert auth.parse_bearer_auth("Basic abc") is None
    assert auth.parse_bearer_auth(f"Bearer {token_id}") is None
    assert auth.parse_bearer_auth(f"Bearer {token_id}.short") is None
    assert auth.parse_bearer_auth(f"Bearer {token_id}.{secret}.extra") is None


# --- proxy trust ------------------------------------------------------------


def make_request(headers=None, remote="127.0.0.1"):
    app = Flask(__name__)
    captured = {}

    @app.get("/")
    def index():
        captured["ip"] = auth.client_ip(request, frozenset({"10.0.0.1"}))
        captured["scheme"] = auth.effective_scheme(request, frozenset({"10.0.0.1"}))
        captured["origin"] = auth.origin_allowed(
            request, ("admin.example.com",), frozenset({"10.0.0.1"})
        )
        return "ok"

    client = app.test_client()
    client.get("/", headers=headers or {}, environ_base={"REMOTE_ADDR": remote})
    return captured


def test_forwarded_headers_ignored_from_untrusted_peer():
    result = make_request(
        {"X-Forwarded-For": "203.0.113.9", "X-Forwarded-Proto": "https"}, remote="192.0.2.5"
    )
    assert result["ip"] == "192.0.2.5"
    assert result["scheme"] == "http"


def test_forwarded_headers_trusted_from_configured_proxy():
    result = make_request(
        {"X-Forwarded-For": "198.51.100.4, 203.0.113.9", "X-Forwarded-Proto": "https"},
        remote="10.0.0.1",
    )
    assert result["ip"] == "203.0.113.9"
    assert result["scheme"] == "https"


def test_malformed_forwarded_for_falls_back_to_peer():
    result = make_request({"X-Forwarded-For": "not-an-ip"}, remote="10.0.0.1")
    assert result["ip"] == "10.0.0.1"


def test_invalid_forwarded_proto_ignored():
    result = make_request({"X-Forwarded-Proto": "gopher"}, remote="10.0.0.1")
    assert result["scheme"] == "http"


# --- authorisation helpers --------------------------------------------------


def test_host_allowlist_is_exact():
    allowed = ("admin.example.com", "127.0.0.1:8080")
    assert auth.host_allowed("admin.example.com", allowed)
    assert auth.host_allowed("ADMIN.EXAMPLE.COM", allowed)
    assert not auth.host_allowed("evil-admin.example.com", allowed)
    assert not auth.host_allowed("admin.example.com.evil.test", allowed)
    assert not auth.host_allowed("admin.example.com:443", allowed)
    assert not auth.host_allowed(None, allowed)


def test_origin_null_is_accepted_for_no_referrer_forms():
    trusted = frozenset({"10.0.0.1"})
    allowed = ("admin.example.com",)
    app = Flask(__name__)
    results = {}

    @app.post("/")
    def index():
        results["ok"] = auth.origin_allowed(request, allowed, trusted)
        return "ok"

    response = app.test_client().post("/", headers={"Origin": "null"})
    assert response.status_code == 200
    assert results["ok"] is True


def test_session_validity():
    now = int(auth.time.time())
    assert auth.session_is_valid(
        generation=2, issued_at=now, current_generation=2, lifetime_seconds=60
    )
    assert not auth.session_is_valid(
        generation=1, issued_at=now, current_generation=2, lifetime_seconds=60
    )
    assert not auth.session_is_valid(
        generation=2, issued_at=now - 61, current_generation=2, lifetime_seconds=60
    )
    assert not auth.session_is_valid(
        generation=2, issued_at=now + 30, current_generation=2, lifetime_seconds=60
    )
    assert not auth.session_is_valid(
        generation="2", issued_at=now, current_generation=2, lifetime_seconds=60
    )


def test_origin_check():
    trusted = frozenset({"10.0.0.1"})
    allowed = ("admin.example.com",)
    app = Flask(__name__)
    results = {}

    @app.post("/")
    def index():
        results["ok"] = auth.origin_allowed(request, allowed, trusted)
        return "ok"

    client = app.test_client()
    client.post(
        "/",
        headers={"Origin": "https://admin.example.com"},
        environ_base={"REMOTE_ADDR": "10.0.0.1", "wsgi.url_scheme": "http"},
    )
    assert results["ok"] is False  # origin https but effective scheme http
    client.post(
        "/",
        headers={"Origin": "https://admin.example.com", "X-Forwarded-Proto": "https"},
        environ_base={"REMOTE_ADDR": "10.0.0.1"},
    )
    assert results["ok"] is True
    client.post("/", headers={"Origin": "https://evil.example.com"})
    assert results["ok"] is False
    client.post("/", headers={"Origin": "https://admin.example.com/path"})
    assert results["ok"] is False
    client.post("/", headers={})
    assert results["ok"] is True


# --- rate limiting ----------------------------------------------------------


def test_rate_limiter_burst_and_refill(monkeypatch):
    clock = {"now": 1000.0}
    monkeypatch.setattr(auth.time, "monotonic", lambda: clock["now"])
    limiter = auth.RateLimiter(capacity=3, per_second=1.0)
    assert limiter.allow("a")
    assert limiter.allow("a")
    assert limiter.allow("a")
    assert not limiter.allow("a")
    clock["now"] += 1.0
    assert limiter.allow("a")
    assert not limiter.allow("a")
    assert limiter.allow("b")


def test_rate_limiter_bounded_and_fails_closed(monkeypatch):
    clock = {"now": 0.0}
    monkeypatch.setattr(auth.time, "monotonic", lambda: clock["now"])
    limiter = auth.RateLimiter(capacity=1, per_second=0.001, max_keys=10)
    for index in range(10):
        assert limiter.allow(f"key-{index}")
    # Table is full; a brand-new key is denied instead of growing memory.
    assert not limiter.allow("overflow")
    # Idle keys are pruned once their bucket refilled.
    clock["now"] += 100_000.0
    assert limiter.allow("overflow")


def test_rate_limiter_rejects_invalid_configuration():
    with pytest.raises(ValueError):
        auth.RateLimiter(capacity=0, per_second=1)
    with pytest.raises(ValueError):
        auth.RateLimiter(capacity=1, per_second=0)
    with pytest.raises(ValueError):
        auth.RateLimiter(capacity=1, per_second=1, max_keys=0)


def test_security_headers():
    app = Flask(__name__)

    @app.get("/")
    def index():
        response = app.response_class("ok")
        return auth.apply_security_headers(response, hsts=True)

    response = app.test_client().get("/")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["Strict-Transport-Security"] == "max-age=31536000"
    assert "default-src 'none'" in response.headers["Content-Security-Policy"]
