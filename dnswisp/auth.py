"""Security helpers: passwords, tokens, proxy trust, rate limiting, headers.

This module never performs I/O on the database and never holds locks; callers
pass in what they already read.  Everything here is a plain function or a
small bounded object so the behaviour can be tested in isolation.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import ipaddress
import re
import secrets
import threading
import time
from hashlib import sha256
from urllib.parse import urlsplit

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from flask import Request, Response

__all__ = [
    "ADMIN_CSP",
    "MAX_PASSWORD_LENGTH",
    "MIN_PASSWORD_LENGTH",
    "SESSION_GENERATION_KEY",
    "SESSION_ISSUED_KEY",
    "SESSION_USER_KEY",
    "RateLimiter",
    "apply_security_headers",
    "client_ip",
    "digest_matches",
    "effective_scheme",
    "hash_password",
    "host_allowed",
    "new_session_secret",
    "new_token_id",
    "new_token_secret",
    "origin_allowed",
    "parse_basic_auth",
    "parse_bearer_auth",
    "password_needs_rehash",
    "session_is_valid",
    "token_digest",
    "validate_password",
    "verify_password",
]

MIN_PASSWORD_LENGTH = 12
# Hash input is capped before it ever reaches Argon2; long passphrases up to
# this length are accepted without truncation.
MAX_PASSWORD_LENGTH = 1024

# OWASP Argon2id baseline (m=19 MiB, t=2, p=1): strong, fits the memory budget
# of a small self-hosted process.
_HASHER = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1, hash_len=32, salt_len=16)

_TOKEN_ID_RE = re.compile(r"^[0-9a-f]{16}$")
_TOKEN_SECRET_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")

SESSION_GENERATION_KEY = "gen"
SESSION_ISSUED_KEY = "iat"
SESSION_USER_KEY = "uid"

ADMIN_CSP = (
    "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; "
    "object-src 'none'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
    "connect-src 'none'"
)


def validate_password(password: str) -> None:
    """Enforce the documented password policy; raises ValueError."""
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"password must be at least {MIN_PASSWORD_LENGTH} characters")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise ValueError(f"password must be at most {MAX_PASSWORD_LENGTH} characters")
    if password != password.strip():
        raise ValueError("password must not begin or end with whitespace")


def hash_password(password: str) -> str:
    validate_password(password)
    return _HASHER.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    if not password or len(password) > MAX_PASSWORD_LENGTH:
        return False
    try:
        return _HASHER.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def password_needs_rehash(password_hash: str) -> bool:
    try:
        return _HASHER.check_needs_rehash(password_hash)
    except InvalidHashError:
        return True


def new_token_id() -> str:
    return secrets.token_hex(8)


def new_token_secret() -> str:
    return secrets.token_urlsafe(32)


def token_digest(secret: str) -> str:
    return sha256(secret.encode("ascii")).hexdigest()


def digest_matches(secret: str, expected_digest: str) -> bool:
    if not _TOKEN_SECRET_RE.match(secret):
        return False
    return hmac.compare_digest(token_digest(secret), expected_digest)


def parse_basic_auth(header: str | None) -> tuple[str, str] | None:
    """Parse ``Authorization: Basic base64(token_id:token_secret)`` safely."""
    if not header:
        return None
    scheme, _, payload = header.partition(" ")
    if scheme.lower() != "basic" or not payload:
        return None
    try:
        raw = base64.b64decode(payload.strip(), validate=True)
        decoded = raw.decode("utf-8")
    except (binascii.Error, ValueError):
        return None
    token_id, sep, secret = decoded.partition(":")
    if not sep:
        return None
    if not _TOKEN_ID_RE.match(token_id) or not _TOKEN_SECRET_RE.match(secret):
        return None
    return token_id, secret


def parse_bearer_auth(header: str | None) -> tuple[str, str] | None:
    """Parse ``Authorization: Bearer token_id.token_secret`` safely."""
    if not header:
        return None
    scheme, _, payload = header.partition(" ")
    if scheme.lower() != "bearer" or not payload:
        return None
    token_id, sep, secret = payload.strip().partition(".")
    if not sep or not _TOKEN_ID_RE.match(token_id) or not _TOKEN_SECRET_RE.match(secret):
        return None
    return token_id, secret


def new_session_secret() -> str:
    return secrets.token_hex(32)


def client_ip(request: Request, trusted_proxies: frozenset[str]) -> str:
    """Return the client address, honouring exactly one trusted proxy hop.

    Forwarding headers are only read when the direct peer is a configured
    proxy.  The right-most ``X-Forwarded-For`` entry is the one appended by
    that proxy; anything a client injected further left is ignored.
    """
    remote = request.remote_addr or ""
    if remote not in trusted_proxies:
        return remote
    forwarded = request.headers.get("X-Forwarded-For", "")
    if not forwarded:
        return remote
    candidate = forwarded.split(",")[-1].strip()
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return remote


def effective_scheme(request: Request, trusted_proxies: frozenset[str]) -> str:
    """Return the request scheme as seen by the trusted TLS-terminating proxy."""
    if (request.remote_addr or "") in trusted_proxies:
        forwarded = request.headers.get("X-Forwarded-Proto", "")
        candidate = forwarded.split(",")[-1].strip().lower()
        if candidate in {"http", "https"}:
            return candidate
    return request.scheme


def host_allowed(host_header: str | None, allowed_hosts: tuple[str, ...]) -> bool:
    """Exact authority comparison; wildcards and suffix matching are never used."""
    if not host_header:
        return False
    return host_header.strip().lower() in allowed_hosts


def origin_allowed(
    request: Request, allowed_hosts: tuple[str, ...], trusted_proxies: frozenset[str]
) -> bool:
    """Validate the Origin header of a browser mutation when one is present."""
    origin = request.headers.get("Origin")
    if origin is None:
        return True
    if origin.strip().lower() == "null":
        # Chrome sends ``Origin: null`` for same-origin form posts when the
        # response sets Referrer-Policy: no-referrer.  The CSRF token remains
        # the primary control for these requests; Sec-Fetch-Site is checked
        # separately by the admin app.
        return True
    parts = urlsplit(origin)
    if parts.scheme not in {"http", "https"} or parts.path not in {"", "/"}:
        return False
    if not parts.hostname or parts.netloc.lower() not in allowed_hosts:
        return False
    return parts.scheme == effective_scheme(request, trusted_proxies)


def session_is_valid(
    *, generation: object, issued_at: object, current_generation: int, lifetime_seconds: int
) -> bool:
    if not isinstance(generation, int) or not isinstance(issued_at, int):
        return False
    if generation != current_generation:
        return False
    return 0 <= time.time() - issued_at <= lifetime_seconds


def apply_security_headers(
    response: Response,
    *,
    csp: str = "default-src 'none'",
    no_store: bool = True,
    hsts: bool = False,
) -> Response:
    headers = response.headers
    headers["Content-Security-Policy"] = csp
    headers["X-Content-Type-Options"] = "nosniff"
    headers["Referrer-Policy"] = "no-referrer"
    headers["X-Frame-Options"] = "DENY"
    if no_store:
        headers["Cache-Control"] = "no-store"
    if hsts:
        headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


class RateLimiter:
    """Bounded token-bucket limiter keyed by opaque strings.

    ``capacity`` is the burst size and ``per_second`` the refill rate.  State is
    pruned lazily and never exceeds ``max_keys``; when the table is full and new
    keys keep arriving, requests are denied (fail closed) instead of growing
    memory without bound.
    """

    def __init__(self, *, capacity: int, per_second: float, max_keys: int = 4096) -> None:
        if capacity < 1 or per_second <= 0 or max_keys < 1:
            raise ValueError("invalid rate limiter configuration")
        self._capacity = float(capacity)
        self._rate = float(per_second)
        self._max_keys = max_keys
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            if len(self._buckets) >= self._max_keys // 4 * 3:
                self._prune(now)
            entry = self._buckets.get(key)
            if entry is None:
                if len(self._buckets) >= self._max_keys:
                    return False
                self._buckets[key] = (self._capacity - 1.0, now)
                return True
            tokens, stamp = entry
            tokens = min(self._capacity, tokens + (now - stamp) * self._rate)
            if tokens < 1.0:
                self._buckets[key] = (tokens, now)
                return False
            self._buckets[key] = (tokens - 1.0, now)
            return True

    def _prune(self, now: float) -> None:
        stale = [
            key
            for key, (tokens, stamp) in self._buckets.items()
            if tokens + (now - stamp) * self._rate >= self._capacity
        ]
        for key in stale:
            del self._buckets[key]
