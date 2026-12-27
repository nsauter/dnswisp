"""Private administration UI: its own Flask app with disjoint routes.

Multi-user administration with two roles:

* ``admin`` manages zones, hosts, tokens, users and sees the full activity log.
* ``zone_admin`` manages hosts and tokens only inside assigned zones.

Sessions are signed cookies containing only a user id, the user's session
generation and an issue timestamp.  Every browser mutation is CSRF protected
and checked against the Host/Origin allowlist.
"""

from __future__ import annotations

import contextlib
import ipaddress
import logging
import math
import platform
import re
import sys
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_wtf import CSRFProtect
from werkzeug.exceptions import MethodNotAllowed

from . import __version__, access, resource_dir
from .access import AccessDenied
from .auth import (
    ADMIN_CSP,
    SESSION_GENERATION_KEY,
    SESSION_ISSUED_KEY,
    SESSION_USER_KEY,
    RateLimiter,
    apply_security_headers,
    client_ip,
    effective_scheme,
    hash_password,
    host_allowed,
    origin_allowed,
    password_needs_rehash,
    session_is_valid,
    validate_password,
    verify_password,
)
from .config import Config
from .database import (
    ROLE_ADMIN,
    ROLE_ZONE_ADMIN,
    ConflictError,
    HostRecord,
    LimitError,
    NotFoundError,
    Principal,
    RecordRecord,
    Store,
    UserRecord,
    ValidationError,
    canonical_name,
    canonical_record_name,
    normalize_record_values,
    normalize_username,
    require_host_name,
    validate_record_type,
    validate_role,
)
from .settings import (
    RuntimeSettings,
    effective_update_base_url,
    load_runtime_settings,
    parse_update_bind,
    save_runtime_settings,
)

__all__ = ["create_app"]

log = logging.getLogger(__name__)

LOGIN_RATE_CAPACITY = 5
LOGIN_RATE_PER_SECOND = 1.0 / 12.0
PENDING_SECRET_TTL = 300.0
PENDING_SECRET_LIMIT = 100
ACTIVITY_PAGE_SIZE = 50

ROLE_LABELS = {
    ROLE_ADMIN: "Administrator",
    ROLE_ZONE_ADMIN: "Zone administrator",
}


@dataclass(frozen=True, slots=True)
class DnsEntry:
    """Read-only union of a dynamic host and a static RRset for the DNS table."""

    name: str
    zone: str
    zone_id: int
    source: str
    types: tuple[str, ...]
    values: tuple[str, ...]
    ttl: int
    host_id: int | None = None
    record_id: int | None = None
    last_checkin: float | None = None
    token_count: int = 0


def _load_session_secret(path: Path) -> str:
    try:
        secret = path.read_text(encoding="ascii").strip()
    except FileNotFoundError as exc:
        raise RuntimeError(f"session secret missing: {path} (run 'dnswisp init' first)") from exc
    except OSError as exc:
        raise RuntimeError(f"cannot read session secret {path}: {exc}") from exc
    if len(secret) < 64:
        raise RuntimeError(f"session secret {path} is too short; regenerate it")
    return secret


class _PendingSecrets:
    """Short-lived in-process store for secrets shown exactly once."""

    def __init__(self, ttl: float = PENDING_SECRET_TTL, limit: int = PENDING_SECRET_LIMIT) -> None:
        self._ttl = ttl
        self._limit = limit
        self._items: dict[str, tuple[str, float]] = {}
        self._lock = threading.Lock()

    def put(self, token_id: str, secret: str) -> None:
        now = time.monotonic()
        with self._lock:
            self._prune(now)
            if len(self._items) >= self._limit:
                oldest = min(self._items, key=lambda key: self._items[key][1])
                del self._items[oldest]
            self._items[token_id] = (secret, now)

    def pop(self, token_id: str) -> str | None:
        now = time.monotonic()
        with self._lock:
            self._prune(now)
            item = self._items.pop(token_id, None)
        if item is None:
            return None
        secret, stamp = item
        return secret if now - stamp <= self._ttl else None

    def _prune(self, now: float) -> None:
        stale = [key for key, (_, stamp) in self._items.items() if now - stamp > self._ttl]
        for key in stale:
            del self._items[key]


def _utc_string(epoch: float | None) -> str:
    if epoch is None:
        return "never"
    return datetime.fromtimestamp(float(epoch), tz=UTC).strftime("%Y-%m-%d %H:%M UTC")


def _relative(epoch: float | None) -> str:
    if epoch is None:
        return "never"
    delta = max(0.0, time.time() - float(epoch))
    if delta < 60:
        return "just now" if delta < 10 else f"{int(delta)}s ago"
    if delta < 3600:
        return f"{int(delta // 60)} min ago"
    if delta < 86400:
        return f"{int(delta // 3600)} h ago"
    return f"{int(delta // 86400)} d ago"


def _iso_utc(epoch: float | None) -> str:
    if epoch is None:
        return ""
    return datetime.fromtimestamp(float(epoch), tz=UTC).isoformat(timespec="seconds")


def create_app(store: Store, config: Config, *, update_listener: Any | None = None) -> Flask:
    base = resource_dir()
    app = Flask(
        "dnswisp.admin",
        template_folder=str(base / "templates"),
        static_folder=str(base / "static"),
        static_url_path="/static",
    )
    app.secret_key = _load_session_secret(config.server.secret_path)
    app.config.update(
        SESSION_COOKIE_NAME="dnswisp_admin",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=config.admin.require_https,
        SESSION_COOKIE_PATH="/",
        SESSION_COOKIE_DOMAIN=None,
        SESSION_PERMANENT=False,
        MAX_CONTENT_LENGTH=32768,
        WTF_CSRF_TIME_LIMIT=None,
        WTF_CSRF_SSL_STRICT=False,
        PROPAGATE_EXCEPTIONS=False,
    )
    CSRFProtect(app)
    login_limiter = RateLimiter(capacity=LOGIN_RATE_CAPACITY, per_second=LOGIN_RATE_PER_SECOND)
    pending = _PendingSecrets()
    app.extensions["dnswisp"] = {
        "store": store,
        "config": config,
        "pending": pending,
        "login_limiter": login_limiter,
        "update_listener": update_listener,
    }

    lifetime_seconds = config.admin.session_lifetime_hours * 3600
    app_started_at = time.time()

    def error_page(status: int, message: str) -> tuple[str, int]:
        return render_template("error.html", status=status, message=message), status

    def require_admin_or_403() -> None:
        principal = getattr(g, "principal", None)
        if principal is None or not principal.is_admin:
            abort(403)

    def host_for(host_id: int) -> HostRecord:
        try:
            return access.require_host(store, g.principal, host_id)
        except NotFoundError:
            abort(404)
        except AccessDenied:
            abort(403)

    def host_for_token(token_id: str) -> HostRecord:
        try:
            return access.require_host_for_token(store, g.principal, token_id)
        except NotFoundError:
            abort(404)
        except AccessDenied:
            abort(403)

    def record_for(record_id: int) -> RecordRecord:
        try:
            return access.require_record(store, g.principal, record_id)
        except NotFoundError:
            abort(404)
        except AccessDenied:
            abort(403)

    def token_target_for(token_id: str) -> dict[str, Any]:
        token = store.get_token(token_id)
        if token is None:
            abort(404)
        if token.host_id is not None:
            host = host_for(token.host_id)
            return {
                "kind": "host",
                "name": host.name,
                "host": host,
                "edit_url": url_for("host_edit", host_id=host.id),
                "tokens_url": url_for("host_tokens", host_id=host.id),
            }
        if token.record_id is not None:
            record = record_for(token.record_id)
            return {
                "kind": "record",
                "name": record.name,
                "record": record,
                "edit_url": url_for("record_edit", record_id=record.id),
                "tokens_url": url_for("record_tokens", record_id=record.id),
            }
        abort(404)

    def zone_for(zone_id: int) -> dict[str, Any]:
        try:
            return access.require_zone(store, g.principal, zone_id)
        except NotFoundError:
            abort(404)
        except AccessDenied:
            abort(403)

    @app.before_request
    def guard() -> Response | None:
        g.started = time.monotonic()
        cfg = config.admin
        g.client = client_ip(request, cfg.trusted_proxy_ips)
        if not host_allowed(request.host, cfg.allowed_hosts):
            return error_page(400, "Unexpected Host header")
        if cfg.require_https and effective_scheme(request, cfg.trusted_proxy_ips) != "https":
            return error_page(403, "This administration interface requires HTTPS")
        if request.method == "POST":
            if not origin_allowed(request, cfg.allowed_hosts, cfg.trusted_proxy_ips):
                return error_page(403, "Cross-origin request rejected")
            site = request.headers.get("Sec-Fetch-Site")
            if site is not None and site not in {"same-origin", "none"}:
                return error_page(403, "Cross-site request rejected")
        if request.routing_exception is not None:
            if isinstance(request.routing_exception, MethodNotAllowed):
                raise request.routing_exception
            return error_page(404, "Page not found")
        if request.endpoint == "static":
            g.principal = None
            g.signed_in = False
            return None

        g.principal = None
        g.signed_in = False
        uid = session.get(SESSION_USER_KEY)
        state = store.user_session(uid) if isinstance(uid, int) else None
        if state is not None:
            principal, generation = state
            if session_is_valid(
                generation=session.get(SESSION_GENERATION_KEY),
                issued_at=session.get(SESSION_ISSUED_KEY),
                current_generation=generation,
                lifetime_seconds=lifetime_seconds,
            ):
                g.principal = principal
                g.signed_in = True

        if request.endpoint in {"login", "login_submit"}:
            return None
        if not g.signed_in:
            session.clear()
            return redirect(url_for("login"))
        return None

    @app.after_request
    def finalize(response: Response) -> Response:
        apply_security_headers(
            response,
            csp=ADMIN_CSP,
            no_store=True,
            hsts=config.admin.require_https,
        )
        started = getattr(g, "started", None)
        duration_ms = (time.monotonic() - started) * 1000 if started else 0.0
        route = request.url_rule.rule if request.url_rule is not None else "-"
        principal = getattr(g, "principal", None)
        log.info(
            "request method=%s route=%s status=%s duration_ms=%.1f remote=%s user=%s",
            request.method,
            route,
            response.status_code,
            duration_ms,
            getattr(g, "client", "-"),
            principal.username if principal is not None else "-",
        )
        return response

    def current_runtime_settings() -> RuntimeSettings:
        return load_runtime_settings(store, config)

    def settings_template(
        runtime: RuntimeSettings,
        *,
        values: dict[str, Any],
        errors: dict[str, str],
    ) -> str:
        return render_template(
            "settings.html",
            runtime=runtime,
            stored=store.get_settings(),
            values=values,
            errors=errors,
            update_listener=f"{runtime.update_bind}:{config.update.port}",
            update_listener_port=config.update.port,
            update_bind_is_loopback=ipaddress.ip_address(runtime.update_bind).is_loopback,
            update_allowed_hosts=", ".join(config.update.allowed_hosts),
            update_require_https=config.update.require_https,
            update_trusted_proxies=", ".join(sorted(config.update.trusted_proxy_ips)),
        )

    @app.context_processor
    def inject_globals() -> dict[str, Any]:
        endpoint = request.endpoint or ""
        if endpoint.startswith(("host", "token")) or endpoint in {
            "new_entry",
            "records_all",
            "record_new_zone",
            "record_edit",
            "record_update",
            "record_confirm_delete",
            "record_delete",
        }:
            active_nav = "hosts"
        elif endpoint in {"records", "record_new", "record_create"} or endpoint.startswith("zone"):
            active_nav = "zones"
        elif endpoint.startswith("user"):
            active_nav = "users"
        elif endpoint in {"activity", "settings", "info", "docs"}:
            active_nav = endpoint
        else:
            active_nav = ""
        principal: Principal | None = getattr(g, "principal", None)
        runtime = current_runtime_settings()
        return {
            "app_version": __version__,
            "update_base_url": effective_update_base_url(config, runtime.update_bind),
            "peer_ip_detection": runtime.allow_peer_ip_detection,
            "admin_https": config.admin.require_https,
            "signed_in": getattr(g, "signed_in", False),
            "current_user": principal,
            "is_admin": bool(principal and principal.is_admin),
            "role_label": ROLE_LABELS.get(principal.role, "") if principal else "",
            "initials": principal.username[:2].upper() if principal else "",
            "active_nav": active_nav,
            "role_labels": ROLE_LABELS,
        }

    app.jinja_env.filters["epoch"] = _utc_string
    app.jinja_env.filters["relative"] = _relative
    app.jinja_env.filters["iso"] = _iso_utc

    @app.get("/login")
    def login() -> Response:
        if g.signed_in:
            return redirect(url_for("hosts"))
        return render_template("login.html", error=None, username="")

    @app.post("/login")
    def login_submit() -> Response | tuple[str, int]:
        if not store.list_users():
            return error_page(503, "No user account exists")
        limiter = app.extensions["dnswisp"]["login_limiter"]
        if not limiter.allow(g.client):
            return error_page(429, "Too many login attempts. Wait a minute and try again.")
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        record = store.user_auth(username)
        if record is None or not verify_password(password, record[1]):
            log.warning("login failed user=%s remote=%s", username[:32] or "-", g.client)
            return (
                render_template(
                    "login.html", error="Invalid username or password.", username=username
                ),
                401,
            )
        if password_needs_rehash(record[1]):
            store.rehash_user_password(record[0], hash_password(password))
        session.clear()
        session[SESSION_USER_KEY] = record[0]
        session[SESSION_GENERATION_KEY] = record[2]
        session[SESSION_ISSUED_KEY] = int(time.time())
        store.add_audit(username, "user.login", f"remote={g.client}")
        return redirect(url_for("hosts"))

    @app.post("/logout")
    def logout() -> Response:
        principal: Principal | None = getattr(g, "principal", None)
        session.clear()
        if principal is not None:
            store.add_audit(principal.username, "user.logout", f"remote={g.client}")
        return redirect(url_for("login"))

    @app.get("/")
    def index() -> Response:
        return redirect(url_for("hosts"))

    def zones_or_empty() -> list[dict[str, Any]]:
        return access.visible_zones(store, g.principal)

    def parse_host_form(host: HostRecord | None) -> tuple[dict[str, Any], dict[str, str], Any]:
        values = {
            key: request.form.get(key, "").strip()
            for key in ("label", "zone_id", "ttl", "ipv4", "ipv6")
        }
        errors: dict[str, str] = {}
        zones = {str(zone["id"]): zone for zone in zones_or_empty()}
        zone = zones.get(values["zone_id"])
        if zone is None:
            errors["zone_id"] = "Choose a zone you manage."
            zone = None
        label = values["label"].rstrip(".").lower()
        if not label:
            errors["label"] = "Enter a hostname label."
        elif "." in label:
            errors["label"] = "Enter only the part before the zone, e.g. 'home'."
        elif label.startswith("-") or label.endswith("-"):
            errors["label"] = "Labels must not start or end with a hyphen."
        try:
            ttl = int(values["ttl"])
        except ValueError:
            ttl = 0
            errors["ttl"] = "TTL must be a number of seconds."
        if "ttl" not in errors and not 30 <= ttl <= 86400:
            errors["ttl"] = "TTL must be between 30 and 86400 seconds."
        ipv4 = _admin_address(values["ipv4"], 4, errors, "ipv4")
        ipv6 = _admin_address(values["ipv6"], 6, errors, "ipv6")
        name = None
        if zone is not None and "label" not in errors:
            name = f"{label}.{zone['name']}"
            try:
                canonical_name(name)
            except ValidationError as exc:
                errors["label"] = str(exc)
        data = {
            "name": name,
            "zone_id": int(zone["id"]) if zone else None,
            "ttl": ttl,
            "ipv4": ipv4,
            "ipv6": ipv6,
            "zone": zone,
        }
        return values, errors, data

    def new_entry_defaults(
        zones: list[dict[str, Any]], rtype: str, zone_id: str = ""
    ) -> dict[str, str]:
        values = _record_form_defaults(rtype)
        values["zone_id"] = zone_id or (str(zones[0]["id"]) if zones else "")
        values["create_token"] = ""
        return values

    def parse_new_entry_form(
        zones: list[dict[str, Any]],
    ) -> tuple[dict[str, str], dict[str, str], dict[str, Any]]:
        values = _record_form_defaults()
        for key in values:
            values[key] = request.form.get(key, values[key]).strip()
        values["rtype"] = values["rtype"].upper()
        if values["rtype"] in {"A", "AAAA"}:
            values["values"] = "\n".join(
                item.strip() for item in request.form.getlist("values") if item.strip()
            )
        values["zone_id"] = request.form.get("zone_id", "").strip()
        values["create_token"] = "yes" if request.form.get("create_token") == "yes" else ""
        errors: dict[str, str] = {}
        zone = next((item for item in zones if str(item["id"]) == values["zone_id"]), None)
        if zone is None:
            errors["zone_id"] = "Choose a zone assigned to your account."
            zone_name = ""
        else:
            zone_name = str(zone["name"])
        rtype = None
        try:
            rtype = validate_record_type(values["rtype"])
        except ValidationError as exc:
            errors["rtype"] = str(exc)
        try:
            ttl = int(values["ttl"])
        except ValueError:
            ttl = 0
            errors["ttl"] = "TTL must be a number of seconds."
        if "ttl" not in errors and not 30 <= ttl <= 86400:
            errors["ttl"] = "TTL must be between 30 and 86400 seconds."
        name = None
        if zone is not None:
            try:
                name = canonical_record_name(values["name"], zone_name)
                if values["create_token"] and rtype in {"A", "AAAA"}:
                    name = require_host_name(name, zone_name)
            except ValidationError as exc:
                errors["name"] = str(exc)
        normalized: tuple[str, ...] = ()
        if rtype is not None:
            raw_values = _record_raw_values(values, rtype, set(request.form))
            if values["create_token"] and rtype in {"A", "AAAA"} and not raw_values:
                normalized = ()
            else:
                try:
                    normalized = normalize_record_values(rtype, raw_values, zone_name)
                except ValidationError as exc:
                    errors["values"] = str(exc)
            if values["create_token"] and rtype in {"A", "AAAA"} and len(normalized) > 1:
                errors["values"] = "A dynamic A/AAAA entry accepts at most one address."
        data = {
            "zone": zone,
            "zone_id": int(zone["id"]) if zone else None,
            "name": name,
            "rtype": rtype,
            "ttl": ttl,
            "values": normalized,
            "token": bool(values["create_token"]),
        }
        return values, errors, data

    @app.get("/new")
    def new_entry() -> str:
        zones = zones_or_empty()
        requested = request.args.get("rtype", "A").strip().upper()
        try:
            rtype = validate_record_type(requested)
        except ValidationError:
            rtype = "A"
        zone_id = request.args.get("zone", "").strip()
        if not any(str(zone["id"]) == zone_id for zone in zones):
            zone_id = str(zones[0]["id"]) if zones else ""
        return render_template(
            "new_entry.html",
            zones=zones,
            values=new_entry_defaults(zones, rtype, zone_id),
            errors={},
            record_types=RECORD_TYPE_ORDER,
        )

    @app.post("/new")
    def new_entry_create() -> Response | tuple[str, int]:
        zones = zones_or_empty()
        values, errors, data = parse_new_entry_form(zones)
        if errors:
            return (
                render_template(
                    "new_entry.html",
                    zones=zones,
                    values=values,
                    errors=errors,
                    record_types=RECORD_TYPE_ORDER,
                ),
                400,
            )
        try:
            if data["token"] and data["rtype"] in {"A", "AAAA"}:
                host_id = access.create_host(
                    store,
                    g.principal,
                    name=data["name"],
                    zone_id=data["zone_id"],
                    ttl=data["ttl"],
                    ipv4=(data["values"][0] if data["rtype"] == "A" and data["values"] else None),
                    ipv6=(
                        data["values"][0] if data["rtype"] == "AAAA" and data["values"] else None
                    ),
                )
                token, secret = access.create_token(store, g.principal, host_id)
                pending.put(token.id, secret)
                flash(
                    "Entry and router token created. Copy the secret now: it is shown only once.",
                    "success",
                )
                return redirect(url_for("token_secret", token_id=token.id))
            record_id = access.create_record(
                store,
                g.principal,
                data["zone_id"],
                name=data["name"],
                rtype=data["rtype"],
                ttl=data["ttl"],
                values=data["values"],
            )
            if data["token"]:
                token, secret = access.create_record_token(store, g.principal, record_id)
                pending.put(token.id, secret)
                flash(
                    "Record and token created. Copy the secret now: it is shown only once.",
                    "success",
                )
                return redirect(url_for("token_secret", token_id=token.id))
        except (ValidationError, ConflictError, LimitError, NotFoundError, AccessDenied) as exc:
            errors["form"] = str(exc)
            return (
                render_template(
                    "new_entry.html",
                    zones=zones,
                    values=values,
                    errors=errors,
                    record_types=RECORD_TYPE_ORDER,
                ),
                400,
            )
        flash("Record created.", "success")
        return redirect(url_for("hosts", source="static", zone=data["zone_id"]))

    @app.get("/hosts")
    def hosts() -> str:
        zones = zones_or_empty()
        query = request.args.get("q", "").strip()[:100]
        updated = request.args.get("updated", "any")
        if updated not in {"any", "1d", "7d", "30d", "never", "stale"}:
            updated = "any"
        source = request.args.get("source", "any")
        if source not in {"any", "dynamic", "static"}:
            source = "any"
        zone_filter: int | None = None
        raw_zone = request.args.get("zone", "").strip()
        if raw_zone.isdigit():
            zone_filter = int(raw_zone)
            if not any(int(zone["id"]) == zone_filter for zone in zones):
                abort(403)

        token_counts = store.active_token_counts()
        record_token_counts = store.active_record_token_counts()
        entries: list[DnsEntry] = []
        for host in access.visible_hosts(store, g.principal):
            if zone_filter is not None and host.zone_id != zone_filter:
                continue
            types = tuple(
                label
                for label, value in (("A", host.ipv4), ("AAAA", host.ipv6))
                if value is not None
            )
            values = tuple(value for value in (host.ipv4, host.ipv6) if value is not None)
            token_count = token_counts.get(host.id, 0)
            entries.append(
                DnsEntry(
                    name=host.name,
                    zone=host.zone,
                    zone_id=host.zone_id,
                    source="dynamic" if token_count else "static",
                    types=types,
                    values=values,
                    ttl=host.ttl,
                    host_id=host.id,
                    last_checkin=host.last_checkin,
                    token_count=token_count,
                )
            )
        for zone in zones:
            if zone_filter is not None and int(zone["id"]) != zone_filter:
                continue
            for record in access.list_records(store, g.principal, int(zone["id"])):
                token_count = record_token_counts.get(record.id, 0)
                entries.append(
                    DnsEntry(
                        name=record.name,
                        zone=record.zone,
                        zone_id=record.zone_id,
                        source="dynamic" if token_count else "static",
                        types=(record.rtype,),
                        values=record.values,
                        ttl=record.ttl,
                        record_id=record.id,
                        token_count=token_count,
                    )
                )

        if source != "any":
            entries = [entry for entry in entries if entry.source == source]
        if query:
            needle = query.lower()
            entries = [
                entry
                for entry in entries
                if needle in entry.name.lower()
                or needle in entry.zone.lower()
                or any(needle in value.lower() for value in entry.values)
                or any(needle == rtype.lower() for rtype in entry.types)
            ]
        now = time.time()
        if updated in {"1d", "7d", "30d"}:
            cutoff = now - {"1d": 86400, "7d": 604800, "30d": 2592000}[updated]
            entries = [
                entry
                for entry in entries
                if entry.last_checkin is not None and entry.last_checkin >= cutoff
            ]
        elif updated == "never":
            entries = [
                entry
                for entry in entries
                if entry.host_id is not None and entry.last_checkin is None
            ]
        elif updated == "stale":
            cutoff = now - 604800
            entries = [
                entry
                for entry in entries
                if entry.host_id is not None
                and (entry.last_checkin is None or entry.last_checkin < cutoff)
            ]

        entries.sort(
            key=lambda entry: (
                entry.zone,
                entry.name,
                0 if entry.token_count else 1,
                0 if entry.host_id is not None else 1,
                entry.types,
            )
        )
        return render_template(
            "hosts.html",
            entries=entries,
            zones=zones,
            query=query,
            updated=updated,
            source=source,
            zone_filter=zone_filter,
        )

    @app.get("/hosts/new")
    def host_new() -> str:
        zones = zones_or_empty()
        values = {
            "label": "",
            "zone_id": str(zones[0]["id"]) if zones else "",
            "ttl": str(zones[0]["default_ttl"]) if zones else "60",
            "ipv4": "",
            "ipv6": "",
        }
        return render_template(
            "host_form.html", mode="new", host=None, zones=zones, values=values, errors={}
        )

    @app.post("/hosts/new")
    def host_create() -> Response | tuple[str, int]:
        zones = zones_or_empty()
        values, errors, data = parse_host_form(None)
        if not zones:
            errors.setdefault("zone_id", "No zone is assigned to your account.")
        if errors:
            return (
                render_template(
                    "host_form.html",
                    mode="new",
                    host=None,
                    zones=zones,
                    values=values,
                    errors=errors,
                ),
                400,
            )
        try:
            access.create_host(
                store,
                g.principal,
                name=data["name"],
                zone_id=data["zone_id"],
                ttl=data["ttl"],
                ipv4=data["ipv4"],
                ipv6=data["ipv6"],
            )
        except (ValidationError, ConflictError, LimitError, NotFoundError, AccessDenied) as exc:
            errors["form"] = str(exc)
            return (
                render_template(
                    "host_form.html",
                    mode="new",
                    host=None,
                    zones=zones,
                    values=values,
                    errors=errors,
                ),
                400,
            )
        flash("Host created. Add a token from the host list when you need one.", "success")
        return redirect(url_for("hosts"))

    @app.get("/hosts/<int:host_id>")
    def host_edit(host_id: int) -> str:
        host = host_for(host_id)
        values = {
            "label": _host_label(host.name, host.zone),
            "zone_id": str(host.zone_id),
            "ttl": str(host.ttl),
            "ipv4": host.ipv4 or "",
            "ipv6": host.ipv6 or "",
        }
        return render_template(
            "host_form.html",
            mode="edit",
            host=host,
            zones=zones_or_empty(),
            values=values,
            errors={},
        )

    @app.post("/hosts/<int:host_id>")
    def host_update(host_id: int) -> Response | tuple[str, int]:
        host = host_for(host_id)
        values, errors, data = parse_host_form(host)
        if errors:
            return (
                render_template(
                    "host_form.html",
                    mode="edit",
                    host=host,
                    zones=zones_or_empty(),
                    values=values,
                    errors=errors,
                ),
                400,
            )
        try:
            access.update_host(
                store,
                g.principal,
                host_id,
                name=data["name"],
                zone_id=data["zone_id"],
                ttl=data["ttl"],
                ipv4=data["ipv4"],
                ipv6=data["ipv6"],
            )
        except (ValidationError, ConflictError, LimitError, NotFoundError, AccessDenied) as exc:
            errors["form"] = str(exc)
            return (
                render_template(
                    "host_form.html",
                    mode="edit",
                    host=host,
                    zones=zones_or_empty(),
                    values=values,
                    errors=errors,
                ),
                400,
            )
        flash("Host updated.", "success")
        return redirect(url_for("hosts"))

    @app.get("/hosts/<int:host_id>/delete")
    def host_confirm_delete(host_id: int) -> str:
        host = host_for(host_id)
        return render_template(
            "confirm_delete_host.html",
            host=host,
            active_tokens=access.count_active_tokens(store, g.principal, host_id),
        )

    @app.post("/hosts/<int:host_id>/delete")
    def host_delete(host_id: int) -> Response | tuple[str, int]:
        host = host_for(host_id)
        if request.form.get("confirm") != "yes":
            return error_page(400, "Deletion was not confirmed")
        access.delete_host(store, g.principal, host_id)
        flash(f"Host {host.name} deleted. Its tokens are revoked.", "success")
        return redirect(url_for("hosts"))

    @app.get("/hosts/<int:host_id>/tokens")
    def host_tokens(host_id: int) -> str:
        host = host_for(host_id)
        return render_template(
            "host_tokens.html",
            target_kind="host",
            target_name=host.name,
            target_edit_url=url_for("host_edit", host_id=host.id),
            create_url=url_for("token_create", host_id=host.id),
            tokens=access.list_tokens(store, g.principal, host_id),
            active=access.count_active_tokens(store, g.principal, host_id),
            limit=store.max_tokens_per_host,
        )

    @app.post("/hosts/<int:host_id>/tokens/new")
    def token_create(host_id: int) -> Response | tuple[str, int]:
        host_for(host_id)
        try:
            record, secret = access.create_token(store, g.principal, host_id)
        except LimitError as exc:
            flash(str(exc), "error")
            return redirect(url_for("host_tokens", host_id=host_id))
        pending.put(record.id, secret)
        flash("Token created. Copy the secret now: it is shown only once.", "success")
        return redirect(url_for("token_secret", token_id=record.id))

    @app.get("/records/<int:record_id>/tokens")
    def record_tokens(record_id: int) -> str:
        record = record_for(record_id)
        return render_template(
            "host_tokens.html",
            target_kind="record",
            target_name=record.name,
            target_edit_url=url_for("record_edit", record_id=record.id),
            create_url=url_for("record_token_create", record_id=record.id),
            tokens=access.list_record_tokens(store, g.principal, record_id),
            active=access.count_active_record_tokens(store, g.principal, record_id),
            limit=store.max_tokens_per_host,
        )

    @app.post("/records/<int:record_id>/tokens/new")
    def record_token_create(record_id: int) -> Response | tuple[str, int]:
        record_for(record_id)
        try:
            record, secret = access.create_record_token(store, g.principal, record_id)
        except LimitError as exc:
            flash(str(exc), "error")
            return redirect(url_for("record_tokens", record_id=record_id))
        pending.put(record.id, secret)
        flash("Record token created. Copy the secret now: it is shown only once.", "success")
        return redirect(url_for("token_secret", token_id=record.id))

    @app.get("/tokens/<token_id>/secret")
    def token_secret(token_id: str) -> Response | str:
        target = token_target_for(token_id)
        secret = pending.pop(token_id)
        if secret is None:
            flash("That secret is no longer available. Create or rotate a token instead.", "error")
            return redirect(target["tokens_url"])
        if target["kind"] == "host":
            return render_template(
                "token_created.html",
                token_id=token_id,
                secret=secret,
                host=target["host"],
                peer_ip_detection=current_runtime_settings().allow_peer_ip_detection,
            )
        return render_template(
            "record_token_created.html",
            token_id=token_id,
            secret=secret,
            record=target["record"],
        )

    @app.post("/tokens/<token_id>/rotate")
    def token_rotate(token_id: str) -> Response | tuple[str, int]:
        target = token_target_for(token_id)
        try:
            secret = access.rotate_token(store, g.principal, token_id)
        except (ConflictError, NotFoundError) as exc:
            flash(str(exc), "error")
            return redirect(target["tokens_url"])
        pending.put(token_id, secret)
        flash("Token rotated. The previous secret no longer works.", "success")
        return redirect(url_for("token_secret", token_id=token_id))

    @app.post("/tokens/<token_id>/revoke")
    def token_revoke(token_id: str) -> Response | tuple[str, int]:
        target = token_target_for(token_id)
        access.revoke_token(store, g.principal, token_id)
        flash("Token revoked. It can no longer update its target.", "success")
        return redirect(target["tokens_url"])

    def zone_defaults() -> dict[str, str]:
        return {
            "name": "",
            "ns": "",
            "soa_mname": "",
            "soa_rname": "",
            "default_ttl": "60",
            "negative_ttl": "60",
            "refresh": "3600",
            "retry": "600",
            "expire": "604800",
        }

    def parse_zone_form(zone: dict[str, Any] | None) -> tuple[dict[str, str], dict[str, str], Any]:
        values = {key: request.form.get(key, "").strip() for key in zone_defaults()}
        if zone is not None:
            values["name"] = zone["name"]
        errors: dict[str, str] = {}
        nameservers = [
            line.strip() for line in values["ns"].replace(",", "\n").splitlines() if line.strip()
        ]
        if not nameservers:
            errors["ns"] = "Enter at least one nameserver, one per line."
        numbers: dict[str, int] = {}
        for key, default in (
            ("default_ttl", 60),
            ("negative_ttl", 60),
            ("refresh", 3600),
            ("retry", 600),
            ("expire", 604800),
        ):
            raw = values[key]
            if not raw:
                numbers[key] = default
                continue
            try:
                numbers[key] = int(raw)
            except ValueError:
                errors[key] = "Enter a whole number of seconds."
        data = {
            "name": values["name"],
            "ns": nameservers,
            "soa_mname": values["soa_mname"] or None,
            "soa_rname": values["soa_rname"] or None,
            **numbers,
        }
        return values, errors, data

    def _zone_dict(zone_id: int) -> dict[str, Any] | None:
        for zone in store.list_zones():
            if int(zone["id"]) == int(zone_id):
                return zone
        return None

    @app.get("/zones")
    def zones() -> str:
        return render_template("zones.html", zones=zones_or_empty())

    @app.get("/zones/new")
    def zone_new() -> str:
        require_admin_or_403()
        return render_template(
            "zone_form.html", mode="new", zone=None, values=zone_defaults(), errors={}
        )

    @app.post("/zones/new")
    def zone_create() -> Response | tuple[str, int]:
        require_admin_or_403()
        values, errors, data = parse_zone_form(None)
        if errors:
            return (
                render_template(
                    "zone_form.html", mode="new", zone=None, values=values, errors=errors
                ),
                400,
            )
        try:
            store.create_zone(
                name=data["name"],
                ns=data["ns"],
                soa_mname=data["soa_mname"],
                soa_rname=data["soa_rname"],
                default_ttl=data["default_ttl"],
                negative_ttl=data["negative_ttl"],
                refresh=data["refresh"],
                retry=data["retry"],
                expire=data["expire"],
                actor=g.principal.username,
            )
        except (ValidationError, ConflictError, LimitError) as exc:
            errors["form"] = str(exc)
            return (
                render_template(
                    "zone_form.html", mode="new", zone=None, values=values, errors=errors
                ),
                400,
            )
        flash("Zone created.", "success")
        return redirect(url_for("zones"))

    @app.get("/zones/<int:zone_id>")
    def zone_edit(zone_id: int) -> str | tuple[str, int]:
        require_admin_or_403()
        zone = _zone_dict(zone_id)
        if zone is None:
            return error_page(404, "Zone not found")
        values = {
            "name": zone["name"],
            "ns": "\n".join(zone["ns"]),
            "soa_mname": zone["soa_mname"],
            "soa_rname": zone["soa_rname"],
            "default_ttl": str(zone["default_ttl"]),
            "negative_ttl": str(zone["negative_ttl"]),
            "refresh": str(zone["refresh"]),
            "retry": str(zone["retry"]),
            "expire": str(zone["expire"]),
        }
        return render_template("zone_form.html", mode="edit", zone=zone, values=values, errors={})

    @app.post("/zones/<int:zone_id>")
    def zone_update(zone_id: int) -> Response | tuple[str, int]:
        require_admin_or_403()
        zone = _zone_dict(zone_id)
        if zone is None:
            return error_page(404, "Zone not found")
        values, errors, data = parse_zone_form(zone)
        if errors:
            return (
                render_template(
                    "zone_form.html", mode="edit", zone=zone, values=values, errors=errors
                ),
                400,
            )
        try:
            changed = store.update_zone(
                zone_id,
                ns=data["ns"],
                soa_mname=data["soa_mname"] or zone["soa_mname"],
                soa_rname=data["soa_rname"] or zone["soa_rname"],
                default_ttl=data["default_ttl"],
                negative_ttl=data["negative_ttl"],
                refresh=data["refresh"],
                retry=data["retry"],
                expire=data["expire"],
                actor=g.principal.username,
            )
        except (ValidationError, ConflictError, LimitError) as exc:
            errors["form"] = str(exc)
            return (
                render_template(
                    "zone_form.html", mode="edit", zone=zone, values=values, errors=errors
                ),
                400,
            )
        flash("Zone updated and serial bumped." if changed else "No changes.", "success")
        return redirect(url_for("zones"))

    @app.get("/zones/<int:zone_id>/delete")
    def zone_confirm_delete(zone_id: int) -> str | tuple[str, int]:
        require_admin_or_403()
        zone = _zone_dict(zone_id)
        if zone is None:
            return error_page(404, "Zone not found")
        return render_template("confirm_delete_zone.html", zone=zone)

    @app.post("/zones/<int:zone_id>/delete")
    def zone_delete(zone_id: int) -> Response | tuple[str, int]:
        require_admin_or_403()
        zone = _zone_dict(zone_id)
        if zone is None:
            return error_page(404, "Zone not found")
        confirm = request.form.get("confirm", "")
        if zone["host_count"]:
            if confirm != zone["name"]:
                return error_page(400, "Type the zone name to confirm deletion")
            cascade = True
        else:
            if confirm != "yes":
                return error_page(400, "Deletion was not confirmed")
            cascade = False
        try:
            removed = store.delete_zone(zone_id, cascade=cascade, actor=g.principal.username)
        except ConflictError as exc:
            return error_page(409, str(exc))
        flash(
            f"Zone {zone['name']} deleted"
            + (f" with {removed} host(s) and their tokens." if removed else "."),
            "success",
        )
        return redirect(url_for("zones"))

    # -- static records ----------------------------------------------------

    def parse_record_form(
        zone: dict[str, Any], existing: RecordRecord | None = None
    ) -> tuple[dict[str, str], dict[str, str], Any]:
        values = _record_form_defaults(existing.rtype if existing else "A")
        for key in values:
            values[key] = request.form.get(key, values[key]).strip()
        values["rtype"] = values["rtype"].upper()
        if values["rtype"] in {"A", "AAAA"}:
            values["values"] = "\n".join(
                item.strip() for item in request.form.getlist("values") if item.strip()
            )
        errors: dict[str, str] = {}
        zone_name = str(zone["name"])
        name = None
        try:
            name = canonical_record_name(values["name"], zone_name)
        except ValidationError as exc:
            errors["name"] = str(exc)
        rtype = None
        try:
            rtype = validate_record_type(values["rtype"])
        except ValidationError as exc:
            errors["rtype"] = str(exc)
        try:
            ttl = int(values["ttl"])
        except ValueError:
            ttl = 0
            errors["ttl"] = "TTL must be a number of seconds."
        if "ttl" not in errors and not 30 <= ttl <= 86400:
            errors["ttl"] = "TTL must be between 30 and 86400 seconds."
        normalized: tuple[str, ...] = ()
        if rtype is not None:
            try:
                normalized = normalize_record_values(
                    rtype,
                    _record_raw_values(values, rtype, set(request.form)),
                    zone_name,
                )
            except ValidationError as exc:
                errors["values"] = str(exc)
        data = {"name": name, "rtype": rtype, "ttl": ttl, "values": normalized}
        return values, errors, data

    @app.get("/records")
    def records_all() -> Response:
        zone = request.args.get("zone", "").strip()
        return redirect(
            url_for(
                "hosts",
                source="static",
                zone=zone if zone.isdigit() else None,
            )
        )

    @app.get("/records/new")
    def record_new_zone() -> Response | str:
        zones = zones_or_empty()
        if len(zones) == 1:
            return redirect(url_for("record_new", zone_id=zones[0]["id"]))
        return render_template("record_zone_chooser.html", zones=zones)

    @app.get("/zones/<int:zone_id>/records")
    def records(zone_id: int) -> str:
        zone = zone_for(zone_id)
        return render_template(
            "records.html",
            zone=zone,
            records=access.list_records(store, g.principal, zone_id),
        )

    @app.get("/zones/<int:zone_id>/records/new")
    def record_new(zone_id: int) -> str:
        zone = zone_for(zone_id)
        requested = request.args.get("rtype", "A").strip().upper()
        try:
            rtype = validate_record_type(requested)
        except ValidationError:
            rtype = "A"
        return render_template(
            "record_form.html",
            mode="new",
            zone=zone,
            record=None,
            values=_record_form_defaults(rtype),
            errors={},
            record_types=RECORD_TYPE_ORDER,
        )

    @app.post("/zones/<int:zone_id>/records/new")
    def record_create(zone_id: int) -> Response | tuple[str, int]:
        zone = zone_for(zone_id)
        values, errors, data = parse_record_form(zone)
        if errors:
            return (
                render_template(
                    "record_form.html",
                    mode="new",
                    zone=zone,
                    record=None,
                    values=values,
                    errors=errors,
                    record_types=RECORD_TYPE_ORDER,
                ),
                400,
            )
        try:
            access.create_record(
                store,
                g.principal,
                zone_id,
                name=data["name"],
                rtype=data["rtype"],
                ttl=data["ttl"],
                values=data["values"],
            )
        except (ValidationError, ConflictError) as exc:
            errors["form"] = str(exc)
            return (
                render_template(
                    "record_form.html",
                    mode="new",
                    zone=zone,
                    record=None,
                    values=values,
                    errors=errors,
                    record_types=RECORD_TYPE_ORDER,
                ),
                400,
            )
        flash("Record created.", "success")
        return redirect(url_for("hosts", source="static", zone=zone_id))

    @app.get("/records/<int:record_id>")
    def record_edit(record_id: int) -> str:
        record = record_for(record_id)
        zone = zone_for(record.zone_id)
        values = _record_form_values(record)
        return render_template(
            "record_form.html",
            mode="edit",
            zone=zone,
            record=record,
            values=values,
            errors={},
            record_types=RECORD_TYPE_ORDER,
        )

    @app.post("/records/<int:record_id>")
    def record_update(record_id: int) -> Response | tuple[str, int]:
        record = record_for(record_id)
        zone = zone_for(record.zone_id)
        values, errors, data = parse_record_form(zone, record)
        if errors:
            return (
                render_template(
                    "record_form.html",
                    mode="edit",
                    zone=zone,
                    record=record,
                    values=values,
                    errors=errors,
                    record_types=RECORD_TYPE_ORDER,
                ),
                400,
            )
        try:
            access.update_record(
                store,
                g.principal,
                record_id,
                name=data["name"],
                rtype=data["rtype"],
                ttl=data["ttl"],
                values=data["values"],
            )
        except (ValidationError, ConflictError) as exc:
            errors["form"] = str(exc)
            return (
                render_template(
                    "record_form.html",
                    mode="edit",
                    zone=zone,
                    record=record,
                    values=values,
                    errors=errors,
                    record_types=RECORD_TYPE_ORDER,
                ),
                400,
            )
        flash("Record updated.", "success")
        return redirect(url_for("hosts", source="static", zone=record.zone_id))

    @app.get("/records/<int:record_id>/delete")
    def record_confirm_delete(record_id: int) -> str:
        record = record_for(record_id)
        return render_template("confirm_delete_record.html", record=record)

    @app.post("/records/<int:record_id>/delete")
    def record_delete(record_id: int) -> Response | tuple[str, int]:
        record = record_for(record_id)
        if request.form.get("confirm") != "yes":
            return error_page(400, "Deletion was not confirmed")
        access.delete_record(store, g.principal, record_id)
        flash(f"Record {record.name} {record.rtype} deleted.", "success")
        return redirect(url_for("hosts", source="static", zone=record.zone_id))

    @app.get("/info")
    def info() -> str:
        principal: Principal = g.principal
        stats = store.stats() if principal.is_admin else None
        system = None
        if principal.is_admin:
            runtime = current_runtime_settings()
            system = {
                "config_path": str(config.path),
                "data_dir": str(config.server.data_dir),
                "database_path": str(config.server.database_path),
                "dns_listeners": ", ".join(
                    f"{address}:{config.dns.port}" for address in config.dns.listen
                ),
                "admin_listener": f"{config.admin.bind}:{config.admin.port}",
                "update_listener": f"{runtime.update_bind}:{config.update.port}",
                "update_https": config.update.require_https,
            }
        return render_template(
            "info.html",
            stats=stats,
            system=system,
            uptime=max(0, int(time.time() - app_started_at)),
            python_version=sys.version.split()[0],
            platform_name=platform.platform(),
            libc_version=" ".join(platform.libc_ver()).strip(),
            frozen=bool(getattr(sys, "frozen", False)),
        )

    @app.get("/docs")
    def docs() -> str:
        runtime = current_runtime_settings()
        base_url = effective_update_base_url(config, runtime.update_bind)
        return render_template(
            "docs.html",
            runtime=runtime,
            update_listener_port=config.update.port,
            update_public_authority=base_url.split("://", 1)[1],
            update_require_https=config.update.require_https,
        )

    @app.get("/activity")
    def activity() -> str:
        require_admin_or_403()
        try:
            page_number = max(1, int(request.args.get("page", "1")))
        except ValueError:
            page_number = 1
        entries, total = store.list_audit(
            limit=ACTIVITY_PAGE_SIZE, offset=(page_number - 1) * ACTIVITY_PAGE_SIZE
        )
        pages = max(1, math.ceil(total / ACTIVITY_PAGE_SIZE))
        return render_template(
            "activity.html",
            entries=entries,
            page=min(page_number, pages),
            pages=pages,
            total=total,
        )

    # -- user administration ------------------------------------------------

    def user_for(user_id: int) -> UserRecord:
        try:
            return store.get_user(user_id)
        except NotFoundError:
            abort(404)

    def parse_user_form(
        existing: UserRecord | None,
    ) -> tuple[dict[str, str], list[int], dict[str, str], dict[str, str]]:
        values = {
            "username": request.form.get("username", "").strip().lower(),
            "role": request.form.get("role", ROLE_ZONE_ADMIN),
        }
        zone_ids = sorted({int(raw) for raw in request.form.getlist("zone_ids") if raw.isdigit()})
        errors: dict[str, str] = {}
        if existing is None:
            try:
                values["username"] = normalize_username(values["username"])
            except ValidationError as exc:
                errors["username"] = str(exc)
            else:
                if store.get_user_by_username(values["username"]) is not None:
                    errors["username"] = "That username is already taken."
        else:
            values["username"] = existing.username
        try:
            values["role"] = validate_role(values["role"])
        except ValidationError as exc:
            errors["role"] = str(exc)
        if values.get("role") == ROLE_ZONE_ADMIN and not zone_ids:
            errors["zone_ids"] = "Select at least one zone for a zone administrator."
        password = request.form.get("password", "")
        confirmation = request.form.get("password2", "")
        if existing is None:
            try:
                validate_password(password)
            except ValueError as exc:
                errors["password"] = str(exc)
            if password != confirmation:
                errors["password2"] = "Passwords do not match."
        return values, zone_ids, errors, {"password": password}

    @app.get("/settings")
    def settings() -> str:
        require_admin_or_403()
        runtime = current_runtime_settings()
        return settings_template(
            runtime,
            values={
                "update_bind": runtime.update_bind,
                "allow_peer_ip_detection": runtime.allow_peer_ip_detection,
                "allow_private_addresses": runtime.allow_private_addresses,
            },
            errors={},
        )

    @app.post("/settings")
    def settings_save() -> Response | tuple[str, int]:
        require_admin_or_403()
        raw_bind = request.form.get("update_bind", "").strip()
        peer_detection = request.form.get("allow_peer_ip_detection") == "on"
        private_addresses = request.form.get("allow_private_addresses") == "on"
        current = current_runtime_settings()
        errors: dict[str, str] = {}
        try:
            new_bind = parse_update_bind(raw_bind or config.update.bind)
        except ValidationError as exc:
            errors["update_bind"] = str(exc)
        values = {
            "update_bind": raw_bind,
            "allow_peer_ip_detection": peer_detection,
            "allow_private_addresses": private_addresses,
        }
        if errors:
            return settings_template(current, values=values, errors=errors), 400

        listener = app.extensions["dnswisp"].get("update_listener")
        if new_bind != current.update_bind:
            if listener is None:
                errors["update_bind"] = "Listener control is unavailable in this process."
            else:
                try:
                    listener.rebind(new_bind)
                except (OSError, ValidationError) as exc:
                    errors["update_bind"] = str(exc)
        if errors:
            return settings_template(current, values=values, errors=errors), 400
        try:
            save_runtime_settings(
                store,
                config,
                update_bind=None if not raw_bind or raw_bind == config.update.bind else raw_bind,
                allow_peer_ip_detection=peer_detection,
                allow_private_addresses=private_addresses,
                actor=g.principal.username,
            )
        except (ValidationError, OSError) as exc:
            if listener is not None and new_bind != current.update_bind:
                with contextlib.suppress(OSError, ValidationError):
                    listener.rebind(current.update_bind)
            errors["update_bind"] = str(exc)
            return settings_template(current, values=values, errors=errors), 400
        flash("Update settings saved.", "success")
        return redirect(url_for("settings"))

    @app.get("/users")
    def users() -> str:
        require_admin_or_403()
        return render_template(
            "users.html",
            users=store.list_users(),
            zone_names={int(zone["id"]): zone["name"] for zone in store.list_zones()},
        )

    @app.get("/users/new")
    def user_new() -> str:
        require_admin_or_403()
        return render_template(
            "user_form.html",
            mode="new",
            user=None,
            zones=store.list_zones(),
            selected_zone_ids=set(),
            values={"username": "", "role": ROLE_ZONE_ADMIN},
            errors={},
        )

    @app.post("/users/new")
    def user_create() -> Response | tuple[str, int]:
        require_admin_or_403()
        values, zone_ids, errors, data = parse_user_form(None)
        zones = store.list_zones()
        if errors:
            return (
                render_template(
                    "user_form.html",
                    mode="new",
                    user=None,
                    zones=zones,
                    selected_zone_ids=set(zone_ids),
                    values=values,
                    errors=errors,
                ),
                400,
            )
        try:
            store.create_user(
                username=values["username"],
                password_hash=hash_password(data["password"]),
                role=values["role"],
                zone_ids=zone_ids,
                actor=g.principal.username,
            )
        except (ConflictError, ValidationError) as exc:
            errors["form"] = str(exc)
            return (
                render_template(
                    "user_form.html",
                    mode="new",
                    user=None,
                    zones=zones,
                    selected_zone_ids=set(zone_ids),
                    values=values,
                    errors=errors,
                ),
                400,
            )
        flash(f"User {values['username']} created.", "success")
        return redirect(url_for("users"))

    @app.get("/users/<int:user_id>")
    def user_edit(user_id: int) -> str:
        require_admin_or_403()
        user = user_for(user_id)
        return render_template(
            "user_form.html",
            mode="edit",
            user=user,
            zones=store.list_zones(),
            selected_zone_ids=set(user.zone_ids),
            values={"username": user.username, "role": user.role},
            errors={},
        )

    @app.post("/users/<int:user_id>")
    def user_update(user_id: int) -> Response | tuple[str, int]:
        require_admin_or_403()
        user = user_for(user_id)
        values, zone_ids, errors, _data = parse_user_form(user)
        zones = store.list_zones()
        if errors:
            return (
                render_template(
                    "user_form.html",
                    mode="edit",
                    user=user,
                    zones=zones,
                    selected_zone_ids=set(zone_ids),
                    values=values,
                    errors=errors,
                ),
                400,
            )
        try:
            store.update_user(
                user.id,
                role=values["role"],
                zone_ids=zone_ids,
                actor=g.principal.username,
            )
        except (ConflictError, ValidationError) as exc:
            errors["form"] = str(exc)
            return (
                render_template(
                    "user_form.html",
                    mode="edit",
                    user=user,
                    zones=zones,
                    selected_zone_ids=set(zone_ids),
                    values=values,
                    errors=errors,
                ),
                400,
            )
        flash(f"User {user.username} updated.", "success")
        if user.id == g.principal.id and values["role"] != ROLE_ADMIN:
            return redirect(url_for("hosts"))
        return redirect(url_for("users"))

    @app.get("/users/<int:user_id>/password")
    def user_password(user_id: int) -> str:
        require_admin_or_403()
        user = user_for(user_id)
        return render_template("user_password.html", user=user, errors={})

    @app.post("/users/<int:user_id>/password")
    def user_password_reset(user_id: int) -> Response | tuple[str, int]:
        require_admin_or_403()
        user = user_for(user_id)
        password = request.form.get("password", "")
        confirmation = request.form.get("password2", "")
        errors: dict[str, str] = {}
        try:
            validate_password(password)
        except ValueError as exc:
            errors["password"] = str(exc)
        if password != confirmation:
            errors["password2"] = "Passwords do not match."
        if errors:
            return render_template("user_password.html", user=user, errors=errors), 400
        store.reset_user_password(user.id, hash_password(password), actor=g.principal.username)
        if user.id == g.principal.id:
            session.clear()
            flash("Password updated. Sign in again with the new password.", "success")
            return redirect(url_for("login"))
        flash(f"Password for {user.username} updated; their sessions were invalidated.", "success")
        return redirect(url_for("users"))

    @app.get("/users/<int:user_id>/delete")
    def user_confirm_delete(user_id: int) -> str | tuple[str, int]:
        require_admin_or_403()
        user = user_for(user_id)
        if user.id == g.principal.id:
            return error_page(400, "You cannot delete your own account")
        return render_template("confirm_delete_user.html", user=user)

    @app.post("/users/<int:user_id>/delete")
    def user_delete(user_id: int) -> Response | tuple[str, int]:
        require_admin_or_403()
        user = user_for(user_id)
        if user.id == g.principal.id:
            return error_page(400, "You cannot delete your own account")
        if request.form.get("confirm") != "yes":
            return error_page(400, "Deletion was not confirmed")
        try:
            store.delete_user(user.id, actor=g.principal.username)
        except ConflictError as exc:
            return error_page(409, str(exc))
        flash(f"User {user.username} deleted.", "success")
        return redirect(url_for("users"))

    @app.errorhandler(403)
    def forbidden(_error: Exception) -> tuple[str, int]:
        return error_page(403, "You do not have access to this page")

    @app.errorhandler(404)
    def not_found(_error: Exception) -> tuple[str, int]:
        return error_page(404, "Page not found")

    @app.errorhandler(413)
    def payload_too_large(_error: Exception) -> tuple[str, int]:
        return error_page(413, "Request body too large")

    @app.errorhandler(500)
    def internal_error(_error: Exception) -> tuple[str, int]:
        log.exception("unhandled admin error route=%s", request.path)
        return error_page(500, "Something went wrong")

    return app


def _record_label(name: str, zone: str) -> str:
    return "@" if name == zone else name[: -(len(zone) + 1)]


RECORD_TYPE_ORDER = ("A", "AAAA", "TXT", "MX", "CNAME", "SRV", "CAA")
_MX_RE = re.compile(r"^(\d+)\s+(\S+)$")
_SRV_RE = re.compile(r"^(\d+)\s+(\d+)\s+(\d+)\s+(\S+)$")
_CAA_RE = re.compile(r"^(\d+)\s+(\S+)\s+(.+)$")


def _lines(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip()]


def _record_form_defaults(rtype: str = "A") -> dict[str, str]:
    return {
        "name": "@",
        "rtype": rtype,
        "ttl": "60",
        "values": "",
        "target": "",
        "mx_priority": "10",
        "mx_host": "",
        "extra_values": "",
        "srv_priority": "10",
        "srv_weight": "5",
        "srv_port": "443",
        "srv_target": "",
        "caa_flags": "0",
        "caa_tag": "issue",
        "caa_value": "",
    }


def _record_form_values(record: RecordRecord) -> dict[str, str]:
    values = _record_form_defaults(record.rtype)
    values.update(
        name=_record_label(record.name, record.zone),
        rtype=record.rtype,
        ttl=str(record.ttl),
        values="\n".join(record.values),
    )
    if record.rtype == "CNAME":
        values["target"] = record.values[0] if record.values else ""
    elif record.rtype == "MX" and record.values:
        match = _MX_RE.match(record.values[0])
        if match:
            values["mx_priority"], values["mx_host"] = match.groups()
            values["extra_values"] = "\n".join(record.values[1:])
        else:
            values["extra_values"] = "\n".join(record.values)
    elif record.rtype == "SRV" and record.values:
        match = _SRV_RE.match(record.values[0])
        if match:
            (
                values["srv_priority"],
                values["srv_weight"],
                values["srv_port"],
                values["srv_target"],
            ) = match.groups()
            values["extra_values"] = "\n".join(record.values[1:])
        else:
            values["extra_values"] = "\n".join(record.values)
    elif record.rtype == "CAA" and record.values:
        match = _CAA_RE.match(record.values[0])
        if match:
            values["caa_flags"], values["caa_tag"], values["caa_value"] = match.groups()
            values["extra_values"] = "\n".join(record.values[1:])
        else:
            values["extra_values"] = "\n".join(record.values)
    return values


def _record_raw_values(
    values: dict[str, str], rtype: str, provided: set[str] | None = None
) -> list[str]:
    provided = provided or set()
    if rtype in {"A", "AAAA", "TXT"}:
        return _lines(values.get("values", ""))
    if rtype == "CNAME":
        target = values.get("target", "").strip()
        if "target" in provided and target:
            return [target]
        return _lines(values.get("values", ""))
    if rtype == "MX":
        priority = values.get("mx_priority", "").strip()
        host = values.get("mx_host", "").strip()
        raw = [f"{priority} {host}".strip()] if {"mx_priority", "mx_host"} & provided else []
        if "extra_values" in provided:
            raw.extend(_lines(values.get("extra_values", "")))
        return raw or _lines(values.get("values", ""))
    if rtype == "SRV":
        priority = values.get("srv_priority", "").strip()
        weight = values.get("srv_weight", "").strip()
        port = values.get("srv_port", "").strip()
        target = values.get("srv_target", "").strip()
        raw = (
            [f"{priority} {weight} {port} {target}".strip()]
            if {"srv_priority", "srv_weight", "srv_port", "srv_target"} & provided
            else []
        )
        if "extra_values" in provided:
            raw.extend(_lines(values.get("extra_values", "")))
        return raw or _lines(values.get("values", ""))
    if rtype == "CAA":
        flags = values.get("caa_flags", "").strip()
        tag = values.get("caa_tag", "").strip()
        value = values.get("caa_value", "").strip()
        raw = (
            [f"{flags} {tag} {value}".strip()]
            if {"caa_flags", "caa_tag", "caa_value"} & provided
            else []
        )
        if "extra_values" in provided:
            raw.extend(_lines(values.get("extra_values", "")))
        return raw or _lines(values.get("values", ""))
    return _lines(values.get("values", ""))


def _host_label(name: str, zone: str) -> str:
    suffix = "." + zone
    return name[: -len(suffix)] if name.endswith(suffix) else name


def _admin_address(value: str, family: int, errors: dict[str, str], key: str) -> str | None:
    if not value:
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        errors[key] = (
            "Enter a valid IPv4 address." if family == 4 else "Enter a valid IPv6 address."
        )
        return None
    if address.version != family:
        errors[key] = "Wrong address family for this field."
        return None
    if address.is_unspecified or address.is_multicast:
        errors[key] = "Enter a concrete unicast address."
        return None
    if family == 6 and address.ipv4_mapped is not None:
        errors[key] = "Enter a native IPv6 address, not an IPv4-mapped one."
        return None
    return str(address)
