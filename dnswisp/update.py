"""Public update surface: DynDNS2 style ``GET /nic/update`` and JSON POST.

This Flask application exposes exactly two routes.  It never serves HTML,
static files, admin pages or diagnostics.  All responses are ``no-store`` and
never echo credentials.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import time
from datetime import UTC, datetime
from typing import Any

from flask import Flask, Response, g, request

from .auth import (
    RateLimiter,
    apply_security_headers,
    client_ip,
    effective_scheme,
    host_allowed,
    parse_basic_auth,
    parse_bearer_auth,
)
from .config import Config
from .database import (
    UNSET,
    HostScopeError,
    Store,
    TokenAuthError,
    ValidationError,
    canonical_ipv4,
    canonical_ipv6,
    canonical_name,
)
from .settings import (
    RuntimeSettings,
    listener_authority,
    load_runtime_settings,
    without_port,
)

__all__ = ["UPDATE_BODY_LIMIT", "create_app"]

log = logging.getLogger(__name__)

UPDATE_BODY_LIMIT = 4096

# Per-source and per-token budgets; documented in README.
IP_RATE_CAPACITY = 120
IP_RATE_PER_SECOND = 2.0
TOKEN_RATE_CAPACITY = 60
TOKEN_RATE_PER_SECOND = 1.0
FAILED_AUTH_CAPACITY = 10
FAILED_AUTH_PER_SECOND = 1.0 / 30.0

_DYNDNS_PARAMS = {"hostname", "myip", "myipv6"}
_JSON_FIELDS = {"hostname", "ipv4", "ipv6"}
_RECORD_JSON_FIELDS = {"values"}
# Some router firmware sends the literal placeholder from a copied URL.
_ADDRESS_PLACEHOLDERS = frozenset(
    {
        "",
        "<ipaddr>",
        "&lt;ipaddr&gt;",
        "%ip%",
        "%ipaddr%",
        "{ip}",
        "{ipaddr}",
        "$ip",
        "$ipaddr",
        "ip",
        "ipaddr",
    }
)

_ALWAYS_BLOCKED_V4 = tuple(
    ipaddress.ip_network(net)
    for net in ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4")
)
_PRIVATE_V4 = tuple(
    ipaddress.ip_network(net)
    for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")
)
_ALWAYS_BLOCKED_V6 = tuple(
    ipaddress.ip_network(net) for net in ("::/128", "::1/128", "fe80::/10", "ff00::/8")
)
_PRIVATE_V6 = (ipaddress.ip_network("fc00::/7"),)


def _json_response(payload: dict[str, Any], status: int = 200) -> Response:
    response = Response(json.dumps(payload, separators=(",", ":")), status=status)
    response.headers["Content-Type"] = "application/json"
    return response


def _text(payload: str, status: int = 200) -> Response:
    response = Response(payload + "\n", status=status)
    response.headers["Content-Type"] = "text/plain; charset=utf-8"
    return response


def _iso_epoch(value: float | None) -> str | None:
    if value is None:
        return None
    return datetime.fromtimestamp(float(value), tz=UTC).isoformat(timespec="seconds")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key: {key}")
        result[key] = value
    return result


def validate_update_address(value: str, *, family: int, allow_private: bool) -> str:
    """Validate a client-supplied address against the documented policy."""
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise ValidationError("invalid IP address") from exc
    if address.version != family:
        raise ValidationError("wrong address family")
    if family == 4:
        blocked, private = _ALWAYS_BLOCKED_V4, _PRIVATE_V4
    else:
        if getattr(address, "scope_id", None):
            raise ValidationError("zone-scoped IPv6 addresses are not accepted")
        if address.ipv4_mapped is not None:
            raise ValidationError("IPv4-mapped IPv6 addresses are not accepted")
        blocked, private = _ALWAYS_BLOCKED_V6, _PRIVATE_V6
    if any(address in network for network in blocked):
        raise ValidationError("address is not usable")
    if not allow_private and any(address in network for network in private):
        raise ValidationError("private addresses are not accepted by this server")
    return canonical_ipv4(str(address)) if family == 4 else canonical_ipv6(str(address))


def create_app(store: Store, config: Config) -> Flask:
    app = Flask(__name__, static_folder=None)
    app.config.update(
        MAX_CONTENT_LENGTH=UPDATE_BODY_LIMIT,
        JSON_SORT_KEYS=False,
        PROPAGATE_EXCEPTIONS=False,
        TRUSTED_HOSTS=None,
    )
    limiters = {
        "ip": RateLimiter(capacity=IP_RATE_CAPACITY, per_second=IP_RATE_PER_SECOND),
        "token": RateLimiter(capacity=TOKEN_RATE_CAPACITY, per_second=TOKEN_RATE_PER_SECOND),
        "failed": RateLimiter(capacity=FAILED_AUTH_CAPACITY, per_second=FAILED_AUTH_PER_SECOND),
    }
    app.extensions["dnswisp"] = {"store": store, "config": config, "limiters": limiters}

    def is_api() -> bool:
        return request.path.startswith("/api/")

    def too_many(api: bool) -> Response:
        if api:
            response = _json_response({"status": "abuse", "error": "rate limited"}, 429)
        else:
            response = _text("abuse", 429)
        response.headers["Retry-After"] = "60"
        return response

    def badauth(api: bool) -> Response:
        if not limiters["failed"].allow(f"{'api' if api else 'nic'}:{g.client}"):
            log.warning(
                "repeated authentication failures route=%s remote=%s", request.path, g.client
            )
            return too_many(api)
        log.warning("authentication failed route=%s remote=%s", request.path, g.client)
        if api:
            response = _json_response({"status": "badauth"}, 401)
            response.headers["WWW-Authenticate"] = 'Bearer realm="dnswisp"'
        else:
            response = _text("badauth", 401)
            response.headers["WWW-Authenticate"] = 'Basic realm="dnswisp", charset="UTF-8"'
        return response

    @app.before_request
    def guard() -> Response | None:
        g.started = time.monotonic()
        cfg = config.update
        g.client = client_ip(request, cfg.trusted_proxy_ips)
        g.runtime_settings = load_runtime_settings(store, config)
        if request.method in {"HEAD", "OPTIONS"}:
            response = _text("method not allowed", 405)
            response.headers["Allow"] = (
                "GET" if request.path in {"/nic/update", "/api/v1/status"} else "POST"
            )
            return response
        allowed_hosts = cfg.allowed_hosts
        bind_address = ipaddress.ip_address(g.runtime_settings.update_bind)
        if not bind_address.is_unspecified:
            allowed_hosts += (listener_authority(g.runtime_settings.update_bind, cfg.port),)
        allowed_hosts += tuple(
            host for host in (without_port(authority) for authority in allowed_hosts) if host
        )
        if not host_allowed(request.host, allowed_hosts):
            log.warning("update host rejected: %r remote=%s", request.host, g.client)
            return _text("bad host", 400)
        if cfg.require_https and effective_scheme(request, cfg.trusted_proxy_ips) != "https":
            return _text("https required", 403)
        if not limiters["ip"].allow(g.client):
            return too_many(is_api())
        return None

    @app.after_request
    def finalize(response: Response) -> Response:
        apply_security_headers(response, csp="default-src 'none'", no_store=True)
        started = getattr(g, "started", None)
        duration_ms = (time.monotonic() - started) * 1000 if started else 0.0
        route = request.url_rule.rule if request.url_rule is not None else "-"
        log.info(
            "request method=%s route=%s status=%s duration_ms=%.1f remote=%s",
            request.method,
            route,
            response.status_code,
            duration_ms,
            getattr(g, "client", "-"),
        )
        return response

    @app.get("/nic/update")
    def nic_update() -> Response:
        for key in request.args:
            if key not in _DYNDNS_PARAMS:
                log.info("dyndns unknown parameter %r remote=%s", key[:32], g.client)
                return _text("badagent", 400)
        if any(len(request.args.getlist(key)) > 1 for key in _DYNDNS_PARAMS):
            log.info("dyndns duplicate parameter remote=%s", g.client)
            return _text("badagent", 400)
        hostname = request.args.get("hostname", "")
        if not hostname:
            log.info("dyndns missing hostname remote=%s", g.client)
            return _text("notfqdn", 400)
        try:
            canonical_name(hostname)
        except ValidationError:
            log.info("dyndns invalid hostname remote=%s", g.client)
            return _text("notfqdn", 400)
        credentials = parse_basic_auth(request.headers.get("Authorization"))
        if credentials is None:
            return badauth(api=False)
        token_id, secret = credentials
        if not limiters["token"].allow(token_id):
            return too_many(api=False)
        try:
            ipv4, ipv6 = _resolve_dyndns_addresses(request.args, g.client, g.runtime_settings)
        except ValidationError as exc:
            log.info("dyndns validation failed: %s remote=%s", exc, g.client)
            return _text("badagent", 400)
        try:
            outcome = store.apply_update(
                token_id=token_id, secret=secret, hostname=hostname, ipv4=ipv4, ipv6=ipv6
            )
        except TokenAuthError:
            return badauth(api=False)
        except HostScopeError:
            log.info("dyndns host scope rejected remote=%s", g.client)
            return _text("nohost", 404)
        except ValidationError as exc:
            log.info("dyndns update validation failed: %s remote=%s", exc, g.client)
            return _text("notfqdn", 400)
        except Exception:
            log.exception("update failed")
            return _text("911", 503)
        return _text(_dyndns_result(outcome.status, outcome, ipv4, ipv6), 200)

    @app.get("/api/v1/status")
    def api_status() -> Response:
        credentials = parse_bearer_auth(request.headers.get("Authorization"))
        if credentials is None:
            return badauth(api=True)
        token_id, secret = credentials
        if not limiters["token"].allow(token_id):
            return too_many(api=True)
        try:
            host = store.get_host_status_for_token(token_id, secret)
        except TokenAuthError:
            return badauth(api=True)
        except Exception:
            log.exception("status lookup failed")
            return _json_response({"status": "unavailable"}, 503)
        return _json_response(
            {
                "status": "ok",
                "hostname": host.name,
                "ipv4": host.ipv4,
                "ipv6": host.ipv6,
                "last_checkin": _iso_epoch(host.last_checkin),
                "last_change": _iso_epoch(host.last_change),
            }
        )

    @app.post("/api/v1/update")
    def api_update() -> Response:
        credentials = parse_bearer_auth(request.headers.get("Authorization"))
        if credentials is None:
            return badauth(api=True)
        token_id, secret = credentials
        if not limiters["token"].allow(token_id):
            return too_many(api=True)
        if not request.is_json:
            return _json_response({"status": "error", "error": "unsupported content type"}, 415)
        try:
            payload = json.loads(
                request.get_data(cache=False), object_pairs_hook=_no_duplicate_keys
            )
        except (ValueError, UnicodeDecodeError, RecursionError):
            return _json_response({"status": "error", "error": "invalid JSON"}, 400)
        if not isinstance(payload, dict):
            return _json_response({"status": "error", "error": "JSON object required"}, 400)
        unknown = sorted(set(payload) - _JSON_FIELDS)
        if unknown:
            return _json_response({"status": "error", "error": "unknown field"}, 400)
        hostname = payload.get("hostname")
        if not isinstance(hostname, str):
            return _json_response({"status": "error", "error": "hostname required"}, 400)
        if (
            "ipv4" not in payload
            and "ipv6" not in payload
            and not g.runtime_settings.allow_peer_ip_detection
        ):
            return _json_response({"status": "error", "error": "ipv4 or ipv6 required"}, 400)
        try:
            canonical_name(hostname)
            ipv4: Any = UNSET
            ipv6: Any = UNSET
            if "ipv4" not in payload and "ipv6" not in payload:
                ipv4, ipv6 = _resolve_dyndns_addresses({}, g.client, g.runtime_settings)
            if "ipv4" in payload:
                raw = payload["ipv4"]
                if raw is not None and not isinstance(raw, str):
                    raise ValidationError("ipv4 must be a string or null")
                ipv4 = (
                    None
                    if raw is None
                    else validate_update_address(
                        raw,
                        family=4,
                        allow_private=g.runtime_settings.allow_private_addresses,
                    )
                )
            if "ipv6" in payload:
                raw = payload["ipv6"]
                if raw is not None and not isinstance(raw, str):
                    raise ValidationError("ipv6 must be a string or null")
                ipv6 = (
                    None
                    if raw is None
                    else validate_update_address(
                        raw,
                        family=6,
                        allow_private=g.runtime_settings.allow_private_addresses,
                    )
                )
        except ValidationError as exc:
            return _json_response({"status": "error", "error": str(exc)}, 400)
        try:
            outcome = store.apply_update(
                token_id=token_id, secret=secret, hostname=hostname, ipv4=ipv4, ipv6=ipv6
            )
        except TokenAuthError:
            return badauth(api=True)
        except HostScopeError:
            return _json_response({"status": "forbidden"}, 403)
        except ValidationError as exc:
            return _json_response({"status": "error", "error": str(exc)}, 400)
        except Exception:
            log.exception("update failed")
            return _json_response({"status": "unavailable"}, 503)
        return _json_response(
            {
                "status": outcome.status,
                "hostname": outcome.hostname,
                "ipv4": outcome.ipv4,
                "ipv6": outcome.ipv6,
            }
        )

    @app.post("/api/v1/record")
    def api_record_update() -> Response:
        credentials = parse_bearer_auth(request.headers.get("Authorization"))
        if credentials is None:
            return badauth(api=True)
        token_id, secret = credentials
        if not limiters["token"].allow(token_id):
            return too_many(api=True)
        if not request.is_json:
            return _json_response({"status": "error", "error": "unsupported content type"}, 415)
        try:
            payload = json.loads(
                request.get_data(cache=False), object_pairs_hook=_no_duplicate_keys
            )
        except (ValueError, UnicodeDecodeError, RecursionError):
            return _json_response({"status": "error", "error": "invalid JSON"}, 400)
        if not isinstance(payload, dict):
            return _json_response({"status": "error", "error": "JSON object required"}, 400)
        unknown = sorted(set(payload) - _RECORD_JSON_FIELDS)
        if unknown:
            return _json_response({"status": "error", "error": "unknown field"}, 400)
        values = payload.get("values")
        if (
            not isinstance(values, list)
            or not values
            or not all(isinstance(value, str) for value in values)
        ):
            return _json_response(
                {"status": "error", "error": "values must be a non-empty list of strings"},
                400,
            )
        try:
            outcome = store.apply_record_update(token_id=token_id, secret=secret, values=values)
        except TokenAuthError:
            return badauth(api=True)
        except ValidationError as exc:
            return _json_response({"status": "error", "error": str(exc)}, 400)
        except Exception:
            log.exception("record update failed")
            return _json_response({"status": "unavailable"}, 503)
        return _json_response(
            {
                "status": outcome.status,
                "name": outcome.name,
                "type": outcome.rtype,
                "values": list(outcome.values),
            }
        )

    @app.errorhandler(413)
    def payload_too_large(_error: Exception) -> Response:
        if is_api():
            return _json_response({"status": "error", "error": "body too large"}, 413)
        return _text("badagent", 413)

    @app.errorhandler(404)
    def not_found(_error: Exception) -> Response:
        if is_api():
            return _json_response({"status": "error", "error": "not found"}, 404)
        return _text("not found", 404)

    @app.errorhandler(405)
    def method_not_allowed(_error: Exception) -> Response:
        if is_api():
            return _json_response({"status": "error", "error": "method not allowed"}, 405)
        return _text("method not allowed", 405)

    @app.errorhandler(500)
    def internal_error(_error: Exception) -> Response:
        log.exception("unhandled error route=%s", request.path)
        if is_api():
            return _json_response({"status": "unavailable"}, 503)
        return _text("911", 503)

    return app


def _is_address_placeholder(value: str) -> bool:
    return value.strip().lower() in _ADDRESS_PLACEHOLDERS


def _resolve_dyndns_addresses(args: Any, peer: str, runtime: RuntimeSettings) -> tuple[Any, Any]:
    """Resolve the requested address families with strict ambiguity checks."""
    myip = args.get("myip")
    myipv6 = args.get("myipv6")
    if myip is not None and _is_address_placeholder(myip):
        if not runtime.allow_peer_ip_detection:
            raise ValidationError("myip is empty or a placeholder")
        log.info("ignoring placeholder myip; using the connection address")
        myip = None
    if myipv6 is not None and _is_address_placeholder(myipv6):
        if not runtime.allow_peer_ip_detection:
            raise ValidationError("myipv6 is empty or a placeholder")
        log.info("ignoring placeholder myipv6; using the connection address")
        myipv6 = None
    allow_private = runtime.allow_private_addresses
    if myip is not None and myipv6 is not None:
        return (
            validate_update_address(myip, family=4, allow_private=allow_private),
            validate_update_address(myipv6, family=6, allow_private=allow_private),
        )
    if myip is not None:
        family = _family_of(myip)
        value = validate_update_address(myip, family=family, allow_private=allow_private)
        return (value, UNSET) if family == 4 else (UNSET, value)
    if myipv6 is not None:
        return UNSET, validate_update_address(myipv6, family=6, allow_private=allow_private)
    if not runtime.allow_peer_ip_detection:
        raise ValidationError("no address supplied")
    family = _family_of(peer)
    value = validate_update_address(peer, family=family, allow_private=allow_private)
    return (value, UNSET) if family == 4 else (UNSET, value)


def _family_of(value: str) -> int:
    try:
        return ipaddress.ip_address(value.strip()).version
    except ValueError as exc:
        raise ValidationError("invalid IP address") from exc


def _dyndns_result(status: str, outcome: Any, ipv4: Any, ipv6: Any) -> str:
    addresses = []
    if ipv4 is not UNSET and outcome.ipv4:
        addresses.append(outcome.ipv4)
    if ipv6 is not UNSET and outcome.ipv6:
        addresses.append(outcome.ipv6)
    return f"{status} {' '.join(addresses)}" if addresses else status
