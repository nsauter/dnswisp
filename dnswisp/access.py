"""Authorization helpers for the administration surface.

The store is a trusted data layer used directly by the CLI and tests.  Every
admin route goes through these helpers, which enforce the role model:

* ``admin`` manages every zone, host, token and user.
* ``zone_admin`` manages hosts and tokens only inside the zones assigned to
their account; zone settings and user management stay admin-only.

Reads are filtered instead of rejected where a list is shown; single-object
access outside the scope raises :class:`AccessDenied` (rendered as 403/404).
"""

from __future__ import annotations

from .database import (
    HostRecord,
    NotFoundError,
    Principal,
    RecordRecord,
    Store,
    TokenRecord,
)

__all__ = [
    "AccessDenied",
    "count_active_record_tokens",
    "count_active_tokens",
    "create_host",
    "create_record",
    "create_record_token",
    "create_token",
    "delete_host",
    "delete_record",
    "list_record_tokens",
    "list_records",
    "list_tokens",
    "require_admin",
    "require_host",
    "require_host_for_token",
    "require_record",
    "require_record_for_token",
    "require_token",
    "require_zone",
    "revoke_token",
    "rotate_token",
    "update_host",
    "update_record",
    "visible_hosts",
    "visible_zones",
]


class AccessDenied(Exception):
    """The current principal may not see or change the requested object."""


def require_admin(principal: Principal) -> None:
    if not principal.is_admin:
        raise AccessDenied("administrator role required")


def visible_zones(store: Store, principal: Principal) -> list[dict]:
    zones = store.list_zones()
    if principal.is_admin:
        return zones
    return [zone for zone in zones if int(zone["id"]) in principal.zone_ids]


def require_zone(store: Store, principal: Principal, zone_id: int) -> dict:
    for zone in store.list_zones():
        if int(zone["id"]) == int(zone_id):
            if not principal.can_manage_zone(int(zone_id)):
                raise AccessDenied("zone outside the assigned scope")
            return zone
    raise NotFoundError("zone not found")


def visible_hosts(store: Store, principal: Principal) -> list[HostRecord]:
    hosts = store.list_hosts()
    if principal.is_admin:
        return hosts
    return [host for host in hosts if host.zone_id in principal.zone_ids]


def require_host(store: Store, principal: Principal, host_id: int) -> HostRecord:
    host = store.get_host(host_id)
    if not principal.can_manage_zone(host.zone_id):
        raise AccessDenied("host outside the assigned scope")
    return host


def require_host_for_token(store: Store, principal: Principal, token_id: str) -> HostRecord:
    host = store.get_host_for_token(token_id)
    if host is None:
        raise NotFoundError("token not found")
    if not principal.can_manage_zone(host.zone_id):
        raise AccessDenied("token outside the assigned scope")
    return host


def require_token(store: Store, principal: Principal, token_id: str) -> TokenRecord:
    token = store.get_token(token_id)
    if token is None:
        raise NotFoundError("token not found")
    if token.host_id is not None:
        require_host(store, principal, token.host_id)
    elif token.record_id is not None:
        require_record(store, principal, token.record_id)
    else:
        raise NotFoundError("token target not found")
    return token


def require_record_for_token(store: Store, principal: Principal, token_id: str) -> RecordRecord:
    record = store.get_record_for_token(token_id)
    if record is None:
        raise NotFoundError("token not found")
    if not principal.can_manage_zone(record.zone_id):
        raise AccessDenied("token outside the assigned scope")
    return record


def list_tokens(store: Store, principal: Principal, host_id: int) -> list[TokenRecord]:
    require_host(store, principal, host_id)
    return store.list_tokens(host_id)


def count_active_tokens(store: Store, principal: Principal, host_id: int) -> int:
    require_host(store, principal, host_id)
    return store.count_active_tokens(host_id)


def list_record_tokens(store: Store, principal: Principal, record_id: int) -> list[TokenRecord]:
    require_record(store, principal, record_id)
    return store.list_record_tokens(record_id)


def count_active_record_tokens(store: Store, principal: Principal, record_id: int) -> int:
    require_record(store, principal, record_id)
    return store.count_active_record_tokens(record_id)


def create_record_token(
    store: Store, principal: Principal, record_id: int
) -> tuple[TokenRecord, str]:
    require_record(store, principal, record_id)
    return store.create_record_token(record_id, actor=principal.username)


def create_host(store: Store, principal: Principal, **fields: object) -> int:
    require_zone(store, principal, int(fields["zone_id"]))
    return store.create_host(**fields, actor=principal.username)  # type: ignore[arg-type]


def update_host(store: Store, principal: Principal, host_id: int, **fields: object) -> bool:
    require_host(store, principal, host_id)
    require_zone(store, principal, int(fields["zone_id"]))
    return store.update_host(host_id, **fields, actor=principal.username)  # type: ignore[arg-type]


def delete_host(store: Store, principal: Principal, host_id: int) -> None:
    require_host(store, principal, host_id)
    store.delete_host(host_id, actor=principal.username)


def create_token(store: Store, principal: Principal, host_id: int) -> tuple[TokenRecord, str]:
    require_host(store, principal, host_id)
    return store.create_token(host_id, actor=principal.username)


def rotate_token(store: Store, principal: Principal, token_id: str) -> str:
    require_token(store, principal, token_id)
    return store.rotate_token(token_id, actor=principal.username)


def revoke_token(store: Store, principal: Principal, token_id: str) -> None:
    require_token(store, principal, token_id)
    store.revoke_token(token_id, actor=principal.username)


def list_records(store: Store, principal: Principal, zone_id: int) -> list[RecordRecord]:
    require_zone(store, principal, zone_id)
    return store.list_records(zone_id)


def require_record(store: Store, principal: Principal, record_id: int) -> RecordRecord:
    record = store.get_record(record_id)
    if not principal.can_manage_zone(record.zone_id):
        raise AccessDenied("record outside the assigned scope")
    return record


def create_record(store: Store, principal: Principal, zone_id: int, **fields: object) -> int:
    require_zone(store, principal, zone_id)
    return store.create_record(
        zone_id=zone_id,
        actor=principal.username,
        **fields,  # type: ignore[arg-type]
    )


def update_record(store: Store, principal: Principal, record_id: int, **fields: object) -> None:
    require_record(store, principal, record_id)
    store.update_record(
        record_id,
        actor=principal.username,
        **fields,  # type: ignore[arg-type]
    )


def delete_record(store: Store, principal: Principal, record_id: int) -> None:
    require_record(store, principal, record_id)
    store.delete_record(record_id, actor=principal.username)
