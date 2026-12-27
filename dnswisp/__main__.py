"""Command line interface and process lifecycle.

Subcommands: ``init``, ``admin create``, ``admin reset-password``, ``serve``,
``backup``, ``restore``.  ``serve`` runs DNS (asyncio), the admin Flask app and
the update Flask app in one process with separate Waitress servers.  Any
mandatory listener that cannot bind aborts startup.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import fcntl
import getpass
import logging
import os
import signal
import sys
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

from waitress.server import create_server

from . import __version__
from .admin import create_app as create_admin_app
from .auth import hash_password, new_session_secret, validate_password
from .config import DEFAULT_CONFIG_PATH, Config, ConfigError, load_config
from .database import (
    ConflictError,
    NotFoundError,
    StateError,
    Store,
    StoreError,
    ValidationError,
    backup_database,
    normalize_username,
    restore_database,
)
from .dns import DnsServer
from .listener import UpdateListener
from .settings import load_runtime_settings, parse_update_bind
from .update import create_app as create_update_app

__all__ = ["main"]

log = logging.getLogger("dnswisp")

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_CONFIG = 3
EXIT_STATE = 4

WAITRESS_THREADS = 4
MAX_ADMIN_BODY = 32768
MAX_UPDATE_BODY = 8192
MAX_HEADER_SIZE = 16384
CHANNEL_TIMEOUT = 30


class CliError(Exception):
    """A user-facing command failure with an exit code."""

    def __init__(self, message: str, code: int = EXIT_ERROR) -> None:
        super().__init__(message)
        self.code = code


def _authority(bind: str, port: int) -> str:
    return f"[{bind}]:{port}" if ":" in bind else f"{bind}:{port}"


def _configure_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
        stream=sys.stderr,
    )


def _open_store(config: Config) -> Store:
    server = config.server
    return Store(
        server.database_path,
        audit_max_rows=server.audit_max_rows,
        max_zones=server.max_zones,
        max_hosts=server.max_hosts,
        max_tokens_per_host=server.max_tokens_per_host,
    )


@contextmanager
def _instance_lock(path: Path, *, exclusive: bool, blocking: bool) -> Iterator[None]:
    """Hold a POSIX advisory lock on the instance lock file."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        flags = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
        if not blocking:
            flags |= fcntl.LOCK_NB
        try:
            fcntl.flock(fd, flags)
        except OSError as exc:
            raise CliError(
                "another dnswisp process holds the instance lock; stop the service first",
                EXIT_STATE,
            ) from exc
        yield
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _write_secret(path: Path) -> bool:
    if path.exists():
        return False
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        os.write(fd, (new_session_secret() + "\n").encode("ascii"))
    finally:
        os.close(fd)
    with contextlib.suppress(OSError):
        os.chmod(path, 0o600)
    return True


def _secret_permissions_warning(path: Path) -> str | None:
    try:
        mode = path.stat().st_mode & 0o777
    except OSError:
        return None
    if mode & 0o077:
        return f"secret file {path} is accessible by group/others (mode {mode:o})"
    return None


def _read_new_password(read: Callable[[str], str] = getpass.getpass) -> str:
    first = read("New password: ")
    second = read("Repeat password: ")
    if first != second:
        raise CliError("passwords do not match")
    try:
        validate_password(first)
    except ValueError as exc:
        raise CliError(str(exc)) from exc
    return first


def cmd_init(config: Config) -> int:
    store = _open_store(config)
    with _instance_lock(config.server.lock_path, exclusive=True, blocking=True):
        created = store.initialize()
        secret_created = _write_secret(config.server.secret_path)
        with contextlib.suppress(OSError):
            os.chmod(config.server.data_dir, 0o700)
    print(f"data directory: {config.server.data_dir}")
    print(f"database:       {config.server.database_path} ({'created' if created else 'existing'})")
    print(
        f"session secret: {config.server.secret_path} "
        f"({'created' if secret_created else 'existing'})"
    )
    if not store.admin_exists():
        print("next: create the administrator with 'dnswisp admin create'")
    return EXIT_OK


def cmd_admin_create(
    config: Config,
    read: Callable[[str], str] = getpass.getpass,
    *,
    username: str = "admin",
) -> int:
    store = _open_store(config)
    if not store.is_initialized():
        raise CliError("database is not initialized; run 'dnswisp init' first", EXIT_STATE)
    if store.admin_exists():
        raise CliError(
            "an administrator already exists; use 'dnswisp admin reset-password'", EXIT_STATE
        )
    try:
        normalize_username(username)
    except ValidationError as exc:
        raise CliError(str(exc)) from exc
    password = _read_new_password(read)
    store.create_admin(hash_password(password), username=username)
    print(f"administrator {username} created")
    return EXIT_OK


def cmd_admin_reset(
    config: Config,
    read: Callable[[str], str] = getpass.getpass,
    *,
    username: str = "admin",
) -> int:
    store = _open_store(config)
    if not store.is_initialized():
        raise CliError("database is not initialized; run 'dnswisp init' first", EXIT_STATE)
    if store.get_user_by_username(username) is None:
        raise CliError(f"no user named {username!r} exists", EXIT_STATE)
    password = _read_new_password(read)
    store.reset_admin_password(hash_password(password), username=username)
    print(f"password for {username} updated; their sessions are invalidated")
    return EXIT_OK


def cmd_backup(config: Config, destination: str) -> int:
    store = _open_store(config)
    if not store.is_initialized():
        raise CliError("database is not initialized", EXIT_STATE)
    target = Path(destination).expanduser()
    size = backup_database(config.server.database_path, target)
    print(f"backup written to {target} ({size} bytes, mode 0600)")
    print("configuration and the session secret are not included; back them up separately")
    return EXIT_OK


def cmd_restore(
    config: Config,
    source: str,
    *,
    assume_yes: bool = False,
    read: Callable[[str], str] = input,
) -> int:
    store = _open_store(config)
    if not store.is_initialized():
        raise CliError("database is not initialized; run 'dnswisp init' first", EXIT_STATE)
    with _instance_lock(config.server.lock_path, exclusive=True, blocking=False):
        if not assume_yes:
            answer = read("Type 'restore' to confirm: ").strip().lower()
            if answer != "restore":
                raise CliError("restore cancelled")
        version = restore_database(config.server.database_path, Path(source).expanduser())
        store.initialize()
        store.refresh()
        store.bump_all_user_generations(actor="cli")
    print(f"database restored from {source} (schema version {version}); sessions invalidated")
    print(
        "warning: an old backup can revive revoked tokens; rotate credentials you no longer trust"
    )
    return EXIT_OK


def cmd_serve(config: Config) -> int:
    store = _open_store(config)
    if not config.server.database_path.exists():
        raise CliError("database is not initialized; run 'dnswisp init' first", EXIT_STATE)
    with _instance_lock(config.server.lock_path, exclusive=True, blocking=False):
        store.initialize()  # no-op for the current schema, migrates older schemas forward
        return _serve_locked(store, config)


def _serve_locked(store: Store, config: Config) -> int:
    if not store.admin_exists():
        raise CliError("no administrator exists; run 'dnswisp admin create'", EXIT_STATE)
    secret_path = config.server.secret_path
    if not secret_path.exists():
        raise CliError(
            f"session secret {secret_path} is missing; run 'dnswisp init' again", EXIT_STATE
        )
    warning = _secret_permissions_warning(secret_path)
    if warning:
        log.warning("%s", warning)
    store.refresh()
    stored_bind = store.get_settings().get("update_bind")
    if stored_bind:
        try:
            parse_update_bind(stored_bind)
        except ValidationError as exc:
            raise CliError(f"stored update bind address is invalid: {exc}", EXIT_STATE) from exc
    runtime = load_runtime_settings(store, config)

    update_app = create_update_app(store, config)
    try:
        update_listener = UpdateListener(
            update_app,
            runtime.update_bind,
            config.update.port,
            body_limit=MAX_UPDATE_BODY,
            threads=WAITRESS_THREADS,
            channel_timeout=CHANNEL_TIMEOUT,
            header_limit=MAX_HEADER_SIZE,
        )
    except OSError as exc:
        raise CliError(
            f"cannot bind update listener on {runtime.update_bind}:{config.update.port}: {exc}",
            EXIT_STATE,
        ) from exc
    try:
        admin_app = create_admin_app(store, config, update_listener=update_listener)
    except BaseException:
        update_listener.close()
        raise

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    dns = DnsServer(store, config.dns)
    try:
        loop.run_until_complete(dns.start())
    except OSError as exc:
        update_listener.close()
        loop.close()
        raise CliError(
            f"cannot bind DNS listeners: {exc}. If IPv6 is unavailable on this host, "
            'set [dns].listen = ["0.0.0.0"] (or ["127.0.0.1"]) and retry.',
            EXIT_STATE,
        ) from exc

    specs = (("admin", admin_app, config.admin.bind, config.admin.port, MAX_ADMIN_BODY),)
    servers: list[tuple[str, object]] = []
    try:
        for name, app, bind, port, body_limit in specs:
            server = create_server(
                app,
                host=bind,
                port=port,
                threads=WAITRESS_THREADS,
                ident="dnswisp",
                clear_untrusted_proxy_headers=False,
                max_request_body_size=body_limit,
                max_request_header_size=MAX_HEADER_SIZE,
                channel_timeout=CHANNEL_TIMEOUT,
                connection_limit=100,
                expose_tracebacks=False,
            )
            servers.append((name, server))
    except OSError as exc:
        for _, server in servers:
            with contextlib.suppress(Exception):
                server.close()
        update_listener.close()
        loop.run_until_complete(dns.close())
        loop.close()
        raise CliError(f"cannot bind HTTP listener: {exc}", EXIT_STATE) from exc

    stop = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop.set)

    threads = []
    for name, server in servers:
        thread = threading.Thread(
            target=_run_waitress,
            args=(server, name),
            name=f"waitress-{name}",
            daemon=True,
        )
        thread.start()
        threads.append(thread)

    log.info("dnswisp %s ready", __version__)
    log.info(
        "dns listening on %s",
        ", ".join(f"{address}:{config.dns.port}" for address in config.dns.listen),
    )
    log.info(
        "admin listening on http://%s",
        _authority(config.admin.bind, config.admin.port),
    )
    if config.dns.axfr_allow:
        log.info(
            "single authoritative instance; AXFR enabled for %d allowlisted peer(s)",
            len(config.dns.axfr_allow),
        )
    else:
        log.info("single authoritative instance; AXFR disabled (empty dns.axfr_allow)")
    log.info(
        "update listening on http://%s (require_https=%s)",
        _authority(update_listener.bind, config.update.port),
        config.update.require_https,
    )

    with contextlib.suppress(KeyboardInterrupt):  # pragma: no cover - handler wins
        loop.run_until_complete(stop.wait())
    log.info("shutting down")
    for _, server in servers:
        with contextlib.suppress(Exception):
            server.close()
    for thread in threads:
        thread.join(timeout=5)
    update_listener.close()
    loop.run_until_complete(dns.close())
    loop.close()
    return EXIT_OK


def _run_waitress(server: object, name: str) -> None:
    """Run a Waitress server until shutdown closes its sockets.

    Waitress' asyncore loop raises ``OSError(EBADF)`` when another thread
    closes the listening sockets; that is the normal shutdown path, so it is
    logged at debug level instead of producing a thread traceback.
    """
    try:
        server.run()
    except OSError as exc:
        log.debug("waitress %s loop stopped: %s", name, exc)
    except Exception:  # pragma: no cover - defensive
        log.exception("waitress %s loop failed", name)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dnswisp",
        description="Dead simple self-hosted authoritative Dynamic DNS",
    )
    parser.add_argument("--version", action="version", version=f"dnswisp {__version__}")
    parser.add_argument(
        "-c",
        "--config",
        default=str(DEFAULT_CONFIG_PATH),
        help="path to config.toml (default: %(default)s)",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="log verbosity (default: %(default)s)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="create data directory, database and session secret")
    sub.add_parser("serve", help="run DNS, admin and update listeners")

    admin = sub.add_parser("admin", help="administrator account commands")
    admin_sub = admin.add_subparsers(dest="admin_command", required=True)
    admin_create = admin_sub.add_parser("create", help="create the first administrator account")
    admin_create.add_argument(
        "--username", default="admin", help="username for the first administrator"
    )
    admin_reset = admin_sub.add_parser(
        "reset-password", help="reset a user's password and invalidate their sessions"
    )
    admin_reset.add_argument(
        "username", nargs="?", default="admin", help="account to reset (default: admin)"
    )

    backup = sub.add_parser("backup", help="write a consistent SQLite backup")
    backup.add_argument("destination", help="backup file path (mode 0600)")

    restore = sub.add_parser("restore", help="replace the database from a backup (offline)")
    restore.add_argument("source", help="backup file to restore")
    restore.add_argument("--yes", action="store_true", help="skip the confirmation prompt")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _configure_logging(args.log_level)
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(f"dnswisp: configuration error: {exc}", file=sys.stderr)
        return EXIT_CONFIG
    try:
        if args.command == "init":
            return cmd_init(config)
        if args.command == "serve":
            return cmd_serve(config)
        if args.command == "admin" and args.admin_command == "create":
            return cmd_admin_create(config, username=args.username)
        if args.command == "admin" and args.admin_command == "reset-password":
            return cmd_admin_reset(config, username=args.username)
        if args.command == "backup":
            return cmd_backup(config, args.destination)
        if args.command == "restore":
            return cmd_restore(config, args.source, assume_yes=args.yes)
        parser.error("unknown command")
    except CliError as exc:
        print(f"dnswisp: {exc}", file=sys.stderr)
        return exc.code
    except ConfigError as exc:
        print(f"dnswisp: configuration error: {exc}", file=sys.stderr)
        return EXIT_CONFIG
    except StateError as exc:
        print(f"dnswisp: {exc}", file=sys.stderr)
        return EXIT_STATE
    except (ConflictError, NotFoundError, ValidationError, StoreError, OSError) as exc:
        print(f"dnswisp: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        return 130
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
