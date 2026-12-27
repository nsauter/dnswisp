"""Rebindable Waitress listener for the public update application.

The update listener is the one HTTP socket that an administrator may move at
runtime (for example from ``127.0.0.1`` to ``0.0.0.0`` for a router test).  A
failed bind is reported to the caller and the previous listener is restored;
the stored setting is only written after the socket change succeeded.
"""

from __future__ import annotations

import logging
import threading
from typing import Any

from waitress.server import create_server

from .settings import parse_update_bind

__all__ = ["UpdateListener"]

log = logging.getLogger(__name__)


class UpdateListener:
    """Own one Waitress server and replace it on a validated bind address."""

    def __init__(
        self,
        app: Any,
        bind: str,
        port: int,
        *,
        body_limit: int,
        threads: int = 4,
        channel_timeout: int = 30,
        header_limit: int = 16384,
    ) -> None:
        self._app = app
        self.port = port
        self._body_limit = body_limit
        self._threads = threads
        self._channel_timeout = channel_timeout
        self._header_limit = header_limit
        self._lock = threading.RLock()
        self._server: Any = None
        self._thread: threading.Thread | None = None
        self.bind = parse_update_bind(bind)
        with self._lock:
            self._start_locked(self.bind)

    def _make_server(self, bind: str) -> Any:
        return create_server(
            self._app,
            host=bind,
            port=self.port,
            threads=self._threads,
            ident="dnswisp",
            clear_untrusted_proxy_headers=False,
            max_request_body_size=self._body_limit,
            max_request_header_size=self._header_limit,
            channel_timeout=self._channel_timeout,
            connection_limit=100,
            expose_tracebacks=False,
        )

    def _start_locked(self, bind: str) -> None:
        server = self._make_server(bind)
        thread = threading.Thread(
            target=self._run,
            args=(server,),
            name="waitress-update",
            daemon=True,
        )
        thread.start()
        self._server = server
        self._thread = thread

    def _stop_locked(self) -> None:
        server, thread = self._server, self._thread
        self._server = None
        self._thread = None
        if server is not None:
            server.close()
        if thread is not None:
            thread.join(timeout=5)

    def rebind(self, bind: str) -> None:
        """Move the listener to ``bind``; the old socket is restored on failure."""
        new_bind = parse_update_bind(bind)
        with self._lock:
            if new_bind == self.bind:
                return
            old_bind = self.bind
            self._stop_locked()
            try:
                self._start_locked(new_bind)
            except OSError as exc:
                log.error("cannot bind update listener on %s: %s", new_bind, exc)
                try:
                    self._start_locked(old_bind)
                except OSError:
                    log.critical(
                        "cannot restore update listener on %s after failed rebind",
                        old_bind,
                        exc_info=True,
                    )
                raise OSError(f"cannot bind update listener on {new_bind}: {exc}") from exc
            self.bind = new_bind
            log.info("update listener rebound to %s", new_bind)

    def close(self) -> None:
        with self._lock:
            self._stop_locked()

    @staticmethod
    def _run(server: Any) -> None:
        try:
            server.run()
        except OSError as exc:
            log.debug("waitress update loop stopped: %s", exc)
        except Exception:  # pragma: no cover - defensive
            log.exception("waitress update loop failed")
