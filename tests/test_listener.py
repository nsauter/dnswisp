"""Rebindable update listener: wildcard switch and clean shutdown."""

from __future__ import annotations

import urllib.request

from flask import Flask, Response

from conftest import free_port
from dnswisp.listener import UpdateListener


def test_update_listener_rebinds_to_wildcard():
    app = Flask(__name__)
    app.add_url_rule("/", "index", lambda: Response("ok"))
    port = free_port()
    listener = UpdateListener(app, "127.0.0.1", port, body_limit=4096, threads=2)
    try:
        assert urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=3).read() == b"ok"
        listener.rebind("0.0.0.0")
        assert listener.bind == "0.0.0.0"
        assert urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=3).read() == b"ok"
    finally:
        listener.close()
