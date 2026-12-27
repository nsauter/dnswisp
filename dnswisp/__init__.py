"""dnswisp — dead simple, beautiful, fast and secure Dynamic DNS.

Public API surface is intentionally small: the CLI lives in :mod:`dnswisp.__main__`,
the DNS engine in :mod:`dnswisp.dns`, the HTTP surfaces in :mod:`dnswisp.admin`
and :mod:`dnswisp.update`.
"""

from __future__ import annotations

import sys
from pathlib import Path

__all__ = ["__version__", "resource_dir"]

__version__ = "1.0.0"


def resource_dir() -> Path:
    """Return the directory that holds ``templates/`` and ``static/``.

    Inside a PyInstaller one-file bundle the package data is extracted to
    ``sys._MEIPASS``; a regular installation keeps everything next to the
    package.
    """
    bundle_dir = getattr(sys, "_MEIPASS", None)
    if bundle_dir is not None:
        return Path(bundle_dir) / "dnswisp"
    return Path(__file__).resolve().parent
