"""PyInstaller entry point (absolute imports work inside the bundle)."""

import sys

from dnswisp.__main__ import main

if __name__ == "__main__":
    sys.exit(main())
