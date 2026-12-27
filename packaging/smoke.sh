#!/usr/bin/env bash
# Smoke-test a packaged dnswisp binary from a temporary directory.
# Requires only a Python 3 interpreter for the harness; the binary itself
# carries its own runtime.
set -euo pipefail
binary="${1:?usage: smoke.sh /path/to/dnswisp}"
exec python3 "$(dirname "$0")/smoke.py" "$binary"
