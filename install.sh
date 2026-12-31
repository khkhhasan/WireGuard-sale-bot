#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

if ! command -v python3 >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1 && [ "$(id -u)" -eq 0 ]; then
        apt-get update
        apt-get install -y python3 python3-venv
    else
        echo "Python 3.10+ is required. Install python3 and python3-venv, then rerun this installer." >&2
        exit 1
    fi
fi

exec python3 "$ROOT/install.py" "$@"
