#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

PYTHON_BIN="${PYTHON_BIN:-python3.12}"

if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  echo "ERROR: Required interpreter '$PYTHON_BIN' not found."
  echo "Install Python 3.12+ and rerun, or pass PYTHON_BIN=<python-path>."
  exit 1
fi

if [[ -d ".venv" ]]; then
  if ! .venv/bin/python - <<'PYCODE' >/dev/null 2>&1
import sys
raise SystemExit(0 if sys.version_info[:2] >= (3, 12) else 1)
PYCODE
  then
    echo "Existing .venv is below Python 3.12; recreating it."
    rm -rf .venv
  fi
fi

if [[ ! -d ".venv" ]]; then
  "$PYTHON_BIN" -m venv .venv
fi

./.venv/bin/python -m pip install --upgrade pip setuptools wheel
./.venv/bin/python -m pip install -e ".[dev]"

echo "Environment ready: $ROOT_DIR/.venv"
echo "Activate with: source .venv/bin/activate"
