#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

PYTHON_BIN="${PYTHON_BIN:-python3}"

if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  echo "Error: python3 is required. Install Python 3.10+ on macOS (e.g. brew install python)." >&2
  exit 1
fi

if [ ! -d ".venv" ]; then
  echo "Creating Python virtual environment in .venv..."
  "$PYTHON_BIN" -m venv .venv
fi

# shellcheck disable=SC1091
source .venv/bin/activate

echo "Installing dependencies..."
python -m pip install --upgrade pip >/dev/null
python -m pip install -r requirements.txt

PORT="${PORT:-8501}"
echo "Launching Fire NOC Management System (FastAPI + HTMX + Pico CSS) on http://localhost:${PORT}..."
exec uvicorn app:app --host 0.0.0.0 --port "$PORT"
