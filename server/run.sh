#!/usr/bin/env bash
# Start the WBC provisioning server on http://0.0.0.0:8000
set -euo pipefail
cd "$(dirname "$0")"

PY="${PYTHON:-python3}"
if [ ! -d ".venv" ]; then
  "$PY" -m venv .venv
  ./.venv/bin/pip install -q -r requirements.txt
fi

exec ./.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
