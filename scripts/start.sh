#!/usr/bin/env bash
# Starts the API (internal, 127.0.0.1:8000) and the dashboard (public, $PORT) in one container.
# Only the dashboard port needs to be reachable from outside, which is what PaaS hosts expect.
set -euo pipefail
cd "$(dirname "$0")/.."

export API_BASE_URL="${API_BASE_URL:-http://127.0.0.1:8000}"
# Shared secret between dashboard and API; generated per start if not provided.
export API_TOKEN="${API_TOKEN:-$(python3 -c 'import secrets;print(secrets.token_urlsafe(32))')}"
PORT="${PORT:-8501}"

python3 -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --workers 1 --proxy-headers &
API_PID=$!

for i in $(seq 1 40); do
  python3 - <<'PY' && break || sleep 0.5
import urllib.request, sys
try: urllib.request.urlopen("http://127.0.0.1:8000/health", timeout=2)
except Exception: sys.exit(1)
PY
done

streamlit run frontend/app.py --server.port "$PORT" --server.address 0.0.0.0 &
UI_PID=$!

trap 'kill $API_PID $UI_PID 2>/dev/null || true' TERM INT
wait -n $API_PID $UI_PID
kill $API_PID $UI_PID 2>/dev/null || true
exit 1
