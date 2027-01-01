#!/bin/sh
# Single-container start: manager (writes runtime config + initial mihomo.yaml),
# mihomo (US residential exits), Caddy on plain HTTP :${PORT:-8080}.
# Secrets come only from env vars.
set -e
APP_DIR="${APP_DIR:-/app}"
export DATA_DIR="${DATA_DIR:-/tmp/jiakuanyun}"
export PORT="${PORT:-8080}"
export MIHOMO_BIN="${MIHOMO_BIN:-$APP_DIR/mihomo}"
mkdir -p "$DATA_DIR"

# Altare injects ALTARE_URL (the app's HTTPS address). Use it when PUBLIC_HOST is not set.
if [ -z "${PUBLIC_HOST:-}" ] && [ -n "${ALTARE_URL:-}" ]; then
  PUBLIC_HOST="$(printf '%s' "$ALTARE_URL" | sed -E 's#^https?://##; s#/.*$##')"
  export PUBLIC_HOST
  echo "note: PUBLIC_HOST taken from ALTARE_URL"
fi

for v in UUID SUB_TOKEN PUBLIC_HOST; do
  eval "val=\$$v"
  if [ -z "$val" ]; then
    echo "error: $v environment variable is required"
    exit 1
  fi
done

# manager writes config.json and the initial (REJECT-only) mihomo.yaml before serving.
python3 "$APP_DIR/manager.py" &
MANAGER_PID=$!

i=0
while [ ! -f "$DATA_DIR/mihomo.yaml" ]; do
  if ! kill -0 "$MANAGER_PID" 2>/dev/null; then
    echo "error: manager exited before writing mihomo.yaml"
    wait "$MANAGER_PID"
    exit 1
  fi
  i=$((i + 1))
  if [ "$i" -gt 300 ]; then
    echo "error: timed out waiting for mihomo.yaml"
    exit 1
  fi
  sleep 0.2
done

GOMEMLIMIT="${MIHOMO_GOMEMLIMIT:-90MiB}" GOGC=50 "$APP_DIR/mihomo" -d "$DATA_DIR" -f "$DATA_DIR/mihomo.yaml" &
MIHOMO_PID=$!

term() {
  kill "$MANAGER_PID" "$MIHOMO_PID" "$CADDY_PID" 2>/dev/null || true
}
trap term INT TERM

GOMEMLIMIT="${CADDY_GOMEMLIMIT:-22MiB}" "$APP_DIR/caddy" run --config "$APP_DIR/Caddyfile" --adapter caddyfile &
CADDY_PID=$!

# If any of the three processes exits, stop the container.
while kill -0 "$MANAGER_PID" 2>/dev/null && kill -0 "$MIHOMO_PID" 2>/dev/null && kill -0 "$CADDY_PID" 2>/dev/null; do
  sleep 2 &
  wait $! || true
done
echo "a process exited; shutting down"
term
exit 1
