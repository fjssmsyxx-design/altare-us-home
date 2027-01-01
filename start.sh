#!/bin/sh
# Single-container start: manager (writes runtime config + initial mihomo.yaml),
# mihomo (US residential exits), Caddy on plain HTTP :${PORT:-8080}.
# Secrets come only from env vars.
#
# Mihomo runs under a small supervisor loop. When the manager cannot reload
# Mihomo through its controller, it writes $DATA_DIR/mihomo.restart and stops
# Mihomo; the loop then starts Mihomo again on the new mihomo.yaml and the
# container keeps running. Any other Mihomo exit, or a manager/Caddy exit,
# still stops the container as before.
set -e
APP_DIR="${APP_DIR:-/app}"
export DATA_DIR="${DATA_DIR:-/tmp/jiakuanyun}"
export PORT="${PORT:-8080}"
export MIHOMO_BIN="${MIHOMO_BIN:-$APP_DIR/mihomo}"
mkdir -p "$DATA_DIR"
rm -f "$DATA_DIR/mihomo.restart" "$DATA_DIR/mihomo.pid"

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
# mihomo.yaml left over from a previous run already exists at this point.
# Wait for the manager to signal that it has aligned that file with the new
# controller secret; otherwise Mihomo can start with the previous secret.
rm -f "$DATA_DIR/manager.ready"
python3 "$APP_DIR/manager.py" &
MANAGER_PID=$!

i=0
while [ ! -f "$DATA_DIR/manager.ready" ] || [ ! -f "$DATA_DIR/mihomo.yaml" ]; do
  if ! kill -0 "$MANAGER_PID" 2>/dev/null; then
    echo "error: manager exited before preparing mihomo.yaml"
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

MIHOMO_PID=""
start_mihomo() {
  GOMEMLIMIT="${MIHOMO_GOMEMLIMIT:-90MiB}" GOGC=50 "$APP_DIR/mihomo" -d "$DATA_DIR" -f "$DATA_DIR/mihomo.yaml" &
  MIHOMO_PID=$!
  echo "$MIHOMO_PID" > "$DATA_DIR/mihomo.pid"
}

supervise_mihomo() {
  while true; do
    start_mihomo
    wait "$MIHOMO_PID" || true
    if [ -f "$DATA_DIR/mihomo.restart" ]; then
      rm -f "$DATA_DIR/mihomo.restart"
      echo "note: restarting mihomo on the current mihomo.yaml (controller reload failed)"
      sleep 1
      continue
    fi
    echo "mihomo exited; stopping supervisor"
    return 1
  done
}

supervise_mihomo &
MIHOMO_SUP_PID=$!

term() {
  kill "$MANAGER_PID" "$MIHOMO_SUP_PID" "$CADDY_PID" 2>/dev/null || true
  if [ -f "$DATA_DIR/mihomo.pid" ]; then
    kill "$(cat "$DATA_DIR/mihomo.pid")" 2>/dev/null || true
  fi
}
trap term INT TERM

GOMEMLIMIT="${CADDY_GOMEMLIMIT:-22MiB}" "$APP_DIR/caddy" run --config "$APP_DIR/Caddyfile" --adapter caddyfile &
CADDY_PID=$!

# If the manager, Caddy or the Mihomo supervisor exits, stop the container.
while kill -0 "$MANAGER_PID" 2>/dev/null && kill -0 "$MIHOMO_SUP_PID" 2>/dev/null && kill -0 "$CADDY_PID" 2>/dev/null; do
  sleep 2 &
  wait $! || true
done
echo "a process exited; shutting down"
term
exit 1
