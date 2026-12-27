#!/bin/sh
# Single-container start: manager (writes runtime config + initial mihomo.yaml),
# mihomo (US residential exits), Caddy with TLS on :${PORT:-8080}, and the
# Singapore SSTP gateway (/ws/sg). Secrets come only from env vars.
set -e
APP_DIR="${APP_DIR:-/app}"
export DATA_DIR="${DATA_DIR:-/tmp/jiakuanyun}"
export PORT="${PORT:-8080}"
SG_SUPERVISOR_PID=""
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

# Self-signed TLS certificate for the client-facing port (raw TCP exposure).
# Reused across restarts when DATA_DIR persists; never committed or logged.
TLS_DIR="$DATA_DIR/tls"
if [ ! -s "$TLS_DIR/cert.pem" ] || [ ! -s "$TLS_DIR/key.pem" ]; then
  mkdir -p "$TLS_DIR"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650     -subj "/CN=${PUBLIC_HOST}" -addext "subjectAltName=DNS:${PUBLIC_HOST}"     -keyout "$TLS_DIR/key.pem" -out "$TLS_DIR/cert.pem" >/dev/null 2>&1 || {
      echo "error: could not generate TLS certificate"; exit 1; }
  chmod 600 "$TLS_DIR/key.pem"
  echo "note: generated self-signed TLS certificate"
fi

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
  kill "$MANAGER_PID" "$MIHOMO_PID" "$CADDY_PID" $SG_SUPERVISOR_PID 2>/dev/null || true
  if [ -f "$DATA_DIR/sg_gateway.pid" ]; then
    kill "$(cat "$DATA_DIR/sg_gateway.pid")" 2>/dev/null || true
  fi
}
trap term INT TERM

GOMEMLIMIT="${CADDY_GOMEMLIMIT:-22MiB}" "$APP_DIR/caddy" run --config "$APP_DIR/Caddyfile" --adapter caddyfile &
CADDY_PID=$!

# Singapore residential exit (userspace SSTP, no TUN/root), localhost only,
# reached through Caddy at /ws/sg. It uses the same UUID env var. It is
# supervised separately: if it exits it is restarted, and the US exits keep
# running. Set SG_EXIT_ENABLED=0 to leave it off.
SG_PID=""
SG_SUPERVISOR_PID=""
if [ "${SG_EXIT_ENABLED:-1}" != "0" ]; then
  export SG_PORT="${SG_PORT:-25000}"
  (
    while true; do
      python3 "$APP_DIR/sg_gateway.py" &
      SG_PID=$!
      echo "$SG_PID" > "$DATA_DIR/sg_gateway.pid"
      wait "$SG_PID"
      echo "sg gateway exited; restarting in 10s"
      sleep 10
    done
  ) &
  SG_SUPERVISOR_PID=$!
fi

# If any of the three processes exits, stop the container.
while kill -0 "$MANAGER_PID" 2>/dev/null && kill -0 "$MIHOMO_PID" 2>/dev/null && kill -0 "$CADDY_PID" 2>/dev/null; do
  sleep 2 &
  wait $! || true
done
echo "a process exited; shutting down"
term
exit 1
