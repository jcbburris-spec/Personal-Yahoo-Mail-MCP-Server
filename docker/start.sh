#!/bin/sh
set -eu

BACKEND_HOST="127.0.0.1"
BACKEND_PORT="9557"
BACKEND_PID=""
PROXY_PID=""
SLEEP_PID=""
SHUTTING_DOWN=0

is_alive() {
  pid="$1"
  if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
    return 1
  fi
  if [ -r "/proc/$pid/stat" ]; then
    state=$(sed -n 's/.*) \([A-Za-z]\).*/\1/p' "/proc/$pid/stat" 2>/dev/null || true)
    if [ "$state" = "Z" ]; then
      return 1
    fi
  fi
  return 0
}

stop_children() {
  if [ -n "$SLEEP_PID" ] && kill -0 "$SLEEP_PID" 2>/dev/null; then
    kill -TERM "$SLEEP_PID" 2>/dev/null || true
  fi
  if [ -n "$PROXY_PID" ] && is_alive "$PROXY_PID"; then
    kill -TERM "$PROXY_PID" 2>/dev/null || true
  fi
  if [ -n "$BACKEND_PID" ] && is_alive "$BACKEND_PID"; then
    kill -TERM "$BACKEND_PID" 2>/dev/null || true
  fi
  if [ -n "$PROXY_PID" ]; then
    wait "$PROXY_PID" 2>/dev/null || true
  fi
  if [ -n "$BACKEND_PID" ]; then
    wait "$BACKEND_PID" 2>/dev/null || true
  fi
}

handle_signal() {
  SHUTTING_DOWN=1
  stop_children
  exit 0
}

trap 'handle_signal' TERM INT

# Fail closed immediately if MCP_BEARER_TOKENS or UPSTREAM_URL configuration is invalid.
/app/.venv/bin/python -c "import sys; sys.path.insert(0, '/app'); from src.auth_proxy import load_bearer_tokens, load_upstream_config; load_bearer_tokens(); load_upstream_config()"

# Start mcp-email-server bound strictly to loopback 127.0.0.1:9557.
/app/.venv/bin/mcp-email-server streamable-http --host "$BACKEND_HOST" --port "$BACKEND_PORT" &
BACKEND_PID=$!

# Bounded readiness wait for loopback backend before launching public-facing proxy.
READY=0
i=0
while [ "$i" -lt 30 ]; do
  if ! is_alive "$BACKEND_PID"; then
    echo "[start.sh] mcp-email-server exited during startup." >&2
    wait "$BACKEND_PID" 2>/dev/null || true
    exit 1
  fi
  if /app/.venv/bin/python -c "import socket; s = socket.create_connection(('${BACKEND_HOST}', ${BACKEND_PORT}), timeout=0.5); s.close()" 2>/dev/null; then
    READY=1
    break
  fi
  i=$((i + 1))
  sleep 0.5
done

if [ "$READY" -ne 1 ]; then
  echo "[start.sh] Timed out waiting for mcp-email-server on ${BACKEND_HOST}:${BACKEND_PORT}." >&2
  stop_children
  exit 1
fi

# Start fail-closed Bearer auth proxy on 0.0.0.0:${PORT:-8080}.
/app/.venv/bin/python /app/src/auth_proxy.py &
PROXY_PID=$!

# Supervise both processes: if either exits unexpectedly, terminate the other and exit non-zero.
while [ "$SHUTTING_DOWN" -eq 0 ]; do
  if ! is_alive "$BACKEND_PID"; then
    echo "[start.sh] mcp-email-server exited unexpectedly; stopping auth_proxy." >&2
    stop_children
    exit 1
  fi
  if ! is_alive "$PROXY_PID"; then
    echo "[start.sh] auth_proxy exited unexpectedly; stopping mcp-email-server." >&2
    stop_children
    exit 1
  fi
  sleep 1 &
  SLEEP_PID=$!
  wait "$SLEEP_PID" 2>/dev/null || true
  SLEEP_PID=""
done
