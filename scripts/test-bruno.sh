#!/usr/bin/env bash
# Runs the Bruno collection against the API. Starts the API with `apps/api/.env.local` when it is
# not already listening, and stops it afterwards. A started API gets a throwaway state directory
# and administrator token; against a running API, pass its token in `ADMIN_TOKEN`.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

BASE_URL="${BASE_URL:-http://localhost:3000}"
RUN_DIR="apps/api/tests/bruno/.run"
mkdir -p "$RUN_DIR"

api_pid=""
cleanup() {
  if [[ -n "$api_pid" ]]; then
    kill "$api_pid" 2>/dev/null || true
    wait "$api_pid" 2>/dev/null || true
  fi
  if [[ -n "${state:-}" ]]; then
    rm -rf "$state"
  fi
}
trap cleanup EXIT

if ! curl -sf "$BASE_URL/health" >/dev/null; then
  state="$(mktemp -d)"
  ADMIN_TOKEN="bruno-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
  printf '%s' "$ADMIN_TOKEN" >"$state/admin-token"
  export STATE_DIR="$state" PROTONPACK_ADMIN_TOKEN_FILE="$state/admin-token"
  if [[ -z "${BRUNO_API_EXECUTABLE:-}" ]]; then
    cargo build -q -p proton-pack-api --bin server
    BRUNO_API_EXECUTABLE="${CARGO_TARGET_DIR:-target}/debug/server"
  fi
  bash scripts/with-env.sh apps/api/.env.local "$BRUNO_API_EXECUTABLE" >"$RUN_DIR/api.log" 2>&1 &
  api_pid=$!

  for _ in $(seq 1 50); do
    curl -sf "$BASE_URL/health" >/dev/null && break
    sleep 0.2
  done

  if ! curl -sf "$BASE_URL/health" >/dev/null; then
    echo "scripts.test-bruno.api-not-ready $BASE_URL" >&2
    tail -n 20 "$RUN_DIR/api.log" >&2 || true
    exit 1
  fi
fi

if [[ -z "${ADMIN_TOKEN:-}" ]]; then
  echo "scripts.test-bruno.admin-token-missing ADMIN_TOKEN" >&2
  exit 1
fi

cd apps/api/tests/bruno
"$ROOT/node_modules/.bin/bru" run --env development --env-var "adminToken=$ADMIN_TOKEN"
