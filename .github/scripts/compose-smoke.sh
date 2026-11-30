#!/usr/bin/env bash
# Runs the README setup steps and checks the stack end to end.
# Usage: compose-smoke.sh [repo-dir]
set -euo pipefail

if [[ $# -gt 0 && -z "$1" ]]; then
  echo "compose-smoke.sh: empty directory argument" >&2
  exit 2
fi
cd "${1:-$(dirname "$0")/../..}"

cleanup() {
  status=$?
  if [[ $status -ne 0 ]]; then
    echo "::group::docker compose logs"
    docker compose logs --no-color || true
    echo "::endgroup::"
  fi
  docker compose down -v --remove-orphans >/dev/null 2>&1 || true
  exit $status
}
trap cleanup EXIT

docker compose build
docker compose run --rm backend python seed.py
docker compose up -d --wait --wait-timeout 180

check() {
  local url=$1 filter=$2
  echo "GET $url"
  curl -fsS --retry 5 --retry-connrefused --retry-delay 2 "$url" | tee /dev/stderr | jq -e "$filter" >/dev/null
  echo
}

check http://localhost:8000/api/health '.status == "ok"'
check http://localhost:8000/api/status '.db == "connected" and .seeded == true'
# Through the Vite dev-server proxy, as the browser sees it.
check http://localhost:4173/api/status '.seeded == true'
curl -fsS http://localhost:4173/ | grep -q '<div id="root">'

if [[ -n "${SMOKE_EXTRA:-}" ]]; then
  echo "Running extra checks: $SMOKE_EXTRA"
  bash -c "$SMOKE_EXTRA"
fi

echo "Smoke test passed."
