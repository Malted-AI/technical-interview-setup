#!/usr/bin/env bash
# Resets this repository to origin/main and applies interview.patch on top.
set -euo pipefail

cd "$(dirname "$0")"

PATCH_FILE="interview.patch"

if [[ ! -f "$PATCH_FILE" ]]; then
  echo "Error: $PATCH_FILE not found in $(pwd)." >&2
  echo "Save the patch from your interviewer into the repository root and re-run." >&2
  exit 1
fi

# Stop the stack before touching files: a running backend would otherwise
# live-reload on the patched code and recreate the database we delete below.
# Removing anonymous volumes also stops a stale node_modules volume from
# hiding dependencies added by the patch.
if docker compose version >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  echo "Stopping containers and removing cached volumes..."
  docker compose down -v --remove-orphans || true
fi

echo "Fetching latest base repository..."
git fetch origin

echo "Resetting to origin/main..."
git reset --hard origin/main
# interview.patch is gitignored, so `git clean -fd` (without -x) leaves it alone.
git clean -fd

echo "Checking patch applies cleanly..."
if ! git apply --check "$PATCH_FILE"; then
  echo "Error: $PATCH_FILE does not apply to origin/main. Please contact your interviewer." >&2
  exit 1
fi

git apply "$PATCH_FILE"
git add -A
# Supply an identity so the commit works on machines without git user config.
git -c user.name="Interview" -c user.email="interview@localhost" \
  commit --quiet -m "Apply interview patch"

# Clean database and patch files
rm -f backend/db.sqlite3
rm -f "$PATCH_FILE"

echo
echo "Patch applied successfully and database cleaned."
echo "Next, run:"
echo "  docker compose build"
echo "  docker compose run --rm backend python seed.py"
echo "  docker compose up"
