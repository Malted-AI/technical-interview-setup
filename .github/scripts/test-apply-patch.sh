#!/usr/bin/env bash
# End-to-end test of apply_patch.sh, as a candidate would run it:
#   1. a local bare repo stands in for origin (current commit as main)
#   2. a fresh clone gets an interview.patch that adds a Python dependency,
#      an npm dependency and a code change, plus stray files to clean up
#   3. apply_patch.sh runs with no git identity configured
#
# Prints the path of the patched clone on the last line of stdout.
# Requires: git, uv, npm, perl (and Docker when PRE_PATCH_STACK=1).
set -euo pipefail

SRC=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d)
ORIGIN="$WORK/origin.git"
CLONE="$WORK/candidate"

log() { echo "==> $*" >&2; }

log "Creating local origin from $(git -C "$SRC" rev-parse --short HEAD)"
git init -q --bare "$ORIGIN"
git -C "$SRC" push -q "$ORIGIN" HEAD:refs/heads/main
git clone -q -b main "$ORIGIN" "$CLONE"
cd "$CLONE"

if [[ "${PRE_PATCH_STACK:-0}" == "1" ]]; then
  # Bring the stack up first so dependency volumes exist, as they would on a
  # candidate's machine before the interview starts.
  log "Starting the pre-patch stack"
  docker compose build -q >&2
  docker compose run --rm backend python seed.py >&2
  docker compose up -d --wait --wait-timeout 180 >&2
fi

log "Building interview.patch"
perl -0pi -e 's/dependencies = \[\n/dependencies = [\n    "python-slugify>=8.0.4",\n/' backend/pyproject.toml
(cd backend && uv lock -q)
(cd client && npm install --package-lock-only --no-audit --no-fund --silent left-pad@1.3.0)
printf '\n\ndef interview_task():\n    return "patched"\n' >> backend/app/routes/health.py
git diff --binary > interview.patch
git checkout -q -- .
[[ -s interview.patch ]] || { echo "empty patch" >&2; exit 1; }

# Things apply_patch.sh must clean up.
echo "scratch" > stray-notes.txt
# With PRE_PATCH_STACK=1 the (root) container already created the database;
# on Linux it is root-owned, which apply_patch.sh must still be able to delete.
[[ -e backend/db.sqlite3 ]] || touch backend/db.sqlite3

log "Running apply_patch.sh without a git identity"
# Empty global config = a machine where user.name/email were never set. The
# system config is kept so Windows' core.autocrlf=true is part of the test.
: > "$WORK/empty-gitconfig"
GIT_CONFIG_GLOBAL="$WORK/empty-gitconfig"
# Native Git for Windows needs a Windows path in environment variables.
if command -v cygpath >/dev/null 2>&1; then
  GIT_CONFIG_GLOBAL=$(cygpath -m "$GIT_CONFIG_GLOBAL")
fi
export GIT_CONFIG_GLOBAL
env -u GIT_AUTHOR_NAME -u GIT_AUTHOR_EMAIL -u GIT_COMMITTER_NAME -u GIT_COMMITTER_EMAIL \
  bash apply_patch.sh >&2

log "Verifying result"
fail() { echo "FAIL: $*" >&2; exit 1; }
[[ "$(git log -1 --format=%s)" == "Apply interview patch" ]] || fail "patch commit missing"
[[ "$(git log -1 --format=%an)" == "Interview" ]] || fail "unexpected author"
[[ ! -e interview.patch ]] || fail "interview.patch not removed"
[[ ! -e backend/db.sqlite3 ]] || fail "database not removed"
[[ ! -e stray-notes.txt ]] || fail "untracked file not cleaned"
grep -q 'python-slugify' backend/pyproject.toml || fail "python dependency not applied"
grep -q '"left-pad"' client/package.json || fail "npm dependency not applied"
grep -q 'interview_task' backend/app/routes/health.py || fail "code change not applied"
[[ -z "$(git status --porcelain)" ]] || fail "working tree not clean: $(git status --porcelain)"

log "Missing patch must fail before touching the repo"
head_before=$(git rev-parse HEAD)
if bash apply_patch.sh >/dev/null 2>&1; then
  fail "apply_patch.sh succeeded without interview.patch"
fi
[[ "$(git rev-parse HEAD)" == "$head_before" ]] || fail "repo changed despite missing patch"

log "apply_patch.sh behaves correctly"
echo "$CLONE"
