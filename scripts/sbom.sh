#!/usr/bin/env bash
# Regenerates the CycloneDX SBOMs and the CBOM in sbom/.
#
#   scripts/sbom.sh            # source SBOMs + image SBOMs + CBOM
#   SKIP_IMAGES=1 scripts/sbom.sh   # skip container image SBOMs (no Docker)
#
# Output is normalised (no timestamps / random serials / build-specific
# digests) so re-running without dependency changes produces no diff.
# Requires: npm, uv, jq, cargo; Docker for image SBOMs.
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT=$(pwd)
OUT="$ROOT/sbom"
SYFT_IMAGE="anchore/syft:v1.57.2@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a"
# Image SBOMs describe what CI/candidates run; pin the platform so results do
# not depend on the machine generating them (e.g. arm64 Macs).
PLATFORM="${SBOM_PLATFORM:-linux/amd64}"
CYCLONEDX_PY="cyclonedx-bom==9.0.0"
# npm's SBOM output differs between npm majors; pin it for stable output.
NPM_VERSION="11.21.3"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$OUT"

# Strip fields that change on every run without the inventory changing.
normalise() {
  local file=$1
  jq -S '
    del(.serialNumber, .metadata.timestamp)
    | (.. | objects | select(has("properties")) | .properties) |=
        map(select(.name | test("layerID|imageID|manifest-digest|:digest$") | not))
    | if .metadata.component.type == "container"
      then .metadata.component |= (del(.version) | del(.hashes) | ."bom-ref" = "image")
      else . end
  ' "$file" > "$file.tmp"
  mv "$file.tmp" "$file"
}

echo "==> client (npm lockfile)"
(cd client && npx --yes "npm@$NPM_VERSION" sbom --sbom-format cyclonedx --sbom-type application --package-lock-only) \
  > "$OUT/client.cdx.json"
normalise "$OUT/client.cdx.json"

echo "==> backend (Python runtime environment, uv.lock hashes)"
UV_PROJECT_ENVIRONMENT="$TMP/venv" uv sync --project backend --frozen --no-dev --no-install-project -q
uvx --from "$CYCLONEDX_PY" cyclonedx-py environment \
  --pyproject backend/pyproject.toml --sv 1.6 --of JSON -o "$TMP/backend-env.json" \
  "$TMP/venv/bin/python" 2>/dev/null
uv export --project backend --frozen --no-dev --no-emit-project -q > "$TMP/requirements.txt"
uvx --from "$CYCLONEDX_PY" cyclonedx-py requirements \
  --sv 1.6 --of JSON -o "$TMP/backend-req.json" "$TMP/requirements.txt" 2>/dev/null
# Environment mode has licences and the dependency graph; requirements mode
# has the distribution hashes pinned in uv.lock. Merge hashes in by purl.
jq --slurpfile req "$TMP/backend-req.json" '
  def key: ascii_downcase | gsub("[_.]"; "-");
  ($req[0].components
    | map({ key: (.purl | key), value: (.externalReferences // []) })
    | from_entries) as $ext
  | .components |= map(
      . as $c
      | .externalReferences = ((.externalReferences // []) + ($ext[$c.purl | key] // []))
      | if (.externalReferences | length) == 0 then del(.externalReferences) else . end)
' "$TMP/backend-env.json" > "$OUT/backend.cdx.json"
normalise "$OUT/backend.cdx.json"

if [[ "${SKIP_IMAGES:-0}" != "1" ]]; then
  echo "==> container images (syft)"
  for name in backend client; do
    # Separate tag so the developer's compose images are left untouched.
    image="sbom/technical-interview-setup-$name:latest"
    docker build -q --platform "$PLATFORM" -t "$image" "$name" >/dev/null
    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock "$SYFT_IMAGE" \
      "docker:$image" --platform "$PLATFORM" -q -o cyclonedx-json@1.6 > "$TMP/$name-image.cdx.json"
    # Keep packages only: drop syft's per-file entries and references to them.
    jq '
      ([.components[] | select(.type == "file") | {(."bom-ref"): true}] | add // {}) as $files
      | .components |= map(select(.type != "file"))
      | .dependencies |= (map(select($files[.ref] | not)
          | .dependsOn |= map(select($files[.] | not))))
    ' "$TMP/$name-image.cdx.json" > "$OUT/$name-image.cdx.json"
    normalise "$OUT/$name-image.cdx.json"
  done
fi

echo "==> CBOM"
cargo build --quiet --release --manifest-path cbom/Cargo.toml
# Deep scan needs installed dependencies to look at.
(cd client && [[ -d node_modules ]] || npm ci --silent)
UV_PROJECT_ENVIRONMENT="$ROOT/backend/.venv" uv sync --project backend --frozen -q
cbom/target/release/cbom scan \
  --root . \
  --name technical-interview-setup \
  --sbom sbom/client.cdx.json \
  --sbom sbom/backend.cdx.json \
  --sbom 'sbom/*-image.cdx.json' \
  --deep \
  --reproducible \
  --output "$OUT/cbom.cdx.json"

echo "Wrote:"
ls -1 "$OUT"/*.cdx.json
