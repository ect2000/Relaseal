#!/usr/bin/env bash
# Relaseal CI uploader: registers a release and sends its evidence (SBOM, artifact digests,
# container image, scanner results, Sigstore bundles). Works on GitHub Actions, GitLab CI,
# Bitbucket Pipelines, Azure Pipelines, Jenkins or any shell with curl.
#
# Required: RELASEAL_URL, RELASEAL_TOKEN (API token with write scope), RELASEAL_PRODUCT (slug)
# Optional:
#   RELASEAL_VERSION      release version (default: CI tag variable, else `git describe --tags`)
#   RELASEAL_COMMIT       full commit SHA (default: CI variable, else `git rev-parse HEAD`)
#   RELASEAL_SBOM         path to a CycloneDX/SPDX JSON SBOM; if unset and syft is available,
#                         one is generated (RELASEAL_SBOM_SOURCE, default "dir:.")
#   RELASEAL_ARTIFACTS    space-separated files/globs to hash and register (e.g. "dist/*")
#   RELASEAL_IMAGE        container image reference to register (digest resolved by Relaseal)
#   RELASEAL_SCAN_REPORT  Trivy/Grype/Snyk/Dependency-Track JSON; if unset and trivy or grype is
#                         available, the SBOM is scanned (RELASEAL_SCAN=0 disables)
#   RELASEAL_BUNDLES      space-separated Sigstore bundle files/globs (cosign --bundle, gh attestation download)
#   RELASEAL_REPOSITORY   owner/name of a repository connected to the product (links the release)
#   RELASEAL_FAIL_ON_ERROR=1 to fail the pipeline when an upload fails (default: warn only)
set -uo pipefail

log() { printf '[relaseal] %s\n' "$*" >&2; }
fail() { log "ERROR: $*"; if [ "${RELASEAL_FAIL_ON_ERROR:-0}" = "1" ]; then exit 1; fi; }

: "${RELASEAL_URL:?set RELASEAL_URL (e.g. https://app.relaseal.com)}"
: "${RELASEAL_TOKEN:?set RELASEAL_TOKEN (API token with write scope)}"
: "${RELASEAL_PRODUCT:?set RELASEAL_PRODUCT (product slug)}"
API="${RELASEAL_URL%/}/api/v1"

VERSION="${RELASEAL_VERSION:-${GITHUB_REF_NAME:-${CI_COMMIT_TAG:-${BITBUCKET_TAG:-${BUILD_SOURCEBRANCHNAME:-${TAG_NAME:-}}}}}}"
[ -z "$VERSION" ] && VERSION="$(git describe --tags --exact-match 2>/dev/null || git describe --tags 2>/dev/null || true)"
[ -z "$VERSION" ] && { log "ERROR: no version (set RELASEAL_VERSION or run on a tag)"; exit 1; }
COMMIT="${RELASEAL_COMMIT:-${GITHUB_SHA:-${CI_COMMIT_SHA:-${BITBUCKET_COMMIT:-${BUILD_SOURCEVERSION:-${GIT_COMMIT:-}}}}}}"
[ -z "$COMMIT" ] && COMMIT="$(git rev-parse HEAD 2>/dev/null || true)"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# api METHOD PATH [curl args…] → prints body; returns non-zero on HTTP >= 400
api() {
  local method="$1" path="$2"; shift 2
  local code
  code=$(curl -sS -o "$TMP/out" -w '%{http_code}' -X "$method" -H "Authorization: Bearer ${RELASEAL_TOKEN}" "$@" "${API}${path}") || { log "network error calling ${path}"; return 1; }
  cat "$TMP/out"
  [ "$code" -lt 400 ] || { log "HTTP ${code} from ${path}: $(head -c 400 "$TMP/out")"; return 1; }
}
json_field() { sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p" | head -n1; }
sha256_of() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
size_of() { wc -c <"$1" | tr -d ' '; }
esc() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }

# 1. Release (idempotent per version)
body="{\"version\":\"$(esc "$VERSION")\""
[[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] && body="$body,\"commitSha\":\"$COMMIT\""
[ -n "${RELASEAL_REPOSITORY:-}" ] && body="$body,\"repository\":\"$(esc "$RELASEAL_REPOSITORY")\""
body="$body}"
RELEASE_ID=$(api POST "/products/${RELASEAL_PRODUCT}/releases" -H 'Content-Type: application/json' --data "$body" | json_field id) || { log "ERROR: could not register release ${VERSION}"; exit 1; }
[ -z "$RELEASE_ID" ] && { log "ERROR: unexpected response registering the release"; exit 1; }
log "release ${VERSION} → ${RELEASE_ID}"

# 2. SBOM
SBOM="${RELASEAL_SBOM:-}"
if [ -z "$SBOM" ] && command -v syft >/dev/null; then
  SBOM="$TMP/sbom.cdx.json"
  log "generating SBOM with syft (${RELASEAL_SBOM_SOURCE:-dir:.})"
  syft "${RELASEAL_SBOM_SOURCE:-dir:.}" -o cyclonedx-json="$SBOM" -q || { fail "syft failed"; SBOM=""; }
fi
if [ -n "$SBOM" ] && [ -f "$SBOM" ]; then
  api POST "/releases/${RELEASE_ID}/sbom?filename=$(basename "$SBOM")" -H 'Content-Type: application/json' --data-binary "@${SBOM}" >/dev/null && log "SBOM uploaded" || fail "SBOM upload failed"
else
  log "no SBOM (set RELASEAL_SBOM or install syft)"
fi

# 3. Artifact digests
if [ -n "${RELASEAL_ARTIFACTS:-}" ]; then
  items=""
  shopt -s nullglob
  for pattern in $RELASEAL_ARTIFACTS; do
    for f in $pattern; do
      [ -f "$f" ] || continue
      items="${items:+$items,}{\"name\":\"$(esc "$(basename "$f")")\",\"sha256\":\"$(sha256_of "$f")\",\"sizeBytes\":$(size_of "$f")}"
    done
  done
  if [ -n "$items" ]; then
    api POST "/releases/${RELEASE_ID}/artifacts" -H 'Content-Type: application/json' --data "{\"artifacts\":[${items}]}" >/dev/null && log "artifacts registered" || fail "artifact registration failed"
  fi
fi

# 4. Container image
if [ -n "${RELASEAL_IMAGE:-}" ]; then
  api POST "/releases/${RELEASE_ID}/images" -H 'Content-Type: application/json' --data "{\"reference\":\"$(esc "$RELASEAL_IMAGE")\"}" >/dev/null && log "image registered" || fail "image registration failed"
fi

# 5. Scanner results
REPORT="${RELASEAL_SCAN_REPORT:-}"
if [ -z "$REPORT" ] && [ "${RELASEAL_SCAN:-1}" = "1" ] && [ -n "$SBOM" ] && [ -f "$SBOM" ]; then
  if command -v trivy >/dev/null; then
    REPORT="$TMP/trivy.json"; trivy sbom --quiet --format json -o "$REPORT" "$SBOM" || { fail "trivy failed"; REPORT=""; }
  elif command -v grype >/dev/null; then
    REPORT="$TMP/grype.json"; grype "sbom:${SBOM}" -q -o json >"$REPORT" || { fail "grype failed"; REPORT=""; }
  fi
fi
if [ -n "$REPORT" ] && [ -f "$REPORT" ]; then
  api POST "/releases/${RELEASE_ID}/scan-results" -H 'Content-Type: application/json' --data-binary "@${REPORT}" >/dev/null && log "scanner results uploaded" || fail "scanner upload failed"
fi

# 6. Sigstore bundles
if [ -n "${RELASEAL_BUNDLES:-}" ]; then
  shopt -s nullglob
  for pattern in $RELASEAL_BUNDLES; do
    for f in $pattern; do
      [ -f "$f" ] || continue
      if out=$(api POST "/releases/${RELEASE_ID}/attestations" -H 'Content-Type: application/json' --data-binary "@${f}"); then
        case "$out" in
          *'"verified":true'*) log "bundle $(basename "$f"): verified" ;;
          *) fail "bundle $(basename "$f"): attached but NOT verified ($(printf '%s' "$out" | json_field verificationError))" ;;
        esac
      else
        fail "bundle $(basename "$f") rejected"
      fi
    done
  done
fi

log "done: ${RELASEAL_URL%/}/api/v1/releases/${RELEASE_ID}"
echo "RELASEAL_RELEASE_ID=${RELEASE_ID}"
