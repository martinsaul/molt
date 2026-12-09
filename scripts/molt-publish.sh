#!/usr/bin/env bash
# Publish a payload to Molt and (optionally) point a channel at it.
#   MOLT_ADMIN_URL=<admin base URL, e.g. https://updates-admin.example.internal>
#   MOLT_AUTH=<file containing "Authorization: Bearer <jwt>">
#   [MOLT_PUBLIC_URL=<public base URL, to prewarm a CDN>]
#   scripts/molt-publish.sh <pkg> <platform> <version> <build> <kind> <file> [channel] [minSupportedBuild] [notes]
set -euo pipefail
pkg=$1 platform=$2 version=$3 build=$4 kind=$5 file=$6 channel=${7:-} min=${8:-0} notes=${9:-}
: "${MOLT_ADMIN_URL:?set MOLT_ADMIN_URL to the admin base URL}"
: "${MOLT_AUTH:?set MOLT_AUTH to a file holding an Authorization header}"
base=${MOLT_ADMIN_URL%/}
sha=$(sha256sum "$file" | cut -d' ' -f1)
curl -sS --fail-with-body -H @"$MOLT_AUTH" \
  --form-string platform="$platform" --form-string version="$version" \
  --form-string build="$build" --form-string kind="$kind" --form-string sha256="$sha" \
  --form-string notes="$notes" -F "file=@$file" \
  "$base/v1/releases/$pkg"
echo
if [[ -n $channel ]]; then
  curl -sS --fail-with-body -X PUT -H @"$MOLT_AUTH" -H 'Content-Type: application/json' \
    -d "{\"build\":$build,\"minSupportedBuild\":$min}" \
    "$base/v1/channels/$pkg/$channel/$platform"
  echo
fi
# Pull the blob once through the public URL so the CDN caches it before the
# first client asks; a cold fetch of a large payload on a slow uplink is the
# one most likely to be cut short.
if [[ -n ${MOLT_PUBLIC_URL:-} ]]; then
  curl -sS -o /dev/null -w "prewarm: HTTP %{http_code}, %{size_download} bytes in %{time_total}s\n" \
    "$MOLT_PUBLIC_URL/v1/blobs/$sha" || echo "prewarm failed (not fatal)"
fi
