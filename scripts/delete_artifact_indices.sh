#!/usr/bin/env bash
# Delete artifact indexes (same as Kibana Dev Console DELETE /name) for local testing.
#
# Usage:
#   export ELASTICSEARCH_URL="http://localhost:9200"
#   ./scripts/delete_artifact_indices.sh
#
# Optional extra curl flags (auth, insecure TLS, etc.):
#   export CURL_OPTS='-u elastic:changeme'
#   export CURL_OPTS='-k -u elastic:changeme'

set -euo pipefail

ES_URL="${ELASTICSEARCH_URL:-http://localhost:9200}"

INDICES=(
  mft
  defender
  powershell
  shellbags
  useraccesslogging
  registry
  evtx
  prefetch
  usnjrnl
)

for name in "${INDICES[@]}"; do
  echo "DELETE ${ES_URL}/${name}"
  # shellcheck disable=SC2086
  curl -sS -X DELETE ${CURL_OPTS:-} "${ES_URL}/${name}"
  echo
done

echo "Done."
