#!/usr/bin/env bash
# Prove the Celery memory worker container starts and attaches to the memory queue (#517).
# Writes an integration log (sample URL + SHA-256 from the public manifest).

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
MANIFEST="${ROOT}/docs/memory/samples/manifest.json"
PLATFORM="${1:-linux/amd64}"
IMAGE="${2:-fe-memory-worker:spike}"
LOG_PATH="${3:-${ROOT}/memory-worker-integration.log}"

read_manifest() {
  python3 - "$MANIFEST" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
sample = data["samples"][0]
print(sample["url"])
print(sample["sha256_raw"])
print(sample["id"])
PY
}

SAMPLE_URL="$(read_manifest | sed -n '1p')"
SAMPLE_SHA256="$(read_manifest | sed -n '2p')"
SAMPLE_ID="$(read_manifest | sed -n '3p')"

{
  echo "=== Memory worker integration (#517) ==="
  echo "timestamp_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "platform: ${PLATFORM}"
  echo "image: ${IMAGE}"
  echo "public_sample_id: ${SAMPLE_ID}"
  echo "public_sample_url: ${SAMPLE_URL}"
  echo "public_sample_sha256_raw: ${SAMPLE_SHA256}"
  echo ""
} | tee "${LOG_PATH}"

NET="fe-mem-worker-net"
docker network inspect "${NET}" >/dev/null 2>&1 || docker network create "${NET}"
docker rm -f fe-mem-redis fe-mem-worker >/dev/null 2>&1 || true

docker run -d --name fe-mem-redis --network "${NET}" redis:7-alpine

set +e
docker run -d --name fe-mem-worker --network "${NET}" --platform "${PLATFORM}" \
  -e SKIP_DB_MIGRATE=1 \
  -e DJANGO_USE_SQLITE_TESTS=1 \
  -e CELERY_BROKER_URL=redis://fe-mem-redis:6379/0 \
  -e REDIS_HOST=fe-mem-redis \
  -e MEMPROCFS_HOME=/opt/memprocfs \
  -e MEMORY_SCRATCH_ROOT=/var/fe-memory-scratch \
  "${IMAGE}" \
  celery -A file_processor worker -Q memory --concurrency=1 --loglevel=info
RUN_RC=$?
set -e
if [[ "${RUN_RC}" -ne 0 ]]; then
  echo "error: failed to start memory worker container" | tee -a "${LOG_PATH}"
  docker logs fe-mem-redis 2>&1 | tail -20 | tee -a "${LOG_PATH}" || true
  exit "${RUN_RC}"
fi

ready=0
for _ in $(seq 1 45); do
  if docker logs fe-mem-worker 2>&1 | grep -qiE 'celery@[^ ]+ ready'; then
    ready=1
    break
  fi
  sleep 2
done

{
  echo ""
  echo "=== worker logs (tail) ==="
  docker logs fe-mem-worker 2>&1 | tail -80
} | tee -a "${LOG_PATH}"

docker rm -f fe-mem-worker fe-mem-redis >/dev/null 2>&1 || true

if [[ "${ready}" -ne 1 ]]; then
  echo "error: Celery worker did not report ready within timeout" | tee -a "${LOG_PATH}"
  exit 1
fi

echo "ok: memory Celery worker started (memory queue)" | tee -a "${LOG_PATH}"
