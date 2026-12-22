#!/usr/bin/env bash
# Start FindEvil on this computer.
# Hides Compose files, profiles, and secret generation.
#
#   ./scripts/install.sh
# Opens http://127.0.0.1/setup until the first account exists.
#
# The private pilot deploy does not use this script. It still runs
# `docker compose --env-file .env --profile prod up --build -d`.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
_LEGACY_CODENAME="spy""ro"
_LEGACY_ENV_PREFIX="SPY""RO_"

fe_env_default() {
  local fe_key="$1"
  local default_val="${2:-}"
  local suffix="${fe_key#FE_}"
  local legacy_key="${_LEGACY_ENV_PREFIX}${suffix}"
  if [[ -n "${!fe_key:-}" ]]; then
    printf '%s' "${!fe_key}"
  elif [[ -n "${!legacy_key:-}" ]]; then
    printf '%s' "${!legacy_key}"
  else
    printf '%s' "$default_val"
  fi
}

ENV_FILE="$(fe_env_default FE_ENV_FILE "${ROOT}/.env")"
HEALTH_URL="$(fe_env_default FE_HEALTH_URL "http://127.0.0.1/api/health")"
APP_URL="$(fe_env_default FE_APP_URL "http://127.0.0.1/setup")"
MAP_COUNT_FILE="$(fe_env_default FE_MAP_COUNT_FILE "/proc/sys/vm/max_map_count")"
MEMINFO_FILE="$(fe_env_default FE_MEMINFO_FILE "/proc/meminfo")"
MIN_MAP_COUNT=262144
MIN_RAM_BYTES=$((16 * 1024 * 1024 * 1024))
HEALTH_ATTEMPTS="$(fe_env_default FE_HEALTH_ATTEMPTS "100")"
HEALTH_SLEEP_SECONDS="$(fe_env_default FE_HEALTH_SLEEP_SECONDS "3")"

PLACEHOLDER_PASSWORDS=(
  ""
  "change-me-in-production"
  "change-me-to-a-long-random-string"
  "django-insecure-dev-only"
)
PLACEHOLDER_HOSTS=(
  ""
  "demo.example.com"
)
PLACEHOLDER_ORIGINS=(
  ""
  "https://demo.example.com"
)

usage() {
  cat <<'EOF'
Usage: ./scripts/install.sh [--demo | --no-demo] [--small]

Checks Docker, writes .env with new secrets, and starts FindEvil at http://127.0.0.1/setup

--demo      Also load a fake Contoso case (host WS-01, users alice and bob).
--no-demo   Do not ask, and do not load the fake case.
--small     Demo only: Elasticsearch uses about 1 GB of heap and a 2 GB cap.
            Do not use this for a real investigation.
EOF
}

die() {
  printf '%s\n' "$1" >&2
  exit 1
}

is_listed() {
  local needle="$1"
  shift
  local item
  for item in "$@"; do
    if [[ "$needle" == "$item" ]]; then
      return 0
    fi
  done
  return 1
}

random_hex() {
  local nbytes="$1"
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$nbytes"
    return
  fi
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import secrets,sys; print(secrets.token_hex(int(sys.argv[1])))' "$nbytes"
    return
  fi
  die "Need openssl or python3 to create a password."
}

# Url-safe base64 Fernet key (32 raw bytes). Does not require cryptography.
random_fernet_key() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import base64,os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())'
    return
  fi
  die "Need python3 to create INTEGRATION_CREDENTIALS_KEY."
}

env_value() {
  local key="$1"
  local file="$2"
  local line
  [[ -f "$file" ]] || return 1
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ "$line" =~ ^[[:space:]]*# ]] && continue
    if [[ "$line" =~ ^[[:space:]]*${key}=(.*)$ ]]; then
      printf '%s' "${BASH_REMATCH[1]}"
      return 0
    fi
  done <"$file"
  return 1
}

remove_env_key() {
  local file="$1"
  local key="$2"
  local tmp line
  [[ -f "$file" ]] || return 0
  tmp="$(mktemp)"
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ "$line" =~ ^[[:space:]]*${key}= ]]; then
      continue
    fi
    printf '%s\n' "$line" >>"$tmp"
  done <"$file"
  mv "$tmp" "$file"
}

upsert_env() {
  local file="$1"
  local key="$2"
  local value="$3"
  local tmp found=0 line
  tmp="$(mktemp)"
  if [[ -f "$file" ]]; then
    while IFS= read -r line || [[ -n "$line" ]]; do
      if [[ "$line" =~ ^[[:space:]]*${key}= ]]; then
        printf '%s=%s\n' "$key" "$value" >>"$tmp"
        found=1
      else
        printf '%s\n' "$line" >>"$tmp"
      fi
    done <"$file"
  fi
  if [[ "$found" -eq 0 ]]; then
    printf '%s=%s\n' "$key" "$value" >>"$tmp"
  fi
  mv "$tmp" "$file"
}

require_docker() {
  if ! command -v docker >/dev/null 2>&1; then
    die "Docker is not installed. Install Docker Desktop, then run this script again. https://docs.docker.com/get-docker/"
  fi
  if ! docker info >/dev/null 2>&1; then
    die "Docker is installed but not running. Start Docker Desktop, then run this script again."
  fi
  if ! docker compose version >/dev/null 2>&1; then
    die "Docker Compose is not available. Install a current Docker Desktop (Compose v2), then run this script again."
  fi
}

detect_arch() {
  local machine
  machine="$(uname -m)"
  case "$machine" in
    arm64 | aarch64)
      TARGETARCH=arm64
      ;;
    x86_64 | amd64)
      TARGETARCH=amd64
      ;;
    *)
      die "This computer's processor (${machine}) is not supported. FindEvil images are built for Intel/AMD (amd64) and Apple Silicon (arm64)."
      ;;
  esac
  export TARGETARCH
  printf 'Processor: %s (TARGETARCH=%s)\n' "$machine" "$TARGETARCH"
}

ram_bytes() {
  local os
  os="$(uname -s)"
  if [[ "$os" == "Linux" ]]; then
    [[ -r "$MEMINFO_FILE" ]] || return 0
    awk '/^MemTotal:/ {print $2 * 1024; found=1} END {if (!found) exit 1}' "$MEMINFO_FILE" || true
    return 0
  fi
  if [[ "$os" == "Darwin" ]]; then
    sysctl -n hw.memsize 2>/dev/null || true
    return 0
  fi
  printf '0'
}

warn_ram() {
  local bytes
  bytes="$(ram_bytes)"
  bytes="${bytes//$'\n'/}"
  if [[ -z "$bytes" || "$bytes" == "0" ]]; then
    return 0
  fi
  if (( bytes < MIN_RAM_BYTES )); then
    printf 'Warning: this computer has under 16 GB of memory. Elasticsearch normally uses about 6 GB. FindEvil may be slow or fail to start.\n' >&2
    printf 'For a demo only, run: ./scripts/install.sh --small\n' >&2
    printf 'That mode uses about 1 GB of heap and a 2 GB cap. Do not use it for a real investigation.\n' >&2
  fi
}

check_map_count() {
  local os count
  os="$(uname -s)"
  if [[ "$os" != "Linux" ]]; then
    return 0
  fi
  if [[ ! -r "$MAP_COUNT_FILE" ]]; then
    printf 'Warning: could not read vm.max_map_count. If Elasticsearch fails, run: sudo sysctl -w vm.max_map_count=%s\n' "$MIN_MAP_COUNT" >&2
    return 0
  fi
  count="$(tr -d '[:space:]' <"$MAP_COUNT_FILE")"
  if [[ ! "$count" =~ ^[0-9]+$ ]]; then
    die "Could not read a number from ${MAP_COUNT_FILE}."
  fi
  if (( count < MIN_MAP_COUNT )); then
    cat >&2 <<EOF
Elasticsearch cannot start until Linux allows enough virtual memory maps.
vm.max_map_count is ${count}. It needs to be at least ${MIN_MAP_COUNT}.

Run:
  sudo sysctl -w vm.max_map_count=${MIN_MAP_COUNT}

To keep that after a reboot:
  echo "vm.max_map_count=${MIN_MAP_COUNT}" | sudo tee /etc/sysctl.d/99-findevil-elasticsearch.conf
  sudo sysctl --system

Then run ./scripts/install.sh again.
EOF
    exit 1
  fi
}

write_env() {
  local fresh=0 password secret hosts
  if [[ ! -f "$ENV_FILE" ]]; then
    fresh=1
    mkdir -p "$(dirname "$ENV_FILE")"
    printf '%s\n' "# Created by scripts/install.sh. Do not commit this file." >"$ENV_FILE"
  fi

  password="$(env_value POSTGRES_PASSWORD "$ENV_FILE" || true)"
  if is_listed "$password" "${PLACEHOLDER_PASSWORDS[@]}"; then
    upsert_env "$ENV_FILE" POSTGRES_PASSWORD "$(random_hex 24)"
  fi

  secret="$(env_value DJANGO_SECRET_KEY "$ENV_FILE" || true)"
  if is_listed "$secret" "${PLACEHOLDER_PASSWORDS[@]}"; then
    upsert_env "$ENV_FILE" DJANGO_SECRET_KEY "$(random_hex 48)"
  fi

  # Dedicated Fernet key for org integration secrets (Falcon, VirusTotal, BYOB, EDR).
  # Prefer INTEGRATION_CREDENTIALS_KEY; accept legacy FALCON_CREDENTIALS_KEY as already set.
  integ_key="$(env_value INTEGRATION_CREDENTIALS_KEY "$ENV_FILE" || true)"
  legacy_falcon_key="$(env_value FALCON_CREDENTIALS_KEY "$ENV_FILE" || true)"
  if [[ -z "$integ_key" && -z "$legacy_falcon_key" ]]; then
    upsert_env "$ENV_FILE" INTEGRATION_CREDENTIALS_KEY "$(random_fernet_key)"
  fi

  hosts="$(env_value PUBLIC_DEMO_HOSTS "$ENV_FILE" || true)"
  if [[ "$fresh" -eq 1 ]] || is_listed "$hosts" "${PLACEHOLDER_HOSTS[@]}"; then
    upsert_env "$ENV_FILE" PUBLIC_DEMO_HOSTS "localhost,127.0.0.1"
    upsert_env "$ENV_FILE" CORS_ALLOWED_ORIGINS "http://127.0.0.1,http://localhost"
    upsert_env "$ENV_FILE" CSRF_TRUSTED_ORIGINS "http://127.0.0.1,http://localhost"
    upsert_env "$ENV_FILE" USE_CLOUDFLARE_PROXY "false"
    upsert_env "$ENV_FILE" SECURE_HSTS_SECONDS "0"
  else
    local origins
    origins="$(env_value CORS_ALLOWED_ORIGINS "$ENV_FILE" || true)"
    if is_listed "$origins" "${PLACEHOLDER_ORIGINS[@]}"; then
      upsert_env "$ENV_FILE" CORS_ALLOWED_ORIGINS "http://127.0.0.1,http://localhost"
    fi
    origins="$(env_value CSRF_TRUSTED_ORIGINS "$ENV_FILE" || true)"
    if is_listed "$origins" "${PLACEHOLDER_ORIGINS[@]}"; then
      upsert_env "$ENV_FILE" CSRF_TRUSTED_ORIGINS "http://127.0.0.1,http://localhost"
    fi
  fi

  local default_pg="findevil"
  if [[ -d "${ROOT}/backend/enterprise" ]]; then
    default_pg="${_LEGACY_CODENAME}"
  fi
  if [[ -z "$(env_value POSTGRES_DB "$ENV_FILE" || true)" ]]; then
    upsert_env "$ENV_FILE" POSTGRES_DB "$default_pg"
  fi
  if [[ -z "$(env_value POSTGRES_USER "$ENV_FILE" || true)" ]]; then
    upsert_env "$ENV_FILE" POSTGRES_USER "$default_pg"
  fi
  if [[ -z "$(env_value TARGETARCH "$ENV_FILE" || true)" ]]; then
    upsert_env "$ENV_FILE" TARGETARCH "$TARGETARCH"
  fi

  chmod 600 "$ENV_FILE"

  # Never leave the documented placeholder secrets on disk.
  if grep -E -q '^(POSTGRES_PASSWORD|DJANGO_SECRET_KEY)=(change-me-in-production|change-me-to-a-long-random-string|django-insecure-dev-only)$' "$ENV_FILE"; then
    die "Refusing to continue: .env still contains a placeholder password or secret."
  fi
}

start_stack() {
  # One Compose command. Prod profile publishes only nginx on 127.0.0.1.
  # Dev bind-mounts and docker-compose.dev-host-ports.yml are not used.
  (
    cd "$ROOT"
    docker compose --env-file "$ENV_FILE" --profile prod up --build -d
  )
}

probe_health() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsS --max-time 3 "$HEALTH_URL" >/dev/null
    return
  fi
  python3 -c 'import sys, urllib.request; urllib.request.urlopen(sys.argv[1], timeout=3).read()' "$HEALTH_URL" >/dev/null
}

wait_for_health() {
  local i
  for ((i = 1; i <= HEALTH_ATTEMPTS; i++)); do
    if probe_health; then
      return 0
    fi
    sleep "$HEALTH_SLEEP_SECONDS"
  done
  cat >&2 <<EOF
FindEvil did not become ready in time.
Look at the log with:
  docker compose --env-file .env --profile prod logs --tail 80
EOF
  return 1
}

maybe_prompt_demo() {
  if [[ -n "${LOAD_DEMO}" ]]; then
    return 0
  fi
  if [[ "$(fe_env_default FE_DEMO "")" == "1" ]]; then
    LOAD_DEMO=1
    return 0
  fi
  LOAD_DEMO=0
  if [[ "$(fe_env_default FE_DEMO_PROMPT "1")" != "1" || ! -t 0 ]]; then
    return 0
  fi
  printf 'Load a fake Contoso demo so search, timeline, and detections are not empty? [y/N] '
  local answer
  read -r answer || true
  if [[ "$answer" == "y" || "$answer" == "Y" ]]; then
    LOAD_DEMO=1
  fi
}

apply_small_mode() {
  if [[ "${SMALL_MODE}" == "1" ]]; then
    upsert_env "$ENV_FILE" ES_JAVA_OPTS "-Xms1g -Xmx1g"
    upsert_env "$ENV_FILE" ELASTICSEARCH_MEM_LIMIT "2g"
    upsert_env "$ENV_FILE" FE_SMALL "1"
    upsert_env "$ENV_FILE" ES_INDEX_BUFFER_SIZE "10%"
    upsert_env "$ENV_FILE" ES_QUERY_CACHE_SIZE "5%"
    upsert_env "$ENV_FILE" ES_FIELDDATA_CACHE_SIZE "5%"
    upsert_env "$ENV_FILE" ES_WRITE_QUEUE_SIZE "200"
    chmod 600 "$ENV_FILE"
    cat >&2 <<'EOF'
DEMO ONLY: Elasticsearch is limited to about 1 GB of heap and 2 GB of memory.
Do not use this for a real investigation.
EOF
    return 0
  fi
  local current legacy_small
  legacy_small="${_LEGACY_ENV_PREFIX}SMALL"
  current="$(env_value FE_SMALL "$ENV_FILE" || true)"
  if [[ -z "$current" ]]; then current="$(env_value "$legacy_small" "$ENV_FILE" || true)"; fi
  if [[ "$current" == "1" ]]; then
    remove_env_key "$ENV_FILE" ES_JAVA_OPTS
    remove_env_key "$ENV_FILE" ELASTICSEARCH_MEM_LIMIT
    remove_env_key "$ENV_FILE" FE_SMALL
    remove_env_key "$ENV_FILE" "$legacy_small"
    remove_env_key "$ENV_FILE" ES_INDEX_BUFFER_SIZE
    remove_env_key "$ENV_FILE" ES_QUERY_CACHE_SIZE
    remove_env_key "$ENV_FILE" ES_FIELDDATA_CACHE_SIZE
    remove_env_key "$ENV_FILE" ES_WRITE_QUEUE_SIZE
    chmod 600 "$ENV_FILE"
    printf 'Small demo mode is off. Elasticsearch uses the normal 2 GB heap and 6 GB cap.\n' >&2
  fi
}

load_demo_case() {
  if [[ "${LOAD_DEMO}" != "1" ]]; then
    return 0
  fi
  printf 'Loading the fake Contoso demo (host WS-01, users alice and bob). This is not real evidence.\n'
  (
    cd "$ROOT"
    docker compose --env-file "$ENV_FILE" --profile prod exec -T backend python manage.py load_demo_case
  )
}

open_browser() {
  local url="$1"
  if [[ "$(fe_env_default FE_OPEN_BROWSER "1")" == "0" ]]; then
    return 0
  fi
  if command -v open >/dev/null 2>&1; then
    open "$url" >/dev/null 2>&1 || true
    return 0
  fi
  if command -v xdg-open >/dev/null 2>&1; then
    xdg-open "$url" >/dev/null 2>&1 || true
  fi
}

main() {
  LOAD_DEMO=""
  SMALL_MODE=0
  if [[ "$(fe_env_default FE_SMALL "")" == "1" ]]; then
    SMALL_MODE=1
  fi
  while [[ $# -gt 0 ]]; do
    case "$1" in
      -h | --help)
        usage
        exit 0
        ;;
      --demo)
        LOAD_DEMO=1
        ;;
      --no-demo)
        LOAD_DEMO=0
        ;;
      --small)
        SMALL_MODE=1
        ;;
      *)
        usage >&2
        die "Unknown argument: $1"
        ;;
    esac
    shift
  done
  if [[ "$(fe_env_default FE_ENVIRONMENT "")" == "pilot" ]]; then
    die "This is the public install script. On Pilot, use scripts/deploy-pilot.sh. No install."
  fi

  require_docker
  detect_arch
  warn_ram
  check_map_count
  write_env
  apply_small_mode
  maybe_prompt_demo
  printf 'Starting FindEvil. The first start compiles the app and can take a long time.\n'
  start_stack
  wait_for_health
  load_demo_case
  printf '\nFindEvil is running.\nCreate the first account in your browser:\n  %s\n' "$APP_URL"
  printf 'That page closes after the account is created and cannot be opened again.\n'
  open_browser "$APP_URL"
}

main "$@"
