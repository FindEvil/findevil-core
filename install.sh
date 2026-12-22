#!/bin/sh
# Find Evil Core — one-command self-hosted install (release images + docker-compose.core.yml).
#
#   curl -fsSL https://raw.githubusercontent.com/FindEvil/findevil-core/main/install.sh | sh
#
# Optional: FINDEVIL_DIR, FINDEVIL_VERSION, FINDEVIL_RAW_BASE_URL

set -eu

RAW_BASE="${FINDEVIL_RAW_BASE_URL:-https://raw.githubusercontent.com/FindEvil/findevil-core/main}"
COMPOSE_FILE_NAME="docker-compose.core.yml"
MIN_RAM_BYTES=17179869184
MAP_COUNT_MIN=262144
APP_URL="http://127.0.0.1/"

die() {
  printf '%s\n' "$1" >&2
  exit 1
}

require_docker() {
  if ! command -v docker >/dev/null 2>&1; then
    die "Docker is not installed. Install Docker Desktop or Docker Engine, then run this installer again. https://docs.docker.com/get-docker/"
  fi
  if ! docker info >/dev/null 2>&1; then
    die "Docker is installed but not running. Start the Docker daemon, then run this installer again."
  fi
  if ! docker compose version >/dev/null 2>&1; then
    die "Docker Compose v2 is not available. Install a current Docker release with the Compose plugin, then run this installer again."
  fi
}

require_curl() {
  if ! command -v curl >/dev/null 2>&1; then
    die "curl is required to download ${COMPOSE_FILE_NAME}. Install curl, then run this installer again."
  fi
}

ram_bytes() {
  if [ "$(uname -s 2>/dev/null || true)" = "Darwin" ]; then
    sysctl -n hw.memsize 2>/dev/null || printf '0'
    return 0
  fi
  if [ -r /proc/meminfo ]; then
    awk '/^MemTotal:/ {print $2 * 1024; found=1} END {if (!found) print 0}' /proc/meminfo
    return 0
  fi
  printf '0'
}

warn_ram() {
  bytes="$(ram_bytes)"
  bytes=$(printf '%s' "$bytes" | tr -d '[:space:]')
  if [ -z "$bytes" ] || [ "$bytes" = "0" ]; then
    return 0
  fi
  if [ "$bytes" -lt "$MIN_RAM_BYTES" ]; then
    printf 'Warning: this host has under 16 GB of memory. Find Evil Core recommends 16 GB RAM; Elasticsearch may be slow or fail to start.\n' >&2
  fi
}

warn_map_count() {
  if [ "$(uname -s 2>/dev/null || true)" != "Linux" ]; then
    return 0
  fi
  if [ ! -r /proc/sys/vm/max_map_count ]; then
    printf 'Warning: could not read vm.max_map_count. If Elasticsearch fails to start, run: sudo sysctl -w vm.max_map_count=%s\n' "$MAP_COUNT_MIN" >&2
    return 0
  fi
  count=$(tr -d '[:space:]' </proc/sys/vm/max_map_count)
  case $count in
    '' | *[!0-9]*) return 0 ;;
  esac
  if [ "$count" -lt "$MAP_COUNT_MIN" ]; then
    printf 'Warning: vm.max_map_count is %s (Elasticsearch typically needs at least %s). Run: sudo sysctl -w vm.max_map_count=%s\n' "$count" "$MAP_COUNT_MIN" "$MAP_COUNT_MIN" >&2
  fi
}

resolve_install_dir() {
  if [ -n "${FINDEVIL_DIR:-}" ]; then
    INSTALL_DIR=$FINDEVIL_DIR
  elif [ -f "./${COMPOSE_FILE_NAME}" ]; then
    INSTALL_DIR=.
  else
    INSTALL_DIR="./findevil-core"
  fi
}

fetch_if_missing() {
  name="$1"
  if [ -f "$INSTALL_DIR/$name" ]; then
    return 0
  fi
  mkdir -p "$INSTALL_DIR"
  curl -fsSL "${RAW_BASE}/${name}" -o "$INSTALL_DIR/$name"
}

random_hex() {
  nbytes=$1
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$nbytes"
    return 0
  fi
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import secrets,sys; print(secrets.token_hex(int(sys.argv[1])))' "$nbytes"
    return 0
  fi
  if [ -r /dev/urandom ]; then
    # Half as many bytes as hex chars.
    dd if=/dev/urandom bs=1 count="$nbytes" 2>/dev/null | od -An -tx1 | tr -d ' \n'
    return 0
  fi
  die "Need openssl, python3, or /dev/urandom to generate secrets."
}

random_fernet_key() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import base64,os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())'
    return 0
  fi
  die "Need python3 to generate INTEGRATION_CREDENTIALS_KEY (valid Fernet key)."
}

resolve_version() {
  if [ -n "${FINDEVIL_VERSION:-}" ]; then
    printf '%s' "$FINDEVIL_VERSION"
    return 0
  fi
  if [ -f "$INSTALL_DIR/VERSION" ]; then
    ver=$(tr -d '[:space:]' <"$INSTALL_DIR/VERSION")
    case $ver in
      v*) printf '%s' "$ver" ;;
      *) printf 'v%s' "$ver" ;;
    esac
    return 0
  fi
  printf 'v0.1.0'
}

write_env() {
  if [ -f "$INSTALL_DIR/.env" ]; then
    return 0
  fi
  pg_pass=$(random_hex 24)
  django_secret=$(random_hex 48)
  integ_key=$(random_fernet_key)
  version=$(resolve_version)
  umask 077
  cat >"$INSTALL_DIR/.env" <<EOF
# Created by install.sh — do not commit.
FINDEVIL_VERSION=${version}
POSTGRES_DB=findevil
POSTGRES_USER=findevil
POSTGRES_PASSWORD=${pg_pass}
DJANGO_SECRET_KEY=${django_secret}
INTEGRATION_CREDENTIALS_KEY=${integ_key}
EOF
  chmod 600 "$INSTALL_DIR/.env"
}

compose() {
  docker compose -f "$INSTALL_DIR/$COMPOSE_FILE_NAME" --env-file "$INSTALL_DIR/.env" "$@"
}

main() {
  require_curl
  require_docker
  resolve_install_dir
  mkdir -p "$INSTALL_DIR"
  INSTALL_DIR=$(cd "$INSTALL_DIR" && pwd)
  warn_ram
  warn_map_count
  fetch_if_missing "$COMPOSE_FILE_NAME"
  fetch_if_missing "VERSION"
  write_env
  if [ -n "${FINDEVIL_VERSION:-}" ]; then
    export FINDEVIL_VERSION
  fi
  printf 'Installing Find Evil Core (%s) into %s\n' "$(resolve_version)" "$INSTALL_DIR"
  compose pull
  compose up -d
  cat <<EOF

Find Evil Core is starting.

  Web UI:  ${APP_URL}
  Data:    ${INSTALL_DIR}
  Secrets: ${INSTALL_DIR}/.env (chmod 600; back up before upgrades)

View logs:
  docker compose -f ${INSTALL_DIR}/${COMPOSE_FILE_NAME} --env-file ${INSTALL_DIR}/.env logs -f

Stop the stack:
  docker compose -f ${INSTALL_DIR}/${COMPOSE_FILE_NAME} --env-file ${INSTALL_DIR}/.env down
EOF
}

main "$@"