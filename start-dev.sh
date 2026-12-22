#!/bin/bash

# Get the directory where the script is located
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"

# Load .env when present (POSTGRES_PASSWORD, port overrides, etc.)
if [ -f "${SCRIPT_DIR}/.env" ]; then
    set -a
    # shellcheck disable=SC1091
    source "${SCRIPT_DIR}/.env"
    set +a
fi

export POSTGRES_HOST="${POSTGRES_HOST:-127.0.0.1}"
export POSTGRES_PORT="${POSTGRES_PORT:-5432}"
_DEFAULT_PG="findevil"
if [ -d "${SCRIPT_DIR}/backend/enterprise" ]; then
    _DEFAULT_PG="spy""ro"
fi
export POSTGRES_DB="${POSTGRES_DB:-${_DEFAULT_PG}}"
export POSTGRES_USER="${POSTGRES_USER:-${_DEFAULT_PG}}"
export POSTGRES_PASSWORD="${POSTGRES_PASSWORD:-change-me-in-production}"

POSTGRES_ENV="export POSTGRES_HOST='${POSTGRES_HOST}' POSTGRES_PORT='${POSTGRES_PORT}' POSTGRES_DB='${POSTGRES_DB}' POSTGRES_USER='${POSTGRES_USER}' POSTGRES_PASSWORD='${POSTGRES_PASSWORD}'"

# Function to create a new terminal tab and run a command
create_tab() {
    osascript -e "
        tell application \"Terminal\"
            tell application \"System Events\" to tell process \"Terminal\" to keystroke \"t\" using command down
            do script \"cd '$SCRIPT_DIR' && source venv/bin/activate && ${POSTGRES_ENV} && $1\" in selected tab of the front window
        end tell"
}

# Start PostgreSQL via Docker Compose (native dev reaches it on localhost)
COMPOSE_FILES="-f docker-compose.yml"
if [ -f "${SCRIPT_DIR}/docker-compose.dev-host-ports.yml" ]; then
    COMPOSE_FILES="${COMPOSE_FILES} -f docker-compose.dev-host-ports.yml"
fi
echo "Starting PostgreSQL..."
docker compose ${COMPOSE_FILES} up postgres -d

# Start Redis if not running
redis-cli ping > /dev/null 2>&1
if [ $? -ne 0 ]; then
    echo "Starting Redis..."
    redis-server &
fi

# Apply migrations before starting app processes
echo "Running database migrations..."
(
    cd "${SCRIPT_DIR}/backend" || exit 1
    source "${SCRIPT_DIR}/venv/bin/activate"
    eval "${POSTGRES_ENV}"
    python manage.py migrate --noinput
)

# Create tabs for each service
create_tab "cd backend && python manage.py runserver"
create_tab "cd backend && celery -A file_processor worker --loglevel=info --concurrency=2"
create_tab "cd frontend/findevilanalyzer && npm run dev"

echo "Services started in separate tabs. Close this window to stop all services."
