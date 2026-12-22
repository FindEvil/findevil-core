#!/bin/sh
set -e
cd /app
if [ "${SKIP_DB_MIGRATE:-}" != "1" ]; then
  python manage.py migrate --noinput
fi
exec "$@"
