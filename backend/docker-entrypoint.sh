#!/bin/sh
# wait-deps → alembic upgrade head → manage bootstrap → exec CMD (uvicorn)
set -eu

cd /app

echo '{"msg":"waiting for dependencies"}'
python -m app.cli.manage wait-deps --timeout "${WAIT_DEPS_TIMEOUT_S:-180}"

echo '{"msg":"running database migrations"}'
alembic -c /app/alembic.ini upgrade head

echo '{"msg":"bootstrapping (demo users, knowledge base)"}'
python -m app.cli.manage bootstrap

exec "$@"
