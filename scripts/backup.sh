#!/usr/bin/env bash
# Back up all persistent state of Pyxida.
#
#   ./scripts/backup.sh            # cold backup: stops the stack briefly, archives every volume, restarts it
#   ./scripts/backup.sh --hot      # hot backup: PostgreSQL logical dump only (pg_dump), no downtime
#
# Output: backups/<UTC timestamp>/ containing
#   env.backup                          copy of .env (ENCRYPTION_KEYS + AUDIT_HMAC_KEY are REQUIRED to read the data)
#   <volume>.tar.gz                     one archive per named volume (cold mode)
#   postgres.dump                       pg_dump custom-format archive (both modes)
#   SHA256SUMS                          checksums of everything above
#
# The backup folder holds secrets and personal data: it is created with mode 700 and is git-ignored.
set -euo pipefail

cd "$(dirname "$0")/.."
# Compose project name (volumes are named <project>_<volume>); honours COMPOSE_PROJECT_NAME / the compose file's name:
PROJECT="$(docker compose config 2>/dev/null | sed -n 's/^name: *//p' | head -n1)"
PROJECT="${PROJECT:-pyxida}"
VOLUMES=(pgdata redisdata qdrantdata qdrantsnap)
HELPER_IMAGE="${HELPER_IMAGE:-alpine:latest}"
MODE="cold"
[[ "${1:-}" == "--hot" ]] && MODE="hot"

[[ -f .env ]] || { echo "error: .env not found (run from the repository root)" >&2; exit 1; }
# shellcheck disable=SC1091
set -a; source .env; set +a

TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="backups/${TS}"
umask 077
mkdir -p "$OUT"
chmod 700 backups "$OUT"

echo "==> Backup ($MODE) into $OUT"
cp .env "$OUT/env.backup"

echo "==> PostgreSQL logical dump"
docker compose exec -T postgres pg_dump -U "${POSTGRES_USER:-secretariat}" -d "${POSTGRES_DB:-secretariat}" -Fc > "$OUT/postgres.dump"

if [[ "$MODE" == "cold" ]]; then
  echo "==> Stopping the stack (containers are kept, volumes untouched)"
  docker compose stop
  trap 'echo "==> Restarting the stack"; docker compose start >/dev/null' EXIT
  for v in "${VOLUMES[@]}"; do
    full="${PROJECT}_${v}"
    if docker volume inspect "$full" >/dev/null 2>&1; then
      echo "    archiving $full"
      docker run --rm -v "${full}:/volume:ro" -v "$PWD/$OUT:/backup" "$HELPER_IMAGE" \
        sh -c "tar -czf /backup/${v}.tar.gz -C /volume . && chown $(id -u):$(id -g) /backup/${v}.tar.gz && chmod 600 /backup/${v}.tar.gz"
    else
      echo "    (skipping $full: not found)"
    fi
  done
fi

( cd "$OUT" && sha256sum ./* > SHA256SUMS )
echo "==> Done: $OUT"
ls -lh "$OUT"
