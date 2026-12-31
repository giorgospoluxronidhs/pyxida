#!/usr/bin/env bash
# Restore a cold backup made by scripts/backup.sh (replaces ALL current data).
#
#   ./scripts/restore.sh backups/20261211T120000Z            # asks for confirmation
#   ./scripts/restore.sh backups/20261211T120000Z --yes      # no prompt
#
# Steps: verify checksums -> docker compose down (volumes kept) -> replace each volume's contents
# from <volume>.tar.gz -> restore .env from env.backup if the keys differ -> docker compose up -d.
# Without the matching .env (ENCRYPTION_KEYS, AUDIT_HMAC_KEY) restored messages cannot be decrypted
# and the audit chain will not verify, so the script always restores env.backup alongside the volumes.
set -euo pipefail

cd "$(dirname "$0")/.."
# Compose project name (volumes are named <project>_<volume>); honours COMPOSE_PROJECT_NAME / the compose file's name:
PROJECT="$(docker compose config 2>/dev/null | sed -n 's/^name: *//p' | head -n1)"
PROJECT="${PROJECT:-pyxida}"
VOLUMES=(pgdata redisdata qdrantdata qdrantsnap)
HELPER_IMAGE="${HELPER_IMAGE:-alpine:latest}"
SRC="${1:-}"
[[ -n "$SRC" && -d "$SRC" ]] || { echo "usage: $0 backups/<timestamp> [--yes]" >&2; exit 1; }
SRC="$(cd "$SRC" && pwd)"

for v in "${VOLUMES[@]}"; do
  [[ -f "$SRC/${v}.tar.gz" ]] || { echo "error: $SRC/${v}.tar.gz missing (restore needs a cold backup)" >&2; exit 1; }
done
[[ -f "$SRC/env.backup" ]] || { echo "error: $SRC/env.backup missing" >&2; exit 1; }

echo "==> Verifying checksums"
( cd "$SRC" && sha256sum -c --quiet SHA256SUMS )

if [[ "${2:-}" != "--yes" ]]; then
  read -r -p "This REPLACES all current data with the backup in $SRC. Type 'restore' to continue: " ans
  [[ "$ans" == "restore" ]] || { echo "aborted"; exit 1; }
fi

echo "==> Stopping and removing containers (named volumes are kept)"
docker compose down

for v in "${VOLUMES[@]}"; do
  full="${PROJECT}_${v}"
  echo "    restoring $full"
  docker volume create --label com.docker.compose.project="$PROJECT" --label com.docker.compose.volume="$v" "$full" >/dev/null
  docker run --rm -v "${full}:/volume" -v "$SRC:/backup:ro" "$HELPER_IMAGE" \
    sh -c 'find /volume -mindepth 1 -delete && tar -xzf "/backup/'"${v}"'.tar.gz" -C /volume'
done

if ! cmp -s "$SRC/env.backup" .env 2>/dev/null; then
  if [[ -f .env ]]; then
    cp .env ".env.before-restore.$(date -u +%Y%m%dT%H%M%SZ)"
    echo "    current .env saved as .env.before-restore.*"
  fi
  install -m 600 "$SRC/env.backup" .env
  echo "    .env restored from the backup"
fi

echo "==> Starting the stack"
docker compose up -d
echo "==> Done. Check: docker compose ps   and   docker compose exec backend python -m app.cli.manage verify-audit"
