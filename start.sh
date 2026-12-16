#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if [[ ! -f .env ]]; then
  echo "Missing .env. Run ./install.sh first, then configure ZITADEL credentials." >&2
  exit 1
fi
if grep -q 'REPLACE_WITH_ZITADEL' .env; then
  echo "Set ZITADEL_CLIENT_ID and ZITADEL_CLIENT_SECRET in .env before starting." >&2
  exit 1
fi
docker compose up -d --build
docker compose ps
