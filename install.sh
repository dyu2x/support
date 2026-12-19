#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v openssl >/dev/null 2>&1; then
  echo "ERROR: openssl is required. Install it, then run this script again." >&2
  exit 1
fi
if [[ -e .env ]]; then
  echo "ERROR: .env already exists. Refusing to overwrite existing configuration." >&2
  echo "If this is a genuinely new install, back up and rename .env first." >&2
  exit 1
fi

SESSION_SECRET="$(openssl rand -hex 48)"
ENCRYPTION_KEY="$(openssl rand -base64 32 | tr -d '\n')"
POSTGRES_PASSWORD="$(openssl rand -hex 32)"

cat > .env <<EOF
NODE_ENV=production
APP_PORT=3000
APP_BASE_URL=https://support.mesina.farm
SESSION_SECRET=${SESSION_SECRET}
ENCRYPTION_KEY=${ENCRYPTION_KEY}

POSTGRES_DB=mesina_support
POSTGRES_USER=mesina_support
POSTGRES_PASSWORD=${POSTGRES_PASSWORD}
DATABASE_URL=postgres://mesina_support:${POSTGRES_PASSWORD}@postgres:5432/mesina_support
REDIS_URL=redis://redis:6379

ZITADEL_ISSUER=https://verified.mesinafarms.com
ZITADEL_CLIENT_ID=REPLACE_WITH_ZITADEL_WEB_CLIENT_ID
ZITADEL_CLIENT_SECRET=REPLACE_WITH_ZITADEL_CLIENT_SECRET
ZITADEL_CALLBACK_URL=https://support.mesina.farm/callback
ZITADEL_LOGOUT_URL=https://support.mesina.farm/
BOOTSTRAP_ADMIN_EMAIL=
EOF
chmod 600 .env

cat <<'EOF'

Configuration file created: .env
Unique SESSION_SECRET, ENCRYPTION_KEY and POSTGRES_PASSWORD values were generated.

NEXT STEPS
1. Edit .env and set ZITADEL_CLIENT_ID and ZITADEL_CLIENT_SECRET.
2. Confirm APP_BASE_URL, ZITADEL_ISSUER and ZITADEL_CALLBACK_URL.
3. Set BOOTSTRAP_ADMIN_EMAIL to the exact email claim for your initial Super Admin.
4. Start the application:

   docker compose up -d --build

5. Check status and health:

   docker compose ps
   curl -fsS http://127.0.0.1:3000/health

IMPORTANT: Back up .env securely. Never change ENCRYPTION_KEY after saving mailbox
or WhatsApp credentials. This installer does not delete or modify Docker volumes.
EOF
