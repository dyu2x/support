#!/bin/sh
set -eu
mkdir -p /app/uploads
chown -R node:node /app/uploads
chmod 755 /app/uploads
exec su-exec node "$@"
