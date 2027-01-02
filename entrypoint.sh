#!/bin/sh
set -eu

# Get IDs from environment or use defaults
USER_ID="${PUID:-1000}"
GROUP_ID="${PGID:-1000}"

# Validate PUID and PGID are positive integers (>= 1, disallow root UID 0)
case "$USER_ID" in
    ''|*[!0-9]*)
        echo "ERROR: PUID must be a positive integer (got '$USER_ID')" >&2
        exit 1
        ;;
esac
case "$GROUP_ID" in
    ''|*[!0-9]*)
        echo "ERROR: PGID must be a positive integer (got '$GROUP_ID')" >&2
        exit 1
        ;;
esac
if [ "$USER_ID" -lt 1 ] || [ "$GROUP_ID" -lt 1 ]; then
    echo "ERROR: PUID and PGID must be >= 1 (refusing to run as root)" >&2
    exit 1
fi

# Set timezone if TZ is set
if [ -n "${TZ:-}" ] && [ -f "/usr/share/zoneinfo/$TZ" ]; then
    ln -snf "/usr/share/zoneinfo/$TZ" /etc/localtime
    echo "$TZ" > /etc/timezone
fi

# Safely update the group ID if it doesn't match
if [ "$(getent group appgroup | cut -d: -f3)" != "$GROUP_ID" ]; then
    groupmod -o -g "$GROUP_ID" appgroup
fi

# Safely update the user ID if it doesn't match
if [ "$(id -u appuser)" != "$USER_ID" ]; then
    usermod -o -u "$USER_ID" appuser
fi

# Ensure data directory exists and is owned ONLY by appuser (keep /app root-owned & read-only)
mkdir -p /app/data
chown -R appuser:appgroup /app/data

# Lock down data directory and sensitive files
chmod 700 /app/data
for f in /app/data/.secret_key /app/data/config.db /app/data/config.db-wal /app/data/config.db-shm /app/data/config.db.bak; do
    if [ -f "$f" ]; then
        chmod 600 "$f"
    fi
done

# Ensure newly created files in /app/data are owner-only by default
umask 077

# Run the application as non-root appuser
echo "[$(date '+%Y-%m-%d %H:%M:%S %z')] 👻 RouteGhost: Starting application..."
exec su-exec appuser:appgroup gunicorn \
  --config /app/gunicorn.conf.py \
  main:app
