# Use a lightweight Python base image
FROM python:3.15-alpine

# Set environment variables to prevent python from writing pyc files
# and to flush stdout/stderr immediately
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# Set the working directory inside the container
WORKDIR /app

# Build arguments for user and group IDs (default to 1000)
ARG PUID=1000
ARG PGID=1000

# Create a non-root group and user with specific IDs
RUN apk add --no-cache su-exec shadow tzdata wireguard-tools openresolv iproute2 && \
    addgroup -g ${PGID} appgroup && \
    adduser -D -u ${PUID} -G appgroup appuser && \
    mkdir -p /app/data && \
    chown -R appuser:appgroup /app/data

# Copy requirements and install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application files owned by root:root (read-only for appuser)
COPY main.py database.py crypto_utils.py redirects.py routing.py mqtt_handler.py logging_config.py gunicorn.conf.py VERSION.txt ./
COPY templates templates/
COPY static static/

# Install root-owned entrypoint outside /app so appuser cannot modify it
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh

# Create volume mount point for persistent database
VOLUME /app/data

EXPOSE 5001

# Use entrypoint script to fix data permissions and drop privileges
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD wget -T 4 -qO- http://127.0.0.1:5001/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
