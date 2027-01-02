#!/usr/bin/env python3
import redis
import requests
import threading
import signal
import string
import os
import logging
import uuid
import urllib3
from urllib.parse import urlparse
import json
import secrets
import time
from datetime import datetime, timedelta, timezone
import base64
import hashlib
import ipaddress
import socket
import re
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from functools import lru_cache, wraps
from dotenv import load_dotenv
from logging_config import setup_logging, get_logger
from flask import Flask, jsonify, render_template, request, redirect, url_for, flash, session, has_request_context, make_response, g
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import generate_password_hash, check_password_hash
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from flask_wtf.csrf import CSRFProtect
from webauthn import (
    generate_registration_options,
    verify_registration_response,
    generate_authentication_options,
    verify_authentication_response,
    options_to_json,
)
from webauthn.helpers.structs import (
    PublicKeyCredentialDescriptor,
    AuthenticatorSelectionCriteria,
    UserVerificationRequirement,
    AuthenticatorAttachment,
    ResidentKeyRequirement,
)
try:
    import pyotp
    import qrcode
    from io import BytesIO
except ImportError:
    pyotp = None
    qrcode = None
from webauthn.helpers.cose import COSEAlgorithmIdentifier
import database as db
import routing
from mqtt_handler import mqtt_manager
from redirects import register_redirect_routes

# Import DATA_DIR and SENSITIVE_SETTINGS
from database import DATA_DIR
from crypto_utils import SENSITIVE_SETTINGS, get_session_secret_key

LOG_FILE = os.path.join(DATA_DIR, 'app.log')

# Suppress InsecureRequestWarning for UniFi self-signed certs
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ================= CONFIGURATION =================
script_dir = os.path.dirname(os.path.abspath(__file__))

# Initialize database
db.init_db()

# Initialize structured logging (single rotating file handler + stdout)
setup_logging(log_dir=DATA_DIR)

logger = get_logger("routeghost")

@lru_cache(maxsize=1)
def get_version():
    """Read version from VERSION.txt (cached for process lifetime)."""
    try:
        version_file = os.path.join(script_dir, 'VERSION.txt')
        if os.path.exists(version_file):
            with open(version_file, 'r') as f:
                return f.read().strip()
        
        # Try current working directory as fallback
        cwd_file = os.path.join(os.getcwd(), 'VERSION.txt')
        if os.path.exists(cwd_file):
            with open(cwd_file, 'r') as f:
                return f.read().strip()
    except Exception as e:
        logger.warning("%s", f"⚠️ Error reading version: {e}")
        
    return "Unknown"

def migrate_env_to_db():
    """Migrate settings from .env file to database (one-time)."""
    env_keys = [
        "CF_API_TOKEN", "CF_ZONE_ID", "DOMAIN_ROOT", "ORIGIN_RULE_NAME",
        "REDIS_HOST", "REDIS_PORT", "REDIS_PASS",
        "UNIFI_HOST", "UNIFI_USER", "UNIFI_PASS", "UNIFI_RULE_NAME"
    ]
    
    migrated = False
    for key in env_keys:
        value = os.getenv(key)
        if value and not db.get_setting(key):
            db.set_setting(key, value)
            migrated = True
    
    # Migrate single service to database if env vars exist
    router_name = os.getenv("ROUTER_NAME")
    service_name = os.getenv("SERVICE_NAME")
    target_url = os.getenv("TARGET_INT_URL")
    
    if router_name and service_name and target_url:
        services = db.get_all_services()
        if not services:
            # Create default service from env
            db.add_service(
                name="Jellyfin",
                router_name=router_name,
                service_name=service_name,
                target_url=target_url,
                subdomain_prefix="jf"
            )
            migrated = True
    
    # Set defaults for new settings if they don't exist
    if not db.get_setting("FIREWALL_TYPE"):
        # Default to unifi if UNIFI_HOST is set, otherwise none
        if db.get_setting("UNIFI_HOST"):
            db.set_setting("FIREWALL_TYPE", "unifi")
        else:
            db.set_setting("FIREWALL_TYPE", "none")
        migrated = True
    
    if migrated:
        logger.info("%s", "✅ Migrated settings from .env to database")

# Try to load from .env file if exists (for migration)
env_path = os.path.join(script_dir, ".env")
if os.path.exists(env_path):
    load_dotenv(env_path)

def get_setting(key, required=True):
    """Get a setting from database.
    
    Args:
        key: The setting key to retrieve
        required: Documentation hint only (no longer enforced at startup).
                  Validation happens at point of use.
    
    Returns:
        The setting value or None if not found
    """
    value = db.get_setting(key)
    # Settings are now optional at startup and configured via web UI
    # No longer print errors for missing settings during startup
    return value

# API Settings
API_HOST = os.getenv("API_HOST", "0.0.0.0")  # nosec B104
API_PORT = int(os.getenv("API_PORT", "5001"))

# ================= INPUT VALIDATION FUNCTIONS =================

def validate_subdomain_prefix(prefix):
    """Validate subdomain prefix for DNS safety.
    
    DNS label rules: alphanumeric and hyphens only, no leading/trailing hyphens.
    Max 63 characters per label.
    
    Args:
        prefix: The subdomain prefix to validate
        
    Returns:
        str: Validated and normalized (lowercase) prefix
        
    Raises:
        ValueError: If prefix is invalid
    """
    if not prefix:
        raise ValueError("Subdomain prefix is required")
    
    prefix = prefix.strip()
    
    # DNS label rules: alphanumeric and hyphens only, no leading/trailing hyphens
    # Pattern allows single character (e.g., 'a') or multiple with hyphens in middle
    if not re.match(r'^[a-z0-9]([a-z0-9-]*[a-z0-9])?$', prefix, re.IGNORECASE):
        raise ValueError("Subdomain prefix must contain only letters, numbers, and hyphens (not at start/end)")
    
    if len(prefix) > 63:
        raise ValueError("Subdomain prefix too long (max 63 characters)")
    
    return prefix.lower()

def validate_router_name(name):
    """Validate router name for Traefik/Redis safety.
    
    Args:
        name: The router name to validate
        
    Returns:
        str: Validated router name
        
    Raises:
        ValueError: If name is invalid
    """
    if not name:
        raise ValueError("Router name is required")
    
    name = name.strip()
    
    # Alphanumeric, hyphens, underscores only
    if not re.match(r'^[a-zA-Z0-9_-]+$', name):
        raise ValueError("Router name must contain only letters, numbers, hyphens, and underscores")
    
    if len(name) > 64:
        raise ValueError("Router name too long (max 64 characters)")
    
    return name

def validate_service_name(name):
    """Validate service name for Traefik/Redis safety.
    
    Args:
        name: The service name to validate
        
    Returns:
        str: Validated service name
        
    Raises:
        ValueError: If name is invalid
    """
    # Same rules as router name
    if not name:
        raise ValueError("Service name is required")
    
    name = name.strip()
    
    if not re.match(r'^[a-zA-Z0-9_-]+$', name):
        raise ValueError("Service name must contain only letters, numbers, hyphens, and underscores")
    
    if len(name) > 64:
        raise ValueError("Service name too long (max 64 characters)")
    
    return name

def validate_display_name(name):
    """Validate display name (more permissive than router/service names).
    
    Args:
        name: The display name to validate
        
    Returns:
        str: Validated display name
        
    Raises:
        ValueError: If name is invalid
    """
    if not name:
        raise ValueError("Display name is required")
    
    name = name.strip()
    
    if len(name) > 128:
        raise ValueError("Display name too long (max 128 characters)")
    
    # Allow most characters for display, but ensure it's not empty after stripping
    if not name:
        raise ValueError("Display name cannot be empty or whitespace only")
    
    return name

def validate_target_url(url):
    """Validate target URL for security.
    
    Checks for:
    - Valid HTTP/HTTPS scheme
    - No credentials in URL
    - Valid hostname
    - Not link-local, loopback, or multicast addresses
    
    Note: This function resolves hostnames using IPv4 (socket.gethostbyname).
    Hostnames that only resolve to IPv6 addresses will be rejected.
    
    Args:
        url: The URL to validate
        
    Returns:
        str: Validated URL
        
    Raises:
        ValueError: If URL is invalid or potentially dangerous
    """
    if not url:
        raise ValueError("Target URL is required")
    
    url = url.strip()
    
    if not url.startswith(('http://', 'https://')):
        raise ValueError("Target URL must start with http:// or https://")
    
    try:
        parsed = urlparse(url)
        
        if not parsed.netloc:
            raise ValueError("Invalid URL format - missing hostname")
        
        # Check for credentials in URL (security risk)
        if '@' in parsed.netloc:
            raise ValueError("URLs with embedded credentials are not allowed for security reasons")
        
        # Extract hostname (handles IPv6)
        hostname = parsed.hostname
        if not hostname:
            raise ValueError("Invalid hostname in URL")
        
        # Resolve hostname to IP and check for dangerous address ranges
        try:
            # Use getaddrinfo to support both IPv4 and IPv6
            # AF_UNSPEC allows both IPv4 and IPv6
            # We only need one address, so take the first result
            addr_info = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
            if not addr_info:
                raise ValueError(f"Cannot resolve hostname '{hostname}'")
            
            # Validate ALL resolved IPs to prevent multi-record / dual-stack SSRF bypass
            for entry in addr_info:
                ip_str = entry[4][0]
                ip_obj = ipaddress.ip_address(ip_str)
                # Unwrap IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1, ::ffff:169.254.169.254)
                if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
                    ip_obj = ip_obj.ipv4_mapped

                # Block unspecified (0.0.0.0, ::) which routes to localhost on Linux
                if ip_obj.is_unspecified:
                    raise ValueError("Unspecified addresses (0.0.0.0, ::) are not allowed")

                # Block link-local (169.254.0.0/16, fe80::/10)
                if ip_obj.is_link_local:
                    raise ValueError("Link-local addresses (169.254.x.x, fe80::) are not allowed")

                # Block loopback (127.0.0.0/8, ::1)
                if ip_obj.is_loopback:
                    raise ValueError("Loopback addresses (localhost, 127.x.x.x, ::1) are not allowed")

                # Block multicast and reserved ranges
                if ip_obj.is_multicast or ip_obj.is_reserved:
                    raise ValueError("Multicast and reserved addresses are not allowed")
            
            # Note: We allow private IPs (192.168.x.x, 10.x.x.x, 172.16-31.x.x, fd00::/8)
            # because this application is designed to proxy to internal services
                
        except socket.gaierror:
            raise ValueError(f"Cannot resolve hostname '{hostname}'")
        
        return url
        
    except ValueError:
        raise
    except Exception as e:
        raise ValueError(f"Invalid URL: {str(e)}")

# ================= HELPER FUNCTIONS =================

# Locks for thread safety
_cache_lock = threading.Lock()
_redis_lock = threading.Lock()
_auth_lock = threading.Lock()
_service_ops_lock = threading.RLock()  # RLock because rotate_service calls turn_off + turn_on
_shutdown_event = threading.Event()

def request_shutdown(signum=None, frame=None):
    """Signal handler / shutdown hook for graceful shutdown (async-signal-safe)."""
    _shutdown_event.set()

def get_unifi_verify_ssl():
    """Check if UniFi TLS verification is enabled. Default: False for self-signed certs."""
    return db.get_setting('UNIFI_VERIFY_SSL', '0') == '1'

_redis_client = None
_redis_config_hash = None

def get_redis(socket_timeout=5, connect_timeout=5):
    """Get a thread-safe Redis connection with config-change detection."""
    global _redis_client, _redis_config_hash
    try:
        redis_host = get_setting("REDIS_HOST")
        if not redis_host:
            return None

        redis_port_str = get_setting("REDIS_PORT", required=False)
        redis_port = int(redis_port_str) if redis_port_str else 6379
        redis_pass = get_setting("REDIS_PASS", required=False)
        config_key = f"{redis_host}:{redis_port}:{redis_pass or ''}"

        with _redis_lock:
            if _redis_client is not None and _redis_config_hash == config_key:
                return _redis_client

            old_client = _redis_client
            client = redis.Redis(
                host=redis_host,
                port=redis_port,
                password=redis_pass if redis_pass else None,
                decode_responses=True,
                socket_timeout=socket_timeout,
                socket_connect_timeout=connect_timeout,
                health_check_interval=30,
            )
            client.ping()
            _redis_client = client
            _redis_config_hash = config_key
            if old_client is not None:
                try:
                    old_client.close()
                except Exception:
                    pass
            return client
    except (redis.RedisError, ValueError, OSError) as e:
        logger.error("Redis Connection Error: %s", e)
        with _redis_lock:
            old_client = _redis_client
            _redis_client = None
            _redis_config_hash = None
        if old_client is not None:
            try:
                old_client.close()
            except Exception:
                pass
        return None

_public_ip_cache = {"ip": None, "timestamp": 0}
_PUBLIC_IP_CACHE_TTL = 300  # 5 minutes

def get_public_ip():
    """Get the public IP, cached for 5 minutes and validated as a real IP address."""
    now = time.time()
    with _cache_lock:
        if _public_ip_cache["ip"] and now - _public_ip_cache["timestamp"] < _PUBLIC_IP_CACHE_TTL:
            return _public_ip_cache["ip"]
    try:
        resp = requests.get("https://api.ipify.org", timeout=5)
        resp.raise_for_status()
        ip_text = resp.text.strip()
        ipaddress.ip_address(ip_text)
        with _cache_lock:
            _public_ip_cache["ip"] = ip_text
            _public_ip_cache["timestamp"] = now
        return ip_text
    except (requests.RequestException, ValueError) as e:
        logger.warning("Failed to get public IP: %s", e)
        with _cache_lock:
            return _public_ip_cache["ip"] or "Unknown"

# Rate limiting storage: maps key -> list of (timestamp, expire_at) or timestamps
LOGIN_ATTEMPTS = {}
_RATE_LIMIT_MAX_KEYS = 5000

_REDIS_RATE_LIMIT_LUA = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]
redis.call('ZREMRANGEBYSCORE', key, 0, now - window)
local count = redis.call('ZCARD', key)
if count >= limit then
    return 0
end
redis.call('ZADD', key, now, member)
redis.call('EXPIRE', key, window)
return 1
"""

def check_rate_limit(ip_address, limit=5, window=60):
    """Thread-safe in-memory rate limiting (fallback when Redis unavailable)."""
    current_time = time.time()

    with _cache_lock:
        # Evict expired entries without wiping active keys from longer windows
        if len(LOGIN_ATTEMPTS) > _RATE_LIMIT_MAX_KEYS:
            stale_keys = []
            for k, entries in LOGIN_ATTEMPTS.items():
                if not entries:
                    stale_keys.append(k)
                else:
                    last = entries[-1]
                    last_exp = last[1] if isinstance(last, tuple) else (last + window)
                    if current_time >= last_exp:
                        stale_keys.append(k)
            for k in stale_keys:
                del LOGIN_ATTEMPTS[k]
            # If still over cap, evict oldest 10% instead of wiping all rate limits globally
            if len(LOGIN_ATTEMPTS) > _RATE_LIMIT_MAX_KEYS:
                ordered = sorted(
                    LOGIN_ATTEMPTS.items(),
                    key=lambda item: (item[1][-1][0] if isinstance(item[1][-1], tuple) else item[1][-1]) if item[1] else 0
                )
                evict_count = max(1, len(ordered) // 10)
                for k, _ in ordered[:evict_count]:
                    del LOGIN_ATTEMPTS[k]

        existing = LOGIN_ATTEMPTS.get(ip_address, [])
        active = []
        for entry in existing:
            ts = entry[0] if isinstance(entry, tuple) else entry
            if current_time - ts < window:
                active.append((ts, ts + window))
        LOGIN_ATTEMPTS[ip_address] = active

        if len(active) >= limit:
            return False

        active.append((current_time, current_time + window))
        return True

def check_rate_limit_redis(key_prefix, identifier, limit=5, window=60):
    """Atomic Redis-backed rate limiting with in-memory fallback."""
    r = get_redis()
    if r is None:
        return check_rate_limit(f"{key_prefix}:{identifier}", limit, window)

    try:
        key = f"rate_limit:{key_prefix}:{identifier}"
        now = time.time()
        member = f"{now}:{uuid.uuid4().hex[:8]}"
        allowed = r.eval(_REDIS_RATE_LIMIT_LUA, 1, key, now, window, limit, member)
        return bool(int(allowed))
    except Exception as e:
        logger.warning("Redis rate limit error: %s, falling back to in-memory", e)
        return check_rate_limit(f"{key_prefix}:{identifier}", limit, window)

def check_2fa_rate_limit(identifier, limit=5, window=300):
    """Rate limit for 2FA verification (5 attempts per 5 minutes)."""
    return check_rate_limit_redis("2fa", identifier, limit, window)

def check_webauthn_rate_limit(identifier, limit=10, window=60):
    """Rate limit for WebAuthn operations (10 attempts per minute)."""
    return check_rate_limit_redis("webauthn", identifier, limit, window)

def check_port_open(port, session=None, base_url=None):
    """
    Check if a port is open by verifying the UniFi firewall rule status.
    
    Note: This function checks if the firewall rule is enabled, not if the port
    is actually accessible from the internet. A full external port check would 
    require using third-party services which may have rate limits or reliability issues.
    
    Args:
        port: The port number to check
    
    Returns:
        dict: {"open": bool or None, "error": str or None}
              - open=True: Port confirmed accessible (firewall rule enabled with correct port)
              - open=False: Port not accessible (firewall rule has issues)
              - open=None: Port status unknown (firewall control not configured)
    """
    try:
        # Check if the UniFi rule is enabled with the correct port
        rule_info = check_unifi_rule(session=session, base_url=base_url)
        
        if rule_info is None:
            # Firewall control is disabled or not configured
            # Return unknown status rather than assuming it's open
            return {"open": None, "error": "Firewall control not configured - port status unknown"}
        
        if rule_info.get("enabled") and rule_info.get("port") == port:
            return {"open": True, "error": None}
        else:
            return {"open": False, "error": f"Firewall rule shows port {rule_info.get('port', 'unknown')} instead of {port}"}
    except Exception as e:
        logger.warning("Error checking port status: %s", e)
        return {"open": False, "error": "Failed to verify port status."}


# List of well-known ports to avoid (from IANA registry)
# https://en.wikipedia.org/wiki/List_of_TCP_and_UDP_port_numbers
RESERVED_PORTS = set([
    # System Ports (1-1023)
    *range(1, 1024),
    # Commonly used registered ports (1024-49151)
    1080, 1194, 1433, 1434, 1521, 1701, 1723, 1883, 1900,
    2049, 2082, 2083, 2086, 2087, 2095, 2096, 2375, 2376, 2377, 2379, 2380,
    3000, 3001, 3002, 3003, 3004, 3005, 3006, 3128, 3268, 3269, 3306, 3389,
    4443, 4444, 4567, 4789, 4822,
    5000, 5001, 5432, 5433, 5555, 5672, 5900, 5901, 5984, 5985, 5986,
    6379, 6443, 6666, 6667, 6697,
    7000, 7001, 7077, 7443, 7474, 7687,
    8000, 8001, 8002, 8003, 8004, 8005, 8006, 8007, 8008, 8009,
    8080, 8081, 8082, 8083, 8084, 8085, 8086, 8087, 8088, 8089,
    8090, 8091, 8092, 8093, 8094, 8095, 8096, 8097, 8098, 8099,
    8123, 8180, 8181, 8200, 8243, 8280, 8281, 8443, 8444, 8530, 8531, 8545, 8554, 8880, 8888, 8889,
    9000, 9001, 9002, 9003, 9009, 9042, 9090, 9091, 9092, 9093, 9094, 9095, 9096, 9100, 9200, 9300, 9418, 9443,
    10000, 10001, 10002, 10003, 10004, 10005, 10006, 10007, 10008, 10009, 10050, 10051,
    11211, 11371,
    15672,
    16379,
    17500,
    19132, 19133,
    20000,
    25565, 25575,
    27015, 27016, 27017, 27018, 27019,
    28015, 28016, 28017,
    32400,
    33060,
    35197,
    37777,
    50000, 50001, 50002,
])

def generate_random_port():
    """
    Generate a random port between 1024 and 65535, avoiding known assigned ports.
    Returns a port number that is not in the RESERVED_PORTS set.
    
    Note: With ~63,000 available ports (64,535 total - 1,184 reserved), the random
    selection approach is efficient. Even with 100 services running, we have a 
    >99.9% chance of finding a port in the first 1000 attempts.
    """
    # Get active ports once to avoid repeated database queries
    services = db.get_all_services()
    ports_in_use = {s.get('current_port') for s in services 
                    if s.get('enabled') and s.get('current_port') is not None}
    
    max_attempts = 1000
    for _ in range(max_attempts):
        port = secrets.randbelow(65536 - 1024) + 1024
        if port not in RESERVED_PORTS and port not in ports_in_use:
            return port
    
    # Fallback: try to find a port in a safe range that avoids both reserved and in-use ports
    # Using higher port range which has fewer common services
    for _ in range(max_attempts):
        port = secrets.randbelow(65536 - 49152) + 49152
        if port not in RESERVED_PORTS and port not in ports_in_use:
            return port
    
    # Ultimate fallback (should never reach here given 64k port space)
    # Return a port in the dynamic range, even if it might be reserved
    return secrets.randbelow(65536 - 49152) + 49152

def count_active_routers():
    """Counts how many Traefik routers are currently active in Redis."""
    r = get_redis()
    if not r:
        return 0
    return sum(1 for _ in r.scan_iter("traefik/http/routers/*/rule"))

_CF_ZONE_ID_RE = re.compile(r"^[a-fA-F0-9]{32}$")
_DOMAIN_ROOT_RE = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")
_HOST_PORT_RE = re.compile(r"^(?:\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]+)(?::\d{1,5})?$")

def _validate_host_str(host):
    """Validate a hostname or IP[:port] without schemes, paths, or whitespace."""
    if not host or not isinstance(host, str):
        return False
    h = host.strip()
    if not h or len(h) > 255 or "/" in h or "?" in h or "#" in h or "@" in h:
        return False
    return bool(_HOST_PORT_RE.match(h))

def cf_request(method, endpoint, data=None, params=None, timeout=15):
    cf_token = get_setting("CF_API_TOKEN")
    cf_zone_id = (get_setting("CF_ZONE_ID") or "").strip()

    if not cf_token or not cf_zone_id:
        logger.error("Cloudflare settings not configured")
        return None
    if not _CF_ZONE_ID_RE.match(cf_zone_id):
        logger.error("Invalid Cloudflare Zone ID format")
        return None

    headers = {
        "Authorization": f"Bearer {cf_token}",
        "Content-Type": "application/json"
    }
    url = f"https://api.cloudflare.com/client/v4/zones/{cf_zone_id}/{endpoint}"
    try:
        response = requests.request(method, url, headers=headers, json=data, params=params, timeout=timeout)
        if not response.ok:
            logger.error("Cloudflare Error (%s): HTTP %s", endpoint, response.status_code)
            return None
        return response.json()
    except (requests.RequestException, ValueError) as e:
        logger.error("Cloudflare Request Error (%s): %s", endpoint, e)
        return None

def should_delete_dns_record(record_name, subdomain_prefix, current_hostname=None):
    """
    Check if a DNS record should be deleted based on subdomain prefix matching.
    
    Args:
        record_name: Full DNS record name (e.g., "jf-abc123.example.com")
        subdomain_prefix: Service subdomain prefix (e.g., "jf")
        current_hostname: Optional current hostname to preserve (won't be deleted)
    
    Returns:
        bool: True if the record should be deleted, False otherwise
    """
    # Don't delete the current hostname
    if current_hostname and record_name == current_hostname:
        return False
    
    # Only delete records that actually start with this service's prefix pattern
    expected_prefix = f"{subdomain_prefix}-"
    # Extract just the subdomain part (without domain)
    subdomain = record_name.split('.')[0] if '.' in record_name else record_name
    
    return subdomain.startswith(expected_prefix)

# Global cache for UniFi status to prevent API spamming
UNIFI_STATUS_CACHE = {
    "timestamp": 0,
    "data": None,
    "ttl": 60  # seconds
}

def invalidate_unifi_cache():
    with _cache_lock:
        UNIFI_STATUS_CACHE["timestamp"] = 0

def logout_unifi(session, base_url):
    try:
        session.post(f"{base_url}/api/auth/logout", timeout=2)
    except Exception:
        pass

def unifi_request(session, method, url, **kwargs):
    """Makes a request to UniFi with bounded retry logic for rate limits (429)."""
    if 'timeout' not in kwargs:
        kwargs['timeout'] = 10

    max_attempts = 3
    for attempt in range(max_attempts):
        try:
            resp = session.request(method, url, **kwargs)
            if resp.status_code == 429 and attempt < max_attempts - 1:
                wait_time = (attempt + 1) * 2
                logger.warning("UniFi Rate Limit (429). Retrying in %ss...", wait_time)
                time.sleep(wait_time)
                continue
            return resp
        except (requests.exceptions.RequestException, socket.timeout) as e:
            if attempt == max_attempts - 1:
                logger.error("UniFi Request Failed: %s", e)
                return None
            time.sleep(1)
    return None

def login_unifi_with_retry(session, base_url, username, password):
    """Logs into UniFi with retry logic for rate limits."""
    return unifi_request(session, "POST", f"{base_url}/api/auth/login", json={"username": username, "password": password})

@contextmanager
def unifi_session_context(session=None, base_url=None):
    """Context manager for authenticated UniFi sessions; guarantees logout on exit."""
    if session is not None and base_url is not None:
        yield session, base_url
        return

    unifi_host = (get_setting("UNIFI_HOST", required=False) or "").strip()
    unifi_user = get_setting("UNIFI_USER", required=False)
    unifi_pass = get_setting("UNIFI_PASS", required=False)

    if not all([unifi_host, unifi_user, unifi_pass]) or not _validate_host_str(unifi_host):
        yield None, None
        return

    url = f"https://{unifi_host}"
    sess = requests.Session()
    sess.verify = get_unifi_verify_ssl()
    logged_in = False
    try:
        resp = login_unifi_with_retry(sess, url, unifi_user, unifi_pass)
        if not resp or resp.status_code != 200:
            if resp:
                logger.error("UniFi Login Failed: HTTP %s", resp.status_code)
            yield None, None
            return
        logged_in = True
        csrf_token = resp.headers.get("x-csrf-token")
        if csrf_token:
            sess.headers.update({"X-CSRF-Token": csrf_token})
        yield sess, url
    finally:
        if logged_in:
            logout_unifi(sess, url)
        sess.close()

def _resolve_first_ip(hostname):
    """Resolve hostname to an IP string supporting both IPv4 and IPv6."""
    addr_info = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    if not addr_info:
        raise socket.gaierror(f"Could not resolve {hostname}")
    return addr_info[0][4][0]

def _is_ip_in_cidr(ip_str, cidr_str):
    """Check if IP is within CIDR (strict=False handles host bits safely)."""
    if not cidr_str:
        return False
    try:
        return ipaddress.ip_address(ip_str) in ipaddress.ip_network(cidr_str, strict=False)
    except (ValueError, TypeError):
        return False

def _collect_desired_unifi_members(services, traefik_lan):
    """Collect desired UniFi IP and port group members for enabled UniFi services."""
    desired_ips = set()
    desired_ports = set()
    for service in services:
        if not service['enabled'] or routing.get_routing_mode(service) != 'unifi':
            continue
        try:
            parsed = urlparse(service['target_url'])
            if not parsed.netloc:
                continue
            hostname = parsed.hostname
            port = parsed.port or (80 if parsed.scheme == 'http' else 443 if parsed.scheme == 'https' else None)
            if hostname and port:
                ip = _resolve_first_ip(hostname)
                if not _is_ip_in_cidr(ip, traefik_lan):
                    desired_ips.add(ip)
                    desired_ports.add(str(port))
        except Exception as e:
            logger.warning("Error parsing service %s: %s", service['name'], e)
    return desired_ips, desired_ports

def _update_unifi_firewall_group(session, base_url, group, group_name, desired_members, label):
    """Update a single UniFi firewall group and verify propagation."""
    if not group:
        logger.warning("Warning: %s '%s' not found in UniFi", label, group_name)
        return

    current_members = set(group.get("members", []) or group.get("group_members", []))
    if current_members == desired_members:
        return

    headers = {}
    if session.headers.get("X-CSRF-Token"):
        headers["X-CSRF-Token"] = session.headers.get("X-CSRF-Token")

    payload = {
        "_id": group["_id"],
        "name": group["name"],
        "group_type": group["group_type"],
        "group_members": list(desired_members),
    }
    if "site_id" in group:
        payload["site_id"] = group["site_id"]

    resp = unifi_request(
        session,
        "PUT",
        f"{base_url}/proxy/network/api/s/default/rest/firewallgroup/{group['_id']}",
        json=payload,
        headers=headers,
    )
    if not resp or resp.status_code != 200:
        msg = resp.text if resp else "No response"
        logger.error("Failed to update %s '%s': %s", label, group_name, msg)
        return

    logger.info("Updated %s '%s': %s", label, group_name, list(desired_members))
    for attempt in range(2):
        time.sleep(1)
        verify_resp = unifi_request(
            session,
            "GET",
            f"{base_url}/proxy/network/api/s/default/rest/firewallgroup/{group['_id']}",
        )
        if verify_resp and verify_resp.status_code == 200:
            data_list = verify_resp.json().get("data") or []
            verified_data = data_list[0] if data_list else {}
            members_after = set(verified_data.get("members", []) or verified_data.get("group_members", []))
            if members_after == desired_members:
                logger.info("Verification passed for %s '%s'", label, group_name)
                return
        logger.warning("Verification attempt %d/2 failed for %s '%s'", attempt + 1, label, group_name)
    logger.error("Verification failed for %s '%s' after retries", label, group_name)

def sync_unifi_groups(session=None, base_url=None):
    """Syncs active UniFi service IPs and Ports to UniFi Firewall Groups."""
    ip_group_name = get_setting("UNIFI_IP_GROUP_NAME", required=False)
    port_group_name = get_setting("UNIFI_PORT_GROUP_NAME", required=False)
    traefik_lan = get_setting("TRAEFIK_LAN_CIDR", required=False)

    if not ip_group_name or not port_group_name:
        return

    logger.info("Syncing UniFi Firewall Groups...")
    desired_ips, desired_ports = _collect_desired_unifi_members(db.get_all_services(), traefik_lan)

    try:
        with unifi_session_context(session=session, base_url=base_url) as (sess, url):
            if not sess:
                return

            resp = unifi_request(sess, "GET", f"{url}/proxy/network/api/s/default/rest/firewallgroup")
            if not resp or resp.status_code != 200:
                return

            groups = resp.json().get("data", [])
            ip_group = next((g for g in groups if g.get("name") == ip_group_name), None)
            port_group = next((g for g in groups if g.get("name") == port_group_name), None)

            _update_unifi_firewall_group(sess, url, ip_group, ip_group_name, desired_ips, "IP Group")
            _update_unifi_firewall_group(sess, url, port_group, port_group_name, desired_ports, "Port Group")
    except Exception as e:
        logger.error("Error syncing UniFi groups: %s", e)

# ================= UNIFI LOGIC =================

def _test_service_firewall(service_id):
    """Checks if a specific service's IP/port are correctly represented in UniFi firewall groups."""
    service = db.get_service(service_id)
    if not service:
        return {"error": "Service not found", "status_code": 404}

    if not service['enabled']:
        return {"info": "Service is disabled, so firewall rules do not apply."}

    if routing.get_routing_mode(service) != 'unifi':
        return {"info": "Service uses VPS routing mode; UniFi firewall group rules do not apply."}

    firewall_type = get_setting("FIREWALL_TYPE", required=False)
    if firewall_type != "unifi":
        return {"info": f"Firewall type is '{firewall_type}', not 'unifi'. No test performed."}

    ip_group_name = get_setting("UNIFI_IP_GROUP_NAME", required=False)
    port_group_name = get_setting("UNIFI_PORT_GROUP_NAME", required=False)
    traefik_lan = get_setting("TRAEFIK_LAN_CIDR", required=False)
    unifi_host = get_setting("UNIFI_HOST")
    unifi_user = get_setting("UNIFI_USER")
    unifi_pass = get_setting("UNIFI_PASS")

    if not all([ip_group_name, port_group_name, unifi_host, unifi_user, unifi_pass]):
        return {"error": "UniFi firewall groups or credentials are not fully configured.", "status_code": 400}

    try:
        parsed = urlparse(service['target_url'])
        hostname = parsed.hostname
        port = parsed.port or (80 if parsed.scheme == 'http' else 443)
        if not hostname:
            return {"error": "Could not parse hostname from service target URL.", "status_code": 400}
        service_ip = _resolve_first_ip(hostname)
        service_port = str(port)
    except Exception as e:
        logger.warning("Failed to resolve service IP/port: %s", e)
        return {"error": "Failed to resolve service IP or port.", "status_code": 500}

    _, overall_desired_ports = _collect_desired_unifi_members(db.get_all_services(), traefik_lan)
    results = {}

    try:
        with unifi_session_context() as (sess, url):
            if not sess:
                return {"error": "UniFi Login Failed.", "status_code": 500}

            resp = unifi_request(sess, "GET", f"{url}/proxy/network/api/s/default/rest/firewallgroup")
            if not resp or resp.status_code != 200:
                return {"error": "Failed to fetch firewall groups from UniFi.", "status_code": 500}

            groups = resp.json().get("data", [])
            ip_group = next((g for g in groups if g.get("name") == ip_group_name), None)
            port_group = next((g for g in groups if g.get("name") == port_group_name), None)

            service_in_lan = _is_ip_in_cidr(service_ip, traefik_lan)

            if not ip_group:
                results["ip_check"] = {"status": "fail", "message": f"IP Group '{ip_group_name}' not found."}
            else:
                current_ips = set(ip_group.get("members", []) or ip_group.get("group_members", []))
                if service_in_lan:
                    if service_ip in current_ips:
                        results["ip_check"] = {"status": "fail", "message": f"IP {service_ip} should be excluded (in LAN) but was found in the group."}
                    else:
                        results["ip_check"] = {"status": "ok", "message": f"IP {service_ip} is correctly excluded from the group."}
                else:
                    if service_ip in current_ips:
                        results["ip_check"] = {"status": "ok", "message": f"IP {service_ip} is correctly present in the group."}
                    else:
                        results["ip_check"] = {"status": "fail", "message": f"IP {service_ip} is missing from the group."}

            if not port_group:
                results["port_check"] = {"status": "fail", "message": f"Port Group '{port_group_name}' not found."}
            else:
                current_ports = set(port_group.get("members", []) or port_group.get("group_members", []))
                port_should_be_present = service_port in overall_desired_ports
                if port_should_be_present:
                    if service_port in current_ports:
                        results["port_check"] = {"status": "ok", "message": f"Port {service_port} is correctly present in the group."}
                    else:
                        results["port_check"] = {"status": "fail", "message": f"Port {service_port} should be in the group, but is missing."}
                else:
                    if service_port in current_ports:
                        results["port_check"] = {"status": "fail", "message": f"Port {service_port} should be excluded, but was found in the group."}
                    else:
                        results["port_check"] = {"status": "ok", "message": f"Port {service_port} is correctly excluded from the group."}
    except Exception as e:
        logger.error("Unexpected error during firewall test: %s", e)
        return {"error": "An unexpected error occurred during the firewall test.", "status_code": 500}

    return results

def check_unifi_rule(session=None, base_url=None):
    """Reads the current status of the UniFi Port Forward rule."""
    firewall_type = get_setting("FIREWALL_TYPE", required=False)
    if firewall_type == "none":
        return None

    with _cache_lock:
        if time.time() - UNIFI_STATUS_CACHE["timestamp"] < UNIFI_STATUS_CACHE["ttl"]:
            return UNIFI_STATUS_CACHE["data"]

    unifi_rule_name = get_setting("UNIFI_RULE_NAME", required=False)
    if not unifi_rule_name:
        return None

    try:
        with unifi_session_context(session=session, base_url=base_url) as (sess, url):
            if not sess:
                return None

            pf_url = f"{url}/proxy/network/api/s/default/rest/portforward"
            resp = unifi_request(sess, "GET", pf_url, timeout=5)
            if not resp or resp.status_code != 200:
                return None
            rules = resp.json().get("data", [])

            target_rule = next((r for r in rules if r.get("name") == unifi_rule_name), None)
            if target_rule:
                dst_port = target_rule.get("dst_port")
                port = None
                if dst_port:
                    try:
                        port = int(dst_port)
                    except (ValueError, TypeError):
                        logger.warning("Invalid port value '%s' in UniFi rule", dst_port)

                result = {
                    "enabled": target_rule["enabled"],
                    "port": port,
                }
                with _cache_lock:
                    UNIFI_STATUS_CACHE["data"] = result
                    UNIFI_STATUS_CACHE["timestamp"] = time.time()
                return result
    except Exception as e:
        logger.warning("Error checking UniFi rule: %s", e)
        return None
    return None

def toggle_unifi(enable_rule, forward_port=None, session=None, base_url=None):
    """Logs into UDM Pro and toggles the Port Forwarding Rule."""
    invalidate_unifi_cache()

    firewall_type = get_setting("FIREWALL_TYPE", required=False)
    if firewall_type == "none":
        logger.warning("Firewall control disabled, skipping firewall control")
        return True

    unifi_rule_name = get_setting("UNIFI_RULE_NAME", required=False)
    if not unifi_rule_name:
        logger.warning("UniFi settings not configured, skipping firewall control")
        return True

    if session is None:
        unifi_host = get_setting("UNIFI_HOST", required=False)
        unifi_user = get_setting("UNIFI_USER", required=False)
        unifi_pass = get_setting("UNIFI_PASS", required=False)
        if not all([unifi_host, unifi_user, unifi_pass]):
            logger.warning("UniFi settings not configured, skipping firewall control")
            return True

    try:
        with unifi_session_context(session=session, base_url=base_url) as (sess, url):
            if not sess:
                return False

            pf_url = f"{url}/proxy/network/api/s/default/rest/portforward"
            resp = unifi_request(sess, "GET", pf_url)
            if not resp or resp.status_code != 200:
                return False
            rules = resp.json().get("data", [])

            target_rule = next((r for r in rules if r.get("name") == unifi_rule_name), None)
            if not target_rule:
                logger.error("Error: UniFi Rule '%s' not found!", unifi_rule_name)
                return False

            changes = []
            if target_rule["enabled"] != enable_rule:
                changes.append(f"enabled={'ENABLED' if enable_rule else 'DISABLED'}")
            target_rule["enabled"] = enable_rule

            if forward_port is not None and enable_rule:
                old_port = target_rule.get("dst_port", "unknown")
                if str(old_port) != str(forward_port):
                    target_rule["dst_port"] = str(forward_port)
                    changes.append(f"port={forward_port}")
                    logger.info("Updating WAN port: %s -> %s", old_port, forward_port)

            if not changes:
                logger.info("UniFi rule is already configured correctly.")
                return True

            rule_id = target_rule["_id"]
            resp = unifi_request(sess, "PUT", f"{pf_url}/{rule_id}", json=target_rule)
            if resp and resp.status_code == 200:
                logger.info("UniFi Rule '%s' updated: %s.", unifi_rule_name, ", ".join(changes))
                return True
            msg = resp.text if resp else "No response"
            logger.error("Failed to update rule: %s", msg)
            return False
    except Exception as e:
        logger.error("Error updating UniFi rule: %s", e)
        return False

_last_backup_time = 0

def backup_database():
    """Create an atomic 0600 backup of the SQLite database using SQLite's backup API."""
    import sqlite3
    tmp_path = os.path.join(DATA_DIR, f"config.db.bak.{uuid.uuid4().hex[:8]}.tmp")
    backup_path = os.path.join(DATA_DIR, "config.db.bak")
    bck = None
    try:
        # Pre-create temp file with 0600 permissions before writing any DB bytes
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.close(fd)
        with db.get_db() as conn:
            bck = sqlite3.connect(tmp_path)
            with bck:
                conn.backup(bck)
        bck.close()
        bck = None
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, backup_path)
        logger.info("Database backup created successfully at %s", backup_path)
        return True
    except Exception as e:
        logger.error("Failed to create database backup: %s", e)
        return False
    finally:
        if bck is not None:
            try:
                bck.close()
            except Exception:
                pass
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

def check_service_health(target_url, timeout=None):
    """Check if service target is reachable without downloading response bodies or following redirects."""
    if not target_url:
        return False
    try:
        if timeout is None:
            timeout = int(get_setting("HEALTH_CHECK_TIMEOUT", required=False) or 1)
        with requests.get(target_url, timeout=timeout, verify=False, allow_redirects=False, stream=True) as resp:  # nosec B501
            return resp.status_code < 500
    except (requests.RequestException, ValueError):
        return False

# Global cache for health status
HEALTH_STATUS_CACHE = {}

_DISCORD_WEBHOOK_HOSTS = {
    "discord.com": "https://discord.com",
    "discordapp.com": "https://discordapp.com",
    "ptb.discord.com": "https://ptb.discord.com",
    "canary.discord.com": "https://canary.discord.com",
}
_DISCORD_WEBHOOK_PATH_RE = re.compile(r"^/api/webhooks/(\d+)/([A-Za-z0-9_-]+)$")

def _sanitize_discord_webhook_url(url):
    """Validate and reconstruct a Discord webhook URL from allowlisted host + path components."""
    try:
        parsed = urlparse(str(url or "").strip())
        if parsed.scheme != "https":
            return None
        base = _DISCORD_WEBHOOK_HOSTS.get(parsed.hostname)
        if not base:
            return None
        match = _DISCORD_WEBHOOK_PATH_RE.match(parsed.path or "")
        if not match:
            return None
        webhook_id, webhook_token = match.group(1), match.group(2)
        return f"{base}/api/webhooks/{webhook_id}/{webhook_token}"
    except Exception:
        return None

def send_discord_notification(message, title=None, color=None, webhook_url=None, msg_type='system'):
    """Send a notification to Discord via Webhook."""
    # Check notification settings
    if msg_type == 'health' and db.get_setting('NOTIFY_EVENTS_HEALTH', '1') == '0':
        return False
    if msg_type == 'system' and db.get_setting('NOTIFY_EVENTS_SYSTEM', '1') == '0':
        return False

    if not webhook_url:
        webhook_url = get_setting("DISCORD_WEBHOOK_URL", required=False)

    safe_url = _sanitize_discord_webhook_url(webhook_url)
    if not safe_url:
        return False

    embed = {
        "description": message,
        "color": color or 0x3498db,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "footer": {
            "text": f"RouteGhost v{get_version()}"
        },
    }

    if title:
        embed["title"] = title

    payload = {
        "embeds": [embed]
    }

    try:
        resp = requests.post(safe_url, json=payload, timeout=5)
        return 200 <= resp.status_code < 300
    except Exception as e:
        logger.warning("Failed to send Discord notification: %s", e)
        return False

def perform_health_check():
    """Perform a single health check iteration concurrently across enabled services."""
    try:
        timeout = int(get_setting("HEALTH_CHECK_TIMEOUT", required=False) or 1)
    except (ValueError, TypeError):
        timeout = 1

    try:
        services = db.get_all_services()
        enabled_services = {s['id']: s for s in services if s['enabled']}
        disabled_ids = [s['id'] for s in services if not s['enabled']]
        probe_results = {}

        if enabled_services:
            max_workers = min(8, len(enabled_services))
            with ThreadPoolExecutor(max_workers=max_workers) as pool:
                futures = {
                    sid: pool.submit(check_service_health, svc['target_url'], timeout)
                    for sid, svc in enabled_services.items()
                }
                for sid, fut in futures.items():
                    try:
                        probe_results[sid] = bool(fut.result())
                    except Exception:
                        probe_results[sid] = False

        notifications = []
        with _cache_lock:
            for sid, is_healthy in probe_results.items():
                prev_healthy = HEALTH_STATUS_CACHE.get(sid)
                if prev_healthy is not None and prev_healthy != is_healthy:
                    notifications.append((enabled_services[sid], is_healthy))
                HEALTH_STATUS_CACHE[sid] = is_healthy
            for sid in disabled_ids:
                HEALTH_STATUS_CACHE.pop(sid, None)

        for service, is_healthy in notifications:
            if is_healthy:
                send_discord_notification(
                    f"✅ Service **{service['name']}** is back ONLINE.",
                    title="Health Alert: Recovered",
                    color=0x2ecc71,
                    msg_type='health',
                )
            else:
                send_discord_notification(
                    f"⚠️ Service **{service['name']}** is UNHEALTHY.",
                    title="Health Alert: Failure",
                    color=0xe74c3c,
                    msg_type='health',
                )
            mqtt_manager.publish_state(service, True, healthy=is_healthy)

        return True
    except Exception as e:
        logger.warning("Health check error: %s", e)
        return False

def health_check_loop():
    """Background loop to check service health periodically."""
    logger.info("Starting background health check service...")
    global _last_backup_time
    while not _shutdown_event.is_set():
        try:
            interval = int(get_setting("HEALTH_CHECK_INTERVAL", required=False) or 60)
        except (ValueError, TypeError):
            interval = 60

        if interval < 10:
            interval = 10

        perform_health_check()

        try:
            check_unifi_rule()
        except Exception:
            pass
        try:
            get_public_ip()
        except Exception:
            pass

        # Daily database backup (only advance timestamp if backup succeeds)
        now = time.time()
        if now - _last_backup_time >= 86400:
            if backup_database():
                _last_backup_time = now

        _shutdown_event.wait(timeout=interval)

def start_health_check_thread():
    thread = threading.Thread(target=health_check_loop, daemon=True)
    thread.start()

def port_rotation_loop():
    """Background loop to rotate firewall port periodically."""
    logger.info("Starting background port rotation service...")
    while not _shutdown_event.is_set():
        try:
            interval_mins = int(get_setting("PORT_ROTATION_INTERVAL", required=False) or 0)
            if interval_mins > 0:
                services = db.get_all_services()
                if any(s['enabled'] and routing.get_routing_mode(s) == 'unifi' for s in services):
                    rotate_firewall_port()
                _shutdown_event.wait(timeout=interval_mins * 60)
            else:
                _shutdown_event.wait(timeout=60)
        except Exception as e:
            logger.warning("Port rotation error: %s", e)
            _shutdown_event.wait(timeout=60)

def start_port_rotation_thread():
    thread = threading.Thread(target=port_rotation_loop, daemon=True)
    thread.start()

def get_status():
    """Get overall system status"""
    r = get_redis()
    if not r:
        return {"error": "Redis connection failed"}
    
    # Check UniFi Status
    firewall_status = "UNKNOWN"
    firewall_port = None
    rule_info = check_unifi_rule()
    if rule_info:
        if rule_info["enabled"] is True:
            firewall_status = "OPEN"
        elif rule_info["enabled"] is False:
            firewall_status = "CLOSED"
        firewall_port = rule_info.get("port")
    
    # Get all services and their status in a single Redis mget
    services = db.get_all_services()
    active_services = []
    
    if services:
        rule_keys = [f"traefik/http/routers/{s['router_name']}/rule" for s in services]
        current_rules = r.mget(rule_keys)
        with _cache_lock:
            health_snapshot = dict(HEALTH_STATUS_CACHE)
        for service, current_rule in zip(services, current_rules):
            if current_rule:
                host = current_rule.replace("Host(`", "").replace("`)", "")
                is_healthy = health_snapshot.get(service['id'], True)
                active_services.append({
                    "id": service['id'],
                    "name": service['name'],
                    "hostname": f"https://{host}",
                    "status": "ONLINE",
                    "healthy": is_healthy
                })
    
    return {
        "firewall": firewall_status,
        "firewall_port": firewall_port,
        "active_services": active_services,
        "total_services": len(services),
        "active_count": len(active_services),
        "public_ip": get_public_ip()
    }

def get_service_status(service_id):
    """Get status of a specific service"""
    service = db.get_service(service_id)
    if not service:
        return None
    
    r = get_redis()
    if not r:
        return {"error": "Redis connection failed"}
    
    current_rule = r.get(f"traefik/http/routers/{service['router_name']}/rule")
    
    if current_rule:
        host = current_rule.replace("Host(`", "").replace("`)", "")
        
        # Check actual Redis configuration vs expected
        actual_target_url = r.get(f"traefik/http/services/{service['service_name']}/loadbalancer/servers/0/url")
        expected_target_url = service['target_url']
        
        # Check for configuration mismatch
        config_mismatch = actual_target_url != expected_target_url
        
        result = {
            "status": "ONLINE",
            "hostname": host,
            "full_url": f"https://{host}",
            "service": service,
            "config_mismatch": config_mismatch
        }
        
        # Include diagnostic info if there's a mismatch
        if config_mismatch:
            result["actual_target_url"] = actual_target_url
            result["expected_target_url"] = expected_target_url
        
        # Include port if available
        if service.get('current_port'):
            result['port'] = service['current_port']
        return result
    else:
        return {
            "status": "OFFLINE",
            "service": service
        }

def _build_service_regex(service, domain_root):
    """Build UI regex matching the service's random or static subdomain."""
    escaped_prefix = re.escape(service['subdomain_prefix'])
    escaped_domain = domain_root.replace('.', '\\.') if domain_root else ''
    if service.get('random_suffix', 1):
        return f"^https:\\/\\/{escaped_prefix}-[a-z0-9]{{8}}\\.{escaped_domain}.*$"
    return f"^https:\\/\\/{escaped_prefix}\\.{escaped_domain}.*$"

def turn_off_service(service_id, actor=None, quiet=False, skip_unifi=False, skip_transport=False):
    """Turn off a specific service. Acquires _service_ops_lock before reading DB state."""
    with _service_ops_lock:
        service = db.get_service(service_id)
        if not service:
            return {"error": "Service not found"}
        return _turn_off_service_inner(
            service,
            actor=actor,
            quiet=quiet,
            skip_unifi=skip_unifi or skip_transport,
            skip_transport=skip_transport,
        )

def _turn_off_service_inner(service, actor=None, quiet=False, skip_unifi=False, skip_transport=False):
    service_id = service['id']
    if not actor:
        if has_request_context() and hasattr(g, 'actor'):
            actor = g.actor
        else:
            actor = "Background Task"

    if not service.get('enabled'):
        logger.info("(%s) %s is already offline. Ignoring request.", actor, service['name'])
        return {"message": f"{service['name']} is already offline"}

    if not quiet:
        logger.info("(%s) SHUTTING DOWN %s", actor, service['name'])
    r = get_redis()
    if not r:
        return {"error": "Redis connection failed"}

    router_name = service['router_name']
    service_name = service['service_name']
    subdomain_prefix = service['subdomain_prefix']

    logger.info("Removing Traefik Router...")
    r.delete(f"traefik/http/routers/{router_name}/rule")
    r.delete(f"traefik/http/routers/{router_name}/service")
    r.delete(f"traefik/http/routers/{router_name}/entryPoints/0")
    r.delete(f"traefik/http/routers/{router_name}/tls/certResolver")
    r.delete(f"traefik/http/services/{service_name}/loadbalancer/servers/0/url")

    routing_mode = routing.get_routing_mode(service)
    all_services = db.get_all_services()

    if routing_mode == 'unifi' and not skip_unifi:
        other_active_unifi = [
            s for s in all_services
            if s['enabled'] and s['id'] != service_id and routing.get_routing_mode(s) == 'unifi'
        ]
        with unifi_session_context() as (unifi_session, unifi_base_url):
            if not other_active_unifi:
                logger.info("No other UniFi services active. Closing firewall...")
                toggle_unifi(False, session=unifi_session, base_url=unifi_base_url)
            else:
                logger.info("Other UniFi services are still active (%d). Firewall will remain OPEN.", len(other_active_unifi))

    elif routing_mode == 'vps' and not skip_transport:
        other_active_vps = [
            s for s in all_services
            if s['enabled'] and s['id'] != service_id and routing.get_routing_mode(s) == 'vps'
        ]
        if not other_active_vps:
            logger.info("Cleaning up VPS forwarding...")
            try:
                routing.VPSManager.cleanup_port_forward(443)
            except Exception as e:
                logger.warning("Failed to cleanup VPS: %s", e)
            logger.info("Stopping WireGuard...")
            routing.WireGuardManager.down()
        else:
            logger.info("Other VPS services are still active. Keeping VPS forwarding and WireGuard up.")

    logger.info("Cleaning up DNS records...")
    if service.get('random_suffix', 1):
        records = cf_request("GET", "dns_records", params={"type": "A", "name_contains": f"{subdomain_prefix}-"})
        if records:
            count = 0
            for record in records.get('result', []):
                if should_delete_dns_record(record['name'], subdomain_prefix):
                    logger.info("Deleting DNS record: %s", record['name'])
                    cf_request("DELETE", f"dns_records/{record['id']}")
                    count += 1
            if count == 0:
                logger.info("No DNS records found to clean.")
    else:
        domain_root = get_setting("DOMAIN_ROOT")
        if domain_root:
            full_hostname = f"{subdomain_prefix}.{domain_root}"
            records = cf_request("GET", "dns_records", params={"type": "A", "name": full_hostname})
            if records and records.get('result'):
                for record in records['result']:
                    logger.info("Deleting DNS record: %s", record['name'])
                    cf_request("DELETE", f"dns_records/{record['id']}")
            else:
                logger.info("No DNS records found to clean.")

    if routing_mode == 'unifi':
        logger.info("Cleaning up Origin Rule...")
        origin_rule_name = get_setting("ORIGIN_RULE_NAME", required=False) or "Service Rotation"
        # Only include active UniFi (Cloudflare-proxied) services in the Origin Rule
        active_hostnames = [
            s['current_hostname']
            for s in all_services
            if s['enabled'] and s['current_hostname'] and s['id'] != service_id and routing.get_routing_mode(s) == 'unifi'
        ]

        ruleset_data = cf_request("GET", "rulesets/phases/http_request_origin/entrypoint")
        if ruleset_data:
            rules = ruleset_data.get('result', {}).get('rules', [])
            target_rule = next((r for r in rules if r.get('description') == origin_rule_name), None)
            ruleset_id = ruleset_data.get('result', {}).get('id')

            if target_rule:
                if active_hostnames:
                    host_list = " ".join(f'"{h}"' for h in active_hostnames)
                    update_data = {
                        "expression": f"http.host in {{{host_list}}}",
                        "description": origin_rule_name,
                        "action": target_rule['action'],
                        "action_parameters": target_rule['action_parameters'],
                        "enabled": True,
                    }
                    cf_request("PATCH", f"rulesets/{ruleset_id}/rules/{target_rule['id']}", update_data)
                    logger.info("Updated Origin Rule with remaining hosts: %s", origin_rule_name)
                else:
                    cf_request("DELETE", f"rulesets/{ruleset_id}/rules/{target_rule['id']}")
                    logger.info("Deleted Origin Rule as no UniFi services are active: %s", origin_rule_name)
            else:
                logger.info("No Origin Rule found to clean up.")

    # Update database - clear hostname and port
    db.update_service_status(service_id, False, None, None)
    with _cache_lock:
        is_healthy = HEALTH_STATUS_CACHE.get(service_id, True)
    mqtt_manager.publish_state(service_id, False, healthy=is_healthy)

    # Sync UniFi Groups (remove this service's IP/Port if not used by other UniFi services)
    if routing_mode == 'unifi' and not skip_unifi:
        sync_unifi_groups()

    logger.info("%s ACCESS DISABLED.", service['name'])
    return {"message": f"{service['name']} disabled successfully"}

def rotate_firewall_port(actor=None):
    """Rotates the external firewall port for all active UniFi services."""
    with _service_ops_lock:
        return _rotate_firewall_port_inner(actor=actor)

def _rotate_firewall_port_inner(actor=None):
    logger.info("(%s) ROTATING FIREWALL PORT", actor if actor else 'System')

    services = db.get_all_services()
    active_unifi_services = [
        s for s in services
        if s['enabled'] and routing.get_routing_mode(s) == 'unifi'
    ]

    if not active_unifi_services:
        logger.info("No active UniFi services. Skipping rotation.")
        return {"error": "No active services"}

    new_port = generate_random_port()
    logger.info("New Port: %s", new_port)

    with unifi_session_context() as (unifi_session, unifi_base_url):
        if not toggle_unifi(True, new_port, session=unifi_session, base_url=unifi_base_url):
            return {"error": "Failed to update UniFi firewall"}

        origin_rule_name = get_setting("ORIGIN_RULE_NAME", required=False) or "Service Rotation"
        ruleset_data = cf_request("GET", "rulesets/phases/http_request_origin/entrypoint")
        if ruleset_data:
            rules = ruleset_data.get('result', {}).get('rules', [])
            target_rule = next((r for r in rules if r.get('description') == origin_rule_name), None)
            ruleset_id = ruleset_data.get('result', {}).get('id')

            if target_rule:
                update_data = {
                    "expression": target_rule['expression'],
                    "description": origin_rule_name,
                    "action": target_rule['action'],
                    "action_parameters": target_rule['action_parameters'],
                    "enabled": True,
                }
                if 'origin' not in update_data['action_parameters']:
                    update_data['action_parameters']['origin'] = {}
                update_data['action_parameters']['origin']['port'] = new_port

                cf_request("PATCH", f"rulesets/{ruleset_id}/rules/{target_rule['id']}", update_data)
                logger.info("Updated Origin Rule port to %s", new_port)
            else:
                logger.warning("Origin Rule not found, skipping Cloudflare update")

        for service in active_unifi_services:
            db.update_service_status(service['id'], True, service['current_hostname'], new_port)

        sync_unifi_groups(session=unifi_session, base_url=unifi_base_url)

    logger.info("Firewall port rotated successfully.")
    return {"success": True, "port": new_port}

def turn_on_service(service_id, force=False, actor=None, preferred_port=None, quiet=False, skip_unifi=False, skip_transport=False):
    """Turn on a specific service. Acquires _service_ops_lock before reading DB state."""
    with _service_ops_lock:
        service = db.get_service(service_id)
        if not service:
            return {"error": "Service not found"}
        return _turn_on_service_inner(
            service,
            force=force,
            actor=actor,
            preferred_port=preferred_port,
            quiet=quiet,
            skip_unifi=skip_unifi or skip_transport,
            skip_transport=skip_transport,
        )

def _turn_on_service_inner(service, force=False, actor=None, preferred_port=None, quiet=False, skip_unifi=False, skip_transport=False):
    service_id = service['id']
    if not actor:
        if has_request_context() and hasattr(g, 'actor'):
            actor = g.actor
        else:
            actor = "Background Task"

    if service.get('enabled') and not force:
        logger.info("(%s) %s is already online. Ignoring request.", actor, service['name'])
        response = {
            "message": f"{service['name']} is already online",
            "url": f"https://{service.get('current_hostname')}",
            "port": service.get('current_port'),
        }
        if service.get('show_regex', 1):
            domain_root = get_setting("DOMAIN_ROOT")
            response["regex"] = _build_service_regex(service, domain_root)
        return response

    if not quiet:
        logger.info("(%s) ENABLING %s", actor, service['name'])

    routing_mode = routing.get_routing_mode(service)
    logger.info("Routing Mode: %s", routing_mode.upper())

    # Only reuse ports across services sharing the same routing mode
    all_services = db.get_all_services()
    active_service_ports = set()
    active_service_with_port = None

    for other_service in all_services:
        if (
            other_service['id'] != service_id
            and other_service['enabled']
            and routing.get_routing_mode(other_service) == routing_mode
        ):
            port = other_service.get('current_port')
            if port:
                active_service_ports.add(port)
                if active_service_with_port is None:
                    active_service_with_port = other_service

    if len(active_service_ports) > 1:
        logger.warning("Multiple different ports detected across active %s services: %s", routing_mode, active_service_ports)

    if preferred_port:
        active_service_port = preferred_port
    elif active_service_with_port:
        active_service_port = active_service_with_port['current_port']
    else:
        active_service_port = generate_random_port()

    random_port = active_service_port

    # Validate core prerequisites BEFORE mutating external firewall/VPS state
    domain_root = (get_setting("DOMAIN_ROOT") or "").strip()
    if not domain_root:
        return {"error": "DOMAIN_ROOT not configured"}

    r = get_redis()
    if not r:
        return {"error": "Redis connection failed"}

    if routing_mode == 'vps':
        public_ip = (get_setting('VPS_HOST') or '').strip()
        if not public_ip:
            return {"error": "VPS_HOST not configured"}
        proxied = False
    else:
        public_ip = get_public_ip()
        if not public_ip or public_ip == "Unknown":
            return {"error": "Could not determine public IP address"}
        proxied = True

    opened_unifi_firewall = False
    started_vps_transport = False
    created_dns_record_id = None

    def _rollback(unifi_sess=None, unifi_url=None):
        if created_dns_record_id:
            try:
                cf_request("DELETE", f"dns_records/{created_dns_record_id}")
            except Exception as e:
                logger.warning("Failed to rollback DNS record: %s", e)
        if opened_unifi_firewall:
            logger.warning("Rolling back newly opened UniFi firewall port.")
            try:
                toggle_unifi(False, session=unifi_sess, base_url=unifi_url)
            except Exception as e:
                logger.warning("Failed to rollback UniFi firewall: %s", e)
        if started_vps_transport:
            logger.warning("Rolling back newly started VPS forwarding / WireGuard.")
            try:
                routing.VPSManager.cleanup_port_forward(443)
            except Exception as e:
                logger.warning("Failed to rollback VPS forwarding: %s", e)
            try:
                routing.WireGuardManager.down()
            except Exception as e:
                logger.warning("Failed to rollback WireGuard: %s", e)

    # === FIREWALL & ROUTING SETUP ===
    unifi_ctx = unifi_session_context() if (routing_mode == 'unifi' and not skip_unifi) else None
    unifi_session = None
    unifi_base_url = None

    try:
        if unifi_ctx is not None:
            unifi_session, unifi_base_url = unifi_ctx.__enter__()
            if not active_service_with_port or force:
                if toggle_unifi(True, active_service_port, session=unifi_session, base_url=unifi_base_url):
                    if not active_service_with_port:
                        opened_unifi_firewall = True
                else:
                    return {"error": "Failed to enable UniFi firewall rule"}

        elif routing_mode == 'vps' and not skip_transport:
            wg_client_addr = get_setting('WG_CLIENT_ADDRESS')
            if not wg_client_addr:
                return {"error": "WG_CLIENT_ADDRESS not configured"}

            logger.info("Setting up WireGuard Connection...")
            success, msg = routing.WireGuardManager.up()
            if not success:
                logger.error("WireGuard setup failed: %s", msg)
                return {"error": "WireGuard tunnel setup failed. Check server logs for details."}
            started_vps_transport = not bool(active_service_with_port)

            logger.info("Configuring VPS Port Forwarding...")
            local_ip = wg_client_addr.split('/')[0]
            try:
                routing.VPSManager.forward_port(443, local_ip, random_port)
            except Exception as e:
                logger.error("VPS configuration failed: %s", e)
                _rollback()
                return {"error": "VPS port forwarding configuration failed."}

        if service.get('random_suffix', 1):
            random_part = ''.join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(8))
            new_subdomain = f"{service['subdomain_prefix']}-{random_part}"
        else:
            new_subdomain = service['subdomain_prefix']

        full_hostname = f"{new_subdomain}.{domain_root}"

        logger.info("Creating/Updating DNS Record for %s...", full_hostname)
        existing_records = cf_request("GET", "dns_records", params={"type": "A", "name": full_hostname})
        dns_data = {"type": "A", "name": new_subdomain, "content": public_ip, "ttl": 1, "proxied": proxied}

        if existing_records and existing_records.get('result'):
            record_id = existing_records['result'][0]['id']
            result = cf_request("PUT", f"dns_records/{record_id}", dns_data)
        else:
            result = cf_request("POST", "dns_records", dns_data)
            if result and result.get('result', {}).get('id'):
                created_dns_record_id = result['result']['id']

        if not result:
            _rollback(unifi_session, unifi_base_url)
            return {"error": "Failed to create DNS record"}

        if routing_mode == 'unifi':
            logger.info("Updating Origin Rule...")
            origin_rule_name = get_setting("ORIGIN_RULE_NAME", required=False) or "Service Rotation"
            active_hostnames = [
                s['current_hostname']
                for s in all_services
                if s['enabled'] and s['current_hostname'] and routing.get_routing_mode(s) == 'unifi'
            ]
            if full_hostname not in active_hostnames:
                active_hostnames.append(full_hostname)

            host_list = " ".join(f'"{h}"' for h in active_hostnames)
            new_expression = f"http.host in {{{host_list}}}"

            ruleset_data = cf_request("GET", "rulesets/phases/http_request_origin/entrypoint")
            if ruleset_data:
                rules = ruleset_data.get('result', {}).get('rules', [])
                target_rule = next((r for r in rules if r.get('description') == origin_rule_name), None)
                ruleset_id = ruleset_data.get('result', {}).get('id')

                if target_rule:
                    update_data = {
                        "expression": new_expression,
                        "description": origin_rule_name,
                        "action": target_rule['action'],
                        "action_parameters": target_rule['action_parameters'],
                        "enabled": True,
                    }
                    if 'origin' not in update_data['action_parameters']:
                        update_data['action_parameters']['origin'] = {}
                    update_data['action_parameters']['origin']['port'] = random_port
                    cf_request("PATCH", f"rulesets/{ruleset_id}/rules/{target_rule['id']}", update_data)
                else:
                    new_rule_data = {
                        "expression": new_expression,
                        "description": origin_rule_name,
                        "action": "route",
                        "action_parameters": {"origin": {"port": random_port}},
                        "enabled": True,
                    }
                    cf_request("PUT", f"rulesets/{ruleset_id}", {"rules": rules + [new_rule_data]})

        if service.get('random_suffix', 1):
            records = cf_request("GET", "dns_records", params={"type": "A", "name_contains": f"{service['subdomain_prefix']}-"})
            if records:
                for record in records.get('result', []):
                    if should_delete_dns_record(record['name'], service['subdomain_prefix'], full_hostname):
                        cf_request("DELETE", f"dns_records/{record['id']}")

        logger.info("Updating Traefik...")
        r = get_redis()
        if not r:
            _rollback(unifi_session, unifi_base_url)
            return {"error": "Redis connection failed"}

        router_name = service['router_name']
        service_name = service['service_name']
        target_url = service['target_url']

        r.set(f"traefik/http/routers/{router_name}/rule", f"Host(`{full_hostname}`)")
        r.set(f"traefik/http/routers/{router_name}/service", service_name)
        r.set(f"traefik/http/routers/{router_name}/entryPoints/0", "https")
        r.set(f"traefik/http/routers/{router_name}/tls/certResolver", "main")
        r.set(f"traefik/http/services/{service_name}/loadbalancer/servers/0/url", target_url)

        db.update_service_status(service_id, True, full_hostname, random_port)
        with _cache_lock:
            is_healthy = HEALTH_STATUS_CACHE.get(service_id, True)
        mqtt_manager.publish_state(service_id, True, healthy=is_healthy)

        if routing_mode == 'unifi' and not skip_unifi:
            sync_unifi_groups(session=unifi_session, base_url=unifi_base_url)
            time.sleep(1)
            port_check = check_port_open(random_port, session=unifi_session, base_url=unifi_base_url)
            port_open = port_check.get("open")
            port_status = "verified" if port_open is True else ("unknown" if port_open is None else "unverified")
        elif routing_mode == 'unifi' and skip_unifi:
            port_status = "verified"
        else:
            port_status = "assumed_open"

        logger.info("SUCCESS! %s live at: https://%s (Port: %s)", service['name'], full_hostname, random_port)

        response = {
            "message": f"{service['name']} enabled successfully",
            "url": f"https://{full_hostname}",
            "port": random_port,
            "port_status": port_status,
        }
        if service.get('show_regex', 1):
            response["regex"] = _build_service_regex(service, domain_root)
        return response
    finally:
        if unifi_ctx is not None:
            unifi_ctx.__exit__(None, None, None)

def rotate_service(service_id, actor=None):
    """Rotate URL for a service (turn off then on) atomically while preserving the port."""
    with _service_ops_lock:
        service = db.get_service(service_id)
        if not service:
            return {"error": "Service not found"}
        if not service['enabled']:
            return {"error": "Service is not currently enabled"}

        current_port = service.get('current_port')
        logger.info("(%s) ROTATING %s URL (preserving port %s)", actor if actor else 'System', service['name'], current_port)

        off_result = _turn_off_service_inner(service, actor=actor, quiet=True, skip_unifi=True, skip_transport=True)
        if "error" in off_result:
            return off_result

        refreshed = db.get_service(service_id)
        if not refreshed:
            return {"error": "Service not found"}
        return _turn_on_service_inner(
            refreshed,
            actor=actor,
            preferred_port=current_port,
            quiet=True,
            skip_unifi=True,
            skip_transport=True,
        )

# Legacy functions for backward compatibility with CLI
# Removed cmd_off and cmd_on as they are no longer supported

# ================= API / MAIN =================
app = Flask(__name__)

# Trust X-Forwarded-* headers from reverse proxy (e.g., Traefik) for accurate client IP rate limiting
try:
    _trusted_proxies = int(os.environ.get("TRUSTED_PROXY_COUNT", "1"))
except ValueError:
    _trusted_proxies = 1
if _trusted_proxies > 0:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=_trusted_proxies, x_proto=_trusted_proxies, x_host=_trusted_proxies)

# CSRF Protection
app.config['WTF_CSRF_CHECK_DEFAULT'] = False # We will manually check to exempt API keys
csrf = CSRFProtect(app)

# Session security configuration
app.config['MAX_CONTENT_LENGTH'] = 2 * 1024 * 1024  # 2 MB upload cap
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=24)
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
# SESSION_COOKIE_SECURE enabled by default when not in debug mode (override with SESSION_COOKIE_SECURE=0 for HTTP LAN)
_cookie_secure_env = os.environ.get('SESSION_COOKIE_SECURE')
if _cookie_secure_env is not None:
    app.config['SESSION_COOKIE_SECURE'] = _cookie_secure_env.strip().lower() not in ('0', 'false', 'no')
elif not app.debug:
    app.config['SESSION_COOKIE_SECURE'] = True

@app.before_request
def start_request_timer():
    """Record request start time and assign a request ID for logging."""
    g._request_start_time = time.monotonic()
    g.request_id = uuid.uuid4().hex[:8]

@app.before_request
def check_csrf_protection():
    """Enforce CSRF protection globally, exempting only /api/* requests with a VALID X-API-Key."""
    if not app.config.get('WTF_CSRF_ENABLED', True):
        return
    if request.method in ["POST", "PUT", "PATCH", "DELETE"]:
        if request.path.startswith('/api/'):
            api_key = (request.headers.get('X-API-Key') or '').strip()
            if api_key:
                key_hash = hashlib.sha256(api_key.encode()).hexdigest()
                if db.get_api_key_by_hash(key_hash):
                    return
        csrf.protect()

@app.after_request
def add_security_headers(response):
    """Add security headers to all responses."""
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
    if request.is_secure:
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    # CSP: restrict all resource origins strictly to self
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "connect-src 'self'; "
        "frame-ancestors 'none'"
    )
    return response

@app.after_request
def log_request(response):
    """Log every request with status code and add X-Request-ID header."""
    request_id = getattr(g, "request_id", None)
    if request_id:
        response.headers["X-Request-ID"] = request_id
    if not request.path.startswith('/static'):
        duration = time.monotonic() - getattr(g, '_request_start_time', time.monotonic())
        log_level = logging.WARNING if response.status_code >= 400 else logging.INFO
        logger.log(
            log_level,
            "%s %s -> %s (%.3fs)",
            request.method,
            request.path,
            response.status_code,
            duration,
        )
    return response

# Derive domain-separated Flask session signing key (separate from DB Fernet key)
app.secret_key = get_session_secret_key(DATA_DIR)

# Track application startup time for initial setup window
STARTUP_TIME = time.time()
# Parse and validate SETUP_WINDOW_SECONDS (default 5 minutes, min 60s, max 1 hour)
try:
    SETUP_WINDOW_SECONDS = int(os.environ.get('SETUP_WINDOW_SECONDS', '300'))
    if SETUP_WINDOW_SECONDS < 60 or SETUP_WINDOW_SECONDS > 3600:
        logger.warning("%s", f"⚠️ SETUP_WINDOW_SECONDS={SETUP_WINDOW_SECONDS} is outside recommended range (60-3600). Using default 300.")
        SETUP_WINDOW_SECONDS = 300
except ValueError:
    logger.warning("%s", "⚠️ Invalid SETUP_WINDOW_SECONDS value. Using default 300.")
    SETUP_WINDOW_SECONDS = 300

def is_in_setup_window():
    """Check if we're still in the setup window after startup."""
    return (time.time() - STARTUP_TIME) < SETUP_WINDOW_SECONDS

# Flask-Login setup
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

# Custom unauthorized handler
@login_manager.unauthorized_handler
def unauthorized():
    # During setup window with no users, redirect to login without message
    if db.count_users() == 0 and is_in_setup_window():
        return redirect(url_for('login'))
    # Otherwise show the default message
    flash('Please log in to access this page.', 'warning')
    return redirect(url_for('login'))

class User(UserMixin):
    def __init__(self, user_id, username, has_2fa=False):
        self.id = user_id
        self.username = username
        self.has_2fa = has_2fa

@login_manager.user_loader
def load_user(user_id):
    user = db.get_user(int(user_id))
    if user:
        return User(user['id'], user['username'], has_2fa=bool(user.get('totp_secret')))
    return None

# API Key authentication support
def api_key_or_login_required(f):
    """Decorator that allows either API key or session-based authentication."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        api_key = request.headers.get('X-API-Key')
        if api_key is not None:
            api_key = api_key.strip()
            if not api_key:
                return jsonify({"error": "Invalid API key"}), 401

            key_hash = hashlib.sha256(api_key.encode()).hexdigest()
            key_data = db.get_api_key_by_hash(key_hash)
            if key_data:
                db.update_api_key_last_used(key_hash)
                g.actor = f"API Key: {key_data['name']}"
                return f(*args, **kwargs)

            if not check_rate_limit_redis("apikey_fail", request.remote_addr, limit=20, window=60):
                return jsonify({"error": "Too many invalid API key attempts. Please wait a minute."}), 429
            return jsonify({"error": "Invalid API key"}), 401

        if current_user.is_authenticated:
            g.actor = f"User: {current_user.username}"
            return f(*args, **kwargs)

        if request.path.startswith('/api/'):
            return jsonify({"error": "Authentication required. Provide X-API-Key header or log in."}), 401
        return login_manager.unauthorized()

    return decorated_function

# ================= AUTHENTICATION =================
RP_ID = os.environ.get("RP_ID", "localhost")
RP_NAME = "RouteGhost"
ORIGIN = os.environ.get("ORIGIN", f"http://{RP_ID}:5001")

def get_expected_origin():
    """
    Get the expected origin for WebAuthn operations.
    For development, dynamically determine based on request to support localhost/127.0.0.1/0.0.0.0.
    For production with ORIGIN set, use the configured ORIGIN.
    """
    # If ORIGIN is explicitly set via environment variable (not default), use it
    if 'ORIGIN' in os.environ:
        return ORIGIN
    
    # For development (default config), dynamically determine origin from request
    # This allows localhost, 127.0.0.1, and other local addresses to work
    if has_request_context():
        scheme = request.scheme  # http or https
        host = request.host      # includes hostname and port
        return f"{scheme}://{host}"
    
    # Fallback to configured ORIGIN
    return ORIGIN

def get_expected_rp_id():
    """
    Get the expected RP ID for WebAuthn operations.
    For development with localhost-like addresses, use the hostname without port.
    """
    # If RP_ID is explicitly set via environment variable (not default), use it
    if 'RP_ID' in os.environ:
        return RP_ID
    
    # For development (default config), extract hostname from request
    # This supports localhost, 127.0.0.1, etc.
    if has_request_context():
        host = request.host
        # Use urlparse for robust hostname extraction that handles IPv6
        # request.host includes port, so we need to parse it properly
        # For IPv6: [::1]:5000 -> ::1
        # For IPv4: 127.0.0.1:5000 -> 127.0.0.1
        # For hostname: localhost:5000 -> localhost
        if host.startswith('['):
            # IPv6 address with brackets
            hostname = host.split(']')[0][1:]  # Remove brackets
        else:
            # IPv4 or hostname
            hostname = host.split(':')[0]
        # For development, accept localhost-like addresses
        # WebAuthn treats localhost, 127.0.0.1, and [::1] as secure contexts
        return hostname
    
    # Fallback to configured RP_ID
    return RP_ID

# Web UI Routes
@app.route('/login', methods=['GET'])
def login():
    # Check if this is initial setup (no users exist)
    is_setup = db.count_users() == 0
    
    # Check if we're in the setup window
    in_setup_window = is_in_setup_window() if is_setup else False
    
    # If setup required but window expired, show warning
    setup_expired = is_setup and not in_setup_window
    
    return render_template('login.html', 
                          is_setup=is_setup, 
                          in_setup_window=in_setup_window,
                          setup_expired=setup_expired)

@app.route('/logout', methods=['POST'])
@login_required
def logout():
    logout_user()
    session.clear()
    flash('Logged out successfully', 'success')
    return redirect(url_for('login'))

@app.context_processor
def inject_version():
    return dict(version=get_version())

# WebAuthn routes
@app.route('/auth/register/begin', methods=['POST'])
def register_begin():
    # Registration is ONLY allowed during initial setup when zero users exist
    user_count = db.count_users()
    if user_count > 0:
        return jsonify({"error": "Registration is closed."}), 403
    if not is_in_setup_window():
        return jsonify({"error": "Setup window expired. Please restart the application."}), 410
    
    # Rate limit: 10 attempts per minute per IP for WebAuthn
    if not check_webauthn_rate_limit(request.remote_addr):
        return jsonify({"error": "Too many attempts. Please try again later."}), 429
    
    data = request.get_json(silent=True) or {}
    username = (data.get('username') or '').strip()

    if not username or not re.match(r'^[a-zA-Z0-9._-]{1,64}$', username):
        return jsonify({"error": "Username must be 1-64 characters (letters, numbers, ., _, -)"}), 400

    # Use deterministic user handle consistent with add_passkey_begin ("1" for initial admin)
    user_id_bytes = b"1"
    
    # Get dynamic RP_ID and origin for this request
    rp_id = get_expected_rp_id()
    origin = get_expected_origin()
    
    # Generate registration options
    registration_options = generate_registration_options(
        rp_id=rp_id,
        rp_name=RP_NAME,
        user_id=user_id_bytes,
        user_name=username,
        user_display_name=username,
        authenticator_selection=AuthenticatorSelectionCriteria(
            authenticator_attachment=AuthenticatorAttachment.PLATFORM,
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.PREFERRED
        ),
        supported_pub_key_algs=[
            COSEAlgorithmIdentifier.ECDSA_SHA_256,
            COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256,
        ]
    )
    
    # Store challenge, username, and context in session for verification
    session['registration_challenge'] = registration_options.challenge.hex()
    session['registration_username'] = username
    session['registration_rp_id'] = rp_id
    session['registration_origin'] = origin
    
    # Convert to JSON-serializable format
    options_json = options_to_json(registration_options)
    return jsonify(json.loads(options_json))

@app.route('/auth/register/complete', methods=['POST'])
def register_complete():
    # Block registration if a user already exists or setup window expired
    if db.count_users() > 0:
        return jsonify({"error": "Registration is closed."}), 403
    if not is_in_setup_window():
        return jsonify({"error": "Setup window expired. Please restart the application."}), 410
    if not check_webauthn_rate_limit(request.remote_addr):
        return jsonify({"error": "Too many attempts. Please try again later."}), 429

    data = request.get_json(silent=True) or {}
    credential = data.get('credential')
    
    if not credential:
        return jsonify({"error": "Credential required"}), 400
    
    challenge = session.get('registration_challenge')
    username = session.get('registration_username')
    rp_id = session.get('registration_rp_id')
    origin = session.get('registration_origin')
    
    if not challenge or not username or not rp_id or not origin:
        # Log what's missing for debugging (server-side only)
        missing = []
        if not challenge:
            missing.append('challenge')
        if not username:
            missing.append('username')
        if not rp_id:
            missing.append('rp_id')
        if not origin:
            missing.append('origin')
        logger.warning("Registration failed: Missing session data: %s", ', '.join(missing))
        # Return generic error to client
        return jsonify({"error": "Invalid or expired session. Please try again."}), 400
    
    try:
        # Verify the registration response
        verification = verify_registration_response(
            credential=credential,
            expected_challenge=bytes.fromhex(challenge),
            expected_rp_id=rp_id,
            expected_origin=origin,
        )
        
        # Atomically ensure no user was created concurrently before inserting
        with _auth_lock:
            if db.count_users() > 0:
                return jsonify({"error": "Registration is closed."}), 403
            user_id = db.add_user(username)
            db.add_credential(
                user_id=user_id,
                credential_id=verification.credential_id.hex(),
                public_key=verification.credential_public_key.hex()
            )
        
        # Log the user in
        user = db.get_user(user_id)
        login_user(User(user['id'], user['username']))
        
        # Clear session
        session.pop('registration_challenge', None)
        session.pop('registration_username', None)
        session.pop('registration_rp_id', None)
        session.pop('registration_origin', None)
        
        return jsonify({"success": True})
        
    except Exception as e:
        logger.warning("WebAuthn registration verification failed: %s", e)
        # Clear session on error
        session.pop('registration_challenge', None)
        session.pop('registration_username', None)
        session.pop('registration_rp_id', None)
        session.pop('registration_origin', None)
        return jsonify({"error": "Passkey registration verification failed."}), 400

@app.route('/auth/login/begin', methods=['POST'])
def login_begin():
    data = request.get_json(silent=True) or {}
    username = data.get('username')
    
    if not username:
        return jsonify({"error": "Username required"}), 400
    
    # Rate limit: 10 attempts per minute per IP for WebAuthn
    if not check_webauthn_rate_limit(request.remote_addr):
        return jsonify({"error": "Too many attempts. Please try again later."}), 429
    
    # Check if user exists
    user = db.get_user_by_username(username)
    if not user:
        return jsonify({"error": "Authentication failed"}), 400
    
    # Get user credentials
    credentials = db.get_credentials_for_user(user['id'])
    if not credentials:
        return jsonify({"error": "Authentication failed"}), 400
    
    # Get dynamic RP_ID and origin for this request
    rp_id = get_expected_rp_id()
    origin = get_expected_origin()
    
    # Generate authentication options
    allow_credentials = [
        PublicKeyCredentialDescriptor(id=bytes.fromhex(cred['credential_id']))
        for cred in credentials
    ]
    
    authentication_options = generate_authentication_options(
        rp_id=rp_id,
        allow_credentials=allow_credentials,
        user_verification=UserVerificationRequirement.PREFERRED
    )
    
    # Store challenge, user_id, and context in session for verification
    session['authentication_challenge'] = authentication_options.challenge.hex()
    session['authentication_user_id'] = user['id']
    session['authentication_rp_id'] = rp_id
    session['authentication_origin'] = origin
    
    # Convert to JSON-serializable format
    options_json = options_to_json(authentication_options)
    return jsonify(json.loads(options_json))

@app.route('/auth/login/complete', methods=['POST'])
def login_complete():
    if not check_webauthn_rate_limit(request.remote_addr):
        return jsonify({"error": "Too many attempts. Please try again later."}), 429

    data = request.get_json(silent=True) or {}
    credential = data.get('credential')
    
    if not credential:
        return jsonify({"error": "Credential required"}), 400
    
    challenge = session.get('authentication_challenge')
    user_id = session.get('authentication_user_id')
    rp_id = session.get('authentication_rp_id')
    origin = session.get('authentication_origin')
    
    if not challenge or not user_id or not rp_id or not origin:
        # Log what's missing for debugging (server-side only)
        missing = []
        if not challenge:
            missing.append('challenge')
        if not user_id:
            missing.append('user_id')
        if not rp_id:
            missing.append('rp_id')
        if not origin:
            missing.append('origin')
        logger.warning("Authentication failed: Missing session data: %s", ', '.join(missing))
        # Return generic error to client
        return jsonify({"error": "Invalid or expired session. Please try again."}), 400
    
    try:
        # Convert credential ID from base64 URL-safe to hex to match database storage
        # The credential['rawId'] is base64 URL-safe encoded
        cred_id_base64 = credential.get('rawId', '')
        # Decode using urlsafe_b64decode which handles padding automatically
        cred_id_bytes = base64.urlsafe_b64decode(cred_id_base64 + '==')  # Add padding for safety
        cred_id_hex = cred_id_bytes.hex()
        
        # Get credential from database
        db_credential = db.get_credential_by_id(cred_id_hex)
        
        if not db_credential or db_credential['user_id'] != user_id:
            logger.warning("Credential lookup failed for user_id=%s", user_id)
            session.pop('authentication_challenge', None)
            session.pop('authentication_user_id', None)
            session.pop('authentication_rp_id', None)
            session.pop('authentication_origin', None)
            return jsonify({"error": "Invalid credential"}), 400
        
        # Verify the authentication response
        verification = verify_authentication_response(
            credential=credential,
            expected_challenge=bytes.fromhex(challenge),
            expected_rp_id=rp_id,
            expected_origin=origin,
            credential_public_key=bytes.fromhex(db_credential['public_key']),
            credential_current_sign_count=db_credential['sign_count']
        )
        
        # Update sign count using the hex credential ID
        db.update_credential_sign_count(cred_id_hex, verification.new_sign_count)
        
        # Log the user in
        user = db.get_user(user_id)
        login_user(User(user['id'], user['username']))
        
        # Clear session
        session.pop('authentication_challenge', None)
        session.pop('authentication_user_id', None)
        session.pop('authentication_rp_id', None)
        session.pop('authentication_origin', None)
        
        return jsonify({"success": True})
        
    except Exception as e:
        logger.warning("WebAuthn authentication verification failed: %s", e)
        # Clear session on error
        session.pop('authentication_challenge', None)
        session.pop('authentication_user_id', None)
        session.pop('authentication_rp_id', None)
        session.pop('authentication_origin', None)
        return jsonify({"error": "Passkey authentication failed."}), 400

@app.route('/auth/login/password', methods=['POST'])
def login_password():
    """Handle username/password login."""
    # Check rate limit (5 attempts per minute, Redis-backed with in-memory fallback)
    if not check_rate_limit_redis("login", request.remote_addr):
        return jsonify({"error": "Too many login attempts. Please try again in a minute."}), 429

    data = request.get_json(silent=True) or request.form
    username = data.get('username')
    password = data.get('password')
    
    if not username or not password:
        return jsonify({"error": "Username and password required"}), 400
        
    user = db.get_user_by_username(username)
    if not user:
        return jsonify({"error": "Invalid credentials"}), 401
        
    pwhash = user.get('password_hash')
    if not pwhash or not check_password_hash(pwhash, password):
        return jsonify({"error": "Invalid credentials"}), 401
        
    # Check if 2FA is enabled (fail closed if TOTP library unavailable or secret cannot be decrypted)
    if user.get('totp_decrypt_error'):
        logger.error("Refusing login for user '%s': TOTP secret could not be decrypted.", user['username'])
        return jsonify({"error": "Two-Factor Authentication verification is temporarily unavailable. Check server encryption key."}), 503

    if user.get('totp_secret'):
        if not pyotp:
            logger.error("Refusing login for user '%s': 2FA enabled but pyotp is unavailable.", user['username'])
            return jsonify({"error": "Two-Factor Authentication support is unavailable on the server."}), 503
        session['pre_2fa_user_id'] = user['id']
        session['pre_2fa_expires_at'] = time.time() + 300
        return jsonify({"require_2fa": True})

    login_user(User(user['id'], user['username'], has_2fa=False))

    # Advise setup if not enabled
    return jsonify({"success": True, "setup_2fa": True})

@app.before_request
def check_2fa_enforcement():
    """Enforce 2FA globally if enabled (including session-authenticated /api/* calls)."""
    if current_user.is_authenticated:
        if request.path.startswith('/static') or \
           request.path.startswith('/auth') or \
           request.path.startswith('/redir/') or \
           request.path in ('/logout', '/settings', '/healthz'):
            return

        api_key = (request.headers.get('X-API-Key') or '').strip()
        if request.path.startswith('/api') and api_key:
            key_hash = hashlib.sha256(api_key.encode()).hexdigest()
            if db.get_api_key_by_hash(key_hash):
                return

        enforce = db.get_setting('ENFORCE_2FA') == '1'
        if enforce and not getattr(current_user, 'has_2fa', False):
            if request.path.startswith('/api'):
                return jsonify({"error": "Two-Factor Authentication is enforced globally. Please set it up in Settings."}), 403
            flash('⚠️ Two-Factor Authentication is enforced globally. Please set it up immediately to continue.', 'error')
            return redirect(url_for('settings'))

_used_totp_steps = {}

@app.route('/auth/login/2fa', methods=['POST'])
def login_2fa():
    """Verify 2FA code after password check."""
    if not pyotp:
        return jsonify({"error": "2FA support not available"}), 501

    user_id = session.get('pre_2fa_user_id')
    expires_at = session.get('pre_2fa_expires_at')
    if not user_id or (expires_at is not None and time.time() > expires_at):
        session.pop('pre_2fa_user_id', None)
        session.pop('pre_2fa_expires_at', None)
        return jsonify({"error": "Session expired, please login again"}), 400

    # Rate limit: 5 attempts per 5 minutes per user
    if not check_2fa_rate_limit(str(user_id)):
        return jsonify({"error": "Too many 2FA attempts. Please wait 5 minutes before trying again."}), 429

    data = request.get_json(silent=True) or request.form
    code = (data.get('code') or '').strip()

    if not code:
        return jsonify({"error": "Code required"}), 400

    user = db.get_user(user_id)
    if not user or not user.get('totp_secret'):
        return jsonify({"error": "User invalid"}), 400

    totp = pyotp.TOTP(user['totp_secret'])
    current_step = int(time.time() // 30)
    if totp.verify(code):
        with _auth_lock:
            if _used_totp_steps.get(user['id']) == current_step:
                return jsonify({"error": "This authentication code has already been used. Wait for the next code."}), 400
            _used_totp_steps[user['id']] = current_step
        r = get_redis()
        if r:
            try:
                r.delete(f"rate_limit:2fa:{user_id}")
            except redis.RedisError:
                pass
        login_user(User(user['id'], user['username'], has_2fa=True))
        session.pop('pre_2fa_user_id', None)
        session.pop('pre_2fa_expires_at', None)
        return jsonify({"success": True})

    # Check Recovery Codes
    unused_codes = db.get_unused_recovery_codes(user['id'])
    for rc in unused_codes:
        if check_password_hash(rc['code_hash'], code):
            db.mark_recovery_code_used(rc['id'])
            login_user(User(user['id'], user['username'], has_2fa=True))
            session.pop('pre_2fa_user_id', None)
            session.pop('pre_2fa_expires_at', None)
            return jsonify({"success": True, "message": "Logged in with recovery code"})

    return jsonify({"error": "Invalid authentication code"}), 400

@app.route('/auth/password/change', methods=['POST'])
@login_required
def change_password():
    """Change password for the current user. Requires current_password if one is already set."""
    data = request.get_json(silent=True) or request.form
    new_password = data.get('new_password')
    current_password = data.get('current_password')

    user = db.get_user(current_user.id)
    if user and user.get('password_hash'):
        if not current_password:
            return jsonify({"error": "Current password is required"}), 400
        if not check_password_hash(user['password_hash'], current_password):
            return jsonify({"error": "Current password is incorrect"}), 403
    
    if not new_password:
        return jsonify({"error": "New password required"}), 400
        
    if len(new_password) < 8:
        return jsonify({"error": "Password must be at least 8 characters"}), 400
    
    # Password complexity requirements
    errors = []
    if not re.search(r'[A-Z]', new_password):
        errors.append("at least one uppercase letter")
    if not re.search(r'[a-z]', new_password):
        errors.append("at least one lowercase letter")
    if not re.search(r'[0-9]', new_password):
        errors.append("at least one number")
    if not re.search(r'[!@#$%^&*(),.?\":{}|<>]', new_password):
        errors.append("at least one special character (!@#$%^&*(),.?\":{}|<>)")
    if errors:
        return jsonify({"error": f"Password must contain {', '.join(errors)}"}), 400
        
    pwhash = generate_password_hash(new_password)
    try:
        db.update_user_password(current_user.id, pwhash)
        return jsonify({"success": True, "message": "Password updated successfully"})
    except Exception as e:
        logger.error("Error updating password: %s", e)
        return jsonify({"error": "Failed to update password."}), 500

@app.route('/auth/passkey/add/begin', methods=['POST'])
@login_required
def add_passkey_begin():
    """Begin registration of a new passkey for logged-in user."""
    user = db.get_user(current_user.id)
    
    rp_id = get_expected_rp_id()
    origin = get_expected_origin()
    
    # Get existing credentials to exclude them
    existing_credentials = db.get_credentials_for_user(user['id'])
    exclude_credentials = [
        PublicKeyCredentialDescriptor(id=bytes.fromhex(cred['credential_id']))
        for cred in existing_credentials
    ]
    
    registration_options = generate_registration_options(
        rp_id=rp_id,
        rp_name=RP_NAME,
        user_id=str(user['id']).encode(),
        user_name=user['username'],
        user_display_name=user['username'],
        authenticator_selection=AuthenticatorSelectionCriteria(
            authenticator_attachment=AuthenticatorAttachment.PLATFORM,
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.PREFERRED
        ),
        exclude_credentials=exclude_credentials,
        supported_pub_key_algs=[
            COSEAlgorithmIdentifier.ECDSA_SHA_256,
            COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256,
        ]
    )
    
    session['add_passkey_challenge'] = registration_options.challenge.hex()
    session['add_passkey_rp_id'] = rp_id
    session['add_passkey_origin'] = origin
    
    return jsonify(json.loads(options_to_json(registration_options)))

@app.route('/auth/passkey/add/complete', methods=['POST'])
@login_required
def add_passkey_complete():
    """Complete registration of a new passkey."""
    data = request.get_json(silent=True) or {}
    credential = data.get('credential')
    
    if not credential:
        return jsonify({"error": "Credential required"}), 400
        
    challenge = session.get('add_passkey_challenge')
    rp_id = session.get('add_passkey_rp_id')
    origin = session.get('add_passkey_origin')
    
    if not challenge or not rp_id or not origin:
        return jsonify({"error": "Invalid or expired session"}), 400
        
    try:
        verification = verify_registration_response(
            credential=credential,
            expected_challenge=bytes.fromhex(challenge),
            expected_rp_id=rp_id,
            expected_origin=origin,
        )
        
        db.add_credential(
            user_id=current_user.id,
            credential_id=verification.credential_id.hex(),
            public_key=verification.credential_public_key.hex()
        )
        
        # Clear session
        session.pop('add_passkey_challenge', None)
        session.pop('add_passkey_rp_id', None)
        session.pop('add_passkey_origin', None)
        
        return jsonify({"success": True})
    except Exception as e:
        logger.warning("Failed to add passkey: %s", e)
        session.pop('add_passkey_challenge', None)
        session.pop('add_passkey_rp_id', None)
        session.pop('add_passkey_origin', None)
        return jsonify({"error": "Failed to verify passkey."}), 400

@app.route('/auth/passkey/delete/<credential_id>', methods=['POST'])
@login_required
def delete_passkey(credential_id):
    # Verify ownership
    cred = db.get_credential_by_id(credential_id)
    if not cred or cred['user_id'] != current_user.id:
        return jsonify({"error": "Credential not found or access denied"}), 404

    # Prevent account lockout by blocking deletion of the sole authentication method
    user = db.get_user(current_user.id)
    all_creds = db.get_credentials_for_user(current_user.id)
    if len(all_creds) <= 1 and (not user or not user.get('password_hash')):
        return jsonify({"error": "Cannot delete your only passkey unless a password is set."}), 400

    try:
        db.delete_credential(credential_id)
        return jsonify({"success": True})
    except Exception as e:
        logger.error("Error deleting credential: %s", e)
        return jsonify({"error": "Failed to delete passkey."}), 500

@app.route('/auth/2fa/setup/begin', methods=['POST'])
@login_required
def setup_2fa_begin():
    """Generate TOTP secret and QR code."""
    if not pyotp or not qrcode:
        return jsonify({"error": "2FA libraries not installed"}), 501
        
    # Generate secret
    secret = pyotp.random_base32()
    session['totp_setup_secret'] = secret
    
    # Generate URI
    user = db.get_user(current_user.id)
    uri = pyotp.totp.TOTP(secret).provisioning_uri(name=user['username'], issuer_name="RouteGhost")
    
    # Generate QR Code
    img = qrcode.make(uri)
    buffered = BytesIO()
    img.save(buffered, format="PNG")
    img_str = base64.b64encode(buffered.getvalue()).decode()
    
    return jsonify({
        "secret": secret,
        "qr_code": f"data:image/png;base64,{img_str}"
    })

@app.route('/auth/2fa/setup/complete', methods=['POST'])
@login_required
def setup_2fa_complete():
    """Verify and save TOTP secret."""
    if not pyotp:
        return jsonify({"error": "2FA support not available"}), 501
        
    data = request.get_json(silent=True) or {}
    code = data.get('code')
    secret = session.get('totp_setup_secret')
    
    if not code or not secret:
        return jsonify({"error": "Invalid request"}), 400
        
    totp = pyotp.TOTP(secret)
    if totp.verify(code):
        db.update_user_totp(current_user.id, secret)
        session.pop('totp_setup_secret', None)
        return jsonify({"success": True})
    
    return jsonify({"error": "Invalid code"}), 400

@app.route('/auth/2fa/disable', methods=['POST'])
@login_required
def disable_2fa():
    """Disable 2FA for current user. Requires password verification."""
    data = request.get_json(silent=True) or request.form
    password = data.get('password')
    
    if not password:
        return jsonify({"error": "Password required to disable 2FA"}), 400
    
    user = db.get_user(current_user.id)
    if not user or not user.get('password_hash'):
        return jsonify({"error": "User account invalid"}), 400
    
    if not check_password_hash(user['password_hash'], password):
        return jsonify({"error": "Incorrect password"}), 403
    
    db.update_user_totp(current_user.id, None)
    return jsonify({"success": True})

@app.route('/auth/2fa/recovery-codes/generate', methods=['POST'])
@login_required
def generate_recovery_codes():
    """Generate new recovery codes."""
    # Delete existing codes
    db.delete_all_recovery_codes(current_user.id)
    
    codes = []
    # Generate 10 codes, 16 chars hex (~64 bits entropy each)
    for _ in range(10):
        code = secrets.token_hex(8)
        codes.append(code)
        # Hash and store
        db.add_recovery_code(current_user.id, generate_password_hash(code))
    
    return jsonify({"codes": codes})

@app.route('/')
def index():
    # Allow access during setup window if no users exist
    if db.count_users() == 0 and is_in_setup_window():
        return redirect(url_for('login'))
    
    # Otherwise require login
    if not current_user.is_authenticated:
        return login_manager.unauthorized()
    
    # Check if user needs onboarding
    user = db.get_user(current_user.id)
    if user and not user.get('onboarding_completed'):
        return redirect(url_for('onboarding'))
    
    services = db.get_all_services()

    # Inject health status safely under lock
    with _cache_lock:
        health_snapshot = dict(HEALTH_STATUS_CACHE)
    for service in services:
        if service['enabled']:
            service['healthy'] = health_snapshot.get(service['id'], True)

    raw_settings = db.get_all_settings()
    settings = {k: ("" if k in SENSITIVE_SETTINGS else v) for k, v in raw_settings.items()}

    # Get firewall status
    firewall_enabled = True
    rule_info = check_unifi_rule()
    if rule_info and rule_info.get("enabled") is False:
        firewall_enabled = False

    return render_template('index.html', services=services, settings=settings, firewall_enabled=firewall_enabled)

@app.route('/onboarding', methods=['GET'])
@login_required
def onboarding():
    """Show onboarding wizard for new users (never echoing plaintext secrets)."""
    user = db.get_user(current_user.id)
    if user and user.get('onboarding_completed'):
        return redirect(url_for('index'))

    raw_settings = db.get_all_settings()
    configured_secrets = {k for k in SENSITIVE_SETTINGS if raw_settings.get(k)}
    settings = {k: ("" if k in SENSITIVE_SETTINGS else v) for k, v in raw_settings.items()}
    return render_template('onboarding.html', settings=settings, configured_secrets=configured_secrets)

# Whitelist of settings that can be modified via web UI
# This prevents unauthorized modification of internal settings
ALLOWED_USER_SETTINGS = {
    'CF_API_TOKEN', 'CF_ZONE_ID', 'DOMAIN_ROOT', 'ORIGIN_RULE_NAME',
    'REDIS_HOST', 'REDIS_PORT', 'REDIS_PASS',
    'UNIFI_HOST', 'UNIFI_USER', 'UNIFI_PASS', 'UNIFI_RULE_NAME',
    'UNIFI_VERIFY_SSL',
    'FIREWALL_TYPE', 'UNIFI_IP_GROUP_NAME', 'UNIFI_PORT_GROUP_NAME',
    'TRAEFIK_LAN_CIDR',
    'HEALTH_CHECK_INTERVAL', 'HEALTH_CHECK_TIMEOUT',
    'PORT_ROTATION_INTERVAL',
    'DISCORD_WEBHOOK_URL', 'NOTIFY_EVENTS_HEALTH', 'NOTIFY_EVENTS_SYSTEM',
    'ENFORCE_2FA',
    'ROUTING_MODE',
    'VPS_HOST', 'VPS_SSH_USER', 'VPS_SSH_PORT', 'VPS_SSH_KEY',
    'WG_CLIENT_ADDRESS', 'WG_PRIVATE_KEY', 'WG_SERVER_ENDPOINT',
    'WG_SERVER_PUBLIC_KEY', 'WG_ALLOWED_IPS',
    'MQTT_ENABLED', 'MQTT_HOST', 'MQTT_PORT', 'MQTT_USER', 'MQTT_PASS', 'MQTT_TLS', 'MQTT_DISCOVERY_PREFIX',
}

_VALID_ROUTING_MODES = frozenset({'unifi', 'vps', 'global'})

def _validate_setting_value(key, value):
    """Validate critical setting formats before persisting. Returns error string or None."""
    if not value:
        return None
    val = str(value).strip()
    if key == 'WG_CLIENT_ADDRESS' and '/' not in val:
        return f'Error saving {key}: Must be in CIDR format (e.g. 10.0.0.2/24)'
    if key == 'WG_SERVER_ENDPOINT' and ':' not in val:
        return f'Error saving {key}: Must be in IP:Port format'
    if key == 'CF_ZONE_ID' and not _CF_ZONE_ID_RE.match(val):
        return f'Error saving {key}: Must be a 32-character hexadecimal Cloudflare Zone ID'
    if key == 'DOMAIN_ROOT' and not _DOMAIN_ROOT_RE.match(val):
        return f'Error saving {key}: Must be a valid domain name (e.g. example.com)'
    if key == 'UNIFI_HOST' and not _validate_host_str(val):
        return f'Error saving {key}: Must be a valid hostname or IP[:port]'
    return None

def _is_blocked_2fa_disable(key, value):
    """Prevent a user without 2FA from disabling global ENFORCE_2FA."""
    if key == 'ENFORCE_2FA' and str(value) != '1':
        if db.get_setting('ENFORCE_2FA') == '1' and not getattr(current_user, 'has_2fa', False):
            return True
    return False

@app.route('/onboarding/complete', methods=['POST'])
@login_required
def onboarding_complete():
    """Complete onboarding and save all settings"""
    try:
        saved_count = 0
        rejected_count = 0
        unifi_changed = False
        for key in request.form:
            if key == 'csrf_token':
                continue
            if key in ALLOWED_USER_SETTINGS:
                value = request.form[key]
                if key in SENSITIVE_SETTINGS and value == "":
                    continue
                if _is_blocked_2fa_disable(key, value):
                    rejected_count += 1
                    continue
                old_value = db.get_setting(key)
                if old_value != value and key in ['VPS_HOST', 'VPS_SSH_KEY', 'VPS_SSH_PORT']:
                    db.delete_setting('VPS_SSH_HOST_KEY')
                    logger.info("Cleared VPS_SSH_HOST_KEY due to VPS config change during onboarding.")
                if old_value != value and (key.startswith('UNIFI_') or key == 'FIREWALL_TYPE'):
                    unifi_changed = True
                db.set_setting(key, value)
                saved_count += 1
            else:
                logger.warning("Security: Rejected attempt to set disallowed setting '%s' via onboarding", key)
                rejected_count += 1

        if unifi_changed:
            invalidate_unifi_cache()

        db.update_user_onboarding_status(current_user.id, True)

        if rejected_count > 0:
            flash(f'Setup completed! Saved {saved_count} settings. ({rejected_count} invalid settings were ignored)', 'warning')
        else:
            flash('Setup completed successfully!', 'success')
        return redirect(url_for('index'))
    except Exception as e:
        logger.warning("Unexpected error in onboarding_complete: %s", e)
        flash('An unexpected error occurred during setup. Please try again.', 'error')
        return redirect(url_for('onboarding'))

@app.route('/services/new', methods=['GET', 'POST'])
@login_required
def new_service():
    if request.method == 'POST':
        try:
            # Validate all inputs
            name = validate_display_name(request.form['name'])
            router_name = validate_router_name(request.form['router_name'])
            service_name = validate_service_name(request.form['service_name'])
            target_url = validate_target_url(request.form['target_url'])
            subdomain_prefix = validate_subdomain_prefix(request.form['subdomain_prefix'])
                
            random_suffix = 1 if request.form.get('random_suffix') else 0
            show_regex = 1 if request.form.get('show_regex') else 0
            routing_mode = request.form.get('routing_mode', 'unifi')
            if routing_mode not in _VALID_ROUTING_MODES:
                raise ValueError("Invalid routing mode (must be 'unifi', 'vps', or 'global')")

            new_id = db.add_service(
                name=name,
                router_name=router_name,
                service_name=service_name,
                target_url=target_url,
                subdomain_prefix=subdomain_prefix,
                random_suffix=random_suffix,
                show_regex=show_regex,
                routing_mode=routing_mode
            )
            # Update MQTT
            new_service = db.get_service(new_id)
            if new_service:
                mqtt_manager.publish_discovery(new_service)
                
            flash('Service added successfully!', 'success')
            return redirect(url_for('index'))
        except ValueError as e:
            # Expected validation errors - safe to show
            flash(f'Validation Error: {str(e)}', 'error')
        except Exception as e:
            # Unexpected errors - log but don't expose details
            logger.warning("%s", f"⚠️ Unexpected error in new_service: {str(e)}")
            flash('An unexpected error occurred while creating the service. Please check the logs.', 'error')
    
    return render_template('service_form.html', service=None)

@app.route('/services/<int:service_id>/edit', methods=['GET', 'POST'])
@login_required
def edit_service(service_id):
    service = db.get_service(service_id)
    if not service:
        flash('Service not found', 'error')
        return redirect(url_for('index'))
    
    if request.method == 'POST':
        try:
            # Validate all inputs
            name = validate_display_name(request.form['name'])
            router_name = validate_router_name(request.form['router_name'])
            service_name = validate_service_name(request.form['service_name'])
            target_url = validate_target_url(request.form['target_url'])
            subdomain_prefix = validate_subdomain_prefix(request.form['subdomain_prefix'])

            random_suffix = 1 if request.form.get('random_suffix') else 0
            show_regex = 1 if request.form.get('show_regex') else 0
            routing_mode = request.form.get('routing_mode', 'unifi')
            if routing_mode not in _VALID_ROUTING_MODES:
                raise ValueError("Invalid routing mode (must be 'unifi', 'vps', or 'global')")

            with _service_ops_lock:
                current_svc = db.get_service(service_id)
                if not current_svc:
                    flash('Service not found', 'error')
                    return redirect(url_for('index'))

                identifiers_changed = (
                    current_svc.get('router_name') != router_name
                    or current_svc.get('service_name') != service_name
                    or current_svc.get('subdomain_prefix') != subdomain_prefix
                    or current_svc.get('routing_mode', 'unifi') != routing_mode
                )
                was_enabled = bool(current_svc.get('enabled'))
                if was_enabled and identifiers_changed:
                    logger.info("Service '%s' routing identifiers changed while active; cleaning up old route first...", current_svc['name'])
                    turn_off_service(service_id, quiet=True)

                db.update_service(
                    service_id,
                    name=name,
                    router_name=router_name,
                    service_name=service_name,
                    target_url=target_url,
                    subdomain_prefix=subdomain_prefix,
                    random_suffix=random_suffix,
                    show_regex=show_regex,
                    routing_mode=routing_mode
                )

                updated_service = db.get_service(service_id)
                if updated_service:
                    mqtt_manager.publish_discovery(updated_service)

                if was_enabled:
                    logger.info("Service '%s' is active, refreshing configuration...", current_svc['name'])
                    turn_on_service(service_id, force=True)
                
            flash('Service updated successfully!', 'success')
            return redirect(url_for('index'))
        except ValueError as e:
            # Expected validation errors - safe to show
            flash(f'Validation Error: {str(e)}', 'error')
        except Exception as e:
            # Unexpected errors - log but don't expose details
            logger.warning("%s", f"⚠️ Unexpected error in edit_service: {str(e)}")
            flash('An unexpected error occurred while updating the service. Please check the logs.', 'error')
    
    return render_template('service_form.html', service=service)

@app.route('/settings', methods=['GET', 'POST'])
@login_required
def settings():
    if request.method == 'POST':
        try:
            # Only save whitelisted settings
            saved_count = 0
            rejected_count = 0
            mqtt_changed = False
            unifi_changed = False
            for key in request.form:
                if key == 'csrf_token':
                    continue

                if key in ALLOWED_USER_SETTINGS:
                    value = request.form[key]

                    # Preserve existing sensitive secrets when form input is submitted blank
                    if key in SENSITIVE_SETTINGS and value == "":
                        continue

                    if _is_blocked_2fa_disable(key, value):
                        flash('Cannot disable ENFORCE_2FA until you set up Two-Factor Authentication.', 'error')
                        rejected_count += 1
                        continue

                    validation_err = _validate_setting_value(key, value)
                    if validation_err:
                        flash(validation_err, 'error')
                        continue

                    old_value = db.get_setting(key)
                    if old_value != value and key in ['VPS_HOST', 'VPS_SSH_KEY', 'VPS_SSH_PORT']:
                        db.delete_setting('VPS_SSH_HOST_KEY')
                        logger.info("Cleared VPS_SSH_HOST_KEY due to VPS config change.")
                    if old_value != value and (key.startswith('UNIFI_') or key == 'FIREWALL_TYPE'):
                        unifi_changed = True

                    db.set_setting(key, value)
                    if key.startswith("MQTT_"):
                        mqtt_changed = True
                    saved_count += 1
                else:
                    logger.warning("Security: Rejected attempt to set disallowed setting '%s' via settings page", key)
                    rejected_count += 1

            if unifi_changed:
                invalidate_unifi_cache()

            if mqtt_changed:
                try:
                    mqtt_manager.reload()
                except Exception as e:
                    logger.warning("Failed to reload MQTT: %s", e)
            
            if rejected_count > 0:
                flash(f'Settings saved! Updated {saved_count} settings. ({rejected_count} invalid settings were ignored)', 'warning')
            else:
                flash('Settings saved successfully!', 'success')
            return redirect(url_for('settings'))
        except Exception as e:
            logger.warning("%s", f"⚠️ Unexpected error in settings: {str(e)}")
            flash('An unexpected error occurred while saving settings. Please try again.', 'error')
    
    raw_settings = db.get_all_settings()
    # Never echo plaintext secrets into HTML templates; track which ones are configured
    configured_secrets = {k for k in SENSITIVE_SETTINGS if raw_settings.get(k)}
    settings = {k: ("" if k in SENSITIVE_SETTINGS else v) for k, v in raw_settings.items()}
    
    # Add user info for credential management
    user = db.get_user(current_user.id)
    has_password = bool(user.get('password_hash'))
    credentials = db.get_credentials_for_user(current_user.id)
    has_2fa = bool(user.get('totp_secret'))
    unused_recovery_codes = len(db.get_unused_recovery_codes(current_user.id))

    # Data for API Keys
    api_keys = db.get_api_keys_for_user(current_user.id)

    # Data for System Info
    version = get_version()
    uptime_seconds = int(time.time() - STARTUP_TIME)
    
    # Format uptime
    days, remainder = divmod(uptime_seconds, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes, seconds = divmod(remainder, 60)
    uptime_str = f"{days}d {hours}h {minutes}m {seconds}s"
    
    db_stats = db.get_db_stats()
    
    # Format DB size
    size = db_stats.get('size_bytes', 0)
    db_size_str = "0 B"
    if size > 0:
        for unit in ['B', 'KB', 'MB', 'GB']:
            if size < 1024:
                db_size_str = f"{size:.2f} {unit}"
                break
            size /= 1024
        else:
            db_size_str = f"{size:.2f} TB"
    
    return render_template('settings.html', 
                          settings=settings, 
                          configured_secrets=configured_secrets,
                          has_password=has_password, 
                          credentials=credentials, 
                          has_2fa=has_2fa, 
                          recovery_codes_count=unused_recovery_codes,
                          api_keys=api_keys,
                          version=version,
                          uptime=uptime_str,
                          db_stats=db_stats,
                          db_size=db_size_str)

# API Routes
@app.route('/healthz', methods=['GET'])
def health_check():
    """Health check endpoint for load balancers, Docker, and monitoring.

    Returns 200 with component status, or 503 if critical components are down.
    No authentication required (for infrastructure probes).
    """
    health = {"status": "healthy"}
    overall_healthy = True

    # Database connectivity
    try:
        with db.get_db() as conn:
            conn.execute("SELECT 1")
        health["database"] = "ok"
    except Exception as e:
        logger.error("Health check database error: %s", e)
        health["database"] = "error"
        overall_healthy = False

    # Redis connectivity (fast 1s timeout so Docker's 5s HEALTHCHECK never false-fails)
    r = get_redis(socket_timeout=1, connect_timeout=1)
    if r:
        try:
            r.ping()
            health["redis"] = "ok"
        except Exception as e:
            logger.warning("Health check Redis error: %s", e)
            health["redis"] = "error"
            # Redis is non-critical; don't fail the health check
    else:
        health["redis"] = "unavailable"

    # MQTT status
    if mqtt_manager:
        if mqtt_manager.client:
            try:
                health["mqtt"] = "connected" if mqtt_manager.client.is_connected() else "disconnected"
            except Exception:
                health["mqtt"] = "error"
        else:
            health["mqtt"] = "not_connected"

    health["status"] = "healthy" if overall_healthy else "degraded"
    status_code = 200 if overall_healthy else 503

    return jsonify(health), status_code

@app.route('/api/status', methods=['GET'])
@api_key_or_login_required
def api_status():
    return jsonify(get_status())

@app.route('/api/firewall-status', methods=['GET'])
@api_key_or_login_required
def api_firewall_status():
    firewall_status = "UNKNOWN"
    firewall_port = None
    rule_info = check_unifi_rule()
    if rule_info:
        if rule_info["enabled"] is True:
            firewall_status = "OPEN"
        elif rule_info["enabled"] is False:
            firewall_status = "CLOSED"
        firewall_port = rule_info.get("port")
    return jsonify({"status": firewall_status, "port": firewall_port})

@app.route('/api/services/<int:service_id>/on', methods=['POST'])
@api_key_or_login_required
def api_turn_on(service_id):
    force = False
    if request.is_json:
        data = request.get_json(silent=True)
        if data:
            force = data.get('force', False)
    
    result = turn_on_service(service_id, force=force)
    if "error" in result:
        return jsonify(result), 400
    return jsonify(result)

@app.route('/api/services/<int:service_id>/off', methods=['POST'])
@api_key_or_login_required
def api_turn_off(service_id):
    result = turn_off_service(service_id)
    if "error" in result:
        return jsonify(result), 400
    return jsonify(result)

@app.route('/api/services/<int:service_id>/rotate', methods=['POST'])
@api_key_or_login_required
def api_rotate(service_id):
    result = rotate_service(service_id)
    if "error" in result:
        return jsonify(result), 400
    return jsonify(result)

@app.route('/api/services/<int:service_id>/status', methods=['GET'])
@api_key_or_login_required
def api_service_status(service_id):
    result = get_service_status(service_id)
    if result is None:
        return jsonify({"error": "Service not found"}), 404
    if "error" in result:
        return jsonify(result), 400
    return jsonify(result)

@app.route('/api/services/<int:service_id>/repair', methods=['POST'])
@api_key_or_login_required
def api_repair_service(service_id):
    """Repair service configuration by syncing database config to Redis/Traefik"""
    service = db.get_service(service_id)
    if not service:
        return jsonify({"error": "Service not found"}), 404
    
    # Only repair enabled services
    if not service['enabled']:
        return jsonify({"error": "Service must be enabled to repair"}), 400
    
    r = get_redis()
    if not r:
        return jsonify({"error": "Redis connection failed"}), 400
    
    # Check what's currently in Redis
    current_rule = r.get(f"traefik/http/routers/{service['router_name']}/rule")
    if not current_rule:
        return jsonify({"error": "Service is not active in Traefik"}), 400
    
    # Get actual vs expected values
    actual_target_url = r.get(f"traefik/http/services/{service['service_name']}/loadbalancer/servers/0/url")
    expected_target_url = service['target_url']
    
    if actual_target_url == expected_target_url:
        return jsonify({"message": "Service configuration is already correct", "target_url": expected_target_url})
    
    # Repair: Update Redis with correct target URL from database
    r.set(f"traefik/http/services/{service['service_name']}/loadbalancer/servers/0/url", expected_target_url)
    
    logger.info("%s", f"🔧 Repaired {service['name']}: {actual_target_url} → {expected_target_url}")
    
    return jsonify({
        "message": "Service configuration repaired successfully",
        "old_target_url": actual_target_url,
        "new_target_url": expected_target_url
    })

@app.route('/api/services/<int:service_id>/diagnose', methods=['GET'])
@api_key_or_login_required
def api_diagnose_service(service_id):
    """Diagnose service configuration and connectivity issues"""
    service = db.get_service(service_id)
    if not service:
        return jsonify({"error": "Service not found"}), 404
    
    diagnostics = {
        "service": service,
        "checks": {}
    }
    
    # Check Redis connection
    r = get_redis()
    if not r:
        diagnostics["checks"]["redis"] = {"status": "fail", "message": "Redis connection failed"}
        return jsonify(diagnostics), 400
    else:
        diagnostics["checks"]["redis"] = {"status": "ok", "message": "Redis connection successful"}
    
    # Check if service is enabled
    if not service['enabled']:
        diagnostics["checks"]["enabled"] = {"status": "info", "message": "Service is disabled"}
        return jsonify(diagnostics)
    
    diagnostics["checks"]["enabled"] = {"status": "ok", "message": "Service is enabled"}
    
    # Check Traefik router configuration
    current_rule = r.get(f"traefik/http/routers/{service['router_name']}/rule")
    if not current_rule:
        diagnostics["checks"]["traefik_router"] = {
            "status": "fail", 
            "message": "Router not found in Traefik/Redis"
        }
    else:
        hostname = current_rule.replace("Host(`", "").replace("`)", "")
        diagnostics["checks"]["traefik_router"] = {
            "status": "ok",
            "message": "Router configured correctly",
            "hostname": hostname
        }
    
    # Check Traefik service configuration
    actual_target_url = r.get(f"traefik/http/services/{service['service_name']}/loadbalancer/servers/0/url")
    expected_target_url = service['target_url']
    
    if not actual_target_url:
        diagnostics["checks"]["traefik_service"] = {
            "status": "fail",
            "message": "Service backend not configured in Traefik"
        }
    elif actual_target_url != expected_target_url:
        diagnostics["checks"]["traefik_service"] = {
            "status": "warning",
            "message": "Service backend URL mismatch",
            "expected": expected_target_url,
            "actual": actual_target_url
        }
    else:
        diagnostics["checks"]["traefik_service"] = {
            "status": "ok",
            "message": "Service backend configured correctly",
            "target_url": actual_target_url
        }
    
    service_routing_mode = routing.get_routing_mode(service)

    # Check firewall status (UniFi mode only)
    if service_routing_mode == 'unifi':
        rule_info = check_unifi_rule()
        if rule_info is None:
            diagnostics["checks"]["firewall"] = {
                "status": "info",
                "message": "Firewall control not configured"
            }
        elif rule_info.get("enabled"):
            diagnostics["checks"]["firewall"] = {
                "status": "ok",
                "message": "Firewall rule is enabled",
                "port": rule_info.get("port")
            }
        else:
            diagnostics["checks"]["firewall"] = {
                "status": "warning",
                "message": "Firewall rule is disabled",
                "port": rule_info.get("port")
            }
    else:
        diagnostics["checks"]["firewall"] = {
            "status": "info",
            "message": "VPS Gateway mode active (home firewall not required)"
        }

    # Check DNS record
    if service.get('current_hostname'):
        domain_root = get_setting("DOMAIN_ROOT", required=False)
        if domain_root:
            records = cf_request("GET", "dns_records", params={"type": "A", "name": service['current_hostname']})

            if records and records.get('result'):
                dns_record = records['result'][0]
                diagnostics["checks"]["dns"] = {
                    "status": "ok",
                    "message": "DNS record exists",
                    "name": dns_record['name'],
                    "content": dns_record['content'],
                    "proxied": dns_record['proxied']
                }
            else:
                diagnostics["checks"]["dns"] = {
                    "status": "fail",
                    "message": "DNS record not found in Cloudflare",
                    "expected_name": service['current_hostname']
                }
        else:
            diagnostics["checks"]["dns"] = {
                "status": "info",
                "message": "Cannot check DNS - DOMAIN_ROOT not configured"
            }
    else:
        diagnostics["checks"]["dns"] = {
            "status": "info",
            "message": "No current hostname - service may not have been activated yet"
        }

    # Check Cloudflare Origin Rule (UniFi / Cloudflare Proxy mode only)
    if service.get('current_hostname') and service_routing_mode == 'unifi':
        origin_rule_name = get_setting("ORIGIN_RULE_NAME", required=False) or "Service Rotation"

        ruleset_data = cf_request("GET", "rulesets/phases/http_request_origin/entrypoint")
        if ruleset_data:
            rules = ruleset_data.get('result', {}).get('rules', [])
            target_rule = next((r for r in rules if r.get('description') == origin_rule_name), None)

            if target_rule:
                expression = target_rule.get('expression', '')
                hostname = service['current_hostname']

                if f'"{hostname}"' in expression:
                    port = target_rule.get('action_parameters', {}).get('origin', {}).get('port')
                    diagnostics["checks"]["origin_rule"] = {
                        "status": "ok",
                        "message": "Origin rule exists and includes hostname",
                        "port": port,
                        "enabled": target_rule.get('enabled')
                    }
                else:
                    diagnostics["checks"]["origin_rule"] = {
                        "status": "warning",
                        "message": "Origin rule exists but hostname missing from expression",
                        "expression": expression
                    }
            else:
                diagnostics["checks"]["origin_rule"] = {
                    "status": "warning",
                    "message": "Origin rule not found",
                    "expected_description": origin_rule_name
                }
        else:
            diagnostics["checks"]["origin_rule"] = {
                "status": "fail",
                "message": "Cannot retrieve origin rules from Cloudflare"
            }

    # Check backend host connectivity (streaming to avoid buffering large bodies)
    target_url = service['target_url']
    try:
        parsed_url = urlparse(target_url)
        if parsed_url.scheme not in ['http', 'https']:
            diagnostics["checks"]["backend_host"] = {
                "status": "info",
                "message": "Skipping connectivity check for non-HTTP(S) URL",
                "target": target_url
            }
        else:
            with requests.get(target_url, timeout=5, allow_redirects=False, verify=False, stream=True) as response:  # nosec B501
                status_code = response.status_code

            if 200 <= status_code < 300:
                diagnostics["checks"]["backend_host"] = {
                    "status": "ok",
                    "message": "Backend host is responding",
                    "target": target_url,
                    "status_code": status_code
                }
            elif 300 <= status_code < 400:
                diagnostics["checks"]["backend_host"] = {
                    "status": "ok",
                    "message": "Backend host is responding (redirect)",
                    "target": target_url,
                    "status_code": status_code
                }
            elif 400 <= status_code < 500:
                diagnostics["checks"]["backend_host"] = {
                    "status": "warning",
                    "message": f"Backend host returned client error (HTTP {status_code})",
                    "target": target_url,
                    "status_code": status_code
                }
            else:
                diagnostics["checks"]["backend_host"] = {
                    "status": "warning",
                    "message": f"Backend host returned server error (HTTP {status_code})",
                    "target": target_url,
                    "status_code": status_code
                }
    except requests.exceptions.Timeout:
        diagnostics["checks"]["backend_host"] = {
            "status": "fail",
            "message": "Backend host connection timed out",
            "target": target_url
        }
    except requests.exceptions.ConnectionError as e:
        logger.warning("Diagnostic backend connection error for %s: %s", target_url, e)
        diagnostics["checks"]["backend_host"] = {
            "status": "fail",
            "message": "Cannot connect to backend host",
            "target": target_url,
        }
    except Exception as e:
        logger.warning("Diagnostic backend check error for %s: %s", target_url, e)
        diagnostics["checks"]["backend_host"] = {
            "status": "fail",
            "message": "Error checking backend host",
            "target": target_url,
        }

    # Add firewall group tests
    firewall_group_results = _test_service_firewall(service_id)
    if firewall_group_results:
        if "error" in firewall_group_results:
            diagnostics["checks"]["firewall_groups"] = {"status": "fail", "message": firewall_group_results["error"]}
        elif "info" in firewall_group_results:
            # Don't show info message if service is disabled, as it's redundant
            if not (service and not service['enabled'] and "Service is disabled" in firewall_group_results["info"]):
                 diagnostics["checks"]["firewall_groups"] = {"status": "info", "message": firewall_group_results["info"]}
        else:
            if firewall_group_results.get("ip_check"):
                diagnostics["checks"]["firewall_ip_group"] = firewall_group_results["ip_check"]
            if firewall_group_results.get("port_check"):
                diagnostics["checks"]["firewall_port_group"] = firewall_group_results["port_check"]

    return jsonify(diagnostics)

@app.route('/api/services/<int:service_id>', methods=['DELETE'])
@api_key_or_login_required
def api_delete_service(service_id):
    with _service_ops_lock:
        service = db.get_service(service_id)
        if not service:
            return jsonify({"error": "Service not found"}), 404

        if service['enabled']:
            turn_off_service(service_id)

        db.delete_service(service_id)
        with _cache_lock:
            HEALTH_STATUS_CACHE.pop(service_id, None)
        mqtt_manager.remove_discovery(service_id)
    return jsonify({"message": "Service deleted successfully"})

@app.route('/api/logs', methods=['GET'])
@api_key_or_login_required
def api_get_logs():
    """Return the tail of the application log file (default last 200KB, max 1MB)."""
    try:
        max_bytes = min(max(int(request.args.get('max_bytes', 200 * 1024)), 1024), 1024 * 1024)
    except (ValueError, TypeError):
        max_bytes = 200 * 1024
    try:
        if os.path.exists(LOG_FILE):
            file_size = os.path.getsize(LOG_FILE)
            with open(LOG_FILE, 'rb') as f:
                if file_size > max_bytes:
                    f.seek(file_size - max_bytes)
                    # Skip partial first line
                    f.readline()
                content = f.read().decode('utf-8', errors='replace')
            return jsonify({"logs": content, "truncated": file_size > max_bytes})
        return jsonify({"logs": "Log file empty or not found.", "truncated": False})
    except Exception as e:
        logger.error("Error reading log file: %s", e)
        return jsonify({"error": "Failed to read log file."}), 500

@app.route('/api/health/check', methods=['POST'])
@api_key_or_login_required
def api_trigger_health_check():
    """Trigger an immediate health check."""
    perform_health_check()
    # Return the full status so the UI can update dynamically
    return jsonify(get_status())

def turn_on_all(actor="System"):
    """Turn on all configured services."""
    services = db.get_all_services()
    results = []
    for service in services:
        if not service['enabled']:
            result = turn_on_service(service['id'], actor=actor)
            results.append(result)
    return results

def turn_off_all(actor="System"):
    """Turn off all configured services."""
    services = db.get_all_services()
    results = []
    for service in services:
        if service['enabled']:
            result = turn_off_service(service['id'], actor=actor)
            results.append(result)
    return results

@app.route('/api/services/all/on', methods=['POST'])
@api_key_or_login_required
def api_turn_on_all():
    results = turn_on_all(actor=g.actor if hasattr(g, 'actor') else "API")
    return jsonify({"results": results})

@app.route('/api/services/all/off', methods=['POST'])
@api_key_or_login_required
def api_turn_off_all():
    results = turn_off_all(actor=g.actor if hasattr(g, 'actor') else "API")
    return jsonify({"results": results})

@app.route('/api/sync-firewall', methods=['POST'])
@api_key_or_login_required
def api_sync_firewall():
    try:
        sync_unifi_groups()
        return jsonify({"message": "Firewall sync triggered"})
    except Exception as e:
        logger.error("Error syncing firewall groups: %s", e)
        return jsonify({"error": "Failed to sync firewall groups."}), 500

@app.route('/api/firewall/rotate', methods=['POST'])
@api_key_or_login_required
def api_rotate_firewall_port():
    """Manually trigger a firewall port rotation."""
    result = rotate_firewall_port(actor=g.actor if hasattr(g, 'actor') else "API")
    if "error" in result:
        return jsonify(result), 400
    return jsonify(result)

def _generate_complex_password(length=16):
    """Generate a random password guaranteed to satisfy complexity requirements."""
    symbols = '!@#$%^&*'
    required = [
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.digits),
        secrets.choice(symbols),
    ]
    alphabet = string.ascii_letters + string.digits + symbols
    rest = [secrets.choice(alphabet) for _ in range(max(length - len(required), 8))]
    chars = required + rest
    secrets.SystemRandom().shuffle(chars)
    return ''.join(chars)

@app.route('/api/users/<username>/reset-password', methods=['POST'])
@login_required
def api_reset_password(username):
    """Reset password for the currently authenticated user (requires current password if set)."""
    if not check_rate_limit_redis("reset", request.remote_addr):
        return jsonify({"error": "Too many attempts. Please try again in a minute."}), 429

    # Check ownership before DB lookup to prevent username existence oracle
    if username != current_user.username:
        return jsonify({"error": "Forbidden: cannot reset another user's password"}), 403

    user = db.get_user(current_user.id)
    if not user:
        return jsonify({"error": "User not found"}), 404

    data = request.get_json(silent=True) or request.form or {}
    if user.get('password_hash'):
        current_password = data.get('current_password')
        if not current_password:
            return jsonify({"error": "Current password is required to reset password"}), 400
        if not check_password_hash(user['password_hash'], current_password):
            return jsonify({"error": "Current password is incorrect"}), 403

    password = _generate_complex_password(16)
    pwhash = generate_password_hash(password)
    try:
        db.update_user_password(user['id'], pwhash)
        logger.info("Password reset completed for user '%s'", username)
        return jsonify({"message": "Password reset successfully.", "password": password})
    except Exception as e:
        logger.error("Error resetting password: %s", e)
        return jsonify({"error": "Failed to save password"}), 500

def _is_valid_discord_webhook(url):
    """Validate that a webhook URL targets an official Discord webhook endpoint."""
    return _sanitize_discord_webhook_url(url) is not None

@app.route('/api/notifications/test', methods=['POST'])
@login_required
def api_test_notification():
    """Send a test notification to Discord."""
    data = request.get_json(silent=True) or {}
    webhook_url = data.get('webhook_url') or get_setting("DISCORD_WEBHOOK_URL", required=False)

    if not webhook_url:
        return jsonify({"error": "No Webhook URL provided"}), 400
    if not _is_valid_discord_webhook(webhook_url):
        return jsonify({"error": "Invalid Discord Webhook URL"}), 400

    sent = send_discord_notification(
        "🔔 **Test Notification**\nRouteGhost is connected to Discord!",
        title="System Info",
        webhook_url=webhook_url,
        msg_type='test',
    )
    if not sent:
        return jsonify({"error": "Failed to deliver Discord test notification."}), 502
    return jsonify({"success": True})

@app.route('/api/settings/backup', methods=['GET'])
@login_required
def api_backup_settings():
    """Download current non-sensitive settings as JSON (secrets omitted for safety)."""
    all_settings = db.get_all_settings()
    settings = {k: v for k, v in all_settings.items() if k not in SENSITIVE_SETTINGS}
    json_str = json.dumps(settings, indent=2)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"routeghost_backup_{timestamp}.json"

    response = make_response(json_str)
    response.headers['Content-Type'] = 'application/json'
    response.headers['Content-Disposition'] = f'attachment; filename={filename}'
    return response

@app.route('/api/settings/restore', methods=['POST'])
@login_required
def api_restore_settings():
    """Restore settings from JSON file."""
    if 'file' not in request.files:
        return jsonify({"error": "No file part"}), 400

    file = request.files['file']
    if file.filename == '':
        return jsonify({"error": "No selected file"}), 400

    if file:
        try:
            data = json.load(file)
            if not isinstance(data, dict):
                return jsonify({"error": "Invalid JSON format: expected a dictionary"}), 400

            count = 0
            rejected_count = 0
            mqtt_changed = False
            unifi_changed = False
            for key, value in data.items():
                if key not in ALLOWED_USER_SETTINGS:
                    logger.warning("Security: Rejected attempt to restore disallowed setting '%s' via backup restore", key)
                    rejected_count += 1
                    continue
                if value is None or isinstance(value, (dict, list)):
                    rejected_count += 1
                    continue
                str_val = "1" if value is True else ("0" if value is False else str(value))
                if _is_blocked_2fa_disable(key, str_val):
                    rejected_count += 1
                    continue
                if _validate_setting_value(key, str_val):
                    rejected_count += 1
                    continue
                old_value = db.get_setting(key)
                if old_value != str_val and key in ('VPS_HOST', 'VPS_SSH_KEY', 'VPS_SSH_PORT'):
                    db.delete_setting('VPS_SSH_HOST_KEY')
                    logger.info("Cleared VPS_SSH_HOST_KEY due to VPS config change during restore.")
                if old_value != str_val and (key.startswith('UNIFI_') or key == 'FIREWALL_TYPE'):
                    unifi_changed = True
                db.set_setting(key, str_val)
                if key.startswith('MQTT_'):
                    mqtt_changed = True
                count += 1
            if unifi_changed:
                invalidate_unifi_cache()
            if mqtt_changed:
                try:
                    mqtt_manager.reload()
                except Exception as e:
                    logger.warning("Failed to reload MQTT after restore: %s", e)

            msg = f"Restored {count} settings successfully"
            if rejected_count > 0:
                msg += f" ({rejected_count} disallowed or invalid settings were skipped)"

            return jsonify({"success": True, "message": msg})
        except json.JSONDecodeError:
            return jsonify({"error": "Invalid JSON file"}), 400
        except Exception as e:
            logger.error("Error restoring settings: %s", e)
            return jsonify({"error": "Failed to restore settings."}), 500

@app.route('/api/settings', methods=['POST'])
@login_required
def api_save_setting():
    """Save a single setting."""
    data = request.get_json(silent=True) or {}
    if 'key' not in data or 'value' not in data:
        return jsonify({"error": "Invalid request data"}), 400

    key = data['key']
    if key not in ALLOWED_USER_SETTINGS:
        logger.warning("Security: Rejected attempt to set disallowed setting '%s' via API", key)
        return jsonify({"error": "Setting not allowed to be modified via API"}), 403

    raw_val = data['value']
    if raw_val is None or isinstance(raw_val, (dict, list)):
        return jsonify({"error": "Setting value must be a string, number, or boolean"}), 400
    value = "1" if raw_val is True else ("0" if raw_val is False else str(raw_val))

    if _is_blocked_2fa_disable(key, value):
        return jsonify({"error": "Cannot disable ENFORCE_2FA until you set up Two-Factor Authentication"}), 403

    validation_err = _validate_setting_value(key, value)
    if validation_err:
        return jsonify({"error": validation_err}), 400

    try:
        old_value = db.get_setting(key)
        if old_value != value and key in ('VPS_HOST', 'VPS_SSH_KEY', 'VPS_SSH_PORT'):
            db.delete_setting('VPS_SSH_HOST_KEY')
            logger.info("Cleared VPS_SSH_HOST_KEY due to VPS config change via API.")
        db.set_setting(key, value)
        if old_value != value and (key.startswith('UNIFI_') or key == 'FIREWALL_TYPE'):
            invalidate_unifi_cache()
        if key.startswith('MQTT_'):
            try:
                mqtt_manager.reload()
            except Exception as e:
                logger.warning("Failed to reload MQTT after API setting update: %s", e)
        return jsonify({"message": f"Setting '{key}' saved successfully"})
    except Exception as e:
        logger.error("Error saving setting '%s': %s", key, e)
        return jsonify({"error": "Failed to save setting."}), 500

@app.route('/api/test/mqtt', methods=['POST'])
@login_required
def test_mqtt_connection_route():
    client = None
    try:
        data = request.get_json(silent=True) or {}
        saved_host = (get_setting('MQTT_HOST', required=False) or '').strip()
        saved_port = int(get_setting('MQTT_PORT', required=False) or 1883)
        host = (data.get('host') or saved_host or '').strip()
        port = int(data.get('port') or saved_port)
        if not host or not _validate_host_str(host) or not (1 <= port <= 65535):
            return jsonify({"error": "Valid host and port are required"}), 400

        # Never send stored MQTT credentials to a different host/port
        use_stored = (host == saved_host and port == saved_port)
        username = data.get('username') or (get_setting('MQTT_USER', required=False) if use_stored else None)
        password = data.get('password') or (get_setting('MQTT_PASS', required=False) if use_stored else None)

        import paho.mqtt.client as mqtt
        if hasattr(mqtt, "CallbackAPIVersion"):
            client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION1)
        else:
            client = mqtt.Client()
        if username:
            client.username_pw_set(username, password)
        if db.get_setting("MQTT_TLS", "0") == "1" or port == 8883:
            client.tls_set()

        connected_event = threading.Event()
        conn_rc = {"rc": None}

        def _on_connect(_c, _u, _f, rc):
            conn_rc["rc"] = rc
            connected_event.set()

        client.on_connect = _on_connect
        client.connect(host, port, 5)
        client.loop_start()
        connected_event.wait(timeout=3)

        if connected_event.is_set() and conn_rc["rc"] == 0:
            return jsonify({"message": "MQTT Connection Successful!"})
        return jsonify({"error": "Could not connect to MQTT Broker"}), 400
    except Exception as e:
        logger.warning("MQTT test connection failed: %s", e)
        return jsonify({"error": "Could not connect to MQTT Broker."}), 400
    finally:
        if client is not None:
            try:
                client.disconnect()
                client.loop_stop()
            except Exception:
                pass

@app.route('/api/test/redis', methods=['POST'])
@login_required
def api_test_redis():
    data = request.get_json(silent=True) or {}
    saved_host = (get_setting('REDIS_HOST', required=False) or '').strip()
    saved_port = int(get_setting('REDIS_PORT', required=False) or 6379)
    host = (data.get('host') or saved_host or '').strip()
    try:
        port = int(data.get('port') or saved_port)
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid Redis port."}), 400

    if not host or not _validate_host_str(host) or not (1 <= port <= 65535):
        return jsonify({"error": "Valid Redis host and port are required."}), 400

    # Never send stored Redis password to a different host/port
    use_stored = (host == saved_host and port == saved_port)
    password = data.get('password') or (get_setting('REDIS_PASS', required=False) if use_stored else None) or None

    try:
        r = redis.Redis(host=host, port=port, password=password, socket_timeout=5, socket_connect_timeout=5)
        try:
            r.ping()
        finally:
            r.close()
        return jsonify({"message": "Redis connection successful!"})
    except Exception as e:
        logger.warning("Redis test connection failed: %s", e)
        return jsonify({"error": "Could not connect to Redis server."}), 400

@app.route('/api/test/redis/clear', methods=['POST'])
@login_required
def api_clear_redis_routes():
    """Clear all Traefik route entries from Redis."""
    r = get_redis()
    if not r:
        return jsonify({"error": "Redis connection failed"}), 500

    try:
        keys = list(r.scan_iter("traefik/*"))
        if keys:
            r.delete(*keys)
            return jsonify({"message": f"Successfully cleared {len(keys)} Traefik entries from Redis"})
        return jsonify({"message": "No Traefik entries found in Redis"})
    except Exception as e:
        logger.error("Error clearing Redis routes: %s", e)
        return jsonify({"error": "Failed to clear Redis routes."}), 500

@app.route('/api/test/vps-ssh', methods=['POST'])
@login_required
def test_vps_ssh():
    """Test VPS SSH connection without leaking stored SSH keys to arbitrary hosts."""
    data = request.get_json(silent=True) or {}
    saved_host = (get_setting('VPS_HOST', required=False) or '').strip()
    saved_port = int(get_setting('VPS_SSH_PORT', required=False) or 22)
    host = (data.get('host') or saved_host or '').strip()
    user = (data.get('user') or get_setting('VPS_SSH_USER', required=False) or 'root').strip()
    try:
        port = int(data.get('port') or saved_port)
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid SSH port"}), 400

    if not host or not _validate_host_str(host) or not (1 <= port <= 65535):
        return jsonify({"error": "Valid host and port are required"}), 400

    use_stored = (host == saved_host and port == saved_port)
    key = data.get('key') or (get_setting('VPS_SSH_KEY', required=False) if use_stored else None)

    if not all([host, user, key]):
        return jsonify({"error": "Missing required fields (provide SSH key when testing a new host)"}), 400

    success, message = routing.VPSManager.test_connection(host, user, port, key)
    if success:
        return jsonify({"message": message})
    return jsonify({"error": message}), 400

@app.route('/api/test/unifi', methods=['POST'])
@login_required
def api_test_unifi():
    """Test UniFi connection without leaking stored credentials to arbitrary hosts."""
    data = request.get_json(silent=True) or {}
    saved_host = (get_setting('UNIFI_HOST', required=False) or '').strip()
    host = (data.get('host') or saved_host or '').strip()

    if not host or not _validate_host_str(host):
        return jsonify({"error": "Valid UniFi host is required"}), 400

    use_stored = (host == saved_host)
    user = data.get('user') or (get_setting('UNIFI_USER', required=False) if use_stored else None)
    passw = data.get('pass') or (get_setting('UNIFI_PASS', required=False) if use_stored else None)

    if not all([host, user, passw]):
        return jsonify({"error": "Host, Username, and Password are required (provide password when testing a new host)"}), 400

    base_url = f"https://{host}"
    sess = requests.Session()
    sess.verify = get_unifi_verify_ssl()

    try:
        resp = login_unifi_with_retry(sess, base_url, user, passw)
        if resp and resp.status_code == 200:
            logout_unifi(sess, base_url)
            return jsonify({"success": True, "message": "UniFi connection successful!"})
        status = resp.status_code if resp else "unknown"
        return jsonify({"error": f"Login failed (HTTP {status})"}), 400
    except Exception as e:
        logger.warning("UniFi test connection failed: %s", e)
        return jsonify({"error": "Could not connect to UniFi controller."}), 400
    finally:
        sess.close()

@app.route('/api/test/cloudflare', methods=['POST'])
@login_required
def api_test_cloudflare():
    """Test Cloudflare connection with strict Zone ID validation."""
    data = request.get_json(silent=True) or {}
    saved_zone = (get_setting('CF_ZONE_ID', required=False) or '').strip()
    zone_id = (data.get('zone_id') or saved_zone or '').strip()

    if not zone_id or not _CF_ZONE_ID_RE.match(zone_id):
        return jsonify({"error": "Valid 32-character hex Zone ID is required"}), 400

    use_stored = (zone_id == saved_zone)
    token = data.get('token') or (get_setting('CF_API_TOKEN', required=False) if use_stored else None)
    if not token:
        return jsonify({"error": "Token and Zone ID are required (provide token when testing a new Zone ID)"}), 400

    try:
        headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        }
        url = f"https://api.cloudflare.com/client/v4/zones/{zone_id}"
        response = requests.get(url, headers=headers, timeout=10)

        if response.status_code == 200:
            result = response.json()
            if result.get('success'):
                zone_name = result.get('result', {}).get('name', 'Unknown')
                return jsonify({"success": True, "message": f"Connection successful! Zone: {zone_name}"})
            errors = result.get('errors', [])
            error_msg = errors[0].get('message') if errors else "Unknown Cloudflare error"
            return jsonify({"error": f"Cloudflare Error: {error_msg}"}), 400
        return jsonify({"error": f"Connection failed: HTTP {response.status_code}"}), 400
    except Exception as e:
        logger.warning("Cloudflare test connection failed: %s", e)
        return jsonify({"error": "Could not connect to Cloudflare API."}), 400

# Legacy API endpoints for backward compatibility
@app.route('/api/turn_on', methods=['POST'])
@api_key_or_login_required
def api_legacy_turn_on():
    services = db.get_all_services()
    if not services:
        return jsonify({"error": "No services configured"}), 400
    result = turn_on_service(services[0]['id'])
    if "error" in result:
        return jsonify(result), 400
    return jsonify(result)

@app.route('/api/turn_off', methods=['POST'])
@api_key_or_login_required
def api_legacy_turn_off():
    services = db.get_all_services()
    if not services:
        return jsonify({"error": "No services configured"}), 400
    result = turn_off_service(services[0]['id'])
    if "error" in result:
        return jsonify(result), 400
    return jsonify(result)

# API Key Management Routes
@app.route('/api-keys/create', methods=['POST'])
@login_required
def create_api_key():
    """Create a new API key"""
    try:
        # Handle JSON or Form
        if request.is_json:
            name = request.json.get('name', 'API Key')
        else:
            name = request.form.get('name', 'API Key')
        
        # Generate a random API key (32 bytes = 64 hex characters)
        api_key = secrets.token_hex(32)
        
        # Hash the key for storage
        key_hash = hashlib.sha256(api_key.encode()).hexdigest()
        
        # Store in database
        db.add_api_key(current_user.id, key_hash, name)
        
        # If JSON request, return JSON
        if request.is_json:
            return jsonify({"success": True, "api_key": api_key, "name": name})
        
        # Store temporarily in session to show on redirect (only shown once)
        session['new_api_key'] = api_key
        
        return redirect(url_for('settings'))
    except Exception as e:
        logger.error("Error creating API key: %s", e)
        if request.is_json:
            return jsonify({"error": "Failed to create API key."}), 400
        flash('Error creating API key. Please check the logs.', 'error')
        return redirect(url_for('settings'))

@app.route('/api-keys/<int:key_id>/delete', methods=['POST'])
@login_required
def delete_api_key_route(key_id):
    """Delete an API key"""
    try:
        # Verify the key belongs to the current user
        keys = db.get_api_keys_for_user(current_user.id)
        if not any(k['id'] == key_id for k in keys):
            flash('API key not found', 'error')
            return redirect(url_for('settings'))
        
        db.delete_api_key(key_id)
        flash('API key deleted successfully', 'success')
        return redirect(url_for('settings'))
    except Exception as e:
        logger.error("Error deleting API key: %s", e)
        flash('Error deleting API key. Please check the logs.', 'error')
        return redirect(url_for('settings'))

@app.route('/api/system', methods=['GET'])
@api_key_or_login_required
def api_system_info():
    """Get system information."""
    uptime_seconds = int(time.time() - STARTUP_TIME)
    return jsonify({
        "version": get_version(),
        "uptime_seconds": uptime_seconds,
        "database": db.get_db_stats()
    })


# ================= REDIRECT SERVICE (/redir/<slug>) =================
register_redirect_routes(
    app=app,
    api_key_or_login_required=api_key_or_login_required,
    check_rate_limit_redis=check_rate_limit_redis,
    get_redis=get_redis,
    cache_lock=_cache_lock,
    login_attempts=LOGIN_ATTEMPTS,
)

def handle_mqtt_command(service_id, action):
    """Callback for MQTT state changes."""
    with app.app_context():
        if service_id == "global":
            if action == "ALL_ON":
                turn_on_all(actor="MQTT")
            elif action == "ALL_OFF":
                turn_off_all(actor="MQTT")
            elif action == "ROTATE_PORT":
                rotate_firewall_port(actor="MQTT")
        else:
            if action == "ON":
                turn_on_service(service_id, actor="MQTT")
            elif action == "OFF":
                turn_off_service(service_id, actor="MQTT")
            elif action == "ROTATE":
                rotate_service(service_id, actor="MQTT")

# Migrate .env settings to SQLite on startup (both Gunicorn and direct run)
migrate_env_to_db()

# Initialize MQTT and background threads unless explicitly disabled (e.g. unit tests)
mqtt_manager.command_callback = handle_mqtt_command
if os.environ.get("ROUTEGHOST_DISABLE_BG_TASKS") != "1":
    try:
        mqtt_manager.start()
    except Exception as e:
        logger.warning("Failed to start MQTT manager: %s", e)

    if __name__ != "__main__":
        try:
            start_health_check_thread()
            start_port_rotation_thread()
        except Exception as e:
            logger.warning("Failed to start background tasks: %s", e)

if __name__ == "__main__":
    # Only register raw OS signal handlers in direct CLI mode (never clobber Gunicorn's handlers)
    signal.signal(signal.SIGTERM, request_shutdown)
    signal.signal(signal.SIGINT, request_shutdown)

    if os.environ.get("ROUTEGHOST_DISABLE_BG_TASKS") != "1":
        start_health_check_thread()
        start_port_rotation_thread()

    logger.info("Starting Web UI on http://%s:%s", API_HOST, API_PORT)
    logger.info("Configure settings and services at http://%s:%s/settings", API_HOST, API_PORT)
    app.run(host=API_HOST, port=API_PORT, debug=False)
