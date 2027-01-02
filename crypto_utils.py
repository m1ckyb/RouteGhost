"""Symmetric encryption utilities for sensitive settings stored at rest in SQLite.

Uses Fernet (AES-128-CBC + HMAC-SHA256) with a key derived from
ROUTEGHOST_ENCRYPTION_KEY or DATA_DIR/.secret_key. Values are prefixed with
'enc:v1:' so existing plaintext values remain transparently readable until
migrated. Flask session signing keys are domain-separated via HMAC-SHA256.
"""
import base64
import hashlib
import hmac
import os
from cryptography.fernet import Fernet, InvalidToken
from logging_config import get_logger

logger = get_logger("routeghost.crypto")

ENCRYPTED_PREFIX = "enc:v1:"

SENSITIVE_SETTINGS = frozenset({
    "CF_API_TOKEN",
    "UNIFI_PASS",
    "REDIS_PASS",
    "VPS_SSH_KEY",
    "WG_PRIVATE_KEY",
    "MQTT_PASS",
    "DISCORD_WEBHOOK_URL",
})

_fernet_cache = {}


def _get_secret_material(data_dir):
    """Load or atomically create raw key material with 0600 permissions."""
    env_key = os.environ.get("ROUTEGHOST_ENCRYPTION_KEY")
    if env_key:
        return env_key.encode("utf-8")

    os.makedirs(data_dir, exist_ok=True)
    secret_key_file = os.path.join(data_dir, ".secret_key")
    if os.path.exists(secret_key_file):
        with open(secret_key_file, "rb") as f:
            raw = f.read()
        if raw:
            return raw

    raw = os.urandom(32)
    try:
        fd = os.open(secret_key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, raw)
        finally:
            os.close(fd)
        return raw
    except FileExistsError:
        with open(secret_key_file, "rb") as f:
            existing = f.read()
        if existing:
            return existing
        # Existing 0-byte file: overwrite securely
        fd = os.open(secret_key_file, os.O_WRONLY | os.O_TRUNC, 0o600)
        try:
            os.write(fd, raw)
        finally:
            os.close(fd)
        return raw


def get_session_secret_key(data_dir):
    """Derive a domain-separated Flask session signing key from key material."""
    material = _get_secret_material(data_dir)
    return hmac.new(material, b"routeghost:flask-session:v1", hashlib.sha256).digest()


def hash_api_key(api_key, data_dir):
    """Derive a deterministic, server-salted PBKDF2-HMAC-SHA256 digest for API key storage and lookup."""
    material = _get_secret_material(data_dir)
    salt = hmac.new(material, b"routeghost:api-key-salt:v1", hashlib.sha256).digest()
    return hashlib.pbkdf2_hmac("sha256", str(api_key).encode("utf-8"), salt, 100_000).hex()


def get_fernet(data_dir):
    """Return a cached Fernet instance bound to data_dir / env key."""
    cache_key = (data_dir, os.environ.get("ROUTEGHOST_ENCRYPTION_KEY", ""))
    cached = _fernet_cache.get(cache_key)
    if cached is not None:
        return cached

    material = _get_secret_material(data_dir)
    derived = base64.urlsafe_b64encode(hashlib.sha256(material).digest())
    fernet = Fernet(derived)
    _fernet_cache[cache_key] = fernet
    return fernet


def is_encrypted(value):
    """Return True if value already carries the encrypted prefix."""
    return isinstance(value, str) and value.startswith(ENCRYPTED_PREFIX)


def encrypt_value(value, data_dir):
    """Encrypt a plaintext string; returns empty/None or already-encrypted values unchanged."""
    if not value or is_encrypted(value):
        return value
    token = get_fernet(data_dir).encrypt(str(value).encode("utf-8")).decode("ascii")
    return f"{ENCRYPTED_PREFIX}{token}"


def decrypt_value(value, data_dir, raise_on_error=False):
    """Decrypt an 'enc:v1:' string; passes plaintext values through unchanged."""
    if not value or not is_encrypted(value):
        return value
    token = value[len(ENCRYPTED_PREFIX):].encode("ascii")
    try:
        return get_fernet(data_dir).decrypt(token).decode("utf-8")
    except InvalidToken:
        logger.error(
            "Failed to decrypt sensitive value: invalid encryption key or corrupted ciphertext. "
            "Verify ROUTEGHOST_ENCRYPTION_KEY or DATA_DIR/.secret_key."
        )
        if raise_on_error:
            raise
        return ""
