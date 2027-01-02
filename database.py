import sqlite3
import os
import threading
import time
from contextlib import contextmanager
from cryptography.fernet import InvalidToken
from crypto_utils import SENSITIVE_SETTINGS, encrypt_value, decrypt_value, is_encrypted

# Lightweight TTL cache for settings to avoid per-query SQLite connection churn
_settings_cache = {"data": None, "ts": 0.0}
_settings_cache_lock = threading.Lock()
_SETTINGS_CACHE_TTL = 10.0

def invalidate_settings_cache():
    """Clear the in-memory settings cache."""
    with _settings_cache_lock:
        _settings_cache["data"] = None
        _settings_cache["ts"] = 0.0

# Use /app/data for Docker volume mounting, fall back to current directory
DATA_DIR = os.environ.get('DATA_DIR', '/app/data' if os.path.exists('/app/data') else os.path.dirname(__file__))
os.makedirs(DATA_DIR, exist_ok=True)
DB_PATH = os.path.join(DATA_DIR, "config.db")

def init_db():
    """Initialize the database schema."""
    with get_db() as conn:
        # Enable WAL mode once (persists on the database file)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS services (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                router_name TEXT NOT NULL UNIQUE,
                service_name TEXT NOT NULL,
                target_url TEXT NOT NULL,
                subdomain_prefix TEXT NOT NULL,
                random_suffix INTEGER DEFAULT 1,
                enabled INTEGER DEFAULT 0,
                current_hostname TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        
        conn.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        
        conn.execute("""
            CREATE TABLE IF NOT EXISTS webauthn_credentials (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                credential_id TEXT NOT NULL UNIQUE,
                public_key TEXT NOT NULL,
                sign_count INTEGER DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            )
        """)
        
        conn.execute("""
            CREATE TABLE IF NOT EXISTS api_keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                key_hash TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_used_at TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            )
        """)
        
        conn.execute("""
            CREATE TABLE IF NOT EXISTS schema_version (
                version INTEGER PRIMARY KEY,
                applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        
        # Wrap version check and all migrations in a write transaction for atomicity
        conn.execute("BEGIN IMMEDIATE")
        
        try:
            # Check current schema version inside the write lock
            cursor = conn.execute("SELECT MAX(version) as version FROM schema_version")
            row = cursor.fetchone()
            current_version = row['version'] if row['version'] else 0
            # Migration 1: Add hass_entity_id column if not exists
            if current_version < 1:
                cursor = conn.execute("PRAGMA table_info(services)")
                columns = [row[1] for row in cursor.fetchall()]
                if 'hass_entity_id' not in columns:
                    conn.execute("ALTER TABLE services ADD COLUMN hass_entity_id TEXT")
                conn.execute("INSERT INTO schema_version (version) VALUES (1)")
            
            # Migration 2: Add onboarding_completed column to users table
            if current_version < 2:
                cursor = conn.execute("PRAGMA table_info(users)")
                columns = [row[1] for row in cursor.fetchall()]
                if 'onboarding_completed' not in columns:
                    conn.execute("ALTER TABLE users ADD COLUMN onboarding_completed INTEGER DEFAULT 0")
                conn.execute("INSERT INTO schema_version (version) VALUES (2)")
            
            # Migration 3: Create api_keys table
            if current_version < 3:
                cursor = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='api_keys'")
                if not cursor.fetchone():
                    conn.execute("""
                        CREATE TABLE api_keys (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            user_id INTEGER NOT NULL,
                            key_hash TEXT NOT NULL UNIQUE,
                            name TEXT NOT NULL,
                            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                            last_used_at TIMESTAMP,
                            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
                        )
                    """)
                conn.execute("INSERT INTO schema_version (version) VALUES (3)")
            
            # Migration 4: Add current_port column to services table
            if current_version < 4:
                cursor = conn.execute("PRAGMA table_info(services)")
                columns = [row[1] for row in cursor.fetchall()]
                if 'current_port' not in columns:
                    conn.execute("ALTER TABLE services ADD COLUMN current_port INTEGER")
                conn.execute("INSERT INTO schema_version (version) VALUES (4)")
            
            # Migration 5: Add password_hash column to users table
            if current_version < 5:
                cursor = conn.execute("PRAGMA table_info(users)")
                columns = [row[1] for row in cursor.fetchall()]
                if 'password_hash' not in columns:
                    conn.execute("ALTER TABLE users ADD COLUMN password_hash TEXT")
                conn.execute("INSERT INTO schema_version (version) VALUES (5)")
            
            # Migration 6: Add totp_secret column to users table
            if current_version < 6:
                cursor = conn.execute("PRAGMA table_info(users)")
                columns = [row[1] for row in cursor.fetchall()]
                if 'totp_secret' not in columns:
                    conn.execute("ALTER TABLE users ADD COLUMN totp_secret TEXT")
                conn.execute("INSERT INTO schema_version (version) VALUES (6)")
            
            # Migration 7: Create recovery_codes table
            if current_version < 7:
                cursor = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='recovery_codes'")
                if not cursor.fetchone():
                    conn.execute("""
                        CREATE TABLE recovery_codes (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            user_id INTEGER NOT NULL,
                            code_hash TEXT NOT NULL,
                            used INTEGER DEFAULT 0,
                            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
                        )
                    """)
                conn.execute("INSERT INTO schema_version (version) VALUES (7)")
            
            # Migration 8: Add random_suffix column to services table
            if current_version < 8:
                cursor = conn.execute("PRAGMA table_info(services)")
                columns = [row[1] for row in cursor.fetchall()]
                if 'random_suffix' not in columns:
                    conn.execute("ALTER TABLE services ADD COLUMN random_suffix INTEGER DEFAULT 1")
                conn.execute("INSERT INTO schema_version (version) VALUES (8)")
            
            # Migration 9: Add show_regex column to services table
            if current_version < 9:
                cursor = conn.execute("PRAGMA table_info(services)")
                columns = [row[1] for row in cursor.fetchall()]
                if 'show_regex' not in columns:
                    conn.execute("ALTER TABLE services ADD COLUMN show_regex INTEGER DEFAULT 1")
                conn.execute("INSERT INTO schema_version (version) VALUES (9)")
            
            # Migration 10: Add routing_mode column to services table
            if current_version < 10:
                cursor = conn.execute("PRAGMA table_info(services)")
                columns = [row[1] for row in cursor.fetchall()]
                if 'routing_mode' not in columns:
                    conn.execute("ALTER TABLE services ADD COLUMN routing_mode TEXT DEFAULT 'unifi'")
                conn.execute("INSERT INTO schema_version (version) VALUES (10)")
            
            # Migration 11: Initialize ENFORCE_2FA setting with default value
            if current_version < 11:
                cursor = conn.execute("SELECT key FROM settings WHERE key = 'ENFORCE_2FA'")
                if not cursor.fetchone():
                    conn.execute("INSERT INTO settings (key, value) VALUES ('ENFORCE_2FA', '0')")
                conn.execute("INSERT INTO schema_version (version) VALUES (11)")

            # Migration 12: Create redirects table for short URLs and protected service redirects
            if current_version < 12:
                cursor = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='redirects'")
                if not cursor.fetchone():
                    conn.execute("""
                        CREATE TABLE redirects (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            slug TEXT NOT NULL UNIQUE COLLATE NOCASE,
                            target_type TEXT NOT NULL DEFAULT 'url',
                            target_url TEXT,
                            service_id INTEGER,
                            passcode_hash TEXT,
                            enabled INTEGER DEFAULT 1,
                            hit_count INTEGER DEFAULT 0,
                            last_accessed_at TIMESTAMP,
                            expires_at TIMESTAMP,
                            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                            FOREIGN KEY (service_id) REFERENCES services (id) ON DELETE CASCADE
                        )
                    """)
                conn.execute("INSERT INTO schema_version (version) VALUES (12)")
            
            conn.commit()
        except Exception:
            conn.rollback()
            raise

    migrate_encrypt_sensitive_settings()

def migrate_encrypt_sensitive_settings():
    """Encrypt any existing plaintext sensitive settings and TOTP secrets at rest."""
    migrated = False
    with get_db() as conn:
        for key in SENSITIVE_SETTINGS:
            row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
            if row and row['value'] and not is_encrypted(row['value']):
                enc = encrypt_value(row['value'], DATA_DIR)
                conn.execute(
                    "UPDATE settings SET value = ?, updated_at = CURRENT_TIMESTAMP WHERE key = ?",
                    (enc, key),
                )
                migrated = True
        rows = conn.execute("SELECT id, totp_secret FROM users WHERE totp_secret IS NOT NULL AND totp_secret != ''").fetchall()
        for row in rows:
            if not is_encrypted(row['totp_secret']):
                enc = encrypt_value(row['totp_secret'], DATA_DIR)
                conn.execute("UPDATE users SET totp_secret = ? WHERE id = ?", (enc, row['id']))
                migrated = True
        conn.commit()
    if migrated:
        invalidate_settings_cache()

def _configure_connection(conn):
    """Apply standard pragmas to a new SQLite connection."""
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")

@contextmanager
def get_db():
    """Context manager for database connections."""
    conn = sqlite3.connect(DB_PATH, timeout=10, check_same_thread=False)
    _configure_connection(conn)
    try:
        yield conn
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

# Service CRUD operations
def get_all_services():
    """Get all services."""
    with get_db() as conn:
        cursor = conn.execute("SELECT * FROM services ORDER BY name")
        return [dict(row) for row in cursor.fetchall()]

def get_service(service_id):
    """Get a specific service by ID."""
    with get_db() as conn:
        cursor = conn.execute("SELECT * FROM services WHERE id = ?", (service_id,))
        row = cursor.fetchone()
        return dict(row) if row else None

def get_service_by_router_name(router_name):
    """Get a specific service by router name."""
    with get_db() as conn:
        cursor = conn.execute("SELECT * FROM services WHERE router_name = ?", (router_name,))
        row = cursor.fetchone()
        return dict(row) if row else None

def add_service(name, router_name, service_name, target_url, subdomain_prefix, random_suffix=1, show_regex=1, routing_mode='unifi'):
    """Add a new service."""
    with get_db() as conn:
        cursor = conn.execute("""
            INSERT INTO services (name, router_name, service_name, target_url, subdomain_prefix, random_suffix, show_regex, routing_mode)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (name, router_name, service_name, target_url, subdomain_prefix, random_suffix, show_regex, routing_mode))
        conn.commit()
        return cursor.lastrowid

def update_service(service_id, name, router_name, service_name, target_url, subdomain_prefix, random_suffix=1, show_regex=1, routing_mode='unifi'):
    """Update an existing service."""
    with get_db() as conn:
        conn.execute("""
            UPDATE services 
            SET name = ?, router_name = ?, service_name = ?, target_url = ?, 
                subdomain_prefix = ?, random_suffix = ?, show_regex = ?, routing_mode = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
        """, (name, router_name, service_name, target_url, subdomain_prefix, random_suffix, show_regex, routing_mode, service_id))
        conn.commit()

def delete_service(service_id):
    """Delete a service."""
    with get_db() as conn:
        conn.execute("DELETE FROM services WHERE id = ?", (service_id,))
        conn.commit()

def update_service_status(service_id, enabled, current_hostname=None, current_port=None):
    """Update service enabled status, current hostname, and current port."""
    with get_db() as conn:
        conn.execute("""
            UPDATE services 
            SET enabled = ?, current_hostname = ?, current_port = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
        """, (1 if enabled else 0, current_hostname, current_port, service_id))
        conn.commit()

# Settings CRUD operations
def _load_all_settings_cached():
    """Load all settings with a short TTL cache."""
    now = time.monotonic()
    with _settings_cache_lock:
        if _settings_cache["data"] is not None and (now - _settings_cache["ts"]) < _SETTINGS_CACHE_TTL:
            return dict(_settings_cache["data"])

    with get_db() as conn:
        cursor = conn.execute("SELECT key, value FROM settings")
        result = {}
        for row in cursor.fetchall():
            k, v = row['key'], row['value']
            result[k] = decrypt_value(v, DATA_DIR) if k in SENSITIVE_SETTINGS else v

    with _settings_cache_lock:
        _settings_cache["data"] = dict(result)
        _settings_cache["ts"] = time.monotonic()
    return result

def get_setting(key, default=None):
    """Get a setting value (transparently decrypting sensitive settings)."""
    settings = _load_all_settings_cached()
    return settings.get(key, default)

def set_setting(key, value):
    """Set a setting value (encrypting sensitive settings at rest)."""
    stored_value = encrypt_value(value, DATA_DIR) if (key in SENSITIVE_SETTINGS and value) else value
    with get_db() as conn:
        conn.execute("""
            INSERT INTO settings (key, value) VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = ?, updated_at = CURRENT_TIMESTAMP
        """, (key, stored_value, stored_value))
        conn.commit()
    invalidate_settings_cache()

def delete_setting(key):
    """Delete a setting."""
    with get_db() as conn:
        conn.execute("DELETE FROM settings WHERE key = ?", (key,))
        conn.commit()
    invalidate_settings_cache()

def get_all_settings():
    """Get all settings as a dictionary (transparently decrypting sensitive settings)."""
    return _load_all_settings_cached()

def _decrypt_user_row(row):
    """Convert a user sqlite3.Row to dict and decrypt totp_secret if present."""
    if not row:
        return None
    d = dict(row)
    d['totp_decrypt_error'] = False
    if d.get('totp_secret'):
        try:
            d['totp_secret'] = decrypt_value(d['totp_secret'], DATA_DIR, raise_on_error=True)
        except InvalidToken:
            d['totp_secret'] = None
            d['totp_decrypt_error'] = True
    return d

# User CRUD operations
def get_user(user_id):
    """Get a specific user by ID."""
    with get_db() as conn:
        cursor = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,))
        return _decrypt_user_row(cursor.fetchone())

def get_user_by_username(username):
    """Get a specific user by username."""
    with get_db() as conn:
        cursor = conn.execute("SELECT * FROM users WHERE username = ?", (username,))
        return _decrypt_user_row(cursor.fetchone())

def get_all_users():
    """Get all users."""
    with get_db() as conn:
        cursor = conn.execute("SELECT * FROM users ORDER BY username")
        return [_decrypt_user_row(row) for row in cursor.fetchall()]

def add_user(username):
    """Add a new user."""
    with get_db() as conn:
        cursor = conn.execute("INSERT INTO users (username) VALUES (?)", (username,))
        conn.commit()
        return cursor.lastrowid

def delete_user(user_id):
    """Delete a user."""
    with get_db() as conn:
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        conn.commit()

def update_user_onboarding_status(user_id, completed=True):
    """Update user's onboarding completion status."""
    with get_db() as conn:
        conn.execute("""
            UPDATE users 
            SET onboarding_completed = ?
            WHERE id = ?
        """, (1 if completed else 0, user_id))
        conn.commit()

def update_user_password(user_id, password_hash):
    """Update user's password hash."""
    with get_db() as conn:
        conn.execute("""
            UPDATE users 
            SET password_hash = ?
            WHERE id = ?
        """, (password_hash, user_id))
        conn.commit()

def update_user_totp(user_id, totp_secret):
    """Update user's TOTP secret (encrypted at rest)."""
    stored = encrypt_value(totp_secret, DATA_DIR) if totp_secret else totp_secret
    with get_db() as conn:
        conn.execute("""
            UPDATE users 
            SET totp_secret = ?
            WHERE id = ?
        """, (stored, user_id))
        conn.commit()

def count_users():
    """Count total users."""
    with get_db() as conn:
        cursor = conn.execute("SELECT COUNT(*) FROM users")
        return cursor.fetchone()[0]

# WebAuthn credential operations
def add_credential(user_id, credential_id, public_key):
    """Add a new WebAuthn credential."""
    with get_db() as conn:
        cursor = conn.execute("""
            INSERT INTO webauthn_credentials (user_id, credential_id, public_key)
            VALUES (?, ?, ?)
        """, (user_id, credential_id, public_key))
        conn.commit()
        return cursor.lastrowid

def get_credentials_for_user(user_id):
    """Get all credentials for a user."""
    with get_db() as conn:
        cursor = conn.execute("SELECT * FROM webauthn_credentials WHERE user_id = ?", (user_id,))
        return [dict(row) for row in cursor.fetchall()]

def get_credential_by_id(credential_id):
    """Get a credential by credential_id."""
    with get_db() as conn:
        cursor = conn.execute("SELECT * FROM webauthn_credentials WHERE credential_id = ?", (credential_id,))
        row = cursor.fetchone()
        return dict(row) if row else None

def update_credential_sign_count(credential_id, sign_count):
    """Update the sign count for a credential."""
    with get_db() as conn:
        conn.execute("""
            UPDATE webauthn_credentials 
            SET sign_count = ?
            WHERE credential_id = ?
        """, (sign_count, credential_id))
        conn.commit()

def delete_credential(credential_id):
    """Delete a credential."""
    with get_db() as conn:
        conn.execute("DELETE FROM webauthn_credentials WHERE credential_id = ?", (credential_id,))
        conn.commit()

# Recovery Code operations
def add_recovery_code(user_id, code_hash):
    """Add a single recovery code hash."""
    with get_db() as conn:
        conn.execute("INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)", (user_id, code_hash))
        conn.commit()

def get_unused_recovery_codes(user_id):
    """Get all unused recovery codes for a user."""
    with get_db() as conn:
        cursor = conn.execute("SELECT * FROM recovery_codes WHERE user_id = ? AND used = 0", (user_id,))
        return [dict(row) for row in cursor.fetchall()]

def mark_recovery_code_used(code_id):
    """Mark a recovery code as used."""
    with get_db() as conn:
        conn.execute("UPDATE recovery_codes SET used = 1 WHERE id = ?", (code_id,))
        conn.commit()

def delete_all_recovery_codes(user_id):
    """Delete all recovery codes for a user (used when regenerating)."""
    with get_db() as conn:
        conn.execute("DELETE FROM recovery_codes WHERE user_id = ?", (user_id,))
        conn.commit()

# API Key operations
def add_api_key(user_id, key_hash, name):
    """Add a new API key."""
    with get_db() as conn:
        cursor = conn.execute("""
            INSERT INTO api_keys (user_id, key_hash, name)
            VALUES (?, ?, ?)
        """, (user_id, key_hash, name))
        conn.commit()
        return cursor.lastrowid

def get_api_keys_for_user(user_id):
    """Get all API keys for a user."""
    with get_db() as conn:
        cursor = conn.execute("SELECT id, name, created_at, last_used_at FROM api_keys WHERE user_id = ?", (user_id,))
        return [dict(row) for row in cursor.fetchall()]

def get_api_key_by_hash(key_hash):
    """Get an API key by its hash."""
    with get_db() as conn:
        cursor = conn.execute("SELECT * FROM api_keys WHERE key_hash = ?", (key_hash,))
        row = cursor.fetchone()
        return dict(row) if row else None

def update_api_key_last_used(key_hash):
    """Update the last used timestamp for an API key."""
    with get_db() as conn:
        conn.execute("""
            UPDATE api_keys 
            SET last_used_at = CURRENT_TIMESTAMP
            WHERE key_hash = ?
        """, (key_hash,))
        conn.commit()

def delete_api_key(key_id):
    """Delete an API key."""
    with get_db() as conn:
        conn.execute("DELETE FROM api_keys WHERE id = ?", (key_id,))
        conn.commit()

# Redirect CRUD operations
def get_all_redirects():
    """Get all redirects with joined service info."""
    with get_db() as conn:
        cursor = conn.execute("""
            SELECT r.*, s.name AS service_display_name, s.enabled AS service_enabled,
                   s.current_hostname AS service_current_hostname
            FROM redirects r
            LEFT JOIN services s ON r.service_id = s.id
            ORDER BY r.created_at DESC
        """)
        return [dict(row) for row in cursor.fetchall()]

def get_redirect(redir_id):
    """Get a specific redirect by ID."""
    with get_db() as conn:
        cursor = conn.execute("SELECT * FROM redirects WHERE id = ?", (redir_id,))
        row = cursor.fetchone()
        return dict(row) if row else None

def get_redirect_by_slug(slug):
    """Get a specific redirect by slug (case-insensitive using COLLATE NOCASE index)."""
    with get_db() as conn:
        cursor = conn.execute("SELECT * FROM redirects WHERE slug = ? COLLATE NOCASE", (slug,))
        row = cursor.fetchone()
        return dict(row) if row else None

def add_redirect(slug, target_type='url', target_url=None, service_id=None, passcode_hash=None, enabled=1, expires_at=None):
    """Create a new redirect."""
    with get_db() as conn:
        cursor = conn.execute("""
            INSERT INTO redirects (slug, target_type, target_url, service_id, passcode_hash, enabled, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (slug, target_type, target_url, service_id, passcode_hash, 1 if enabled else 0, expires_at))
        conn.commit()
        return cursor.lastrowid

def update_redirect(redir_id, slug, target_type='url', target_url=None, service_id=None, passcode_hash=None, keep_passcode=False, enabled=1, expires_at=None):
    """Update an existing redirect."""
    with get_db() as conn:
        if keep_passcode:
            conn.execute("""
                UPDATE redirects
                SET slug = ?, target_type = ?, target_url = ?, service_id = ?,
                    enabled = ?, expires_at = ?, updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
            """, (slug, target_type, target_url, service_id, 1 if enabled else 0, expires_at, redir_id))
        else:
            conn.execute("""
                UPDATE redirects
                SET slug = ?, target_type = ?, target_url = ?, service_id = ?,
                    passcode_hash = ?, enabled = ?, expires_at = ?, updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
            """, (slug, target_type, target_url, service_id, passcode_hash, 1 if enabled else 0, expires_at, redir_id))
        conn.commit()

def set_redirect_enabled(redir_id, enabled):
    """Enable or disable a redirect."""
    with get_db() as conn:
        conn.execute("""
            UPDATE redirects SET enabled = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?
        """, (1 if enabled else 0, redir_id))
        conn.commit()

def record_redirect_hit(redir_id):
    """Increment hit count and update last_accessed_at."""
    with get_db() as conn:
        conn.execute("""
            UPDATE redirects
            SET hit_count = hit_count + 1, last_accessed_at = CURRENT_TIMESTAMP
            WHERE id = ?
        """, (redir_id,))
        conn.commit()

def delete_redirect(redir_id):
    """Delete a redirect."""
    with get_db() as conn:
        conn.execute("DELETE FROM redirects WHERE id = ?", (redir_id,))
        conn.commit()

def get_db_stats():
    """Get database statistics."""
    stats = {}
    with get_db() as conn:
        stats['services'] = conn.execute("SELECT COUNT(*) FROM services").fetchone()[0]
        stats['users'] = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        stats['credentials'] = conn.execute("SELECT COUNT(*) FROM webauthn_credentials").fetchone()[0]
        stats['api_keys'] = conn.execute("SELECT COUNT(*) FROM api_keys").fetchone()[0]
        stats['redirects'] = conn.execute("SELECT COUNT(*) FROM redirects").fetchone()[0]
        
    if os.path.exists(DB_PATH):
        stats['size_bytes'] = os.path.getsize(DB_PATH)
    else:
        stats['size_bytes'] = 0
        
    return stats
