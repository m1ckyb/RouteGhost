"""Shared pytest configuration and isolated fixtures for RouteGhost."""
import os
import shutil
import sys
import tempfile

import pytest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

# Prevent live MQTT connections and background polling threads during unit tests
os.environ["ROUTEGHOST_DISABLE_BG_TASKS"] = "1"
_SESSION_DATA_DIR = tempfile.mkdtemp(prefix="routeghost_test_")
os.environ["DATA_DIR"] = _SESSION_DATA_DIR
os.environ.setdefault("CF_API_TOKEN", "test")
os.environ.setdefault("CF_ZONE_ID", "0123456789abcdef0123456789abcdef")
os.environ.setdefault("DOMAIN_ROOT", "test.example.com")


@pytest.fixture(scope="session", autouse=True)
def _cleanup_test_env():
    yield
    shutil.rmtree(_SESSION_DATA_DIR, ignore_errors=True)


@pytest.fixture(scope="session")
def app():
    from main import app as flask_app
    flask_app.config["TESTING"] = True
    flask_app.config["WTF_CSRF_ENABLED"] = False
    flask_app.config["SESSION_COOKIE_SECURE"] = False
    yield flask_app


@pytest.fixture
def db(app):
    import database as _db
    return _db


@pytest.fixture(autouse=True)
def _isolate_test_state(app):
    """Reset rate-limit buckets, cached Redis client, and transient settings between tests."""
    import main
    import database as _db

    main.LOGIN_ATTEMPTS.clear()
    main._used_totp_steps.clear()
    main.invalidate_unifi_cache()
    with main._redis_lock:
        if main._redis_client is not None:
            try:
                main._redis_client.close()
            except Exception:
                pass
        main._redis_client = None
        main._redis_config_hash = None
    # Clear external hosts so tests never stall waiting on unreachable LAN/network IPs
    _db.delete_setting("REDIS_HOST")
    _db.delete_setting("UNIFI_HOST")
    _db.set_setting("ENFORCE_2FA", "0")
    _db.invalidate_settings_cache()

    yield

    main.LOGIN_ATTEMPTS.clear()
    main._used_totp_steps.clear()
    main.invalidate_unifi_cache()
    with main._redis_lock:
        if main._redis_client is not None:
            try:
                main._redis_client.close()
            except Exception:
                pass
        main._redis_client = None
        main._redis_config_hash = None
    _db.delete_setting("REDIS_HOST")
    _db.delete_setting("UNIFI_HOST")
    _db.set_setting("ENFORCE_2FA", "0")
    _db.invalidate_settings_cache()
