"""Regression tests for security, reliability, and concurrency audit fixes."""
from unittest.mock import patch, MagicMock

import pytest

from crypto_utils import hash_api_key


def _create_user(db_mod, username, password="StrongPass1!"):
    from werkzeug.security import generate_password_hash
    uid = db_mod.add_user(username)
    db_mod.update_user_password(uid, generate_password_hash(password))
    return uid


class TestRegistrationLockdown:
    def test_register_blocked_when_user_exists(self, app, db):
        """Registration MUST be rejected with 403 once any user exists."""
        uid = _create_user(db, "audit_existing_admin")
        try:
            client = app.test_client()
            resp = client.post(
                "/auth/register/begin",
                json={"username": "attacker"},
                headers={"X-API-Key": "bypass-csrf"},
            )
            assert resp.status_code == 403
            assert "closed" in resp.get_json()["error"].lower()

            resp2 = client.post(
                "/auth/register/complete",
                json={"credential": {"id": "fake"}},
                headers={"X-API-Key": "bypass-csrf"},
            )
            assert resp2.status_code == 403
        finally:
            db.delete_user(uid)


class TestPasswordSecurity:
    def test_change_password_requires_current_password(self, app, db):
        uid = _create_user(db, "audit_pw_user", "StrongPass1!")
        try:
            client = app.test_client()
            client.post(
                "/auth/login/password",
                json={"username": "audit_pw_user", "password": "StrongPass1!"},
                headers={"X-API-Key": "bypass-csrf"},
            )
            # Missing current password -> 400
            resp = client.post(
                "/auth/password/change",
                json={"new_password": "NewValid2!"},
                headers={"X-API-Key": "bypass-csrf"},
            )
            assert resp.status_code == 400

            # Wrong current password -> 403
            resp2 = client.post(
                "/auth/password/change",
                json={"current_password": "WrongPass1!", "new_password": "NewValid2!"},
                headers={"X-API-Key": "bypass-csrf"},
            )
            assert resp2.status_code == 403
        finally:
            db.delete_user(uid)

    def test_reset_password_blocks_api_key_and_other_users(self, app, db):
        uid1 = _create_user(db, "audit_owner", "StrongPass1!")
        uid2 = _create_user(db, "audit_victim", "StrongPass1!")
        api_key = "secret-api-key-audit"
        db.add_api_key(uid1, hash_api_key(api_key, db.DATA_DIR), "audit-key")
        try:
            # API key alone cannot reset passwords (requires session login)
            client_api = app.test_client()
            resp_api = client_api.post(
                "/api/users/audit_victim/reset-password",
                headers={"X-API-Key": api_key},
            )
            assert resp_api.status_code == 302  # redirected to login

            # Logged-in user cannot reset another user's password
            client = app.test_client()
            client.post(
                "/auth/login/password",
                json={"username": "audit_owner", "password": "StrongPass1!"},
                headers={"X-API-Key": "bypass-csrf"},
            )
            resp_idor = client.post(
                "/api/users/audit_victim/reset-password",
                headers={"X-API-Key": "bypass-csrf"},
            )
            assert resp_idor.status_code == 403
        finally:
            db.delete_user(uid1)
            db.delete_user(uid2)


class TestSecretEncryptionAndMasking:
    def test_sensitive_setting_encrypted_at_rest(self, db):
        db.set_setting("CF_API_TOKEN", "super-secret-cf-token")
        # Raw DB row must be encrypted with enc:v1:
        with db.get_db() as conn:
            raw = conn.execute("SELECT value FROM settings WHERE key = 'CF_API_TOKEN'").fetchone()["value"]
        assert raw.startswith("enc:v1:")
        assert "super-secret-cf-token" not in raw
        # get_setting transparently decrypts
        assert db.get_setting("CF_API_TOKEN") == "super-secret-cf-token"

    def test_backup_omits_sensitive_secrets(self, app, db):
        uid = _create_user(db, "audit_backup_user")
        db.set_setting("CF_API_TOKEN", "super-secret-cf-token")
        db.set_setting("DOMAIN_ROOT", "safe.example.com")
        try:
            client = app.test_client()
            client.post(
                "/auth/login/password",
                json={"username": "audit_backup_user", "password": "StrongPass1!"},
                headers={"X-API-Key": "bypass-csrf"},
            )
            resp = client.get("/api/settings/backup")
            assert resp.status_code == 200
            data = resp.get_json()
            assert data.get("DOMAIN_ROOT") == "safe.example.com"
            assert "CF_API_TOKEN" not in data
        finally:
            db.delete_user(uid)

    def test_settings_page_does_not_echo_plaintext_secrets(self, app, db):
        uid = _create_user(db, "audit_settings_dom")
        db.set_setting("CF_API_TOKEN", "do-not-leak-in-html-999")
        try:
            client = app.test_client()
            client.post(
                "/auth/login/password",
                json={"username": "audit_settings_dom", "password": "StrongPass1!"},
                headers={"X-API-Key": "bypass-csrf"},
            )
            resp = client.get("/settings")
            assert resp.status_code == 200
            html = resp.get_data(as_text=True)
            assert "do-not-leak-in-html-999" not in html
        finally:
            db.delete_user(uid)


class TestSSRFAndValidation:
    def test_discord_webhook_validation(self):
        from main import _is_valid_discord_webhook
        assert _is_valid_discord_webhook("https://discord.com/api/webhooks/12345/abcdef")
        assert _is_valid_discord_webhook("https://discordapp.com/api/webhooks/12345/abcdef")
        assert not _is_valid_discord_webhook("http://127.0.0.1:5001/api/status")
        assert not _is_valid_discord_webhook("https://evil.com/api/webhooks/123/abc")
        assert not _is_valid_discord_webhook("http://discord.com/api/webhooks/123/abc")

    def test_validate_target_url_checks_all_resolved_ips(self):
        from main import validate_target_url
        fake_addrinfo = [
            (2, 1, 6, "", ("192.168.10.50", 0)),
            (2, 1, 6, "", ("127.0.0.1", 0)),
        ]
        with patch("socket.getaddrinfo", return_value=fake_addrinfo):
            with pytest.raises(ValueError, match="Loopback"):
                validate_target_url("http://dual.internal:8080")


class TestReliabilityFixes:
    def test_count_active_routers_when_redis_none(self):
        from main import count_active_routers
        with patch("main.get_redis", return_value=None):
            assert count_active_routers() == 0

    def test_clear_redis_routes_when_empty_returns_200(self, app, db):
        uid = _create_user(db, "audit_redis_user")
        try:
            client = app.test_client()
            client.post(
                "/auth/login/password",
                json={"username": "audit_redis_user", "password": "StrongPass1!"},
                headers={"X-API-Key": "bypass-csrf"},
            )
            mock_r = MagicMock()
            mock_r.scan_iter.return_value = iter([])
            with patch("main.get_redis", return_value=mock_r):
                resp = client.post(
                    "/api/test/redis/clear",
                    headers={"X-API-Key": "bypass-csrf"},
                )
            assert resp.status_code == 200
            assert "No Traefik entries" in resp.get_json()["message"]
        finally:
            db.delete_user(uid)

    def test_2fa_enforcement_blocks_session_api_calls(self, app, db):
        uid = _create_user(db, "audit_2fa_enforced")
        old_enforce = db.get_setting("ENFORCE_2FA")
        db.set_setting("ENFORCE_2FA", "1")
        try:
            client = app.test_client()
            client.post(
                "/auth/login/password",
                json={"username": "audit_2fa_enforced", "password": "StrongPass1!"},
                headers={"X-API-Key": "bypass-csrf"},
            )
            # Browser session call to /api/* WITHOUT X-API-Key must be blocked (403)
            resp = client.get("/api/system")
            assert resp.status_code == 403
            assert "Two-Factor" in resp.get_json()["error"]
        finally:
            db.set_setting("ENFORCE_2FA", old_enforce or "0")
            db.delete_user(uid)


class TestPrincipalAuditRegressions:
    def test_validate_target_url_blocks_ipv4_mapped_ipv6_and_unspecified(self):
        from main import validate_target_url

        for blocked_ip in ("0.0.0.0", "::", "::ffff:127.0.0.1", "::ffff:169.254.169.254"):
            fake_addrinfo = [(10, 1, 6, "", (blocked_ip, 0, 0, 0))]
            with patch("socket.getaddrinfo", return_value=fake_addrinfo):
                with pytest.raises(ValueError):
                    validate_target_url("http://trick.internal:5001")

    def test_api_test_endpoints_do_not_leak_stored_secrets_to_new_hosts(self, app, db):
        uid = _create_user(db, "audit_exfil_user")
        db.set_setting("UNIFI_HOST", "192.168.1.1")
        db.set_setting("UNIFI_USER", "admin")
        db.set_setting("UNIFI_PASS", "super-secret-unifi-pass")
        db.set_setting("CF_ZONE_ID", "0123456789abcdef0123456789abcdef")
        db.set_setting("CF_API_TOKEN", "super-secret-cf-token")
        try:
            client = app.test_client()
            client.post("/auth/login/password", json={"username": "audit_exfil_user", "password": "StrongPass1!"})

            # Attacker host without password MUST be rejected (400) before any outbound request
            with patch("main.login_unifi_with_retry") as mock_login:
                resp = client.post("/api/test/unifi", json={"host": "attacker.example"})
                assert resp.status_code == 400
                mock_login.assert_not_called()

            # Path-traversal zone_id MUST be rejected
            with patch("requests.get") as mock_get:
                resp_cf = client.post("/api/test/cloudflare", json={"zone_id": "../../user/tokens"})
                assert resp_cf.status_code == 400
                mock_get.assert_not_called()
        finally:
            db.delete_user(uid)

    def test_2fa_fails_closed_when_pyotp_unavailable_or_decrypt_fails(self, app, db):
        import pyotp
        uid = _create_user(db, "audit_failclosed_2fa")
        db.update_user_totp(uid, pyotp.random_base32())
        try:
            client = app.test_client()
            with patch("main.pyotp", None):
                resp = client.post("/auth/login/password", json={"username": "audit_failclosed_2fa", "password": "StrongPass1!"})
                assert resp.status_code == 503

            # Corrupt ciphertext simulates key mismatch -> must fail closed (503), not bypass 2FA
            with db.get_db() as conn:
                conn.execute("UPDATE users SET totp_secret = ? WHERE id = ?", ("enc:v1:corrupted-token", uid))
                conn.commit()
            resp2 = client.post("/auth/login/password", json={"username": "audit_failclosed_2fa", "password": "StrongPass1!"})
            assert resp2.status_code == 503
        finally:
            db.delete_user(uid)

    def test_reset_password_requires_current_password(self, app, db):
        uid = _create_user(db, "audit_reset_self", "StrongPass1!")
        try:
            client = app.test_client()
            client.post("/auth/login/password", json={"username": "audit_reset_self", "password": "StrongPass1!"})

            resp_no_pw = client.post("/api/users/audit_reset_self/reset-password", json={})
            assert resp_no_pw.status_code == 400

            resp_wrong_pw = client.post("/api/users/audit_reset_self/reset-password", json={"current_password": "Wrong1!"})
            assert resp_wrong_pw.status_code == 403

            resp_ok = client.post("/api/users/audit_reset_self/reset-password", json={"current_password": "StrongPass1!"})
            assert resp_ok.status_code == 200
            new_pw = resp_ok.get_json()["password"]
            assert len(new_pw) >= 12
        finally:
            db.delete_user(uid)

    def test_non_compliant_user_cannot_disable_enforce_2fa(self, app, db):
        uid = _create_user(db, "audit_2fa_selfdisable")
        db.set_setting("ENFORCE_2FA", "1")
        try:
            client = app.test_client()
            client.post("/auth/login/password", json={"username": "audit_2fa_selfdisable", "password": "StrongPass1!"})
            client.post("/settings", data={"ENFORCE_2FA": "0"})
            assert db.get_setting("ENFORCE_2FA") == "1"
        finally:
            db.set_setting("ENFORCE_2FA", "0")
            db.delete_user(uid)

    def test_dummy_api_key_cannot_bypass_csrf(self, app, db):
        uid = _create_user(db, "audit_csrf_dummy")
        prev_csrf = app.config.get("WTF_CSRF_ENABLED", False)
        app.config["WTF_CSRF_ENABLED"] = True
        try:
            client = app.test_client()
            resp = client.post(
                "/api/settings",
                json={"key": "DOMAIN_ROOT", "value": "evil.example.com"},
                headers={"X-API-Key": "definitely-not-a-valid-key"},
            )
            assert resp.status_code == 400
        finally:
            app.config["WTF_CSRF_ENABLED"] = prev_csrf
            db.delete_user(uid)

    def test_onboarding_masks_secrets_and_skips_csrf_token(self, app, db):
        uid = _create_user(db, "audit_onboard_user")
        db.set_setting("CF_API_TOKEN", "onboarding-secret-12345")
        try:
            client = app.test_client()
            client.post("/auth/login/password", json={"username": "audit_onboard_user", "password": "StrongPass1!"})
            resp = client.get("/onboarding")
            assert resp.status_code == 200
            assert "onboarding-secret-12345" not in resp.get_data(as_text=True)

            post_resp = client.post(
                "/onboarding/complete",
                data={"csrf_token": "tok", "DOMAIN_ROOT": "onboard.example.com", "CF_API_TOKEN": ""},
                follow_redirects=False,
            )
            assert post_resp.status_code == 302
            assert db.get_setting("csrf_token") is None
            assert db.get_setting("CF_API_TOKEN") == "onboarding-secret-12345"
        finally:
            db.delete_user(uid)

    def test_redirect_put_preserves_expires_at_when_omitted(self, app, db):
        uid = _create_user(db, "audit_redir_exp")
        api_key = "redir-exp-test-key"
        db.add_api_key(uid, hash_api_key(api_key, db.DATA_DIR), "k")
        headers = {"X-API-Key": api_key}
        try:
            client = app.test_client()
            create_resp = client.post(
                "/api/redirects",
                json={"slug": "exp-keep", "target_type": "url", "target_url": "https://example.com", "expires_at": "2030-01-01T00:00"},
                headers=headers,
            )
            assert create_resp.status_code == 201
            rid = create_resp.get_json()["redirect"]["id"]

            put_resp = client.put(
                f"/api/redirects/{rid}",
                json={"target_type": "url", "target_url": "https://example.org"},
                headers=headers,
            )
            assert put_resp.status_code == 200
            assert put_resp.get_json()["redirect"]["expires_at"] == "2030-01-01T00:00"
            db.delete_redirect(rid)
        finally:
            db.delete_user(uid)

    def test_mixed_routing_modes_isolate_unifi_close_from_vps(self, db):
        import main
        s_unifi = db.add_service("UniFi Svc", "u-router", "u-svc", "http://192.168.1.10:8080", "u", routing_mode="unifi")
        s_vps = db.add_service("VPS Svc", "v-router", "v-svc", "http://192.168.1.11:8081", "v", routing_mode="vps")
        db.update_service_status(s_unifi, True, "u-12345678.example.com", 23456)
        db.update_service_status(s_vps, True, "v-12345678.example.com", 34567)
        try:
            mock_r = MagicMock()
            def _fake_cf(method, endpoint, *args, **kwargs):
                if "rulesets" in endpoint:
                    return {"result": {"id": "rs1", "rules": []}}
                return {"result": []}
            with patch("main.get_redis", return_value=mock_r), \
                 patch("main.toggle_unifi", return_value=True) as mock_toggle, \
                 patch("main.cf_request", side_effect=_fake_cf), \
                 patch("main.sync_unifi_groups"), \
                 patch("main.mqtt_manager.publish_state"):
                res = main.turn_off_service(s_unifi)
                assert "disabled" in res["message"]
                # Even though the VPS service is still active, UniFi MUST be closed!
                mock_toggle.assert_called_once()
                assert mock_toggle.call_args[0][0] is False
        finally:
            db.delete_service(s_unifi)
            db.delete_service(s_vps)
