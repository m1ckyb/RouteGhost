"""Unit tests for routing.py (TOFUHostKeyPolicy, WireGuardManager, VPSManager)."""
import hashlib
import json
from unittest.mock import MagicMock, patch

import paramiko
import pytest

import routing


def _make_fake_key(raw_bytes=b"fake-host-key-bytes-1", md5_bytes=b"\xaa" * 16):
    key = MagicMock()
    key.asbytes.return_value = raw_bytes
    key.get_fingerprint.return_value = md5_bytes
    return key


class TestTOFUHostKeyPolicy:
    def test_pins_sha256_key_on_first_use_and_accepts_repeat(self, db):
        db.delete_setting("VPS_SSH_HOST_KEY")
        policy = routing.TOFUHostKeyPolicy("1.2.3.4:22")
        key = _make_fake_key(b"host-a-key")

        policy.missing_host_key(MagicMock(), "1.2.3.4", key)
        stored = json.loads(db.get_setting("VPS_SSH_HOST_KEY"))
        expected_fp = "sha256:" + hashlib.sha256(b"host-a-key").hexdigest()
        assert stored["1.2.3.4:22"] == expected_fp

        # Repeat connection with same key succeeds
        policy.missing_host_key(MagicMock(), "1.2.3.4", key)

    def test_rejects_mitm_key_change(self, db):
        db.delete_setting("VPS_SSH_HOST_KEY")
        policy = routing.TOFUHostKeyPolicy("1.2.3.4:22")
        policy.missing_host_key(MagicMock(), "1.2.3.4", _make_fake_key(b"legit-key"))

        with pytest.raises(paramiko.SSHException, match="changed"):
            policy.missing_host_key(MagicMock(), "1.2.3.4", _make_fake_key(b"attacker-key"))

    def test_keys_are_scoped_per_host(self, db):
        db.delete_setting("VPS_SSH_HOST_KEY")
        routing.TOFUHostKeyPolicy("host-a:22").missing_host_key(MagicMock(), "host-a", _make_fake_key(b"key-a"))
        routing.TOFUHostKeyPolicy("host-b:22").missing_host_key(MagicMock(), "host-b", _make_fake_key(b"key-b"))

        stored = json.loads(db.get_setting("VPS_SSH_HOST_KEY"))
        assert "host-a:22" in stored
        assert "host-b:22" in stored
        assert stored["host-a:22"] != stored["host-b:22"]

    def test_upgrades_legacy_md5_fingerprint(self, db):
        key = _make_fake_key(b"legacy-key", md5_bytes=b"\x01\x02" * 8)
        db.set_setting("VPS_SSH_HOST_KEY", (b"\x01\x02" * 8).hex())

        routing.TOFUHostKeyPolicy("legacy.example:22").missing_host_key(MagicMock(), "legacy.example", key)
        stored = json.loads(db.get_setting("VPS_SSH_HOST_KEY"))
        assert stored["legacy.example:22"] == "sha256:" + hashlib.sha256(b"legacy-key").hexdigest()


class TestWireGuardManagerValidation:
    def test_rejects_invalid_keys_and_injection(self, db):
        db.set_setting("WG_PRIVATE_KEY", "not-a-valid-wg-key")
        db.set_setting("WG_CLIENT_ADDRESS", "10.0.0.2/24")
        db.set_setting("WG_SERVER_PUBLIC_KEY", "A" * 43 + "=")
        db.set_setting("WG_SERVER_ENDPOINT", "1.2.3.4:51820")

        ok, msg = routing.WireGuardManager.create_config()
        assert ok is False
        assert "private key" in msg.lower()

    def test_rejects_invalid_endpoint_port(self, db):
        valid_key = "A" * 42 + "A="
        db.set_setting("WG_PRIVATE_KEY", valid_key)
        db.set_setting("WG_CLIENT_ADDRESS", "10.0.0.2/24")
        db.set_setting("WG_SERVER_PUBLIC_KEY", valid_key)
        db.set_setting("WG_SERVER_ENDPOINT", "1.2.3.4:99999")

        ok, msg = routing.WireGuardManager.create_config()
        assert ok is False
        assert "port" in msg.lower()


class TestVPSManagerPortForwarding:
    def test_cleanup_matches_exact_port_and_waits_for_exit_status(self):
        mock_client = MagicMock()
        iptables_output = (
            "-A PREROUTING -p tcp -m tcp --dport 8080 -j DNAT --to-destination 10.0.0.2:8080\n"
            "-A PREROUTING -p tcp -m tcp --dport 80 -j DNAT --to-destination 10.0.0.2:80\n"
            "-A PREROUTING -p tcp -m tcp --dport 8000 -j DNAT --to-destination 10.0.0.2:8000\n"
        ).encode()

        list_out = MagicMock()
        list_out.read.return_value = iptables_output
        list_out.channel.recv_exit_status.return_value = 0

        del_out = MagicMock()
        del_out.channel.recv_exit_status.return_value = 0
        del_err = MagicMock()
        del_err.read.return_value = b""

        mock_client.exec_command.side_effect = [
            (MagicMock(), list_out, MagicMock()),
            (MagicMock(), del_out, del_err),
        ]

        ok = routing.VPSManager.cleanup_port_forward(80, client=mock_client)
        assert ok is True
        assert mock_client.exec_command.call_count == 2
        del_cmd = mock_client.exec_command.call_args_list[1][0][0]
        assert "--dport 80 " in del_cmd
        assert "8080" not in del_cmd
        assert "8000" not in del_cmd
        del_out.channel.recv_exit_status.assert_called_once()

    def test_forward_port_closes_ssh_on_error(self):
        mock_client = MagicMock()
        masq_out = MagicMock()
        masq_out.channel.recv_exit_status.return_value = 0
        fail_out = MagicMock()
        fail_out.channel.recv_exit_status.return_value = 1
        fail_err = MagicMock()
        fail_err.read.return_value = b"iptables error"

        mock_client.exec_command.side_effect = [
            (MagicMock(), masq_out, MagicMock()),
            (MagicMock(), fail_out, fail_err),
        ]

        with patch.object(routing.VPSManager, "get_ssh_client", return_value=mock_client), \
             patch.object(routing.VPSManager, "cleanup_port_forward", return_value=True):
            with pytest.raises(RuntimeError, match="VPS command failed"):
                routing.VPSManager.forward_port(443, "10.0.0.2", 12345)

        mock_client.close.assert_called_once()
