"""Unit tests for mqtt_handler.py (config parsing, LWT, discovery, subscriptions, stop ordering)."""
from unittest.mock import MagicMock, patch

from mqtt_handler import MQTTHandler


class TestMQTTHandler:
    def test_load_config_handles_empty_or_invalid_port(self, db):
        db.set_setting("MQTT_ENABLED", "1")
        db.set_setting("MQTT_HOST", "mqtt.local")
        db.set_setting("MQTT_PORT", "")

        handler = MQTTHandler()
        handler.load_config()
        assert handler.port == 1883

        db.set_setting("MQTT_PORT", "not-a-port")
        handler.load_config()
        assert handler.port == 1883

    def test_start_sets_lwt_and_stop_disconnects_before_loop_stop(self, db):
        db.set_setting("MQTT_ENABLED", "1")
        db.set_setting("MQTT_HOST", "mqtt.local")
        db.set_setting("MQTT_PORT", "1883")

        call_order = []
        mock_client = MagicMock()
        mock_client.is_connected.return_value = True
        mock_client.disconnect.side_effect = lambda: call_order.append("disconnect")
        mock_client.loop_stop.side_effect = lambda: call_order.append("loop_stop")

        handler = MQTTHandler()
        with patch("mqtt_handler._create_mqtt_client", return_value=mock_client):
            handler.start()
            mock_client.will_set.assert_called_once_with("routeghost/status", "offline", retain=True)
            assert handler.running is True

            handler.stop()
            assert handler.running is False
            assert call_order == ["disconnect", "loop_stop"]
            mock_client.publish.assert_any_call("routeghost/status", "offline", retain=True)

    def test_publish_discovery_subscribes_to_new_service_command_topic(self, db):
        mock_client = MagicMock()
        mock_client.is_connected.return_value = True
        handler = MQTTHandler()
        handler.client = mock_client

        svc = {
            "id": 42,
            "name": "Jellyfin",
            "router_name": "jf",
            "service_name": "jf-svc",
            "target_url": "http://192.168.1.5:8096",
            "subdomain_prefix": "jf",
            "enabled": 0,
            "routing_mode": "unifi",
        }
        handler.publish_discovery(svc)
        mock_client.subscribe.assert_called_once_with("routeghost/service/42/set")

    def test_on_message_routes_service_and_global_commands(self):
        received = []
        handler = MQTTHandler(command_callback=lambda target, cmd: received.append((target, cmd)))

        def _msg(topic, payload):
            m = MagicMock()
            m.topic = topic
            m.payload = payload.encode()
            return m

        handler.on_message(None, None, _msg("routeghost/service/7/set", "on"))
        handler.on_message(None, None, _msg("routeghost/service/7/set", "off"))
        handler.on_message(None, None, _msg("routeghost/service/7/set", "rotate"))
        handler.on_message(None, None, _msg("routeghost/global/set", "all_on"))
        handler.on_message(None, None, _msg("routeghost/global/set", "all_off"))
        handler.on_message(None, None, _msg("routeghost/global/set", "rotate_port"))
        # Malformed topics should not raise
        handler.on_message(None, None, _msg("routeghost/service/not-an-int/set", "ON"))

        assert received == [
            (7, "ON"),
            (7, "OFF"),
            (7, "ROTATE"),
            ("global", "ALL_ON"),
            ("global", "ALL_OFF"),
            ("global", "ROTATE_PORT"),
        ]
