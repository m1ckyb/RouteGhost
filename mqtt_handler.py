import json
import os
import threading
import paho.mqtt.client as mqtt
import database as db
from logging_config import get_logger

logger = get_logger("routeghost.mqtt")


def _get_app_version():
    """Read application version from VERSION.txt."""
    try:
        version_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "VERSION.txt")
        if os.path.exists(version_path):
            with open(version_path, "r", encoding="utf-8") as f:
                return f.read().strip()
    except OSError:
        pass
    return "unknown"


def _create_mqtt_client():
    """Create a paho-mqtt Client compatible with paho-mqtt 2.x without deprecation warnings."""
    if hasattr(mqtt, "CallbackAPIVersion"):
        return mqtt.Client(mqtt.CallbackAPIVersion.VERSION1)
    return mqtt.Client()


class MQTTHandler:
    def __init__(self, command_callback=None):
        self.client = None
        self.enabled = False
        self.host = None
        self.port = 1883
        self.username = None
        self.password = None
        self.use_tls = False
        self.discovery_prefix = "homeassistant"
        self.command_callback = command_callback
        self.running = False
        self._lock = threading.RLock()

    def _get_connected_client(self):
        """Return the active MQTT client safely under lock if connected."""
        with self._lock:
            client = self.client
            if client and client.is_connected():
                return client
            return None

    def load_config(self):
        """Load MQTT configuration from database with safe type parsing."""
        self.enabled = db.get_setting("MQTT_ENABLED", "0") == "1"
        self.host = db.get_setting("MQTT_HOST")
        raw_port = db.get_setting("MQTT_PORT", "1883")
        try:
            self.port = int(raw_port) if raw_port and str(raw_port).strip() else 1883
        except (ValueError, TypeError):
            logger.warning("⚠️ Invalid MQTT_PORT '%s', defaulting to 1883.", raw_port)
            self.port = 1883
        self.username = db.get_setting("MQTT_USER")
        self.password = db.get_setting("MQTT_PASS")
        self.use_tls = db.get_setting("MQTT_TLS", "0") == "1" or self.port == 8883
        self.discovery_prefix = db.get_setting("MQTT_DISCOVERY_PREFIX", "homeassistant") or "homeassistant"

    def start(self):
        """Start the MQTT client if enabled."""
        with self._lock:
            self.load_config()

            if not self.enabled:
                if self.running:
                    self.stop()
                return

            if not self.host:
                logger.warning("⚠️ MQTT enabled but no host configured.")
                return

            if self.running:
                self.stop()

            try:
                client = _create_mqtt_client()
                if self.username:
                    client.username_pw_set(self.username, self.password)
                if self.use_tls:
                    client.tls_set()

                # Last Will and Testament ensures HA sees offline state on crashes
                client.will_set("routeghost/status", "offline", retain=True)
                client.on_connect = self.on_connect
                client.on_message = self.on_message
                client.on_disconnect = self.on_disconnect

                self.client = client
                logger.info("🔹 Connecting to MQTT Broker at %s:%s...", self.host, self.port)
                client.connect_async(self.host, self.port, 60)
                client.loop_start()
                self.running = True

            except Exception as e:
                logger.error("❌ Failed to start MQTT client: %s", e)
                self.client = None
                self.running = False

    def stop(self):
        """Stop the MQTT client cleanly, flushing offline status before stopping the network loop."""
        with self._lock:
            client = self.client
            self.client = None
            self.running = False
            if client:
                logger.info("🔹 Stopping MQTT client...")
                try:
                    if client.is_connected():
                        client.publish("routeghost/status", "offline", retain=True)
                        client.publish(f"{self.discovery_prefix}/button/routeghost/rotate_port/config", "", retain=True)
                        client.publish(f"{self.discovery_prefix}/button/routeghost/all_on/config", "", retain=True)
                        client.publish(f"{self.discovery_prefix}/button/routeghost/all_off/config", "", retain=True)
                except Exception:
                    pass
                try:
                    client.disconnect()
                except Exception:
                    pass
                try:
                    client.loop_stop()
                except Exception:
                    pass

    def on_connect(self, client, userdata, flags, rc):
        if rc == 0:
            logger.info("✅ Connected to MQTT Broker")
            self.publish_all_discovery()
            self.subscribe_all()
        else:
            logger.error("❌ MQTT Connection failed with code %s", rc)

    def on_disconnect(self, client, userdata, rc):
        if rc != 0:
            logger.warning("⚠️ MQTT Unexpected disconnection. Auto-reconnect should handle this.")
        else:
            logger.info("🔹 MQTT Disconnected")

    def on_message(self, client, userdata, msg):
        try:
            parts = msg.topic.split('/')
            if len(parts) >= 3 and parts[0] == "routeghost":
                payload = msg.payload.decode().upper()

                # Service commands: routeghost/service/<service_id>/set
                if len(parts) >= 4 and parts[1] == "service" and parts[3] == "set":
                    service_id = int(parts[2])
                    if self.command_callback:
                        if payload == "ON":
                            logger.info("🔹 MQTT Command: Turn ON Service %s", service_id)
                            self.command_callback(service_id, "ON")
                        elif payload == "OFF":
                            logger.info("🔹 MQTT Command: Turn OFF Service %s", service_id)
                            self.command_callback(service_id, "OFF")
                        elif payload == "ROTATE":
                            logger.info("🔹 MQTT Command: Rotate Service %s", service_id)
                            self.command_callback(service_id, "ROTATE")

                # Global commands: routeghost/global/set
                elif parts[1] == "global" and parts[2] == "set":
                    if self.command_callback:
                        if payload in ["ALL_ON", "ALL_OFF", "ROTATE_PORT"]:
                            logger.info("🔹 MQTT Global Command: %s", payload)
                            self.command_callback("global", payload)

        except Exception as e:
            logger.error("❌ Error handling MQTT message: %s", e)

    def subscribe_service(self, service_id):
        """Subscribe to command topic for a single service."""
        client = self._get_connected_client()
        if not client:
            return
        client.subscribe(f"routeghost/service/{service_id}/set")

    def subscribe_all(self):
        """Subscribe to command topics for all services and global commands."""
        client = self._get_connected_client()
        if not client:
            return

        client.subscribe("routeghost/global/set")
        services = db.get_all_services()
        for service in services:
            client.subscribe(f"routeghost/service/{service['id']}/set")

    def publish_discovery(self, service):
        """Publish Home Assistant Discovery config and subscribe to commands for a service."""
        client = self._get_connected_client()
        if not client:
            return

        service_id = service['id']
        unique_id = f"routeghost_service_{service_id}"

        # Ensure command topic is subscribed immediately for newly created services
        client.subscribe(f"routeghost/service/{service_id}/set")

        # 1. Switch for Service Control
        topic = f"{self.discovery_prefix}/switch/routeghost/{service_id}/config"
        payload = {
            "name": f"RouteGhost {service['name']}",
            "unique_id": unique_id,
            "command_topic": f"routeghost/service/{service_id}/set",
            "state_topic": f"routeghost/service/{service_id}/state",
            "json_attributes_topic": f"routeghost/service/{service_id}/attributes",
            "availability_topic": "routeghost/status",
            "device": {
                "identifiers": ["routeghost_main"],
                "name": "RouteGhost Manager",
                "manufacturer": "RouteGhost",
                "model": "RouteGhost Gateway",
                "sw_version": _get_app_version()
            }
        }
        client.publish(topic, json.dumps(payload), retain=True)

        # 2. Button for URL Rotation
        rotate_topic = f"{self.discovery_prefix}/button/routeghost/{service_id}_rotate/config"
        rotate_payload = {
            "name": f"Rotate {service['name']} URL",
            "unique_id": f"{unique_id}_rotate",
            "command_topic": f"routeghost/service/{service_id}/set",
            "payload_press": "ROTATE",
            "icon": "mdi:refresh",
            "availability_topic": "routeghost/status",
            "device": {
                "identifiers": ["routeghost_main"]
            }
        }
        client.publish(rotate_topic, json.dumps(rotate_payload), retain=True)

        is_active = service['enabled'] == 1
        self.publish_state(service, is_active)

    def publish_global_discovery(self):
        """Publish discovery for global buttons (Rotate Port, All On, All Off)."""
        client = self._get_connected_client()
        if not client:
            return

        rotate_port_topic = f"{self.discovery_prefix}/button/routeghost/rotate_port/config"
        rotate_port_payload = {
            "name": "Rotate Firewall Port",
            "unique_id": "routeghost_rotate_port",
            "command_topic": "routeghost/global/set",
            "payload_press": "ROTATE_PORT",
            "icon": "mdi:shield-sync",
            "availability_topic": "routeghost/status",
            "device": {
                "identifiers": ["routeghost_main"],
                "name": "RouteGhost Manager",
                "manufacturer": "RouteGhost",
                "model": "RouteGhost Gateway",
                "sw_version": _get_app_version()
            }
        }
        client.publish(rotate_port_topic, json.dumps(rotate_port_payload), retain=True)

        all_on_topic = f"{self.discovery_prefix}/button/routeghost/all_on/config"
        all_on_payload = {
            "name": "Turn All Services ON",
            "unique_id": "routeghost_all_on",
            "command_topic": "routeghost/global/set",
            "payload_press": "ALL_ON",
            "icon": "mdi:play-all",
            "availability_topic": "routeghost/status",
            "device": {"identifiers": ["routeghost_main"]}
        }
        client.publish(all_on_topic, json.dumps(all_on_payload), retain=True)

        all_off_topic = f"{self.discovery_prefix}/button/routeghost/all_off/config"
        all_off_payload = {
            "name": "Turn All Services OFF",
            "unique_id": "routeghost_all_off",
            "command_topic": "routeghost/global/set",
            "payload_press": "ALL_OFF",
            "icon": "mdi:stop-all",
            "availability_topic": "routeghost/status",
            "device": {"identifiers": ["routeghost_main"]}
        }
        client.publish(all_off_topic, json.dumps(all_off_payload), retain=True)

    def publish_all_discovery(self):
        """Publish discovery for all services and availability."""
        client = self._get_connected_client()
        if not client:
            return

        client.publish("routeghost/status", "online", retain=True)
        self.publish_global_discovery()

        services = db.get_all_services()
        for service in services:
            self.publish_discovery(service)

    def remove_discovery(self, service_id):
        """Remove Home Assistant Discovery config for a service."""
        client = self._get_connected_client()
        if not client:
            return

        client.unsubscribe(f"routeghost/service/{service_id}/set")
        client.publish(f"{self.discovery_prefix}/switch/routeghost/{service_id}/config", "", retain=True)
        client.publish(f"{self.discovery_prefix}/button/routeghost/{service_id}_rotate/config", "", retain=True)
        client.publish(f"routeghost/service/{service_id}/state", "", retain=True)
        client.publish(f"routeghost/service/{service_id}/attributes", "", retain=True)

    def remove_global_discovery(self):
        """Clear global button discovery."""
        client = self._get_connected_client()
        if not client:
            return

        client.publish(f"{self.discovery_prefix}/button/routeghost/rotate_port/config", "", retain=True)
        client.publish(f"{self.discovery_prefix}/button/routeghost/all_on/config", "", retain=True)
        client.publish(f"{self.discovery_prefix}/button/routeghost/all_off/config", "", retain=True)

    def publish_state(self, service_dict_or_id, is_active, healthy=None):
        """Publish state update and attributes for a service."""
        client = self._get_connected_client()
        if not client:
            return

        if isinstance(service_dict_or_id, dict):
            service_id = service_dict_or_id['id']
            service = service_dict_or_id
        else:
            service_id = service_dict_or_id
            service = db.get_service(service_id)

        if not service:
            return

        topic = f"routeghost/service/{service_id}/state"
        state = "ON" if is_active else "OFF"
        client.publish(topic, state, retain=True)

        attr_topic = f"routeghost/service/{service_id}/attributes"

        current_url = "N/A"
        if service.get('current_hostname'):
            hostname = service['current_hostname']
            if service.get('current_port') == 80:
                current_url = f"http://{hostname}"
            else:
                current_url = f"https://{hostname}"

        routing_mode = service.get('routing_mode', 'unifi')
        routing_label = "VPS Gateway" if routing_mode == 'vps' else "Cloudflare"

        attributes = {
            "routing_mode": routing_label,
            "router": service.get('router_name', 'N/A'),
            "service": service.get('service_name', 'N/A'),
            "target": service.get('target_url', 'N/A'),
            "prefix": service.get('subdomain_prefix', 'N/A'),
            "current_url": current_url,
            "health": "Healthy" if (healthy if healthy is not None else True) else "Unhealthy"
        }

        client.publish(attr_topic, json.dumps(attributes), retain=True)

    def reload(self):
        """Reload configuration and restart."""
        self.start()


# Global instance
mqtt_manager = MQTTHandler()
