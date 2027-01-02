import binascii
import hashlib
import io
import ipaddress
import json
import os
import re
import shlex
import subprocess
import paramiko
import database as db
from logging_config import get_logger

logger = get_logger("routeghost.routing")

_WG_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$")
_ENDPOINT_HOST_RE = re.compile(r"^(?:\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]+):(\d{1,5})$")


class TOFUHostKeyPolicy(paramiko.MissingHostKeyPolicy):
    """Trust-On-First-Use SSH host key policy using SHA-256 fingerprints scoped per host:port."""

    def __init__(self, host_id=None):
        self.host_id = host_id

    @staticmethod
    def _load_host_keys():
        raw = db.get_setting("VPS_SSH_HOST_KEY")
        if not raw:
            return {}, None
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed, None
        except (ValueError, TypeError):
            pass
        # Legacy single-string MD5 hex fingerprint from older versions
        return {}, raw.strip()

    def missing_host_key(self, client, hostname, key):
        sha256_fp = "sha256:" + hashlib.sha256(key.asbytes()).hexdigest()
        legacy_md5_fp = binascii.hexlify(key.get_fingerprint()).decode()
        key_id = self.host_id or hostname

        host_map, legacy_fp = self._load_host_keys()

        if key_id in host_map:
            if host_map[key_id] != sha256_fp:
                raise paramiko.SSHException(
                    "SSH host key verification failed: remote host key has changed."
                )
            return

        if legacy_fp:
            if legacy_fp != legacy_md5_fp and legacy_fp != sha256_fp:
                raise paramiko.SSHException(
                    "SSH host key verification failed: remote host key has changed."
                )
            # Transparently upgrade legacy MD5 entry to per-host SHA-256 map
            host_map[key_id] = sha256_fp
            db.set_setting("VPS_SSH_HOST_KEY", json.dumps(host_map))
            return

        host_map[key_id] = sha256_fp
        db.set_setting("VPS_SSH_HOST_KEY", json.dumps(host_map))


def get_routing_mode(service=None):
    if service and service.get('routing_mode'):
        return service['routing_mode']
    return db.get_setting('ROUTING_MODE', 'unifi')


class WireGuardManager:
    @staticmethod
    def _validate_wg_key(value, label):
        if not _WG_KEY_RE.match(value):
            raise ValueError(f"Invalid WireGuard {label} format")

    @staticmethod
    def _validate_endpoint(value):
        match = _ENDPOINT_HOST_RE.match(value)
        if not match:
            raise ValueError("Invalid WireGuard endpoint (expected host:port)")
        port = int(match.group(1))
        if not (1 <= port <= 65535):
            raise ValueError("Invalid WireGuard endpoint port")

    @staticmethod
    def _validate_addresses(value):
        parts = [p.strip() for p in value.split(",") if p.strip()]
        if not parts:
            raise ValueError("Invalid WireGuard address")
        for part in parts:
            ipaddress.ip_interface(part)
        return ", ".join(parts)

    @staticmethod
    def _validate_allowed_ips(value):
        parts = [p.strip() for p in value.split(",") if p.strip()]
        if not parts:
            raise ValueError("Invalid WireGuard AllowedIPs")
        for part in parts:
            ipaddress.ip_network(part, strict=False)
        return ", ".join(parts)

    @staticmethod
    def create_config():
        """Creates the wg0.conf file from validated settings with 0600 permissions."""
        def clean(value):
            if not value:
                return ""
            return str(value).replace('\n', '').replace('\r', '').strip()

        private_key = clean(db.get_setting('WG_PRIVATE_KEY'))
        address = clean(db.get_setting('WG_CLIENT_ADDRESS'))
        peer_public_key = clean(db.get_setting('WG_SERVER_PUBLIC_KEY'))
        endpoint = clean(db.get_setting('WG_SERVER_ENDPOINT'))
        allowed_ips = clean(db.get_setting('WG_ALLOWED_IPS', '0.0.0.0/0')) or '0.0.0.0/0'

        if not all([private_key, address, peer_public_key, endpoint]):
            return False, "Missing WireGuard configuration"

        if not _WG_KEY_RE.match(private_key):
            return False, "Invalid WireGuard private key format"
        if not _WG_KEY_RE.match(peer_public_key):
            return False, "Invalid WireGuard server public key format"

        try:
            address = WireGuardManager._validate_addresses(address)
        except ValueError:
            return False, "Invalid WireGuard client address (expected CIDR format)"

        try:
            WireGuardManager._validate_endpoint(endpoint)
        except ValueError:
            return False, "Invalid WireGuard endpoint or port (expected host:port)"

        try:
            allowed_ips = WireGuardManager._validate_allowed_ips(allowed_ips)
        except ValueError:
            return False, "Invalid WireGuard AllowedIPs CIDR format"

        config_content = (
            "[Interface]\n"
            f"PrivateKey = {private_key}\n"
            f"Address = {address}\n\n"
            "[Peer]\n"
            f"PublicKey = {peer_public_key}\n"
            f"Endpoint = {endpoint}\n"
            f"AllowedIPs = {allowed_ips}\n"
            "PersistentKeepalive = 25\n"
        )
        config_dir = '/etc/wireguard'
        config_path = os.path.join(config_dir, 'wg0.conf')
        try:
            os.makedirs(config_dir, exist_ok=True)
            fd = os.open(config_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, config_content.encode("utf-8"))
            finally:
                os.close(fd)
            return True, config_path
        except Exception as e:
            logger.error("Failed to write WireGuard config: %s", e)
            return False, "Failed to write WireGuard configuration file."

    @staticmethod
    def up():
        """Brings up the WireGuard interface."""
        try:
            subprocess.check_call(['ip', 'link', 'show', 'wg0'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True, "Already up"
        except (subprocess.CalledProcessError, FileNotFoundError):
            pass

        success, msg = WireGuardManager.create_config()
        if not success:
            return False, msg

        try:
            subprocess.check_call(['wg-quick', 'up', 'wg0'])
            return True, "Interface up"
        except (subprocess.CalledProcessError, FileNotFoundError, PermissionError) as e:
            logger.error("wg-quick up failed: %s", e)
            return False, "Failed to bring up WireGuard interface."

    @staticmethod
    def down():
        """Brings down the WireGuard interface."""
        try:
            subprocess.check_call(['wg-quick', 'down', 'wg0'])
            return True, "Interface down"
        except (subprocess.CalledProcessError, FileNotFoundError, PermissionError):
            try:
                subprocess.check_call(['ip', 'link', 'del', 'wg0'])
            except (subprocess.CalledProcessError, FileNotFoundError, PermissionError):
                pass
            return True, "Interface down (or already down)"


class VPSManager:
    @staticmethod
    def _load_pkey(key_content):
        """Parse an SSH private key in memory (no temp file written to disk)."""
        normalized = key_content.strip() + "\n"
        key_classes = [paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey]
        last_err = None
        for cls in key_classes:
            try:
                return cls.from_private_key(io.StringIO(normalized))
            except (paramiko.SSHException, ValueError) as e:
                last_err = e
        raise paramiko.SSHException(f"Unsupported or invalid SSH private key: {last_err}")

    @staticmethod
    def get_ssh_client(timeout=5):
        host = db.get_setting('VPS_HOST')
        user = db.get_setting('VPS_SSH_USER', 'root') or 'root'
        try:
            port = int(db.get_setting('VPS_SSH_PORT', '22') or 22)
        except (ValueError, TypeError):
            port = 22
        key_content = db.get_setting('VPS_SSH_KEY')

        if not all([host, user, key_content]):
            raise Exception("Missing VPS SSH configuration")

        pkey = VPSManager._load_pkey(key_content)
        client = paramiko.SSHClient()
        known_hosts_path = os.path.expanduser('~/.ssh/known_hosts')
        if os.path.exists(known_hosts_path):
            client.load_system_host_keys(known_hosts_path)
        client.set_missing_host_key_policy(TOFUHostKeyPolicy(f"{host}:{port}"))
        client.connect(host, port=port, username=user, pkey=pkey, timeout=timeout, look_for_keys=False, allow_agent=False)
        return client

    @staticmethod
    def forward_port(public_port, local_ip, local_port):
        """Adds iptables DNAT + MASQUERADE rules on VPS to forward traffic."""
        pub_port = int(public_port)
        loc_port = int(local_port)
        if not (1 <= pub_port <= 65535 and 1 <= loc_port <= 65535):
            raise ValueError("Port numbers must be between 1 and 65535")
        ip_obj = ipaddress.ip_address(str(local_ip).strip())
        dest = f"[{ip_obj}]:{loc_port}" if ip_obj.version == 6 else f"{ip_obj}:{loc_port}"

        client = VPSManager.get_ssh_client()
        try:
            VPSManager.cleanup_port_forward(pub_port, client=client)

            cmds = []
            check_masq = "iptables -t nat -C POSTROUTING -j MASQUERADE"
            _, stdout, _ = client.exec_command(check_masq)  # nosec B601
            if stdout.channel.recv_exit_status() != 0:
                cmds.append("iptables -t nat -A POSTROUTING -j MASQUERADE")

            cmds.append(
                f"iptables -t nat -A PREROUTING -p tcp --dport {shlex.quote(str(pub_port))} "
                f"-j DNAT --to-destination {shlex.quote(dest)}"
            )

            for cmd in cmds:
                _, stdout, stderr = client.exec_command(cmd)  # nosec B601
                if stdout.channel.recv_exit_status() != 0:
                    error = stderr.read().decode().strip()
                    raise RuntimeError(f"VPS command failed: {cmd} -> {error}")

            return True
        finally:
            client.close()

    @staticmethod
    def cleanup_port_forward(public_port, client=None):
        """Remove exact DNAT rules matching public_port and wait for remote completion."""
        pub_port = int(public_port)
        if not (1 <= pub_port <= 65535):
            raise ValueError("Port number must be between 1 and 65535")

        should_close = False
        if not client:
            try:
                client = VPSManager.get_ssh_client()
                should_close = True
            except Exception as e:
                logger.warning("Failed to connect to VPS for port cleanup: %s", e)
                return False

        try:
            _, stdout, _ = client.exec_command("iptables-save -t nat")  # nosec B601
            stdout.channel.recv_exit_status()
            rules = stdout.read().decode().splitlines()

            exact_rule_re = re.compile(
                rf"^-A ([A-Z_]+) -p tcp(?: -m tcp)? --dport {pub_port} -j DNAT --to-destination [\d\.:]+$"
            )
            for raw_rule in rules:
                rule = raw_rule.strip()
                if exact_rule_re.match(rule):
                    del_cmd = f"iptables -t nat {rule.replace('-A ', '-D ', 1)}"
                    _, del_out, del_err = client.exec_command(del_cmd)  # nosec B601
                    if del_out.channel.recv_exit_status() != 0:
                        logger.warning(
                            "Failed to delete VPS iptables rule '%s': %s",
                            del_cmd,
                            del_err.read().decode().strip(),
                        )
            return True
        finally:
            if should_close:
                client.close()

    @staticmethod
    def test_connection(host, user, port, key_content):
        client = None
        try:
            port_int = int(port)
            if not (1 <= port_int <= 65535):
                return False, "Invalid SSH port."
            pkey = VPSManager._load_pkey(key_content)
            client = paramiko.SSHClient()
            known_hosts_path = os.path.expanduser('~/.ssh/known_hosts')
            if os.path.exists(known_hosts_path):
                client.load_system_host_keys(known_hosts_path)
            client.set_missing_host_key_policy(TOFUHostKeyPolicy(f"{host}:{port_int}"))
            client.connect(host, port=port_int, username=user, pkey=pkey, timeout=5, look_for_keys=False, allow_agent=False)
            return True, "Connection successful"
        except paramiko.SSHException as e:
            logger.warning("VPS SSH verification/connection error: %s", e)
            return False, "SSH authentication or host key verification failed."
        except Exception as e:
            logger.warning("VPS SSH test connection failed: %s", e)
            return False, "Could not connect to VPS SSH server."
        finally:
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass
