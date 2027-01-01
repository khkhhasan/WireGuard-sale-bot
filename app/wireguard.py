import logging
import subprocess
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import quote, urlencode

from .config import Settings, get_settings
from .models import MikroTikServer, Service
from .security import decrypt_private_key, decrypt_secret

logger = logging.getLogger(__name__)

# The user-supplied URI format uses this MTU. It is intentionally URI-only:
# Service has no MTU column and build_config remains unchanged.
WIREGUARD_URI_MTU = "1280"


class ProvisioningError(RuntimeError):
    """A network operation could not be completed safely."""


@dataclass(frozen=True)
class PeerSpec:
    username: str
    public_key: str
    address: str
    service_ref: str


@dataclass(frozen=True)
class PeerStats:
    rx: int
    tx: int


@dataclass(frozen=True)
class WireGuardServerSpec:
    endpoint: str
    public_key: str


class Provisioner(Protocol):
    def provision(self, peer: PeerSpec) -> None:
        ...

    def revoke(self, peer: PeerSpec) -> None:
        ...

    def read_peer_stats(self, peer: PeerSpec) -> PeerStats:
        ...


class UnconfiguredProvisioner:
    def provision(self, peer: PeerSpec) -> None:
        raise ProvisioningError(
            "Provisioning is not configured. Set PROVISIONER=local or PROVISIONER=mikrotik."
        )

    def revoke(self, peer: PeerSpec) -> None:
        raise ProvisioningError("Provisioning is not configured.")

    def read_peer_stats(self, peer: PeerSpec) -> PeerStats:
        raise ProvisioningError("Traffic accounting is not configured.")


class LocalWireGuardProvisioner:
    """Provision peers on an already configured wg interface on this host."""

    def __init__(self, settings: Settings):
        self.interface = settings.wireguard_interface

    def _run(self, args: list[str]) -> str:
        try:
            result = subprocess.run(
                args,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
            raise ProvisioningError(f"WireGuard command failed: {exc}") from exc
        if result.returncode:
            # Do not include command arguments: they contain public keys only, but
            # keeping errors concise also avoids leaking server details in chats.
            detail = (result.stderr or result.stdout or "unknown error").strip()
            raise ProvisioningError(f"WireGuard command failed: {detail}")
        return result.stdout.strip()

    def provision(self, peer: PeerSpec) -> None:
        self._run([
            "wg", "set", self.interface,
            "peer", peer.public_key,
            "allowed-ips", peer.address,
            "persistent-keepalive", "25",
        ])

    def revoke(self, peer: PeerSpec) -> None:
        self._run(["wg", "set", self.interface, "peer", peer.public_key, "remove"])

    def read_peer_stats(self, peer: PeerSpec) -> PeerStats:
        output = self._run([
            "wg", "show", self.interface, "peer", peer.public_key, "transfer",
        ])
        fields = output.split()
        if len(fields) < 2:
            raise ProvisioningError("Could not read WireGuard peer counters.")
        try:
            return PeerStats(rx=int(fields[-2]), tx=int(fields[-1]))
        except ValueError as exc:
            raise ProvisioningError("Invalid WireGuard peer counters.") from exc


class MikroTikProvisioner:
    """RouterOS v7 WireGuard peer provisioner using the RouterOS API."""

    def __init__(self, settings: Settings):
        if not all((settings.mikrotik_host, settings.mikrotik_username)):
            raise ProvisioningError("MikroTik host and username are required.")
        self.settings = settings

    def _connect(self):
        try:
            import routeros_api
        except ImportError as exc:
            raise ProvisioningError("Install routeros-api to use MikroTik provisioning.") from exc
        pool = None
        try:
            pool = routeros_api.RouterOsApiPool(
                host=self.settings.mikrotik_host,
                port=(
                    self.settings.mikrotik_ssl_port
                    if self.settings.mikrotik_use_ssl
                    else self.settings.mikrotik_port
                ),
                username=self.settings.mikrotik_username,
                password=self.settings.mikrotik_password,
                # Newer RouterOS releases may reject the legacy challenge-response
                # login.  Use plaintext credentials only inside the encrypted
                # API-SSL tunnel.  Never send a clear-text /login password on the
                # non-SSL API port; retain legacy auth there for older routers.
                plaintext_login=self.settings.mikrotik_use_ssl,
                use_ssl=self.settings.mikrotik_use_ssl,
                ssl_verify=self.settings.mikrotik_ssl_verify,
                ssl_verify_hostname=self.settings.mikrotik_ssl_verify,
            )
            api = pool.get_api()
        except Exception as exc:  # noqa: BLE001 - sanitize routeros-api payloads
            if pool is not None:
                try:
                    pool.disconnect()
                except Exception:  # noqa: BLE001 - cleanup is best-effort
                    logger.warning("MikroTik disconnect failed during cleanup")
            # routeros-api can include the complete /login command in its
            # exception. Never propagate that payload or its traceback.
            logger.warning("MikroTik connection failed (%s)", type(exc).__name__)
            raise ProvisioningError(
                "Could not connect to MikroTik; check API credentials, service, "
                "and SSL/certificate settings."
            ) from None
        return api, pool

    def provision(self, peer: PeerSpec) -> None:
        api, pool = self._connect()
        try:
            resource = api.get_resource("/interface/wireguard/peers")
            existing = resource.get() or []
            if any(item.get("name") == peer.username for item in existing):
                raise ProvisioningError("A WireGuard peer with this name already exists.")
            resource.add(**{
                "interface": self.settings.mikrotik_wireguard_interface,
                "name": peer.username,
                "public-key": peer.public_key,
                "allowed-address": peer.address,
                "comment": f"wireguard-sale-bot:{peer.service_ref}",
            })
        except ProvisioningError:
            raise
        except Exception as exc:  # noqa: BLE001 - sanitize routeros-api payloads
            logger.warning("MikroTik provisioning failed (%s)", type(exc).__name__)
            raise ProvisioningError(
                "MikroTik provisioning failed; check the API connection and credentials."
            ) from None
        finally:
            pool.disconnect()

    def revoke(self, peer: PeerSpec) -> None:
        api, pool = self._connect()
        try:
            resource = api.get_resource("/interface/wireguard/peers")
            for item in resource.get() or []:
                if item.get("name") == peer.username:
                    resource.remove(**{".id": item[".id"]})
        except Exception as exc:  # noqa: BLE001 - sanitize routeros-api payloads
            logger.warning("MikroTik revocation failed (%s)", type(exc).__name__)
            raise ProvisioningError(
                "MikroTik revocation failed; check the API connection and credentials."
            ) from None
        finally:
            pool.disconnect()

    def read_peer_stats(self, peer: PeerSpec) -> PeerStats:
        """Read RouterOS's cumulative per-peer RX and TX byte counters."""
        api, pool = self._connect()
        try:
            resource = api.get_resource("/interface/wireguard/peers")
            for item in resource.get() or []:
                if item.get("name") != peer.username:
                    continue
                try:
                    # RouterOS API stringifies integer fields. Parse explicitly;
                    # the library's default structure otherwise leaves them as
                    # StringField values.
                    rx = int(item.get("rx") or 0)
                    tx = int(item.get("tx") or 0)
                except (TypeError, ValueError) as exc:
                    raise ProvisioningError(
                        "MikroTik returned invalid WireGuard peer counters."
                    ) from exc
                if rx < 0 or tx < 0:
                    raise ProvisioningError("MikroTik returned negative peer counters.")
                return PeerStats(rx=rx, tx=tx)
            raise ProvisioningError("The MikroTik WireGuard peer was not found.")
        except ProvisioningError:
            raise
        except Exception as exc:  # noqa: BLE001 - sanitize routeros-api payloads
            logger.warning("Could not read MikroTik peer counters (%s)", type(exc).__name__)
            raise ProvisioningError(
                "Could not read MikroTik peer counters; check the API connection."
            ) from None
        finally:
            pool.disconnect()

    def read_server_spec(self) -> WireGuardServerSpec:
        """Read only the server interface's public key and listen port.

        The API response can also contain private-key; it is deliberately never
        accessed, logged, or returned by this method.
        """
        api, pool = self._connect()
        try:
            resource = api.get_resource("/interface/wireguard")
            for item in resource.get() or []:
                if item.get("name") != self.settings.mikrotik_wireguard_interface:
                    continue
                public_key = str(item.get("public-key") or "").strip()
                try:
                    listen_port = int(item.get("listen-port", ""))
                except (TypeError, ValueError) as exc:
                    raise ProvisioningError(
                        "MikroTik returned an invalid WireGuard listen port."
                    ) from exc
                if not public_key or not 1 <= listen_port <= 65535:
                    raise ProvisioningError(
                        "MikroTik WireGuard interface is missing its public key or port."
                    )
                host = self.settings.mikrotik_host.strip()
                if not host or "://" in host:
                    raise ProvisioningError("MikroTik host must be a hostname or IP address.")
                if host.count(":") > 1 and not host.startswith("["):
                    host = f"[{host}]"
                elif host.count(":") == 1 and not host.startswith("["):
                    raise ProvisioningError(
                        "MikroTik host must not include a port; use the port setting."
                    )
                endpoint = self.settings.wireguard_endpoint or f"{host}:{listen_port}"
                return WireGuardServerSpec(endpoint=endpoint, public_key=public_key)
            raise ProvisioningError(
                "The configured MikroTik WireGuard interface was not found."
            )
        except ProvisioningError:
            raise
        except Exception as exc:  # noqa: BLE001 - sanitize routeros-api payloads
            # RouterOS interface responses can contain sensitive fields; keep
            # raw API error payloads out of logs and Telegram errors.
            logger.warning("Could not read MikroTik server settings (%s)", type(exc).__name__)
            raise ProvisioningError("Could not read MikroTik server settings.") from None
        finally:
            pool.disconnect()


def settings_for_mikrotik_server(
    server: MikroTikServer, use_ssl: bool | None = None
) -> Settings:
    """Build an isolated Settings object for one stored MikroTik server."""
    try:
        password = decrypt_secret(server.password_encrypted)
    except Exception as exc:
        raise ProvisioningError(
            "Could not decrypt MikroTik server credentials."
        ) from exc
    return Settings(
        provisioner="mikrotik",
        mikrotik_host=server.host,
        mikrotik_port=server.api_port,
        mikrotik_ssl_port=server.api_ssl_port,
        mikrotik_server_id=server.id,
        mikrotik_username=server.username,
        mikrotik_password=password,
        mikrotik_wireguard_interface=server.wireguard_interface,
        mikrotik_use_ssl=server.use_ssl if use_ssl is None else use_ssl,
        mikrotik_ssl_verify=server.ssl_verify,
        # Server discovery always uses that server's own host/interface. A
        # global legacy endpoint must never be mixed into another server.
        wireguard_endpoint="",
        wireguard_server_public_key="",
    )


def get_mikrotik_server_provisioner(
    server: MikroTikServer, use_ssl: bool | None = None
) -> MikroTikProvisioner:
    return MikroTikProvisioner(
        settings_for_mikrotik_server(server, use_ssl=use_ssl)
    )


def get_provisioner(settings: Settings | None = None) -> Provisioner:
    settings = settings or get_settings()
    kind = settings.provisioner.lower()
    if kind == "local":
        return LocalWireGuardProvisioner(settings)
    if kind == "mikrotik":
        return MikroTikProvisioner(settings)
    return UnconfiguredProvisioner()


def build_config(service: Service) -> str:
    """Build an official-WireGuard-compatible client configuration."""
    private_key = decrypt_private_key(service.private_key_encrypted)
    return "\n".join([
        "[Interface]",
        f"PrivateKey = {private_key}",
        f"Address = {service.address}",
        f"DNS = {service.dns}",
        "",
        "[Peer]",
        f"PublicKey = {service.server_public_key}",
        f"AllowedIPs = {service.allowed_ips}",
        f"Endpoint = {service.endpoint}",
        "PersistentKeepalive = 25",
        "",
    ])


def build_wireguard_uri(service: Service, name: str | None = None) -> str:
    """Build the project's copyable ``wireguard://`` URI for the owner.

    The URI intentionally contains the same private key as the .conf file.
    Callers must only send it to the service owner and must never log it.
    AllowedIPs and the keepalive value are included so the URI does not lose
    peer settings from the .conf file. The requested URI format uses MTU 1280;
    that value is explicit and URI-only because Service has no MTU column.
    No pre-shared-key value is invented because neither payload contains one.
    """
    private_key = decrypt_private_key(service.private_key_encrypted)
    query: dict[str, str] = {
        "publickey": service.server_public_key,
        "address": service.address,
        "mtu": WIREGUARD_URI_MTU,
        "allowedips": service.allowed_ips,
    }
    if service.dns:
        query["dns"] = service.dns
    query["keepalive"] = "25"
    peer_name = name or f"WireGuard Peer {service.username or service.service_ref}"
    return (
        f"wireguard://{quote(private_key, safe='')}@{service.endpoint}"
        f"?{urlencode(query, quote_via=quote)}#{quote(peer_name, safe='')}"
    )
