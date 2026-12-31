import subprocess
from dataclasses import dataclass
from typing import Protocol

from .config import Settings, get_settings
from .models import Service
from .security import decrypt_private_key


class ProvisioningError(RuntimeError):
    """A network operation could not be completed safely."""


@dataclass(frozen=True)
class PeerSpec:
    username: str
    public_key: str
    address: str
    service_ref: str


class Provisioner(Protocol):
    def provision(self, peer: PeerSpec) -> None:
        ...

    def revoke(self, peer: PeerSpec) -> None:
        ...


class UnconfiguredProvisioner:
    def provision(self, peer: PeerSpec) -> None:
        raise ProvisioningError(
            "Provisioning is not configured. Set PROVISIONER=local or PROVISIONER=mikrotik."
        )

    def revoke(self, peer: PeerSpec) -> None:
        raise ProvisioningError("Provisioning is not configured.")


class LocalWireGuardProvisioner:
    """Provision peers on an already configured wg interface on this host."""

    def __init__(self, settings: Settings):
        self.interface = settings.wireguard_interface

    def _run(self, args: list[str]) -> None:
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

    def provision(self, peer: PeerSpec) -> None:
        self._run([
            "wg", "set", self.interface,
            "peer", peer.public_key,
            "allowed-ips", peer.address,
            "persistent-keepalive", "25",
        ])

    def revoke(self, peer: PeerSpec) -> None:
        self._run(["wg", "set", self.interface, "peer", peer.public_key, "remove"])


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
        pool = routeros_api.RouterOsApiPool(
            host=self.settings.mikrotik_host,
            port=self.settings.mikrotik_port,
            username=self.settings.mikrotik_username,
            password=self.settings.mikrotik_password,
            use_ssl=self.settings.mikrotik_use_ssl,
        )
        try:
            api = pool.get_api()
        except Exception as exc:
            pool.disconnect()
            raise ProvisioningError(f"Could not connect to MikroTik: {exc}") from exc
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
        except Exception as exc:
            raise ProvisioningError(f"MikroTik provisioning failed: {exc}") from exc
        finally:
            pool.disconnect()

    def revoke(self, peer: PeerSpec) -> None:
        api, pool = self._connect()
        try:
            resource = api.get_resource("/interface/wireguard/peers")
            for item in resource.get() or []:
                if item.get("name") == peer.username:
                    resource.remove(**{".id": item[".id"]})
        except Exception as exc:
            raise ProvisioningError(f"MikroTik revocation failed: {exc}") from exc
        finally:
            pool.disconnect()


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
