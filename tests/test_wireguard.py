from types import SimpleNamespace
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from app.config import Settings
from app.security import generate_wireguard_keypair
from app.wireguard import (
    MikroTikProvisioner,
    PeerSpec,
    ProvisioningError,
    build_config,
    build_wireguard_uri,
)


class FakeResource:
    def __init__(self, items):
        self.items = items

    def get(self):
        return self.items


class FakePool:
    def __init__(self):
        self.disconnected = False

    def disconnect(self):
        self.disconnected = True


def make_provisioner(monkeypatch, path, items):
    settings = Settings(
        provisioner="mikrotik",
        mikrotik_host="192.0.2.10",
        mikrotik_username="api-user",
        mikrotik_password="not-a-real-password",
        mikrotik_wireguard_interface="wg1",
    )
    provisioner = MikroTikProvisioner(settings)
    resource = FakeResource(items)

    def get_resource(requested):
        assert requested == path
        return resource

    api = SimpleNamespace(get_resource=get_resource)
    pool = FakePool()
    monkeypatch.setattr(provisioner, "_connect", lambda: (api, pool))
    return provisioner, pool


def test_mikrotik_reads_string_peer_counters(monkeypatch):
    provisioner, pool = make_provisioner(
        monkeypatch,
        "/interface/wireguard/peers",
        [{"name": "wg_user", "rx": "123", "tx": "456"}],
    )
    peer = PeerSpec("wg_user", "public", "10.8.0.2/32", "SVC-1")
    stats = provisioner.read_peer_stats(peer)
    assert (stats.rx, stats.tx) == (123, 456)
    assert pool.disconnected


def test_mikrotik_rejects_invalid_peer_counters(monkeypatch):
    provisioner, _ = make_provisioner(
        monkeypatch,
        "/interface/wireguard/peers",
        [{"name": "wg_user", "rx": "not-a-number", "tx": "4"}],
    )
    peer = PeerSpec("wg_user", "public", "10.8.0.2/32", "SVC-1")
    with pytest.raises(ProvisioningError):
        provisioner.read_peer_stats(peer)


def test_mikrotik_provisioning_errors_do_not_leak_routeros_payload(
    monkeypatch, caplog
):
    provisioner, pool = make_provisioner(
        monkeypatch, "/interface/wireguard/peers", []
    )
    api, pool = provisioner._connect()
    resource = api.get_resource("/interface/wireguard/peers")

    def fail_add(**_kwargs):
        raise RuntimeError("login =password=do-not-leak")

    resource.add = fail_add
    monkeypatch.setattr(provisioner, "_connect", lambda: (api, pool))
    peer = PeerSpec("wg_user", "public", "10.8.0.2/32", "SVC-1")

    with pytest.raises(ProvisioningError) as exc_info:
        provisioner.provision(peer)

    assert "do-not-leak" not in str(exc_info.value)
    assert "do-not-leak" not in caplog.text
    assert pool.disconnected


def test_mikrotik_reads_public_server_spec_without_private_key(monkeypatch):
    public_key, _ = generate_wireguard_keypair()
    provisioner, pool = make_provisioner(
        monkeypatch,
        "/interface/wireguard",
        [{
            "name": "wg1",
            "public-key": public_key,
            "listen-port": "51820",
            "private-key": "must-not-be-returned",
        }],
    )
    spec = provisioner.read_server_spec()
    assert spec.endpoint == "192.0.2.10:51820"
    assert spec.public_key == public_key
    assert not hasattr(spec, "private_key")
    assert pool.disconnected


@pytest.mark.parametrize(
    ("use_ssl", "ssl_verify"),
    [(False, True), (True, True), (True, False)],
)
def test_mikrotik_login_uses_tls_aware_auth_and_sanitizes_errors(
    monkeypatch, use_ssl, ssl_verify
):
    captured = {}

    class FailingPool:
        def __init__(self, **kwargs):
            captured.update(kwargs)
            self.disconnected = False

        def get_api(self):
            # Simulate a library error containing a login command. It must not
            # be propagated to logs or Telegram error messages.
            raise RuntimeError("login =password=do-not-leak")

        def disconnect(self):
            self.disconnected = True

    monkeypatch.setattr("routeros_api.RouterOsApiPool", FailingPool)
    provisioner = MikroTikProvisioner(Settings(
        provisioner="mikrotik",
        mikrotik_host="192.0.2.10",
        mikrotik_username="api-user",
        mikrotik_password="do-not-leak",
        mikrotik_use_ssl=use_ssl,
        mikrotik_ssl_verify=ssl_verify,
    ))

    with pytest.raises(ProvisioningError) as exc_info:
        provisioner._connect()

    assert captured["use_ssl"] is use_ssl
    assert captured["port"] == (8729 if use_ssl else 8728)
    # Plaintext credentials are permitted only inside the TLS tunnel.  The
    # non-SSL port must never receive a clear-text /login password.
    assert captured["plaintext_login"] is use_ssl
    assert captured["ssl_verify"] is ssl_verify
    assert captured["ssl_verify_hostname"] is ssl_verify
    assert "do-not-leak" not in str(exc_info.value)


def test_wireguard_uri_encodes_credentials_and_preserves_peer_settings(monkeypatch):
    service = SimpleNamespace(
        private_key_encrypted="encrypted",
        endpoint="vpn.example.com:51820",
        server_public_key="server+/=",
        address="10.8.0.2/32",
        allowed_ips="0.0.0.0/0, ::/0",
        dns="1.1.1.1,8.8.8.8",
        username="peer1",
        service_ref="SVC-1",
    )
    monkeypatch.setattr(
        "app.wireguard.decrypt_private_key", lambda _encrypted: "private+/="
    )

    uri = build_wireguard_uri(service)
    parsed = urlsplit(uri)
    query = parse_qs(parsed.query)

    assert parsed.scheme == "wireguard"
    assert unquote(parsed.username) == "private+/="
    assert parsed.hostname == "vpn.example.com"
    assert parsed.port == 51820
    assert query == {
        "publickey": ["server+/="],
        "address": ["10.8.0.2/32"],
        "mtu": ["1280"],
        "allowedips": ["0.0.0.0/0, ::/0"],
        "dns": ["1.1.1.1,8.8.8.8"],
        "keepalive": ["25"],
    }
    assert unquote(parsed.fragment) == "WireGuard Peer peer1"
    assert "private%2B%2F%3D" in uri
    assert "private+/=" not in uri
    assert "%20" in uri
    assert "presharedkey" not in query

    config = build_config(service)
    assert "PrivateKey = private+/=" in config
    assert "AllowedIPs = 0.0.0.0/0, ::/0" in config
    assert "PersistentKeepalive = 25" in config
