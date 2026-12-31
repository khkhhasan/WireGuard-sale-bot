import base64

from app.security import (
    decrypt_private_key,
    encrypt_private_key,
    generate_wireguard_keypair,
)


def test_wireguard_keypair_has_valid_lengths_and_encrypts_private_key():
    public_key, private_key = generate_wireguard_keypair()
    assert len(base64.b64decode(public_key)) == 32
    assert len(base64.b64decode(private_key)) == 32
    assert public_key != private_key
    encrypted = encrypt_private_key(private_key)
    assert encrypted != private_key
    assert decrypt_private_key(encrypted) == private_key


def test_keypairs_are_not_reused():
    first = generate_wireguard_keypair()
    second = generate_wireguard_keypair()
    assert first != second
