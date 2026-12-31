import base64
import uuid

import pytest

from app.security.crypto import (
    EncryptedBlob,
    EnvKeyProvider,
    MessageCipher,
    MessageIntegrityError,
    StaticKeyProvider,
)

K1 = b"\x01" * 32
K0 = b"\x02" * 32


def ids():
    return {"conversation_id": uuid.uuid4(), "user_id": uuid.uuid4(), "message_id": uuid.uuid4()}


def test_roundtrip_and_layout():
    c = MessageCipher(StaticKeyProvider({"k1": K1}, "k1"))
    i = ids()
    blob = c.encrypt("Γεια σου κόσμε", **i)
    assert blob.key_id == "k1"
    assert len(blob.ciphertext) == 12 + len("Γεια σου κόσμε".encode()) + 16
    assert c.decrypt(blob, **i) == "Γεια σου κόσμε"


def test_nonce_is_random():
    c = MessageCipher(StaticKeyProvider({"k1": K1}, "k1"))
    i = ids()
    assert c.encrypt("x", **i).ciphertext != c.encrypt("x", **i).ciphertext


@pytest.mark.parametrize("field", ["conversation_id", "user_id", "message_id"])
def test_aad_swap_fails(field):
    c = MessageCipher(StaticKeyProvider({"k1": K1}, "k1"))
    i = ids()
    blob = c.encrypt("secret", **i)
    i[field] = uuid.uuid4()
    with pytest.raises(MessageIntegrityError):
        c.decrypt(blob, **i)


def test_tamper_fails():
    c = MessageCipher(StaticKeyProvider({"k1": K1}, "k1"))
    i = ids()
    blob = c.encrypt("secret", **i)
    bad = bytearray(blob.ciphertext)
    bad[15] ^= 1
    with pytest.raises(MessageIntegrityError):
        c.decrypt(EncryptedBlob("k1", bytes(bad)), **i)
    with pytest.raises(MessageIntegrityError):
        c.decrypt(EncryptedBlob("k1", b"short"), **i)


def test_key_rotation_and_unknown_key():
    i = ids()
    old = MessageCipher(StaticKeyProvider({"k0": K0}, "k0"))
    blob = old.encrypt("hello", **i)
    ring = MessageCipher(StaticKeyProvider({"k1": K1, "k0": K0}, "k1"))
    assert ring.needs_rotation(blob)
    assert ring.decrypt(blob, **i) == "hello"
    new_blob = ring.encrypt(ring.decrypt(blob, **i), **i)
    assert new_blob.key_id == "k1" and not ring.needs_rotation(new_blob)
    only_new = MessageCipher(StaticKeyProvider({"k1": K1}, "k1"))
    with pytest.raises(MessageIntegrityError):
        only_new.decrypt(blob, **i)
    # wrong key under the same id
    with pytest.raises(MessageIntegrityError):
        MessageCipher(StaticKeyProvider({"k0": K1}, "k0")).decrypt(blob, **i)


def test_env_key_provider():
    spec = "k1:" + base64.urlsafe_b64encode(K1).decode().rstrip("=") + ",k0:" + base64.urlsafe_b64encode(K0).decode()
    p = EnvKeyProvider(spec, "k1")
    assert sorted(p.key_ids()) == ["k0", "k1"] and p.get_key("k0") == K0
    with pytest.raises(ValueError):
        EnvKeyProvider("k1:" + base64.urlsafe_b64encode(b"short").decode(), "k1")
    with pytest.raises(ValueError):
        EnvKeyProvider(spec, "k9")
