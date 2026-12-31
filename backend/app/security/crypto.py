"""AES-256-GCM message encryption with AAD binding and a key ring (DESIGN.md §6.6).

Blob layout: ``nonce(12) || ciphertext || tag(16)``; ``key_id`` is stored alongside.
AAD = ``msg:v1:{conversation_id}:{user_id}:{message_id}`` so a ciphertext cannot be
moved to another row, conversation or user without failing authentication.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Protocol
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.config import _parse_keyring

NONCE_LEN = 12
TAG_LEN = 16
ENC_VERSION = 1


class MessageIntegrityError(Exception):
    """Decryption failed: wrong key, tampered ciphertext or mismatched AAD."""


class KeyProvider(Protocol):
    def active_key_id(self) -> str: ...
    def get_key(self, key_id: str) -> bytes: ...
    def key_ids(self) -> list[str]: ...


class StaticKeyProvider:
    def __init__(self, keys: dict[str, bytes], active_key_id: str) -> None:
        if active_key_id not in keys:
            raise ValueError("active key id not present in key ring")
        for kid, key in keys.items():
            if len(key) != 32:
                raise ValueError(f"key {kid!r} must be 32 bytes")
        self._keys = dict(keys)
        self._active = active_key_id

    def active_key_id(self) -> str:
        return self._active

    def get_key(self, key_id: str) -> bytes:
        try:
            return self._keys[key_id]
        except KeyError as exc:
            raise MessageIntegrityError("unknown key id") from exc

    def key_ids(self) -> list[str]:
        return list(self._keys)


class EnvKeyProvider(StaticKeyProvider):
    def __init__(self, keys_spec: str, active_key_id: str) -> None:
        super().__init__(_parse_keyring(keys_spec), active_key_id)


@dataclass(frozen=True, slots=True)
class EncryptedBlob:
    key_id: str
    ciphertext: bytes  # nonce(12) || ct || tag(16)


def build_aad(conversation_id: UUID, user_id: UUID, message_id: UUID) -> bytes:
    return f"msg:v1:{conversation_id}:{user_id}:{message_id}".encode()


class MessageCipher:
    def __init__(self, keys: KeyProvider) -> None:
        self._keys = keys

    @property
    def keys(self) -> KeyProvider:
        return self._keys

    def encrypt(self, plaintext: str, *, conversation_id: UUID, user_id: UUID, message_id: UUID) -> EncryptedBlob:
        key_id = self._keys.active_key_id()
        nonce = os.urandom(NONCE_LEN)
        ct = AESGCM(self._keys.get_key(key_id)).encrypt(
            nonce, plaintext.encode("utf-8"), build_aad(conversation_id, user_id, message_id)
        )
        return EncryptedBlob(key_id=key_id, ciphertext=nonce + ct)

    def decrypt(self, blob: EncryptedBlob, *, conversation_id: UUID, user_id: UUID, message_id: UUID) -> str:
        data = bytes(blob.ciphertext)
        if len(data) < NONCE_LEN + TAG_LEN:
            raise MessageIntegrityError("ciphertext too short")
        key = self._keys.get_key(blob.key_id)
        try:
            pt = AESGCM(key).decrypt(data[:NONCE_LEN], data[NONCE_LEN:], build_aad(conversation_id, user_id, message_id))
        except InvalidTag as exc:
            raise MessageIntegrityError("authentication failed") from exc
        try:
            return pt.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise MessageIntegrityError("invalid utf-8") from exc

    def needs_rotation(self, blob: EncryptedBlob) -> bool:
        return blob.key_id != self._keys.active_key_id()
