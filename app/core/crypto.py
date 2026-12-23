"""Authenticated encryption helpers for the StegoVault envelope."""

from __future__ import annotations

import hashlib
import json
import secrets
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


NONCE_BYTES = 12
AES_KEY_BYTES = 32
TAG_BYTES = 16


class VaultCryptoError(ValueError):
    """The encrypted envelope could not be authenticated or decoded."""


def key_fingerprint(key: bytes) -> bytes:
    return hashlib.sha256(b"StegoVault carrier key v1\0" + key).digest()[:8]


def encrypt_payload(payload: dict[str, Any], key: bytes, associated_data: bytes) -> bytes:
    nonce = secrets.token_bytes(NONCE_BYTES)
    plaintext = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, associated_data)
    return nonce + ciphertext


def decrypt_payload(envelope: bytes, key: bytes, associated_data: bytes) -> dict[str, Any]:
    if len(envelope) < NONCE_BYTES + TAG_BYTES:
        raise VaultCryptoError("The carrier does not contain a complete encrypted payload.")
    try:
        plaintext = AESGCM(key).decrypt(envelope[:NONCE_BYTES], envelope[NONCE_BYTES:], associated_data)
        payload = json.loads(plaintext)
    except InvalidTag as exc:
        raise VaultCryptoError("The shares, image, or encrypted payload do not match.") from exc
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VaultCryptoError("The authenticated payload format is invalid.") from exc
    if (
        not isinstance(payload, dict)
        or payload.get("version") != 1
        or payload.get("kind") not in {"text", "file"}
        or not isinstance(payload.get("name"), str)
        or not isinstance(payload.get("mime_type"), str)
        or not isinstance(payload.get("content_b64"), str)
    ):
        raise VaultCryptoError("The authenticated payload fields are invalid.")
    return payload
