"""High-level StegoVault encode and recovery workflow."""

from __future__ import annotations

import base64
import json
import secrets
import struct
from typing import Any

from app.core.crypto import AES_KEY_BYTES, VaultCryptoError, decrypt_payload, encrypt_payload, key_fingerprint
from app.sharing.shamir import ShareError, combine_shares, split_secret
from app.steganography.dct import HEADER_FORMAT, MAGIC, VERSION, StegoError, embed, extract


class VaultError(ValueError):
    """The payload, share set, or carrier could not be processed."""


def create_vault(
    image_bytes: bytes,
    content: bytes,
    *,
    kind: str,
    filename: str,
    mime_type: str,
    threshold: int = 2,
    total_shares: int = 3,
    arnold_iterations: int = 7,
) -> tuple[bytes, list[dict[str, Any]], dict[str, int | float]]:
    if kind not in {"text", "file"} or not content:
        raise VaultError("Choose a non-empty text message or file.")
    if not 2 <= threshold <= total_shares <= 5:
        raise VaultError("Choose 2 to 5 shares and a threshold from 2 to the share count.")
    if not 1 <= arnold_iterations <= 32:
        raise VaultError("Arnold iterations must be between 1 and 32.")
    safe_name = filename.replace("\\", "/").split("/")[-1].strip()[:180]
    if kind == "text":
        safe_name = "message.txt"
        mime_type = "text/plain; charset=utf-8"
    payload = {
        "version": 1,
        "kind": kind,
        "name": safe_name or "payload.bin",
        "mime_type": mime_type[:160],
        "content_b64": base64.b64encode(content).decode("ascii"),
    }
    plaintext = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    key = secrets.token_bytes(AES_KEY_BYTES)
    envelope_length = 12 + len(plaintext) + 16
    header = struct.pack(
        HEADER_FORMAT,
        MAGIC,
        VERSION,
        arnold_iterations,
        envelope_length,
        key_fingerprint(key),
    )
    try:
        envelope = encrypt_payload(payload, key, header)
        stego_png, stats = embed(image_bytes, envelope, key, arnold_iterations)
        shares = split_secret(key, threshold=threshold, total=total_shares)
    except (ShareError, StegoError, ValueError) as exc:
        raise VaultError(str(exc)) from exc
    return stego_png, shares, stats


def recover_vault(image_bytes: bytes, share_files: list[bytes]) -> dict[str, Any]:
    try:
        header, envelope = extract(image_bytes)
        key = combine_shares(share_files)
        _, _, _, expected_length, fingerprint = struct.unpack(HEADER_FORMAT, header)
        if len(envelope) != expected_length or key_fingerprint(key) != fingerprint:
            raise VaultError("These recovery shares do not match this image.")
        payload = decrypt_payload(envelope, key, header)
        content = base64.b64decode(payload["content_b64"], validate=True)
    except VaultError:
        raise
    except (ShareError, StegoError, VaultCryptoError, ValueError, struct.error) as exc:
        raise VaultError(str(exc)) from exc
    return {
        "kind": payload["kind"],
        "filename": payload["name"],
        "mime_type": payload["mime_type"],
        "content": content,
    }
