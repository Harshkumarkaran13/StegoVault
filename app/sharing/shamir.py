"""Small, explicit Shamir secret sharing implementation over GF(2^8)."""

from __future__ import annotations

import base64
import hashlib
import itertools
import json
import secrets
from typing import Any


SCHEMA = "stegovault.share.v1"
MAX_SHARES = 5


class ShareError(ValueError):
    """A share is malformed, incompatible, or insufficient."""


def _multiply(left: int, right: int) -> int:
    result = 0
    while right:
        if right & 1:
            result ^= left
        left <<= 1
        if left & 0x100:
            left ^= 0x11B
        right >>= 1
    return result


def _power(value: int, exponent: int) -> int:
    result = 1
    while exponent:
        if exponent & 1:
            result = _multiply(result, value)
        value = _multiply(value, value)
        exponent >>= 1
    return result


def _divide(numerator: int, denominator: int) -> int:
    if denominator == 0:
        raise ShareError("Share coordinates are duplicated.")
    return _multiply(numerator, _power(denominator, 254))


def _fingerprint(secret: bytes) -> str:
    return hashlib.sha256(b"StegoVault share set v1\0" + secret).hexdigest()[:32]


def split_secret(secret: bytes, threshold: int = 2, total: int = 3) -> list[dict[str, Any]]:
    if not secret:
        raise ShareError("A non-empty secret is required.")
    if not 2 <= threshold <= total <= MAX_SHARES:
        raise ShareError(f"Choose 2 to {MAX_SHARES} shares and a threshold from 2 to the share count.")
    set_id = _fingerprint(secret)
    values = [bytearray(len(secret)) for _ in range(total)]
    coefficients = secrets.token_bytes(len(secret) * (threshold - 1))
    for offset, constant in enumerate(secret):
        polynomial = (constant, *coefficients[offset * (threshold - 1) : (offset + 1) * (threshold - 1)])
        for share_index in range(1, total + 1):
            y = polynomial[0]
            x_power = 1
            for coefficient in polynomial[1:]:
                x_power = _multiply(x_power, share_index)
                y ^= _multiply(coefficient, x_power)
            values[share_index - 1][offset] = y
    return [
        {
            "schema": SCHEMA,
            "set_id": set_id,
            "x": index,
            "threshold": threshold,
            "total": total,
            "value": base64.b64encode(bytes(value)).decode("ascii"),
        }
        for index, value in enumerate(values, start=1)
    ]


def parse_share(data: bytes) -> dict[str, Any]:
    if len(data) > 4096:
        raise ShareError("A share file is larger than the supported limit.")
    try:
        value = json.loads(data)
        if not isinstance(value, dict) or value.get("schema") != SCHEMA:
            raise ShareError("This is not a StegoVault v1 share file.")
        set_id = value.get("set_id")
        x, threshold, total = value.get("x"), value.get("threshold"), value.get("total")
        encoded = value.get("value")
        if (
            not isinstance(set_id, str)
            or len(set_id) != 32
            or any(ch not in "0123456789abcdef" for ch in set_id)
            or type(x) is not int
            or type(threshold) is not int
            or type(total) is not int
            or not 1 <= x <= total <= MAX_SHARES
            or not 2 <= threshold <= total
            or not isinstance(encoded, str)
        ):
            raise ShareError("The share file has invalid metadata.")
        raw = base64.b64decode(encoded, validate=True)
        if len(raw) != 32:
            raise ShareError("The share does not contain a 256-bit recovery key fragment.")
    except ShareError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError) as exc:
        raise ShareError("The share file is malformed.") from exc
    return {"set_id": set_id, "x": x, "threshold": threshold, "total": total, "value": raw}


def combine_shares(shares: list[bytes | dict[str, Any]]) -> bytes:
    parsed = [parse_share(item if isinstance(item, bytes) else json.dumps(item).encode("utf-8")) for item in shares]
    if not parsed:
        raise ShareError("Add recovery-share files to continue.")
    first = parsed[0]
    metadata = (first["set_id"], first["threshold"], first["total"])
    if any((item["set_id"], item["threshold"], item["total"]) != metadata for item in parsed):
        raise ShareError("These shares belong to different sets.")
    if len(parsed) < first["threshold"]:
        raise ShareError(f"This secret needs at least {first['threshold']} shares; {len(parsed)} were supplied.")
    if len({item["x"] for item in parsed}) != len(parsed):
        raise ShareError("Each share must have a unique index.")
    if len(parsed) > first["total"]:
        raise ShareError("Too many shares were supplied.")

    keys = {
        _interpolate_at_zero(tuple(group))
        for group in itertools.combinations(parsed, first["threshold"])
    }
    if len(keys) != 1:
        raise ShareError("The supplied shares conflict. Check for damaged or mismatched share files.")
    secret = keys.pop()
    if _fingerprint(secret) != first["set_id"]:
        raise ShareError("The share contents failed their integrity check.")
    return secret


def _interpolate_at_zero(shares: tuple[dict[str, Any], ...]) -> bytes:
    length = len(shares[0]["value"])
    output = bytearray(length)
    for offset in range(length):
        value = 0
        for current, share in enumerate(shares):
            coefficient = 1
            for other, peer in enumerate(shares):
                if other == current:
                    continue
                numerator = peer["x"]
                denominator = share["x"] ^ peer["x"]
                coefficient = _multiply(coefficient, _divide(numerator, denominator))
            value ^= _multiply(share["value"][offset], coefficient)
        output[offset] = value
    return bytes(output)
