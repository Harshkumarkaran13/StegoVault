"""Lossless-PNG DCT quantization embedding with an Arnold-grid bit permutation."""

from __future__ import annotations

import io
import math
import os
import struct
import warnings

import numpy as np
from PIL import Image, UnidentifiedImageError

from app.core.crypto import AES_KEY_BYTES, TAG_BYTES, key_fingerprint


MAGIC = b"SVLT"
VERSION = 1
HEADER_FORMAT = ">4sBBI8s"
HEADER_BYTES = struct.calcsize(HEADER_FORMAT)
HEADER_REPEATS = 3
HEADER_BLOCKS = HEADER_BYTES * 8 * HEADER_REPEATS
QIM_STEP = 14.0
MAX_PIXELS = int(os.environ.get("STEGOVAULT_MAX_PIXELS", "12000000"))
if not 65_536 <= MAX_PIXELS <= 12_000_000:
    raise RuntimeError("STEGOVAULT_MAX_PIXELS must be between 65,536 and 12,000,000.")
MAX_DIMENSION = 8192


class StegoError(ValueError):
    """The carrier is unsupported, too small, or failed integrity checks."""


def _dct_matrix() -> np.ndarray:
    matrix = np.empty((8, 8), dtype=np.float64)
    for frequency in range(8):
        scale = math.sqrt(1 / 8) if frequency == 0 else math.sqrt(2 / 8)
        for sample in range(8):
            matrix[frequency, sample] = scale * math.cos(math.pi * (2 * sample + 1) * frequency / 16)
    return matrix


_DCT = _dct_matrix()


def _open_image(data: bytes) -> tuple[np.ndarray, tuple[int, int]]:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            source = Image.open(io.BytesIO(data), formats=("PNG", "JPEG", "WEBP"))
            if getattr(source, "is_animated", False) or getattr(source, "n_frames", 1) != 1:
                raise StegoError("Animated images are not supported. Save one frame as PNG or JPEG.")
            width, height = source.size
            if width > MAX_DIMENSION or height > MAX_DIMENSION or width * height > MAX_PIXELS:
                raise StegoError(f"Images must stay under {MAX_DIMENSION} px per side and {MAX_PIXELS:,} pixels.")
            source.load()
            ycbcr = np.asarray(source.convert("YCbCr"), dtype=np.uint8).copy()
    except StegoError:
        raise
    except (UnidentifiedImageError, Image.DecompressionBombWarning, Image.DecompressionBombError, OSError, ValueError) as exc:
        raise StegoError("Open a valid PNG, JPEG, or WebP cover image.") from exc
    return ycbcr, (width, height)


def capacity(data: bytes) -> dict[str, int | float]:
    _, (width, height) = _open_image(data)
    blocks = (width // 8) * (height // 8)
    available_bits = max(0, blocks - HEADER_BLOCKS)
    square_bits = int(math.isqrt(available_bits)) ** 2
    max_envelope_bytes = square_bits // 8
    return {
        "width": width,
        "height": height,
        "dct_blocks": blocks,
        "max_envelope_bytes": max_envelope_bytes,
        "estimated_payload_bytes": max(0, int((max_envelope_bytes - 180) * 0.72)),
        "minimum_recommended_side": 512,
        "quality_step": int(QIM_STEP),
    }


def _bytes_to_bits(data: bytes) -> np.ndarray:
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8), bitorder="big")


def _bits_to_bytes(bits: np.ndarray) -> bytes:
    return np.packbits(bits, bitorder="big").tobytes()


def _square_permute(bits: np.ndarray, iterations: int, inverse: bool = False) -> np.ndarray:
    side = math.isqrt(int(bits.size - 1)) + 1 if bits.size else 0
    if side == 0:
        return bits
    grid = np.zeros((side, side), dtype=np.uint8)
    grid.flat[: bits.size] = bits
    rows, cols = np.indices((side, side), dtype=np.int64)
    for _ in range(iterations):
        changed = np.empty_like(grid)
        if inverse:
            source_rows = (2 * rows - cols) % side
            source_cols = (-rows + cols) % side
            changed[source_rows, source_cols] = grid
        else:
            changed[(rows + cols) % side, (rows + 2 * cols) % side] = grid
        grid = changed
    return grid.reshape(-1)


def _frame_header(data_length: int, iterations: int, key: bytes) -> bytes:
    return struct.pack(HEADER_FORMAT, MAGIC, VERSION, iterations, data_length, key_fingerprint(key))


def _read_bits(blocks: np.ndarray, start: int, count: int) -> np.ndarray:
    coefficients = blocks[start : start + count]
    differences = coefficients[:, 2, 3] - coefficients[:, 3, 2]
    return (np.rint(differences / QIM_STEP).astype(np.int64) & 1).astype(np.uint8)


def _extract_header(blocks: np.ndarray) -> bytes:
    repeated = _read_bits(blocks, 0, HEADER_BLOCKS).reshape(HEADER_BYTES * 8, HEADER_REPEATS)
    bits = (np.sum(repeated, axis=1) >= 2).astype(np.uint8)
    return _bits_to_bytes(bits)


def embed(image_bytes: bytes, envelope: bytes, key: bytes, iterations: int = 7) -> tuple[bytes, dict[str, int | float]]:
    if len(key) != AES_KEY_BYTES:
        raise StegoError("The recovery key must be 256 bits.")
    if not 1 <= iterations <= 32:
        raise StegoError("Arnold iterations must be between 1 and 32.")
    try:
        ycbcr, (width, height) = _open_image(image_bytes)
    except StegoError:
        raise
    height_blocks, width_blocks = height // 8, width // 8
    block_count = height_blocks * width_blocks
    bits = _bytes_to_bits(envelope)
    padded_bits = _square_permute(bits, iterations)
    required = HEADER_BLOCKS + int(padded_bits.size)
    if required > block_count:
        maximum = capacity(image_bytes)["estimated_payload_bytes"]
        raise StegoError(f"Payload exceeds cover capacity. Estimated maximum is {maximum} bytes; use a larger image.")

    header = _frame_header(len(envelope), iterations, key)
    header_bits = np.repeat(_bytes_to_bits(header), HEADER_REPEATS)
    write_bits = np.concatenate((header_bits, padded_bits))
    y = ycbcr[:, :, 0].astype(np.float64)
    blocks = y[: height_blocks * 8, : width_blocks * 8].reshape(height_blocks, 8, width_blocks, 8)
    blocks = blocks.transpose(0, 2, 1, 3).reshape(-1, 8, 8)
    coefficients = np.matmul(np.matmul(_DCT, blocks), _DCT.T)
    current = coefficients[:required, 2, 3] - coefficients[:required, 3, 2]
    scaled = current / QIM_STEP
    nearest = np.rint(scaled).astype(np.int64)
    target = nearest.copy()
    mismatch = (nearest & 1) != write_bits.astype(np.int64)
    step_direction = np.where(scaled - nearest >= 0.0, 1, -1)
    target[mismatch] += step_direction[mismatch]
    change = target.astype(np.float64) * QIM_STEP - current
    coefficients[:required, 2, 3] += change / 2.0
    coefficients[:required, 3, 2] -= change / 2.0
    reconstructed = np.matmul(np.matmul(_DCT.T, coefficients), _DCT)
    luminance = reconstructed.reshape(height_blocks, width_blocks, 8, 8).transpose(0, 2, 1, 3)
    luminance = luminance.reshape(height_blocks * 8, width_blocks * 8)
    ycbcr[: height_blocks * 8, : width_blocks * 8, 0] = np.clip(np.rint(luminance), 0, 255).astype(np.uint8)
    output = io.BytesIO()
    Image.fromarray(ycbcr, mode="YCbCr").convert("RGB").save(output, format="PNG", optimize=True)
    stego_bytes = output.getvalue()

    verified, _ = _open_image(stego_bytes)
    check_blocks = verified[:, :, 0].astype(np.float64)
    check_blocks = check_blocks[: height_blocks * 8, : width_blocks * 8].reshape(height_blocks, 8, width_blocks, 8)
    check_blocks = check_blocks.transpose(0, 2, 1, 3).reshape(-1, 8, 8)
    check_coefficients = np.matmul(np.matmul(_DCT, check_blocks), _DCT.T)
    actual_header = _extract_header(check_coefficients)
    actual_bits = _read_bits(check_coefficients, HEADER_BLOCKS, padded_bits.size)
    if actual_header != header or not np.array_equal(actual_bits, padded_bits):
        raise StegoError("This image cannot hold the payload reliably at the current quality setting. Try a larger or less saturated PNG cover.")

    original_rgb = np.asarray(Image.open(io.BytesIO(image_bytes)).convert("RGB"), dtype=np.int16)
    output_rgb = np.asarray(Image.open(io.BytesIO(stego_bytes)).convert("RGB"), dtype=np.int16)
    mse = float(np.mean((original_rgb - output_rgb) ** 2))
    psnr = 99.0 if mse == 0 else 10.0 * math.log10((255.0**2) / mse)
    block_capacity = int(math.isqrt(max(0, block_count - HEADER_BLOCKS))) ** 2 // 8
    return stego_bytes, {
        "width": width,
        "height": height,
        "payload_bytes": len(envelope),
        "available_envelope_bytes": block_capacity,
        "psnr_db": round(psnr, 2),
        "arnold_iterations": iterations,
        "dct_step": int(QIM_STEP),
    }


def extract(image_bytes: bytes) -> tuple[bytes, bytes]:
    ycbcr, (width, height) = _open_image(image_bytes)
    height_blocks, width_blocks = height // 8, width // 8
    block_count = height_blocks * width_blocks
    if block_count <= HEADER_BLOCKS:
        raise StegoError("No StegoVault payload header was found in this image.")
    luminance = ycbcr[:, :, 0].astype(np.float64)
    blocks = luminance[: height_blocks * 8, : width_blocks * 8].reshape(height_blocks, 8, width_blocks, 8)
    blocks = blocks.transpose(0, 2, 1, 3).reshape(-1, 8, 8)
    coefficients = np.matmul(np.matmul(_DCT, blocks), _DCT.T)
    header = _extract_header(coefficients)
    try:
        magic, version, iterations, data_length, fingerprint = struct.unpack(HEADER_FORMAT, header)
    except struct.error as exc:
        raise StegoError("The StegoVault frame header is damaged.") from exc
    if magic != MAGIC or version != VERSION or not 1 <= iterations <= 32:
        raise StegoError("No valid StegoVault frame was found in this image.")
    if data_length < 12 + TAG_BYTES or data_length > MAX_PIXELS // 2:
        raise StegoError("The frame length is invalid.")
    bit_length = data_length * 8
    side = math.isqrt(bit_length - 1) + 1
    padded_length = side * side
    if HEADER_BLOCKS + padded_length > block_count:
        raise StegoError("The frame claims more data than this image can contain.")
    permuted = _read_bits(coefficients, HEADER_BLOCKS, padded_length)
    unpermuted = _square_permute(permuted, iterations, inverse=True)[:bit_length]
    envelope = _bits_to_bytes(unpermuted)
    return header, envelope
