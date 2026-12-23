from __future__ import annotations

import io
import unittest

import numpy as np
from PIL import Image

from app.steganography.dct import StegoError, capacity
from app.vault import VaultError, create_vault, recover_vault


def cover_png(size: int = 512) -> bytes:
    rng = np.random.default_rng(91)
    pixels = rng.integers(24, 232, size=(size, size, 3), dtype=np.uint8)
    output = io.BytesIO()
    Image.fromarray(pixels).save(output, format="PNG")
    return output.getvalue()


class VaultTests(unittest.TestCase):
    def test_text_vault_round_trip_and_threshold(self) -> None:
        image = cover_png()
        message = "Meet at the library at 17:30."
        carrier, shares, stats = create_vault(image, message.encode(), kind="text", filename="message.txt", mime_type="text/plain")
        self.assertGreater(stats["psnr_db"], 20)
        result = recover_vault(carrier, [shares[0], shares[2]])
        self.assertEqual(result["kind"], "text")
        self.assertEqual(result["content"], message.encode())
        with self.assertRaises(VaultError):
            recover_vault(carrier, [shares[0]])

    def test_file_vault_preserves_bytes_and_safe_filename(self) -> None:
        original = bytes(range(256)) * 2
        carrier, shares, _ = create_vault(
            cover_png(1024), original, kind="file", filename=r"C:\\private\\artifact.bin", mime_type="application/octet-stream"
        )
        result = recover_vault(carrier, [shares[0], shares[1]])
        self.assertEqual(result["filename"], "artifact.bin")
        self.assertEqual(result["content"], original)

    def test_shares_from_another_vault_do_not_decrypt(self) -> None:
        image = cover_png()
        first, shares, _ = create_vault(image, b"first", kind="file", filename="first.bin", mime_type="application/octet-stream")
        _, unrelated, _ = create_vault(image, b"other", kind="file", filename="other.bin", mime_type="application/octet-stream")
        with self.assertRaises(VaultError):
            recover_vault(first, [shares[0], unrelated[1]])

    def test_cover_too_small_is_rejected(self) -> None:
        image = cover_png(64)
        self.assertEqual(capacity(image)["estimated_payload_bytes"], 0)
        with self.assertRaises(VaultError):
            create_vault(image, b"message", kind="text", filename="message.txt", mime_type="text/plain")


if __name__ == "__main__":
    unittest.main()
