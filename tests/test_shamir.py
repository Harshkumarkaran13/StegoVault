from __future__ import annotations

import itertools
import json
import base64
import unittest

from app.sharing.shamir import ShareError, combine_shares, split_secret


class ShamirTests(unittest.TestCase):
    def test_every_threshold_pair_recovers_the_key(self) -> None:
        secret = bytes(range(32))
        shares = split_secret(secret, threshold=2, total=3)
        for pair in itertools.combinations(shares, 2):
            with self.subTest(indices=[share["x"] for share in pair]):
                self.assertEqual(combine_shares([json.dumps(share).encode() for share in pair]), secret)

    def test_one_share_is_not_enough(self) -> None:
        shares = split_secret(b"k" * 32, threshold=2, total=3)
        with self.assertRaises(ShareError):
            combine_shares([shares[0]])

    def test_mixed_sets_and_duplicate_indices_are_rejected(self) -> None:
        first = split_secret(b"a" * 32, threshold=2, total=3)
        second = split_secret(b"b" * 32, threshold=2, total=3)
        with self.assertRaises(ShareError):
            combine_shares([first[0], second[1]])
        with self.assertRaises(ShareError):
            combine_shares([first[0], first[0]])

    def test_corrupt_extra_share_is_detected(self) -> None:
        shares = split_secret(b"z" * 32, threshold=2, total=3)
        value = bytearray(base64.b64decode(shares[2]["value"]))
        value[-1] ^= 1
        shares[2] = {**shares[2], "value": base64.b64encode(value).decode("ascii")}
        with self.assertRaises(ShareError):
            combine_shares([json.dumps(share).encode() for share in shares])


if __name__ == "__main__":
    unittest.main()
