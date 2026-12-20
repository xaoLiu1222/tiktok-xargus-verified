# -*- coding: utf-8 -*-
"""SIMON-128/256 structural and round-trip tests."""
import unittest

from xargus.simon import (
    simon_decrypt_block,
    simon_ecb,
    simon_encrypt_block,
    simon_schedule,
)

KEY = bytes(range(32))
PLAIN = bytes(range(16))


class SimonTests(unittest.TestCase):
    def test_schedule_length(self):
        self.assertEqual(len(simon_schedule(KEY)), 72)

    def test_roundtrip_block(self):
        keys = simon_schedule(KEY)
        ct = simon_encrypt_block(PLAIN, keys)
        self.assertNotEqual(ct, PLAIN)
        self.assertEqual(simon_decrypt_block(ct, keys), PLAIN)

    def test_ecb_roundtrip(self):
        keys = simon_schedule(KEY)
        data = bytes(range(48))
        ct = simon_ecb(data, keys)
        self.assertEqual(len(ct), len(data))
        self.assertEqual(simon_ecb(ct, keys, decrypt=True), data)

    def test_different_keys_differ(self):
        ct1 = simon_encrypt_block(PLAIN, simon_schedule(KEY))
        ct2 = simon_encrypt_block(PLAIN, simon_schedule(bytes([1]) * 32))
        self.assertNotEqual(ct1, ct2)

    def test_bad_lengths_raise(self):
        with self.assertRaises(ValueError):
            simon_schedule(b"short")
        with self.assertRaises(ValueError):
            simon_encrypt_block(PLAIN, [0] * 5)
        with self.assertRaises(ValueError):
            simon_ecb(b"not-multiple-of-16", simon_schedule(KEY))


if __name__ == "__main__":
    unittest.main()
