# -*- coding: utf-8 -*-
"""SM3 standard test vectors (GB/T 32905-2016 appendix A)."""
import unittest

from xargus.sm3 import sm3


class Sm3Vectors(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(
            sm3(b"").hex(),
            "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b",
        )

    def test_abc(self):
        self.assertEqual(
            sm3(b"abc").hex(),
            "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0",
        )

    def test_abcd_16(self):
        self.assertEqual(
            sm3(b"abcd" * 16).hex(),
            "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732",
        )

    def test_length_is_32_bytes(self):
        self.assertEqual(len(sm3(b"anything")), 32)


if __name__ == "__main__":
    unittest.main()
