# -*- coding: utf-8 -*-
"""Envelope codec tests on synthetic vectors (no device data)."""
import json
import pathlib
import base64
import unittest

from xargus.envelope import (
    KNOWN_TERMINATORS,
    decode_argus,
    encode_argus,
    key4_from_rnd4,
)

FIXTURE = pathlib.Path(__file__).resolve().parent / "fixtures" / "synthetic_vectors.json"


class EnvelopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = json.loads(FIXTURE.read_text(encoding="utf-8"))["envelope"]

    def _decode(self):
        return decode_argus(
            self.v["token"],
            bytes.fromhex(self.v["sign_key"]),
            bytes.fromhex(self.v["aes_key"]),
            bytes.fromhex(self.v["aes_iv"]),
        )

    def test_key4_from_rnd4(self):
        k = key4_from_rnd4(bytes.fromhex(self.v["rnd4"]))
        self.assertEqual(k.hex(), self.v["key4"])
        self.assertEqual(len(k), 4)

    def test_roundtrip_fields(self):
        parts = self._decode()
        self.assertEqual(parts.protobuf.hex(), self.v["protobuf"])
        self.assertEqual(parts.header.hex(), self.v["header"])
        self.assertEqual(parts.trailer.hex(), self.v["trailer"])
        self.assertEqual(parts.rnd4.hex(), self.v["rnd4"])
        self.assertEqual(parts.key4.hex(), self.v["key4"])

    def test_reencode_is_identical(self):
        parts = self._decode()
        again = encode_argus(
            parts.protobuf, parts.header, parts.key4, parts.rnd4,
            parts.trailer,
            bytes.fromhex(self.v["sign_key"]),
            bytes.fromhex(self.v["aes_key"]),
            bytes.fromhex(self.v["aes_iv"]),
            terminator=parts.terminator,
        )
        self.assertEqual(again, self.v["token"])

    def test_deterministic(self):
        args = (
            bytes.fromhex(self.v["protobuf"]),
            bytes.fromhex(self.v["header"]),
            bytes.fromhex(self.v["key4"]),
            bytes.fromhex(self.v["rnd4"]),
            bytes.fromhex(self.v["trailer"]),
            bytes.fromhex(self.v["sign_key"]),
            bytes.fromhex(self.v["aes_key"]),
            bytes.fromhex(self.v["aes_iv"]),
        )
        self.assertEqual(encode_argus(*args), encode_argus(*args))

    def test_tampered_ciphertext_raises(self):
        raw = bytearray(base64.b64decode(self.v["token"]))
        raw[-1] ^= 0x01
        bad = base64.b64encode(bytes(raw)).decode("ascii")
        with self.assertRaises(Exception):
            decode_argus(bad, bytes.fromhex(self.v["sign_key"]),
                         bytes.fromhex(self.v["aes_key"]),
                         bytes.fromhex(self.v["aes_iv"]))

    def test_wrong_key_raises(self):
        with self.assertRaises(Exception):
            decode_argus(self.v["token"], bytes([9]) * 32,
                         bytes.fromhex(self.v["aes_key"]),
                         bytes.fromhex(self.v["aes_iv"]))

    def test_known_terminators(self):
        self.assertIn(b"\0" * 8, KNOWN_TERMINATORS)


if __name__ == "__main__":
    unittest.main()
