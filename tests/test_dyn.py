# -*- coding: utf-8 -*-
"""X-Argus #26 dynamic payload tests (synthetic vectors)."""
import json
import pathlib
import unittest

from xargus.dyn import MASK32, SUPPORTED_ALGS, argus_dyn, word_from_digest

FIXTURE = pathlib.Path(__file__).resolve().parent / "fixtures" / "synthetic_vectors.json"


class DynTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = json.loads(FIXTURE.read_text(encoding="utf-8"))["dyn"]
        cls.query = cls.v["query"].encode()
        cls.body = cls.v["body"].encode()
        cls.nonce = cls.v["nonce"]

    def test_vectors(self):
        for alg in SUPPORTED_ALGS:
            out = argus_dyn(alg, self.query, self.body, self.nonce)
            self.assertEqual(len(out), 12, alg)
            self.assertEqual(out.hex(), self.v["vectors"][str(alg)], alg)

    def test_words_are_big_endian(self):
        out = argus_dyn(1, self.query, self.body, self.nonce)
        w0 = int.from_bytes(out[:4], "big")
        self.assertEqual(w0, word_from_digest(
            __import__("hashlib").md5(b"\x00\x00\x00\x01").digest(), 1, self.nonce))

    def test_alg5_word0_constant(self):
        out = argus_dyn(5, self.query, self.body, self.nonce)
        w0 = int.from_bytes(out[:4], "big")
        self.assertEqual((w0 ^ self.nonce) & MASK32, 0xA3AF06DE)

    def test_alg3_word0_constant(self):
        out = argus_dyn(3, self.query, self.body, self.nonce)
        w0 = int.from_bytes(out[:4], "big")
        self.assertEqual((w0 ^ self.nonce) & MASK32, 0x5C591FAB)

    def test_algorithms_differ(self):
        outputs = {argus_dyn(a, self.query, self.body, self.nonce) for a in SUPPORTED_ALGS}
        self.assertEqual(len(outputs), len(SUPPORTED_ALGS))

    def test_unsupported_alg_raises(self):
        for bad in (0, 6, 7, 8, -1):
            with self.assertRaises(ValueError):
                argus_dyn(bad, self.query, self.body, self.nonce)


if __name__ == "__main__":
    unittest.main()
