# -*- coding: utf-8 -*-
"""X-Ladon tests on synthetic vectors (no device data)."""
import base64
import json
import pathlib
import unittest

from xargus.ladon import ladon

FIXTURE = pathlib.Path(__file__).resolve().parent / "fixtures" / "synthetic_vectors.json"


class LadonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = json.loads(FIXTURE.read_text(encoding="utf-8"))["ladon"]

    def test_vector(self):
        got = ladon(self.v["khronos"], self.v["license_id"], self.v["aid"],
                    bytes.fromhex(self.v["random4"]))
        self.assertEqual(got, self.v["token"])

    def test_layout(self):
        tok = ladon(self.v["khronos"], self.v["license_id"], self.v["aid"],
                    bytes.fromhex(self.v["random4"]))
        self.assertEqual(len(tok), 48)
        raw = base64.b64decode(tok)
        self.assertEqual(len(raw), 36)
        self.assertEqual(raw[:4].hex(), self.v["random4"])

    def test_deterministic_for_fixed_prefix(self):
        a = ladon(self.v["khronos"], self.v["license_id"], self.v["aid"],
                  bytes.fromhex(self.v["random4"]))
        b = ladon(self.v["khronos"], self.v["license_id"], self.v["aid"],
                  bytes.fromhex(self.v["random4"]))
        self.assertEqual(a, b)

    def test_khronos_changes_output(self):
        a = ladon(self.v["khronos"], self.v["license_id"], self.v["aid"],
                  bytes.fromhex(self.v["random4"]))
        b = ladon(self.v["khronos"] + 1, self.v["license_id"], self.v["aid"],
                  bytes.fromhex(self.v["random4"]))
        self.assertNotEqual(a, b)

    def test_aid_changes_output(self):
        a = ladon(self.v["khronos"], self.v["license_id"], self.v["aid"],
                  bytes.fromhex(self.v["random4"]))
        b = ladon(self.v["khronos"], self.v["license_id"], self.v["aid"] + 1,
                  bytes.fromhex(self.v["random4"]))
        self.assertNotEqual(a, b)

    def test_bad_prefix_length(self):
        with self.assertRaises(ValueError):
            ladon(self.v["khronos"], self.v["license_id"], self.v["aid"], b"123")


if __name__ == "__main__":
    unittest.main()
