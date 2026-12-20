# -*- coding: utf-8 -*-
"""Digest helper tests (#13 / #14)."""
import hashlib
import json
import pathlib
import unittest

from xargus.digest import body_digest, query_digest
from xargus.sm3 import sm3

FIXTURE = pathlib.Path(__file__).resolve().parent / "fixtures" / "synthetic_vectors.json"


class DigestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = json.loads(FIXTURE.read_text(encoding="utf-8"))
        cls.query = cls.v["dyn"]["query"].encode()
        cls.body = cls.v["dyn"]["body"].encode()

    def test_query_digest(self):
        self.assertEqual(query_digest(self.query).hex(), self.v["digest"]["query"])
        self.assertEqual(len(query_digest(self.query)), 6)

    def test_body_digest(self):
        self.assertEqual(body_digest(self.body).hex(), self.v["digest"]["body"])
        self.assertEqual(len(body_digest(self.body)), 6)

    def test_formula(self):
        self.assertEqual(query_digest(self.query), sm3(self.query)[:6])
        self.assertEqual(body_digest(self.body), sm3(hashlib.md5(self.body).digest())[:6])


if __name__ == "__main__":
    unittest.main()
