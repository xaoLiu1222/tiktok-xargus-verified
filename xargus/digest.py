"""Digest helpers for the X-Argus field pair observed on the search endpoint.

``#14 = sm3(query)[:6]``         -- matched on 270 / 304 captured tokens
``#13 = sm3(md5(body))[:6]``     -- matched on 181 / 274 captured tokens and
                                    was the only candidate (out of 5 tried)
                                    that ever matched

Both are observations on the search endpoint and this app version; they are
helpers, not a specification.
"""
from __future__ import annotations

import hashlib

from .sm3 import sm3


def query_digest(query: bytes) -> bytes:
    """Return `#14`: the first 6 bytes of SM3(query)."""
    return sm3(query)[:6]


def body_digest(body: bytes) -> bytes:
    """Return `#13`: the first 6 bytes of SM3(md5(body))."""
    return sm3(hashlib.md5(body).digest())[:6]
