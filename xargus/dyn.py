"""X-Argus `#26` dynamic payload (12 bytes) for algorithm ids 1-5.

The first ``#26`` entry carries a 12-byte dynamic value, laid out as three
big-endian 32-bit words::

    word_i = transform_alg(digest_i) XOR nonce      (i = 0, 1, 2)

where ``nonce`` is ``#3 >> 1`` (the per-request nonce), ``query`` is the raw
query-string bytes (the part after ``?``) and ``body`` is the raw request body.

Digests::

    alg 1-4 (MD5 family)                    alg 5-6 (SM3 family)
    d0 = md5(b"\\x00\\x00\\x00\\x01")           d0 = sm3(b"\\x00\\x00\\x00\\x01")
    d1 = md5(md5(body))                     d1 = sm3(md5(body))
    d2 = md5(query)                         d2 = sm3(query)

Transforms (32-bit integer -> written big-endian)::

    1: int.from_bytes(d[:4],    "little")
    2: int.from_bytes(swap_nibbles(d[:4]), "little")
    3: int.from_bytes(d[:4],    "little") ^ 0x5A5A5A5A
    4: int.from_bytes(bit_reverse(d[:4]),  "little")
    5: int.from_bytes(d[28:32], "little")

Verification on captured search requests (full 12-byte equality): alg1 7/7,
alg2 1/1, alg3 3/4, alg4 2/2, alg5 88/89.  alg 6, 7 and 8 are not implemented:
in that corpus their first word is not a constant XOR of the nonce.

See docs/verification.md for how the counts were produced.
"""
from __future__ import annotations

import hashlib

from .sm3 import sm3

MASK32 = 0xFFFFFFFF
SWAP32_MASK = 0x5A5A5A5A

SUPPORTED_ALGS = (1, 2, 3, 4, 5)


def _swap_nibbles(b: bytes) -> bytes:
    return bytes(((x >> 4) & 0x0F) | ((x << 4) & 0xF0) for x in b)


def _reverse_bits(b: bytes) -> bytes:
    return bytes(int(f"{x:08b}"[::-1], 2) for x in b)


def word_from_digest(digest: bytes, alg: int, nonce: int) -> int:
    """Apply the algorithm's transform to one digest and XOR the nonce."""
    if alg not in SUPPORTED_ALGS:
        raise ValueError("unsupported dyn algorithm %r" % (alg,))
    head = digest[:4] if alg in (1, 2, 3, 4) else digest[28:32]

    if alg == 1:
        val = int.from_bytes(head, "little")
    elif alg == 2:
        val = int.from_bytes(_swap_nibbles(head), "little")
    elif alg == 3:
        val = int.from_bytes(head, "little") ^ SWAP32_MASK
    elif alg == 4:
        val = int.from_bytes(_reverse_bits(head), "little")
    else:  # 5
        val = int.from_bytes(head, "little")

    return (val ^ (nonce & MASK32)) & MASK32


def argus_dyn(alg: int, query: bytes, body: bytes, nonce: int) -> bytes:
    """Return the 12-byte ``#26`` dynamic payload for algorithm id ``alg``."""
    if alg not in SUPPORTED_ALGS:
        raise ValueError("unsupported dyn algorithm %r" % (alg,))
    if alg in (1, 2, 3, 4):
        digests = (
            hashlib.md5(b"\x00\x00\x00\x01").digest(),
            hashlib.md5(hashlib.md5(body).digest()).digest(),
            hashlib.md5(query).digest(),
        )
    else:  # 5
        digests = (
            sm3(b"\x00\x00\x00\x01"),
            sm3(hashlib.md5(body).digest()),
            sm3(query),
        )

    return b"".join(word_from_digest(d, alg, nonce).to_bytes(4, "big") for d in digests)
