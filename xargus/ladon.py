"""X-Ladon token generator.

Layout: ``base64( random4 (4 bytes) || ciphertext )`` -> 36 bytes -> 48 chars.

The plaintext is ``PKCS#7(f"{khronos}-{license_id}-{aid}")``; the key schedule
turns ``md5(random4 || ascii(aid)).hexdigest()`` (32 ASCII hex chars) into four
64-bit little-endian words, then expands them to 36 round keys via a 34-step
schedule; encryption is a 34-round Feistel network over each 16-byte block.

The algorithm was first described publicly in the community implementation
``9xz/reversetok`` (``crypto.py::ladon``); this is an independent Python
implementation, byte-verified against 23 captured device tokens (23/23).
See docs/verification.md.
"""
from __future__ import annotations

import base64
import hashlib
import os

MASK64 = 0xFFFFFFFFFFFFFFFF


def _ror64(x: int, n: int) -> int:
    x &= MASK64
    if not n:
        return x
    return ((x >> n) | (x << (64 - n))) & MASK64


def _pkcs7(data: bytes, block: int = 16) -> bytes:
    pad = block - len(data) % block
    return data + bytes([pad]) * pad


def _schedule(random4: bytes, aid: int) -> list[int]:
    md5_ascii = hashlib.md5(random4 + str(aid).encode("ascii")).hexdigest().encode("ascii")
    words = [int.from_bytes(md5_ascii[i * 8:(i + 1) * 8], "little") for i in range(4)]
    left, right = words[0], words[1]
    queue = [words[2], words[3]]
    keys = [0] * 36
    keys[:4] = words
    for r in range(34):
        val = (_ror64(right, 8) + left) & MASK64
        val ^= r
        queue.append(val)
        val ^= _ror64(left, 61)
        keys[r + 1] = val
        left = val
        right = queue.pop(0)
    return keys


def ladon(khronos: int, license_id: int, aid: int, random4: bytes | None = None) -> str:
    """Return the X-Ladon header value (36 raw bytes -> 48 base64 chars)."""
    if random4 is None:
        random4 = os.urandom(4)
    if len(random4) != 4:
        raise ValueError("random4 must be exactly 4 bytes")
    padded = _pkcs7(f"{khronos}-{license_id}-{aid}".encode("utf-8"), 16)
    keys = _schedule(random4, aid)
    out = bytearray(random4)
    for offset in range(0, len(padded), 16):
        block = padded[offset:offset + 16]
        left = int.from_bytes(block[:8], "little")
        right = int.from_bytes(block[8:16], "little")
        for key in keys[:34]:
            right = key ^ ((left + _ror64(right, 8)) & MASK64)
            left = right ^ _ror64(left, 61)
        out.extend(left.to_bytes(8, "little"))
        out.extend(right.to_bytes(8, "little"))
    return base64.b64encode(bytes(out)).decode("ascii")
