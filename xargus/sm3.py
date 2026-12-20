"""Pure-Python SM3 cryptographic hash (GB/T 32905-2016 / GM/T 0004-2012).

Implemented here so the X-Argus envelope codec has no dependency beyond
PyCryptodome for AES.  Checked against the standard test vectors in
tests/test_sm3.py.
"""
from __future__ import annotations

MASK32 = 0xFFFFFFFF

SM3_IV = (0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600,
          0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E)


def _rol32(x: int, n: int) -> int:
    x &= MASK32
    if not n:
        return x
    return ((x << n) | (x >> (32 - n))) & MASK32


def _p0(x: int) -> int:
    return x ^ _rol32(x, 9) ^ _rol32(x, 17)


def _p1(x: int) -> int:
    return x ^ _rol32(x, 15) ^ _rol32(x, 23)


def sm3(data: bytes) -> bytes:
    """Return the 32-byte SM3 digest of *data*."""
    msg = bytearray(data)
    bitlen = len(msg) * 8
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg.extend(bitlen.to_bytes(8, "big"))
    state = list(SM3_IV)
    for off in range(0, len(msg), 64):
        block = msg[off:off + 64]
        w = [int.from_bytes(block[i:i + 4], "big") for i in range(0, 64, 4)]
        for j in range(16, 68):
            w.append(_p1(w[j - 16] ^ w[j - 9] ^ _rol32(w[j - 3], 15))
                     ^ _rol32(w[j - 13], 7) ^ w[j - 6])
        wp = [w[j] ^ w[j + 4] for j in range(64)]
        a, b, c, d, e, f, g, h = state
        for j in range(64):
            tj = 0x79CC4519 if j < 16 else 0x7A879D8A
            ss1 = _rol32((_rol32(a, 12) + e + _rol32(tj, j % 32)) & MASK32, 7)
            ss2 = ss1 ^ _rol32(a, 12)
            if j < 16:
                ff = a ^ b ^ c
                gg = e ^ f ^ g
            else:
                ff = (a & b) | (a & c) | (b & c)
                gg = (e & f) | ((~e) & g)
            tt1 = (ff + d + ss2 + wp[j]) & MASK32
            tt2 = (gg + h + ss1 + w[j]) & MASK32
            d = c
            c = _rol32(b, 9)
            b = a
            a = tt1
            h = g
            g = _rol32(f, 19)
            f = e
            e = _p0(tt2)
        state = [x ^ y for x, y in zip(state, (a, b, c, d, e, f, g, h))]
    return b"".join(x.to_bytes(4, "big") for x in state)
