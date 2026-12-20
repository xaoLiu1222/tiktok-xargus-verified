"""SIMON-128/256 block cipher, pure-Python (ECB over 16-byte blocks).

Only the 128-bit block / 256-bit key variant is implemented, which is what the
X-Argus legacy envelope uses (SIMON-128/256, 72 rounds, z4 sequence).
"""
from __future__ import annotations

MASK64 = (1 << 64) - 1
Z4_BITS = 0x3DC94C3A046D678B


def _rol64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & MASK64


def _ror64(x: int, n: int) -> int:
    return ((x >> n) | (x << (64 - n))) & MASK64


def simon_schedule(key32: bytes) -> list[int]:
    """Expand a 32-byte key into the 72 round keys."""
    if len(key32) != 32:
        raise ValueError("SIMON-128/256 key must be 32 bytes")
    k = [int.from_bytes(key32[i * 8:(i + 1) * 8], "little") for i in range(4)] + [0] * 68
    for i in range(4, 72):
        z = (Z4_BITS >> ((i - 4) % 62)) & 1
        tmp = _ror64(k[i - 1], 3) ^ k[i - 3]
        tmp ^= _ror64(tmp, 1)
        k[i] = ((~k[i - 4]) & MASK64) ^ tmp ^ z ^ 3
    return k


def simon_encrypt_block(block: bytes, keys: list[int]) -> bytes:
    if len(block) != 16 or len(keys) != 72:
        raise ValueError("SIMON-128/256 block/round-key length")
    y = int.from_bytes(block[:8], "little")
    x = int.from_bytes(block[8:], "little")
    for rk in keys:
        nxt = ((_rol64(x, 1) & _rol64(x, 8)) ^ y ^ _rol64(x, 2) ^ rk) & MASK64
        y, x = x, nxt
    return y.to_bytes(8, "little") + x.to_bytes(8, "little")


def simon_decrypt_block(block: bytes, keys: list[int]) -> bytes:
    if len(block) != 16 or len(keys) != 72:
        raise ValueError("SIMON-128/256 block/round-key length")
    y = int.from_bytes(block[:8], "little")
    x = int.from_bytes(block[8:], "little")
    for rk in reversed(keys):
        x_old = y
        y_old = (x ^ (_rol64(x_old, 1) & _rol64(x_old, 8)) ^ _rol64(x_old, 2) ^ rk) & MASK64
        y, x = y_old, x_old
    return y.to_bytes(8, "little") + x.to_bytes(8, "little")


def simon_ecb(data: bytes, keys: list[int], decrypt: bool = False) -> bytes:
    if len(data) % 16:
        raise ValueError("SIMON input must be block aligned")
    fn = simon_decrypt_block if decrypt else simon_encrypt_block
    return b"".join(fn(data[i:i + 16], keys) for i in range(0, len(data), 16))
