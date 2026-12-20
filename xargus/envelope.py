"""X-Argus token envelope codec (legacy layout as observed in TikTok 48.0.7).

Wire format after base64 decoding::

    raw   = rnd4[:2] || AES-128-CBC(plain, aes_key, aes_iv)
    plain = header(9) || obfuscated_body || rnd4[2:] || trailer(13)

    obfuscated_body = key4_xor( reversed( simon_ecb( pkcs7(protobuf) ) ) || terminator(8) )
    simon_key       = SM3( sign_key || rnd4 || sign_key )
    key4            = key4_from_rnd4( rnd4 )

`header`, `trailer` and the 8-byte terminator are caller-supplied values from
the observed frame; `terminator` must be one of KNOWN_TERMINATORS (or all zero).

All keys are explicit arguments: this module embeds no key material.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass

from Crypto.Cipher import AES

from .simon import simon_ecb, simon_schedule
from .sm3 import sm3

MASK32 = 0xFFFFFFFF

#: 8-byte terminators observed in real tokens (`\0` * 8 is the canonical one).
KNOWN_TERMINATORS = (
    b"\0" * 8,
    b"\0" * 7 + b"\x10",
    b"\0" * 6 + b"\x04\0",
    b"\0" * 6 + b"\x04\x10",
)


def key4_from_rnd4(rnd4: bytes) -> bytes:
    """Derive the 4-byte repeating XOR key from the 4-byte rnd4."""
    if len(rnd4) != 4:
        raise ValueError("rnd4 must be four bytes")
    state = 0
    for idx, b in enumerate(rnd4[2:]):
        if idx & 1:
            work = (b | ((state << 11) & MASK32)) & MASK32
            work ^= (state >> 5) ^ state
            state = (~work) & MASK32
        else:
            work = b ^ ((state << 7) & MASK32) ^ (state >> 3)
            state = (state ^ work) & MASK32
    return state.to_bytes(4, "big")


def _pkcs7_pad(data: bytes, bs: int = 16) -> bytes:
    n = bs - len(data) % bs
    return data + bytes([n]) * n


def _pkcs7_unpad(data: bytes, bs: int = 16) -> bytes:
    if not data:
        raise ValueError("empty padded data")
    n = data[-1]
    if not 1 <= n <= bs or data[-n:] != bytes([n]) * n:
        raise ValueError("invalid PKCS7 padding")
    return data[:-n]


@dataclass(frozen=True)
class ArgusParts:
    protobuf: bytes
    header: bytes
    key4: bytes
    rnd4: bytes
    trailer: bytes
    xor_key: bytes
    simon_padded: bytes
    aes_plaintext: bytes
    terminator: bytes


def decode_argus(token_b64: str, sign_key: bytes, aes_key: bytes, aes_iv: bytes,
                 allow_version_terminator: bool = False) -> ArgusParts:
    """Decode a base64 X-Argus token into its frame parts (protobuf is plain bytes)."""
    if len(sign_key) != 32 or len(aes_key) != 16 or len(aes_iv) != 16:
        raise ValueError("key lengths must be 32/16/16 bytes")
    raw = base64.b64decode(token_b64, validate=True)
    if len(raw) < 2 + 16 or (len(raw) - 2) % 16:
        raise ValueError("outer ciphertext length invalid")
    plain = AES.new(aes_key, AES.MODE_CBC, aes_iv).decrypt(raw[2:])
    if len(plain) < 9 + 8 + 2 + 13:
        raise ValueError("frame too short")
    header = plain[:9]
    trailer = plain[-13:]
    rnd4 = raw[:2] + plain[-15:-13]
    body = plain[9:-15]
    if len(body) < 8:
        raise ValueError("body too short")
    key4 = body[-8:-4]
    unxored = bytes(v ^ key4[i % 4] for i, v in enumerate(body))
    terminator = unxored[-8:]
    if terminator != b"\0" * 8 and not (
            allow_version_terminator and terminator in KNOWN_TERMINATORS):
        raise ValueError("xor terminator mismatch: " + terminator.hex())
    simon_ct = unxored[:-8][::-1]
    simon_key = sm3(sign_key + rnd4 + sign_key)
    padded = simon_ecb(simon_ct, simon_schedule(simon_key), decrypt=True)
    protobuf = _pkcs7_unpad(padded)
    return ArgusParts(protobuf, header, key4, rnd4, trailer, key4, padded,
                      plain, terminator)


def encode_argus(protobuf: bytes, header: bytes, key4: bytes, rnd4: bytes,
                 trailer: bytes, sign_key: bytes, aes_key: bytes, aes_iv: bytes,
                 terminator: bytes = b"\0" * 8) -> str:
    """Encode frame parts + protobuf back into a base64 token."""
    if len(header) != 9 or len(key4) != 4 or len(rnd4) != 4 or len(trailer) != 13:
        raise ValueError("frame field lengths must be 9/4/4/13")
    if len(sign_key) != 32 or len(aes_key) != 16 or len(aes_iv) != 16:
        raise ValueError("key lengths must be 32/16/16 bytes")
    if len(terminator) != 8:
        raise ValueError("terminator must be eight bytes")
    padded = _pkcs7_pad(protobuf)
    simon = simon_ecb(padded, simon_schedule(sm3(sign_key + rnd4 + sign_key)))
    obfuscated = simon[::-1] + terminator
    obfuscated = bytes(v ^ key4[i % 4] for i, v in enumerate(obfuscated))
    plain = header + obfuscated + rnd4[2:] + trailer
    if len(plain) % 16:
        raise ValueError("AES plaintext not block aligned: %d" % len(plain))
    encrypted = AES.new(aes_key, AES.MODE_CBC, aes_iv).encrypt(plain)
    return base64.b64encode(rnd4[:2] + encrypted).decode("ascii")
