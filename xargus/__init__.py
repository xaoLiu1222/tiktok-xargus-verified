"""Verified reference implementations of TikTok X-Argus / X-Ladon primitives.

Public API (see README.md):

* ``xargus.envelope`` — X-Argus token envelope encode/decode (SM3 + SIMON-128/256 + AES-128-CBC)
* ``xargus.dyn``      — X-Argus ``#26`` dynamic payload for algorithm ids 1-5
* ``xargus.digest``   — ``#13`` / ``#14`` field digest helpers
* ``xargus.ladon``    — X-Ladon token generator
"""
from .digest import body_digest, query_digest
from .dyn import SUPPORTED_ALGS, argus_dyn, word_from_digest
from .envelope import (
    KNOWN_TERMINATORS,
    ArgusParts,
    decode_argus,
    encode_argus,
    key4_from_rnd4,
)
from .ladon import ladon
from .simon import simon_decrypt_block, simon_ecb, simon_encrypt_block, simon_schedule
from .sm3 import sm3

__version__ = "1.0.0"

__all__ = [
    "ArgusParts",
    "KNOWN_TERMINATORS",
    "SUPPORTED_ALGS",
    "argus_dyn",
    "body_digest",
    "decode_argus",
    "encode_argus",
    "key4_from_rnd4",
    "ladon",
    "query_digest",
    "simon_decrypt_block",
    "simon_ecb",
    "simon_encrypt_block",
    "simon_schedule",
    "sm3",
    "word_from_digest",
]
