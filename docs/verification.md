# Verification notes

All numbers here were measured on the author's own captures of TikTok Android
48.0.7 (arm64). The captured tokens and keys are **not** distributed with this
repository; the numbers can be re-measured with any capture of your own.

## 1. X-Argus envelope codec (`xargus/envelope.py`)

Corpus: 547 real `x-argus` tokens from 35 sources (request headers across
search/comment endpoints).

Method: for each token, `decode_argus(token, sign_key, aes_key, aes_iv)`,
then `encode_argus(...)` the decoded parts with the same keys and compare the
result to the original base64 string.

| Metric | Value |
|---|---|
| token sources | 35 |
| tokens | 547 |
| decoded | 546 |
| decode failed | 1 |
| rebuild identical | 546 |
| rebuild mismatch | 0 |
| negative controls | 1092 |
| negative controls unexpectedly passed | 0 |

The single decode failure is retained (not hand-edited away): one token did
not decode with the known keys, cause not established.

Negative controls are corrupted tokens / wrong keys; a passing one would mean
the decoder accepts invalid input.

Note: this covers the legacy envelope with the 9-byte header and 13-byte
trailer. Other 48.0.7 envelope/version variants are not modelled.

## 2. X-Argus `#26` dynamic payload (`xargus/dyn.py`)

Corpus: 135 captured search requests from the same session set (all
recoverable `.decoded` captures), of which 103 carry an algorithm id in 1–5.

For each token: parse protobuf field `#3` (nonce = value >> 1), `#26[0]` →
`alg` (field 1 >> 1) and `dyn` (field 2, 12 bytes); compute `argus_dyn(alg,
query, body, nonce)` and compare the whole 12 bytes.

| alg | samples | full 12-byte match | per word (w0 / w1 / w2) |
|---|---|---|---|
| 1 | 7 | 7 / 7 | 7 / 7 / 7 |
| 2 | 1 | 1 / 1 | 1 / 1 / 1 |
| 3 | 4 | 3 / 4 | 4 / 3 / 4 |
| 4 | 2 | 2 / 2 | 2 / 2 / 2 |
| 5 | 89 | 88 / 89 | 89 / 88 / 89 |

The two misses (one alg3, one alg5) are both in **word1** — the word derived
from `md5(body)`. They are unexplained; likely the captured body was not the
exact body whose digest went into the token. They are kept as observed.

Algorithms **6, 7 and 8** appear in traffic (6, 16, 10 samples) but their
first word is not constant across samples of the same algorithm, so no rule
is implemented for them (`argus_dyn` raises `ValueError`).

## 3. `#13` / `#14` field digests (`xargus/digest.py`)

| Field | Rule | Matches |
|---|---|---|
| `#14` | `sm3(query)[:6]` | 270 / 304 |
| `#13` | `sm3(md5(body))[:6]` | 181 / 274 (the only one of 5 candidates ever to match) |

These are observations on the search endpoint for this app version, not a
claim about all endpoints.

## 4. X-Ladon (`xargus/ladon.py`)

Corpus: 23 captured 36-byte `x-ladon` values from a real 48.0.7 session, each
stored together with the request's `khronos`.

Method: for each row take the 4-byte random prefix from the token itself
(it is carried in clear as bytes 0..3), call `ladon(khronos, license_id, aid,
prefix)` and compare the 48-char string.

| Check | Result |
|---|---|
| byte-exact reproduced | 23 / 23 |
| distinct 4-byte prefixes | 23 / 23 |
| wrong-`aid` negative control unexpectedly matched | 0 / 23 |

`license_id` and `aid` used: 2142840551 / 1233 (public app constants).

## 5. What is not verified / not included

- **X-Gorgon**: the transform body was reproduced in one controlled oracle
  context, but for new requests the 20-byte preimage input was never
  recovered — 37 candidate input layouts all failed to reproduce captured
  tokens. Not shipped.
- **`#24` / `#15` / `#16` / `#25` / `#31` / `#26` tails**: session material,
  produce-on-device; not shipped.
- **Dynamic algorithms 6, 7, 8**: unresolved.

## 6. Test-suite vectors

`tests/fixtures/synthetic_vectors.json` is produced by
`tools/make_synthetic_vectors.py` from invented inputs with fixed keys. It is
a regression fixture for this implementation, not independent evidence — the
independent evidence is the captured-data table above.
