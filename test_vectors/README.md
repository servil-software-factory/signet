# Canonical `BLINCS-128-0x5B` (`BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14`, `PID = 0x5B`) Test Vectors

Canonical byte-for-byte test vectors for **`BLINCS-128-0x5B`** (`BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14`, `PID = 0x5B`, Hypercube `HC16`, `12 × 2^12` FORS, `6,080` bytes, `q_s = 2^40`). Every vector below is independently cross-verified by Rust (`signet` & `#![no_std]` `signet-verify`), freestanding `wasm32-unknown-unknown`, pure-Python [`reference/blincs.py`](../reference/blincs.py), and Node 24 TypeScript [`reference/blincs.ts`](../reference/blincs.ts).

## Seed and SignetId

- `seed` (`32 B`): `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
- `SignetId` (`32 B`, `pk_seed || root`): `d08c77634bbdd863058fb08aba5fd287544a2ce7eee153c98085d26ff1403773`
- `K_v` (`32 B`, `0B KDF_VK(P; root)`): `49087bf8ffe00187fc5d951178b086d90f8274850f757316764c8c2fff2c162a`

## `reference-imprint-1.bin` (`6,080` bytes)

- `opt_rand` (`32 B`): `[0x07; 32]`
- `ctx`: `b"BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14 reference vector v1"` (`61` bytes)
- `ctx32`: `4caa21e98a1cf790bb7e6d86e9cdc28af955cb80ba7e6d0b4ac966d15d1b5912`
- `msg`: `b"hello, BLINCS"` (`13` bytes)
- `SHA-256`: `e397e4bccfff2fd8abe19ec92d08328215e57c26deb39898c7bec5c8f760009e`
- `BLAKE3`: `387f769b4cc023ed2466ed37bdaaf0972872a874eaa774c1d00ee64fa5ab4c9b`
- Intermediate KATs:
  - `R`: `ed4e7ee7f20e7fabf4d25f7ef91827f44f93de5ba7b725f65ba4b9da1ee931ca`
  - `K_1`: `9484e322cfa793688a42583a7e5133f9f2d1f19259eef2ecae4932308ed2e526`
  - `mu`: `62fc1f0f4642897d515db4384e59b1a531b3e108369812fc9eacbfe8443ab0b5`
  - `X`: `9b90b2b4b90789776672e317f1b497d78127909390da5eb2bd1f4fd9cbd9b43f`
  - `J`: `0x3b9b4b2909b` (`42`-bit bottom address from `X[0..8]`)

## `edge-vectors.json`

- `SHA-256`: `3c86d4c80e237b51f7d7484aae3724233dbea754ef141967efc45745092110fe`
- `BLAKE3`: `8b5fa624a3de0b5064bd6ca176d07f9289ab55fc1ebf7a1e2baf998dc5f173f8`
- Five boundary vectors (`empty`, `one-byte-zero`, `chunk-1024`, `stream-16385-high-leaf`, `raw-ctx32`).

## `blincs_0x5b_kat.json` (`BLINCS_SPEC.pdf` §6 conformance suite)

- Normative spec: [`BLINCS_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/releases/download/v2026.12/BLINCS_SPEC.pdf) (`PID = 0x5B`, SHA-256 `547860b2b50982f46c72b8ac3a75a4453565b13aeb344a0b843d0026cee4fa3d`, BLAKE3 `72a60f5fedcbb178f15c9f7d44bffea565065fb7545e510dbb8e15fa444e7907`)
- `SHA-256`: `b5df8ab078f9122b88f1d02acf997b6ee844b4ca9357b953ccf2c1893a6bebfe`
- `BLAKE3`: `beb94fdb680da5a65e2c435a7de63ef11ff29105fc47ae23e2289df68a3107ac`
- Verifies `KeyGen_internal(S, pk_seed)` (`root = f4e142e8d3902e4576f3223b52f55db5`, `K_v = 80e9fbcf27cd2b7cf361ac589eb30a157b53e826c32218b03028f205c1120b30`), all 13 domain KAT outputs, multi-chunk `H_MSG` boundaries (`0/64/65/1024/1025` B), `CtxHash("example-context")`, HC16 Row-35 SHA-256 (`25c86f57...`) and all 3 Hypercube Winternitz vectors (including non-palindromic `00..0f`), all 3 full 6,080-byte end-to-end signatures (`vec_a`, `vec_b`, `vec_c`) matching exact `BLAKE3-256` and `SHA-256` hashes from §6.2, and all 51 required §6.2 negative rejection checks (all 17 per vector in Python and TypeScript; all 15 runtime checks plus static `&[u8; 32]` `ctx32` width enforcement in `signet` and `#![no_std]` `signet-verify`; and 39 official-vector negative checks in freestanding `wasm32-unknown-unknown`).
