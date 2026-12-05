# Canonical `BLINCS-BLAKE3-q40-160-hc16-7-7-7-7-14` (`BLINCS-144`, `PID = 0x59`) Test Vectors

Canonical byte-for-byte test vectors for the **`BLINCS-BLAKE3-q40-160-hc16-7-7-7-7-14`** (`PID = 0x59`, Hypercube `HC16`) suite (`SPEC.md` / [`BLINCS144_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/releases/download/v2026.12/BLINCS144_SPEC.pdf), `9,712` bytes, `q_s = 2^40`). Every vector below is independently cross-verified by Rust (`signet` & `#![no_std]` `signet-verify`), freestanding `wasm32-unknown-unknown`, pure-Python [`reference/blincs.py`](../reference/blincs.py), and Node 24 TypeScript [`reference/blincs.ts`](../reference/blincs.ts).

## Seed and SignetId

- `seed` (`32 B`): `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
- `SignetId` (`40 B`, `pk_seed || root`): `812a96b47b97eef1f9527a0db07f0dce89cb0fdb6d84d985e471f9e8bd9a127f7fdbf8d2339221b0`
- Derived `K_v` (`32 B`, `KDF_VK(P; root)`): `ac05b802911a9efb26cd86291cb66a18ac45aa95ae6d309a2681e432b24e6bc3`

## `reference-imprint-1.bin` (`9,712` bytes)

- `opt_rand` (`32 B`): `[0x07; 32]`
- `ctx`: `b"BLINCS-BLAKE3-q40-160-hc16-7-7-7-7-14 reference vector v1"` (`57` bytes)
- `ctx32`: `fc75ceb1f6c81a4c90b4e301e8f76bf5842dd0b936c6bd093a61e1bf625f8815`
- `msg`: `b"hello, BLINCS-144"` (`17` bytes)
- `SHA-256`: `2014f157f363494b061e7406f0818397605f1622babe00ca0193341629b4e7bb`
- `BLAKE3`: `b056c72a05447e2e3c3338ccea916cb73ad3af702ce4157f2ea259143c16decf`
- Intermediate KATs:
  - `R`: `29ffd42877e5e3f5d29a762ff0c0cb302e6a1ac73a6aed2f9e9f06ba74cb6eb5`
  - `K_1`: `9a3055e75447bcddfc40e2f54bfe77384d7477e02e56692e29ffa71daf97f99a`
  - `mu`: `2b5c321eb2ca28e4e6121f8559c47933147ba3c8ee06ceab87f444a4e4fc747b`
  - `J`: `0x2b21e325c2b` (`42`-bit bottom address)
  - `K_J`: `2735cd8d1e0d9cbe9fb3190cae636feea91edcb3`
  - `X`: `c02c7f8a5b1d1a67cf68d1a86cb00565bb007236ebed9f6377e096d7b4330a95`

## `edge-vectors.json`

- `SHA-256`: `649c534b39fcbb21efcb297ab40d450500bf9d0af9e91e2884e3773e88632cef`
- `BLAKE3`: `b50c96430b2ed72141d94f3141162d3f570b10ac353b793484c2010bb16c27c7`
- Five boundary vectors (`empty`, `one-byte-zero`, `chunk-1024`, `stream-16385-high-leaf`, `raw-ctx32`).

## `blincs144_0x59_kat.json` (`BLINCS144_SPEC.pdf` (`PID = 0x59`) §6 conformance suite)

- Normative spec: [`BLINCS144_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/releases/download/v2026.12/BLINCS144_SPEC.pdf) (release `v2026.12`, SHA-256 `d19b442fb47f1dabe53f238c379b59a937140beb0994b8c2ccbfa92e729a1764`, BLAKE3 `959ec23c2d5ef6816f5fe8af923e201c01d3cc870fcc16eb511bbf5c165119ba`)
- `SHA-256`: `931719f0e18a04a8d716bad494cafe01547544249ed23f22ab85e69fd2e9a61d`
- `BLAKE3`: `f261a58e9e2ebc05d318947fe34915bd74d479626533f49f9a642aca6bd14319`
- Verifies `KeyGen_internal(S, pk_seed)` (`root = 801a50ed7744bcd85e967094bd3014c6c373635e`, `K_v = 9e4dc303899b7bcaff22bbb1da3c97aea1bf2b035cfca458f5edee183cbd98b0`), all 14 domain KAT outputs, multi-chunk `H_MSG` boundaries (`0/64/65/1024/1025` B), `CtxHash("example-context")`, HC16 Row-43 SHA-256 (`214e1e15...`) and all 3 Hypercube Winternitz vectors (including non-palindromic `00..13`), all 3 full 9,712-byte end-to-end signatures (`vec_a`, `vec_b`, `vec_c`) matching exact `BLAKE3-256` and `SHA-256` hashes from §6.2, and all 33 required negative rejection checks across `signet`, `#![no_std]` `signet-verify`, freestanding `wasm32-unknown-unknown`, `reference/blincs.py`, and `reference/blincs.ts`.
