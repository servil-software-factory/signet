# Canonical `BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14` (`BLINCS-160`, `PID = 0x5A`) Test Vectors

Canonical byte-for-byte test vectors for the **`BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14`** (`PID = 0x5A`, Hypercube `HC16`) suite (`SPEC.md` / [`BLINCS160_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/blob/da138238f16a3cb86f36064a1f14cbfc25ff57d0/BLINCS160_SPEC.pdf), `13,232` bytes, `q_s = 2^40`). Every vector below is independently cross-verified by Rust (`signet` & `#![no_std]` `signet-verify`), freestanding `wasm32-unknown-unknown`, pure-Python [`reference/blincs.py`](../reference/blincs.py), and Node 24 TypeScript [`reference/blincs.ts`](../reference/blincs.ts).

## Seed and SignetId

- `seed` (`32 B`): `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
- `SignetId` (`48 B`, `pk_seed || root`): `83e7de46cf5fb57a8f0af89becb26eff239472f35c8483131b068aeb02b6f72f19a278f2bbca525f5853094209dfeccd`
- Derived `K_v` (`32 B`, `KDF_VK(P; root)`): `cd7c1ba3059b0276a1d8b86decc4aadb623fd7ff37984ca976d4b9ef01784347`

## `reference-imprint-1.bin` (`13,232` bytes)

- `opt_rand` (`32 B`): `[0x07; 32]`
- `ctx`: `b"BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14 reference vector v1"` (`57` bytes)
- `ctx32`: `8bd5f8a3a15b9752570a6c11a37844c45f3ab582ffad0746ee96dada00dcdf1d`
- `msg`: `b"hello, BLINCS-160"` (`17` bytes)
- `SHA-256`: `a08a0ea969df13b176e42f63286b865a11c9353925a60f1501ceba8602787c1f`
- `BLAKE3`: `83709cbe8fefc6f0afb7b8123277d3e9899f04eeabbd622727faed41ed94d0b3`
- Intermediate KATs:
  - `R`: `e2a5d22b689c9c076c44abaaa596a9bb20b37a945d340ec70bfa8f1a9de24f38`
  - `K_1`: `daa4f344d31918a3e41783dfb63d201081a0179e72d48d42b24252115a4564dd`
  - `mu`: `0bc7391cc026599dcaaa77116d486388686387a4e7f379f82f7226119116904f`
  - `J`: `0x2c01c39c70b` (`42`-bit bottom address)
  - `K_J`: `2485bd8b4647dab50c14f3db630b9d837bfb6257b6d877a4`
  - `X`: `a685cabcab95757821d4b4a46d8eef05072c493a817045c5d7d8af883480d827`

## `edge-vectors.json`

- `SHA-256`: `b884dcdb92c90726aa12484f0b03d66e31f4d34e9e6030951d50fa02cae890ba`
- `BLAKE3`: `8ec9a36d1e2e3087588a89808e084b006cd7b39601e3e53c27ab55e15d46fcfd`
- Five boundary vectors (`empty`, `one-byte-zero`, `chunk-1024`, `stream-16385-high-leaf`, `raw-ctx32`).

## `blincs160_0x5a_kat.json` (`BLINCS160_SPEC.pdf` §6 conformance suite)

- Normative spec: [`BLINCS160_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/blob/da138238f16a3cb86f36064a1f14cbfc25ff57d0/BLINCS160_SPEC.pdf) (commit `da138238f16a3cb86f36064a1f14cbfc25ff57d0`, SHA-256 `b58debf3a1f2dbd8bb94ab64a92e80a69c087ddc2bb3720bb2b3178725b8d1fd`, BLAKE3 `0b6fb34222fedfb54c7ccecb18910107a716f38adeddfce2905bb46a1351a97a`)
- `SHA-256`: `16083a90d99f11f676b91f349ae43276734aa835d4b93251c5660aefdb318f95`
- `BLAKE3`: `52d316d23989cd273a99889be08cbb8a691ca7258abff9dc932f97148f88e5da`
- Verifies `KeyGen_internal(S, pk_seed)` (`root = cba3fc8cec938876f9cff3a00c052a6be25451f7e7fb890a`, `K_v = 172094fef4c354f6d106eea089967b3089d9166d215280b2942d751786a79ac5`), all 14 domain KAT outputs, multi-chunk `H_MSG` boundaries (`0/64/65/1024/1025` B), `CtxHash("example-context")`, HC16 Row-51 SHA-256 (`fb3b1372...`) and all 3 Hypercube Winternitz vectors (including non-palindromic `00..17`), all 3 full 13,232-byte end-to-end signatures (`vec_a`, `vec_b`, `vec_c`) matching exact `BLAKE3-256` and `SHA-256` hashes from §6.2, and all 33 core + 18 interface negative rejection checks across `signet`, `#![no_std]` `signet-verify`, freestanding `wasm32-unknown-unknown`, `reference/blincs.py`, and `reference/blincs.ts`.
