# Security

## Status

> **Pre-1.0 — Experimental & Unsupported.** Signet (`signet 0.1.0`, implementing **BLINCS-160-0x5A** `BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14`, `PID = 0x5A`) is under active development. Its wire format, key-derivation contexts, and APIs may change incompatibly before 1.0, there is no support commitment, and **no independent human cryptographic audit has been performed**. Do not rely on Signet / BLINCS-160-0x5A to protect high-value assets until independent review is complete.

## Reporting a vulnerability

Report suspected security vulnerabilities privately through GitHub's private vulnerability reporting for this repository, rather than opening a public issue. Include the exact git commit SHA, platform, and the smallest reproducing input or program.

## Security model and boundaries

Full mathematical and operational details are in [`SPEC.md`](SPEC.md) and [`DESIGN.md`](DESIGN.md). Key boundaries callers must uphold:

- **Per-key signing budget:** do not imprint more than $2^{40}$ things (1,099,511,627,776) with one signet. Signet does not enforce this limit across copies of a seed or across runs.
- **Application domain separation (`Context`):** always pass a distinct, protocol-specific `Context` (`<= 255` B label mapped via `BLAKE3_derive_key("BLINCS-ctx32-v1", ctx)`, or raw 32-byte `Context::from_ctx32`) for each message purpose so imprints from one protocol cannot verify in another under the same `SignetId`. Note that `Context::EMPTY` maps to `0^32` (`Context::from_ctx32(&[0u8; 32])`).
- **Repeatable streaming producer (`Signet::imprint_with`):** because BLINCS-160-0x5A hedges `R = H_SALT(K_salt; M)` over the message before computing `mu = H_MSG(K_1; M)`, `imprint_with` invokes the producer closure twice and compares both byte lengths and an independent per-pass BLAKE3 digest, panicking fail-closed if the producer emits different bytes across passes (`BLINCS160_SPEC.tex` §5.4).
- **Signet generation & seed entropy:** use `Signet::generate(&rng)` for new signets (mixing persisted local randomness with OS `getrandom(2)`). `Signet::from_seed` expands a 32-byte master seed into `(S, pk_seed)` with no entropy test; never pass passwords or low-entropy strings.
- **Supported platforms:** Linux (`x86_64`, `aarch64`) and macOS (`x86_64`, `aarch64`) for the host `signet` crate, plus freestanding `wasm32-unknown-unknown`, `thumbv7em-none-eabihf`, and host targets for the standalone `#![no_std]` `signet-verify` verifier crate.
- **State file placement & durability:** provision a dedicated private 32-byte regular file (`0600` on Unix) inside a private directory on a local filesystem whose ancestor directories are writable only by the signing user or system administrator.
- **Process forks and VM snapshots:** never reuse an inherited live `Randomness` handle across `fork()` or after restoring a live VM snapshot; re-initialize via `Randomness::initialize` in each child.
- **Memory retention (no zeroization):** `Signet` retains its 32-byte seed, derived `S`, and `384 KiB` (`393,192 B` payload) cached layer-4 internal Merkle nodes; each signing or key-generation thread also retains a reusable heap scratch buffer (`TILE_SCRATCH`, which holds transient unrevealed FORS/Winternitz secrets from the most recent signing/keygen call on that thread) until the thread exits. Neither Signet nor `blake3-servil-core` wipes secret key memory on drop or return (preserving Signet's crash-only, zero-`Drop` contract). Verification never touches `TILE_SCRATCH` and uses only stack buffers with zero heap allocation (after one-time initialization of the public tiered `HC16` binomial table).
- **Pass the original message or stream directly:** call `imprint`/`imprint_with` and `verify`/`verify_with` on the full message so the entire input is hashed under BLINCS-160-0x5A's per-signature keyed BLAKE3 `H_MSG(K_1; M)`.

## Timing and secret independence

In Signet's Rust code, every branch and memory index during signing and verification depends only on public inputs or values reconstructible from the message, context, and imprint (`R`, `K_J`, `mu`, `J`, `X`, FORS indices, Merkle paths, and Hypercube Winternitz digits). Secret values (`seed`, `S`, `K_salt`, `run_key`, `keygen_key`, `opt_rand`, and unrevealed FORS/Winternitz secrets) are only copied or hashed by `blake3-servil-core`, whose assembly kernels are proved branch- and address-independent of keys and inputs.

## Verifying checked-in vectors

Where this repository records digests, it records both SHA-256 and BLAKE3:

- `test_vectors/reference-imprint-1.bin` (`13,232` bytes, `ctx = b"BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14 reference vector v1"`):
  - SHA-256: `a08a0ea969df13b176e42f63286b865a11c9353925a60f1501ceba8602787c1f`
  - BLAKE3:  `83709cbe8fefc6f0afb7b8123277d3e9899f04eeabbd622727faed41ed94d0b3`
- `test_vectors/edge-vectors.json` (5 boundary vectors):
  - SHA-256: `b884dcdb92c90726aa12484f0b03d66e31f4d34e9e6030951d50fa02cae890ba`
  - BLAKE3:  `8ec9a36d1e2e3087588a89808e084b006cd7b39601e3e53c27ab55e15d46fcfd`
- `test_vectors/blincs160_0x5a_kat.json` (`BLINCS160_SPEC.tex` (`PID = 0x5A`) §6.2 end-to-end Vectors A, B, C):
  - SHA-256: `16083a90d99f11f676b91f349ae43276734aa835d4b93251c5660aefdb318f95`
  - BLAKE3:  `52d316d23989cd273a99889be08cbb8a691ca7258abff9dc932f97148f88e5da`
