# Signet — BLINCS-160-0x5A (`BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14`, `PID = 0x5A`)

**Signet** (`signet` crate, branch `blincs160-pid5a`) is a Rust implementation of **BLINCS-160-0x5A** (suite **`BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14`**, **`PID = 0x5A`**, normative specification [`BLINCS160_SPEC.tex`](https://github.com/servil-software-factory/blincs-paper/blob/blincs-144-spec-proofs/BLINCS160_SPEC.tex)), a stateless post-quantum digital signature suite targeting **>= 160-bit** single-user classical EU-CMA/SUF-CMA security (`164.68`-bit direct ideal-compression bound and FORS occupancy floor; adaptive compression-QROM advantage `<= 2^{-34.68}` at $Q = 2^{64}$ through `<= 2^{-2.68}` at $Q = 2^{80}$) based strictly on BLAKE3 and SPHINCS with deterministic **Hypercube constant-sum (`HC16`)** Winternitz encoding.

Each signet (signing key) is sized for a lifetime budget of **2⁴⁰ signatures** (~1.1 trillion), sitting directly on unmodified BLAKE3's 64-byte single-compression ceiling with **24-byte (`192`-bit, `6 × u32` / `3 × u64`)** tree nodes, a 5-layer `(7, 7, 7, 7, 14)` Hypercube `HC16` Winternitz hypertree (`w = 16, len = 52, Sigma = 270` exact, `384 KiB` cached layer-4 internal Merkle nodes), and a `19 × 2¹²` FORS forest to produce fixed-length **13,232-byte imprints** (`12.922 KiB`, 8-byte aligned throughout, zero padding bits), **48-byte signet IDs** (`pk_seed || root`), zero checksum chains, zero counter-grinding loops, zero-variance verification (**1,918 exact compressions** on 0–64 B messages), native 32-byte application contexts (`ctx32`) plus ergonomic variable-length `Context` labels (`0..=255 B` via `BLAKE3_derive_key("BLINCS-ctx32-v1", ctx)`), single-pass streaming verification, and fail-closed verification (`Result<(), InvalidImprint>` / `Result<(), VerifyError>`). Signet runs strictly on the calling thread (`blake3-servil-core = "=0.15.0"`, zero background worker threads), accompanied by standalone `#![no_std]`, zero-alloc, zero-ROM-table verifier crate `crates/signet-verify` (running `blake3-servil-core = "=0.15.0"` with `default-features = false` on 64-bit little-endian `x86_64`/`aarch64`/`riscv64` Linux/macOS/bare-metal targets, and pure-Rust `blake3 = "=1.8.7"` on `wasm32`, `thumbv7em`, and other targets — **27.8 KiB** freestanding zero-import `wasm32-unknown-unknown`; **13,777 B Flash / 7,176 B peak stack** on `thumbv7em-none-eabihf`).

> **Pre-1.0: Experimental & Unsupported.**
>
> - **It may change.** `signet 0.1.0` (`BLINCS-160-0x5A`, `PID = 0x5A`) is under active development. Wire formats, context strings, and APIs may change incompatibly before 1.0. There is no commitment to bug fixes or security support.
> - **No independent human cryptographic audit has been performed.** Do not rely on Signet / BLINCS-160-0x5A to protect high-value assets yet.
> - **Its hash dependency is not upstream BLAKE3.** Signet depends on [`blake3-servil-core`](https://github.com/servil-software-factory/BLAKE3) (`=0.15.0`), Servil Software Factory's single-threaded BLAKE3 implementation. It is a separate crate from upstream [`blake3`](https://github.com/BLAKE3-team/BLAKE3).

## Parameters at a glance

| Parameter | Value |
|---|---|
| Suite identifier / `PID` | `BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14` (`PID = 0x5A`) |
| Security target | >= 160-bit single-user classical EU-CMA/SUF-CMA (`164.68`-bit direct ideal-compression bound) |
| Public node width ($n$) | `24` bytes (`192` bits = `6 × u32` = `3 × u64`) |
| Verifying key (`SignetId`) | `48` bytes (`pk_seed \|\| root`); derived `K_v = KDF_VK(P; root)` cached once per handle |
| Signature (`Imprint`) | **`13,232` bytes** (`12.922 KiB`, 8-byte aligned, zero padding bits) |
| Persisted master seed | `32` bytes (expands deterministically to independent `S` and `pk_seed`) |
| Lifetime signing budget | $q_s \le 2^{40}$ signatures per signet (`1,099,511,627,776`) |
| FORS forest | $k = 19$ binary trees × height $a = 12$ (`77,824` leaves); 20-leaf `H_COMMIT_NODE` fold |
| Hypertree | 5 layers, heights `(7, 7, 7, 7, 14)` (`42`-bit bottom address `J`), Hypercube `HC16` (`w = 16, len = 52`, max steps `15`, exact sum `Sigma = 270`) |
| Optional layer-4 cache | `16,383` internal nodes (`393,192` bytes; `384 KiB` 1-indexed heap in `Signet`) |
| Exact zero-variance BLAKE3 compressions (`64 B` msg) | `KeyGen = 14,057,471`; `Sign = 635,254` (`637,172` with self-verify); `Verify = 1,918` exact |

## Quick Start

```rust
use signet::{Context, Imprint, InvalidImprint, Randomness, SEED_LEN, SIGNET_ID_LEN, Signet, SignetId, VerifyError};

const RELEASE_CTX: Context<'static> = Context::new(b"example.org release manifest v1");

fn main() -> Result<(), VerifyError> {
    Randomness::create("signet.salt")?;
    let rng = Randomness::initialize("signet.salt")?;
    let publisher = Signet::generate(&rng)?;
    let pinned_id_bytes: [u8; SIGNET_ID_LEN] = *publisher.id().as_bytes(); // 48 bytes

    let message = b"hello, BLINCS-160-0x5A";
    let wire = publisher.imprint(&rng, RELEASE_CTX, message).as_bytes().to_vec(); // 13,232 bytes

    let expected = SignetId::from_bytes(&pinned_id_bytes);
    let imprint = Imprint::try_from(wire.as_slice()).map_err(|_| InvalidImprint)?;
    expected.verify(RELEASE_CTX, message, &imprint)?;
    Ok(())
}
```

For full specification, design rationale, operational security boundaries, assurance controls, and benchmarks, see [`SPEC.md`](SPEC.md), [`DESIGN.md`](DESIGN.md), [`SECURITY.md`](SECURITY.md), [`QUALITY.md`](QUALITY.md), and [`BENCHMARKS.md`](BENCHMARKS.md).
