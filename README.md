# Signet — BLINCS-128-0x5B (`BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14`, `PID = 0x5B`)

**Signet** (`signet` crate, branch `blincs-pid5b`) is a Rust implementation of **BLINCS-128-0x5B** (suite **`BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14`**, **`PID = 0x5B`**, superseding `PID = 0x58`, normative specification [`BLINCS_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/releases/download/v2026.12/BLINCS_SPEC.pdf)), a stateless post-quantum digital signature suite targeting 128-bit classical EU-CMA/SUF-CMA security based strictly on BLAKE3 and SPHINCS with deterministic **Hypercube constant-sum (`HC16`)** Winternitz encoding, unified `0B KDF_VK` verifying-key binding, and single-block joint `(J, X) = H_SUBSET(K_v; mu)` finalization.

Each signet (signing key) is sized for a lifetime budget of **2⁴⁰ signatures** (~1.1 trillion), using **16-byte (`128`-bit)** tree nodes, a 5-layer `(7, 7, 7, 7, 14)` Hypercube `HC16` Winternitz hypertree (`w = 16, len = 36, Sigma = 169` exact, `256 KiB` cached layer-4 internal Merkle nodes), and a `12 × 2¹²` FORS forest to produce fixed-length **6,080-byte imprints** (`5.9375 KiB`, `95 × 64 B`, zero padding bits), **32-byte signet IDs** (`pk_seed || root`), zero checksum chains, zero counter-grinding loops, zero-variance verification (**1,234 exact compressions** on 0–64 B messages, `1,233` with cached `K_v`), native 32-byte application contexts (`ctx32`) plus ergonomic variable-length `Context` labels (`0..=255 B` via `BLAKE3_derive_key("BLINCS-ctx32-v1", ctx)`), single-pass streaming verification, and fail-closed verification (`Result<(), InvalidImprint>` / `Result<(), VerifyError>`). Signet runs strictly on the calling thread (`blake3-servil-core = "=0.15.0"`, zero background worker threads), accompanied by standalone `#![no_std]`, zero-alloc, zero-ROM-table verifier crate `crates/signet-verify` (running `blake3-servil-core = "=0.15.0"` with `default-features = false` on 64-bit little-endian `x86_64`/`aarch64`/`riscv64` Linux/macOS/bare-metal targets, and pure-Rust `blake3 = "=1.8.7"` on `wasm32`, `thumbv7em`, and other targets — freestanding zero-import `wasm32-unknown-unknown`).

> **Pre-1.0: Experimental & Unsupported.**
>
> - **It may change.** `signet 0.1.0` (`BLINCS-128-0x5B`) is under active development. Wire formats, context strings, and APIs may change incompatibly before 1.0. There is no commitment to bug fixes or security support.
> - **No independent human cryptographic audit has been performed.** Do not rely on Signet / BLINCS-128-0x5B to protect high-value assets yet.
> - **Nothing is wiped.** Neither Signet nor `blake3-servil-core` zeroizes secret key memory on drop or return (crash-only, zero-`Drop` contract).
> - **Its hash dependency is not upstream BLAKE3.** Signet depends on [`blake3-servil-core`](https://github.com/servil-software-factory/BLAKE3) (`=0.15.0`), Servil Software Factory's single-threaded BLAKE3 implementation. It is a separate crate from upstream [`blake3`](https://github.com/BLAKE3-team/BLAKE3).

## Parameters at a glance

| Parameter | Value |
|---|---|
| Suite identifier / `PID` | `BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14` (`PID = 0x5B`) |
| Security target | 128-bit classical EU-CMA/SUF-CMA (`131.56`-bit averaged-ITSR FORS floor), bounded-query post-quantum |
| Public node width ($n$) | `16` bytes (`128` bits) |
| Verifying key (`SignetId`) | **`32` bytes** (`pk_seed \|\| root`; derives `32 B` `K_v = 0B KDF_VK(P; root)`) |
| Signature (`Imprint`) | **`6,080` bytes** (`5.9375 KiB`, `95 × 64 B`, zero padding bits) |
| Persisted master seed | `32` bytes (expands deterministically to independent `S` and `pk_seed`) |
| Lifetime signing budget | $q_s \le 2^{40}$ signatures per signet (`1,099,511,627,776`) |
| FORS forest | $k = 12$ binary trees × height $a = 12$ (`49,152` leaves); 11-call `H_COMMIT_NODE` fold (`12 -> 6 -> 3 -> 2 -> 1`, no per-slot `K_J`) |
| Hypertree | 5 layers, heights `(7, 7, 7, 7, 14)` (`42`-bit bottom address `J` from `X[0..8]`), Hypercube `HC16` (`w = 16, len = 36`, max steps `15`, exact sum `Sigma = 169`) |
| Optional layer-4 cache | `16,383` internal nodes (`262,128` bytes; `256 KiB` 1-indexed heap in `Signet`) |
| Exact zero-variance BLAKE3 compressions (`64 B` msg) | `KeyGen = 9,732,095`; `Sign = 427,993` (`429,227` with self-verify); `Verify = 1,234` (`1,233` cached `K_v`) exact |

## Quick Start

```rust
use signet::{Context, Imprint, InvalidImprint, Randomness, SEED_LEN, SIGNET_ID_LEN, Signet, SignetId, VerifyError};

const RELEASE_CTX: Context<'static> = Context::new(b"example.org release manifest v1");

fn main() -> Result<(), VerifyError> {
    Randomness::create("signet.salt")?;
    let rng = Randomness::initialize("signet.salt")?;
    let publisher = Signet::generate(&rng)?;
    let pinned_id_bytes: [u8; SIGNET_ID_LEN] = *publisher.id().as_bytes(); // 32 bytes

    let message = b"hello, BLINCS";
    let wire = publisher.imprint(&rng, RELEASE_CTX, message).as_bytes().to_vec(); // 6,080 bytes

    let expected = SignetId::from_bytes(&pinned_id_bytes);
    let imprint = Imprint::try_from(wire.as_slice()).map_err(|_| InvalidImprint)?;
    expected.verify(RELEASE_CTX, message, &imprint)?;
    Ok(())
}
```

For full specification, design rationale, operational security boundaries, assurance controls, and benchmarks, see [`SPEC.md`](SPEC.md), [`DESIGN.md`](DESIGN.md), [`SECURITY.md`](SECURITY.md), [`QUALITY.md`](QUALITY.md), and [`BENCHMARKS.md`](BENCHMARKS.md).
