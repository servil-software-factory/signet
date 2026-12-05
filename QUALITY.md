# How Signet BLINCS-144-0x59 (`BLINCS-BLAKE3-q40-160-hc16-7-7-7-7-14`, `PID = 0x59`) protects your results

Signet implements the normative **`BLINCS-144-0x59`** (`BLINCS-BLAKE3-q40-160-hc16-7-7-7-7-14`, `PID = 0x59`) specification ([`SPEC.md`](SPEC.md) / [`BLINCS144_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/releases/download/v2026.12/BLINCS144_SPEC.pdf)) with zero `unsafe` Rust and minimal runtime dependencies (`blake3-servil-core = "=0.15.0"`, `constant_time_eq = "=0.4.2"`, and `getrandom = "=0.4.3"`, strictly single-threaded with zero background worker threads), paired with standalone `#![no_std]` zero-alloc, zero-ROM-table verifier crate `crates/signet-verify` (running `blake3-servil-core = "=0.15.0"` with `default-features = false` on 64-bit little-endian `x86_64`/`aarch64`/`riscv64` targets, and pure-Rust `blake3 = "=1.8.7"` on `wasm32`, `thumbv7em`, and other targets).

## What we check

- **Normative §6 conformance vectors:** All 14 Section 6.1 domain KAT outputs (including both halves of 40-byte XOF `PRF_PAIR`), `CtxHash("")` and `CtxHash("example-context")`, 5 multi-chunk raw-message KATs (`0/64/65/1024/1025` B), KeyGen leaf 0/1/root/`K_v`, all 3 end-to-end 9,712-byte deterministic transcripts (Vectors A, B, C matching exact `BLAKE3-256` and `SHA-256` digests in `BLINCS144_SPEC.pdf` §6.2), all 33 required negative rejection checks, and all 3 HC16 Winternitz boundary/endianness vectors (`0^20`, `ff^20`, `00..13`) verified across **four implementations**: Rust `signet` and host `#![no_std]` `signet-verify` (sharing `blake3-servil-core` on native 64-bit targets, plus scalar differential tests), freestanding **`30.9 KiB` zero-import `wasm32-unknown-unknown`** (independent pure-Rust `blake3`), pure-Python `reference/blincs.py` (with from-spec `reference/blake3.py` passing all 35 official BLAKE3 XOF vectors), and Node 24 TypeScript `reference/blincs.ts`.
- **Exact parameter & compression-count self-check (`tools/optimize.py --check`):** verifies the exact `9,712`-byte wire layout, `327,660`-byte internal cache size, exact constant-sum `V = Sigma = 219` via exact integer DP over all $2^{160}$ targets, and every compression count in `BLINCS144_SPEC.pdf` (`KeyGen = 11,894,783`, `Sign(64B) = 546,984`, `Sign(cache+ver) = 548,579`, `Verify(64B) = 1,595` exact).
- **Static & dynamic domain separation (`tools/domain_sep.py`):** enforces exact 1-to-1 equality across all `8` `CTX_*` strings and all `11` numbered `DomainTag` variants (`0x01..=0x0B`) between `SPEC.md`, `src/params.rs`, and `crates/signet-verify/src/lib.rs`, enforces the `SecretKey` boundary, self-tests with 5 planted faults, and dynamically traces `reference/blincs.py` to confirm zero duplicate verification prefixes (`1,591` unique `P` / `2` `K_v` / `0` `S`).
- **Shipped-code safety counts (`tools/counts.py`):** enforces `0` `unsafe`, `0` `debug_assert!`, `0` truncation allows, `0` print macros, and `0` explicit `Drop` impls across `signet` and `signet-verify`.
- **25 planted-fault controls (`tools/controls.py`) + 45 isolated `cargo-nextest` tests (including fresh-process `blake3-servil-core` initialization tests and 128 KiB stack-budget tests for both `signet` and `signet-verify`) + full `tools/land.py` gate.**

## Reproduction commands

```sh
python3 tools/land.py
```
