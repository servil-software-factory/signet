# Contributing to Signet (`BLINCS-BLAKE3-q40-7-7-7-7-14`, `PID = 0x56`)

**Signet** (`signet` crate) is a Rust implementation of the **BLINCS** (`BLINCS-BLAKE3-q40-7-7-7-7-14`, `PID = 0x56`) stateless hash-based signature algorithm on BLAKE3, accompanied by standalone `#![no_std]` verifier crate `crates/signet-verify` and independent Python and TypeScript references, following the Servil Software Factory Manual ([Chapter 1: Philosophy, Strategy, Style](https://github.com/servil-software-factory/.github/blob/main/manual/01-philosophy.md) and [Chapter 2: Causal Testing](https://github.com/servil-software-factory/.github/blob/main/manual/02-causal-testing.md)).

## Repository layout

```text
SPEC.md                 Normative byte-level specification for BLINCS-BLAKE3-q40-7-7-7-7-14 (PID = 0x56)
DESIGN.md               Rationale for every design decision (`15×2^12` FORS + `(7,7,7,7,14)` base-64 Winternitz)
BENCHMARKS.md           Multi-host single-core bare-metal measurements (bench-sigs / clocks)
QUALITY.md              Verification layers, Causal Testing, reproduction commands, and known gaps
SECURITY.md             Threat model, operational boundaries, and reporting
src/
  lib.rs                Public API (Signet, SignetId, Imprint, Context, Sink, InvalidImprint, VerifyError)
  params.rs             Suite constants (PID = 0x56), 8 KDF contexts, 10 DomainTag variants, BottomAddr, Layer, SecretKey, PublicKey
  engine.rs             Internal BLAKE3 engine isolating all blake3-servil-core single-block, batch, and chain primitives
  coding.rs             Zero-table base-64 Winternitz encoder (w=64, len=24) & 12-bit FORS index extractor
  content.rs            Raw keyed-BLAKE3 message hashing (H_SALT, H_MSG) for slices & invariant HRTB streaming Sink
  few_time.rs           15×2^12 FORS forest signer, H_COMMIT_NODE fold, and zero-alloc stack-batched verifier
  one_time.rs           5-layer (7,7,7,7,14) Winternitz hypertree, 256 KiB layer-4 internal cache, SIMD super-wave, zero-alloc verify
  randomness.rs         Lock-free atomic 32-byte state file (create, initialize) and in-memory opt_rand draws
  test.rs               Unit tests, 13 Section 5 KATs, intermediate KATs, reference/edge vector checks, fuzzing, negative tests
crates/
  signet-verify/        Standalone #![no_std], zero-alloc, zero-table verifier (pure-Rust blake3)
wasm-test/              Freestanding wasm32-unknown-unknown verification harness (0 imports, Node 24)
tests/
  integration.rs        Public API tests and live Python & signet-verify cross-verification
reference/
  blake3.py             From-spec pure-Python BLAKE3 (35 official test vectors)
  blincs.py             Independent pure-Python reference implementation (13 Section 5 KATs + Sign/Verify)
  blincs.ts             Educational spec-only TypeScript verifier (live-verified under Node 24)
test_vectors/           Checked-in primary & edge-case 5,760-byte reference imprints (SHA-256 + BLAKE3 recorded)
tools/
  require_nextest.rs    Sentinel test failing plain `cargo test`
  cargo_lock_hashsets.py BLAKE3 + SHA-256 hashset verification over Cargo.lock
  causal_check.py       Causal Testing Half 1: deterministic RED->GREEN test/code diff split check
  test_causal_check.py  7 planted-fault self-tests for causal_check.py
  controls.py           22 handcrafted planted-fault controls (executed inside a disposable copy)
  counts.py             Shipped-code safety counts (0 unsafe, 0 debug_assert!, 0 truncation allows, 0 Drop)
  domain_sep.py         Static SPEC-table & dynamic domain-separation / prefix-uniqueness check
  optimize.py           Exact parameter, E[V], wire-layout & compression-count checker
  land.py               Exact-commit landing gate
bench/                  Standalone benchmark crate using bench-hashes' `clocks`
audits/                 Unedited cross-family review reports
```

## Engineering practices

- **Simplicity & immediate deletion:** prefer one clear mechanism with the fewest runtime cases and fewest new concepts. Finish changes in one landing and delete superseded code immediately.
- **Types carry their rules:** keep invariants behind private fields, checked constructors, and purpose-built newtypes so invalid states are unwriteable; fail stop in release builds on broken invariants.
- **Crash-only:** zero explicit `Drop` implementations and no shutdown hooks; verification uses only stack buffers (zero heap allocation).
- **Zero `unsafe`:** both `signet` and `signet-verify` enforce `#![forbid(unsafe_code)]`.
- **Causal Testing (SSF Manual Ch. 2):** deterministic `RED -> GREEN` split checks (`tools/causal_check.py`) plus single-round cross-family AI semantic fault planting (Rule 2) and handcrafted planted-fault controls (`tools/controls.py`). Declare a `Causal-Mode:` commit trailer when a commit is not a standard bug fix (`fix`, `api`, `perf`, `refactor`).
- **Terminology:** the algorithm is **BLINCS (`BLINCS-BLAKE3-q40-7-7-7-7-14`, `PID = 0x56`)**; this codebase/crate is **Signet (`signet`)**; call the 32-byte secret bearer object a **signet** (`Signet`), its 32-byte self-certifying identifier a **signet ID** (`SignetId`), and the 5,760-byte proof an **imprint** (`Imprint`).
- **Two hashes:** whenever recording or checking a file digest, record both SHA-256 and BLAKE3.
- **Measurement:** time changes with `bench/` or `bench-sigs` (`clocks`: wall time, core cycles, clock speed, and background load together) on quiet dedicated hardware.

## Gates before landing a commit

Install [`cargo-nextest`](https://nexte.st) and Node 24+, then run:

```sh
python3 tools/land.py
python3 tools/causal_check.py --base origin/main
```
