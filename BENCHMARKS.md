# Benchmarks — Signet BLINCS-160-0x5A

Exact single-core measurements of **`BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14`** (`PID = 0x5A`, `13,232`-byte imprints, `48`-byte `SignetId`, exact zero-variance `1,918` Verify compressions on 0–64 B messages) linked against crates.io **`blake3-servil-core = "=0.15.0"`** (`0.15.0+17c33b53947bc29db51a058ec5f9ff304021626b`), measured via `bench/Cargo.toml` (`clocks`, 3 independent fresh-process runs per quiet host, median reported).

- **Freestanding zero-import `wasm32-unknown-unknown` (`crates/signet-verify`):** **`27.2 KiB`** `.wasm`, `0` imports, `0` ROM tables, `0` heap allocations.
- **Bare-metal Cortex-M (`thumbv7em-none-eabihf`, `opt-level = "z"`, LTO, `--gc-sections`, `0 B` `.data`/`.bss`):**
  - One-shot `SignetId::verify`: **`13,505 B` Flash** (`13,410 B .text + 95 B .rodata`, zero ROM tables) and **`7,176 B` peak static stack (`7.0 KiB`)**.
  - Streaming `Verifier::update` + `finalize`: **`15,078 B` Flash** (`15,030 B .text + 48 B .rodata`) and **`11,464 B` peak static stack (`11.2 KiB`)**.
  - Note: zero-ROM `signet-verify` rebuilds and peels the 6,504-byte `T[51, 0..=270]` row once per hypertree layer (5× per verify) to stay zero-ROM and `< 7.2 KiB` peak stack on one-shot MCU targets.

## 1. Exact BLAKE3 compression counts (`64 B` message)

| Operation | `BLINCS-144-0x59` (`n = 20`, `L = 44`, `Sigma = 219`) | **`BLINCS-160-0x5A` (`n = 24`, `L = 52`, `Sigma = 270`)** | Ratio |
|---|---:|---:|---:|
| KeyGen (16,384 leaves + layer-4 cache) | `11,894,783` | **`14,057,471`** | `1.182×` |
| Sign (`64 B`, cached layer-4, core) | `546,985` | **`635,254`** | `1.161×` |
| Sign (`64 B`, including mandatory self-verify) | `548,580` | **`637,172`** | `1.161×` |
| Verify (`64 B`, exact zero-variance) | `1,595` | **`1,918`** | `1.203×` |
| Signature wire size / `VK + Sig` | `9,712 B` / `9,752 B` | **`13,232 B`** / **`13,280 B`** | `1.362×` |
| Layer-4 internal Merkle cache (`16,383` nodes) | `327,660 B` (`320 KiB`) | **`393,192 B`** (`384 KiB`) | `1.200×` |

## 2. 5-host Linux single-core medians (`a27215d4382c` + `blake3-servil-core = "=0.15.0"`)

Protocol: 3 independent fresh-process runs of `bench/Cargo.toml` (`clocks`, `CLOCK_MONOTONIC_RAW` + hardware performance counters where exposed) on quiet Linux hosts (`AmpereOne (VM)` provides no cycle counters and is shown separately for VM scope). Every signature includes mandatory pre-release self-verification.

| Machine | Arch | KeyGen | Sign `64 B` | Sign `16 MiB` | Verify `64 B` | Verify `1 MiB` | Verify `16 MiB` |
|---|---|---:|---:|---:|---:|---:|---:|
| **Ryzen 7 9700X** *(bare metal, 5.45 GHz)* | Zen 5 AVX-512 | **`124.29 ms`** (`677.0M cyc`, `2.55 IPC`) | **`8.46 ms`** (`46.16M cyc`, `2.31 IPC`) | **`11.44 ms`** (`1,466 MB/s`) | **`27.2 µs`** (`148.8k cyc`, `2.76 IPC`) | **`87.8 µs`** (`11,944 MB/s`) | **`1.01 ms`** (`16,622 MB/s`) |
| **EPYC 9255** *(bare metal, 4.32 GHz)* | Zen 5 AVX-512 | **`155.76 ms`** (`673.2M cyc`, `2.57 IPC`) | **`10.66 ms`** (`46.06M cyc`, `2.31 IPC`) | **`14.28 ms`** (`1,175 MB/s`) | **`34.3 µs`** (`148.5k cyc`, `2.78 IPC`) | **`109.1 µs`** (`9,608 MB/s`) | **`1.24 ms`** (`13,506 MB/s`) |
| **Xeon Gold 6330** *(bare metal, 2.00 GHz)* | Ice Lake AVX-512 | **`412.81 ms`** (`822.9M cyc`, `2.10 IPC`) | **`24.05 ms`** (`47.97M cyc`, `2.22 IPC`) | **`36.87 ms`** (`455 MB/s`) | **`74.5 µs`** (`148.6k cyc`, `2.77 IPC`) | **`334.7 µs`** (`3,133 MB/s`) | **`4.31 ms`** (`3,893 MB/s`) |
| **2× EPYC 7443** *(bare metal, 3.87 GHz)* | Zen 3 AVX2 | **`299.29 ms`** (`1,156M cyc`, `2.95 IPC`) | **`16.52 ms`** (`63.98M cyc`, `2.83 IPC`) | **`26.74 ms`** (`627 MB/s`) | **`49.6 µs`** (`192.1k cyc`, `3.17 IPC`) | **`260.9 µs`** (`4,018 MB/s`) | **`3.45 ms`** (`4,865 MB/s`) |
| **AmpereOne (VM)** *(Linux VM, no cycles)* | ARM64 NEON | **`747.99 ms`** | **`37.90 ms`** | **`75.43 ms`** (`222 MB/s`) | **`107.4 µs`** | **`796.5 µs`** (`1,316 MB/s`) | **`12.46 ms`** (`1,346 MB/s`) |

## 3. Next optimization path (`blake3-servil-core` `N = 24` kernels)

On `blake3-servil-core = "=0.15.0"`, fused SIMD chain/pair/XOF kernels exist for `N = 16` (`BLINCS-128-0x58`) and `N = 20` (`BLINCS-144-0x59`), whereas `BLINCS-160-0x5A` (`N = 24`) currently executes:
- scalar `convenience::hash_xof` for `PRF_PAIR` (`16 B -> 48 B`), and
- step-by-step Rust `TreeHasher::hash_many` loops over `Batch::from_blocks_with(..., 40)` for `CHAIN_STEP` (`40 B -> 24 B`), plus `Batch::from_blocks(..., 64)` for `NODE` / `WOTS_OTK_NODE` / `H_COMMIT_NODE`.

Adding native `N = 24` fused kernels (`hash_many_xof48`, `hash_chains_40_trunc24`, `hash_chains_varlen_40_trunc24`, `hash_pairs_24_trunc24`) in a future `blake3-servil-core` release removes the per-step Rust scatter/repack overhead and scalar `PRF_PAIR` bottleneck, targeting compression-proportional scaling (~`1.16×–1.20×` of `BLINCS-144-0x59` across KeyGen, Sign, and Verify — roughly `3×–4×` faster KeyGen and Sign than on `0.15.0`).
