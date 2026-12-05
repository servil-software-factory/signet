# Benchmarks — Signet BLINCS-144-0x59

Exact single-core measurements of **`BLINCS-BLAKE3-q40-160-hc16-7-7-7-7-14`** (`PID = 0x59`, `9,712`-byte imprints, `40`-byte `SignetId`, exact zero-variance `1,595` Verify compressions on 0–64 B messages) linked against crates.io **`blake3-servil-core = "=0.15.0"`** (`0.15.0+17c33b53947bc29db51a058ec5f9ff304021626b`), measured via [`devonjonte/bench-sigs`](https://github.com/devonjonte/bench-sigs) (`d56a26702ced`, `signet` @ `26514a9fcd0d878b9277cb4d377e31018e5278e9`).

- **Interactive 7-host comparison map:** **[https://devonjonte.github.io/bench-sigs/](https://devonjonte.github.io/bench-sigs/)**
- **Printable PDF benchmark report (with full BLAKE3 provenance appendix):** **[https://devonjonte.github.io/bench-sigs/bench-sigs-report.pdf](https://devonjonte.github.io/bench-sigs/bench-sigs-report.pdf)**
- **Archived raw samples, `PROVENANCE.json`, `SHA256SUMS` & `BLAKE3SUMS`:** [`devonjonte/bench-sigs` `results/2026-12-04-opt-bonsai-cortexm/`](https://github.com/devonjonte/bench-sigs/tree/main/results/2026-12-04-opt-bonsai-cortexm) and [`devonjonte/bench-hashes:data` @ `d8ae8acc55bf`](https://github.com/devonjonte/bench-hashes/tree/d8ae8acc55bf81c8199485e6eb7014213668343d/2026-12-04/blincs-opt-bonsai-cortexm-7host).
- **Bare-metal Cortex-M (`thumbv7em-none-eabihf`, `opt-level="z"`, LTO, `--gc-sections`, 0 B `.data`/`.bss`):** `signet-verify` links to **15,575 B Flash** and **14,924 B peak stack**.

## 1. Exact BLAKE3 compression counts (`64 B` message)

| Operation | `PID = 0x57` (`w = 32`, mean) | **`PID = 0x59` (`HC16`, exact zero-variance)** | Change |
|---|---:|---:|---:|
| KeyGen (16,384 leaves + layer-4 cache) | `18,104,319` | **`11,894,783`** | **`-34.3%`** |
| Sign (`64 B`, cached layer-4, core) | `741,493.5` | **`546,985`** | **`-26.2%`** |
| Sign (`64 B`, including mandatory self-verify) | `744,576.1` | **`548,580`** | **`-26.3%`** |
| Verify (`64 B`) | `3,082.6` | **`1,595`** | **`-48.3%`** |
| Signature wire size / `VK + Sig` | `8,712 B` / `8,752 B` | **`9,712 B`** / **`9,752 B`** | `+1,000 B` |

## 2. 7-host single-core medians (`26514a9fcd0d` + `blake3-servil-core =0.15.0`)

Protocol: 4 alternating fresh-process layout-padded rounds × 8 timed batches × 120 ms per host on quiet hosts (`performance` governor on Linux; AC power, `lowpowermode 0` on Apple Silicon; `AmpereOne (VM)` shown separately for VM scope). Every signature includes mandatory pre-release self-verification.

| Machine | Arch | KeyGen | Sign `64 B` | Sign `16 MiB` | Verify `64 B` | Verify `1 MiB` |
|---|---|---:|---:|---:|---:|---:|
| **Apple M6** *(bare metal)* | ARM64 SME2+NEON | **`87.59 ms`** (`-28.6%` vs `0x57`) | **`4.94 ms`** (`-18.2%`) | **`11.65 ms`** (**#1**) | **`23.39 µs`** (`-41.8%`) | **`159.90 µs`** (**#1**) |
| **Apple M4** *(bare metal)* | ARM64 SME+NEON | **`99.75 ms`** (`-28.0%` vs `0x57`) | **`5.66 ms`** (`-17.3%`) | **`13.74 ms`** (**#1**) | **`26.44 µs`** (`-41.0%`) | **`180.44 µs`** (**#1**) |
| **Ryzen 7 9700X** *(bare metal)* | Zen 5 AVX-512 | **`34.44 ms`** (`-32.2%` vs `0x57`) | **`1.73 ms`** (`-26.4%`) | **`4.66 ms`** (**#1**) | **`15.71 µs`** (`-27.6%`) | **`76.45 µs`** (**#1**) |
| **EPYC 9255** *(bare metal)* | Zen 5 AVX-512 | **`43.04 ms`** (`-31.9%` vs `0x57`) | **`2.16 ms`** (`-26.2%`) | **`5.81 ms`** (**#1**) | **`19.85 µs`** (`-27.6%`) | **`94.74 µs`** (**#1**) |
| **Xeon Gold 6330** *(bare metal)* | Ice Lake AVX-512 | **`153.05 ms`** (`-30.6%` vs `0x57`) | **`7.50 ms`** (`-26.1%`) | **`20.25 ms`** (**#1**) | **`46.71 µs`** (`-21.7%`) | **`305.16 µs`** (**#1**) |
| **2× EPYC 7443** *(bare metal)* | Zen 3 AVX2 | **`150.03 ms`** (`-33.7%` vs `0x57`) | **`7.18 ms`** (`-28.5%`) | **`17.41 ms`** (**#1**) | **`33.31 µs`** (`-31.6%`) | **`242.83 µs`** (**#1**) |
| **AmpereOne (VM)** *(Linux VM)* | ARM64 NEON | **`403.71 ms`** (`-33.5%` vs `0x57`) | **`19.39 ms`** (`-25.6%`) | **`57.07 ms`** | **`71.19 µs`** (`-41.2%`) | **`742.93 µs`** (**#1**) |

Cumulative speedup on the 5 Linux hosts relative to the initial `PID = 0x57` + `blake3-servil-core 0.14.0` baseline (`e2c494f9865b`):
- **Ryzen 7 9700X:** KeyGen `-76.3%` (`4.2×`), Sign 64 B `-80.9%` (`5.2×`), Verify 64 B `-61.6%` (`2.6×`).
- **EPYC 9255:** KeyGen `-76.3%` (`4.2×`), Sign 64 B `-80.9%` (`5.2×`), Verify 64 B `-58.5%` (`2.4×`).
- **Xeon Gold 6330:** KeyGen `-71.0%` (`3.5×`), Sign 64 B `-73.2%` (`3.7×`), Verify 64 B `-62.1%` (`2.6×`).
- **2× EPYC 7443:** KeyGen `-60.4%` (`2.5×`), Sign 64 B `-62.3%` (`2.7×`), Verify 64 B `-57.1%` (`2.3×`).
- **AmpereOne (VM):** KeyGen `-58.1%` (`2.4×`), Sign 64 B `-59.1%` (`2.4×`), Verify 64 B `-59.7%` (`2.5×`).

## 3. Verify `64 B` stage breakdown & optimization decisions (`x86-9700x`)

Measured over 20,000 iterations (`15,617.8 ns` mean on Ryzen 7 9700X, `5.5 GHz` Zen 5 AVX-512):

| Stage | Time | Share | Notes |
|---|---:|---:|---|
| `5 × encode_wots` (`HC16` unranking) | `518.9 ns` | `3.3%` | **`103.8 ns` / layer** via tiered `U160`/`u128`/`u64` linear `T` scan |
| `5 × hash_chains_varlen` (`1,095` comps) | `5,621.4 ns` | `36.0%` | ~93% of theoretical AVX-512 x32 chain latency |
| `5 × WOTS fold + header prep` (`215` comps) | `3,379.4 ns` | `21.6%` | `44 -> 22 -> 11 -> 6 -> 3 -> 2 -> 1` via `hash_pairs_20` |
| `42 × serial HT NODE climb` (`42` comps) | `3,024.4 ns` | `19.4%` | `72.0 ns` / serial 56-byte BLAKE3 compression |
| `fors_verify` (`238` comps) | `2,563.5 ns` | `16.4%` | `17`-wide `hash_fors_leaves` + `hash_many_56` + `h_commit` |
| Preamble (`KDF_MSG`, `H_MSG`, `H_SUBSET`) | `510.2 ns` | `3.3%` | Fixed stack buffers |

Optimization probes tested on quiet silicon (`x86-9700x` & `apple-m6`):
- **Kept (Signet):** compact reachable-band `Hc16Table` (`coding.rs`, ~44% smaller DP working set) + banded `#![no_std]` `signet-verify`, zero-copy ping-pong `h_commit`/`fors_sign`/`fors_verify`/`fold_wots_otk_single`, unified teardown-safe per-thread `WotsTileScratch`, pre-filled `domain_prefix12`.
- **Kept (pending `blake3-servil-core` pure-Rust `opt/hc16-verify-dispatch-and-1block`, `5fd97bca`):** L1I-safe small-batch dispatch + 1-block scalar fast path trims `BLINCS-144-0x59` Verify 64 B a further **`-8.1%`** on Ryzen 7 9700X (`15.71 → 14.44 µs`) and **`-8.4%`** on EPYC 9255 (`19.85 → 18.18 µs`), and `-0.5%` on Xeon Gold 6330 (`46.71 → 46.45 µs`), putting `BLINCS-144-0x59` **3.1×–4.1× faster than Bonsai PR #14/#15** on Verify 64 B and **3.7×–4.9× faster than Bonsai Regular** on Sign 64 B across Zen 5 / Ice Lake / Apple Silicon.
- **Rejected:** 4-step branchless binary search over prefix-sum `Q` (`+8.42%` slower Verify 64 B on 9700X); fixed-15 parallel `Q` compare (`+6.76%` slower Verify 64 B); pre-filtering `v_c == 0` with `nz_pos`/`nz_out` scatter in `verify_layer` (`+0.61%` slower 9700X / `+0.28%` slower Apple M6).

## 4. Appendix: Source Provenance (URLs, commits & BLAKE3 `git archive | b3sum` hashes)

Full provenance table (all 10 contenders + supporting artifacts) lives in [`devonjonte/bench-sigs/results/2026-12-04-opt-bonsai-cortexm/PROVENANCE.json`](https://github.com/devonjonte/bench-sigs/blob/main/results/2026-12-04-opt-bonsai-cortexm/PROVENANCE.json) and the Appendix of [`bench-sigs-report.pdf`](https://devonjonte.github.io/bench-sigs/bench-sigs-report.pdf):
- `BLINCS-144-0x59`: `devonjonte/signet` (`blincs144-pid59`) @ `892618b9369cee3013bb19c0b5e6520e2fc5acfe` (`b3_tar = 2b8da66570f6778f22565d886f15df636380522e5b326459e7f331c4cb0df4de`)
- `blake3-servil-core`: crates.io `0.15.0` (`17c33b53`) + optional pure-Rust `opt/hc16-verify-dispatch-and-1block` (`5fd97bca50d1de53824ae62e1ea7034d5b43d44a`, `b3_tar = 8bf3ce3dfe6e017fc522ef7c1fe8a1ed9b4f18df69f0876054f1b8e2ab9451c6`)
- `valargroup/bonsai`: PR #14/#15 @ `db950b52933c726dc52ad6c4ae324eba922e8c7d` (`b3_tar = 94b4d0075f7757a353bd46c43ce3d9aead3b65dbb76b1b3ab55fc3ba9facc52a`)
