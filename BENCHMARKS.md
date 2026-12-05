# Benchmarks: `BLINCS-128-0x5B` (`BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14`, `PID = 0x5B`)

Signet runs strictly single-threaded on the calling thread via crates.io **`blake3-servil-core = "=0.15.0"`** (`0.15.0+17c33b53947bc29db51a058ec5f9ff304021626b`, zero worker threads, zero background runtime).

- **Live interactive multi-host trade-off map:** **[https://devonjonte.github.io/bench-sigs/](https://devonjonte.github.io/bench-sigs/)**
- **Printable PDF benchmark report (with full BLAKE3 provenance appendix):** **[https://devonjonte.github.io/bench-sigs/bench-sigs-report.pdf](https://devonjonte.github.io/bench-sigs/bench-sigs-report.pdf)**

## Exact Zero-Variance BLAKE3 Compression Counts (`BLINCS_SPEC.pdf` §4.4)

Because Hypercube constant-sum Winternitz (`HC16`, `w = 16, len = 36, max_step = 15, Sigma = 169`) fixes the exact sum of every WOTS digit vector to `169` across all `5` hypertree layers and `0x5B` trims FORS from `15 × 2¹²` (`6,720 B`) to `12 × 2¹²` (`6,080 B`, `-640 B`, dropping per-slot `K_J` and adding `0B KDF_VK`), verification has **zero timing variance** from digit values (`1,234` compressions exact on `0–64 B` messages, or `1,233` with cached `K_v` inside `signet::SignetId`):

| Operation | Exact formula (`c_M = c(\|M\|)`) | `0` or `64 B` (exact) | `1 KiB` / `4 KiB` (exact) | Delta vs `BLINCS-128-0x58` (`64 B`) |
|---|---|---:|---:|---:|
| `Signet::from_seed` (`KeyGen`, `256 KiB` cache) | `16,384 × 593 + 16,383` | `9,732,095` | `9,732,095` | `0.0%` |
| `Signet::imprint` (`256 KiB` cache, recomputing `K_v`) | `427,991 + 2·c_M` *(excl. self-verify)* | `427,993` | `428,023` / `428,125` | **`-6.7%`** (`-30,721` comps) |
| `Signet::imprint` (`256 KiB` cache + pre-release self-verify) | `429,224 + 3·c_M` | `429,227` | `429,272` / `429,425` | **`-6.7%`** (`-30,763` comps) |
| `SignetId::verify` (zero-variance; `-1` cached `K_v`) | `1,233 + c_M` | `1,234` (`1,233` cached) | `1,249` / `1,300` | **`-3.3%`** (`-42` comps) |

## 7-Host Measurements (`2026-12-05`, Single Core)

Measured across **6 quiet bare-metal hosts** (Apple M6 & Apple M4 on AC power with `lowpowermode 0`; 4 Linux x86-64 hosts on `performance` governor) plus **1 Linux ARM64 cloud VM** (`AmpereOne (VM)`) via [`devonjonte/bench-sigs@35ff5104`](https://github.com/devonjonte/bench-sigs/tree/35ff5104ea046373ffd2352cf81d490737a72c96) (`4` alternating fresh-process layouts per host, multi-key distinct-signature pools, `blake3-servil-core` `next` `0.16.0-pre` @ `3fb7f938`; archived with raw TSVs and checksums at [`devonjonte/bench-hashes:data@7fc13f023`](https://github.com/devonjonte/bench-hashes/tree/7fc13f023f46c8c710318b63e4fa5fd919d6b1ce/2026-12-05/blincs-0x5b-0x59-7host-bench)):

| Host | KeyGen | Sign 64 B | Verify 64 B | Sign 1 MiB | Verify 1 MiB |
|---|---:|---:|---:|---:|---:|
| **Apple M6** *(bare metal, SME2)* | `67.45 ms` | **`3.19 ms`** | **`19.93 µs`** | **`3.60 ms`** | **`155.35 µs`** |
| **Apple M4** *(bare metal, SME)* | `76.17 ms` | **`3.68 ms`** | **`22.21 µs`** | **`4.15 ms`** | **`177.35 µs`** |
| **Ryzen 7 9700X** *(Zen 5 AVX-512)* | `26.96 ms` | **`1.24 ms`** | **`14.39 µs`** | **`1.43 ms`** | **`74.40 µs`** |
| **EPYC 9255** *(Zen 5 AVX-512)* | `33.70 ms` | **`1.55 ms`** | **`18.17 µs`** | **`1.78 ms`** | **`93.96 µs`** |
| **Xeon Gold 6330** *(Ice Lake AVX-512)* | `116.08 ms` | **`5.34 ms`** | **`37.84 µs`** | **`6.13 ms`** | **`296.89 µs`** |
| **2× EPYC 7443** *(Zen 3 AVX2)* | `121.26 ms` | **`5.46 ms`** | **`26.77 µs`** | **`6.10 ms`** | **`237.34 µs`** |
| **AmpereOne (VM)** *(ARM64 NEON VM)* | `322.61 ms` | **`14.65 ms`** | **`57.00 µs`** | **`16.78 ms`** | **`722.54 µs`** |

### Standalone `#![no_std]` `signet-verify` vs `signet` (`64` distinct 64 B signatures, `blake3-servil-core = "=0.15.0"`)

| Host | `signet::SignetId::verify` | `#![no_std]` `signet_verify::SignetId::verify` |
|---|---:|---:|
| **Ryzen 7 9700X** *(Zen 5)* | `14.18 µs` (`77.8k` cyc) | `23.26 µs` (`127.5k` cyc, 0 B ROM table) |
| **2× EPYC 7443** *(Zen 3)* | `27.68 µs` (`107.3k` cyc) | `42.53 µs` (`164.6k` cyc, 0 B ROM table) |
| **AmpereOne (VM)** *(ARM64)* | `58.42 µs` | `82.67 µs` (0 B ROM table) |
