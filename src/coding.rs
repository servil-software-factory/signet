//! Encoding and bit-extraction primitives for `BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14` (`PID = 0x5B`):
//! - Deterministic Hypercube constant-sum Winternitz unranking (`HC16`: `w = 16, len = 36, Sigma = 169`,
//!   `BLINCS_SPEC.pdf` §3.2) using a compact reachable-band 2-tier `u128` / `u64` prefix-sum DP table
//!   initialized once on the heap (`~52 KiB`, zero binary ROM bloat, `< 1 KiB` query stack, zero division)
//!   with constant-4-step branchless binary search per digit.
//! - LSB-first 12-bit FORS index extraction from `X[8..26]` (`k = 12, a = 12`, `BLINCS_SPEC.pdf` §3.1).

use std::sync::OnceLock;

use crate::params::{FORS_A, FORS_K, N, WOTS_LEN, WOTS_SIGMA, WOTS_STEPS, WOTS_W};

const S_LEN: usize = WOTS_SIGMA + 1;
const MAX_STEP: usize = WOTS_STEPS as usize;
// Exact precision tiers verified from reachable-band prefix sums `P[m, s] = sum_{j=s_lo..=s} T[m, j]`:
// - m in 1..=16:  max P[16, s] < 2^64   -> native `u64` (and max T[17, s] < 2^64 narrows r128 -> r64)
// - m in 17..=34: max P[34, s] < 2^126  -> native `u128`
// - m == 35 (c = 0, fixed s_rem = 169): `row35_prev[d] = sum_{k=0..d} T[35, 169 - k]` fits `u128` for
//   all `d in 0..=14`, while `sum_{k=0..=14} T[35, 169 - k] >= 2^128` guarantees `v[0] <= 14`.
const U64_MIN_M: usize = 1;
const U64_MAX_M: usize = 16;
const U128_MIN_M: usize = 17;
const U128_MAX_M: usize = WOTS_LEN - 2;
const ROW35_MAX_D: usize = 14;

const _: () = {
    assert!(N == 16 && WOTS_W == 16 && MAX_STEP == 15 && WOTS_LEN == 36 && WOTS_SIGMA == 169);
    assert!(U128_MAX_M == 34 && ROW35_MAX_D == 14 && S_LEN == 170);
    assert!(FORS_K == 12 && FORS_A == 12 && FORS_K * FORS_A == 144);
};

#[derive(Clone, Copy)]
struct Band {
    off: u16,
    s_lo: u16,
}

#[inline]
const fn row_band(m: usize) -> (usize, usize) {
    let s_lo = WOTS_SIGMA.saturating_sub(MAX_STEP * (WOTS_LEN - m));
    let max_sum = MAX_STEP * m;
    let s_hi = if max_sum < WOTS_SIGMA { max_sum } else { WOTS_SIGMA };
    (s_lo, s_hi)
}

struct Hc16Table {
    /// Cumulative prior counts at `c = 0` (`m = 35, s_rem = 169`):
    /// `row35_prev[d] = sum_{k=0..d} T[35, 169 - k]` for `d in 0..=14` (`row35_prev[0] = 0`).
    row35_prev: [u128; ROW35_MAX_D + 1],
    /// Reachable-band inclusive prefix sums for rows `m = 1..=16` (`2,107 * 8 B = ~16.5 KiB`),
    /// each band preceded by `WOTS_W = 16` zero sentinels so every 17-entry query window
    /// `[hi - 16..=hi]` has fixed length 17 with zero bounds checks during binary search.
    psum_u64: Box<[u64]>,
    bands_u64: [Band; U64_MAX_M - U64_MIN_M + 1],
    /// Reachable-band inclusive prefix sums for rows `m = 17..=34` (`2,633 * 16 B = ~41.1 KiB`),
    /// each band preceded by `WOTS_W = 16` zero sentinels.
    psum_u128: Box<[u128]>,
    bands_u128: [Band; U128_MAX_M - U128_MIN_M + 1],
    #[cfg(test)]
    row35_full: Box<[u128; S_LEN]>,
}

impl Hc16Table {
    fn build() -> Self {
        let mut psum_u64 = Vec::with_capacity(2_107);
        let mut bands_u64 = [Band { off: 0, s_lo: 0 }; U64_MAX_M - U64_MIN_M + 1];
        let mut psum_u128 = Vec::with_capacity(2_633);
        let mut bands_u128 = [Band { off: 0, s_lo: 0 }; U128_MAX_M - U128_MIN_M + 1];
        let mut row35_prev = [0u128; ROW35_MAX_D + 1];

        // Heap-allocated 2-row scratch (`2.7 KiB` each) keeps runtime query stack `< 1 KiB`.
        let mut prev = vec![0u128; S_LEN];
        let mut cur = vec![0u128; S_LEN];
        prev[0] = 1;

        for m in 1..WOTS_LEN {
            let mut running = 0u128;
            for s in 0..S_LEN {
                running = running.checked_add(prev[s]).expect("HC16 u128 overflow");
                if s >= WOTS_W {
                    running = running.checked_sub(prev[s - WOTS_W]).expect("HC16 u128 underflow");
                }
                cur[s] = running;
            }
            if m <= U64_MAX_M {
                let (s_lo, s_hi) = row_band(m);
                // Store 16 leading zeros (`s_lo - 16 .. s_lo - 1`), then `P[m, s_lo..=s_hi]`.
                // `band.off` points directly to `P[m, s_lo]` so `hi = band.off + (s - s_lo)` always has `hi >= 16`.
                psum_u64.extend_from_slice(&[0u64; WOTS_W]);
                bands_u64[m - U64_MIN_M] = Band { off: u16::try_from(psum_u64.len()).unwrap(), s_lo: u16::try_from(s_lo).unwrap() };
                let mut acc = 0u64;
                for &val in &cur[s_lo..=s_hi] {
                    acc = acc.checked_add(u64::try_from(val).expect("T[m<=16, s] fits u64")).expect("P[m<=16, s] fits u64");
                    psum_u64.push(acc);
                }
            } else if m <= U128_MAX_M {
                let (s_lo, s_hi) = row_band(m);
                psum_u128.extend_from_slice(&[0u128; WOTS_W]);
                bands_u128[m - U128_MIN_M] = Band { off: u16::try_from(psum_u128.len()).unwrap(), s_lo: u16::try_from(s_lo).unwrap() };
                let mut acc = 0u128;
                for &val in &cur[s_lo..=s_hi] {
                    if m == U128_MIN_M {
                        assert!(val <= u128::from(u64::MAX), "T[17, s] fits u64");
                    }
                    acc = acc.checked_add(val).expect("P[m<=34, s] fits u128");
                    psum_u128.push(acc);
                }
            } else {
                // Row m = 35 (c = 0, fixed s_rem = 169): store exact cumulative prior sums for d = 0..=14
                // and verify `sum_{d=0..=14} T[35, 169 - d] >= 2^128` (which implies `T[36, 169] >= 2^128`
                // and guarantees `v[0] <= 14` for every 128-bit input `y`).
                let mut acc = 0u128;
                for (d, slot) in row35_prev.iter_mut().enumerate() {
                    *slot = acc;
                    if d < ROW35_MAX_D {
                        acc = acc.checked_add(cur[WOTS_SIGMA - d]).expect("row35_prev[0..=14] fits u128");
                    }
                }
                let (_, carry_d14) = acc.overflowing_add(cur[WOTS_SIGMA - ROW35_MAX_D]);
                assert!(carry_d14, "HC16 invariant sum_{{d=0..=14}} T[35, 169 - d] >= 2^128 violated");
            }
            core::mem::swap(&mut prev, &mut cur);
        }

        // `prev` now holds row `m = 35` after final swap.
        #[cfg(test)]
        let row35_full = Box::new(<[u128; S_LEN]>::try_from(prev.as_slice()).unwrap());

        Self {
            row35_prev,
            psum_u64: psum_u64.into_boxed_slice(),
            bands_u64,
            psum_u128: psum_u128.into_boxed_slice(),
            bands_u128,
            #[cfg(test)]
            row35_full,
        }
    }
}

static HC16_TABLE: OnceLock<Hc16Table> = OnceLock::new();

#[inline]
fn hc16_table() -> &'static Hc16Table {
    HC16_TABLE.get_or_init(Hc16Table::build)
}

#[inline]
pub(crate) fn ensure_hc16_table() {
    let _ = hc16_table();
}

/// Deterministically and injectively unrank a 16-byte little-endian target `y` into the Hypercube
/// constant-sum slice `S_{36, 16, 169}` (`v_c in 0..=15`, `sum v_c == 169`, `BLINCS_SPEC.pdf` §3.2).
///
/// Uses a 2-level `4 x 4` parallel prefix-sum search (`P[m, s]`): 3 independent bucket probes
/// (`win[4], win[8], win[12]`) pick the 4-element quarter, then 3 independent probes locate the
/// smallest `j` with `P[m, j] >= P[m, s_hi_eff] - r`, selecting `d = s_rem - j` and updating
/// `r = P[m, j] - target` with only 2 load-to-use latencies and zero search branches in Phases 1–2
/// (`y` is public).
///
/// Signing releases `z_{15 - v_c}`; verification advances each chain by `v_c` steps from `15 - v_c`
/// (exact constant `169` steps per layer, `845` steps across 5 layers).
pub(crate) fn encode_wots(y: &[u8; N]) -> [u8; WOTS_LEN] {
    let table = hc16_table();
    let mut v = [0u8; WOTS_LEN];
    let mut r128 = u128::from_le_bytes(*y);

    // Phase 0: c = 0 (m = 35, fixed s_rem = 169): largest d in 0..=14 with row35_prev[d] <= r128.
    let q0 = usize::from(table.row35_prev[4] <= r128) + usize::from(table.row35_prev[8] <= r128) + usize::from(table.row35_prev[12] <= r128);
    let b0 = q0 * 4;
    let d0 = if b0 == 12 {
        12 + usize::from(table.row35_prev[13] <= r128) + usize::from(table.row35_prev[14] <= r128)
    } else {
        b0 + usize::from(table.row35_prev[b0 + 1] <= r128) + usize::from(table.row35_prev[b0 + 2] <= r128) + usize::from(table.row35_prev[b0 + 3] <= r128)
    };
    r128 -= table.row35_prev[d0];
    v[0] = u8::try_from(d0).unwrap();
    let mut s_rem = WOTS_SIGMA - d0;

    // Phase 1: c = 1..=18 (m = 34..=17) in native `u128` via 2-level 4x4 fixed-window search.
    // For m >= 17, `15 * m >= 255 > 169`, so `d_min == 0` and `s_hi_eff == s_rem` unconditionally.
    for (off, dst) in v[1..19].iter_mut().enumerate() {
        if s_rem == 0 {
            assert_eq!(r128, 0);
            return v;
        }
        let m = U128_MAX_M - off;
        let band = table.bands_u128[m - U128_MIN_M];
        let hi_idx = usize::from(band.off) + (s_rem - usize::from(band.s_lo));
        let win: &[u128; WOTS_W + 1] = table.psum_u128[hi_idx - WOTS_W..=hi_idx].try_into().unwrap();
        let target = win[WOTS_W].checked_sub(r128).expect("HC16 rank within slice bound");
        assert!(win[0] < target, "HC16 rank within slice bound");

        let q = usize::from(win[4] < target) + usize::from(win[8] < target) + usize::from(win[12] < target);
        let base = q * 4;
        let pos = base + usize::from(win[base + 1] < target) + usize::from(win[base + 2] < target) + usize::from(win[base + 3] < target);
        let j = pos + 1;
        let d = WOTS_W - j;
        r128 = win[j] - target;
        *dst = u8::try_from(d).unwrap();
        s_rem -= d;
    }
    let mut r64 = u64::try_from(r128).unwrap();

    // Phase 2: c = 19..=34 (m = 16..=1) in native `u64` via 2-level 4x4 fixed-window search.
    for (off, dst) in v[19..35].iter_mut().enumerate() {
        if s_rem == 0 {
            assert_eq!(r64, 0);
            return v;
        }
        let m = U64_MAX_M - off;
        let band = table.bands_u64[m - U64_MIN_M];
        let d_min = s_rem.saturating_sub(MAX_STEP * m);
        let hi_idx = usize::from(band.off) + (s_rem - d_min - usize::from(band.s_lo));
        let win: &[u64; WOTS_W + 1] = table.psum_u64[hi_idx - WOTS_W..=hi_idx].try_into().unwrap();
        let target = win[WOTS_W].checked_sub(r64).expect("HC16 rank within slice bound");
        assert!(win[0] < target, "HC16 rank within slice bound");

        let q = usize::from(win[4] < target) + usize::from(win[8] < target) + usize::from(win[12] < target);
        let base = q * 4;
        let pos = base + usize::from(win[base + 1] < target) + usize::from(win[base + 2] < target) + usize::from(win[base + 3] < target);
        let j = pos + 1;
        let d = d_min + (WOTS_W - j);
        r64 = win[j] - target;
        *dst = u8::try_from(d).unwrap();
        s_rem -= d;
    }

    // Final digit c = 35 (m = 0): remainder is uniquely determined.
    assert!(r64 == 0 && s_rem <= MAX_STEP);
    v[WOTS_LEN - 1] = u8::try_from(s_rem).unwrap();
    v
}

#[cfg(test)]
pub(crate) fn hc16_row35_bytes() -> Vec<u8> {
    let row = hc16_table().row35_full.as_slice();
    let mut out = Vec::with_capacity(S_LEN * N);
    for &val in row {
        out.extend_from_slice(&val.to_le_bytes());
    }
    out
}

/// Extract `k = 12` 12-bit FORS leaf indices `(x_0, ..., x_11)` in `[0, 4096)` LSB-first from
/// `X[8..26]` (`144` bits = `18` bytes; `X[0..8]` carries `J` and `X[26..32]` are unused).
#[inline]
pub(crate) fn extract_fors_indices(x: &[u8; 32]) -> [u16; FORS_K] {
    let mut out = [0u16; FORS_K];
    // Every pair of 12-bit indices occupies 3 bytes (24 bits): 12 indices = 6 pairs (18 B) starting at X[8].
    for pair in 0..(FORS_K / 2) {
        let base = 8 + pair * 3;
        let b0 = u16::from(x[base]);
        let b1 = u16::from(x[base + 1]);
        let b2 = u16::from(x[base + 2]);
        out[2 * pair] = b0 | ((b1 & 0x0F) << 8);
        out[2 * pair + 1] = (b1 >> 4) | (b2 << 4);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_band_table_and_encode_wots_match_full_dp_reference() {
        let table = hc16_table();
        let mut full = vec![vec![0u128; S_LEN]; WOTS_LEN];
        full[0][0] = 1;
        for m in 1..WOTS_LEN {
            for s in 0..S_LEN {
                let mut acc = 0u128;
                for d in 0..=MAX_STEP.min(s) {
                    acc += full[m - 1][s - d];
                }
                full[m][s] = acc;
            }
            let (s_lo, s_hi) = row_band(m);
            if m <= U64_MAX_M {
                let b = table.bands_u64[m - U64_MIN_M];
                assert_eq!(usize::from(b.s_lo), s_lo);
                assert_eq!(&table.psum_u64[usize::from(b.off) - WOTS_W..usize::from(b.off)], &[0u64; WOTS_W]);
                let mut acc = 0u128;
                for (off, &want) in full[m][s_lo..=s_hi].iter().enumerate() {
                    acc += want;
                    assert_eq!(u128::from(table.psum_u64[usize::from(b.off) + off]), acc);
                }
            } else if m <= U128_MAX_M {
                let b = table.bands_u128[m - U128_MIN_M];
                assert_eq!(usize::from(b.s_lo), s_lo);
                assert_eq!(&table.psum_u128[usize::from(b.off) - WOTS_W..usize::from(b.off)], &[0u128; WOTS_W]);
                let mut acc = 0u128;
                for (off, &want) in full[m][s_lo..=s_hi].iter().enumerate() {
                    acc += want;
                    assert_eq!(table.psum_u128[usize::from(b.off) + off], acc);
                }
            } else {
                let mut acc = 0u128;
                for d in 0..=ROW35_MAX_D {
                    assert_eq!(table.row35_prev[d], acc);
                    acc = acc.wrapping_add(full[m][WOTS_SIGMA - d]);
                }
            }
        }

        let encode_ref = |y: &[u8; N]| -> [u8; WOTS_LEN] {
            let mut out = [0u8; WOTS_LEN];
            let mut r = u128::from_le_bytes(*y);
            let mut s_rem = WOTS_SIGMA;
            for (c, dst) in out.iter_mut().enumerate().take(WOTS_LEN - 1) {
                let m = WOTS_LEN - 1 - c;
                let mut d = 0usize;
                while d <= s_rem.min(MAX_STEP) {
                    let cnt = full[m][s_rem - d];
                    if r < cnt {
                        break;
                    }
                    r -= cnt;
                    d += 1;
                }
                *dst = u8::try_from(d).unwrap();
                s_rem -= d;
            }
            assert_eq!(r, 0);
            out[WOTS_LEN - 1] = u8::try_from(s_rem).unwrap();
            out
        };

        let mut targets = vec![[0u8; N], [0xFFu8; N], [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]];
        // Boundary points right around every row35_prev threshold (`val - 1, val, val + 1`).
        for &val in &table.row35_prev[1..] {
            targets.push((val - 1).to_le_bytes());
            targets.push(val.to_le_bytes());
            if let Some(next) = val.checked_add(1) {
                targets.push(next.to_le_bytes());
            }
        }
        for k in 0u64..128 {
            let lo = k.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let hi = (k ^ 0x5555).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            let mut t = [0u8; N];
            t[..8].copy_from_slice(&lo.to_le_bytes());
            t[8..].copy_from_slice(&hi.to_le_bytes());
            targets.push(t);
        }
        for y in &targets {
            let got = encode_wots(y);
            let want = encode_ref(y);
            assert_eq!(got, want);
            assert_eq!(got.iter().map(|&d| usize::from(d)).sum::<usize>(), WOTS_SIGMA);
        }
    }

    #[test]
    fn domain_prefix12_matches_domain_header_for_all_tags() {
        use crate::params::{DomainTag, domain_header, domain_prefix12};
        for tag in [DomainTag::Node, DomainTag::WotsOtkNode, DomainTag::ChainStep, DomainTag::HCommitNode, DomainTag::ForsLeaf] {
            for (layer, aux, idx, u) in [(0u8, 0u8, 0u64, 0u32), (3, 11, 0x1234_5678_9abc_def0, 42), (0xFF, 15, u64::MAX, u32::MAX)] {
                let hdr = domain_header(tag, layer, aux, idx, u);
                let mut pfx = domain_prefix12(tag, layer, 0, idx);
                pfx[3] = aux;
                assert_eq!(&hdr[..12], &pfx[..]);
                assert_eq!(&hdr[12..16], &u.to_le_bytes());
            }
        }
    }
}
