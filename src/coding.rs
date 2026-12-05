//! Encoding and bit-extraction primitives for `BLINCS-BLAKE3-q40-160-hc16-7-7-7-7-14` (`PID = 0x59`):
//! - Deterministic Hypercube constant-sum Winternitz unranking (`HC16`: `w = 16, len = 44, Sigma = 219`,
//!   `BLINCS144_SPEC.pdf` (`PID = 0x59`) §3.2) using a compact reachable-band 3-tier `U160` / `u128` / `u64`
//!   DP table initialized once on the heap (`~102 KiB`, zero binary ROM bloat, `< 8 KiB` one-time build stack,
//!   `< 1 KiB` query stack, zero `u128` division).
//! - LSB-first 12-bit FORS index extraction (`k = 17, a = 12`, `BLINCS144_SPEC.pdf` §3.1).

use std::sync::OnceLock;

use crate::params::{FORS_A, FORS_K, N, WOTS_LEN, WOTS_SIGMA, WOTS_STEPS, WOTS_W};

const S_LEN: usize = WOTS_SIGMA + 1;
const MAX_STEP: usize = WOTS_STEPS as usize;
// Exact precision tiers verified from reachable-band prefix sums `P[m, s] = sum_{j=s_lo..=s} T[m, j]`:
// - m in 1..=16:  max P[16, s] < 2^64   -> native `u64` (T[17, s] < 2^64 narrows r128 -> r64)
// - m in 17..=32: max P[32, s] < 2^128  -> native `u128` (T[33, s] < 2^128 narrows r160 -> r128)
// - m in 33..=42: max P[42, s] < 2^158  -> `U160`
// - m == 43 (c = 0, fixed s_rem = 219): `row43_prev[d] = sum_{k=0..d} T[43, 219 - k]` fits `U160`
//   for all `d in 0..=14`, while `sum_{k=0..=14} T[43, 219 - k] >= 2^160` guarantees `v[0] <= 14`.
const U64_MIN_M: usize = 1;
const U64_MAX_M: usize = 16;
const U128_MIN_M: usize = 17;
const U128_MAX_M: usize = 32;
const U160_MIN_M: usize = 33;
const U160_MAX_M: usize = WOTS_LEN - 2;
const ROW43_MAX_D: usize = 14;

const _: () = {
    assert!(N == 20 && WOTS_W == 16 && MAX_STEP == 15 && WOTS_LEN == 44 && WOTS_SIGMA == 219);
    assert!(U160_MAX_M == 42 && ROW43_MAX_D == 14 && S_LEN == 220);
    assert!(FORS_K == 17 && FORS_A == 12 && FORS_K * FORS_A == 204);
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

/// Exact unsigned 160-bit integer (`lo + hi * 2^128`) for `HC16` table rows `m = 33..=43`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct U160 {
    lo: u128,
    hi: u32,
}

impl U160 {
    const ZERO: Self = Self { lo: 0, hi: 0 };
    const ONE: Self = Self { lo: 1, hi: 0 };

    #[inline]
    fn from_le_bytes(b: &[u8; N]) -> Self {
        let lo = u128::from_le_bytes(b[..16].try_into().unwrap());
        let hi = u32::from_le_bytes(b[16..20].try_into().unwrap());
        Self { lo, hi }
    }

    #[cfg(test)]
    #[inline]
    fn to_le_bytes(self) -> [u8; N] {
        let mut out = [0u8; N];
        out[..16].copy_from_slice(&self.lo.to_le_bytes());
        out[16..20].copy_from_slice(&self.hi.to_le_bytes());
        out
    }

    #[inline]
    fn lt(self, rhs: Self) -> bool {
        self.hi < rhs.hi || (self.hi == rhs.hi && self.lo < rhs.lo)
    }

    #[inline]
    fn le(self, rhs: Self) -> bool {
        self.hi < rhs.hi || (self.hi == rhs.hi && self.lo <= rhs.lo)
    }

    #[inline]
    fn add_exact(self, rhs: Self) -> Self {
        let (lo, carry) = self.lo.overflowing_add(rhs.lo);
        let (hi1, c1) = self.hi.overflowing_add(rhs.hi);
        let (hi, c2) = hi1.overflowing_add(u32::from(carry));
        assert!(!c1 && !c2, "U160 addition overflow");
        Self { lo, hi }
    }

    #[inline]
    fn overflowing_add(self, rhs: Self) -> (Self, bool) {
        let (lo, carry) = self.lo.overflowing_add(rhs.lo);
        let (hi1, c1) = self.hi.overflowing_add(rhs.hi);
        let (hi, c2) = hi1.overflowing_add(u32::from(carry));
        (Self { lo, hi }, c1 || c2)
    }

    #[inline]
    fn sub_exact(self, rhs: Self) -> Self {
        let (lo, borrow) = self.lo.overflowing_sub(rhs.lo);
        let (hi1, b1) = self.hi.overflowing_sub(rhs.hi);
        let (hi, b2) = hi1.overflowing_sub(u32::from(borrow));
        assert!(!b1 && !b2, "U160 subtraction underflow");
        Self { lo, hi }
    }
}

struct Hc16Table {
    /// Cumulative prior counts at `c = 0` (`m = 43, s_rem = 219`):
    /// `row43_prev[d] = sum_{k=0..d} T[43, 219 - k]` for `d in 0..=14` (`row43_prev[0] = 0`).
    row43_prev: [U160; ROW43_MAX_D + 1],
    /// Reachable-band inclusive prefix sums for rows `m = 1..=16`, each preceded by 16 zero sentinels.
    psum_u64: Box<[u64]>,
    bands_u64: [Band; U64_MAX_M - U64_MIN_M + 1],
    /// Reachable-band inclusive prefix sums for rows `m = 17..=32`, each preceded by 16 zero sentinels.
    psum_u128: Box<[u128]>,
    bands_u128: [Band; U128_MAX_M - U128_MIN_M + 1],
    /// Reachable-band inclusive prefix sums for rows `m = 33..=42`, each preceded by 16 zero sentinels.
    psum_u160: Box<[U160]>,
    bands_u160: [Band; U160_MAX_M - U160_MIN_M + 1],
    #[cfg(test)]
    row43_full: Box<[U160; S_LEN]>,
}

impl Hc16Table {
    fn build() -> Self {
        let mut psum_u64 = Vec::with_capacity(2_285);
        let mut bands_u64 = [Band { off: 0, s_lo: 0 }; U64_MAX_M - U64_MIN_M + 1];
        let mut psum_u128 = Vec::with_capacity(3_704);
        let mut bands_u128 = [Band { off: 0, s_lo: 0 }; U128_MAX_M - U128_MIN_M + 1];
        let mut psum_u160 = Vec::with_capacity(1_145);
        let mut bands_u160 = [Band { off: 0, s_lo: 0 }; U160_MAX_M - U160_MIN_M + 1];
        let mut row43_prev = [U160::ZERO; ROW43_MAX_D + 1];

        // Heap-allocated 2-row scratch (`~7 KiB` each) keeps runtime query stack `< 1 KiB`.
        let mut prev = vec![U160::ZERO; S_LEN];
        let mut cur = vec![U160::ZERO; S_LEN];
        prev[0] = U160::ONE;

        for m in 1..WOTS_LEN {
            let mut running = U160::ZERO;
            for s in 0..S_LEN {
                running = running.add_exact(prev[s]);
                if s >= WOTS_W {
                    running = running.sub_exact(prev[s - WOTS_W]);
                }
                cur[s] = running;
            }
            if m <= U64_MAX_M {
                let (s_lo, s_hi) = row_band(m);
                psum_u64.extend_from_slice(&[0u64; WOTS_W]);
                bands_u64[m - U64_MIN_M] = Band { off: u16::try_from(psum_u64.len()).unwrap(), s_lo: u16::try_from(s_lo).unwrap() };
                let mut acc = 0u64;
                for &val in &cur[s_lo..=s_hi] {
                    assert!(val.hi == 0 && val.lo <= u128::from(u64::MAX));
                    acc = acc.checked_add(u64::try_from(val.lo).unwrap()).expect("P[m<=16, s] fits u64");
                    psum_u64.push(acc);
                }
            } else if m <= U128_MAX_M {
                let (s_lo, s_hi) = row_band(m);
                psum_u128.extend_from_slice(&[0u128; WOTS_W]);
                bands_u128[m - U128_MIN_M] = Band { off: u16::try_from(psum_u128.len()).unwrap(), s_lo: u16::try_from(s_lo).unwrap() };
                let mut acc = 0u128;
                for &val in &cur[s_lo..=s_hi] {
                    assert_eq!(val.hi, 0);
                    if m == U128_MIN_M {
                        assert!(val.lo <= u128::from(u64::MAX), "T[17, s] fits u64");
                    }
                    acc = acc.checked_add(val.lo).expect("P[m<=32, s] fits u128");
                    psum_u128.push(acc);
                }
            } else if m <= U160_MAX_M {
                let (s_lo, s_hi) = row_band(m);
                psum_u160.extend_from_slice(&[U160::ZERO; WOTS_W]);
                bands_u160[m - U160_MIN_M] = Band { off: u16::try_from(psum_u160.len()).unwrap(), s_lo: u16::try_from(s_lo).unwrap() };
                let mut acc = U160::ZERO;
                for &val in &cur[s_lo..=s_hi] {
                    if m == U160_MIN_M {
                        assert_eq!(val.hi, 0, "T[33, s] fits u128");
                    }
                    acc = acc.add_exact(val);
                    psum_u160.push(acc);
                }
            } else {
                // Row m = 43 (c = 0, fixed s_rem = 219): store cumulative prior counts for d = 0..=14
                // and verify `sum_{d=0..=14} T[43, 219 - d] >= 2^160` (so `v[0] <= 14`).
                let mut acc = U160::ZERO;
                for (d, slot) in row43_prev.iter_mut().enumerate() {
                    *slot = acc;
                    if d < ROW43_MAX_D {
                        acc = acc.add_exact(cur[WOTS_SIGMA - d]);
                    }
                }
                let (_, carry_d14) = acc.overflowing_add(cur[WOTS_SIGMA - ROW43_MAX_D]);
                assert!(carry_d14, "HC16 invariant sum_{{d=0..=14}} T[43, 219 - d] >= 2^160 violated");
            }
            core::mem::swap(&mut prev, &mut cur);
        }

        // `prev` now holds row `m = 43` after final swap.
        #[cfg(test)]
        let row43_full = Box::new(<[U160; S_LEN]>::try_from(prev.as_slice()).unwrap());

        Self {
            row43_prev,
            psum_u64: psum_u64.into_boxed_slice(),
            bands_u64,
            psum_u128: psum_u128.into_boxed_slice(),
            bands_u128,
            psum_u160: psum_u160.into_boxed_slice(),
            bands_u160,
            #[cfg(test)]
            row43_full,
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

/// Deterministically and injectively unrank a 20-byte little-endian target `y` into the Hypercube
/// constant-sum slice `S_{44, 16, 219}` (`v_c in 0..=15`, `sum v_c == 219`, `BLINCS144_SPEC.pdf` §3.2)
/// via a 2-level `4 x 4` parallel prefix-sum search (`P[m, s]`, zero search branches in Phases 1–3).
///
/// Signing releases `z_{15 - v_c}`; verification advances each chain by `v_c` steps from `15 - v_c`
/// (exact constant `219` steps per layer, `1,095` steps across 5 layers).
pub(crate) fn encode_wots(y: &[u8; N]) -> [u8; WOTS_LEN] {
    let table = hc16_table();
    let mut v = [0u8; WOTS_LEN];
    let mut r160 = U160::from_le_bytes(y);

    // Phase 0: c = 0 (m = 43, fixed s_rem = 219): largest d in 0..=14 with row43_prev[d] <= r160.
    let q0 = usize::from(table.row43_prev[4].le(r160)) + usize::from(table.row43_prev[8].le(r160)) + usize::from(table.row43_prev[12].le(r160));
    let b0 = q0 * 4;
    let d0 = if b0 == 12 {
        12 + usize::from(table.row43_prev[13].le(r160)) + usize::from(table.row43_prev[14].le(r160))
    } else {
        b0 + usize::from(table.row43_prev[b0 + 1].le(r160)) + usize::from(table.row43_prev[b0 + 2].le(r160)) + usize::from(table.row43_prev[b0 + 3].le(r160))
    };
    r160 = r160.sub_exact(table.row43_prev[d0]);
    v[0] = u8::try_from(d0).unwrap();
    let mut s_rem = WOTS_SIGMA - d0;

    // Phase 1: c = 1..=10 (m = 42..=33) in exact 160-bit arithmetic (`d_min == 0` since `15 * m >= 495 > 219`).
    for (off, dst) in v[1..11].iter_mut().enumerate() {
        let m = U160_MAX_M - off;
        let band = table.bands_u160[m - U160_MIN_M];
        let hi_idx = usize::from(band.off) + (s_rem - usize::from(band.s_lo));
        let win: &[U160; WOTS_W + 1] = table.psum_u160[hi_idx - WOTS_W..=hi_idx].try_into().unwrap();
        let target = win[WOTS_W].sub_exact(r160);
        assert!(win[0].lt(target), "HC16 rank within slice bound");

        let q = usize::from(win[4].lt(target)) + usize::from(win[8].lt(target)) + usize::from(win[12].lt(target));
        let base = q * 4;
        let pos = base + usize::from(win[base + 1].lt(target)) + usize::from(win[base + 2].lt(target)) + usize::from(win[base + 3].lt(target));
        let j = pos + 1;
        let d = WOTS_W - j;
        r160 = win[j].sub_exact(target);
        *dst = u8::try_from(d).unwrap();
        s_rem -= d;
    }
    assert_eq!(r160.hi, 0);

    // Phase 2: c = 11..=26 (m = 32..=17) in native `u128` (`d_min == 0` since `15 * m >= 255 > 219`).
    let mut r128 = r160.lo;
    for (off, dst) in v[11..27].iter_mut().enumerate() {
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

    // Phase 3: c = 27..=42 (m = 16..=1) in native `u64`.
    for (off, dst) in v[27..43].iter_mut().enumerate() {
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

    // Final digit c = 43 (m = 0): remainder is uniquely determined.
    assert!(r64 == 0 && s_rem <= MAX_STEP);
    v[WOTS_LEN - 1] = u8::try_from(s_rem).unwrap();
    v
}

#[cfg(test)]
pub(crate) fn hc16_row43_bytes() -> Vec<u8> {
    let row = hc16_table().row43_full.as_slice();
    let mut out = Vec::with_capacity(S_LEN * N);
    for &val in row {
        out.extend_from_slice(&val.to_le_bytes());
    }
    out
}

/// Extract `k = 17` 12-bit FORS leaf indices `(x_0, ..., x_16)` in `[0, 4096)` from the first
/// `204` LSB-first bits (`25.5` bytes; top 52 bits unused) of `x = H_SUBSET(...)`.
#[inline]
pub(crate) fn extract_fors_indices(x: &[u8; 32]) -> [u16; FORS_K] {
    let mut out = [0u16; FORS_K];
    // Every pair of 12-bit indices occupies 3 bytes (24 bits): 17 indices = 8 pairs (24 B) + 1 odd (1.5 B).
    for pair in 0..8usize {
        let base = pair * 3;
        let b0 = u16::from(x[base]);
        let b1 = u16::from(x[base + 1]);
        let b2 = u16::from(x[base + 2]);
        out[2 * pair] = b0 | ((b1 & 0x0F) << 8);
        out[2 * pair + 1] = (b1 >> 4) | (b2 << 4);
    }
    out[16] = u16::from(x[24]) | ((u16::from(x[25]) & 0x0F) << 8);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_band_table_and_encode_wots_match_full_dp_reference() {
        let table = hc16_table();
        let mut full = vec![vec![U160::ZERO; S_LEN]; WOTS_LEN];
        full[0][0] = U160::ONE;
        for m in 1..WOTS_LEN {
            for s in 0..S_LEN {
                let mut acc = U160::ZERO;
                for d in 0..=MAX_STEP.min(s) {
                    acc = acc.add_exact(full[m - 1][s - d]);
                }
                full[m][s] = acc;
            }
            let (s_lo, s_hi) = row_band(m);
            if m <= U64_MAX_M {
                let b = table.bands_u64[m - U64_MIN_M];
                assert_eq!(usize::from(b.s_lo), s_lo);
                assert_eq!(&table.psum_u64[usize::from(b.off) - WOTS_W..usize::from(b.off)], &[0u64; WOTS_W]);
                let mut acc = U160::ZERO;
                for (off, &want) in full[m][s_lo..=s_hi].iter().enumerate() {
                    acc = acc.add_exact(want);
                    assert_eq!(U160 { lo: u128::from(table.psum_u64[usize::from(b.off) + off]), hi: 0 }, acc);
                }
            } else if m <= U128_MAX_M {
                let b = table.bands_u128[m - U128_MIN_M];
                assert_eq!(usize::from(b.s_lo), s_lo);
                assert_eq!(&table.psum_u128[usize::from(b.off) - WOTS_W..usize::from(b.off)], &[0u128; WOTS_W]);
                let mut acc = U160::ZERO;
                for (off, &want) in full[m][s_lo..=s_hi].iter().enumerate() {
                    acc = acc.add_exact(want);
                    assert_eq!(U160 { lo: table.psum_u128[usize::from(b.off) + off], hi: 0 }, acc);
                }
            } else if m <= U160_MAX_M {
                let b = table.bands_u160[m - U160_MIN_M];
                assert_eq!(usize::from(b.s_lo), s_lo);
                assert_eq!(&table.psum_u160[usize::from(b.off) - WOTS_W..usize::from(b.off)], &[U160::ZERO; WOTS_W]);
                let mut acc = U160::ZERO;
                for (off, &want) in full[m][s_lo..=s_hi].iter().enumerate() {
                    acc = acc.add_exact(want);
                    assert_eq!(table.psum_u160[usize::from(b.off) + off], acc);
                }
            } else {
                let mut acc = U160::ZERO;
                for d in 0..=ROW43_MAX_D {
                    assert_eq!(table.row43_prev[d], acc);
                    let (next, _) = acc.overflowing_add(full[m][WOTS_SIGMA - d]);
                    acc = next;
                }
            }
        }

        let encode_ref = |y: &[u8; N]| -> [u8; WOTS_LEN] {
            let mut out = [0u8; WOTS_LEN];
            let mut r = U160::from_le_bytes(y);
            let mut s_rem = WOTS_SIGMA;
            for (c, dst) in out.iter_mut().enumerate().take(WOTS_LEN - 1) {
                let m = WOTS_LEN - 1 - c;
                let mut d = 0usize;
                while d <= s_rem.min(MAX_STEP) {
                    let cnt = full[m][s_rem - d];
                    if r.lt(cnt) {
                        break;
                    }
                    r = r.sub_exact(cnt);
                    d += 1;
                }
                *dst = u8::try_from(d).unwrap();
                s_rem -= d;
            }
            assert_eq!(r, U160::ZERO);
            out[WOTS_LEN - 1] = u8::try_from(s_rem).unwrap();
            out
        };

        let mut targets = vec![[0u8; N], [0xFFu8; N], [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]];
        for &val in &table.row43_prev[1..] {
            targets.push(val.sub_exact(U160::ONE).to_le_bytes());
            targets.push(val.to_le_bytes());
            let (next, c) = val.overflowing_add(U160::ONE);
            if !c {
                targets.push(next.to_le_bytes());
            }
        }
        for k in 0u64..128 {
            let lo = k.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let hi = (k ^ 0x5555).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            let top = u32::try_from(k).unwrap().wrapping_mul(0x94d0_49bb);
            let mut t = [0u8; N];
            t[..8].copy_from_slice(&lo.to_le_bytes());
            t[8..16].copy_from_slice(&hi.to_le_bytes());
            t[16..20].copy_from_slice(&top.to_le_bytes());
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
