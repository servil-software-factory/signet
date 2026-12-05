//! Standalone `#![no_std]`, zero-allocation, zero-ROM-table verifier for
//! **`BLINCS-BLAKE3-q40-160-hc16-7-7-7-7-14`** (`BLINCS-144`, `PID = 0x59`) signatures (`9,712` bytes).
//!
//! **Pre-1.0 experimental software (unsupported):** wire formats, context strings, and APIs may
//! change before 1.0, and no independent human cryptographic audit has been performed.
//!
//! This crate verifies [`ImprintRef`] signatures against an expected [`SignetId`] and application
//! [`Context`] (either a variable-length `0..=255` B label mapped via
//! `BLAKE3_derive_key("BLINCS-ctx32-v1", ctx)`, with [`Context::EMPTY`] mapping to `0^32`, or a
//! raw 32-byte normative `ctx32` via [`Context::from_ctx32`]) using strictly single-threaded
//! `#![no_std]` [`blake3_servil_core`] (`=0.15.0`, `default-features = false`) on 64-bit
//! little-endian `x86_64`, `aarch64`, and `riscv64` targets (Linux GNU/musl, macOS `aarch64`, and
//! bare-metal `none`) — and pure-Rust `blake3` (`=1.8.7`, `default-features = false`,
//! `features = ["pure"]`) on all other targets including freestanding `wasm32-unknown-unknown` and
//! `thumbv7em-none-eabihf` — with zero static ROM tables (deriving the 4,400-byte
//! `T[43, 0..=219]` Hypercube row in-place on the stack and peeling rows per `BLINCS144_SPEC.pdf`
//! (`PID = 0x59`) §3.2), zero `std`, zero `alloc`, and zero `unsafe` in this crate
//! (`#![forbid(unsafe_code)]`).
//!
//! Both one-shot slice verification ([`SignetId::verify`]) and single-pass incremental streaming
//! verification ([`SignetId::verifier`] -> [`Verifier::update`] -> [`Verifier::finalize`]) are
//! provided.

#![no_std]
#![forbid(unsafe_code)]

use core::array::TryFromSliceError;
use core::error::Error;
use core::fmt;

/// Permanent suite identifier (`BLINCS144_SPEC.pdf` (`PID = 0x59`), `PID = 0x59`, `2^40` budget).
pub const SUITE_NAME: &str = "BLINCS-BLAKE3-q40-160-hc16-7-7-7-7-14";
/// Single-byte protocol identifier (`PID = 0x59`).
pub const PID: u8 = 0x59;
/// Byte length of a [`SignetId`] wire encoding (`40` bytes: `pk_seed || root`).
pub const SIGNET_ID_LEN: usize = 40;
/// Byte length of the normative fixed-width application context (`ctx32`: `32` bytes).
pub const CTX32_LEN: usize = 32;
/// Byte length of a `BLINCS-BLAKE3-q40-160-hc16-7-7-7-7-14` signature (`9,712` bytes).
pub const IMPRINT_LEN: usize = 9_712;
/// Maximum byte length of a variable-length [`Context`] label (`255` bytes).
pub const MAX_CONTEXT_LEN: usize = 255;

const N: usize = 20;
const SALT_LEN: usize = 32;
const HT_LAYERS: usize = 5;
const HT_LOW_LAYERS: usize = 4;
const HT_LOW_HEIGHT: usize = 7;
const HT_TOP_HEIGHT: usize = 14;
const HYPER_BITS: usize = HT_LOW_LAYERS * HT_LOW_HEIGHT + HT_TOP_HEIGHT;
const HYPER_MASK: u64 = (1u64 << HYPER_BITS) - 1;

const WOTS_W: usize = 16;
const WOTS_STEPS: u8 = 15;
const WOTS_LEN: usize = 44;
const WOTS_SIGMA: usize = 219;
const HC16_S_LEN: usize = WOTS_SIGMA + 1;

const FORS_K: usize = 17;
const FORS_A: usize = 12;
const FORS_T: usize = 1 << FORS_A;
const FORS_LAYER_BYTE: u8 = 0xFF;

const FORS_RECORD_LEN: usize = N + FORS_A * N;
const FORS_SECTION_LEN: usize = FORS_K * FORS_RECORD_LEN;
const HT_LOW_LAYER_LEN: usize = (WOTS_LEN + HT_LOW_HEIGHT) * N;
const HT_TOP_LAYER_LEN: usize = (WOTS_LEN + HT_TOP_HEIGHT) * N;
const WIRE_KJ_OFF: usize = SALT_LEN;
const WIRE_FORS_OFF: usize = WIRE_KJ_OFF + N;
const WIRE_HT_OFF: usize = WIRE_FORS_OFF + FORS_SECTION_LEN;
const WIRE_HT_TOP_OFF: usize = WIRE_HT_OFF + HT_LOW_LAYERS * HT_LOW_LAYER_LEN;

const _: () = {
    assert!(N == 20 && SIGNET_ID_LEN == 40 && WOTS_W == 16 && WOTS_LEN == 44 && WOTS_STEPS == 15 && WOTS_SIGMA == 219);
    assert!(HYPER_BITS == 42 && FORS_K == 17 && FORS_T == 4_096 && FORS_RECORD_LEN == 260 && FORS_SECTION_LEN == 4_420);
    assert!(HT_LOW_LAYER_LEN == 1_020 && HT_TOP_LAYER_LEN == 1_160);
    assert!(WIRE_KJ_OFF == 32 && WIRE_FORS_OFF == 52 && WIRE_HT_OFF == 4_472 && WIRE_HT_TOP_OFF == 8_552);
    assert!(WIRE_HT_TOP_OFF + HT_TOP_LAYER_LEN == IMPRINT_LEN);
};

// Public verifier variable-length context KDF (`BLINCS144_SPEC.pdf` §1).
const CTX_CTX32: &str = "BLINCS-ctx32-v1";

#[derive(Clone, Copy)]
#[repr(u8)]
enum DomainTag {
    KdfMsg = 0x04,
    HSubset = 0x05,
    ForsLeaf = 0x06,
    ChainStep = 0x07,
    WotsOtkNode = 0x08,
    Node = 0x09,
    HCommitNode = 0x0A,
    KdfVk = 0x0B,
}

#[cfg(all(
    target_endian = "little",
    target_pointer_width = "64",
    any(
        all(target_arch = "x86_64", any(all(target_os = "linux", any(target_env = "gnu", target_env = "musl")), target_os = "none")),
        all(target_arch = "aarch64", any(all(target_os = "linux", any(target_env = "gnu", target_env = "musl")), target_os = "macos", target_os = "none")),
        all(target_arch = "riscv64", any(all(target_os = "linux", any(target_env = "gnu", target_env = "musl")), target_os = "none")),
    )
))]
mod backend {
    use super::{DomainTag, N, WOTS_LEN, WOTS_STEPS, domain_prefix12, first_n};
    use blake3_servil_core::{Mode, convenience, throughput::TreeHasher};

    pub(super) type StreamHasher = convenience::Hasher;

    #[inline]
    pub(super) fn ensure_init() {
        blake3_servil_core::initialize();
    }

    #[inline]
    pub(super) fn derive_key(ctx: &str, data: &[u8]) -> [u8; 32] {
        *convenience::hash_with(Mode::DeriveKey(ctx), data).as_bytes()
    }

    #[inline]
    pub(super) fn keyed(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
        *convenience::hash_with(Mode::Keyed(key), data).as_bytes()
    }

    #[inline]
    pub(super) fn new_keyed_stream(key: &[u8; 32]) -> StreamHasher {
        // `None`: strictly single-threaded, no worker pool.
        convenience::Hasher::new(Mode::Keyed(key), None)
    }

    /// Prepared single-threaded keyed hashing engine (`on_this_core`) reused across all
    /// public tree, FORS, and Winternitz chain calls in one verification.
    pub(super) struct KeyedEngine(TreeHasher);

    impl KeyedEngine {
        #[inline]
        pub(super) fn new(p: &[u8; 32]) -> Self {
            Self(TreeHasher::new(Mode::Keyed(p)).on_this_core())
        }

        #[inline]
        pub(super) fn hash_short_n(&self, data: &[u8]) -> [u8; N] {
            first_n(self.0.hash(data).as_bytes())
        }

        #[inline(never)]
        pub(super) fn hash_fors_leaves(&self, inits: &[[u8; 36]], out: &mut [[u8; N]]) {
            assert_eq!(inits.len(), out.len());
            self.0.hash_chains_36_trunc20(inits, 1, out);
        }

        #[inline(never)]
        pub(super) fn hash_many_56(&self, msgs: &[[u8; 56]], out: &mut [[u8; N]]) {
            assert_eq!(msgs.len(), out.len());
            self.0.hash_many_trunc20(msgs, out);
        }

        // Contract (`blake3-servil-core`): `hash_pairs_20_trunc20(&pfx12, 0, children, parents)`
        // hashes `pfx12 || LE32(u) || children[2u] || children[2u + 1]` (56 B) -> first 20 B.
        #[inline(never)]
        pub(super) fn hash_pairs_20(&self, tag: DomainTag, layer: u8, h: u8, index: u64, children: &[[u8; N]], parents: &mut [[u8; N]]) {
            let pfx = domain_prefix12(tag, layer, h, index);
            self.0.hash_pairs_20_trunc20(&pfx, 0, children, parents);
        }

        // Contract (`blake3-servil-core`): `hash_chains_varlen_36_trunc20(&init, &steps, out)`
        // iterates `init[c][12..16]` as LE32 counter + feeds truncated 20 B digest back into
        // `init[c][16..36]` for `steps[c]` rounds, returning `init[c][16..36]` unchanged if `steps[c] == 0`.
        #[inline(never)]
        pub(super) fn verify_wots_chains(&self, layer: u8, global_idx: u64, digits: &[u8; WOTS_LEN], layer_sig: &[u8], out: &mut [[u8; N]; WOTS_LEN]) {
            let pfx = domain_prefix12(DomainTag::ChainStep, layer, 0, global_idx);
            let mut init = [[0u8; 36]; WOTS_LEN];
            let mut steps = [0u32; WOTS_LEN];
            for (c, &v_c) in digits.iter().enumerate() {
                let start = u32::from(WOTS_STEPS - v_c);
                let dst = &mut init[c];
                dst[..12].copy_from_slice(&pfx);
                dst[3] = u8::try_from(c).unwrap();
                dst[12..16].copy_from_slice(&start.to_le_bytes());
                dst[16..36].copy_from_slice(&layer_sig[c * N..(c + 1) * N]);
                steps[c] = u32::from(v_c);
            }
            self.0.hash_chains_varlen_36_trunc20(&init, &steps, out);
        }
    }

    #[cfg(test)]
    pub(super) fn hash_plain(data: &[u8]) -> [u8; 32] {
        *convenience::hash(data).as_bytes()
    }
}

#[cfg(not(all(
    target_endian = "little",
    target_pointer_width = "64",
    any(
        all(target_arch = "x86_64", any(all(target_os = "linux", any(target_env = "gnu", target_env = "musl")), target_os = "none")),
        all(target_arch = "aarch64", any(all(target_os = "linux", any(target_env = "gnu", target_env = "musl")), target_os = "macos", target_os = "none")),
        all(target_arch = "riscv64", any(all(target_os = "linux", any(target_env = "gnu", target_env = "musl")), target_os = "none")),
    )
)))]
mod backend {
    use super::{DomainTag, N, WOTS_LEN, WOTS_STEPS, domain_prefix12, first_n};

    pub(super) type StreamHasher = blake3::Hasher;

    #[inline]
    pub(super) fn ensure_init() {}

    #[inline]
    pub(super) fn derive_key(ctx: &str, data: &[u8]) -> [u8; 32] {
        blake3::derive_key(ctx, data)
    }

    #[inline]
    pub(super) fn keyed(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
        *blake3::keyed_hash(key, data).as_bytes()
    }

    #[inline]
    pub(super) fn new_keyed_stream(key: &[u8; 32]) -> StreamHasher {
        blake3::Hasher::new_keyed(key)
    }

    pub(super) struct KeyedEngine([u8; 32]);

    impl KeyedEngine {
        #[inline]
        pub(super) fn new(p: &[u8; 32]) -> Self {
            Self(*p)
        }

        #[inline]
        pub(super) fn hash_short_n(&self, data: &[u8]) -> [u8; N] {
            first_n(&keyed(&self.0, data))
        }

        #[inline(never)]
        pub(super) fn hash_fors_leaves(&self, inits: &[[u8; 36]], out: &mut [[u8; N]]) {
            assert_eq!(inits.len(), out.len());
            for (msg, dst) in inits.iter().zip(out.iter_mut()) {
                *dst = self.hash_short_n(msg);
            }
        }

        #[inline(never)]
        pub(super) fn hash_many_56(&self, msgs: &[[u8; 56]], out: &mut [[u8; N]]) {
            assert_eq!(msgs.len(), out.len());
            for (msg, dst) in msgs.iter().zip(out.iter_mut()) {
                *dst = self.hash_short_n(msg);
            }
        }

        #[inline(never)]
        pub(super) fn hash_pairs_20(&self, tag: DomainTag, layer: u8, h: u8, index: u64, children: &[[u8; N]], parents: &mut [[u8; N]]) {
            let pfx = domain_prefix12(tag, layer, h, index);
            let mut b56 = [0u8; 56];
            b56[..12].copy_from_slice(&pfx);
            for (u, dst) in parents.iter_mut().enumerate() {
                b56[12..16].copy_from_slice(&u32::try_from(u).unwrap().to_le_bytes());
                b56[16..36].copy_from_slice(&children[2 * u]);
                b56[36..56].copy_from_slice(&children[2 * u + 1]);
                *dst = self.hash_short_n(&b56);
            }
        }

        #[inline(never)]
        pub(super) fn verify_wots_chains(&self, layer: u8, global_idx: u64, digits: &[u8; WOTS_LEN], layer_sig: &[u8], out: &mut [[u8; N]; WOTS_LEN]) {
            let pfx = domain_prefix12(DomainTag::ChainStep, layer, 0, global_idx);
            let mut b36 = [0u8; 36];
            b36[..12].copy_from_slice(&pfx);
            for (c, &v_c) in digits.iter().enumerate() {
                let mut cur = [0u8; N];
                cur.copy_from_slice(&layer_sig[c * N..(c + 1) * N]);
                b36[3] = u8::try_from(c).unwrap();
                let start = WOTS_STEPS - v_c;
                for pos in start..WOTS_STEPS {
                    b36[12..16].copy_from_slice(&u32::from(pos).to_le_bytes());
                    b36[16..36].copy_from_slice(&cur);
                    cur = self.hash_short_n(&b36);
                }
                out[c] = cur;
            }
        }
    }

    #[cfg(test)]
    pub(super) fn hash_plain(data: &[u8]) -> [u8; 32] {
        *blake3::hash(data).as_bytes()
    }
}

#[inline]
fn first_n(full: &[u8; 32]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&full[..N]);
    out
}

#[inline]
fn keyed(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    backend::keyed(key, data)
}

#[inline]
fn domain_prefix12(tag: DomainTag, a: u8, b: u8, index: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0] = PID;
    out[1] = tag as u8;
    out[2] = a;
    out[3] = b;
    out[4..12].copy_from_slice(&index.to_le_bytes());
    out
}

/// Exact 160-bit unsigned integer (`lo: u128, hi: u32`, add/sub/cmp only -> zero mul/div
/// intrinsics for freestanding WASM).
#[derive(Clone, Copy, PartialEq, Eq)]
struct U160 {
    lo: u128,
    hi: u32,
}

impl U160 {
    const ZERO: Self = Self { lo: 0, hi: 0 };
    const ONE: Self = Self { lo: 1, hi: 0 };

    #[inline]
    fn from_le_bytes(y: &[u8; N]) -> Self {
        let lo = u128::from_le_bytes(y[..16].try_into().unwrap());
        let hi = u32::from_le_bytes(y[16..20].try_into().unwrap());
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
    fn overflowing_add(self, rhs: Self) -> (Self, bool) {
        let (lo, c0) = self.lo.overflowing_add(rhs.lo);
        let (hi1, c1) = self.hi.overflowing_add(rhs.hi);
        let (hi, c2) = hi1.overflowing_add(u32::from(c0));
        (Self { lo, hi }, c1 || c2)
    }

    #[inline]
    fn wrapping_add(self, rhs: Self) -> Self {
        let (lo, c0) = self.lo.overflowing_add(rhs.lo);
        let hi = self.hi.wrapping_add(rhs.hi).wrapping_add(u32::from(c0));
        Self { lo, hi }
    }

    #[inline]
    fn wrapping_sub(self, rhs: Self) -> Self {
        let (lo, b0) = self.lo.overflowing_sub(rhs.lo);
        let hi = self.hi.wrapping_sub(rhs.hi).wrapping_sub(u32::from(b0));
        Self { lo, hi }
    }

    #[inline]
    fn sub_exact(self, rhs: Self) -> Self {
        let (lo, b0) = self.lo.overflowing_sub(rhs.lo);
        let (hi1, b1) = self.hi.overflowing_sub(rhs.hi);
        let (hi, b2) = hi1.overflowing_sub(u32::from(b0));
        assert!(!b1 && !b2, "U160 subtraction underflow");
        Self { lo, hi }
    }
}

/// Compute `T[43, 0..=219]` in-place inside a caller-provided stack array (0 B ROM table) and verify
/// the normative bijection invariant `T[44, 219] = sum_{d=0..15} T[43, 219 - d] >= 2^160`.
///
/// For `m <= 43` and `s <= 219`, every entry satisfies `0 <= T[m, s] < 2^158` (intermediates
/// `< 2^159 < 2^160`, pinned by unit tests against full checked DP), so wrapping add/sub is exact.
#[inline(never)]
fn fill_hc16_row43(row: &mut [U160; HC16_S_LEN]) {
    row.fill(U160::ZERO);
    row[0] = U160::ONE;
    for m in 1..WOTS_LEN {
        let s_hi = (m * usize::from(WOTS_STEPS)).min(WOTS_SIGMA);
        let win_lo = (s_hi + 1).saturating_sub(WOTS_W);
        let mut running = U160::ZERO;
        for &val in &row[win_lo..=s_hi] {
            running = running.wrapping_add(val);
        }
        let mut s = s_hi + 1;
        while s > WOTS_W {
            s -= 1;
            let old_s = row[s];
            row[s] = running;
            running = running.wrapping_sub(old_s).wrapping_add(row[s - WOTS_W]);
        }
        while s > 0 {
            s -= 1;
            let old_s = row[s];
            row[s] = running;
            running = running.wrapping_sub(old_s);
        }
    }
    assert!(row[0] == U160::ONE, "HC16 row[0] invariant violated");
    let mut acc = U160::ZERO;
    let mut overflow_hi = 0u32;
    for &cnt in &row[WOTS_SIGMA - usize::from(WOTS_STEPS)..=WOTS_SIGMA] {
        let (sum, carry) = acc.overflowing_add(cnt);
        acc = sum;
        overflow_hi += u32::from(carry);
    }
    assert!(overflow_hi > 0, "HC16 invariant T[44, 219] >= 2^160 violated");
}

/// Hypercube constant-sum unranking via 3-tier narrowing inverse-recurrence peel (`BLINCS144_SPEC.pdf` §3.2)
/// seeded from a precomputed `T[43, 0..=219]` row reused across all 5 hypertree layers:
/// - `c = 0..11` (`m = 43..=33`): `U160` wrapping peel (`T[43, s] < 2^158`)
/// - `c = 11..27` (`m = 32..=17`): `u128` wrapping peel (`T[33, s] < 2^128` narrows `r` & `row`)
/// - `c = 27..43` (`m = 16..=1`): `u64` wrapping peel (`T[17, s] < 2^64` narrows `r` & `row`)
#[cfg(any(target_pointer_width = "64", test))]
#[inline(never)]
fn encode_wots_peel_from_row43(row43: &[U160; HC16_S_LEN], y: &[u8; N]) -> [u8; WOTS_LEN] {
    let mut row = *row43;
    let mut r = U160::from_le_bytes(y);
    let mut s_rem = WOTS_SIGMA;
    let mut v = [0u8; WOTS_LEN];

    // Phase 1: c = 0..11 (m = 43..=33) in U160.
    for dst in &mut v[..11] {
        let max_d = s_rem.min(usize::from(WOTS_STEPS));
        let mut chosen = None;
        for d in 0..=max_d {
            let cnt = row[s_rem - d];
            if r.lt(cnt) {
                chosen = Some(d);
                break;
            }
            r = r.sub_exact(cnt);
        }
        let d = chosen.expect("HC16 rank within slice bound");
        *dst = u8::try_from(d).unwrap();
        s_rem -= d;

        let mut prev = U160::ZERO;
        let low_end = s_rem.min(WOTS_W - 1);
        for slot in &mut row[..=low_end] {
            let old = *slot;
            *slot = old.wrapping_sub(prev);
            prev = old;
        }
        for s in WOTS_W..=s_rem {
            let old = row[s];
            row[s] = old.wrapping_add(row[s - WOTS_W]).wrapping_sub(prev);
            prev = old;
        }
    }

    // Phase 2: narrow row m = 32 (`T[32, s] < 2^123`) and rank `r` (`< T[33, s] < 2^128`) to native `u128`.
    assert!(row[0] == U160::ONE && r.hi == 0, "HC16 narrowing invariant violated at m = 32");
    let mut r128 = r.lo;
    let mut row128 = [0u128; HC16_S_LEN];
    for s in 0..=s_rem {
        assert!(row[s].hi == 0, "T[32, s] fits u128");
        row128[s] = row[s].lo;
    }

    for dst in &mut v[11..27] {
        if s_rem == 0 {
            assert!(r128 == 0);
            return v;
        }
        let max_d = s_rem.min(usize::from(WOTS_STEPS));
        let mut chosen = None;
        for d in 0..=max_d {
            let cnt = row128[s_rem - d];
            if r128 < cnt {
                chosen = Some(d);
                break;
            }
            r128 -= cnt;
        }
        let d = chosen.expect("HC16 rank within slice bound");
        *dst = u8::try_from(d).unwrap();
        s_rem -= d;
        if s_rem == 0 {
            continue;
        }

        let mut prev = 0u128;
        let low_end = s_rem.min(WOTS_W - 1);
        for slot in &mut row128[..=low_end] {
            let old = *slot;
            *slot = old.wrapping_sub(prev);
            prev = old;
        }
        for s in WOTS_W..=s_rem {
            let old = row128[s];
            row128[s] = old.wrapping_add(row128[s - WOTS_W]).wrapping_sub(prev);
            prev = old;
        }
    }

    // Phase 3: narrow row m = 16 (`T[16, s] < 2^60`) and rank `r128` (`< T[17, s] < 2^64`) to native `u64`.
    if s_rem == 0 {
        assert!(r128 == 0);
        return v;
    }
    assert!(row128[0] == 1, "HC16 narrowing invariant violated at m = 16");
    let mut r64 = u64::try_from(r128).expect("HC16 rank at m = 16 fits u64");
    let mut row64 = [0u64; HC16_S_LEN];
    for s in 0..=s_rem {
        row64[s] = u64::try_from(row128[s]).expect("T[16, s] fits u64");
    }

    for (off, dst) in v[27..43].iter_mut().enumerate() {
        if s_rem == 0 {
            assert!(r64 == 0);
            return v;
        }
        let max_d = s_rem.min(usize::from(WOTS_STEPS));
        let mut chosen = None;
        for d in 0..=max_d {
            let cnt = row64[s_rem - d];
            if r64 < cnt {
                chosen = Some(d);
                break;
            }
            r64 -= cnt;
        }
        let d = chosen.expect("HC16 rank within slice bound");
        *dst = u8::try_from(d).unwrap();
        s_rem -= d;
        if off == 15 || s_rem == 0 {
            continue;
        }

        let mut prev = 0u64;
        let low_end = s_rem.min(WOTS_W - 1);
        for slot in &mut row64[..=low_end] {
            let old = *slot;
            *slot = old.wrapping_sub(prev);
            prev = old;
        }
        for s in WOTS_W..=s_rem {
            let old = row64[s];
            row64[s] = old.wrapping_add(row64[s - WOTS_W]).wrapping_sub(prev);
            prev = old;
        }
    }

    assert!(r64 == 0 && s_rem <= usize::from(WOTS_STEPS));
    v[WOTS_LEN - 1] = u8::try_from(s_rem).unwrap();
    v
}

#[inline]
fn extract_fors_indices(x: &[u8; 32]) -> [u16; FORS_K] {
    let mut out = [0u16; FORS_K];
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

/// Fold `nodes[..width]` in adjacent ordered pairs under `tag` and `layer`, promoting any
/// trailing unpaired node unchanged (`H_COMMIT_NODE` 18 -> 1 and `WOTS_OTK_NODE` 44 -> 1).
fn fold_odd_promote(engine: &backend::KeyedEngine, tag: DomainTag, layer: u8, index: u64, nodes: &mut [[u8; N]], mut width: usize) -> [u8; N] {
    let mut next = [[0u8; N]; WOTS_LEN / 2];
    let mut h = 0u8;
    while width > 1 {
        let parents = width / 2;
        if parents == 1 {
            let mut b56 = [0u8; 56];
            b56[..12].copy_from_slice(&domain_prefix12(tag, layer, h, index));
            b56[16..36].copy_from_slice(&nodes[0]);
            b56[36..56].copy_from_slice(&nodes[1]);
            nodes[0] = engine.hash_short_n(&b56);
        } else {
            engine.hash_pairs_20(tag, layer, h, index, &nodes[..parents * 2], &mut next[..parents]);
            nodes[..parents].copy_from_slice(&next[..parents]);
        }
        if (width & 1) == 1 {
            nodes[parents] = nodes[width - 1];
            width = parents + 1;
        } else {
            width = parents;
        }
        h += 1;
    }
    nodes[0]
}

/// Returned by [`Context::try_new`] when a variable-length context slice exceeds [`MAX_CONTEXT_LEN`] (`255`) bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContextTooLong {
    /// Byte length of the rejected slice.
    pub len: usize,
}

impl fmt::Display for ContextTooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BLINCS context length {} exceeds maximum {MAX_CONTEXT_LEN} bytes", self.len)
    }
}

impl Error for ContextTooLong {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ContextKind<'a> {
    Label(&'a [u8]),
    Raw32(&'a [u8; CTX32_LEN]),
}

/// Application domain-separation context (`0..=255` B label or raw 32-byte normative `ctx32`).
///
/// Applications using variable-length labels should not mix [`Context::new`] and
/// [`Context::from_ctx32`] under the same key (`BLINCS144_SPEC.pdf` §1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Context<'a>(ContextKind<'a>);

impl<'a> Context<'a> {
    /// Empty (`0`-byte) application context, mapping to normative `ctx32 = [0u8; 32]`.
    pub const EMPTY: Self = Self(ContextKind::Label(b""));

    /// Wrap a compile-time or pre-validated label slice (`<= 255` bytes). Panics if `bytes.len() > 255`.
    pub const fn new(bytes: &'a [u8]) -> Self {
        assert!(bytes.len() <= MAX_CONTEXT_LEN, "BLINCS context exceeds 255 bytes");
        Self(ContextKind::Label(bytes))
    }

    /// Fallibly wrap a runtime label slice (`<= 255` bytes).
    pub fn try_new(bytes: &'a [u8]) -> Result<Self, ContextTooLong> {
        if bytes.len() > MAX_CONTEXT_LEN {
            return Err(ContextTooLong { len: bytes.len() });
        }
        Ok(Self(ContextKind::Label(bytes)))
    }

    /// Wrap a raw 32-byte normative BLINCS-144 `ctx32` directly without hashing (`BLINCS144_SPEC.pdf` §1).
    pub const fn from_ctx32(ctx32: &'a [u8; CTX32_LEN]) -> Self {
        Self(ContextKind::Raw32(ctx32))
    }

    /// Borrow the underlying context bytes.
    pub const fn as_bytes(&self) -> &'a [u8] {
        match self.0 {
            ContextKind::Label(b) => b,
            ContextKind::Raw32(c) => c.as_slice(),
        }
    }

    /// Resolve this context to its normative 32-byte `ctx32`.
    pub fn to_ctx32(&self) -> [u8; CTX32_LEN] {
        match self.0 {
            ContextKind::Label([]) => [0u8; CTX32_LEN],
            ContextKind::Label(b) => {
                backend::ensure_init();
                backend::derive_key(CTX_CTX32, b)
            }
            ContextKind::Raw32(c) => *c,
        }
    }
}

/// Returned by [`SignetId::verify`] when an imprint does not verify against the expected
/// [`SignetId`], [`Context`], and message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidImprint;

impl fmt::Display for InvalidImprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid BLINCS-144 imprint")
    }
}

impl Error for InvalidImprint {}

/// Returned by [`Verifier::finalize`] when streaming verification fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamVerifyError {
    /// Cumulative streamed message length exceeded `u64::MAX`.
    MessageTooLong,
    /// The imprint is not valid for the expected [`SignetId`], [`Context`], and streamed bytes.
    InvalidImprint,
}

impl fmt::Display for StreamVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MessageTooLong => f.write_str("streamed message length exceeds u64::MAX bytes"),
            Self::InvalidImprint => f.write_str("invalid BLINCS-144 imprint"),
        }
    }
}

impl Error for StreamVerifyError {}

/// Zero-copy borrowed reference to a 9,712-byte `BLINCS-BLAKE3-q40-160-hc16-7-7-7-7-14` signature.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ImprintRef<'a>(&'a [u8; IMPRINT_LEN]);

impl<'a> ImprintRef<'a> {
    /// Borrow a fixed-length 9,712-byte imprint array.
    pub const fn from_bytes(bytes: &'a [u8; IMPRINT_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrow the underlying 9,712-byte imprint array.
    pub const fn as_bytes(&self) -> &'a [u8; IMPRINT_LEN] {
        self.0
    }

    fn salt(&self) -> &'a [u8; SALT_LEN] {
        self.0[..SALT_LEN].try_into().unwrap()
    }

    fn subset_key(&self) -> &'a [u8; N] {
        self.0[WIRE_KJ_OFF..WIRE_KJ_OFF + N].try_into().unwrap()
    }

    fn fors(&self) -> &'a [u8; FORS_SECTION_LEN] {
        self.0[WIRE_FORS_OFF..WIRE_FORS_OFF + FORS_SECTION_LEN].try_into().unwrap()
    }

    fn layer(&self, layer: usize) -> &'a [u8] {
        let off = WIRE_HT_OFF + layer * HT_LOW_LAYER_LEN;
        let len = if layer == HT_LAYERS - 1 { HT_TOP_LAYER_LEN } else { HT_LOW_LAYER_LEN };
        &self.0[off..off + len]
    }
}

impl<'a> TryFrom<&'a [u8]> for ImprintRef<'a> {
    type Error = TryFromSliceError;

    fn try_from(slice: &'a [u8]) -> Result<Self, Self::Error> {
        Ok(Self(slice.try_into()?))
    }
}

impl fmt::Debug for ImprintRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ImprintRef({SUITE_NAME}, {IMPRINT_LEN} bytes)")
    }
}

/// A publisher's self-certifying 40-byte `BLINCS-BLAKE3-q40-160-hc16-7-7-7-7-14` identifier and verifying key (`pk_seed || root`).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignetId([u8; SIGNET_ID_LEN]);

impl SignetId {
    /// Construct a `SignetId` from its 40-byte wire encoding (`pk_seed || root`).
    pub const fn from_bytes(bytes: &[u8; SIGNET_ID_LEN]) -> Self {
        Self(*bytes)
    }

    /// Borrow the raw 40-byte wire encoding (`pk_seed || root`).
    pub const fn as_bytes(&self) -> &[u8; SIGNET_ID_LEN] {
        &self.0
    }

    fn public_key(&self) -> [u8; 32] {
        let mut p = [0u8; 32];
        p[..N].copy_from_slice(&self.0[..N]);
        p
    }

    fn root(&self) -> [u8; N] {
        let mut out = [0u8; N];
        out.copy_from_slice(&self.0[N..]);
        out
    }

    fn derive_kv(&self, p: &[u8; 32]) -> [u8; 32] {
        let mut buf = [0u8; 36];
        buf[0] = PID;
        buf[1] = DomainTag::KdfVk as u8;
        buf[16..36].copy_from_slice(&self.0[N..]);
        keyed(p, &buf)
    }

    fn derive_k1(kv: &[u8; 32], r: &[u8; SALT_LEN], ctx: Context<'_>) -> [u8; 32] {
        let ctx32 = ctx.to_ctx32();
        let mut buf = [0u8; 96];
        buf[0] = PID;
        buf[1] = DomainTag::KdfMsg as u8;
        buf[32..64].copy_from_slice(r);
        buf[64..96].copy_from_slice(&ctx32);
        keyed(kv, &buf)
    }

    /// Verify a 9,712-byte imprint against `ctx` and an in-memory `message` slice (zero allocation).
    #[must_use = "imprint verification result must be checked"]
    pub fn verify(&self, ctx: Context<'_>, message: &[u8], imprint: ImprintRef<'_>) -> Result<(), InvalidImprint> {
        backend::ensure_init();
        let p = self.public_key();
        let kv = self.derive_kv(&p);
        let mu = Self::hash_message_once(&kv, imprint.salt(), ctx, message);
        self.verify_with_mu(&p, &kv, &mu, imprint)
    }

    #[inline(never)]
    fn hash_message_once(kv: &[u8; 32], salt: &[u8; SALT_LEN], ctx: Context<'_>, message: &[u8]) -> [u8; 32] {
        let k_1 = Self::derive_k1(kv, salt, ctx);
        keyed(&k_1, message)
    }

    /// Begin incremental, single-pass streaming verification of `imprint` under `ctx` (zero allocation).
    pub fn verifier<'a>(&self, ctx: Context<'_>, imprint: ImprintRef<'a>) -> Verifier<'a> {
        backend::ensure_init();
        let p = self.public_key();
        let kv = self.derive_kv(&p);
        let k_1 = Self::derive_k1(&kv, imprint.salt(), ctx);
        Verifier { id: *self, p, kv, imprint, hasher: backend::new_keyed_stream(&k_1), total_bytes: 0, overflowed: false }
    }

    #[inline(never)]
    fn verify_with_mu(&self, p: &[u8; 32], kv: &[u8; 32], mu: &[u8; 32], imprint: ImprintRef<'_>) -> Result<(), InvalidImprint> {
        let root = self.root();
        let j = u64::from_le_bytes(mu[..8].try_into().unwrap()) & HYPER_MASK;
        let k_j = imprint.subset_key();

        let mut subset_in = [0u8; 64];
        subset_in[0] = PID;
        subset_in[1] = DomainTag::HSubset as u8;
        subset_in[4..12].copy_from_slice(&j.to_le_bytes());
        subset_in[12..32].copy_from_slice(k_j);
        subset_in[32..64].copy_from_slice(mu);
        let x = keyed(kv, &subset_in);

        let engine = backend::KeyedEngine::new(p);
        let val0 = fors_verify(&engine, j, k_j, &x, imprint.fors());
        let node = verify_hypertree(&engine, j, val0, imprint);

        if constant_time_eq::constant_time_eq_n::<N>(&node, &root) { Ok(()) } else { Err(InvalidImprint) }
    }
}

impl TryFrom<&[u8]> for SignetId {
    type Error = TryFromSliceError;

    fn try_from(slice: &[u8]) -> Result<Self, Self::Error> {
        Ok(Self(slice.try_into()?))
    }
}

impl fmt::Debug for SignetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SignetId(")?;
        for &b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

/// Streaming single-pass `#![no_std]` verifier returned by [`SignetId::verifier`].
#[must_use = "imprint verification is not complete until finalize() succeeds"]
pub struct Verifier<'a> {
    id: SignetId,
    p: [u8; 32],
    kv: [u8; 32],
    imprint: ImprintRef<'a>,
    hasher: backend::StreamHasher,
    total_bytes: u64,
    overflowed: bool,
}

impl fmt::Debug for Verifier<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verifier").field("id", &self.id).field("total_bytes", &self.total_bytes).field("overflowed", &self.overflowed).finish()
    }
}

impl Verifier<'_> {
    /// Feed the next raw message chunk into the keyed BLAKE3 stream (`H_MSG`).
    ///
    /// Fails closed with [`StreamVerifyError::MessageTooLong`] if the cumulative byte length exceeds `u64::MAX`,
    /// poisoning subsequent calls to [`Verifier::update`] and [`Verifier::finalize`].
    pub fn update(&mut self, bytes: &[u8]) -> Result<(), StreamVerifyError> {
        if self.overflowed {
            return Err(StreamVerifyError::MessageTooLong);
        }
        let Ok(n) = u64::try_from(bytes.len()) else {
            self.overflowed = true;
            return Err(StreamVerifyError::MessageTooLong);
        };
        let Some(total) = self.total_bytes.checked_add(n) else {
            self.overflowed = true;
            return Err(StreamVerifyError::MessageTooLong);
        };
        self.total_bytes = total;
        self.hasher.update(bytes);
        Ok(())
    }

    /// Finish streaming and verify the imprint against the expected [`SignetId`], [`Context`], and streamed bytes.
    #[must_use = "imprint verification result must be checked"]
    pub fn finalize(self) -> Result<(), StreamVerifyError> {
        if self.overflowed {
            return Err(StreamVerifyError::MessageTooLong);
        }
        let mu = *self.hasher.finalize().as_bytes();
        self.id.verify_with_mu(&self.p, &self.kv, &mu, self.imprint).map_err(|_| StreamVerifyError::InvalidImprint)
    }
}

#[inline(never)]
fn fors_verify(engine: &backend::KeyedEngine, j: u64, k_j: &[u8; N], x: &[u8; 32], fors_sig: &[u8; FORS_SECTION_LEN]) -> [u8; N] {
    let indices = extract_fors_indices(x);

    // 1. Batch all 17 `FORS_LEAF` hashes (36 B -> 20 B) via single-step `hash_chains_36_trunc20`
    //    (scoped so `leaf_in` does not overlap `msgs56` on stack).
    let mut cur = [[0u8; N]; FORS_K];
    {
        let leaf_pfx = domain_prefix12(DomainTag::ForsLeaf, 0, 0, j);
        let mut leaf_in = [[0u8; 36]; FORS_K];
        for (r, &x_r) in indices.iter().enumerate() {
            let g = u32::try_from(r * FORS_T + usize::from(x_r)).unwrap();
            let rec_off = r * FORS_RECORD_LEN;
            leaf_in[r][..12].copy_from_slice(&leaf_pfx);
            leaf_in[r][12..16].copy_from_slice(&g.to_le_bytes());
            leaf_in[r][16..36].copy_from_slice(&fors_sig[rec_off..rec_off + N]);
        }
        engine.hash_fors_leaves(&leaf_in, &mut cur);
    }

    // 2. Climb all 12 levels across all 17 trees in 12 stack-batched `Packed<56>` waves.
    let node_pfx = domain_prefix12(DomainTag::Node, FORS_LAYER_BYTE, 0, j);
    let mut msgs56 = [[0u8; 56]; FORS_K];
    for slot in &mut msgs56 {
        slot[..12].copy_from_slice(&node_pfx);
    }
    let mut next = [[0u8; N]; FORS_K];
    for h in 0..FORS_A {
        let h_u8 = u8::try_from(h).unwrap();
        let src = if (h & 1) == 0 { &cur } else { &next };
        for (r, &x_r) in indices.iter().enumerate() {
            let g = r * FORS_T + usize::from(x_r);
            let u = u32::try_from(g >> (h + 1)).unwrap();
            let sib_off = r * FORS_RECORD_LEN + N + h * N;
            let sib = &fors_sig[sib_off..sib_off + N];
            let dst = &mut msgs56[r];
            dst[3] = h_u8;
            dst[12..16].copy_from_slice(&u.to_le_bytes());
            if ((g >> h) & 1) == 0 {
                dst[16..36].copy_from_slice(&src[r]);
                dst[36..56].copy_from_slice(sib);
            } else {
                dst[16..36].copy_from_slice(sib);
                dst[36..56].copy_from_slice(&src[r]);
            }
        }
        if (h & 1) == 0 {
            engine.hash_many_56(&msgs56, &mut next);
        } else {
            engine.hash_many_56(&msgs56, &mut cur);
        }
    }

    let mut commit = [[0u8; N]; 1 + FORS_K];
    commit[0] = *k_j;
    commit[1..].copy_from_slice(&cur);
    fold_odd_promote(engine, DomainTag::HCommitNode, 0, j, &mut commit, 1 + FORS_K)
}

#[cfg(any(not(target_pointer_width = "64"), test))]
#[inline(never)]
fn encode_wots_peel_compact(y: &[u8; N]) -> [u8; WOTS_LEN] {
    let mut row = [U160::ZERO; HC16_S_LEN];
    fill_hc16_row43(&mut row);
    let mut r = U160::from_le_bytes(y);
    let mut s_rem = WOTS_SIGMA;
    let mut v = [0u8; WOTS_LEN];

    for (c, dst) in v[..WOTS_LEN - 1].iter_mut().enumerate() {
        if s_rem == 0 {
            assert!(r == U160::ZERO);
            return v;
        }
        let max_d = s_rem.min(usize::from(WOTS_STEPS));
        let mut chosen = None;
        for d in 0..=max_d {
            let cnt = row[s_rem - d];
            if r.lt(cnt) {
                chosen = Some(d);
                break;
            }
            r = r.sub_exact(cnt);
        }
        let d = chosen.expect("HC16 rank within slice bound");
        *dst = u8::try_from(d).unwrap();
        s_rem -= d;

        if c + 1 == WOTS_LEN - 1 || s_rem == 0 {
            continue;
        }

        let mut prev = U160::ZERO;
        let low_end = s_rem.min(WOTS_W - 1);
        for slot in &mut row[..=low_end] {
            let old = *slot;
            *slot = old.wrapping_sub(prev);
            prev = old;
        }
        for s in WOTS_W..=s_rem {
            let old = row[s];
            row[s] = old.wrapping_add(row[s - WOTS_W]).wrapping_sub(prev);
            prev = old;
        }
    }

    assert!(s_rem <= usize::from(WOTS_STEPS) && r == U160::ZERO, "HC16 final digit invariant violated");
    v[WOTS_LEN - 1] = u8::try_from(s_rem).unwrap();
    v
}

#[inline(never)]
fn verify_hypertree(engine: &backend::KeyedEngine, j: u64, mut node: [u8; N], imprint: ImprintRef<'_>) -> [u8; N] {
    #[cfg(target_pointer_width = "64")]
    {
        let mut row43 = [U160::ZERO; HC16_S_LEN];
        fill_hc16_row43(&mut row43);
        for layer in 0..HT_LAYERS {
            let h_l = if layer == HT_LAYERS - 1 { HT_TOP_HEIGHT } else { HT_LOW_HEIGHT };
            let shift = layer * HT_LOW_HEIGHT;
            let global_idx = j >> shift;
            let digits = encode_wots_peel_from_row43(&row43, &node);
            node = verify_layer(engine, u8::try_from(layer).unwrap(), h_l, global_idx, &digits, imprint.layer(layer));
        }
        node
    }
    #[cfg(not(target_pointer_width = "64"))]
    {
        for layer in 0..HT_LAYERS {
            let h_l = if layer == HT_LAYERS - 1 { HT_TOP_HEIGHT } else { HT_LOW_HEIGHT };
            let shift = layer * HT_LOW_HEIGHT;
            let global_idx = j >> shift;
            let digits = encode_wots_peel_compact(&node);
            node = verify_layer(engine, u8::try_from(layer).unwrap(), h_l, global_idx, &digits, imprint.layer(layer));
        }
        node
    }
}

#[inline(never)]
fn verify_layer(engine: &backend::KeyedEngine, layer: u8, h_l: usize, global_idx: u64, digits: &[u8; WOTS_LEN], layer_sig: &[u8]) -> [u8; N] {
    let mut nodes = [[0u8; N]; WOTS_LEN];
    engine.verify_wots_chains(layer, global_idx, digits, layer_sig, &mut nodes);

    // Fold 44 -> 22 -> 11 -> 6 -> 3 -> 2 -> 1 via `08 WOTS_OTK_NODE`.
    let mut cur = fold_odd_promote(engine, DomainTag::WotsOtkNode, layer, global_idx, &mut nodes, WOTS_LEN);

    // Climb h_l Merkle levels via `09 NODE`, pre-filling the constant 12-byte domain prefix once.
    let tree = global_idx >> h_l;
    let local = usize::try_from(global_idx & ((1u64 << h_l) - 1)).unwrap();
    let sibs = &layer_sig[WOTS_LEN * N..];
    let mut b56 = [0u8; 56];
    b56[..12].copy_from_slice(&domain_prefix12(DomainTag::Node, layer, 0, tree));
    for h in 0..h_l {
        let sib = &sibs[h * N..(h + 1) * N];
        let u = u32::try_from(local >> (h + 1)).unwrap();
        b56[3] = u8::try_from(h).unwrap();
        b56[12..16].copy_from_slice(&u.to_le_bytes());
        if ((local >> h) & 1) == 0 {
            b56[16..36].copy_from_slice(&cur);
            b56[36..56].copy_from_slice(sib);
        } else {
            b56[16..36].copy_from_slice(sib);
            b56[36..56].copy_from_slice(&cur);
        }
        cur = engine.hash_short_n(&b56);
    }
    cur
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_wots_peel(y: &[u8; N]) -> [u8; WOTS_LEN] {
        let mut row43 = [U160::ZERO; HC16_S_LEN];
        fill_hc16_row43(&mut row43);
        let fast = encode_wots_peel_from_row43(&row43, y);
        assert_eq!(fast, encode_wots_peel_compact(y));
        fast
    }

    #[test]
    fn hc16_peel_matches_spec_section_6_3_vectors_and_bounds() {
        let mut row43 = [U160::ZERO; HC16_S_LEN];
        fill_hc16_row43(&mut row43);
        // Exact Row-43 tail entry T[43, 219] (`BLINCS144_SPEC.pdf` (`PID = 0x59`) §6.3)
        let t43_219 = row43[WOTS_SIGMA].to_le_bytes();
        assert_eq!(t43_219, [0xf0, 0x03, 0x75, 0x19, 0xb4, 0x7a, 0x3a, 0x39, 0x68, 0x23, 0x95, 0xcb, 0xbe, 0xa0, 0x4b, 0x2a, 0x50, 0x91, 0x1b, 0x24]);

        // Pin exact checked full-DP bounds justifying wrapping arithmetic and m=32 / m=16 narrowing.
        let mut ref_prev = [U160::ZERO; HC16_S_LEN];
        let mut ref_cur = [U160::ZERO; HC16_S_LEN];
        ref_prev[0] = U160::ONE;
        for m in 1..WOTS_LEN {
            for s in 0..HC16_S_LEN {
                let mut acc = U160::ZERO;
                for d in 0..=s.min(usize::from(WOTS_STEPS)) {
                    let (sum, carry) = acc.overflowing_add(ref_prev[s - d]);
                    assert!(!carry);
                    acc = sum;
                }
                ref_cur[s] = acc;
            }
            if m == 16 {
                for &val in &ref_cur {
                    assert!(val.hi == 0 && val.lo < (1u128 << 60));
                }
            }
            if m == 17 {
                for &val in &ref_cur {
                    assert!(val.hi == 0 && val.lo <= u128::from(u64::MAX));
                }
            }
            if m == 32 || m == 33 {
                for &val in &ref_cur {
                    assert!(val.hi == 0);
                }
            }
            ref_prev = ref_cur;
        }
        assert!(row43 == ref_prev);
        for &val in &row43 {
            assert!(val.hi < (1u32 << 30)); // < 2^158
        }

        // Vector 1: y = 00..00 -> [0]*29 + [9] + [15]*14
        let v_zero = encode_wots_peel_from_row43(&row43, &[0x00u8; N]);
        let mut want_zero = [0u8; WOTS_LEN];
        want_zero[29] = 9;
        want_zero[30..].fill(15);
        assert_eq!(v_zero, want_zero);

        // Vector 2: y = ff..ff (2^160 - 1, exercises upper boundary of T[44, 219] >= 2^160)
        let v_ff = encode_wots_peel_from_row43(&row43, &[0xffu8; N]);
        assert_eq!(
            v_ff,
            [14, 0, 0, 3, 0, 4, 1, 3, 12, 1, 2, 10, 10, 0, 2, 5, 2, 1, 11, 9, 3, 4, 7, 11, 11, 9, 10, 15, 0, 10, 4, 6, 3, 1, 3, 0, 7, 5, 8, 2, 3, 4, 3, 0]
        );

        // Vector 3: non-palindromic A = 00 01 .. 13
        let y_a: [u8; N] = core::array::from_fn(|i| u8::try_from(i).unwrap());
        let v_a = encode_wots_peel(&y_a);
        assert_eq!(
            v_a,
            [0, 5, 0, 0, 8, 4, 3, 3, 1, 14, 7, 13, 1, 0, 3, 5, 1, 8, 3, 2, 7, 13, 7, 0, 8, 9, 13, 4, 6, 2, 4, 10, 12, 9, 1, 13, 3, 4, 2, 4, 6, 0, 1, 0]
        );

        // Sum == 219 and digits in 0..=15 across 256 deterministic digests, reusing `row43`.
        backend::ensure_init();
        for idx in 0u32..256 {
            let h = backend::hash_plain(&idx.to_le_bytes());
            let y: [u8; N] = h[..N].try_into().unwrap();
            let digits = encode_wots_peel_from_row43(&row43, &y);
            let sum: usize = digits.iter().map(|&d| usize::from(d)).sum();
            assert_eq!(sum, WOTS_SIGMA);
            for &d in &digits {
                assert!(d <= WOTS_STEPS);
            }
        }
    }

    #[test]
    fn backend_matches_scalar_reference_on_edge_cases() {
        backend::ensure_init();
        let p: [u8; 32] = core::array::from_fn(|i| u8::try_from(0xA0 + i).unwrap());
        let engine = backend::KeyedEngine::new(&p);
        let layer = 3u8;
        let global_idx = 0x0000_02AB_CDEF_1234u64;
        let mut layer_sig = [0u8; WOTS_LEN * N];
        for (i, b) in layer_sig.iter_mut().enumerate() {
            *b = u8::try_from((i * 37 + 11) & 0xFF).unwrap();
        }

        // Crafted edge digit schedules: all-zero, single non-zero, unique max, all-equal, mixed.
        let mut single_nz = [0u8; WOTS_LEN];
        single_nz[17] = 15;
        let mut unique_max = [0u8; WOTS_LEN];
        for (i, d) in unique_max.iter_mut().enumerate() {
            *d = u8::try_from(i % 5).unwrap();
        }
        unique_max[37] = 15;
        let mixed: [u8; WOTS_LEN] = core::array::from_fn(|i| u8::try_from((i * 7 + 3) % 16).unwrap());

        let chain_pfx = domain_prefix12(DomainTag::ChainStep, layer, 0, global_idx);
        for digits in [[0u8; WOTS_LEN], single_nz, unique_max, [7u8; WOTS_LEN], mixed] {
            let mut got = [[0u8; N]; WOTS_LEN];
            engine.verify_wots_chains(layer, global_idx, &digits, &layer_sig, &mut got);

            let mut want = [[0u8; N]; WOTS_LEN];
            let mut b36 = [0u8; 36];
            b36[..12].copy_from_slice(&chain_pfx);
            for (c, &v_c) in digits.iter().enumerate() {
                let mut cur = [0u8; N];
                cur.copy_from_slice(&layer_sig[c * N..(c + 1) * N]);
                b36[3] = u8::try_from(c).unwrap();
                let start = WOTS_STEPS - v_c;
                for pos in start..WOTS_STEPS {
                    b36[12..16].copy_from_slice(&u32::from(pos).to_le_bytes());
                    b36[16..36].copy_from_slice(&cur);
                    cur = first_n(&keyed(&p, &b36));
                }
                want[c] = cur;
            }
            assert_eq!(got, want);
        }

        // FORS leaf (36 B -> 20 B) and packed 56 B -> 20 B parity across 1..=FORS_K (N = 17).
        let leaves36: [[u8; 36]; FORS_K] = core::array::from_fn(|i| core::array::from_fn(|j| u8::try_from((i * 29 + j * 7 + 3) & 0xFF).unwrap()));
        let msgs56: [[u8; 56]; FORS_K] = core::array::from_fn(|i| core::array::from_fn(|j| u8::try_from((i * 31 + j * 11 + 5) & 0xFF).unwrap()));
        for count in 1..=FORS_K {
            let mut got36 = [[0u8; N]; FORS_K];
            let mut got56 = [[0u8; N]; FORS_K];
            engine.hash_fors_leaves(&leaves36[..count], &mut got36[..count]);
            engine.hash_many_56(&msgs56[..count], &mut got56[..count]);
            for i in 0..count {
                assert_eq!(got36[i], first_n(&keyed(&p, &leaves36[i])));
                assert_eq!(got56[i], first_n(&keyed(&p, &msgs56[i])));
                assert_eq!(engine.hash_short_n(&leaves36[i]), got36[i]);
                assert_eq!(engine.hash_short_n(&msgs56[i]), got56[i]);
            }
        }

        // Every pair count 1..=WOTS_LEN / 2 (including odd-promotion boundaries and count == 1).
        let children: [[u8; N]; WOTS_LEN] = core::array::from_fn(|i| core::array::from_fn(|j| u8::try_from((i * 19 + j * 5 + 1) & 0xFF).unwrap()));
        let pair_pfx = domain_prefix12(DomainTag::WotsOtkNode, layer, 2, global_idx);
        for parents_len in 1..=(WOTS_LEN / 2) {
            let mut got = [[0u8; N]; WOTS_LEN / 2];
            engine.hash_pairs_20(DomainTag::WotsOtkNode, layer, 2, global_idx, &children[..parents_len * 2], &mut got[..parents_len]);
            let mut b56 = [0u8; 56];
            b56[..12].copy_from_slice(&pair_pfx);
            for u in 0..parents_len {
                b56[12..16].copy_from_slice(&u32::try_from(u).unwrap().to_le_bytes());
                b56[16..36].copy_from_slice(&children[2 * u]);
                b56[36..56].copy_from_slice(&children[2 * u + 1]);
                assert_eq!(got[u], first_n(&keyed(&p, &b56)));
            }
        }
    }
}
