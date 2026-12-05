//! Standalone `#![no_std]`, zero-allocation, zero-ROM-table verifier for
//! **`BLINCS-128-0x5B`** (`BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14`, `PID = 0x5B`) signatures (`6,080` bytes).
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
//! `thumbv7em-none-eabihf` — with zero static ROM tables (deriving the 2,720-byte
//! `T[35, 0..=169]` Hypercube row in-place on the stack and peeling rows per `BLINCS_SPEC.pdf`
//! §3.2), zero `std`, zero `alloc`, and zero `unsafe` in this crate (`#![forbid(unsafe_code)]`).
//!
//! Both one-shot slice verification ([`SignetId::verify`]) and single-pass incremental streaming
//! verification ([`SignetId::verifier`] -> [`Verifier::update`] -> [`Verifier::finalize`]) are
//! provided.

#![no_std]
#![forbid(unsafe_code)]

use core::array::TryFromSliceError;
use core::error::Error;
use core::fmt;

/// Permanent suite identifier (`BLINCS_SPEC.pdf`, `PID = 0x5B`, `2^40` budget).
pub const SUITE_NAME: &str = "BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14";
/// Single-byte protocol identifier (`PID = 0x5B`).
pub const PID: u8 = 0x5B;
/// Byte length of a [`SignetId`] wire encoding (`32` bytes: `pk_seed || root`).
pub const SIGNET_ID_LEN: usize = 32;
/// Byte length of the normative fixed-width application context (`ctx32`: `32` bytes).
pub const CTX32_LEN: usize = 32;
/// Byte length of a `BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14` (`PID = 0x5B`) signature (`6,080` bytes).
pub const IMPRINT_LEN: usize = 6_080;
/// Maximum byte length of a variable-length [`Context`] label (`255` bytes).
pub const MAX_CONTEXT_LEN: usize = 255;

const N: usize = 16;
const SALT_LEN: usize = 32;
const HT_LAYERS: usize = 5;
const HT_LOW_LAYERS: usize = 4;
const HT_LOW_HEIGHT: usize = 7;
const HT_TOP_HEIGHT: usize = 14;
const HYPER_BITS: usize = HT_LOW_LAYERS * HT_LOW_HEIGHT + HT_TOP_HEIGHT;
const HYPER_MASK: u64 = (1u64 << HYPER_BITS) - 1;

const WOTS_W: usize = 16;
const WOTS_STEPS: u8 = 15;
const WOTS_LEN: usize = 36;
const WOTS_SIGMA: usize = 169;
const HC16_S_LEN: usize = WOTS_SIGMA + 1;

const FORS_K: usize = 12;
const FORS_A: usize = 12;
const FORS_T: usize = 1 << FORS_A;
const FORS_LAYER_BYTE: u8 = 0xFF;

const FORS_RECORD_LEN: usize = N + FORS_A * N;
const FORS_SECTION_LEN: usize = FORS_K * FORS_RECORD_LEN;
const HT_LOW_LAYER_LEN: usize = (WOTS_LEN + HT_LOW_HEIGHT) * N;
const HT_TOP_LAYER_LEN: usize = (WOTS_LEN + HT_TOP_HEIGHT) * N;
const WIRE_FORS_OFF: usize = SALT_LEN;
const WIRE_HT_OFF: usize = WIRE_FORS_OFF + FORS_SECTION_LEN;
const WIRE_HT_TOP_OFF: usize = WIRE_HT_OFF + HT_LOW_LAYERS * HT_LOW_LAYER_LEN;

const _: () = {
    assert!(N == 16 && SIGNET_ID_LEN == 32 && WOTS_W == 16 && WOTS_LEN == 36 && WOTS_STEPS == 15 && WOTS_SIGMA == 169);
    assert!(HYPER_BITS == 42 && FORS_K == 12 && FORS_T == 4_096 && FORS_RECORD_LEN == 208 && FORS_SECTION_LEN == 2_496);
    assert!(HT_LOW_LAYER_LEN == 688 && HT_TOP_LAYER_LEN == 800);
    assert!(WIRE_FORS_OFF == 32 && WIRE_HT_OFF == 2_528 && WIRE_HT_TOP_OFF == 5_280);
    assert!(WIRE_HT_TOP_OFF + HT_TOP_LAYER_LEN == IMPRINT_LEN);
};

// Public verifier variable-length context KDF (`BLINCS_SPEC.pdf` §1).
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
        pub(super) fn hash_many_32(&self, msgs: &[[u8; 32]], out: &mut [[u8; N]]) {
            self.0.hash_many_trunc16(msgs, out);
        }

        #[inline(never)]
        pub(super) fn hash_many_48(&self, msgs: &[[u8; 48]], out: &mut [[u8; N]]) {
            self.0.hash_many_trunc16(msgs, out);
        }

        // Contract (`blake3-servil-core`): `hash_pairs_16_trunc16(&pfx12, 0, children, parents)`
        // hashes `pfx12 || LE32(u) || children[2u] || children[2u + 1]` (48 B) -> first 16 B.
        #[inline(never)]
        pub(super) fn hash_pairs_16(&self, tag: DomainTag, layer: u8, h: u8, index: u64, children: &[[u8; N]], parents: &mut [[u8; N]]) {
            let pfx = domain_prefix12(tag, layer, h, index);
            self.0.hash_pairs_16_trunc16(&pfx, 0, children, parents);
        }

        // Contract (`blake3-servil-core`): `hash_chains_varlen_32_trunc16(&init, &steps, out)`
        // iterates `init[c][12..16]` as LE32 counter + feeds truncated 16 B digest back into
        // `init[c][16..32]` for `steps[c]` rounds, returning `init[c][16..32]` unchanged if `steps[c] == 0`.
        #[inline(never)]
        pub(super) fn verify_wots_chains(&self, layer: u8, global_idx: u64, digits: &[u8; WOTS_LEN], layer_sig: &[u8], out: &mut [[u8; N]; WOTS_LEN]) {
            let pfx = domain_prefix12(DomainTag::ChainStep, layer, 0, global_idx);
            let mut init = [[0u8; 32]; WOTS_LEN];
            let mut steps = [0u32; WOTS_LEN];
            for (c, &v_c) in digits.iter().enumerate() {
                let start = u32::from(WOTS_STEPS - v_c);
                let dst = &mut init[c];
                dst[..12].copy_from_slice(&pfx);
                dst[3] = u8::try_from(c).unwrap();
                dst[12..16].copy_from_slice(&start.to_le_bytes());
                dst[16..32].copy_from_slice(&layer_sig[c * N..(c + 1) * N]);
                steps[c] = u32::from(v_c);
            }
            self.0.hash_chains_varlen_32_trunc16(&init, &steps, out);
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
        pub(super) fn hash_many_32(&self, msgs: &[[u8; 32]], out: &mut [[u8; N]]) {
            assert_eq!(msgs.len(), out.len());
            for (msg, dst) in msgs.iter().zip(out.iter_mut()) {
                *dst = self.hash_short_n(msg);
            }
        }

        #[inline(never)]
        pub(super) fn hash_many_48(&self, msgs: &[[u8; 48]], out: &mut [[u8; N]]) {
            assert_eq!(msgs.len(), out.len());
            for (msg, dst) in msgs.iter().zip(out.iter_mut()) {
                *dst = self.hash_short_n(msg);
            }
        }

        #[inline(never)]
        pub(super) fn hash_pairs_16(&self, tag: DomainTag, layer: u8, h: u8, index: u64, children: &[[u8; N]], parents: &mut [[u8; N]]) {
            let pfx = domain_prefix12(tag, layer, h, index);
            let mut b48 = [0u8; 48];
            b48[..12].copy_from_slice(&pfx);
            for (u, dst) in parents.iter_mut().enumerate() {
                b48[12..16].copy_from_slice(&u32::try_from(u).unwrap().to_le_bytes());
                b48[16..32].copy_from_slice(&children[2 * u]);
                b48[32..48].copy_from_slice(&children[2 * u + 1]);
                *dst = self.hash_short_n(&b48);
            }
        }

        #[inline(never)]
        pub(super) fn verify_wots_chains(&self, layer: u8, global_idx: u64, digits: &[u8; WOTS_LEN], layer_sig: &[u8], out: &mut [[u8; N]; WOTS_LEN]) {
            let pfx = domain_prefix12(DomainTag::ChainStep, layer, 0, global_idx);
            let mut b32 = [0u8; 32];
            b32[..12].copy_from_slice(&pfx);
            for (c, &v_c) in digits.iter().enumerate() {
                let mut cur = [0u8; N];
                cur.copy_from_slice(&layer_sig[c * N..(c + 1) * N]);
                b32[3] = u8::try_from(c).unwrap();
                let start = WOTS_STEPS - v_c;
                for pos in start..WOTS_STEPS {
                    b32[12..16].copy_from_slice(&u32::from(pos).to_le_bytes());
                    b32[16..32].copy_from_slice(&cur);
                    cur = self.hash_short_n(&b32);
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

/// Compute `T[35, 0..=169]` in-place inside a caller-provided 2,720-byte stack array (0 B ROM table)
/// using addition/subtraction-only native `u128` (zero mul/div intrinsics for freestanding WASM) and
/// verify the normative bijection invariant `T[36, 169] = sum_{d=0..15} T[35, 169 - d] >= 2^128`.
///
/// For `m <= 35` and `s <= 169`, every entry and sliding window sum satisfies `0 <= T[m, s] < 2^126`
/// (with intermediate sums `< 2^127 < 2^128`, pinned by unit tests against checked DP), so wrapping
/// add/sub is exact and avoids per-element panic branches while exact boundary checks verify `row[0] == 1`
/// and carry.
#[inline(never)]
fn fill_hc16_row35(row: &mut [u128; HC16_S_LEN]) {
    row.fill(0);
    row[0] = 1;
    for m in 1..WOTS_LEN {
        let s_hi = (m * usize::from(WOTS_STEPS)).min(WOTS_SIGMA);
        let win_lo = (s_hi + 1).saturating_sub(WOTS_W);
        let mut running = 0u128;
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
    assert!(row[0] == 1, "HC16 row[0] invariant violated");
    let mut acc = 0u128;
    let mut overflow_hi = 0u32;
    for &cnt in &row[WOTS_SIGMA - usize::from(WOTS_STEPS)..=WOTS_SIGMA] {
        let (sum, carry) = acc.overflowing_add(cnt);
        acc = sum;
        overflow_hi += u32::from(carry);
    }
    assert!(overflow_hi > 0, "HC16 invariant T[36, 169] >= 2^128 violated");
}

/// Hypercube constant-sum unranking via 1-row inverse-recurrence peel (`BLINCS_SPEC.pdf` §3.2)
/// seeded from a precomputed `T[35, 0..=169]` row (reused across all 5 hypertree layers on
/// 64-bit hosts).
///
/// Peels rows `m = 35..=17` (`c = 0..19`) in native `u128`, then narrows `row` and `r` to native
/// `u64` for `m = 16..=1` (`c = 19..35`, exact because `max T[16, s] < 2^60` and the post-`c=18`
/// rank satisfies `r < T[17, s_rem] < 2^64`).
#[cfg(any(target_pointer_width = "64", test))]
#[inline(never)]
fn encode_wots_peel_from_row35(row35: &[u128; HC16_S_LEN], y: &[u8; N]) -> [u8; WOTS_LEN] {
    let mut row = *row35;
    let mut r = u128::from_le_bytes(*y);
    let mut s_rem = WOTS_SIGMA;
    let mut v = [0u8; WOTS_LEN];

    // Phase 1: c = 0..19 (rows m = 35..=17) in native `u128`.
    for dst in &mut v[..19] {
        if s_rem == 0 {
            assert!(r == 0);
            return v;
        }
        let max_d = s_rem.min(usize::from(WOTS_STEPS));
        let mut chosen = None;
        for d in 0..=max_d {
            let cnt = row[s_rem - d];
            if r < cnt {
                chosen = Some(d);
                break;
            }
            r -= cnt;
        }
        let d = chosen.expect("HC16 rank within slice bound");
        *dst = u8::try_from(d).unwrap();
        s_rem -= d;

        if s_rem == 0 {
            continue;
        }

        // Peel row m -> row m - 1 in ascending s = 0..=s_rem (branchless split at WOTS_W).
        let mut prev = 0u128;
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

    // Phase 2: narrow row m = 16 (`max T[16, s] < 2^60 < 2^64`) and rank `r` to native `u64`
    // for c = 19..35 (rows m = 16..=1).
    if s_rem == 0 {
        assert!(r == 0);
        return v;
    }
    assert!(row[0] == 1, "HC16 row[0] invariant violated at m = 16");
    let mut r64 = u64::try_from(r).expect("HC16 rank at m = 16 fits u64");
    let mut row64 = [0u64; HC16_S_LEN];
    for s in 0..=s_rem {
        row64[s] = u64::try_from(row[s]).expect("T[16, s] fits u64");
    }

    for (off, dst) in v[19..35].iter_mut().enumerate() {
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

    /// Wrap a raw 32-byte normative BLINCS `ctx32` directly without hashing (`BLINCS_SPEC.pdf` §1).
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
        f.write_str("invalid BLINCS imprint")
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
            Self::InvalidImprint => f.write_str("invalid BLINCS imprint"),
        }
    }
}

impl Error for StreamVerifyError {}

/// Zero-copy borrowed reference to a 6,080-byte `BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14` signature.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ImprintRef<'a>(&'a [u8; IMPRINT_LEN]);

impl<'a> ImprintRef<'a> {
    /// Borrow a fixed-length 6,080-byte imprint array.
    pub const fn from_bytes(bytes: &'a [u8; IMPRINT_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrow the underlying 6,080-byte imprint array.
    pub const fn as_bytes(&self) -> &'a [u8; IMPRINT_LEN] {
        self.0
    }

    fn salt(&self) -> &'a [u8; SALT_LEN] {
        self.0[..SALT_LEN].try_into().unwrap()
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

/// A publisher's self-certifying 32-byte `BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14` identifier and verifying key (`pk_seed || root`).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignetId([u8; SIGNET_ID_LEN]);

impl SignetId {
    /// Construct a `SignetId` from its 32-byte wire encoding (`pk_seed || root`).
    pub const fn from_bytes(bytes: &[u8; SIGNET_ID_LEN]) -> Self {
        Self(*bytes)
    }

    /// Borrow the raw 32-byte wire encoding (`pk_seed || root`).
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
        let mut buf = [0u8; 32];
        buf[0] = PID;
        buf[1] = DomainTag::KdfVk as u8;
        buf[16..32].copy_from_slice(&self.0[N..]);
        keyed(p, &buf)
    }

    fn derive_k1(k_v: &[u8; 32], r: &[u8; SALT_LEN], ctx: Context<'_>) -> [u8; 32] {
        let ctx32 = ctx.to_ctx32();
        let mut buf = [0u8; 96];
        buf[0] = PID;
        buf[1] = DomainTag::KdfMsg as u8;
        buf[32..64].copy_from_slice(r);
        buf[64..96].copy_from_slice(&ctx32);
        keyed(k_v, &buf)
    }

    /// Verify a 6,080-byte imprint against `ctx` and an in-memory `message` slice (zero allocation).
    #[must_use = "imprint verification result must be checked"]
    pub fn verify(&self, ctx: Context<'_>, message: &[u8], imprint: ImprintRef<'_>) -> Result<(), InvalidImprint> {
        backend::ensure_init();
        let p = self.public_key();
        let k_v = self.derive_kv(&p);
        let mu = Self::hash_message_once(&k_v, imprint.salt(), ctx, message);
        self.verify_with_mu(&p, &k_v, &mu, imprint)
    }

    #[inline(never)]
    fn hash_message_once(k_v: &[u8; 32], salt: &[u8; SALT_LEN], ctx: Context<'_>, message: &[u8]) -> [u8; 32] {
        let k_1 = Self::derive_k1(k_v, salt, ctx);
        keyed(&k_1, message)
    }

    /// Begin incremental, single-pass streaming verification of `imprint` under `ctx` (zero allocation).
    pub fn verifier<'a>(&self, ctx: Context<'_>, imprint: ImprintRef<'a>) -> Verifier<'a> {
        backend::ensure_init();
        let p = self.public_key();
        let k_v = self.derive_kv(&p);
        let k_1 = Self::derive_k1(&k_v, imprint.salt(), ctx);
        Verifier { id: *self, p, k_v, imprint, hasher: backend::new_keyed_stream(&k_1), total_bytes: 0, overflowed: false }
    }

    #[inline(never)]
    fn verify_with_mu(&self, p: &[u8; 32], k_v: &[u8; 32], mu: &[u8; 32], imprint: ImprintRef<'_>) -> Result<(), InvalidImprint> {
        let root = self.root();

        let mut subset_in = [0u8; 64];
        subset_in[0] = PID;
        subset_in[1] = DomainTag::HSubset as u8;
        subset_in[32..64].copy_from_slice(mu);
        let x = keyed(k_v, &subset_in);
        let j = u64::from_le_bytes(x[..8].try_into().unwrap()) & HYPER_MASK;

        let engine = backend::KeyedEngine::new(p);
        let val0 = fors_verify(&engine, j, &x, imprint.fors());
        let node = verify_hypertree(&engine, j, val0, imprint);

        if constant_time_eq::constant_time_eq_16(&node, &root) { Ok(()) } else { Err(InvalidImprint) }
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
    k_v: [u8; 32],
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
        self.id.verify_with_mu(&self.p, &self.k_v, &mu, self.imprint).map_err(|_| StreamVerifyError::InvalidImprint)
    }
}

#[inline(never)]
fn fors_verify(engine: &backend::KeyedEngine, j: u64, x: &[u8; 32], fors_sig: &[u8; FORS_SECTION_LEN]) -> [u8; N] {
    let indices = extract_fors_indices(x);

    // 1. Batch all 12 `FORS_LEAF` hashes via direct-load `Packed<32>` (scoped so `b32` does not
    //    overlap `b48` on stack).
    let mut cur = [[0u8; N]; FORS_K];
    {
        let leaf_pfx = domain_prefix12(DomainTag::ForsLeaf, 0, 0, j);
        let mut b32 = [[0u8; 32]; FORS_K];
        for (r, &x_r) in indices.iter().enumerate() {
            let g = u32::try_from(r * FORS_T + usize::from(x_r)).unwrap();
            let rec_off = r * FORS_RECORD_LEN;
            b32[r][..12].copy_from_slice(&leaf_pfx);
            b32[r][12..16].copy_from_slice(&g.to_le_bytes());
            b32[r][16..32].copy_from_slice(&fors_sig[rec_off..rec_off + N]);
        }
        engine.hash_many_32(&b32, &mut cur);
    }

    // 2. Climb all 12 levels across all 12 trees in 12 stack-batched `Packed<48>` waves.
    let node_pfx = domain_prefix12(DomainTag::Node, FORS_LAYER_BYTE, 0, j);
    let mut b48 = [[0u8; 48]; FORS_K];
    for slot in &mut b48 {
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
            let dst = &mut b48[r];
            dst[3] = h_u8;
            dst[12..16].copy_from_slice(&u.to_le_bytes());
            if ((g >> h) & 1) == 0 {
                dst[16..32].copy_from_slice(&src[r]);
                dst[32..48].copy_from_slice(sib);
            } else {
                dst[16..32].copy_from_slice(sib);
                dst[32..48].copy_from_slice(&src[r]);
            }
        }
        if (h & 1) == 0 {
            engine.hash_many_48(&b48, &mut next);
        } else {
            engine.hash_many_48(&b48, &mut cur);
        }
    }

    // 3. Fold 12 -> 6 -> 3 -> 2 -> 1 (odd promotion at h = 2) via 11 calls to `0A H_COMMIT_NODE`.
    let mut buf_b = [[0u8; N]; FORS_K / 2];
    let mut buf_a = [[0u8; N]; FORS_K / 4];
    engine.hash_pairs_16(DomainTag::HCommitNode, 0, 0, j, &cur, &mut buf_b);
    engine.hash_pairs_16(DomainTag::HCommitNode, 0, 1, j, &buf_b, &mut buf_a);
    let mut h_buf = [0u8; 48];
    h_buf[..12].copy_from_slice(&domain_prefix12(DomainTag::HCommitNode, 0, 2, j));
    h_buf[16..32].copy_from_slice(&buf_a[0]);
    h_buf[32..48].copy_from_slice(&buf_a[1]);
    let h2 = engine.hash_short_n(&h_buf);
    h_buf[3] = 3;
    h_buf[16..32].copy_from_slice(&h2);
    h_buf[32..48].copy_from_slice(&buf_a[2]);
    engine.hash_short_n(&h_buf)
}

#[cfg(any(not(target_pointer_width = "64"), test))]
#[inline(never)]
fn encode_wots_peel_compact(y: &[u8; N]) -> [u8; WOTS_LEN] {
    let mut row = [0u128; HC16_S_LEN];
    fill_hc16_row35(&mut row);
    let mut r = u128::from_le_bytes(*y);
    let mut s_rem = WOTS_SIGMA;
    let mut v = [0u8; WOTS_LEN];

    for (c, dst) in v[..WOTS_LEN - 1].iter_mut().enumerate() {
        if s_rem == 0 {
            assert!(r == 0);
            return v;
        }
        let max_d = s_rem.min(usize::from(WOTS_STEPS));
        let mut chosen = None;
        for d in 0..=max_d {
            let cnt = row[s_rem - d];
            if r < cnt {
                chosen = Some(d);
                break;
            }
            r -= cnt;
        }
        let d = chosen.expect("HC16 rank within slice bound");
        *dst = u8::try_from(d).unwrap();
        s_rem -= d;

        if c + 1 == WOTS_LEN - 1 || s_rem == 0 {
            continue;
        }

        let mut prev = 0u128;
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

    assert!(s_rem <= usize::from(WOTS_STEPS) && r == 0, "HC16 final digit invariant violated");
    v[WOTS_LEN - 1] = u8::try_from(s_rem).unwrap();
    v
}

#[inline(never)]
fn verify_hypertree(engine: &backend::KeyedEngine, j: u64, mut node: [u8; N], imprint: ImprintRef<'_>) -> [u8; N] {
    #[cfg(target_pointer_width = "64")]
    {
        // Compute HC16 Row-35 once on the stack (disjoint from `fors_verify`'s frame) and reuse it
        // across all 5 hypertree layers.
        let mut row35 = [0u128; HC16_S_LEN];
        fill_hc16_row35(&mut row35);
        for layer in 0..HT_LAYERS {
            let h_l = if layer == HT_LAYERS - 1 { HT_TOP_HEIGHT } else { HT_LOW_HEIGHT };
            let shift = layer * HT_LOW_HEIGHT;
            let global_idx = j >> shift;
            let digits = encode_wots_peel_from_row35(&row35, &node);
            node = verify_layer(engine, u8::try_from(layer).unwrap(), h_l, global_idx, &digits, imprint.layer(layer));
        }
        node
    }
    #[cfg(not(target_pointer_width = "64"))]
    {
        // Single-buffer stack-minimal path on 32-bit targets (Cortex-M / WASM): keeps peak stack
        // at ~3.3 KiB (one `row35` buffer alive at a time, disjoint from `verify_layer`).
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

    // Fold 36 -> 18 -> 9 -> 5 -> 3 -> 2 -> 1 (odd promotion at h = 2, 3, 4) via `08 WOTS_OTK_NODE`.
    let mut buf_a = [[0u8; N]; WOTS_LEN / 2];
    let mut buf_b = [[0u8; N]; WOTS_LEN / 4];
    engine.hash_pairs_16(DomainTag::WotsOtkNode, layer, 0, global_idx, &nodes, &mut buf_a);
    engine.hash_pairs_16(DomainTag::WotsOtkNode, layer, 1, global_idx, &buf_a, &mut buf_b);
    engine.hash_pairs_16(DomainTag::WotsOtkNode, layer, 2, global_idx, &buf_b[..8], &mut buf_a[..4]);
    buf_a[4] = buf_b[8];
    engine.hash_pairs_16(DomainTag::WotsOtkNode, layer, 3, global_idx, &buf_a[..4], &mut buf_b[..2]);
    buf_b[2] = buf_a[4];
    let mut b48 = [0u8; 48];
    b48[..12].copy_from_slice(&domain_prefix12(DomainTag::WotsOtkNode, layer, 4, global_idx));
    b48[16..32].copy_from_slice(&buf_b[0]);
    b48[32..48].copy_from_slice(&buf_b[1]);
    let h4 = engine.hash_short_n(&b48);
    b48[3] = 5;
    b48[16..32].copy_from_slice(&h4);
    b48[32..48].copy_from_slice(&buf_b[2]);
    let mut cur = engine.hash_short_n(&b48);

    // Climb h_l Merkle levels via `09 NODE`, pre-filling the constant 12-byte domain prefix once.
    let tree = global_idx >> h_l;
    let local = usize::try_from(global_idx & ((1u64 << h_l) - 1)).unwrap();
    let sibs = &layer_sig[WOTS_LEN * N..];
    b48[..12].copy_from_slice(&domain_prefix12(DomainTag::Node, layer, 0, tree));
    for h in 0..h_l {
        let sib = &sibs[h * N..(h + 1) * N];
        let u = u32::try_from(local >> (h + 1)).unwrap();
        b48[3] = u8::try_from(h).unwrap();
        b48[12..16].copy_from_slice(&u.to_le_bytes());
        if ((local >> h) & 1) == 0 {
            b48[16..32].copy_from_slice(&cur);
            b48[32..48].copy_from_slice(sib);
        } else {
            b48[16..32].copy_from_slice(sib);
            b48[32..48].copy_from_slice(&cur);
        }
        cur = engine.hash_short_n(&b48);
    }
    cur
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_wots_peel(y: &[u8; N]) -> [u8; WOTS_LEN] {
        let mut row35 = [0u128; HC16_S_LEN];
        fill_hc16_row35(&mut row35);
        encode_wots_peel_from_row35(&row35, y)
    }

    #[test]
    fn hc16_peel_matches_spec_section_6_3_vectors_and_bounds() {
        let mut row35 = [0u128; HC16_S_LEN];
        fill_hc16_row35(&mut row35);
        // Exact Row-35 tail entry T[35, 169] (`BLINCS_SPEC.pdf` §6.3)
        let t35_169 = row35[WOTS_SIGMA].to_le_bytes();
        assert_eq!(t35_169, [0x34, 0xd8, 0x71, 0xd3, 0x75, 0x55, 0xe2, 0x93, 0x20, 0xb2, 0x9c, 0x34, 0x68, 0xaf, 0x8a, 0x26]);

        // Vector 1: y = 00..00 -> [0]*24 + [4] + [15]*11
        let v_zero = encode_wots_peel_from_row35(&row35, &[0x00u8; N]);
        let mut want_zero = [0u8; WOTS_LEN];
        want_zero[24] = 4;
        want_zero[25..].fill(15);
        assert_eq!(v_zero, want_zero);
        assert_eq!(encode_wots_peel_compact(&[0x00u8; N]), want_zero);

        // Vector 2: y = ff..ff (2^128 - 1, exercises upper boundary of T[36, 169] >= 2^128)
        let v_ff = encode_wots_peel_from_row35(&row35, &[0xffu8; N]);
        assert_eq!(v_ff, [14, 1, 7, 5, 2, 4, 1, 1, 1, 2, 1, 13, 8, 3, 8, 8, 1, 5, 6, 7, 1, 13, 3, 11, 0, 6, 1, 0, 1, 12, 8, 0, 10, 0, 0, 5]);
        assert_eq!(encode_wots_peel_compact(&[0xffu8; N]), v_ff);

        // Vector 3: non-palindromic A = 00 01 .. 0f
        let y_a: [u8; N] = core::array::from_fn(|i| u8::try_from(i).unwrap());
        let v_a = encode_wots_peel(&y_a);
        assert_eq!(v_a, [0, 3, 1, 2, 10, 14, 2, 10, 4, 1, 13, 7, 10, 1, 1, 0, 0, 4, 3, 7, 4, 11, 1, 4, 2, 6, 2, 3, 4, 1, 4, 13, 1, 12, 0, 8]);
        assert_eq!(encode_wots_peel_compact(&y_a), v_a);

        // Pin exact checked-arithmetic DP grid bounds justifying wrapping arithmetic and m=16 narrowing:
        // max T[35, s] < 2^126, max T[17, s] <= u64::MAX, sum_{d=0..=14} T[35, 169-d] >= 2^128, and
        // `fill_hc16_row35` matches checked DP entry-for-entry across all s in 0..=169.
        let mut ref_prev = [0u128; HC16_S_LEN];
        let mut ref_cur = [0u128; HC16_S_LEN];
        ref_prev[0] = 1;
        for m in 1..WOTS_LEN {
            for s in 0..HC16_S_LEN {
                let mut acc = 0u128;
                for d in 0..=s.min(usize::from(WOTS_STEPS)) {
                    acc = acc.checked_add(ref_prev[s - d]).unwrap();
                }
                ref_cur[s] = acc;
            }
            if m == 16 {
                for &val in &ref_cur {
                    assert!(val < (1u128 << 60));
                }
            }
            if m == 17 {
                for &val in &ref_cur {
                    assert!(val <= u128::from(u64::MAX));
                }
            }
            ref_prev = ref_cur;
        }
        assert_eq!(row35, ref_prev);
        for &val in &row35 {
            assert!(val < (1u128 << 126));
        }
        let mut sum15 = 0u128;
        let mut carry15 = 0u32;
        for d in 0..15 {
            let (s, c) = sum15.overflowing_add(row35[WOTS_SIGMA - d]);
            sum15 = s;
            carry15 += u32::from(c);
        }
        assert!(carry15 > 0);

        // Sum == 169 and digits in 0..=15 across 256 deterministic digests, reusing `row35`.
        backend::ensure_init();
        for idx in 0u32..256 {
            let h = backend::hash_plain(&idx.to_le_bytes());
            let y: [u8; N] = h[..N].try_into().unwrap();
            let digits = encode_wots_peel_from_row35(&row35, &y);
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
        unique_max[29] = 15;
        let mixed: [u8; WOTS_LEN] = core::array::from_fn(|i| u8::try_from((i * 7 + 3) % 16).unwrap());

        let chain_pfx = domain_prefix12(DomainTag::ChainStep, layer, 0, global_idx);
        for digits in [[0u8; WOTS_LEN], single_nz, unique_max, [7u8; WOTS_LEN], mixed] {
            let mut got = [[0u8; N]; WOTS_LEN];
            engine.verify_wots_chains(layer, global_idx, &digits, &layer_sig, &mut got);

            let mut want = [[0u8; N]; WOTS_LEN];
            let mut b32 = [0u8; 32];
            b32[..12].copy_from_slice(&chain_pfx);
            for (c, &v_c) in digits.iter().enumerate() {
                let mut cur = [0u8; N];
                cur.copy_from_slice(&layer_sig[c * N..(c + 1) * N]);
                b32[3] = u8::try_from(c).unwrap();
                let start = WOTS_STEPS - v_c;
                for pos in start..WOTS_STEPS {
                    b32[12..16].copy_from_slice(&u32::from(pos).to_le_bytes());
                    b32[16..32].copy_from_slice(&cur);
                    cur = first_n(&keyed(&p, &b32));
                }
                want[c] = cur;
            }
            assert_eq!(got, want);
        }

        // Packed 32-byte and 48-byte batch parity across `1..=FORS_K` (`N = 12`).
        let msgs32: [[u8; 32]; FORS_K] = core::array::from_fn(|i| core::array::from_fn(|j| u8::try_from((i * 29 + j * 7 + 3) & 0xFF).unwrap()));
        let msgs48: [[u8; 48]; FORS_K] = core::array::from_fn(|i| core::array::from_fn(|j| u8::try_from((i * 31 + j * 11 + 5) & 0xFF).unwrap()));
        for count in 1..=FORS_K {
            let mut got32 = [[0u8; N]; FORS_K];
            let mut got48 = [[0u8; N]; FORS_K];
            engine.hash_many_32(&msgs32[..count], &mut got32[..count]);
            engine.hash_many_48(&msgs48[..count], &mut got48[..count]);
            for i in 0..count {
                assert_eq!(got32[i], first_n(&keyed(&p, &msgs32[i])));
                assert_eq!(got48[i], first_n(&keyed(&p, &msgs48[i])));
                assert_eq!(engine.hash_short_n(&msgs32[i]), got32[i]);
                assert_eq!(engine.hash_short_n(&msgs48[i]), got48[i]);
            }
        }

        // Every pair count 1..=WOTS_LEN / 2 (including odd-promotion boundaries and count == 1).
        let children: [[u8; N]; WOTS_LEN] = core::array::from_fn(|i| core::array::from_fn(|j| u8::try_from((i * 19 + j * 5 + 1) & 0xFF).unwrap()));
        let pair_pfx = domain_prefix12(DomainTag::WotsOtkNode, layer, 2, global_idx);
        for parents_len in 1..=(WOTS_LEN / 2) {
            let mut got = [[0u8; N]; WOTS_LEN / 2];
            engine.hash_pairs_16(DomainTag::WotsOtkNode, layer, 2, global_idx, &children[..parents_len * 2], &mut got[..parents_len]);
            let mut b48 = [0u8; 48];
            b48[..12].copy_from_slice(&pair_pfx);
            for u in 0..parents_len {
                b48[12..16].copy_from_slice(&u32::try_from(u).unwrap().to_le_bytes());
                b48[16..32].copy_from_slice(&children[2 * u]);
                b48[32..48].copy_from_slice(&children[2 * u + 1]);
                assert_eq!(got[u], first_n(&keyed(&p, &b48)));
            }
        }
    }
}
