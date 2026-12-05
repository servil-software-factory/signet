//! Standalone `#![no_std]`, zero-allocation, zero-ROM-table verifier for
//! **`BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14`** (`BLINCS-160`, `PID = 0x5A`) signatures (`13,232` bytes).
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
//! `thumbv7em-none-eabihf` — with zero static ROM tables (deriving the 6,504-byte
//! `T[51, 0..=270]` Hypercube row in-place on the stack and peeling rows per `BLINCS160_SPEC.pdf`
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

/// Permanent suite identifier (`BLINCS160_SPEC.pdf`, `PID = 0x5A`, `2^40` budget).
pub const SUITE_NAME: &str = "BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14";
/// Single-byte protocol identifier (`PID = 0x5A`).
pub const PID: u8 = 0x5A;
/// Byte length of a [`SignetId`] wire encoding (`48` bytes: `pk_seed || root`).
pub const SIGNET_ID_LEN: usize = 48;
/// Byte length of the normative fixed-width application context (`ctx32`: `32` bytes).
pub const CTX32_LEN: usize = 32;
/// Byte length of a `BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14` signature (`13,232` bytes).
pub const IMPRINT_LEN: usize = 13_232;
/// Maximum byte length of a variable-length [`Context`] label (`255` bytes).
pub const MAX_CONTEXT_LEN: usize = 255;

const N: usize = 24;
const SALT_LEN: usize = 32;
const HT_LAYERS: usize = 5;
const HT_LOW_LAYERS: usize = 4;
const HT_LOW_HEIGHT: usize = 7;
const HT_TOP_HEIGHT: usize = 14;
const HYPER_BITS: usize = HT_LOW_LAYERS * HT_LOW_HEIGHT + HT_TOP_HEIGHT;
const HYPER_MASK: u64 = (1u64 << HYPER_BITS) - 1;

const WOTS_W: usize = 16;
const WOTS_STEPS: u8 = 15;
const WOTS_LEN: usize = 52;
const WOTS_SIGMA: usize = 270;
const HC16_S_LEN: usize = WOTS_SIGMA + 1;

const FORS_K: usize = 19;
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
    assert!(N == 24 && SIGNET_ID_LEN == 48 && WOTS_W == 16 && WOTS_LEN == 52 && WOTS_STEPS == 15 && WOTS_SIGMA == 270);
    assert!(
        HYPER_BITS == 42 && FORS_K == 19 && FORS_A == 12 && FORS_A.is_multiple_of(2) && FORS_T == 4_096 && FORS_RECORD_LEN == 312 && FORS_SECTION_LEN == 5_928
    );
    assert!(HT_LOW_LAYER_LEN == 1_416 && HT_TOP_LAYER_LEN == 1_584);
    assert!(WIRE_KJ_OFF == 32 && WIRE_FORS_OFF == 56 && WIRE_HT_OFF == 5_984 && WIRE_HT_TOP_OFF == 11_648);
    assert!(WIRE_HT_TOP_OFF + HT_TOP_LAYER_LEN == IMPRINT_LEN);
};

// Public verifier variable-length context KDF (`BLINCS160_SPEC.pdf` §1).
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

#[inline]
fn first_n(full: &[u8; 32]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&full[..N]);
    out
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
    use super::{DomainTag, FORS_K, N, WOTS_LEN, WOTS_STEPS, domain_prefix12, first_n};
    use blake3_servil_core::{
        Mode, convenience,
        throughput::{Batch, Block, TreeHasher},
    };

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
        pub(super) fn hash_many_40(&self, msgs: &[[u8; 40]], out: &mut [[u8; N]]) {
            assert_eq!(msgs.len(), out.len());
            assert!(msgs.len() <= FORS_K);
            let mut blocks = [Block([0u8; 64]); FORS_K];
            let mut out32 = [[0u8; 32]; FORS_K];
            let count = msgs.len();
            for (blk, msg) in blocks[..count].iter_mut().zip(msgs.iter()) {
                blk.0[..40].copy_from_slice(msg);
            }
            let batch = Batch::from_blocks_with(&mut blocks[..count], 40, |_, _| {});
            self.0.hash_many(&batch, &mut out32[..count]);
            for (dst, src) in out.iter_mut().zip(out32[..count].iter()) {
                *dst = first_n(src);
            }
        }

        #[inline(never)]
        pub(super) fn hash_many_64(&self, msgs: &[[u8; 64]], out: &mut [[u8; N]]) {
            assert_eq!(msgs.len(), out.len());
            assert!(msgs.len() <= FORS_K);
            let mut blocks = [Block([0u8; 64]); FORS_K];
            let mut out32 = [[0u8; 32]; FORS_K];
            let count = msgs.len();
            for (blk, msg) in blocks[..count].iter_mut().zip(msgs.iter()) {
                blk.0 = *msg;
            }
            let batch = Batch::from_blocks(&blocks[..count], 64);
            self.0.hash_many(&batch, &mut out32[..count]);
            for (dst, src) in out.iter_mut().zip(out32[..count].iter()) {
                *dst = first_n(src);
            }
        }

        // Contract (`blake3-servil-core`): `Batch::from_blocks(&blocks[..count], 64)` hashes each
        // full 64-byte block `header(16) || left(24) || right(24)` independently under `Mode::Keyed(p)`.
        #[inline(never)]
        pub(super) fn hash_pairs_24(&self, tag: DomainTag, layer: u8, h: u8, index: u64, children: &[[u8; N]], parents: &mut [[u8; N]]) {
            let count = parents.len();
            let pfx = domain_prefix12(tag, layer, h, index);
            let mut blocks = [Block([0u8; 64]); WOTS_LEN / 2];
            let mut out32 = [[0u8; 32]; WOTS_LEN / 2];
            for (u, blk) in blocks[..count].iter_mut().enumerate() {
                blk.0[..12].copy_from_slice(&pfx);
                blk.0[12..16].copy_from_slice(&u32::try_from(u).unwrap().to_le_bytes());
                blk.0[16..40].copy_from_slice(&children[2 * u]);
                blk.0[40..64].copy_from_slice(&children[2 * u + 1]);
            }
            let batch = Batch::from_blocks(&blocks[..count], 64);
            self.0.hash_many(&batch, &mut out32[..count]);
            for (dst, src) in parents.iter_mut().zip(out32[..count].iter()) {
                *dst = first_n(src);
            }
        }

        // Contract (`blake3-servil-core`): `Batch::from_blocks_with(&mut blocks[..active], 40, |_, _| {})`
        // zeroes trailing padding bytes `40..64` (preserving `0..40`) and hashes each 40-byte message
        // independently under `Mode::Keyed(p)`. Bounded to 32-lane waves (`~3.4 KiB` stack).
        #[inline(never)]
        pub(super) fn verify_wots_chains(&self, layer: u8, global_idx: u64, digits: &[u8; WOTS_LEN], layer_sig: &[u8], out: &mut [[u8; N]; WOTS_LEN]) {
            const WAVE_MAX: usize = 32;
            let pfx = domain_prefix12(DomainTag::ChainStep, layer, 0, global_idx);
            let mut blocks = [Block([0u8; 64]); WAVE_MAX];
            let mut active_idx = [0usize; WAVE_MAX];
            let mut active_rem = [0u32; WAVE_MAX];
            let mut out32 = [[0u8; 32]; WAVE_MAX];

            let mut base = 0usize;
            while base < WOTS_LEN {
                let end = (base + WAVE_MAX).min(WOTS_LEN);
                let mut active = 0usize;
                for c in base..end {
                    let v_c = digits[c];
                    let state = &layer_sig[c * N..(c + 1) * N];
                    if v_c == 0 {
                        out[c].copy_from_slice(state);
                    } else {
                        let start = u32::from(WOTS_STEPS - v_c);
                        let dst = &mut blocks[active].0;
                        dst[..12].copy_from_slice(&pfx);
                        dst[3] = u8::try_from(c).unwrap();
                        dst[12..16].copy_from_slice(&start.to_le_bytes());
                        dst[16..40].copy_from_slice(state);
                        dst[40..64].fill(0);
                        active_idx[active] = c;
                        active_rem[active] = u32::from(v_c);
                        active += 1;
                    }
                }

                while active > 0 {
                    if active == 1 {
                        let c = active_idx[0];
                        let mut b = blocks[0].0;
                        let mut rem = active_rem[0];
                        while rem > 0 {
                            let digest = self.hash_short_n(&b[..40]);
                            rem -= 1;
                            if rem > 0 {
                                let next_pos = u32::from_le_bytes(b[12..16].try_into().unwrap()) + 1;
                                b[12..16].copy_from_slice(&next_pos.to_le_bytes());
                                b[16..40].copy_from_slice(&digest);
                            } else {
                                out[c] = digest;
                            }
                        }
                        break;
                    }
                    let batch = Batch::from_blocks_with(&mut blocks[..active], 40, |_, _| {});
                    self.0.hash_many(&batch, &mut out32[..active]);
                    let mut next_active = 0usize;
                    for k in 0..active {
                        let rem = active_rem[k] - 1;
                        if rem == 0 {
                            out[active_idx[k]].copy_from_slice(&out32[k][..N]);
                        } else {
                            if next_active != k {
                                blocks[next_active] = blocks[k];
                            }
                            let blk = &mut blocks[next_active].0;
                            let next_pos = u32::from_le_bytes(blk[12..16].try_into().unwrap()) + 1;
                            blk[12..16].copy_from_slice(&next_pos.to_le_bytes());
                            blk[16..40].copy_from_slice(&out32[k][..N]);
                            active_idx[next_active] = active_idx[k];
                            active_rem[next_active] = rem;
                            next_active += 1;
                        }
                    }
                    active = next_active;
                }
                base = end;
            }
        }
    }

    #[cfg(test)]
    pub(super) fn hash_plain(data: &[u8]) -> [u8; 32] {
        *convenience::hash(data).as_bytes()
    }

    #[cfg(test)]
    pub(super) fn new_plain_stream() -> StreamHasher {
        convenience::Hasher::new(Mode::Plain, None)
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
        pub(super) fn hash_many_40(&self, msgs: &[[u8; 40]], out: &mut [[u8; N]]) {
            assert_eq!(msgs.len(), out.len());
            for (msg, dst) in msgs.iter().zip(out.iter_mut()) {
                *dst = self.hash_short_n(msg);
            }
        }

        #[inline(never)]
        pub(super) fn hash_many_64(&self, msgs: &[[u8; 64]], out: &mut [[u8; N]]) {
            assert_eq!(msgs.len(), out.len());
            for (msg, dst) in msgs.iter().zip(out.iter_mut()) {
                *dst = self.hash_short_n(msg);
            }
        }

        #[inline(never)]
        pub(super) fn hash_pairs_24(&self, tag: DomainTag, layer: u8, h: u8, index: u64, children: &[[u8; N]], parents: &mut [[u8; N]]) {
            let pfx = domain_prefix12(tag, layer, h, index);
            let mut b64 = [0u8; 64];
            b64[..12].copy_from_slice(&pfx);
            for (u, dst) in parents.iter_mut().enumerate() {
                b64[12..16].copy_from_slice(&u32::try_from(u).unwrap().to_le_bytes());
                b64[16..40].copy_from_slice(&children[2 * u]);
                b64[40..64].copy_from_slice(&children[2 * u + 1]);
                *dst = self.hash_short_n(&b64);
            }
        }

        #[inline(never)]
        pub(super) fn verify_wots_chains(&self, layer: u8, global_idx: u64, digits: &[u8; WOTS_LEN], layer_sig: &[u8], out: &mut [[u8; N]; WOTS_LEN]) {
            let pfx = domain_prefix12(DomainTag::ChainStep, layer, 0, global_idx);
            let mut b40 = [0u8; 40];
            b40[..12].copy_from_slice(&pfx);
            for (c, &v_c) in digits.iter().enumerate() {
                let mut cur = [0u8; N];
                cur.copy_from_slice(&layer_sig[c * N..(c + 1) * N]);
                b40[3] = u8::try_from(c).unwrap();
                let start = WOTS_STEPS - v_c;
                for pos in start..WOTS_STEPS {
                    b40[12..16].copy_from_slice(&u32::from(pos).to_le_bytes());
                    b40[16..40].copy_from_slice(&cur);
                    cur = self.hash_short_n(&b40);
                }
                out[c] = cur;
            }
        }
    }

    #[cfg(test)]
    pub(super) fn hash_plain(data: &[u8]) -> [u8; 32] {
        *blake3::hash(data).as_bytes()
    }

    #[cfg(test)]
    pub(super) fn new_plain_stream() -> StreamHasher {
        blake3::Hasher::new()
    }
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

/// Exact 192-bit unsigned integer (`3 × u64`, 24 B exact, zero alignment padding, add/sub/cmp only -> zero mul/div
/// intrinsics for freestanding WASM).
#[derive(Clone, Copy, PartialEq, Eq)]
struct U192([u64; 3]);

impl U192 {
    const ZERO: Self = Self([0; 3]);
    const ONE: Self = Self([1, 0, 0]);

    #[inline]
    fn from_le_bytes(y: &[u8; N]) -> Self {
        Self([
            u64::from_le_bytes([y[0], y[1], y[2], y[3], y[4], y[5], y[6], y[7]]),
            u64::from_le_bytes([y[8], y[9], y[10], y[11], y[12], y[13], y[14], y[15]]),
            u64::from_le_bytes([y[16], y[17], y[18], y[19], y[20], y[21], y[22], y[23]]),
        ])
    }

    #[cfg(test)]
    #[inline]
    fn to_le_bytes(self) -> [u8; N] {
        let mut out = [0u8; N];
        out[0..8].copy_from_slice(&self.0[0].to_le_bytes());
        out[8..16].copy_from_slice(&self.0[1].to_le_bytes());
        out[16..24].copy_from_slice(&self.0[2].to_le_bytes());
        out
    }

    #[cfg(any(target_pointer_width = "64", test))]
    #[inline]
    fn low_u128(self) -> u128 {
        u128::from(self.0[0]) | (u128::from(self.0[1]) << 64)
    }

    #[inline]
    fn lt(self, rhs: Self) -> bool {
        self.0[2] < rhs.0[2] || (self.0[2] == rhs.0[2] && (self.0[1] < rhs.0[1] || (self.0[1] == rhs.0[1] && self.0[0] < rhs.0[0])))
    }

    #[inline]
    fn overflowing_add(self, rhs: Self) -> (Self, bool) {
        let (w0, c0) = self.0[0].overflowing_add(rhs.0[0]);
        let (w1a, c1a) = self.0[1].overflowing_add(rhs.0[1]);
        let (w1, c1b) = w1a.overflowing_add(u64::from(c0));
        let (w2a, c2a) = self.0[2].overflowing_add(rhs.0[2]);
        let (w2, c2b) = w2a.overflowing_add(u64::from(c1a || c1b));
        (Self([w0, w1, w2]), c2a || c2b)
    }

    #[inline]
    fn wrapping_add(self, rhs: Self) -> Self {
        let (out, _) = self.overflowing_add(rhs);
        out
    }

    #[inline]
    fn wrapping_sub(self, rhs: Self) -> Self {
        let (w0, b0) = self.0[0].overflowing_sub(rhs.0[0]);
        let (w1a, b1a) = self.0[1].overflowing_sub(rhs.0[1]);
        let (w1, b1b) = w1a.overflowing_sub(u64::from(b0));
        let w2 = self.0[2].wrapping_sub(rhs.0[2]).wrapping_sub(u64::from(b1a || b1b));
        Self([w0, w1, w2])
    }

    #[inline]
    fn sub_exact(self, rhs: Self) -> Self {
        let (w0, b0) = self.0[0].overflowing_sub(rhs.0[0]);
        let (w1a, b1a) = self.0[1].overflowing_sub(rhs.0[1]);
        let (w1, b1b) = w1a.overflowing_sub(u64::from(b0));
        let (w2a, b2a) = self.0[2].overflowing_sub(rhs.0[2]);
        let (w2, b2b) = w2a.overflowing_sub(u64::from(b1a || b1b));
        assert!(!b2a && !b2b, "U192 subtraction underflow");
        Self([w0, w1, w2])
    }
}

/// Compute `T[51, 0..=270]` in-place inside a caller-provided stack array (0 B ROM table) and verify
/// the normative bijection invariant `T[52, 270] = sum_{d=0..15} T[51, 270 - d] >= 2^192`.
///
/// For `m <= 51` and `s <= 270`, every entry satisfies `0 <= T[m, s] < 2^190` (verified by a
/// separate checked full-DP test), so wrapping add/sub modulo 2^192 is exact.
#[inline(never)]
fn fill_hc16_row51(row: &mut [U192; HC16_S_LEN]) {
    row.fill(U192::ZERO);
    row[0] = U192::ONE;
    for m in 1..WOTS_LEN {
        let s_hi = (m * usize::from(WOTS_STEPS)).min(WOTS_SIGMA);
        let win_lo = (s_hi + 1).saturating_sub(WOTS_W);
        let mut running = U192::ZERO;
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
    assert!(row[0] == U192::ONE, "HC16 row[0] invariant violated");
    let mut acc = U192::ZERO;
    let mut overflow_hi = false;
    for &cnt in &row[WOTS_SIGMA - usize::from(WOTS_STEPS)..=WOTS_SIGMA] {
        let (sum, carry) = acc.overflowing_add(cnt);
        acc = sum;
        overflow_hi |= carry;
    }
    assert!(overflow_hi, "HC16 invariant T[52, 270] >= 2^192 violated");
}

/// Hypercube constant-sum unranking via 3-tier narrowing inverse-recurrence peel (`BLINCS160_SPEC.pdf` §3.2)
/// seeded from a precomputed `T[51, 0..=270]` row (`6,504 B`) reused across all 5 hypertree layers.
/// Phase 1 (`U192`, `6,504 B`) runs inside its own block and drops before Phase 3 (`u64`, `2,168 B`),
/// keeping the combined peel + caller frame well under `20 KiB` (`< 128 KiB` stack budget):
/// - `c = 0..19` (`m = 51..=33`): `U192` wrapping peel (`T[51, s] < 2^190`)
/// - `c = 19..36` (`m = 32..=16`): `u128` wrapping peel (`T[33, s] < 2^126` narrows `r` & `row`)
/// - `c = 36..51` (`m = 15..=1`): `u64` wrapping peel (`T[16, s] < 2^59` narrows `r` & `row`)
#[cfg(any(target_pointer_width = "64", test))]
#[inline(never)]
fn encode_wots_peel_from_row51(row51: &[U192; HC16_S_LEN], y: &[u8; N]) -> [u8; WOTS_LEN] {
    let mut s_rem = WOTS_SIGMA;
    let mut v = [0u8; WOTS_LEN];
    let mut row128 = [0u128; HC16_S_LEN];
    let mut r128: u128;

    // Phase 1: c = 0..19 (m = 51..=33) in U192, then narrow row m = 32 into `row128` and drop `row`.
    {
        let mut row = *row51;
        let mut r = U192::from_le_bytes(y);
        for dst in &mut v[..19] {
            if s_rem == 0 {
                assert!(r == U192::ZERO);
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
            if s_rem == 0 {
                continue;
            }

            let mut prev = U192::ZERO;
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

        if s_rem == 0 {
            assert!(r == U192::ZERO);
            return v;
        }
        assert!(row[0] == U192::ONE && r.0[2] == 0, "HC16 narrowing invariant violated at m = 32");
        r128 = r.low_u128();
        for s in 0..=s_rem {
            assert!(row[s].0[2] == 0, "T[32, s] fits u128");
            row128[s] = row[s].low_u128();
        }
    }

    // Phase 2: c = 19..36 (m = 32..=16) in native `u128`.
    for dst in &mut v[19..36] {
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

    // Phase 3: narrow row m = 15 (`T[15, s] < 2^55`) and rank `r128` (`< T[16, s] < 2^59`) to native `u64`.
    if s_rem == 0 {
        assert!(r128 == 0);
        return v;
    }
    assert!(row128[0] == 1, "HC16 narrowing invariant violated at m = 15");
    let mut r64 = u64::try_from(r128).expect("HC16 rank at m = 15 fits u64");
    let mut row64 = [0u64; HC16_S_LEN];
    for s in 0..=s_rem {
        row64[s] = u64::try_from(row128[s]).expect("T[15, s] fits u64");
    }

    for (off, dst) in v[36..51].iter_mut().enumerate() {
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
        if off == 14 || s_rem == 0 {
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
    for pair in 0..9usize {
        let base = pair * 3;
        let b0 = u16::from(x[base]);
        let b1 = u16::from(x[base + 1]);
        let b2 = u16::from(x[base + 2]);
        out[2 * pair] = b0 | ((b1 & 0x0F) << 8);
        out[2 * pair + 1] = (b1 >> 4) | (b2 << 4);
    }
    out[18] = u16::from(x[27]) | ((u16::from(x[28]) & 0x0F) << 8);
    out
}

/// Fold `nodes[..width]` in adjacent ordered pairs under `tag` and `layer`, promoting any
/// trailing unpaired node unchanged (`H_COMMIT_NODE` 20 -> 1 and `WOTS_OTK_NODE` 52 -> 1).
fn fold_odd_promote(engine: &backend::KeyedEngine, tag: DomainTag, layer: u8, index: u64, nodes: &mut [[u8; N]], mut width: usize) -> [u8; N] {
    let mut next = [[0u8; N]; WOTS_LEN / 2];
    let mut h = 0u8;
    while width > 1 {
        let parents = width / 2;
        if parents == 1 {
            let mut b64 = [0u8; 64];
            b64[..12].copy_from_slice(&domain_prefix12(tag, layer, h, index));
            b64[16..40].copy_from_slice(&nodes[0]);
            b64[40..64].copy_from_slice(&nodes[1]);
            nodes[0] = engine.hash_short_n(&b64);
        } else {
            engine.hash_pairs_24(tag, layer, h, index, &nodes[..parents * 2], &mut next[..parents]);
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
/// [`Context::from_ctx32`] under the same key (`BLINCS160_SPEC.pdf` §1).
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

    /// Wrap a raw 32-byte normative BLINCS-160 `ctx32` directly without hashing (`BLINCS160_SPEC.pdf` §1).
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
        f.write_str("invalid BLINCS-160 imprint")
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
            Self::InvalidImprint => f.write_str("invalid BLINCS-160 imprint"),
        }
    }
}

impl Error for StreamVerifyError {}

/// Zero-copy borrowed reference to a 13,232-byte `BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14` signature.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ImprintRef<'a>(&'a [u8; IMPRINT_LEN]);

impl<'a> ImprintRef<'a> {
    /// Borrow a fixed-length 13,232-byte imprint array.
    pub const fn from_bytes(bytes: &'a [u8; IMPRINT_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrow the underlying 13,232-byte imprint array.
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

/// A publisher's self-certifying 48-byte `BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14` identifier and verifying key (`pk_seed || root`).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignetId([u8; SIGNET_ID_LEN]);

impl SignetId {
    /// Construct a `SignetId` from its 48-byte wire encoding (`pk_seed || root`).
    pub const fn from_bytes(bytes: &[u8; SIGNET_ID_LEN]) -> Self {
        Self(*bytes)
    }

    /// Borrow the raw 48-byte wire encoding (`pk_seed || root`).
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
        let mut buf = [0u8; 40];
        buf[0] = PID;
        buf[1] = DomainTag::KdfVk as u8;
        buf[16..40].copy_from_slice(&self.0[N..]);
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

    /// Verify a 13,232-byte imprint against `ctx` and an in-memory `message` slice (zero allocation).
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
        subset_in[2..8].copy_from_slice(&j.to_le_bytes()[..6]);
        subset_in[8..32].copy_from_slice(k_j);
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

    // 1. Batch all 19 `FORS_LEAF` hashes (40 B -> 24 B) on stack (scoped so `b40` does not overlap `b64`).
    let mut cur = [[0u8; N]; FORS_K];
    {
        let leaf_pfx = domain_prefix12(DomainTag::ForsLeaf, 0, 0, j);
        let mut b40 = [[0u8; 40]; FORS_K];
        for (r, &x_r) in indices.iter().enumerate() {
            let g = u32::try_from(r * FORS_T + usize::from(x_r)).unwrap();
            let rec_off = r * FORS_RECORD_LEN;
            b40[r][..12].copy_from_slice(&leaf_pfx);
            b40[r][12..16].copy_from_slice(&g.to_le_bytes());
            b40[r][16..40].copy_from_slice(&fors_sig[rec_off..rec_off + N]);
        }
        engine.hash_many_40(&b40, &mut cur);
    }

    // 2. Climb all 12 levels across all 19 trees in 12 stack-batched 64 B -> 24 B waves.
    let node_pfx = domain_prefix12(DomainTag::Node, FORS_LAYER_BYTE, 0, j);
    let mut b64 = [[0u8; 64]; FORS_K];
    for slot in &mut b64 {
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
            let dst = &mut b64[r];
            dst[3] = h_u8;
            dst[12..16].copy_from_slice(&u.to_le_bytes());
            if ((g >> h) & 1) == 0 {
                dst[16..40].copy_from_slice(&src[r]);
                dst[40..64].copy_from_slice(sib);
            } else {
                dst[16..40].copy_from_slice(sib);
                dst[40..64].copy_from_slice(&src[r]);
            }
        }
        if (h & 1) == 0 {
            engine.hash_many_64(&b64, &mut next);
        } else {
            engine.hash_many_64(&b64, &mut cur);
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
    let mut row = [U192::ZERO; HC16_S_LEN];
    fill_hc16_row51(&mut row);
    let mut r = U192::from_le_bytes(y);
    let mut s_rem = WOTS_SIGMA;
    let mut v = [0u8; WOTS_LEN];

    for (c, dst) in v[..WOTS_LEN - 1].iter_mut().enumerate() {
        if s_rem == 0 {
            assert!(r == U192::ZERO);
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

        let mut prev = U192::ZERO;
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

    assert!(s_rem <= usize::from(WOTS_STEPS) && r == U192::ZERO, "HC16 final digit invariant violated");
    v[WOTS_LEN - 1] = u8::try_from(s_rem).unwrap();
    v
}

#[inline(never)]
fn verify_hypertree(engine: &backend::KeyedEngine, j: u64, mut node: [u8; N], imprint: ImprintRef<'_>) -> [u8; N] {
    #[cfg(target_pointer_width = "64")]
    {
        let mut row51 = [U192::ZERO; HC16_S_LEN];
        fill_hc16_row51(&mut row51);
        for layer in 0..HT_LAYERS {
            let h_l = if layer == HT_LAYERS - 1 { HT_TOP_HEIGHT } else { HT_LOW_HEIGHT };
            let shift = layer * HT_LOW_HEIGHT;
            let global_idx = j >> shift;
            let digits = encode_wots_peel_from_row51(&row51, &node);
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

    // Fold 52 -> 26 -> 13 -> 7 -> 4 -> 2 -> 1 via `08 WOTS_OTK_NODE`.
    let mut cur = fold_odd_promote(engine, DomainTag::WotsOtkNode, layer, global_idx, &mut nodes, WOTS_LEN);

    // Climb h_l Merkle levels via `09 NODE`, pre-filling the constant 12-byte domain prefix once.
    let tree = global_idx >> h_l;
    let local = usize::try_from(global_idx & ((1u64 << h_l) - 1)).unwrap();
    let sibs = &layer_sig[WOTS_LEN * N..];
    let mut b64 = [0u8; 64];
    b64[..12].copy_from_slice(&domain_prefix12(DomainTag::Node, layer, 0, tree));
    for h in 0..h_l {
        let sib = &sibs[h * N..(h + 1) * N];
        let u = u32::try_from(local >> (h + 1)).unwrap();
        b64[3] = u8::try_from(h).unwrap();
        b64[12..16].copy_from_slice(&u.to_le_bytes());
        if ((local >> h) & 1) == 0 {
            b64[16..40].copy_from_slice(&cur);
            b64[40..64].copy_from_slice(sib);
        } else {
            b64[16..40].copy_from_slice(sib);
            b64[40..64].copy_from_slice(&cur);
        }
        cur = engine.hash_short_n(&b64);
    }
    cur
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_wots_peel(y: &[u8; N]) -> [u8; WOTS_LEN] {
        let mut row51 = [U192::ZERO; HC16_S_LEN];
        fill_hc16_row51(&mut row51);
        let fast = encode_wots_peel_from_row51(&row51, y);
        assert_eq!(fast, encode_wots_peel_compact(y));
        fast
    }

    #[test]
    fn hc16_peel_matches_spec_section_6_3_vectors_and_bounds() {
        backend::ensure_init();
        let mut row51 = [U192::ZERO; HC16_S_LEN];
        fill_hc16_row51(&mut row51);
        // Exact Row-51 full 6,504-byte BLAKE3-256 digest & tail entry T[51, 270] (`BLINCS160_SPEC.pdf` §6.3)
        let mut h_row = backend::new_plain_stream();
        for entry in &row51 {
            h_row.update(&entry.to_le_bytes());
        }
        assert_eq!(
            h_row.finalize().as_bytes(),
            &[
                0x00, 0x0f, 0xe6, 0x8e, 0x8f, 0x64, 0x78, 0xe4, 0xa5, 0xb2, 0xd1, 0x44, 0x79, 0x65, 0x8d, 0x6a, 0x6b, 0xa8, 0x3d, 0xc5, 0xd2, 0x2e, 0xd2, 0x5d,
                0x3a, 0x7b, 0x97, 0x84, 0xf4, 0xc0, 0xf3, 0xe2,
            ]
        );
        let t51_270 = row51[WOTS_SIGMA].to_le_bytes();
        assert_eq!(
            t51_270,
            [0x40, 0x99, 0x78, 0x57, 0xd8, 0x9e, 0xe4, 0xd3, 0x53, 0x1d, 0x8f, 0x9a, 0x8c, 0x54, 0x88, 0x2d, 0x1c, 0x8c, 0x7e, 0x86, 0x68, 0x4e, 0x6e, 0x22,]
        );

        // Pin checked full-DP bounds justifying wrapping arithmetic and m=32 / m=15 narrowing.
        let mut ref_prev = [U192::ZERO; HC16_S_LEN];
        let mut ref_cur = [U192::ZERO; HC16_S_LEN];
        ref_prev[0] = U192::ONE;
        for m in 1..WOTS_LEN {
            for s in 0..HC16_S_LEN {
                let mut acc = U192::ZERO;
                for d in 0..=s.min(usize::from(WOTS_STEPS)) {
                    let (sum, carry) = acc.overflowing_add(ref_prev[s - d]);
                    assert!(!carry);
                    acc = sum;
                }
                ref_cur[s] = acc;
            }
            if m == 15 || m == 16 {
                for &val in &ref_cur {
                    assert!(val.0[2] == 0 && val.0[1] == 0);
                }
            }
            if m == 32 || m == 33 {
                for &val in &ref_cur {
                    assert!(val.0[2] == 0);
                }
            }
            ref_prev = ref_cur;
        }
        assert!(row51 == ref_prev);
        for &val in &row51 {
            assert!(val.0[2] < (1u64 << 62)); // < 2^190
        }

        // Peel first-digit boundary transitions: y = 1, y = T[51, 270] - 1 (v[0] == 0), y = T[51, 270] (v[0] == 1).
        let mut y_one = [0u8; N];
        y_one[0] = 1;
        let v_one = encode_wots_peel_from_row51(&row51, &y_one);
        assert_eq!(v_one[0], 0);
        assert_eq!(v_one.iter().map(|&d| usize::from(d)).sum::<usize>(), WOTS_SIGMA);

        let mut y_b_lo = t51_270;
        y_b_lo[0] -= 1;
        let v_b_lo = encode_wots_peel_from_row51(&row51, &y_b_lo);
        assert_eq!(v_b_lo[0], 0);
        assert_eq!(v_b_lo.iter().map(|&d| usize::from(d)).sum::<usize>(), WOTS_SIGMA);

        let v_b_hi = encode_wots_peel_from_row51(&row51, &t51_270);
        assert_eq!(v_b_hi[0], 1);
        assert_eq!(v_b_hi.iter().map(|&d| usize::from(d)).sum::<usize>(), WOTS_SIGMA);

        // Vector 1: y = 00..00 -> [0]*34 + [15]*18 (18 * 15 = 270)
        let v_zero = encode_wots_peel_from_row51(&row51, &[0x00u8; N]);
        let mut want_zero = [0u8; WOTS_LEN];
        want_zero[34..].fill(15);
        assert_eq!(v_zero, want_zero);

        // Vector 2: y = ff..ff (2^192 - 1, exercises upper boundary of T[52, 270] >= 2^192)
        let v_ff = encode_wots_peel_from_row51(&row51, &[0xffu8; N]);
        assert_eq!(
            v_ff,
            [
                13, 9, 4, 4, 0, 1, 2, 5, 1, 5, 0, 13, 3, 6, 5, 12, 5, 7, 4, 10, 6, 1, 6, 15, 2, 4, 2, 8, 9, 5, 7, 2, 8, 4, 2, 9, 7, 2, 11, 0, 1, 3, 4, 7, 8, 8,
                8, 1, 0, 0, 8, 3,
            ]
        );

        // Vector 3: non-palindromic A = 00 01 .. 17
        let y_a: [u8; N] = core::array::from_fn(|i| u8::try_from(i).unwrap());
        let v_a = encode_wots_peel(&y_a);
        assert_eq!(
            v_a,
            [
                0, 7, 3, 7, 14, 10, 10, 10, 14, 12, 6, 6, 9, 1, 6, 3, 5, 14, 5, 0, 7, 5, 1, 0, 3, 6, 4, 9, 0, 3, 4, 9, 2, 4, 2, 2, 6, 0, 14, 2, 3, 8, 7, 0, 5,
                0, 10, 2, 2, 5, 2, 1,
            ]
        );

        // Sum == 270 and digits in 0..=15 across 256 deterministic digests, reusing `row51`.
        for idx in 0u32..256 {
            let h = backend::hash_plain(&idx.to_le_bytes());
            let y: [u8; N] = h[..N].try_into().unwrap();
            let digits = encode_wots_peel_from_row51(&row51, &y);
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

        let mut single_nz = [0u8; WOTS_LEN];
        single_nz[41] = 15;
        let mut unique_max = [0u8; WOTS_LEN];
        for (i, d) in unique_max.iter_mut().enumerate() {
            *d = u8::try_from(i % 5).unwrap();
        }
        unique_max[19] = 15;
        unique_max[47] = 14;
        let mixed: [u8; WOTS_LEN] = core::array::from_fn(|i| u8::try_from((i * 7 + 3) % 16).unwrap());

        let chain_pfx = domain_prefix12(DomainTag::ChainStep, layer, 0, global_idx);
        for digits in [[0u8; WOTS_LEN], single_nz, unique_max, [7u8; WOTS_LEN], mixed] {
            let mut got = [[0u8; N]; WOTS_LEN];
            engine.verify_wots_chains(layer, global_idx, &digits, &layer_sig, &mut got);

            let mut want = [[0u8; N]; WOTS_LEN];
            let mut b40 = [0u8; 40];
            b40[..12].copy_from_slice(&chain_pfx);
            for (c, &v_c) in digits.iter().enumerate() {
                let mut cur = [0u8; N];
                cur.copy_from_slice(&layer_sig[c * N..(c + 1) * N]);
                b40[3] = u8::try_from(c).unwrap();
                let start = WOTS_STEPS - v_c;
                for pos in start..WOTS_STEPS {
                    b40[12..16].copy_from_slice(&u32::from(pos).to_le_bytes());
                    b40[16..40].copy_from_slice(&cur);
                    cur = first_n(&keyed(&p, &b40));
                }
                want[c] = cur;
            }
            assert_eq!(got, want);
        }

        // Batched 40 B and 64 B parity across 1..=FORS_K (N = 19).
        let msgs40: [[u8; 40]; FORS_K] = core::array::from_fn(|i| core::array::from_fn(|j| u8::try_from((i * 29 + j * 7 + 3) & 0xFF).unwrap()));
        let msgs64: [[u8; 64]; FORS_K] = core::array::from_fn(|i| core::array::from_fn(|j| u8::try_from((i * 31 + j * 11 + 5) & 0xFF).unwrap()));
        for count in 1..=FORS_K {
            let mut got40 = [[0u8; N]; FORS_K];
            let mut got64 = [[0u8; N]; FORS_K];
            engine.hash_many_40(&msgs40[..count], &mut got40[..count]);
            engine.hash_many_64(&msgs64[..count], &mut got64[..count]);
            for i in 0..count {
                assert_eq!(got40[i], first_n(&keyed(&p, &msgs40[i])));
                assert_eq!(got64[i], first_n(&keyed(&p, &msgs64[i])));
                assert_eq!(engine.hash_short_n(&msgs40[i]), got40[i]);
                assert_eq!(engine.hash_short_n(&msgs64[i]), got64[i]);
            }
        }

        // Every pair count 1..=WOTS_LEN / 2 (including odd-promotion boundaries and count == 1).
        let children: [[u8; N]; WOTS_LEN] = core::array::from_fn(|i| core::array::from_fn(|j| u8::try_from((i * 19 + j * 5 + 1) & 0xFF).unwrap()));
        let pair_pfx = domain_prefix12(DomainTag::WotsOtkNode, layer, 2, global_idx);
        for parents_len in 1..=(WOTS_LEN / 2) {
            let mut got = [[0u8; N]; WOTS_LEN / 2];
            engine.hash_pairs_24(DomainTag::WotsOtkNode, layer, 2, global_idx, &children[..parents_len * 2], &mut got[..parents_len]);
            let mut b64 = [0u8; 64];
            b64[..12].copy_from_slice(&pair_pfx);
            for u in 0..parents_len {
                b64[12..16].copy_from_slice(&u32::try_from(u).unwrap().to_le_bytes());
                b64[16..40].copy_from_slice(&children[2 * u]);
                b64[40..64].copy_from_slice(&children[2 * u + 1]);
                assert_eq!(got[u], first_n(&keyed(&p, &b64)));
            }
        }
    }
}
