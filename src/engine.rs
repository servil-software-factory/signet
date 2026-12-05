//! Internal `BLINCS-128-0x5B` hashing engine isolating all `blake3-servil-core` single-block,
//! direct-load `N = 16` packed (`32 B` / `48 B`), Merkle pair-fold (`hash_pairs_16_trunc16`), and
//! fixed/variable-length `32 B -> 16 B` SIMD chain primitives behind one narrow boundary.

use crate::params::{N, WOTS_STEPS, first_n};
use blake3_servil_core::throughput::TreeHasher;
use blake3_servil_core::{BLOCK_LEN, Mode};

/// Minimum batch size routed through `Dispatch::Bulk` (below this, `Dispatch::OnCore` avoids
/// wide-unit setup overhead on tiny Merkle tail levels).
pub(crate) const BULK_BATCH_MIN: usize = 64;

/// Execution dispatch policy for single-threaded `blake3-servil-core` batch operations.
///
/// Both modes execute strictly on the calling thread (`blake3-servil-core` never spawns worker
/// threads or touches a thread pool); `Bulk` permits wide SIMD execution units (AVX-512 / SME2)
/// on the calling core whereas `OnCore` stays on lightweight on-core SIMD (`TreeHasher::on_this_core`).
#[derive(Clone, Copy)]
pub(crate) enum Dispatch {
    /// Wide bulk signing/keygen waves on the calling thread (AVX-512 / SME2 when available).
    Bulk,
    /// Small on-core verification and active-chain waves (`TreeHasher::on_this_core`).
    OnCore,
}

/// Prepare a `TreeHasher` for `key` under `dispatch`.
#[inline]
pub(crate) fn tree_hasher(key: &[u8; 32], dispatch: Dispatch) -> TreeHasher {
    match dispatch {
        Dispatch::Bulk => TreeHasher::new(Mode::Keyed(key)),
        Dispatch::OnCore => TreeHasher::new(Mode::Keyed(key)).on_this_core(),
    }
}

/// Prepared keyed hashing engine for public BLINCS tree and chain operations (`06`–`0A`).
pub(crate) struct HashEngine {
    hasher: TreeHasher,
}

impl HashEngine {
    pub(crate) fn new(key: [u8; 32], dispatch: Dispatch) -> Self {
        Self { hasher: tree_hasher(&key, dispatch) }
    }

    /// Hash a single-block (`<= 64`-byte) message using the prepared `TreeHasher` key schedule.
    #[inline]
    pub(crate) fn hash_short(&self, bytes: &[u8]) -> [u8; 32] {
        assert!(bytes.len() <= BLOCK_LEN);
        *self.hasher.hash(bytes).as_bytes()
    }

    /// Hash a single-block (`<= 64`-byte) message and truncate to `N = 16` bytes.
    #[inline]
    pub(crate) fn hash_short_n(&self, bytes: &[u8]) -> [u8; N] {
        first_n(&self.hash_short(bytes))
    }

    /// Hash `msgs.len()` contiguous 32-byte `FORS_LEAF` inputs directly into 16-byte digests via
    /// `TreeHasher::hash_many_trunc16` (`Packed<32>` direct loads, zero block padding).
    #[inline]
    pub(crate) fn hash_many_32(&self, msgs: &[[u8; 32]], out16: &mut [[u8; N]]) {
        assert_eq!(msgs.len(), out16.len());
        self.hasher.hash_many_trunc16(msgs, out16);
    }

    /// Hash `msgs.len()` contiguous 48-byte node inputs directly into 16-byte digests via
    /// `TreeHasher::hash_many_trunc16` (`Packed<48>` direct loads, zero block padding).
    #[inline]
    pub(crate) fn hash_many_48(&self, msgs: &[[u8; 48]], out16: &mut [[u8; N]]) {
        assert_eq!(msgs.len(), out16.len());
        self.hasher.hash_many_trunc16(msgs, out16);
    }

    /// Fold `out16.len()` adjacent 16-byte child pairs (`prefix12 || le32(start_u + i) || left || right`)
    /// directly into 16-byte parent digests via `TreeHasher::hash_pairs_16_trunc16`.
    #[inline]
    pub(crate) fn hash_pairs_16(&self, prefix12: &[u8; 12], start_u: u32, children: &[[u8; N]], out16: &mut [[u8; N]]) {
        assert_eq!(children.len(), out16.len() * 2);
        let count = u32::try_from(out16.len()).expect("pair batch count fits u32");
        assert!(start_u.checked_add(count).is_some(), "hash_pairs_16 start_u + count overflow");
        self.hasher.hash_pairs_16_trunc16(prefix12, start_u, children, out16);
    }

    /// Advance `init.len()` 32-byte Winternitz chains (`prefix12 || le32(p_0) || state16`) by
    /// `steps` fixed iterations directly into 16-byte digests via `TreeHasher::hash_chains_32_trunc16`.
    #[inline]
    pub(crate) fn hash_chains_fixed(&self, init: &[[u8; 32]], steps: u32, out16: &mut [[u8; N]]) {
        assert_eq!(init.len(), out16.len());
        let max_steps = u32::from(WOTS_STEPS);
        assert!(steps <= max_steps, "Winternitz fixed steps exceeds WOTS_STEPS");
        for item in init {
            let pos = u32::from_le_bytes(item[12..16].try_into().unwrap());
            assert!(pos.checked_add(steps).is_some_and(|end| end <= max_steps), "Winternitz chain position out of bounds");
        }
        self.hasher.hash_chains_32_trunc16(init, steps, out16);
    }

    /// Advance `init.len()` 32-byte Winternitz chains (`prefix12 || le32(p_0) || state16`) by
    /// per-chain `steps[i]` iterations via `TreeHasher::hash_chains_varlen_32_trunc16`.
    #[inline]
    pub(crate) fn hash_chains_varlen(&self, init: &[[u8; 32]], steps: &[u32], out16: &mut [[u8; N]]) {
        assert_eq!(init.len(), steps.len());
        assert_eq!(init.len(), out16.len());
        let max_steps = u32::from(WOTS_STEPS);
        for (item, &st) in init.iter().zip(steps.iter()) {
            let pos = u32::from_le_bytes(item[12..16].try_into().unwrap());
            assert!(pos.checked_add(st).is_some_and(|end| end <= max_steps), "Winternitz varlen chain position out of bounds");
        }
        self.hasher.hash_chains_varlen_32_trunc16(init, steps, out16);
    }
}
