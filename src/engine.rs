//! Internal BLINCS-160 hashing engine isolating all `blake3-servil-core` single-block,
//! whole-block `64 B -> 24 B` Merkle pair-fold, and `40 B -> 24 B` fixed/variable-length
//! SIMD chain primitives behind one narrow boundary.

use crate::params::{N, WOTS_STEPS, first_n};
use blake3_servil_core::throughput::{Batch, Block, TreeHasher};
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

/// Caller-provided scratch buffers for zero-allocation in-place variable-length Winternitz chain waves.
pub(crate) struct VarlenScratch<'a> {
    pub(crate) active_idx: &'a mut [usize],
    pub(crate) active_rem: &'a mut [u32],
    pub(crate) out32: &'a mut [[u8; 32]],
}

/// Prepared keyed hashing engine for public BLINCS-160 tree and chain operations (`06`–`0A`).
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

    /// Hash a single-block (`<= 64`-byte) message and truncate to `N = 24` bytes.
    #[inline]
    pub(crate) fn hash_short_n(&self, bytes: &[u8]) -> [u8; N] {
        first_n(&self.hash_short(bytes))
    }

    /// Hash `blocks.len()` contiguous 64-byte messages (`WOTS_OTK_NODE`, `NODE`, `H_COMMIT_NODE`)
    /// via full-width SIMD `TreeHasher::hash_many` and truncate each digest to `N = 24` bytes.
    #[inline]
    pub(crate) fn hash_many_64(&self, blocks: &[Block], out32: &mut [[u8; 32]], out24: &mut [[u8; N]]) {
        assert_eq!(blocks.len(), out32.len());
        assert_eq!(blocks.len(), out24.len());
        if blocks.is_empty() {
            return;
        }
        let batch = Batch::from_blocks(blocks, 64);
        self.hasher.hash_many(&batch, out32);
        for (dst, src) in out24.iter_mut().zip(out32.iter()) {
            dst.copy_from_slice(&src[..N]);
        }
    }

    /// Fold `out24.len()` adjacent 24-byte child pairs (`prefix12 || le32(start_u + i) || left24 || right24`,
    /// 64 B exact) directly into 24-byte parent digests using caller-provided `blocks`/`out32` scratch.
    #[inline]
    pub(crate) fn hash_pairs_24_with_scratch(
        &self,
        prefix12: &[u8; 12],
        start_u: u32,
        children: &[[u8; N]],
        blocks: &mut [Block],
        out32: &mut [[u8; 32]],
        out24: &mut [[u8; N]],
    ) {
        let count = out24.len();
        assert_eq!(children.len(), count * 2);
        assert!(blocks.len() >= count && out32.len() >= count);
        let count_u32 = u32::try_from(count).expect("pair batch count fits u32");
        assert!(start_u.checked_add(count_u32).is_some(), "hash_pairs_24 start_u + count overflow");
        for i in 0..count {
            let u = start_u + u32::try_from(i).unwrap();
            let dst = &mut blocks[i].0;
            dst[..12].copy_from_slice(prefix12);
            dst[12..16].copy_from_slice(&u.to_le_bytes());
            dst[16..40].copy_from_slice(&children[2 * i]);
            dst[40..64].copy_from_slice(&children[2 * i + 1]);
        }
        self.hash_many_64(&blocks[..count], &mut out32[..count], out24);
    }

    /// Hash `blocks.len()` 40-byte `FORS_LEAF` inputs (`header16 || secret24` in the first 40 bytes
    /// of each `Block`) directly into 24-byte leaf digests via full-width SIMD `TreeHasher::hash_many`.
    /// `Batch::from_blocks_with(blocks, 40, ...)` guarantees bytes `40..64` are zeroed on every block.
    #[inline]
    pub(crate) fn hash_fors_leaves(&self, blocks: &mut [Block], out32: &mut [[u8; 32]], out24: &mut [[u8; N]]) {
        assert_eq!(blocks.len(), out32.len());
        assert_eq!(blocks.len(), out24.len());
        if blocks.is_empty() {
            return;
        }
        let batch = Batch::from_blocks_with(blocks, 40, |_, _| {});
        self.hasher.hash_many(&batch, out32);
        for (dst, src) in out24.iter_mut().zip(out32.iter()) {
            dst.copy_from_slice(&src[..N]);
        }
    }

    /// Advance `blocks.len()` 40-byte Winternitz chains (`prefix12 || le32(p_0) || state24` in the
    /// first 40 bytes of each `Block`) by `steps` fixed iterations in lockstep SIMD via `TreeHasher::hash_many`.
    /// `Batch::from_blocks_with(blocks, 40, ...)` guarantees bytes `40..64` are zeroed on every block.
    #[inline]
    pub(crate) fn hash_chains_fixed(&self, blocks: &mut [Block], steps: u32, out32: &mut [[u8; 32]], out24: &mut [[u8; N]]) {
        let count = blocks.len();
        assert_eq!(count, out32.len());
        assert_eq!(count, out24.len());
        if count == 0 {
            return;
        }
        let max_steps = u32::from(WOTS_STEPS);
        assert!(steps <= max_steps, "Winternitz fixed steps exceeds WOTS_STEPS");
        for blk in blocks.iter() {
            let pos = u32::from_le_bytes(blk.0[12..16].try_into().unwrap());
            assert!(pos.checked_add(steps).is_some_and(|end| end <= max_steps), "Winternitz chain position out of bounds");
        }
        if steps == 0 {
            for (dst, blk) in out24.iter_mut().zip(blocks.iter()) {
                dst.copy_from_slice(&blk.0[16..40]);
            }
            return;
        }
        for s in 0..steps {
            let batch = Batch::from_blocks_with(blocks, 40, |_, _| {});
            self.hasher.hash_many(&batch, out32);
            if s + 1 < steps {
                for (blk, digest) in blocks.iter_mut().zip(out32.iter()) {
                    let next_pos = u32::from_le_bytes(blk.0[12..16].try_into().unwrap()) + 1;
                    blk.0[12..16].copy_from_slice(&next_pos.to_le_bytes());
                    blk.0[16..40].copy_from_slice(&digest[..N]);
                }
            } else {
                for (dst, digest) in out24.iter_mut().zip(out32.iter()) {
                    dst.copy_from_slice(&digest[..N]);
                }
            }
        }
    }

    /// Advance `blocks.len()` 40-byte Winternitz chains in place by per-chain `steps[i]` iterations
    /// in compact step-synchronized SIMD waves (zero heap allocation, single `blocks` buffer).
    /// Clobbers `blocks` during compaction; `Batch::from_blocks_with(blocks, 40, ...)` guarantees
    /// bytes `40..64` are zeroed on every SIMD block.
    pub(crate) fn hash_chains_varlen_in_place(&self, blocks: &mut [Block], steps: &[u32], sc: &mut VarlenScratch<'_>, out24: &mut [[u8; N]]) {
        let n = blocks.len();
        assert_eq!(n, steps.len());
        assert_eq!(n, out24.len());
        assert!(sc.active_idx.len() >= n && sc.active_rem.len() >= n && sc.out32.len() >= n);
        let max_steps = u32::from(WOTS_STEPS);
        let mut active = 0usize;
        for i in 0..n {
            let st = steps[i];
            let pos = u32::from_le_bytes(blocks[i].0[12..16].try_into().unwrap());
            assert!(pos.checked_add(st).is_some_and(|end| end <= max_steps), "Winternitz varlen chain position out of bounds");
            if st == 0 {
                out24[i].copy_from_slice(&blocks[i].0[16..40]);
            } else {
                if active != i {
                    blocks[active] = blocks[i];
                }
                sc.active_idx[active] = i;
                sc.active_rem[active] = st;
                active += 1;
            }
        }
        while active > 0 {
            if active == 1 {
                // Drain final lone active chain directly via single-block `hash_short`.
                let orig = sc.active_idx[0];
                let mut blk = blocks[0].0;
                let mut rem = sc.active_rem[0];
                while rem > 0 {
                    let digest = self.hash_short(&blk[..40]);
                    rem -= 1;
                    if rem > 0 {
                        let next_pos = u32::from_le_bytes(blk[12..16].try_into().unwrap()) + 1;
                        blk[12..16].copy_from_slice(&next_pos.to_le_bytes());
                        blk[16..40].copy_from_slice(&digest[..N]);
                    } else {
                        out24[orig].copy_from_slice(&digest[..N]);
                    }
                }
                break;
            }
            let batch = Batch::from_blocks_with(&mut blocks[..active], 40, |_, _| {});
            self.hasher.hash_many(&batch, &mut sc.out32[..active]);
            let mut next_active = 0usize;
            for k in 0..active {
                let rem = sc.active_rem[k] - 1;
                if rem == 0 {
                    out24[sc.active_idx[k]].copy_from_slice(&sc.out32[k][..N]);
                } else {
                    if next_active != k {
                        blocks[next_active] = blocks[k];
                        sc.active_idx[next_active] = sc.active_idx[k];
                    }
                    let blk = &mut blocks[next_active].0;
                    let next_pos = u32::from_le_bytes(blk[12..16].try_into().unwrap()) + 1;
                    blk[12..16].copy_from_slice(&next_pos.to_le_bytes());
                    blk[16..40].copy_from_slice(&sc.out32[k][..N]);
                    sc.active_rem[next_active] = rem;
                    next_active += 1;
                }
            }
            active = next_active;
        }
    }
}
