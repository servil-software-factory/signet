use crate::coding::extract_fors_indices;
use crate::engine::{BULK_BATCH_MIN, Dispatch, HashEngine};
use crate::one_time::{WOTS_SCRATCH_BUF_A, WOTS_SCRATCH_BUF_B, WOTS_SCRATCH_CHAINS, WOTS_SCRATCH_PAIRS, WotsTileScratch};
use crate::params::{
    BottomAddr, DomainTag, FORS_A, FORS_K, FORS_LAYER_BYTE, FORS_RECORD_LEN, FORS_SECTION_LEN, FORS_T, N, PublicKey, SecretKey, domain_prefix12,
    write_40_block_pfx,
};
use blake3_servil_core::throughput::Block;

const COMMIT_LEAVES: usize = 1 + FORS_K;
const FORS_TREE_PAIRS: usize = FORS_T / 2;
/// Height at which per-tree FORS construction hands off its `64`-node frontier (`19 * 64 * 24 B = 29,184 B = 28.5 KiB`,
/// L1-resident) to a single cross-tree SIMD lockstep sweep (`1216 -> 608 -> 304 -> 152 -> 76 -> 38 -> 19`).
const FORS_SPLIT_HEIGHT: usize = 6;
const FORS_FRONTIER_WIDTH: usize = FORS_T >> FORS_SPLIT_HEIGHT;

const _: () = {
    assert!(COMMIT_LEAVES == 20);
    assert!(FORS_SPLIT_HEIGHT < FORS_A && FORS_SPLIT_HEIGHT.is_multiple_of(2));
    assert!((FORS_A - FORS_SPLIT_HEIGHT).is_multiple_of(2) && FORS_A.is_multiple_of(2));
    assert!(FORS_T == (1usize << FORS_A));
    assert!(FORS_T == 4_096 && FORS_TREE_PAIRS == 2_048 && FORS_FRONTIER_WIDTH == 64);
    assert!(FORS_K * FORS_FRONTIER_WIDTH / 2 <= FORS_T);
    // Compile-time capacity binding between `WotsTileScratch` and `fors_sign` slice borrows.
    assert!(WOTS_SCRATCH_PAIRS >= FORS_TREE_PAIRS);
    assert!(WOTS_SCRATCH_CHAINS >= FORS_T);
    assert!(WOTS_SCRATCH_BUF_A >= FORS_T / 2);
    assert!(WOTS_SCRATCH_BUF_B >= FORS_T / 4);
    assert!(WOTS_SCRATCH_BUF_B >= FORS_K * FORS_FRONTIER_WIDTH);
    assert!(WOTS_SCRATCH_BUF_A >= FORS_K * FORS_FRONTIER_WIDTH / 2);
};

/// Fold the 20-element commitment leaf array `(K_J, root_0, ..., root_18)` via 19 calls to
/// `0A H_COMMIT_NODE` with odd-singleton promotion at child heights `h = 2, 3`
/// (`20 -> 10 -> 5 -> 3 -> 2 -> 1`, `BLINCS160_SPEC.pdf` §3.1), stack-batched with zero heap allocation.
#[inline(never)]
pub(crate) fn h_commit(engine: &HashEngine, j: BottomAddr, k_j: &[u8; N], roots: &[[u8; N]; FORS_K]) -> [u8; N] {
    let mut buf_a = [[0u8; N]; COMMIT_LEAVES];
    buf_a[0] = *k_j;
    buf_a[1..].copy_from_slice(roots);
    let mut buf_b = [[0u8; N]; COMMIT_LEAVES / 2];
    let mut blocks = [Block::ZERO; COMMIT_LEAVES / 2];
    let mut out32 = [[0u8; 32]; COMMIT_LEAVES / 2];

    let mut prefix = domain_prefix12(DomainTag::HCommitNode, 0, 0, j.as_u64());
    // h = 0: 20 -> 10 (buf_a -> buf_b)
    engine.hash_pairs_24_with_scratch(&prefix, 0, &buf_a, &mut blocks, &mut out32, &mut buf_b);
    // h = 1: 10 -> 5 (buf_b -> buf_a[..5])
    prefix[3] = 1;
    engine.hash_pairs_24_with_scratch(&prefix, 0, &buf_b, &mut blocks, &mut out32, &mut buf_a[..5]);
    // h = 2: 5 -> 2 hashed + promote buf_a[4] = 3 (buf_a[..4] -> buf_b[..2], buf_b[2] = buf_a[4])
    prefix[3] = 2;
    engine.hash_pairs_24_with_scratch(&prefix, 0, &buf_a[..4], &mut blocks, &mut out32, &mut buf_b[..2]);
    buf_b[2] = buf_a[4];
    // h = 3: 3 -> pair (buf_b[0], buf_b[1]) -> h3, promote buf_b[2]
    let mut buf64 = [0u8; 64];
    prefix[3] = 3;
    buf64[..12].copy_from_slice(&prefix);
    buf64[16..40].copy_from_slice(&buf_b[0]);
    buf64[40..64].copy_from_slice(&buf_b[1]);
    let h3 = engine.hash_short_n(&buf64);
    // h = 4: 2 -> pair (h3, buf_b[2]) -> val_0
    buf64[3] = 4;
    buf64[16..40].copy_from_slice(&h3);
    buf64[40..64].copy_from_slice(&buf_b[2]);
    engine.hash_short_n(&buf64)
}

/// Build all `k = 19` FORS trees (`4,096` leaves each, reusing the caller's thread-local
/// L2-resident `WotsTileScratch` with zero extra allocations), write the 19 × 312-byte FORS
/// records (`leaf_secret || 12 siblings bottom-to-top`) into `fors_out`, and return `val_0`.
pub(crate) fn fors_sign(
    secret: &SecretKey,
    public: &PublicKey,
    j: BottomAddr,
    k_j: &[u8; N],
    x: &[u8; 32],
    sc: &mut WotsTileScratch,
    fors_out: &mut [u8; FORS_SECTION_LEN],
) -> [u8; N] {
    let bulk = public.engine(Dispatch::Bulk);
    let core = public.engine(Dispatch::OnCore);
    let indices = extract_fors_indices(x);
    let j_u64 = j.as_u64();

    let pairs = &mut sc.pairs[..FORS_TREE_PAIRS];
    let blocks = &mut sc.blocks[..FORS_T];
    let out32 = &mut sc.out32[..FORS_T];
    let cur = &mut sc.states[..FORS_T];
    let next = &mut sc.buf_a[..FORS_TREE_PAIRS];
    let frontier = &mut sc.buf_b[..FORS_K * FORS_FRONTIER_WIDTH];
    let leaf_pfx = domain_prefix12(DomainTag::ForsLeaf, 0, 0, j_u64);
    let mut node_pfx = domain_prefix12(DomainTag::Node, FORS_LAYER_BYTE, 0, j_u64);

    for (r, &x_r) in indices.iter().enumerate() {
        let base_g = r * FORS_T;
        let rec_off = r * FORS_RECORD_LEN;
        let x_local = usize::from(x_r);

        // 1. Derive 2,048 secret pairs (4,096 24-byte leaf secrets) for tree `r` via XOF-48.
        secret.derive_fors_tree_secret_pairs(j, r, pairs);
        let sel_half = (x_local & 1) * N;
        fors_out[rec_off..rec_off + N].copy_from_slice(&pairs[x_local >> 1][sel_half..sel_half + N]);

        // 2. Hash all 4,096 FORS_LEAF inputs (40 B -> 24 B) in one full-width SIMD wave.
        for (p, pair_bytes) in pairs.iter().enumerate() {
            let local0 = 2 * p;
            let g0 = u32::try_from(base_g + local0).unwrap();
            let s0: &[u8; N] = pair_bytes[..N].try_into().unwrap();
            let s1: &[u8; N] = pair_bytes[N..].try_into().unwrap();
            write_40_block_pfx(&mut blocks[local0].0, &leaf_pfx, g0, s0);
            write_40_block_pfx(&mut blocks[local0 + 1].0, &leaf_pfx, g0 + 1, s1);
        }
        bulk.hash_fors_leaves(blocks, out32, cur);

        // 3. Climb lower heights `0..6` (`2048 -> 1024 -> 512 -> 256 -> 128 -> 64`) in L2 via
        //    64-byte exact whole-block `hash_pairs_24_with_scratch`, ping-ponging `cur` and `next`.
        let mut width = FORS_T;
        let mut in_cur = true;
        for h in 0..FORS_SPLIT_HEIGHT {
            node_pfx[3] = u8::try_from(h).unwrap();
            let sib_off = rec_off + N + h * N;
            let sib_idx = (x_local >> h) ^ 1;
            let parents = width / 2;
            let base_u = u32::try_from(base_g >> (h + 1)).unwrap();
            if in_cur {
                fors_out[sib_off..sib_off + N].copy_from_slice(&cur[sib_idx]);
                bulk.hash_pairs_24_with_scratch(&node_pfx, base_u, &cur[..width], blocks, out32, &mut next[..parents]);
            } else {
                fors_out[sib_off..sib_off + N].copy_from_slice(&next[sib_idx]);
                bulk.hash_pairs_24_with_scratch(&node_pfx, base_u, &next[..width], blocks, out32, &mut cur[..parents]);
            }
            in_cur = !in_cur;
            width = parents;
        }
        assert!(in_cur && width == FORS_FRONTIER_WIDTH);
        frontier[r * FORS_FRONTIER_WIDTH..(r + 1) * FORS_FRONTIER_WIDTH].copy_from_slice(&cur[..FORS_FRONTIER_WIDTH]);
    }

    // 4. Climb upper heights `6..12` across all 19 FORS trees in lockstep (`608 -> 304 -> 152 -> 76 -> 38 -> 19`),
    //    ping-ponging `frontier` (`buf_b`) and `next` (`buf_a`) with zero copies.
    let mut width = FORS_FRONTIER_WIDTH;
    let mut in_frontier = true;
    for h in FORS_SPLIT_HEIGHT..FORS_A {
        node_pfx[3] = u8::try_from(h).unwrap();
        let parents = width / 2;
        let total = FORS_K * parents;
        let eng = if total >= BULK_BATCH_MIN { &bulk } else { &core };
        if in_frontier {
            for (r, &x_r) in indices.iter().enumerate() {
                let sib_off = r * FORS_RECORD_LEN + N + h * N;
                fors_out[sib_off..sib_off + N].copy_from_slice(&frontier[r * width + ((usize::from(x_r) >> h) ^ 1)]);
            }
            eng.hash_pairs_24_with_scratch(&node_pfx, 0, &frontier[..total * 2], blocks, out32, &mut next[..total]);
        } else {
            for (r, &x_r) in indices.iter().enumerate() {
                let sib_off = r * FORS_RECORD_LEN + N + h * N;
                fors_out[sib_off..sib_off + N].copy_from_slice(&next[r * width + ((usize::from(x_r) >> h) ^ 1)]);
            }
            eng.hash_pairs_24_with_scratch(&node_pfx, 0, &next[..total * 2], blocks, out32, &mut frontier[..total]);
        }
        in_frontier = !in_frontier;
        width = parents;
    }
    assert!(in_frontier && width == 1);

    let roots: [[u8; N]; FORS_K] = frontier[..FORS_K].try_into().unwrap();
    h_commit(&core, j, k_j, &roots)
}

/// Zero-allocation stack-batched FORS verifier: recovers `root_0..root_18` from the 19 × 312-byte
/// FORS wire records and folds `(K_J, root_0, ..., root_18)` into `val_0`.
#[inline(never)]
pub(crate) fn fors_verify(engine: &HashEngine, j: BottomAddr, k_j: &[u8; N], x: &[u8; 32], fors_sig: &[u8; FORS_SECTION_LEN]) -> [u8; N] {
    let indices = extract_fors_indices(x);
    let j_u64 = j.as_u64();

    // 1. Batch all 19 FORS_LEAF hashes (40 B -> 24 B) on stack.
    let leaf_pfx = domain_prefix12(DomainTag::ForsLeaf, 0, 0, j_u64);
    let mut blocks = [Block::ZERO; FORS_K];
    let mut out32 = [[0u8; 32]; FORS_K];
    let mut cur = [[0u8; N]; FORS_K];
    for (r, &x_r) in indices.iter().enumerate() {
        let g = u32::try_from(r * FORS_T + usize::from(x_r)).unwrap();
        let rec_off = r * FORS_RECORD_LEN;
        let dst = &mut blocks[r].0;
        dst[..12].copy_from_slice(&leaf_pfx);
        dst[12..16].copy_from_slice(&g.to_le_bytes());
        dst[16..40].copy_from_slice(&fors_sig[rec_off..rec_off + N]);
    }
    engine.hash_fors_leaves(&mut blocks, &mut out32, &mut cur);

    // 2. Climb all 12 levels across all 19 trees in 12 stack-batched SIMD calls (64 B exact -> 24 B),
    //    pre-filling the constant 12-byte domain prefix once and ping-ponging `cur` / `next`.
    let node_pfx = domain_prefix12(DomainTag::Node, FORS_LAYER_BYTE, 0, j_u64);
    for slot in &mut blocks {
        slot.0[..12].copy_from_slice(&node_pfx);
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
            let dst = &mut blocks[r].0;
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
            engine.hash_many_64(&blocks, &mut out32, &mut next);
        } else {
            engine.hash_many_64(&blocks, &mut out32, &mut cur);
        }
    }

    h_commit(engine, j, k_j, &cur)
}
