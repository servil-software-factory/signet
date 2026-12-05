use crate::coding::extract_fors_indices;
use crate::engine::{BULK_BATCH_MIN, Dispatch, HashEngine};
use crate::one_time::{WOTS_SCRATCH_BUF_A, WOTS_SCRATCH_BUF_B, WOTS_SCRATCH_CHAINS, WOTS_SCRATCH_PAIRS, WotsTileScratch};
use crate::params::{
    BottomAddr, DomainTag, FORS_A, FORS_K, FORS_LAYER_BYTE, FORS_RECORD_LEN, FORS_SECTION_LEN, FORS_T, N, PublicKey, SecretKey, domain_prefix12,
};

const COMMIT_LEAVES: usize = 1 + FORS_K;
const FORS_TREE_PAIRS: usize = FORS_T / 2;
/// Height at which per-tree FORS construction hands off its `64`-node frontier (`17 * 64 * 20 B = 21.8 KiB`,
/// L1-resident) to a single cross-tree SIMD lockstep sweep (`1088 -> 544 -> 272 -> 136 -> 68 -> 34 -> 17`).
const FORS_SPLIT_HEIGHT: usize = 6;
const FORS_FRONTIER_WIDTH: usize = FORS_T >> FORS_SPLIT_HEIGHT;

const _: () = {
    assert!(COMMIT_LEAVES == 18);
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

/// Fold the 18-element commitment leaf array `(K_J, root_0, ..., root_16)` via 17 calls to
/// `0A H_COMMIT_NODE` with odd-singleton promotion at child heights `h = 1, 2, 3`
/// (`18 -> 9 -> 5 -> 3 -> 2 -> 1`, `BLINCS144_SPEC.pdf` §3.1), ping-ponging without copies.
pub(crate) fn h_commit(engine: &HashEngine, j: BottomAddr, k_j: &[u8; N], roots: &[[u8; N]; FORS_K]) -> [u8; N] {
    let mut buf_a = [[0u8; N]; COMMIT_LEAVES];
    buf_a[0] = *k_j;
    buf_a[1..].copy_from_slice(roots);
    let mut buf_b = [[0u8; N]; COMMIT_LEAVES / 2];

    let mut prefix = domain_prefix12(DomainTag::HCommitNode, 0, 0, j.as_u64());
    // h = 0: 18 -> 9 (buf_a -> buf_b)
    engine.hash_pairs_20(&prefix, 0, &buf_a, &mut buf_b);
    // h = 1: 9 -> 4 hashed + promote buf_b[8] = 5 (buf_b[..8] -> buf_a[..4], buf_a[4] = buf_b[8])
    prefix[3] = 1;
    engine.hash_pairs_20(&prefix, 0, &buf_b[..8], &mut buf_a[..4]);
    buf_a[4] = buf_b[8];
    // h = 2: 5 -> 2 hashed + promote buf_a[4] = 3 (buf_a[..4] -> buf_b[..2], buf_b[2] = buf_a[4])
    prefix[3] = 2;
    engine.hash_pairs_20(&prefix, 0, &buf_a[..4], &mut buf_b[..2]);
    buf_b[2] = buf_a[4];
    // h = 3: 3 -> pair (buf_b[0], buf_b[1]) -> h3, promote buf_b[2]
    let mut buf56 = [0u8; 56];
    prefix[3] = 3;
    buf56[..12].copy_from_slice(&prefix);
    buf56[16..36].copy_from_slice(&buf_b[0]);
    buf56[36..56].copy_from_slice(&buf_b[1]);
    let h3 = engine.hash_short_n(&buf56);
    // h = 4: 2 -> pair (h3, buf_b[2]) -> val_0
    buf56[3] = 4;
    buf56[16..36].copy_from_slice(&h3);
    buf56[36..56].copy_from_slice(&buf_b[2]);
    engine.hash_short_n(&buf56)
}

/// Build all `k = 17` FORS trees (`4,096` leaves each, reusing the caller's thread-local
/// L2-resident `WotsTileScratch` with zero extra allocations), write the 17 × 260-byte FORS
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

    let prf_hdrs = &mut sc.prf_hdrs[..FORS_TREE_PAIRS];
    let pairs = &mut sc.pairs[..FORS_TREE_PAIRS];
    let leaf_in = &mut sc.chain_in[..FORS_T];
    let cur = &mut sc.states[..FORS_T];
    let next = &mut sc.buf_a[..FORS_TREE_PAIRS];
    let frontier = &mut sc.buf_b[..FORS_K * FORS_FRONTIER_WIDTH];
    let leaf_pfx = domain_prefix12(DomainTag::ForsLeaf, 0, 0, j_u64);
    let mut node_pfx = domain_prefix12(DomainTag::Node, FORS_LAYER_BYTE, 0, j_u64);

    for (r, &x_r) in indices.iter().enumerate() {
        let base_g = r * FORS_T;
        let rec_off = r * FORS_RECORD_LEN;
        let x_local = usize::from(x_r);

        // 1. Derive 2,048 secret pairs (4,096 20-byte leaf secrets) for tree `r` via SIMD XOF-40.
        secret.derive_fors_tree_secret_pairs(j, r, prf_hdrs, pairs);
        let sel_half = (x_local & 1) * N;
        fors_out[rec_off..rec_off + N].copy_from_slice(&pairs[x_local >> 1][sel_half..sel_half + N]);

        // 2. Hash all 4,096 FORS_LEAF inputs (36 B -> 20 B) in one direct-load SIMD wave.
        for (p, pair_bytes) in pairs.iter().enumerate() {
            let local0 = 2 * p;
            let g0 = u32::try_from(base_g + local0).unwrap();
            let dst0 = &mut leaf_in[local0];
            dst0[..12].copy_from_slice(&leaf_pfx);
            dst0[12..16].copy_from_slice(&g0.to_le_bytes());
            dst0[16..36].copy_from_slice(&pair_bytes[..N]);
            let dst1 = &mut leaf_in[local0 + 1];
            dst1[..12].copy_from_slice(&leaf_pfx);
            dst1[12..16].copy_from_slice(&(g0 + 1).to_le_bytes());
            dst1[16..36].copy_from_slice(&pair_bytes[N..]);
        }
        bulk.hash_fors_leaves(leaf_in, cur);

        // 3. Climb lower heights `0..6` (`2048 -> 1024 -> 512 -> 256 -> 128 -> 64`) in L2 via
        //    zero-copy `hash_pairs_20_trunc20`, ping-ponging between `cur` (`states`) and `next` (`buf_a`).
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
                bulk.hash_pairs_20(&node_pfx, base_u, &cur[..width], &mut next[..parents]);
            } else {
                fors_out[sib_off..sib_off + N].copy_from_slice(&next[sib_idx]);
                bulk.hash_pairs_20(&node_pfx, base_u, &next[..width], &mut cur[..parents]);
            }
            in_cur = !in_cur;
            width = parents;
        }
        assert!(in_cur && width == FORS_FRONTIER_WIDTH);
        frontier[r * FORS_FRONTIER_WIDTH..(r + 1) * FORS_FRONTIER_WIDTH].copy_from_slice(&cur[..FORS_FRONTIER_WIDTH]);
    }

    // 4. Climb upper heights `6..12` across all 17 FORS trees in lockstep (`544 -> 272 -> 136 -> 68 -> 34 -> 17`),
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
            eng.hash_pairs_20(&node_pfx, 0, &frontier[..total * 2], &mut next[..total]);
        } else {
            for (r, &x_r) in indices.iter().enumerate() {
                let sib_off = r * FORS_RECORD_LEN + N + h * N;
                fors_out[sib_off..sib_off + N].copy_from_slice(&next[r * width + ((usize::from(x_r) >> h) ^ 1)]);
            }
            eng.hash_pairs_20(&node_pfx, 0, &next[..total * 2], &mut frontier[..total]);
        }
        in_frontier = !in_frontier;
        width = parents;
    }
    assert!(in_frontier && width == 1);

    let roots: [[u8; N]; FORS_K] = frontier[..FORS_K].try_into().unwrap();
    h_commit(&core, j, k_j, &roots)
}

/// Zero-allocation stack-batched FORS verifier: recovers `root_0..root_16` from the 17 × 260-byte
/// FORS wire records and folds `(K_J, root_0, ..., root_16)` into `val_0`.
pub(crate) fn fors_verify(engine: &HashEngine, j: BottomAddr, k_j: &[u8; N], x: &[u8; 32], fors_sig: &[u8; FORS_SECTION_LEN]) -> [u8; N] {
    let indices = extract_fors_indices(x);
    let j_u64 = j.as_u64();

    // 1. Batch all 17 FORS_LEAF hashes (36 B -> 20 B) on stack.
    let leaf_pfx = domain_prefix12(DomainTag::ForsLeaf, 0, 0, j_u64);
    let mut leaf_in = [[0u8; 36]; FORS_K];
    let mut cur = [[0u8; N]; FORS_K];
    for (r, &x_r) in indices.iter().enumerate() {
        let g = u32::try_from(r * FORS_T + usize::from(x_r)).unwrap();
        let rec_off = r * FORS_RECORD_LEN;
        leaf_in[r][..12].copy_from_slice(&leaf_pfx);
        leaf_in[r][12..16].copy_from_slice(&g.to_le_bytes());
        leaf_in[r][16..36].copy_from_slice(&fors_sig[rec_off..rec_off + N]);
    }
    engine.hash_fors_leaves(&leaf_in, &mut cur);

    // 2. Climb all 12 levels across all 17 trees in 12 stack-batched SIMD calls (56 B -> 20 B),
    //    pre-filling the constant 12-byte domain prefix once and ping-ponging `cur` / `next`.
    let node_pfx = domain_prefix12(DomainTag::Node, FORS_LAYER_BYTE, 0, j_u64);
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

    h_commit(engine, j, k_j, &cur)
}
