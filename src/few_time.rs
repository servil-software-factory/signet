use crate::coding::extract_fors_indices;
use crate::engine::{BULK_BATCH_MIN, Dispatch, HashEngine};
use crate::one_time::{WOTS_SCRATCH_BUF_A, WOTS_SCRATCH_BUF_B, WOTS_SCRATCH_CHAINS, WOTS_SCRATCH_PAIRS, WotsTileScratch};
use crate::params::{
    BottomAddr, DomainTag, FORS_A, FORS_K, FORS_LAYER_BYTE, FORS_RECORD_LEN, FORS_SECTION_LEN, FORS_T, N, PublicKey, SecretKey, domain_prefix12,
};

const COMMIT_LEAVES: usize = FORS_K;
const FORS_TREE_PAIRS: usize = FORS_T / 2;
/// Height at which per-tree FORS construction hands off its `64`-node frontier (`12 * 64 * 16 B = 12 KiB`,
/// L1-resident) to a single cross-tree SIMD lockstep sweep (`384 -> 192 -> 96 -> 48 -> 24 -> 12`).
const FORS_SPLIT_HEIGHT: usize = 6;
const FORS_FRONTIER_WIDTH: usize = FORS_T >> FORS_SPLIT_HEIGHT;

const _: () = {
    assert!(COMMIT_LEAVES == 12 && FORS_K == 12);
    assert!(FORS_SPLIT_HEIGHT < FORS_A && FORS_SPLIT_HEIGHT.is_multiple_of(2));
    assert!((FORS_A - FORS_SPLIT_HEIGHT).is_multiple_of(2) && FORS_A.is_multiple_of(2));
    assert!(FORS_T == (1usize << FORS_A));
    assert!(FORS_T == 4_096 && FORS_TREE_PAIRS == 2_048 && FORS_FRONTIER_WIDTH == 64);
    assert!(FORS_K * FORS_FRONTIER_WIDTH / 2 <= FORS_TREE_PAIRS);
    // Compile-time capacity binding between `WotsTileScratch` and `fors_sign` slice borrows.
    assert!(WOTS_SCRATCH_PAIRS >= FORS_TREE_PAIRS);
    assert!(WOTS_SCRATCH_CHAINS >= FORS_T);
    assert!(WOTS_SCRATCH_BUF_A >= FORS_T / 2);
    assert!(WOTS_SCRATCH_BUF_B >= FORS_T / 4);
    assert!(WOTS_SCRATCH_BUF_B >= FORS_K * FORS_FRONTIER_WIDTH);
    assert!(WOTS_SCRATCH_BUF_A >= FORS_K * FORS_FRONTIER_WIDTH / 2);
};

/// Fold the 12 FORS tree roots `(root_0, ..., root_11)` via 11 calls to `0A H_COMMIT_NODE`
/// (`12 -> 6 -> 3 -> 2 -> 1`, promoting the odd 3rd node at `h = 2`, `BLINCS_SPEC.pdf` §3.1).
pub(crate) fn h_commit(engine: &HashEngine, j: BottomAddr, roots: &[[u8; N]; FORS_K]) -> [u8; N] {
    let mut buf_b = [[0u8; N]; COMMIT_LEAVES / 2];
    let mut buf_a = [[0u8; N]; COMMIT_LEAVES / 4];

    let mut prefix = domain_prefix12(DomainTag::HCommitNode, 0, 0, j.as_u64());
    // h = 0: 12 -> 6 (roots -> buf_b[..6])
    engine.hash_pairs_16(&prefix, 0, roots, &mut buf_b);
    // h = 1: 6 -> 3 (buf_b[..6] -> buf_a[..3])
    prefix[3] = 1;
    engine.hash_pairs_16(&prefix, 0, &buf_b, &mut buf_a);
    // h = 2: 3 -> 2 (pair buf_a[0..2] -> buf_b[0]; promote odd node buf_a[2] -> buf_b[1])
    let mut buf48 = [0u8; 48];
    prefix[3] = 2;
    buf48[..12].copy_from_slice(&prefix);
    buf48[16..32].copy_from_slice(&buf_a[0]);
    buf48[32..48].copy_from_slice(&buf_a[1]);
    buf_b[0] = engine.hash_short_n(&buf48);
    buf_b[1] = buf_a[2];
    // h = 3: 2 -> 1 (single-block root)
    prefix[3] = 3;
    buf48[..12].copy_from_slice(&prefix);
    buf48[16..32].copy_from_slice(&buf_b[0]);
    buf48[32..48].copy_from_slice(&buf_b[1]);
    engine.hash_short_n(&buf48)
}

/// Build all `k = 12` FORS trees (`4,096` leaves each, reusing the caller's `WotsTileScratch` with
/// zero per-call heap allocation, zero-copy `hash_pairs_16_trunc16` for heights `0..12`, and
/// cross-tree SIMD lockstep ping-pong for heights `6..12`), write the 12 × 208-byte FORS records
/// (`leaf_secret || 12 siblings bottom-to-top`) into `fors_out`, and return `val_0`.
pub(crate) fn fors_sign(
    secret: &SecretKey,
    public: &PublicKey,
    j: BottomAddr,
    x: &[u8; 32],
    sc: &mut WotsTileScratch,
    fors_out: &mut [u8; FORS_SECTION_LEN],
) -> [u8; N] {
    let bulk = public.engine(Dispatch::Bulk);
    let core = public.engine(Dispatch::OnCore);
    let indices = extract_fors_indices(x);
    let j_u64 = j.as_u64();

    let pairs = &mut sc.pairs[..FORS_TREE_PAIRS];
    let b32 = &mut sc.chain_in[..FORS_T];
    let cur = &mut sc.states[..FORS_T];
    let next = &mut sc.buf_a[..FORS_TREE_PAIRS];
    let frontier = &mut sc.buf_b[..FORS_K * FORS_FRONTIER_WIDTH];
    let leaf_pfx = domain_prefix12(DomainTag::ForsLeaf, 0, 0, j_u64);
    let mut node_pfx = domain_prefix12(DomainTag::Node, FORS_LAYER_BYTE, 0, j_u64);

    for (r, &x_r) in indices.iter().enumerate() {
        let base_g = r * FORS_T;
        let rec_off = r * FORS_RECORD_LEN;
        let x_local = usize::from(x_r);

        // 1. Derive 2,048 secret pairs (4,096 16-byte leaf secrets) for tree `r`.
        secret.derive_fors_tree_secret_pairs(j, r, Dispatch::Bulk, pairs);
        let sel_half = (x_local & 1) * N;
        fors_out[rec_off..rec_off + N].copy_from_slice(&pairs[x_local >> 1][sel_half..sel_half + N]);

        // 2. Hash all 4,096 FORS_LEAF inputs for tree `r` in one direct-load `Packed<32>` SIMD wave.
        for (p, pair_bytes) in pairs.iter().enumerate() {
            let local0 = 2 * p;
            let g0 = u32::try_from(base_g + local0).unwrap();
            let dst0 = &mut b32[local0];
            dst0[..12].copy_from_slice(&leaf_pfx);
            dst0[12..16].copy_from_slice(&g0.to_le_bytes());
            dst0[16..32].copy_from_slice(&pair_bytes[..N]);
            let dst1 = &mut b32[local0 + 1];
            dst1[..12].copy_from_slice(&leaf_pfx);
            dst1[12..16].copy_from_slice(&(g0 + 1).to_le_bytes());
            dst1[16..32].copy_from_slice(&pair_bytes[N..]);
        }
        bulk.hash_many_32(b32, cur);

        // 3. Climb lower heights `0..6` (`4096 -> 2048 -> 1024 -> 512 -> 256 -> 128 -> 64`) via
        //    zero-copy `hash_pairs_16_trunc16`, ping-ponging between `cur` (`states`) and `next` (`buf_a`).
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
                bulk.hash_pairs_16(&node_pfx, base_u, &cur[..width], &mut next[..parents]);
            } else {
                fors_out[sib_off..sib_off + N].copy_from_slice(&next[sib_idx]);
                bulk.hash_pairs_16(&node_pfx, base_u, &next[..width], &mut cur[..parents]);
            }
            in_cur = !in_cur;
            width = parents;
        }
        assert!(in_cur && width == FORS_FRONTIER_WIDTH);
        frontier[r * FORS_FRONTIER_WIDTH..(r + 1) * FORS_FRONTIER_WIDTH].copy_from_slice(&cur[..FORS_FRONTIER_WIDTH]);
    }

    // 4. Climb upper heights `6..12` across all 12 FORS trees in ONE zero-copy `hash_pairs_16` call
    //    per height (`384 -> 192 -> 96 -> 48 -> 24 -> 12`), ping-ponging `frontier` (`buf_b`) and `next` (`buf_a`).
    let mut width = FORS_FRONTIER_WIDTH;
    let mut in_frontier = true;
    for h in FORS_SPLIT_HEIGHT..FORS_A {
        node_pfx[3] = u8::try_from(h).unwrap();
        let parents = width / 2;
        let total_parents = FORS_K * parents;
        let eng = if total_parents >= BULK_BATCH_MIN { &bulk } else { &core };
        if in_frontier {
            for (r, &x_r) in indices.iter().enumerate() {
                let sib_off = r * FORS_RECORD_LEN + N + h * N;
                fors_out[sib_off..sib_off + N].copy_from_slice(&frontier[r * width + ((usize::from(x_r) >> h) ^ 1)]);
            }
            eng.hash_pairs_16(&node_pfx, 0, &frontier[..total_parents * 2], &mut next[..total_parents]);
        } else {
            for (r, &x_r) in indices.iter().enumerate() {
                let sib_off = r * FORS_RECORD_LEN + N + h * N;
                fors_out[sib_off..sib_off + N].copy_from_slice(&next[r * width + ((usize::from(x_r) >> h) ^ 1)]);
            }
            eng.hash_pairs_16(&node_pfx, 0, &next[..total_parents * 2], &mut frontier[..total_parents]);
        }
        in_frontier = !in_frontier;
        width = parents;
    }
    assert!(in_frontier && width == 1);

    let roots: [[u8; N]; FORS_K] = frontier[..FORS_K].try_into().unwrap();
    h_commit(&core, j, &roots)
}

/// Zero-allocation stack-batched FORS verifier: recovers `root_0..root_11` from the 12 × 208-byte
/// FORS wire records and folds `(root_0, ..., root_11)` into `val_0`.
pub(crate) fn fors_verify(engine: &HashEngine, j: BottomAddr, x: &[u8; 32], fors_sig: &[u8; FORS_SECTION_LEN]) -> [u8; N] {
    let indices = extract_fors_indices(x);
    let j_u64 = j.as_u64();

    // 1. Batch all 12 FORS_LEAF hashes on stack via direct-load `Packed<32>`.
    let leaf_pfx = domain_prefix12(DomainTag::ForsLeaf, 0, 0, j_u64);
    let mut b32 = [[0u8; 32]; FORS_K];
    for (r, &x_r) in indices.iter().enumerate() {
        let g = u32::try_from(r * FORS_T + usize::from(x_r)).unwrap();
        let rec_off = r * FORS_RECORD_LEN;
        b32[r][..12].copy_from_slice(&leaf_pfx);
        b32[r][12..16].copy_from_slice(&g.to_le_bytes());
        b32[r][16..32].copy_from_slice(&fors_sig[rec_off..rec_off + N]);
    }
    let mut cur = [[0u8; N]; FORS_K];
    engine.hash_many_32(&b32, &mut cur);

    // 2. Climb all 12 levels across all 12 trees in 12 stack-batched `Packed<48>` SIMD calls,
    //    pre-filling the constant 12-byte domain prefix once and ping-ponging `cur` / `next`.
    let node_pfx = domain_prefix12(DomainTag::Node, FORS_LAYER_BYTE, 0, j_u64);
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

    h_commit(engine, j, &cur)
}
