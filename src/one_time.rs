use std::cell::Cell;

use crate::coding::encode_wots;
use crate::engine::{BULK_BATCH_MIN, Dispatch, HashEngine};
use crate::few_time::fors_sign;
use crate::params::{
    BottomAddr, DomainTag, FORS_SECTION_LEN, HT_LAYERS, HT_LOW_HEIGHT, HT_LOW_LAYERS, HT_LOW_LEAVES, HT_TOP_HEIGHT, HT_TOP_LEAVES, IMPRINT_LEN, Layer, N,
    PublicKey, SALT_LEN, SecretKey, WIRE_FORS_OFF, WIRE_HT_TOP_OFF, WOTS_LEN, WOTS_PAIRS, WOTS_STEPS, domain_header, domain_prefix12, pack_32, pack_48,
};

const WOTS_TILE_LEAVES: usize = 128;
pub(crate) const WOTS_SCRATCH_MAX_LEAVES: usize = WOTS_TILE_LEAVES + 1;
pub(crate) const WOTS_SCRATCH_PAIRS: usize = WOTS_SCRATCH_MAX_LEAVES * WOTS_PAIRS;
pub(crate) const WOTS_SCRATCH_CHAINS: usize = WOTS_SCRATCH_MAX_LEAVES * WOTS_LEN;
pub(crate) const WOTS_SCRATCH_BUF_A: usize = WOTS_SCRATCH_PAIRS;
pub(crate) const WOTS_SCRATCH_BUF_B: usize = WOTS_SCRATCH_MAX_LEAVES * (WOTS_PAIRS / 2);
const SIGN_BULK_LEAVES: usize = HT_LOW_LAYERS * HT_LOW_LEAVES + 1;
const SIGN_ACTIVE_CHAINS: usize = HT_LAYERS * WOTS_LEN;

const _: () = {
    assert!(HT_TOP_LEAVES.is_multiple_of(WOTS_TILE_LEAVES));
    assert!(HT_LOW_LEAVES == WOTS_TILE_LEAVES);
    assert!(SIGN_BULK_LEAVES == 513 && SIGN_ACTIVE_CHAINS == 180);
    assert!(WOTS_LEN == 2 * WOTS_PAIRS && WOTS_PAIRS == 18);
    assert!(WOTS_SCRATCH_MAX_LEAVES == 129 && WOTS_SCRATCH_PAIRS == 2_322 && WOTS_SCRATCH_CHAINS == 4_644);
    assert!(WOTS_SCRATCH_BUF_A == 2_322 && WOTS_SCRATCH_BUF_B == 1_161);
};

pub(crate) struct WotsTileScratch {
    pub(crate) prf_hdrs: Vec<[u8; 16]>,
    pub(crate) pairs: Vec<[u8; 32]>,
    pub(crate) chain_in: Vec<[u8; 32]>,
    pub(crate) states: Vec<[u8; N]>,
    msgs48: Vec<[u8; 48]>,
    hashed: Vec<[u8; N]>,
    pub(crate) buf_a: Vec<[u8; N]>,
    pub(crate) buf_b: Vec<[u8; N]>,
    tile_ids: Vec<(Layer, u64)>,
    leaf_pks: Vec<[u8; N]>,
}

impl WotsTileScratch {
    /// Allocate one L2-resident (`~508 KiB`) heap scratch workspace reusable across FORS, lower-HT,
    /// active-chain, and KeyGen tiling (`<= WOTS_SCRATCH_MAX_LEAVES` leaves per tile).
    fn new() -> Self {
        Self {
            prf_hdrs: vec![[0u8; 16]; WOTS_SCRATCH_PAIRS],
            pairs: vec![[0u8; 32]; WOTS_SCRATCH_PAIRS],
            chain_in: vec![[0u8; 32]; WOTS_SCRATCH_CHAINS],
            states: vec![[0u8; N]; WOTS_SCRATCH_CHAINS],
            msgs48: vec![[0u8; 48]; WOTS_SCRATCH_PAIRS],
            // Odd-promotion levels (`h = 2`: 4 pairs/leaf, `h = 3`: 2/leaf, `h = 4`: 1/leaf) stage through `hashed`.
            hashed: vec![[0u8; N]; WOTS_SCRATCH_MAX_LEAVES * 4],
            buf_a: vec![[0u8; N]; WOTS_SCRATCH_BUF_A],
            buf_b: vec![[0u8; N]; WOTS_SCRATCH_BUF_B],
            tile_ids: Vec::with_capacity(WOTS_SCRATCH_MAX_LEAVES),
            leaf_pks: vec![[0u8; N]; SIGN_BULK_LEAVES],
        }
    }
}

thread_local! {
    /// Per-thread reusable scratch (`try_with` + `Cell::take()`/`set()` -> re-entrant safe,
    /// teardown-safe during TLS destruction, zero `Drop`, zero warm heap allocations).
    /// Retained until thread exit under Signet's crash-only no-zeroization policy (see `SECURITY.md`).
    static TILE_SCRATCH: Cell<Option<Box<WotsTileScratch>>> = const { Cell::new(None) };
}

fn with_tile_scratch<R>(f: impl FnOnce(&mut WotsTileScratch) -> R) -> R {
    let mut sc = TILE_SCRATCH.try_with(Cell::take).ok().flatten().unwrap_or_else(|| Box::new(WotsTileScratch::new()));
    let res = f(&mut sc);
    let _ = TILE_SCRATCH.try_with(|cell| cell.set(Some(sc)));
    res
}

/// Derive secret pairs, advance `15`-step Winternitz chains, and fold `WOTS_OTK_NODE` public keys
/// for one L2-resident tile (`leaves.len() <= WOTS_SCRATCH_MAX_LEAVES`), leaving `sc.pairs[..n*18]`
/// populated for the caller to extract any active leaf's secret pairs before the next tile.
fn compute_wots_tile(secret: &SecretKey, bulk: &HashEngine, leaves: &[(Layer, u64)], sc: &mut WotsTileScratch, out_pks: &mut [[u8; N]]) {
    let n_leaves = leaves.len();
    let n_pairs = n_leaves * WOTS_PAIRS;
    let n_chains = n_leaves * WOTS_LEN;
    assert_eq!(out_pks.len(), n_leaves);
    assert!(sc.pairs.len() >= n_pairs && sc.chain_in.len() >= n_chains);

    secret.derive_wots_secret_pairs_many(leaves, Dispatch::Bulk, &mut sc.prf_hdrs[..n_pairs], &mut sc.pairs[..n_pairs]);

    let mut slot = 0usize;
    for (idx, &(layer, global_idx)) in leaves.iter().enumerate() {
        let l_u8 = layer.as_u8();
        let pbase = idx * WOTS_PAIRS;
        for pair in 0..WOTS_PAIRS {
            let c0 = u8::try_from(2 * pair).unwrap();
            let c1 = c0 + 1;
            let s0: &[u8; N] = sc.pairs[pbase + pair][..N].try_into().unwrap();
            let s1: &[u8; N] = sc.pairs[pbase + pair][N..].try_into().unwrap();
            pack_32(&mut sc.chain_in[slot], domain_header(DomainTag::ChainStep, l_u8, c0, global_idx, 0), s0);
            pack_32(&mut sc.chain_in[slot + 1], domain_header(DomainTag::ChainStep, l_u8, c1, global_idx, 0), s1);
            slot += 2;
        }
    }
    assert_eq!(slot, n_chains);

    bulk.hash_chains_fixed(&sc.chain_in[..n_chains], u32::from(WOTS_STEPS), &mut sc.states[..n_chains]);
    fold_wots_otk_bulk(bulk, leaves, sc, out_pks);
}

/// Fold `leaves.len()` groups of `36` Winternitz endpoints (in `sc.states[..n*36]`) into
/// `leaves.len()` 16-byte public keys via 6 SIMD-batched `08 WOTS_OTK_NODE` levels
/// (`36 -> 18 -> 9 -> 5 -> 3 -> 2 -> 1`, odd promotion at `h = 2, 3, 4`, `BLINCS_SPEC.pdf` §3.2).
fn fold_wots_otk_bulk(engine: &HashEngine, leaves: &[(Layer, u64)], sc: &mut WotsTileScratch, out: &mut [[u8; N]]) {
    let n_leaves = leaves.len();
    assert_eq!(out.len(), n_leaves);

    // h = 0: 36 -> 18 (direct write to buf_a, 0 promotion)
    let count0 = n_leaves * 18;
    for (idx, &(layer, global_idx)) in leaves.iter().enumerate() {
        let l_u8 = layer.as_u8();
        let src = idx * WOTS_LEN;
        let dst = idx * 18;
        for u in 0..18usize {
            pack_48(
                &mut sc.msgs48[dst + u],
                domain_header(DomainTag::WotsOtkNode, l_u8, 0, global_idx, u32::try_from(u).unwrap()),
                &sc.states[src + 2 * u],
                &sc.states[src + 2 * u + 1],
            );
        }
    }
    engine.hash_many_48(&sc.msgs48[..count0], &mut sc.buf_a[..count0]);

    // h = 1: 18 -> 9 (direct write to buf_b, 0 promotion)
    let count1 = n_leaves * 9;
    for (idx, &(layer, global_idx)) in leaves.iter().enumerate() {
        let l_u8 = layer.as_u8();
        let src = idx * 18;
        let dst = idx * 9;
        for u in 0..9usize {
            pack_48(
                &mut sc.msgs48[dst + u],
                domain_header(DomainTag::WotsOtkNode, l_u8, 1, global_idx, u32::try_from(u).unwrap()),
                &sc.buf_a[src + 2 * u],
                &sc.buf_a[src + 2 * u + 1],
            );
        }
    }
    engine.hash_many_48(&sc.msgs48[..count1], &mut sc.buf_b[..count1]);

    // h = 2: 9 -> 4 hashed + promote [8] = 5 (into buf_a)
    let count2 = n_leaves * 4;
    for (idx, &(layer, global_idx)) in leaves.iter().enumerate() {
        let l_u8 = layer.as_u8();
        let src = idx * 9;
        let dst = idx * 4;
        for u in 0..4usize {
            pack_48(
                &mut sc.msgs48[dst + u],
                domain_header(DomainTag::WotsOtkNode, l_u8, 2, global_idx, u32::try_from(u).unwrap()),
                &sc.buf_b[src + 2 * u],
                &sc.buf_b[src + 2 * u + 1],
            );
        }
    }
    engine.hash_many_48(&sc.msgs48[..count2], &mut sc.hashed[..count2]);
    for idx in 0..n_leaves {
        let dst = idx * 5;
        sc.buf_a[dst..dst + 4].copy_from_slice(&sc.hashed[idx * 4..idx * 4 + 4]);
        sc.buf_a[dst + 4] = sc.buf_b[idx * 9 + 8];
    }

    // h = 3: 5 -> 2 hashed + promote [4] = 3 (into buf_b)
    let count3 = n_leaves * 2;
    for (idx, &(layer, global_idx)) in leaves.iter().enumerate() {
        let l_u8 = layer.as_u8();
        let src = idx * 5;
        let dst = idx * 2;
        for u in 0..2usize {
            pack_48(
                &mut sc.msgs48[dst + u],
                domain_header(DomainTag::WotsOtkNode, l_u8, 3, global_idx, u32::try_from(u).unwrap()),
                &sc.buf_a[src + 2 * u],
                &sc.buf_a[src + 2 * u + 1],
            );
        }
    }
    engine.hash_many_48(&sc.msgs48[..count3], &mut sc.hashed[..count3]);
    for idx in 0..n_leaves {
        let dst = idx * 3;
        sc.buf_b[dst..dst + 2].copy_from_slice(&sc.hashed[idx * 2..idx * 2 + 2]);
        sc.buf_b[dst + 2] = sc.buf_a[idx * 5 + 4];
    }

    // h = 4: 3 -> pair (0, 1) -> hashed[idx]; promote buf_b[idx*3 + 2] directly into h = 5.
    for (idx, &(layer, global_idx)) in leaves.iter().enumerate() {
        let src = idx * 3;
        pack_48(&mut sc.msgs48[idx], domain_header(DomainTag::WotsOtkNode, layer.as_u8(), 4, global_idx, 0), &sc.buf_b[src], &sc.buf_b[src + 1]);
    }
    engine.hash_many_48(&sc.msgs48[..n_leaves], &mut sc.hashed[..n_leaves]);

    // h = 5: 2 -> pair (hashed[idx], promoted buf_b[idx*3 + 2]) -> WOTS public key.
    for (idx, &(layer, global_idx)) in leaves.iter().enumerate() {
        pack_48(&mut sc.msgs48[idx], domain_header(DomainTag::WotsOtkNode, layer.as_u8(), 5, global_idx, 0), &sc.hashed[idx], &sc.buf_b[idx * 3 + 2]);
    }
    engine.hash_many_48(&sc.msgs48[..n_leaves], out);
}

/// Zero-allocation stack-batched single-leaf `WOTS_OTK_NODE` fold (`36 -> 18 -> 9 -> 5 -> 3 -> 2 -> 1`,
/// odd promotion at `h = 2, 3, 4`) via zero-copy `hash_pairs_16_trunc16` with ping-pong buffers.
fn fold_wots_otk_single(engine: &HashEngine, layer: Layer, global_idx: u64, endpoints: &[[u8; N]; WOTS_LEN]) -> [u8; N] {
    let mut prefix = domain_prefix12(DomainTag::WotsOtkNode, layer.as_u8(), 0, global_idx);
    let mut buf_a = [[0u8; N]; WOTS_PAIRS];
    let mut buf_b = [[0u8; N]; WOTS_PAIRS / 2];

    // h = 0: 36 -> 18 (direct from `endpoints`, zero copy)
    engine.hash_pairs_16(&prefix, 0, endpoints, &mut buf_a);
    // h = 1: 18 -> 9 (buf_a -> buf_b)
    prefix[3] = 1;
    engine.hash_pairs_16(&prefix, 0, &buf_a, &mut buf_b);
    // h = 2: 9 -> 4 hashed + promote buf_b[8] = 5 (buf_b[..8] -> buf_a[..4], buf_a[4] = buf_b[8])
    prefix[3] = 2;
    engine.hash_pairs_16(&prefix, 0, &buf_b[..8], &mut buf_a[..4]);
    buf_a[4] = buf_b[8];
    // h = 3: 5 -> 2 hashed + promote buf_a[4] = 3 (buf_a[..4] -> buf_b[..2], buf_b[2] = buf_a[4])
    prefix[3] = 3;
    engine.hash_pairs_16(&prefix, 0, &buf_a[..4], &mut buf_b[..2]);
    buf_b[2] = buf_a[4];
    // h = 4: 3 -> pair (buf_b[0], buf_b[1]) -> h4, promote buf_b[2]
    let mut buf48 = [0u8; 48];
    prefix[3] = 4;
    buf48[..12].copy_from_slice(&prefix);
    buf48[16..32].copy_from_slice(&buf_b[0]);
    buf48[32..48].copy_from_slice(&buf_b[1]);
    let h4 = engine.hash_short_n(&buf48);
    // h = 5: 2 -> pair (h4, buf_b[2]) -> WOTS public key
    buf48[3] = 5;
    buf48[16..32].copy_from_slice(&h4);
    buf48[32..48].copy_from_slice(&buf_b[2]);
    engine.hash_short_n(&buf48)
}

/// Build the `256 KiB` layer-4 internal-node Merkle cache (`16,383` internal nodes stored in
/// 1-indexed heap slots `[1..16384]`, with `cache[1] == root`) using `128`-leaf L2-resident
/// SIMD tiling and zero-copy `hash_pairs_16_trunc16` Merkle folding
/// (`BLINCS_SPEC.pdf` §4.1: `9,732,095` compressions exact, zero `Drop`).
pub(crate) fn build_top_cache(secret: &SecretKey, public: &PublicKey) -> Box<[[u8; N]]> {
    let bulk = public.engine(Dispatch::Bulk);
    let core = public.engine(Dispatch::OnCore);
    let top_u8 = Layer::TOP.as_u8();

    let mut leaves = vec![[0u8; N]; HT_TOP_LEAVES];
    with_tile_scratch(|sc| {
        let mut leaf_base = 0usize;
        while leaf_base < HT_TOP_LEAVES {
            let leaf_end = leaf_base + WOTS_TILE_LEAVES;
            sc.tile_ids.clear();
            for l in leaf_base..leaf_end {
                sc.tile_ids.push((Layer::TOP, u64::try_from(l).unwrap()));
            }
            let tile_ids: [(Layer, u64); WOTS_TILE_LEAVES] = sc.tile_ids.as_slice().try_into().unwrap();
            compute_wots_tile(secret, &bulk, &tile_ids, sc, &mut leaves[leaf_base..leaf_end]);
            leaf_base = leaf_end;
        }
    });

    // Fold height-14 Merkle tree directly via zero-copy `hash_pairs_16_trunc16`, retaining the
    // 16,383 internal nodes in 1-indexed `cache[1..16384]`.
    let mut cache = vec![[0u8; N]; HT_TOP_LEAVES].into_boxed_slice();
    let half = HT_TOP_LEAVES / 2;
    let pfx0 = domain_prefix12(DomainTag::Node, top_u8, 0, 0);
    bulk.hash_pairs_16(&pfx0, 0, &leaves, &mut cache[half..HT_TOP_LEAVES]);

    let mut child_start = half;
    let mut child_count = half;
    let mut buf48 = [0u8; 48];
    for h in 1..HT_TOP_HEIGHT {
        let h_u8 = u8::try_from(h).unwrap();
        let parents = child_count / 2;
        let parent_start = child_start / 2;
        let (parent_area, child_area) = cache.split_at_mut(child_start);
        if parents == 1 {
            pack_48(&mut buf48, domain_header(DomainTag::Node, top_u8, h_u8, 0, 0), &child_area[0], &child_area[1]);
            parent_area[parent_start] = core.hash_short_n(&buf48);
        } else {
            let prefix = domain_prefix12(DomainTag::Node, top_u8, h_u8, 0);
            let eng = if parents >= BULK_BATCH_MIN { &bulk } else { &core };
            eng.hash_pairs_16(&prefix, 0, &child_area[..child_count], &mut parent_area[parent_start..parent_start + parents]);
        }
        child_start = parent_start;
        child_count = parents;
    }
    assert_eq!(child_start, 1);
    cache
}

/// Produce a complete 6,080-byte `BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14` (`PID = 0x5B`) signature
/// using L2-resident `128`-leaf SIMD tiling, zero-copy `hash_pairs_16_trunc16`, and the reusable
/// thread-local `WotsTileScratch` (`427,992` compressions with cached `K_v` on 0–64 B messages, zero warm heap allocs).
pub(crate) fn sign_superwave(
    secret: &SecretKey,
    public: &PublicKey,
    r: &[u8; SALT_LEN],
    j: BottomAddr,
    x: &[u8; 32],
    top_cache: &[[u8; N]],
) -> [u8; IMPRINT_LEN] {
    assert_eq!(top_cache.len(), HT_TOP_LEAVES);
    let bulk = public.engine(Dispatch::Bulk);
    let core = public.engine(Dispatch::OnCore);

    let mut sig = [0u8; IMPRINT_LEN];
    sig[..SALT_LEN].copy_from_slice(r);

    with_tile_scratch(|sc| {
        // 1. Build the 12 FORS trees at J -> write `[32..2528)` and obtain `val_0`.
        let fors_slice: &mut [u8; FORS_SECTION_LEN] = (&mut sig[WIRE_FORS_OFF..WIRE_FORS_OFF + FORS_SECTION_LEN]).try_into().unwrap();
        let val0 = fors_sign(secret, public, j, x, sc, fors_slice);

        // 2. Compute coordinates across all 5 hypertree layers.
        let mut coords = [(0u64, 0u64, 0usize); HT_LAYERS];
        for layer in Layer::ALL {
            coords[layer.index()] = j.layer_coords(layer);
        }
        let (_, _, top_local) = coords[Layer::TOP.index()];
        let top_sib_leaf = top_local ^ 1;

        // 3. Process the 4 lower height-7 subtrees + layer-4 height-0 sibling leaf as 4 L2-resident
        //    tiles (128, 128, 128, 129 leaves), capturing each lower layer's active secret pairs
        //    before the next tile reuses `sc.pairs`.
        let mut active_pairs = [[[0u8; 32]; WOTS_PAIRS]; HT_LAYERS];
        let mut tile_pks = [[0u8; N]; WOTS_SCRATCH_MAX_LEAVES];
        for layer in Layer::LOWER {
            let li = layer.index();
            let (_, tree, local) = coords[li];
            let base_idx = tree << HT_LOW_HEIGHT;
            sc.tile_ids.clear();
            for leaf in 0..HT_LOW_LEAVES {
                sc.tile_ids.push((layer, base_idx + u64::try_from(leaf).unwrap()));
            }
            let is_last = li == HT_LOW_LAYERS - 1;
            if is_last {
                sc.tile_ids.push((Layer::TOP, u64::try_from(top_sib_leaf).unwrap()));
            }
            let tile_len = sc.tile_ids.len();
            let mut ids_buf = [(Layer::TOP, 0u64); WOTS_SCRATCH_MAX_LEAVES];
            ids_buf[..tile_len].copy_from_slice(&sc.tile_ids);
            compute_wots_tile(secret, &bulk, &ids_buf[..tile_len], sc, &mut tile_pks[..tile_len]);
            let dst_base = li * HT_LOW_LEAVES;
            sc.leaf_pks[dst_base..dst_base + tile_len].copy_from_slice(&tile_pks[..tile_len]);
            active_pairs[li].copy_from_slice(&sc.pairs[local * WOTS_PAIRS..(local + 1) * WOTS_PAIRS]);
        }
        let top_sib0 = sc.leaf_pks[SIGN_BULK_LEAVES - 1];

        // 4. Fold the 4 lower height-7 subtrees in lockstep (`256 -> 128 -> 64 -> 32 -> 16 -> 8 -> 4`),
        //    writing their 7 siblings and collecting `val_1..val_4`.
        let mut width = HT_LOW_LEAVES;
        for h in 0..HT_LOW_HEIGHT {
            let h_u8 = u8::try_from(h).unwrap();
            let parents = width / 2;
            let mut out_slot = 0usize;
            for layer in Layer::LOWER {
                let li = layer.index();
                let (_, tree, local) = coords[li];
                let base = li * width;
                let sib = &sc.leaf_pks[base + ((local >> h) ^ 1)];
                let sib_off = layer.wire_offset() + WOTS_LEN * N + h * N;
                sig[sib_off..sib_off + N].copy_from_slice(sib);

                for u in 0..parents {
                    pack_48(
                        &mut sc.msgs48[out_slot],
                        domain_header(DomainTag::Node, layer.as_u8(), h_u8, tree, u32::try_from(u).unwrap()),
                        &sc.leaf_pks[base + 2 * u],
                        &sc.leaf_pks[base + 2 * u + 1],
                    );
                    out_slot += 1;
                }
            }
            let eng = if out_slot >= BULK_BATCH_MIN { &bulk } else { &core };
            eng.hash_many_48(&sc.msgs48[..out_slot], &mut sc.buf_b[..out_slot]);
            sc.leaf_pks[..out_slot].copy_from_slice(&sc.buf_b[..out_slot]);
            width = parents;
        }
        assert_eq!(width, 1);

        let targets: [[u8; N]; HT_LAYERS] = [val0, sc.leaf_pks[0], sc.leaf_pks[1], sc.leaf_pks[2], sc.leaf_pks[3]];

        // 5. Derive layer-4 active leaf's 18 secret pairs, then advance ALL 5 * 36 = 180 active chains in one wave.
        secret.derive_wots_secret_pairs_one(Layer::TOP, coords[Layer::TOP.index()].0, Dispatch::OnCore, &mut active_pairs[Layer::TOP.index()]);

        let mut active_steps = [0u32; SIGN_ACTIVE_CHAINS];
        for layer in Layer::ALL {
            let li = layer.index();
            let (global_idx, _, _) = coords[li];
            let digits = encode_wots(&targets[li]);
            let pair_slice = &active_pairs[li];
            let l_u8 = layer.as_u8();
            for (c, &v_c) in digits.iter().enumerate() {
                let idx = li * WOTS_LEN + c;
                let half = (c & 1) * N;
                let start_val: &[u8; N] = pair_slice[c >> 1][half..half + N].try_into().unwrap();
                pack_32(&mut sc.chain_in[idx], domain_header(DomainTag::ChainStep, l_u8, u8::try_from(c).unwrap(), global_idx, 0), start_val);
                active_steps[idx] = u32::from(WOTS_STEPS - v_c);
            }
        }
        bulk.hash_chains_varlen(&sc.chain_in[..SIGN_ACTIVE_CHAINS], &active_steps, &mut sc.states[..SIGN_ACTIVE_CHAINS]);

        for layer in Layer::ALL {
            let li = layer.index();
            let wots_off = layer.wire_offset();
            for c in 0..WOTS_LEN {
                let dst = wots_off + c * N;
                sig[dst..dst + N].copy_from_slice(&sc.states[li * WOTS_LEN + c]);
            }
        }

        // 6. Emit layer-4's 14 authentication siblings (height-0 computed sibling + 13 cached internal nodes).
        let top_sibs_off = WIRE_HT_TOP_OFF + WOTS_LEN * N;
        sig[top_sibs_off..top_sibs_off + N].copy_from_slice(&top_sib0);
        let mut cache_idx = (HT_TOP_LEAVES / 2) + (top_local >> 1);
        for h in 1..HT_TOP_HEIGHT {
            let dst = top_sibs_off + h * N;
            sig[dst..dst + N].copy_from_slice(&top_cache[cache_idx ^ 1]);
            cache_idx >>= 1;
        }
    });

    sig
}

/// Zero-allocation stack verification of one hypertree layer (`BLINCS_SPEC.pdf` §3.2, §3.3 & §4.1):
/// unranks `val` into `HC16` constant-sum digits (`sum v_c == 169`), advances `36` variable-length
/// chains from `15 - v_c` to `15`, folds the `36` endpoints via `WOTS_OTK_NODE`, and climbs `h_l`
/// `NODE` levels to return `val_{l+1}`.
pub(crate) fn verify_layer(engine: &HashEngine, layer: Layer, j: BottomAddr, val: &[u8; N], layer_sig: &[u8]) -> [u8; N] {
    assert_eq!(layer_sig.len(), layer.wire_len());
    let (global_idx, tree, local) = j.layer_coords(layer);
    let l_u8 = layer.as_u8();
    let digits = encode_wots(val);

    // 1. Advance all 36 variable-length Winternitz chains via native `hash_chains_varlen_32_trunc16`.
    let chain_pfx = domain_prefix12(DomainTag::ChainStep, l_u8, 0, global_idx);
    let mut init32 = [[0u8; 32]; WOTS_LEN];
    let mut steps = [0u32; WOTS_LEN];
    let mut endpoints = [[0u8; N]; WOTS_LEN];
    for (c, &v_c) in digits.iter().enumerate() {
        let start_pos = u32::from(WOTS_STEPS - v_c);
        let dst = &mut init32[c];
        dst[..12].copy_from_slice(&chain_pfx);
        dst[3] = u8::try_from(c).unwrap();
        dst[12..16].copy_from_slice(&start_pos.to_le_bytes());
        dst[16..32].copy_from_slice(&layer_sig[c * N..(c + 1) * N]);
        steps[c] = u32::from(v_c);
    }
    engine.hash_chains_varlen(&init32, &steps, &mut endpoints);

    // 2. Fold 36 endpoints -> Winternitz public key.
    let mut node = fold_wots_otk_single(engine, layer, global_idx, &endpoints);

    // 3. Climb `h_l` Merkle levels via `09 NODE`, pre-filling the constant 12-byte domain prefix once.
    let sibs = &layer_sig[WOTS_LEN * N..];
    let mut buf48 = [0u8; 48];
    buf48[..12].copy_from_slice(&domain_prefix12(DomainTag::Node, l_u8, 0, tree));
    for h in 0..layer.height() {
        buf48[3] = u8::try_from(h).unwrap();
        let u = u32::try_from(local >> (h + 1)).unwrap();
        buf48[12..16].copy_from_slice(&u.to_le_bytes());
        let sib = &sibs[h * N..(h + 1) * N];
        if ((local >> h) & 1) == 0 {
            buf48[16..32].copy_from_slice(&node);
            buf48[32..48].copy_from_slice(sib);
        } else {
            buf48[16..32].copy_from_slice(sib);
            buf48[32..48].copy_from_slice(&node);
        }
        node = engine.hash_short_n(&buf48);
    }
    node
}
