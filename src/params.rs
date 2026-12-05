use crate::engine::{Dispatch, HashEngine};
use blake3_servil_core::{Mode, convenience, initialize};

/// Permanent suite identifier for this BLINCS-160 parameter set (`BLINCS160_SPEC.pdf`, `PID = 0x5A`, `2^40` budget).
pub const SUITE_NAME: &str = "BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14";
/// Single-byte protocol identifier (`PID = 0x5A`) prefixed to every structured BLINCS-160 domain.
pub const PID: u8 = 0x5A;
/// Byte length of a [`crate::Signet`] persisted master seed (`32` bytes).
pub const SEED_LEN: usize = 32;
/// Byte length of a [`crate::SignetId`] wire encoding (`48` bytes: `pk_seed || root`).
pub const SIGNET_ID_LEN: usize = 48;
/// Byte length of the normative BLINCS-160 fixed-width application context (`ctx32`: `32` bytes).
pub const CTX32_LEN: usize = 32;
/// Maximum byte length of a variable-length [`crate::Context`] label (`255` bytes).
pub const MAX_CONTEXT_LEN: usize = 255;

pub(crate) const N: usize = 24;
pub(crate) const SALT_LEN: usize = 32;
pub(crate) const PRF_PAIR_LEN: usize = 2 * N;

// Hypertree: 5 layers with heights (7, 7, 7, 7, 14) = 42 bits (J in [0, 2^42)).
pub(crate) const HT_LAYERS: usize = 5;
pub(crate) const HT_LOW_LAYERS: usize = 4;
pub(crate) const HT_LOW_HEIGHT: usize = 7;
pub(crate) const HT_LOW_LEAVES: usize = 1 << HT_LOW_HEIGHT;
pub(crate) const HT_TOP_HEIGHT: usize = 14;
pub(crate) const HT_TOP_LEAVES: usize = 1 << HT_TOP_HEIGHT;
pub(crate) const HT_TOP_INTERNAL_NODES: usize = HT_TOP_LEAVES - 1;
pub(crate) const HYPER_BITS: usize = HT_LOW_LAYERS * HT_LOW_HEIGHT + HT_TOP_HEIGHT;
pub(crate) const HYPER_MASK: u64 = (1u64 << HYPER_BITS) - 1;

// Hypercube constant-sum Winternitz (HC16): w = 16, len = 52 (even, 26 PRF_PAIR calls), max steps = 15, fixed sum Sigma = 270.
pub(crate) const WOTS_W: usize = 16;
pub(crate) const WOTS_STEPS: u8 = 15;
pub(crate) const WOTS_LEN: usize = 52;
pub(crate) const WOTS_PAIRS: usize = WOTS_LEN / 2;
pub(crate) const WOTS_SIGMA: usize = 270;

// FORS forest: k = 19 binary trees of height a = 12 (t = 4,096 leaves/tree, 77,824 leaves total).
pub(crate) const FORS_K: usize = 19;
pub(crate) const FORS_A: usize = 12;
pub(crate) const FORS_T: usize = 1 << FORS_A;
pub(crate) const FORS_TOTAL_LEAVES: usize = FORS_K * FORS_T;
pub(crate) const FORS_TOTAL_PAIRS: usize = FORS_TOTAL_LEAVES / 2;
pub(crate) const FORS_LAYER_BYTE: u8 = 0xFF;
pub(crate) const PRF_ROLE_FORS: u8 = 0x00;
pub(crate) const PRF_ROLE_WOTS: u8 = 0x01;

// Exact wire layout offsets (`BLINCS160_SPEC.pdf` §4.2, zero padding bits, 8-byte aligned throughout).
pub(crate) const FORS_RECORD_LEN: usize = N + FORS_A * N;
pub(crate) const FORS_SECTION_LEN: usize = FORS_K * FORS_RECORD_LEN;
pub(crate) const HT_LOW_LAYER_LEN: usize = (WOTS_LEN + HT_LOW_HEIGHT) * N;
pub(crate) const HT_TOP_LAYER_LEN: usize = (WOTS_LEN + HT_TOP_HEIGHT) * N;
pub(crate) const WIRE_KJ_OFF: usize = SALT_LEN;
pub(crate) const WIRE_FORS_OFF: usize = WIRE_KJ_OFF + N;
pub(crate) const WIRE_HT_OFF: usize = WIRE_FORS_OFF + FORS_SECTION_LEN;
pub(crate) const WIRE_HT_TOP_OFF: usize = WIRE_HT_OFF + HT_LOW_LAYERS * HT_LOW_LAYER_LEN;
/// Byte length of a `BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14` [`crate::Imprint`] (`13,232` bytes).
pub const IMPRINT_LEN: usize = WIRE_HT_TOP_OFF + HT_TOP_LAYER_LEN;

const _: () = {
    assert!(N == 24 && SIGNET_ID_LEN == 48 && PRF_PAIR_LEN == 48);
    assert!(HYPER_BITS == 42);
    assert!(HT_LOW_LEAVES == 128 && HT_TOP_LEAVES == 16_384 && HT_TOP_INTERNAL_NODES == 16_383);
    assert!(WOTS_W == (WOTS_STEPS as usize) + 1 && WOTS_LEN == 52 && WOTS_PAIRS == 26 && WOTS_SIGMA == 270);
    assert!(FORS_K == 19 && FORS_T == 4_096 && FORS_TOTAL_LEAVES == 77_824 && FORS_TOTAL_PAIRS == 38_912);
    assert!(FORS_RECORD_LEN == 312 && FORS_SECTION_LEN == 5_928);
    assert!(HT_LOW_LAYER_LEN == 1_416 && HT_TOP_LAYER_LEN == 1_584);
    assert!(WIRE_KJ_OFF == 32 && WIRE_FORS_OFF == 56 && WIRE_HT_OFF == 5_984 && WIRE_HT_TOP_OFF == 11_648);
    assert!(IMPRINT_LEN == 13_232);
};

// Key-derivation contexts (`SPEC.md`, "Key-derivation contexts").
// `CTX_CTX32` is shared across BLINCS suites per `BLINCS160_SPEC.pdf` §1; PID = 0x5A enforces cross-suite separation.
pub(crate) const CTX_CTX32: &str = "BLINCS-ctx32-v1";
pub(crate) const CTX_SECRET_SEED: &str = "Signet BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14 2026-12-04 secret seed";
pub(crate) const CTX_PUBLIC_SEED: &str = "Signet BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14 2026-12-04 public seed";
pub(crate) const CTX_GENERATE_SIGNET: &str = "Signet BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14 2026-12-04 generate signet";
pub(crate) const CTX_MIX: &str = "Signet 2026-11-28 randomness: mix";
pub(crate) const CTX_NEXT_SEED: &str = "Signet 2026-11-28 randomness: next seed";
pub(crate) const CTX_RUN_KEY: &str = "Signet 2026-11-28 randomness: key of this run";
pub(crate) const CTX_KEYGEN_KEY: &str = "Signet 2026-11-28 randomness: keygen key";

#[inline]
pub(crate) fn ensure_init() {
    initialize();
    crate::coding::ensure_hc16_table();
}

#[inline]
pub(crate) fn keyed(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    *convenience::hash_with(Mode::Keyed(key), data).as_bytes()
}

#[inline]
pub(crate) fn keyed_xof_48(key: &[u8; 32], data: &[u8]) -> [u8; PRF_PAIR_LEN] {
    let mut out = [0u8; PRF_PAIR_LEN];
    convenience::hash_xof(Mode::Keyed(key), data).fill(&mut out);
    out
}

#[inline]
pub(crate) fn derive_key(context: &str, material: &[u8]) -> [u8; 32] {
    *convenience::hash_with(Mode::DeriveKey(context), material).as_bytes()
}

#[inline]
pub(crate) fn first_n(full: &[u8; 32]) -> [u8; N] {
    full[..N].try_into().unwrap()
}

/// Numbered keyed-BLAKE3 domain tags (`0x01..=0x0B`, `BLINCS160_SPEC.pdf` §2).
///
/// Secret tags (`PrfPair`, `PrfKey`, `KdfSalt`) are used exclusively inside `SecretKey` methods
/// in this module under key `S`; derived verifying-key tags (`KdfMsg`, `HSubset`) run under
/// `K_v = KDF_VK(P; root)`; public tree/chain/VK tags (`ForsLeaf`, `ChainStep`, `WotsOtkNode`,
/// `Node`, `HCommitNode`, `KdfVk`) run under `P = pk_seed || 0^8`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum DomainTag {
    PrfPair = 0x01,
    PrfKey = 0x02,
    KdfSalt = 0x03,
    KdfMsg = 0x04,
    HSubset = 0x05,
    ForsLeaf = 0x06,
    ChainStep = 0x07,
    WotsOtkNode = 0x08,
    Node = 0x09,
    HCommitNode = 0x0A,
    KdfVk = 0x0B,
}

/// Structured 12-byte domain prefix `D(tag, a, b, index) = PID || tag || a || b || le64(index)`.
#[inline]
pub(crate) fn domain_prefix12(tag: DomainTag, a: u8, b: u8, index: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0] = PID;
    out[1] = tag as u8;
    out[2] = a;
    out[3] = b;
    out[4..12].copy_from_slice(&index.to_le_bytes());
    out
}

/// Structured 16-byte header `D(tag, a, b, index) || le32(word) = PID || tag || a || b || le64(index) || le32(word)`.
#[inline]
pub(crate) fn domain_header(tag: DomainTag, a: u8, b: u8, index: u64, word: u32) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0] = PID;
    out[1] = tag as u8;
    out[2] = a;
    out[3] = b;
    out[4..12].copy_from_slice(&index.to_le_bytes());
    out[12..16].copy_from_slice(&word.to_le_bytes());
    out
}

/// Write a zero-padded 40-byte structured input (`header16 || value24 || 0^24`) into a 64-byte block.
#[inline]
pub(crate) fn write_40_block(dst: &mut [u8; 64], header: [u8; 16], val: &[u8; N]) {
    dst[..16].copy_from_slice(&header);
    dst[16..40].copy_from_slice(val);
    dst[40..64].fill(0);
}

/// Write a zero-padded 40-byte structured input (`prefix12 || le32(word) || value24 || 0^24`) into a 64-byte block.
#[inline]
pub(crate) fn write_40_block_pfx(dst: &mut [u8; 64], prefix12: &[u8; 12], word: u32, val: &[u8; N]) {
    dst[..12].copy_from_slice(prefix12);
    dst[12..16].copy_from_slice(&word.to_le_bytes());
    dst[16..40].copy_from_slice(val);
    dst[40..64].fill(0);
}

/// Write a 64-byte structured node input (`header16 || left24 || right24`) into `dst`.
#[inline]
pub(crate) fn write_64(dst: &mut [u8; 64], header: [u8; 16], left: &[u8; N], right: &[u8; N]) {
    dst[..16].copy_from_slice(&header);
    dst[16..40].copy_from_slice(left);
    dst[40..64].copy_from_slice(right);
}

/// Build the 128-byte input to `03 KDF_SALT(S)`: `5A 03 || 0^14 || v(48) || opt_rand(32) || ctx32(32)`.
#[inline]
pub(crate) fn kdf_salt_input(vk: &[u8; SIGNET_ID_LEN], opt_rand: &[u8; 32], ctx32: &[u8; CTX32_LEN]) -> [u8; 128] {
    let mut out = [0u8; 128];
    out[0] = PID;
    out[1] = DomainTag::KdfSalt as u8;
    out[16..64].copy_from_slice(vk);
    out[64..96].copy_from_slice(opt_rand);
    out[96..128].copy_from_slice(ctx32);
    out
}

/// Build the 40-byte input to `0B KDF_VK(P)`: `5A 0B || 0^14 || root(24)`.
#[inline]
pub(crate) fn kdf_vk_input(root: &[u8; N]) -> [u8; 40] {
    let mut out = [0u8; 40];
    out[0] = PID;
    out[1] = DomainTag::KdfVk as u8;
    out[16..40].copy_from_slice(root);
    out
}

/// Build the 96-byte input to `04 KDF_MSG(K_v)`: `5A 04 || 0^30 || R(32) || ctx32(32)`.
#[inline]
pub(crate) fn kdf_msg_input(r: &[u8; SALT_LEN], ctx32: &[u8; CTX32_LEN]) -> [u8; 96] {
    let mut out = [0u8; 96];
    out[0] = PID;
    out[1] = DomainTag::KdfMsg as u8;
    out[32..64].copy_from_slice(r);
    out[64..96].copy_from_slice(ctx32);
    out
}

/// Build the 64-byte input to `05 H_SUBSET(K_v)`: `5A 05 || le48(J) || K_J(24) || mu(32)`.
#[inline]
pub(crate) fn h_subset_input(j: BottomAddr, k_j: &[u8; N], mu: &[u8; 32]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[0] = PID;
    out[1] = DomainTag::HSubset as u8;
    out[2..8].copy_from_slice(&j.as_u64().to_le_bytes()[..6]);
    out[8..32].copy_from_slice(k_j);
    out[32..64].copy_from_slice(mu);
    out
}

/// 42-bit bottom hypertree / FORS address `J in [0, 2^42)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BottomAddr(u64);

impl BottomAddr {
    /// Extract `J = le64decode(mu[0..8]) mod 2^42` (`BLINCS160_SPEC.pdf` §3.1).
    #[inline]
    pub(crate) fn from_mu(mu: &[u8; 32]) -> Self {
        let word = u64::from_le_bytes(mu[..8].try_into().unwrap());
        Self::from_word(word)
    }

    #[inline]
    pub(crate) const fn from_word(word: u64) -> Self {
        Self(word & HYPER_MASK)
    }

    #[inline]
    pub(crate) const fn as_u64(self) -> u64 {
        self.0
    }

    /// Global layer key index `i = J >> s_l` (`BLINCS160_SPEC.pdf` §3.3).
    #[inline]
    pub(crate) const fn layer_global_index(self, layer: Layer) -> u64 {
        self.0 >> layer.shift()
    }

    /// Subtree identifier `tree = i >> h_l` and local leaf index `k_l = i mod 2^{h_l}`.
    #[inline]
    pub(crate) fn layer_coords(self, layer: Layer) -> (u64, u64, usize) {
        let global_idx = self.layer_global_index(layer);
        let h = layer.height();
        let tree = global_idx >> h;
        let local = usize::try_from(global_idx & ((1u64 << h) - 1)).unwrap();
        (global_idx, tree, local)
    }
}

/// Validated hypertree layer (`0..=3` height-7 lower layers, `4` height-14 top layer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Layer(u8);

impl Layer {
    pub(crate) const ALL: [Self; HT_LAYERS] = [Self(0), Self(1), Self(2), Self(3), Self(4)];
    pub(crate) const LOWER: [Self; HT_LOW_LAYERS] = [Self(0), Self(1), Self(2), Self(3)];
    pub(crate) const TOP: Self = Self(4);

    #[inline]
    pub(crate) const fn index(self) -> usize {
        self.0 as usize
    }

    #[inline]
    pub(crate) const fn as_u8(self) -> u8 {
        self.0
    }

    #[inline]
    pub(crate) const fn is_top(self) -> bool {
        self.0 == 4
    }

    #[inline]
    pub(crate) const fn height(self) -> usize {
        if self.is_top() { HT_TOP_HEIGHT } else { HT_LOW_HEIGHT }
    }

    /// Cumulative shift `s_l = sum_{j < l} h_j`: `[0, 7, 14, 21, 28]`.
    #[inline]
    pub(crate) const fn shift(self) -> usize {
        self.index() * HT_LOW_HEIGHT
    }

    #[inline]
    pub(crate) const fn wire_offset(self) -> usize {
        WIRE_HT_OFF + self.index() * HT_LOW_LAYER_LEN
    }

    #[inline]
    pub(crate) const fn wire_len(self) -> usize {
        if self.is_top() { HT_TOP_LAYER_LEN } else { HT_LOW_LAYER_LEN }
    }
}

/// Secret signing key `S` (`32` bytes).
///
/// Exposes only narrow secret-domain methods (`01 PRF_PAIR`, `02 PRF_KEY`, `03 KDF_SALT`) and
/// never hands out `S` or a raw `TreeHasher`, structurally preventing secret/public key mixups.
#[derive(Clone, Copy)]
pub(crate) struct SecretKey([u8; 32]);

impl SecretKey {
    pub(crate) fn derive(seed: &[u8; SEED_LEN]) -> Self {
        Self(derive_key(CTX_SECRET_SEED, seed))
    }

    #[cfg(test)]
    pub(crate) const fn from_raw(s: [u8; 32]) -> Self {
        Self(s)
    }

    /// Derive all `2,048` FORS secret pairs (`4,096` 24-byte leaf secrets) for FORS tree `tree_r`
    /// (`0..19`) at `j` via `01 PRF_PAIR` (16 B -> 48 B XOF, single BLAKE3 root compression each).
    pub(crate) fn derive_fors_tree_secret_pairs(&self, j: BottomAddr, tree_r: usize, out: &mut [[u8; PRF_PAIR_LEN]]) {
        assert!(tree_r < FORS_K);
        assert_eq!(out.len(), FORS_T / 2);
        let start_pair = u32::try_from(tree_r * (FORS_T / 2)).unwrap();
        let j_u64 = j.as_u64();
        for (offset, dst) in out.iter_mut().enumerate() {
            let pair = start_pair + u32::try_from(offset).unwrap();
            let hdr = domain_header(DomainTag::PrfPair, FORS_LAYER_BYTE, PRF_ROLE_FORS, j_u64, pair);
            *dst = keyed_xof_48(&self.0, &hdr);
        }
    }

    /// Derive all `26` Winternitz secret pairs (`52` 24-byte chain starts) for one leaf via `01 PRF_PAIR`.
    pub(crate) fn derive_wots_secret_pairs_one(&self, layer: Layer, global_idx: u64, out: &mut [[u8; PRF_PAIR_LEN]; WOTS_PAIRS]) {
        let layer_u8 = layer.as_u8();
        for (pair, dst) in out.iter_mut().enumerate() {
            let hdr = domain_header(DomainTag::PrfPair, layer_u8, PRF_ROLE_WOTS, global_idx, u32::try_from(pair).unwrap());
            *dst = keyed_xof_48(&self.0, &hdr);
        }
    }

    /// Derive `leaves.len() * 26` Winternitz secret pairs (`48` B each) via `01 PRF_PAIR`.
    pub(crate) fn derive_wots_secret_pairs_many(&self, leaves: &[(Layer, u64)], out: &mut [[u8; PRF_PAIR_LEN]]) {
        let total = leaves.len() * WOTS_PAIRS;
        assert!(out.len() >= total);
        let mut slot = 0usize;
        for &(layer, global_idx) in leaves {
            let layer_u8 = layer.as_u8();
            for pair in 0..WOTS_PAIRS {
                let hdr = domain_header(DomainTag::PrfPair, layer_u8, PRF_ROLE_WOTS, global_idx, u32::try_from(pair).unwrap());
                out[slot] = keyed_xof_48(&self.0, &hdr);
                slot += 1;
            }
        }
    }

    /// Derive the 24-byte FORS subset key `K_J` at bottom address `j` via `02 PRF_KEY`.
    pub(crate) fn derive_subset_key(&self, j: BottomAddr) -> [u8; N] {
        let input = domain_header(DomainTag::PrfKey, 0, 0, j.as_u64(), 0);
        first_n(&keyed(&self.0, &input))
    }

    /// Derive the 32-byte per-imprint salt-hashing key `K_salt` via `03 KDF_SALT`.
    pub(crate) fn derive_salt_key(&self, vk: &[u8; SIGNET_ID_LEN], opt_rand: &[u8; 32], ctx32: &[u8; CTX32_LEN]) -> [u8; 32] {
        let input = kdf_salt_input(vk, opt_rand, ctx32);
        keyed(&self.0, &input)
    }
}

/// Public compression key `P = pk_seed || 0^8` (`32` bytes, `BLINCS160_SPEC.pdf` §1).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct PublicKey([u8; 32]);

impl PublicKey {
    pub(crate) fn from_seed(pk_seed: &[u8; N]) -> Self {
        let mut p = [0u8; 32];
        p[..N].copy_from_slice(pk_seed);
        Self(p)
    }

    /// Derive the 32-byte verifying-key compression key `K_v = 0B KDF_VK(P; root)`.
    pub(crate) fn derive_kv(&self, root: &[u8; N]) -> [u8; 32] {
        let input = kdf_vk_input(root);
        keyed(&self.0, &input)
    }

    pub(crate) fn engine(&self, dispatch: Dispatch) -> HashEngine {
        HashEngine::new(self.0, dispatch)
    }
}
