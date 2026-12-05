include!("../tools/require_nextest.rs");

use crate::coding::{encode_wots, extract_fors_indices, hc16_row51_bytes};
use crate::content::{hash_message_slice, hash_message_with};
use crate::engine::{Dispatch, VarlenScratch};
use crate::params::{
    BottomAddr, CTX_CTX32, CTX_GENERATE_SIGNET, CTX32_LEN, DomainTag, FORS_A, FORS_K, FORS_LAYER_BYTE, FORS_RECORD_LEN, FORS_T, HT_LAYERS, HT_LOW_HEIGHT,
    HT_TOP_HEIGHT, HYPER_BITS, IMPRINT_LEN, Layer, MAX_CONTEXT_LEN, N, PID, PRF_PAIR_LEN, PRF_ROLE_FORS, PRF_ROLE_WOTS, PublicKey, SALT_LEN, SEED_LEN,
    SIGNET_ID_LEN, SUITE_NAME, SecretKey, WIRE_FORS_OFF, WIRE_HT_OFF, WIRE_HT_TOP_OFF, WIRE_KJ_OFF, WOTS_LEN, WOTS_PAIRS, WOTS_SIGMA, WOTS_STEPS, derive_key,
    domain_header, domain_prefix12, ensure_init, h_subset_input, kdf_msg_input, kdf_salt_input, kdf_vk_input, keyed, keyed_xof_48, write_40_block, write_64,
};
use crate::randomness::{SEED_FILE_LEN, expand_pool, mix_pool, read_exact_seed, read_monotonic_clock, read_os_randomness};
use crate::{Context, ContextTooLong, Imprint, InvalidImprint, Randomness, Signet, SignetId, VerifyError, compute_k1, compute_subset_digest, generate_seed};
use blake3_servil_core::throughput::Block;
use std::error::Error;
use std::fs;
use std::io::{self, Cursor, ErrorKind, Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

const REF_VK_HEX: &str = "83e7de46cf5fb57a8f0af89becb26eff239472f35c8483131b068aeb02b6f72f19a278f2bbca525f5853094209dfeccd";
const REF_CTX: Context<'static> = Context::new(b"BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14 reference vector v1");
const TEST_CTX: Context<'static> = Context::new(b"signet-160 unit test v1");

fn from_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        write!(&mut out, "{b:02x}").unwrap();
    }
    out
}

fn temp_state_dir(tag: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!("signet160-test-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    base.join("signet.salt")
}

struct FragmentedReader<'a> {
    data: &'a [u8],
    pos: usize,
    step: usize,
    interrupt_every: usize,
    calls: usize,
    saw_eof: bool,
}

impl<'a> FragmentedReader<'a> {
    fn new(data: &'a [u8], step: usize, interrupt_every: usize) -> Self {
        Self { data, pos: 0, step, interrupt_every, calls: 0, saw_eof: false }
    }
}

impl<'a> Read for FragmentedReader<'a> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        assert!(!buf.is_empty(), "read() called with empty buffer");
        assert!(!self.saw_eof, "read() called again after EOF");
        self.calls += 1;
        if self.interrupt_every > 0 && self.calls.is_multiple_of(self.interrupt_every) {
            return Err(io::Error::new(ErrorKind::Interrupted, "simulated EINTR"));
        }
        if self.pos >= self.data.len() {
            self.saw_eof = true;
            return Ok(0);
        }
        let n = (self.data.len() - self.pos).min(self.step).min(buf.len());
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[derive(Default)]
struct FailingReader {
    calls: usize,
}
impl Read for FailingReader {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        assert_eq!(self.calls, 1, "retried non-Interrupted I/O error");
        Err(io::Error::new(ErrorKind::BrokenPipe, "simulated failure"))
    }
}

struct FailAfterReader {
    remaining: usize,
    failed: bool,
}
impl Read for FailAfterReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        assert!(!self.failed, "retried non-Interrupted I/O error after prefix");
        if self.remaining > 0 {
            let n = self.remaining.min(buf.len());
            buf[..n].fill(0x5A);
            self.remaining -= n;
            return Ok(n);
        }
        self.failed = true;
        Err(io::Error::new(ErrorKind::BrokenPipe, "simulated mid-stream failure"))
    }
}

#[test]
fn spec_section_6_1_and_6_3_domain_and_winternitz_kats() {
    ensure_init();
    assert_eq!(SUITE_NAME, "BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14");
    assert_eq!(PID, 0x5A);
    assert_eq!(SIGNET_ID_LEN, 48);
    assert_eq!(IMPRINT_LEN, 13_232);

    let a: [u8; N] = core::array::from_fn(|i| u8::try_from(i).unwrap());
    let b: [u8; N] = core::array::from_fn(|i| u8::try_from(0x18 + i).unwrap());
    let mut v = [0u8; SIGNET_ID_LEN];
    v[..N].copy_from_slice(&a);
    v[N..].copy_from_slice(&b);
    let o: [u8; 32] = core::array::from_fn(|i| u8::try_from(0x30 + i).unwrap());
    let c: [u8; 32] = core::array::from_fn(|i| u8::try_from(0x50 + i).unwrap());
    let s0: [u8; 32] = core::array::from_fn(|i| u8::try_from(0x80 + i).unwrap());
    let mut p0 = [0u8; 32];
    p0[..N].copy_from_slice(&a);

    let j = BottomAddr::from_word(0x12345);
    let i_idx: u64 = j.layer_global_index(Layer::ALL[1]);
    assert_eq!(i_idx, 0x246);
    let g: u32 = 4096 * 2 + 5;
    let m0 = [0x00u8, 0x80, 0xff];

    // Row 1: PRF_PAIR (FORS g)
    let r1 = keyed_xof_48(&s0, &domain_header(DomainTag::PrfPair, FORS_LAYER_BYTE, PRF_ROLE_FORS, j.as_u64(), g >> 1));
    assert_eq!(to_hex(&r1), "3114f5aa6bb8fd9c1a33d228c20f732eed653ea3369d157eb750ed52870adc5789ace945bea9a33559f648ce91b2d64b");

    // Row 2: PRF_PAIR (l=1, c=5)
    let r2 = keyed_xof_48(&s0, &domain_header(DomainTag::PrfPair, 1, PRF_ROLE_WOTS, i_idx, 5 >> 1));
    assert_eq!(to_hex(&r2), "7d60f0ceea99ef0d3844621ca68c5af3ad84cbfc5697ee3e9f9ec59b74f6b9ca382f5b0003b62a4097a08b2a71acf211");

    // Row 3: PRF_KEY (J)
    let r3 = keyed(&s0, &domain_header(DomainTag::PrfKey, 0, 0, j.as_u64(), 0));
    assert_eq!(to_hex(&r3[..N]), "71009f2f681502235b2acfffd20924a87bfa9a7ef85ff004");

    // Row 4: KDF_SALT (128 B)
    let r4 = keyed(&s0, &kdf_salt_input(&v, &o, &c));
    assert_eq!(to_hex(&r4), "bf1d2c0abb040962c3a4b79d3b7d168756ae2fe358ca756165cb8ec6c819f914");

    // Row 5: H_SALT (M0)
    assert_eq!(to_hex(&hash_message_slice(&o, &m0)), "368009da61f7c221dd9de5447c098c7c2c610a01b51ee710c03c67268bc3347a");

    // Row 6: KDF_VK (40 B)
    let kv0 = keyed(&p0, &kdf_vk_input(&b));
    assert_eq!(to_hex(&kv0), "c30a423534ba6bb0a39fd730e52ad96fff6a0a9816fb86d0525181634181db36");

    // Row 7: KDF_MSG (96 B)
    let r7 = keyed(&kv0, &kdf_msg_input(&o, &c));
    assert_eq!(to_hex(&r7), "19fa73c8669d939d105f99903ddf2cc171f2f836d298837a0ede20ffe4e68eb8");

    // Row 8: H_SUBSET (64 B)
    let r8 = keyed(&kv0, &h_subset_input(j, &a, &o));
    assert_eq!(to_hex(&r8), "02c7c109486635749fc274e263817779b730f2ddc8c2796f12e325a58f1da599");

    // Row 9: H_MSG (M0)
    assert_eq!(to_hex(&hash_message_slice(&c, &m0)), "73708d0000fb767589c4a9b8ee87576548a709def43fd16bd4934ade90d7c268");

    // Row 10: FORS_LEAF (40 B)
    let mut blk40 = [0u8; 64];
    write_40_block(&mut blk40, domain_header(DomainTag::ForsLeaf, 0, 0, j.as_u64(), g), &a);
    assert_eq!(to_hex(&keyed(&p0, &blk40[..40])[..N]), "1cf589251a9d39c1bffd1771fec3c0dcc84f849586843496");

    // Row 11: CHAIN_STEP (p=9)
    write_40_block(&mut blk40, domain_header(DomainTag::ChainStep, 1, 5, i_idx, 9), &a);
    assert_eq!(to_hex(&keyed(&p0, &blk40[..40])[..N]), "675aebe7b298766906224df7c4bb13ec1dea071abee23f1e");

    // Row 12: WOTS_OTK_NODE (h=5)
    let mut buf64 = [0u8; 64];
    write_64(&mut buf64, domain_header(DomainTag::WotsOtkNode, 1, 5, i_idx, 0), &a, &b);
    assert_eq!(to_hex(&keyed(&p0, &buf64)[..N]), "75e6de5e68441e83734e0554365fe9b7f2cdac2d0938877a");

    // Row 13: NODE (FORS h=2)
    write_64(&mut buf64, domain_header(DomainTag::Node, FORS_LAYER_BYTE, 2, j.as_u64(), g >> 3), &a, &b);
    assert_eq!(to_hex(&keyed(&p0, &buf64)[..N]), "fdf2b713070f62344e399c2a515e05b95919fd33420eed5b");

    // Row 14: H_COMMIT_NODE (h=4)
    write_64(&mut buf64, domain_header(DomainTag::HCommitNode, 0, 4, j.as_u64(), 0), &a, &b);
    assert_eq!(to_hex(&keyed(&p0, &buf64)[..N]), "a49ffbbd5ba68e2a05bdaffdbe2a605274dbf24e707c3618");

    // Context hashing KATs (§6.1)
    assert_eq!(Context::EMPTY.to_ctx32(), [0u8; CTX32_LEN]);
    assert_eq!(to_hex(&Context::new(b"example-context").to_ctx32()), "0f5347afd4de58315f8fbd1046730c70b6cfd8fbf1a68ba4a53affe91c962bc6");

    // Multi-chunk raw-message KATs under key C = 50..6f (§6.1)
    for (len, want_hex) in [
        (0usize, "e43490a86539a6373a839cf6aa356c1658d91285d215ca2993a716127aea06a8"),
        (64, "df844d099822e427ba3ff09a7e4c5420d8d1c55575bb39b72b552781378e8e31"),
        (65, "55e7b4d31048220e9f69b613045545c5bcdb028e6799acc8b8bb94301f1a74cc"),
        (1024, "b21ff9c40036698d7545824a460610a4e2f16e464cc54b34a9ff4a8bd1b5b5d2"),
        (1025, "0d5ca056908a2484486143ad3b5406ae5ed8c6fefb42083ea63ddc9b844a2193"),
    ] {
        let msg: Vec<u8> = (0..len).map(|k| u8::try_from(k % 251).unwrap()).collect();
        assert_eq!(to_hex(&hash_message_slice(&c, &msg)), want_hex, "multi-chunk H_MSG len={len} mismatch");
    }

    // Hypercube Winternitz Row-51 spot-check & encoding vectors (§6.3)
    let row51 = hc16_row51_bytes();
    assert_eq!(row51.len(), 6_504);
    assert_eq!(to_hex(&row51[6_480..6_504]), "40997857d89ee4d3531d8f9a8c54882d1c8c7e86684e6e22");

    let mut want_zero = [0u8; WOTS_LEN];
    want_zero[34..].fill(15);
    assert_eq!(encode_wots(&[0x00u8; N]), want_zero);
    assert_eq!(want_zero.iter().map(|&d| usize::from(d)).sum::<usize>(), WOTS_SIGMA);

    let want_ff: [u8; WOTS_LEN] = [
        13, 9, 4, 4, 0, 1, 2, 5, 1, 5, 0, 13, 3, 6, 5, 12, 5, 7, 4, 10, 6, 1, 6, 15, 2, 4, 2, 8, 9, 5, 7, 2, 8, 4, 2, 9, 7, 2, 11, 0, 1, 3, 4, 7, 8, 8, 8, 1,
        0, 0, 8, 3,
    ];
    assert_eq!(encode_wots(&[0xffu8; N]), want_ff);
    assert_eq!(want_ff.iter().map(|&d| usize::from(d)).sum::<usize>(), WOTS_SIGMA);

    let want_seq: [u8; WOTS_LEN] = [
        0, 7, 3, 7, 14, 10, 10, 10, 14, 12, 6, 6, 9, 1, 6, 3, 5, 14, 5, 0, 7, 5, 1, 0, 3, 6, 4, 9, 0, 3, 4, 9, 2, 4, 2, 2, 6, 0, 14, 2, 3, 8, 7, 0, 5, 0, 10,
        2, 2, 5, 2, 1,
    ];
    assert_eq!(encode_wots(&a), want_seq);
    assert_eq!(want_seq.iter().map(|&d| usize::from(d)).sum::<usize>(), WOTS_SIGMA);
}

#[test]
fn spec_section_6_2_end_to_end_kats_and_33_negative_checks() {
    ensure_init();
    let s: [u8; 32] = core::array::from_fn(|i| u8::try_from(i).unwrap());
    let pk_seed: [u8; N] = core::array::from_fn(|i| u8::try_from(0x20 + i).unwrap());
    let sk = Signet::from_raw_keys_for_test(s, pk_seed);

    // KeyGen_internal(S, pk_seed) exact root and derived K_v (§6.2)
    assert_eq!(to_hex(&sk.id().as_bytes()[..N]), to_hex(&pk_seed));
    assert_eq!(to_hex(&sk.id().as_bytes()[N..]), "cba3fc8cec938876f9cff3a00c052a6be25451f7e7fb890a");
    assert_eq!(to_hex(sk.id().kv()), "172094fef4c354f6d106eea089967b3089d9166d215280b2942d751786a79ac5");

    // Vector A intermediate transcript checks
    let opt_a: [u8; 32] = core::array::from_fn(|i| u8::try_from(0x38 + i).unwrap());
    let ctx_a: [u8; CTX32_LEN] = core::array::from_fn(|i| u8::try_from(0x58 + i).unwrap());
    let msg_a = b"BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14 test vector";
    assert_eq!(msg_a.len(), 49);

    let s_key = SecretKey::from_raw(s);
    let k_salt = s_key.derive_salt_key(sk.id().as_bytes(), &opt_a, &ctx_a);
    assert_eq!(to_hex(&k_salt), "b77ec0eeeb041fdef0d14bc3185c33422600ef8b633f9048d84bd4b09c46e5d0");
    let r = hash_message_slice(&k_salt, msg_a);
    assert_eq!(to_hex(&r), "d5c6387bd3bcaa6ee2742dec350fb6eb73c3a467790d491942aa8757b6ceb361");
    let k_1 = compute_k1(sk.id().kv(), &r, &ctx_a);
    assert_eq!(to_hex(&k_1), "febade18e71dda98571c2d1f3a3e1a13c1db740b04a97b16e25ba0a12d2c00d1");
    let mu = hash_message_slice(&k_1, msg_a);
    assert_eq!(to_hex(&mu), "2abc7444a97f9c5b9b6cd8d5c3c55c25faa0ad682f3e227fdf2e02e233b62c79");
    let j = BottomAddr::from_mu(&mu);
    assert_eq!(j.as_u64(), 0x3a9_4474_bc2a);
    let k_j = s_key.derive_subset_key(j);
    assert_eq!(to_hex(&k_j), "537d54e09c4362696ee2757a58d940c4e3b507bbb2f1a0e8");
    let x = compute_subset_digest(sk.id().kv(), j, &k_j, &mu);
    assert_eq!(to_hex(&x), "221ff8a6ace43c59b91af4d5d981e86ab88baff9763fcc81da257e7257186c2a");
    assert_eq!(extract_fors_indices(&x), [3874, 3969, 3238, 3658, 2364, 2965, 1050, 3423, 473, 3720, 2154, 2235, 2479, 1903, 3135, 2076, 1498, 2018, 1906]);

    let msg_c: Vec<u8> = (0..1025usize).map(|k| u8::try_from(k % 251).unwrap()).collect();
    let ctx_c = Context::new(b"example-context").to_ctx32();

    struct KatVec<'a> {
        name: &'a str,
        opt_rand: [u8; 32],
        ctx32: [u8; CTX32_LEN],
        msg: &'a [u8],
        want_b3: &'a str,
    }
    let vectors = [
        KatVec {
            name: "Vector A",
            opt_rand: opt_a,
            ctx32: ctx_a,
            msg: msg_a.as_slice(),
            want_b3: "9bcf7920f76253911e78541e98724217690dcf6141ead5001abee70cbf0c2a4d",
        },
        KatVec {
            name: "Vector B",
            opt_rand: [0u8; 32],
            ctx32: [0u8; CTX32_LEN],
            msg: b"".as_slice(),
            want_b3: "d9393e6ebc0270e0df0f4bacfe9552646a403e3add766b36c5b4c4bdb22ece7c",
        },
        KatVec {
            name: "Vector C",
            opt_rand: [0u8; 32],
            ctx32: ctx_c,
            msg: msg_c.as_slice(),
            want_b3: "4d5e3642f0f0d18b2eedadb953afd18dd7661813656148a9eed4f8b1ca7966a7",
        },
    ];

    let no_std_id = signet_verify::SignetId::from_bytes(sk.id().as_bytes());

    for KatVec { name, opt_rand, ctx32, msg, want_b3 } in vectors {
        let ctx = Context::from_ctx32(&ctx32);
        let sig = sk.imprint_with_draw(&opt_rand, ctx, msg);
        assert_eq!(to_hex(blake3_servil_core::convenience::hash(sig.as_bytes()).as_bytes()), want_b3, "{name}: BLAKE3-256(sig) mismatch");

        if name == "Vector A" {
            assert_eq!(to_hex(&sig.as_bytes()[56..80]), "91c06a4ba1dcd75a28d434a41b9e858ccc1f9ba277050e8b");
            assert_eq!(to_hex(&sig.as_bytes()[13208..13232]), "2c2a9293ff89676eec8ff84c010f3185ceac9f5358130454");
        }

        // Verify with both signet and standalone #![no_std] signet-verify (one-shot + streaming).
        sk.id().verify(ctx, msg, &sig).unwrap();
        let no_std_ctx = signet_verify::Context::from_ctx32(&ctx32);
        let imp_ref = signet_verify::ImprintRef::from_bytes(sig.as_bytes());
        no_std_id.verify(no_std_ctx, msg, imp_ref).unwrap();
        let mut verifier = no_std_id.verifier(no_std_ctx, imp_ref);
        for chunk in msg.chunks(137) {
            verifier.update(chunk).unwrap();
        }
        verifier.finalize().unwrap();

        // All required negative conformance checks per vector (§6.2):
        // (i) truncated (13,231 B) and extended (13,233 B)
        assert!(Imprint::try_from(&sig.as_bytes()[..IMPRINT_LEN - 1]).is_err());
        let mut extended = sig.as_bytes().to_vec();
        extended.push(0);
        assert!(Imprint::try_from(extended.as_slice()).is_err());
        // (ii) bit-0 flips at offsets 0, 32, 56, 80, 5984, 11648, 13231
        for off in [0usize, 32, 56, 80, 5_984, 11_648, 13_231] {
            let mut flipped = *sig.as_bytes();
            flipped[off] ^= 1;
            assert_eq!(sk.id().verify(ctx, msg, &Imprint::from_bytes(&flipped)), Err(InvalidImprint), "{name}: accepted flip at {off}");
            assert!(no_std_id.verify(no_std_ctx, msg, signet_verify::ImprintRef::from_bytes(&flipped)).is_err());
        }
        // (iii) flipping bit 0 of ctx32[0], v[0], or v[47]
        let mut bad_ctx = ctx32;
        bad_ctx[0] ^= 1;
        assert_eq!(sk.id().verify(Context::from_ctx32(&bad_ctx), msg, &sig), Err(InvalidImprint));
        let mut bad_v = *sk.id().as_bytes();
        bad_v[0] ^= 1;
        assert_eq!(SignetId::from_bytes(&bad_v).verify(ctx, msg, &sig), Err(InvalidImprint));
        bad_v[0] ^= 1;
        bad_v[SIGNET_ID_LEN - 1] ^= 1;
        assert_eq!(SignetId::from_bytes(&bad_v).verify(ctx, msg, &sig), Err(InvalidImprint));
        // (iv) mutating M (flip bit 0 of M[0], or append 0x00 when M is empty)
        let mut bad_msg = msg.to_vec();
        if bad_msg.is_empty() {
            bad_msg.push(0x00);
        } else {
            bad_msg[0] ^= 1;
        }
        assert_eq!(sk.id().verify(ctx, &bad_msg, &sig), Err(InvalidImprint));
    }
}

#[test]
fn coding_winternitz_and_fors_indices_are_exact() {
    ensure_init();
    // Verify HC16 constant-sum, digit bounds, injectivity across 1,000 pseudorandom targets,
    // and exact bit extraction for all 19 12-bit FORS indices.
    let mut seen = std::collections::HashSet::new();
    for idx in 0u32..1_000 {
        let h = keyed(&[0x5au8; 32], &idx.to_le_bytes());
        let y: [u8; N] = h[..N].try_into().unwrap();
        let digits = encode_wots(&y);
        assert!(digits[0] <= 13, "v_0 must be in 0..=13 for 192-bit rank");
        for &d in &digits {
            assert!(d <= WOTS_STEPS);
        }
        let total_v: usize = digits.iter().map(|&d| usize::from(d)).sum();
        assert_eq!(total_v, WOTS_SIGMA, "HC16 digit sum must equal 270 exact");
        assert!(seen.insert(digits), "HC16 unranking must be injective");

        let fors = extract_fors_indices(&h);
        for (r, &got) in fors.iter().enumerate() {
            let bit_off = 12 * r;
            let mut want = 0u16;
            for b in 0..12 {
                let bit = (h[(bit_off + b) / 8] >> ((bit_off + b) % 8)) & 1;
                want |= u16::from(bit) << b;
            }
            assert_eq!(got, want);
            assert!(usize::from(got) < FORS_T);
        }
    }

    let masked = BottomAddr::from_word(u64::MAX);
    assert_eq!(masked.as_u64(), (1u64 << HYPER_BITS) - 1);
    let mut hi_mu = [0u8; 32];
    hi_mu[..8].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(BottomAddr::from_mu(&hi_mu).as_u64(), (1u64 << HYPER_BITS) - 1);
    let mut top_bit_only = [0u8; 32];
    top_bit_only[..8].copy_from_slice(&(1u64 << HYPER_BITS).to_le_bytes());
    assert_eq!(BottomAddr::from_mu(&top_bit_only).as_u64(), 0);
}

#[test]
fn context_validation_ctx32_and_error_contracts() {
    ensure_init();
    assert_eq!(Context::EMPTY.as_bytes(), b"");
    assert_eq!(Context::EMPTY.to_ctx32(), [0u8; CTX32_LEN]);
    assert_eq!(Context::try_new(b""), Ok(Context::EMPTY));
    assert_eq!(Context::try_from(b"ok".as_slice()).unwrap().as_bytes(), b"ok");
    assert_eq!(Context::new(b"ok").to_ctx32(), derive_key(CTX_CTX32, b"ok"));

    let max_bytes = [0xA5u8; MAX_CONTEXT_LEN];
    let max_ctx = Context::try_new(&max_bytes).unwrap();
    assert_eq!(max_ctx.as_bytes().len(), MAX_CONTEXT_LEN);
    assert_eq!(max_ctx.to_ctx32(), derive_key(CTX_CTX32, &max_bytes));

    let raw_32 = [0x42u8; CTX32_LEN];
    let raw_ctx = Context::from_ctx32(&raw_32);
    assert_eq!(raw_ctx.as_bytes(), &raw_32);
    assert_eq!(raw_ctx.to_ctx32(), raw_32);
    assert_ne!(raw_ctx, Context::new(&raw_32));
    assert_ne!(raw_ctx.to_ctx32(), Context::new(&raw_32).to_ctx32());

    let too_long = [0u8; MAX_CONTEXT_LEN + 1];
    let err = Context::try_new(&too_long).unwrap_err();
    assert_eq!(err, ContextTooLong { len: 256 });
    assert!(err.to_string().contains("256"));
    assert!(err.source().is_none());

    assert!(InvalidImprint.to_string().contains("invalid"));
    assert!(InvalidImprint.source().is_none());

    let ve_inv: VerifyError<io::Error> = VerifyError::from(InvalidImprint);
    assert!(matches!(ve_inv, VerifyError::Invalid));
    assert!(ve_inv.to_string().contains("invalid"));
    assert!(ve_inv.source().is_none());

    let ve_io: VerifyError<io::Error> = VerifyError::from(io::Error::new(ErrorKind::BrokenPipe, "pipe"));
    assert!(matches!(ve_io, VerifyError::Source(_)));
    assert!(ve_io.to_string().contains("pipe"));
    assert!(ve_io.source().is_some());

    let sk = Signet::from_seed(&[0x31u8; SEED_LEN]);
    let vk = sk.id();
    let imp_a = sk.imprint_with_draw(&[1u8; 32], Context::new(b"app-a"), b"payload");
    let imp_empty = sk.imprint_with_draw(&[1u8; 32], Context::EMPTY, b"payload");
    let imp_raw = sk.imprint_with_draw(&[1u8; 32], raw_ctx, b"payload");
    vk.verify(Context::new(b"app-a"), b"payload", &imp_a).unwrap();
    vk.verify(Context::EMPTY, b"payload", &imp_empty).unwrap();
    vk.verify(Context::from_ctx32(&[0u8; 32]), b"payload", &imp_empty).unwrap();
    vk.verify(raw_ctx, b"payload", &imp_raw).unwrap();
    assert_eq!(vk.verify(Context::new(b"app-b"), b"payload", &imp_a), Err(InvalidImprint));
    assert_eq!(vk.verify(Context::EMPTY, b"payload", &imp_a), Err(InvalidImprint));
    assert_eq!(vk.verify(Context::new(&raw_32), b"payload", &imp_raw), Err(InvalidImprint));
}

#[test]
fn streaming_imprint_with_and_verify_with_match_slices() {
    let seed = [0x11u8; SEED_LEN];
    let sk = Signet::from_seed(&seed);
    let vk = sk.id();
    let draw = [0x22u8; 32];

    for &len in &[0usize, 1, 63, 64, 65, 1024, 16_383, 16_384, 16_385, 65_535, 65_536, 65_537, 256 * 1024, 512 * 1024, 1024 * 1024 + 19] {
        let msg: Vec<u8> = (0..len).map(|i| u8::try_from((i.wrapping_mul(37) ^ (i >> 8)) & 0xff).unwrap()).collect();
        let sig = sk.imprint_with_draw(&draw, TEST_CTX, &msg);
        vk.verify(TEST_CTX, &msg, &sig).unwrap();

        let sig_upd = sk
            .imprint_with_draw_stream(&draw, TEST_CTX, |sink| {
                for chunk in msg.chunks(7717) {
                    sink.update(chunk);
                }
                Ok::<(), io::Error>(())
            })
            .unwrap();
        assert_eq!(sig_upd, sig, "Sink::update signature differed for len {len}");

        let sig_copy = sk
            .imprint_with_draw_stream(&draw, TEST_CTX, |sink| {
                let mut frag_sign = FragmentedReader::new(&msg, 7717, 5);
                io::copy(&mut frag_sign, sink)?;
                sink.flush()?;
                Ok::<(), io::Error>(())
            })
            .unwrap();
        assert_eq!(sig_copy, sig, "io::copy signature differed for len {len}");

        let mut frag_ver = FragmentedReader::new(&msg, 11113, 3);
        vk.verify_with(TEST_CTX, &sig, |sink| {
            io::copy(&mut frag_ver, sink)?;
            Ok::<(), io::Error>(())
        })
        .unwrap();

        let mut longer = msg.clone();
        longer.push(0);
        assert_eq!(vk.verify(TEST_CTX, &longer, &sig), Err(InvalidImprint));
        if !msg.is_empty() {
            let mut flipped = msg.clone();
            flipped[len - 1] ^= 1;
            assert_eq!(vk.verify(TEST_CTX, &flipped, &sig), Err(InvalidImprint));
        }
    }

    let err = hash_message_with(&[0u8; 32], |sink| {
        io::copy(&mut FailingReader::default(), sink)?;
        Ok::<(), io::Error>(())
    })
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::BrokenPipe);
    let err_sign = sk
        .imprint_with_draw_stream(&draw, TEST_CTX, |sink| {
            io::copy(&mut FailingReader::default(), sink)?;
            Ok::<(), io::Error>(())
        })
        .unwrap_err();
    assert_eq!(err_sign.kind(), ErrorKind::BrokenPipe);
    let sig = sk.imprint_with_draw(&draw, TEST_CTX, b"x");
    assert!(matches!(
        vk.verify_with(TEST_CTX, &sig, |sink| {
            io::copy(&mut FailingReader::default(), sink)?;
            Ok::<(), io::Error>(())
        }),
        Err(VerifyError::Source(e)) if e.kind() == ErrorKind::BrokenPipe
    ));
    let err_mid = hash_message_with(&[0u8; 32], |sink| {
        io::copy(&mut FailAfterReader { remaining: 90_000, failed: false }, sink)?;
        Ok::<(), io::Error>(())
    })
    .unwrap_err();
    assert_eq!(err_mid.kind(), ErrorKind::BrokenPipe);

    assert!(matches!(
        vk.verify_with(TEST_CTX, &sig, |sink| {
            let dbg = format!("{sink:?}");
            assert!(dbg.contains("Sink"));
            sink.set_total_for_test(u64::MAX - 1);
            sink.update(b"x");
            sink.update(b"yz");
            sink.update(b"");
            assert!(sink.write(b"a").is_err());
            Ok::<(), io::Error>(())
        }),
        Err(VerifyError::Invalid)
    ));
    assert!(matches!(
        vk.verify_with(TEST_CTX, &sig, |sink| {
            sink.set_total_for_test(u64::MAX);
            sink.write_all(b"x")
        }),
        Err(VerifyError::Source(e)) if e.kind() == ErrorKind::InvalidData
    ));
}

#[test]
#[should_panic(expected = "different byte lengths across passes")]
fn imprint_with_panics_on_mismatched_pass_lengths() {
    let sk = Signet::from_seed(&[0x12u8; SEED_LEN]);
    let pass = AtomicUsize::new(0);
    let _ = sk.imprint_with_draw_stream(&[0x34u8; 32], TEST_CTX, |sink| {
        if pass.fetch_add(1, Ordering::Relaxed) == 0 {
            sink.update(b"first pass");
        }
        Ok::<(), io::Error>(())
    });
}

#[test]
#[should_panic(expected = "different bytes across passes")]
fn imprint_with_panics_on_mismatched_pass_bytes_of_equal_length() {
    let sk = Signet::from_seed(&[0x12u8; SEED_LEN]);
    let pass = AtomicUsize::new(0);
    let _ = sk.imprint_with_draw_stream(&[0x34u8; 32], TEST_CTX, |sink| {
        if pass.fetch_add(1, Ordering::Relaxed) == 0 {
            sink.update(b"same-len-A");
        } else {
            sink.update(b"same-len-B");
        }
        Ok::<(), io::Error>(())
    });
}

#[test]
fn concurrent_signing_threads_produce_identical_signatures() {
    let sk = Arc::new(Signet::from_seed(&[0x55u8; SEED_LEN]));
    let vk = sk.id();
    // Sign twice sequentially on this thread (reusing thread-local scratch across FORS & WOTS)
    // and assert byte-identical output on fresh threads (zero stale-scratch contamination).
    let first = sk.imprint_with_draw(&[0xAAu8; 32], TEST_CTX, b"repeat-1");
    let second = sk.imprint_with_draw(&[0xBBu8; 32], TEST_CTX, b"repeat-2");
    let first_again = sk.imprint_with_draw(&[0xAAu8; 32], TEST_CTX, b"repeat-1");
    assert_eq!(first, first_again);
    let sk_clone = Arc::clone(&sk);
    let (fresh1, fresh2) = thread::spawn(move || {
        (sk_clone.imprint_with_draw(&[0xAAu8; 32], TEST_CTX, b"repeat-1"), sk_clone.imprint_with_draw(&[0xBBu8; 32], TEST_CTX, b"repeat-2"))
    })
    .join()
    .unwrap();
    assert_eq!(first, fresh1);
    assert_eq!(second, fresh2);

    let expected: Vec<Imprint> = (0u8..8).map(|i| sk.imprint_with_draw(&[i; 32], TEST_CTX, &[i; 128])).collect();

    let handles: Vec<_> = (0u8..8)
        .map(|i| {
            let sk = Arc::clone(&sk);
            thread::spawn(move || sk.imprint_with_draw(&[i; 32], TEST_CTX, &[i; 128]))
        })
        .collect();
    for (i, h) in handles.into_iter().enumerate() {
        let sig = h.join().unwrap();
        assert_eq!(sig, expected[i]);
        vk.verify(TEST_CTX, &[u8::try_from(i).unwrap(); 128], &sig).unwrap();
    }
}

#[test]
fn randomness_mix_matches_python_reference() {
    ensure_init();
    let prior = [0x01u8; 32];
    let system = [0x02u8; 32];
    let pid = 4242u32;
    let clock = b"clock-reading";
    let pool = mix_pool(Some(&prior), &system, pid, clock);
    let (next_seed, run_key, keygen_key) = expand_pool(&pool);

    assert_eq!(to_hex(&next_seed), "773fb8a24a04c9493d079d7a0b66c7c4a939a293c5121727266d4dab22b98047");
    assert_eq!(to_hex(&run_key), "f52bcba17888d99e13c13003720e57f254851b3b2231b28b2f90b487ff8fbaae");
    assert_eq!(to_hex(&keygen_key), "714e99e336731b6df45c1ffe85e1b2c8e72829b66691f0d84e8e70319287b97d");

    assert_ne!(mix_pool(None, &system, pid, clock), pool);
    assert_ne!(mix_pool(Some(&prior), &system, pid + 1, clock), pool);
    assert_ne!(mix_pool(Some(&prior), &[0x03u8; 32], pid, clock), pool);
    assert_ne!(mix_pool(Some(&prior), &system, pid, b"other-clock"), pool);

    let r = Randomness::from_keys_at(run_key, keygen_key, 0);
    assert_eq!(to_hex(&r.draw()), "6371148f39d4c4b1db3157415242e067b62b55f2f91a7b7fb79f957f658e3e46");
    assert_ne!(r.draw(), r.draw());
    let rk = Randomness::from_keys_at(run_key, keygen_key, 0);
    assert_eq!(to_hex(&rk.draw_for_keygen()), "f23c0dcdc1454dabea35bc0dd65c494d14a810cd4208ee8fbe5829f0775fa14c");

    let mut frag32 = FragmentedReader::new(&[0x55u8; SEED_FILE_LEN], 5, 2);
    assert_eq!(read_exact_seed(&mut frag32).unwrap(), [0x55u8; SEED_FILE_LEN]);
    let mut frag0 = FragmentedReader::new(b"", 5, 2);
    assert_eq!(read_exact_seed(&mut frag0).unwrap_err().kind(), ErrorKind::InvalidData);
    let mut frag31 = FragmentedReader::new(&[0x55u8; SEED_FILE_LEN - 1], 5, 2);
    assert_eq!(read_exact_seed(&mut frag31).unwrap_err().kind(), ErrorKind::InvalidData);
    let mut frag33 = FragmentedReader::new(&[0x55u8; SEED_FILE_LEN + 1], 7, 3);
    assert_eq!(read_exact_seed(&mut frag33).unwrap_err().kind(), ErrorKind::InvalidData);
    assert_eq!(read_exact_seed(&mut FailingReader::default()).unwrap_err().kind(), ErrorKind::BrokenPipe);
}

#[test]
#[should_panic(expected = "randomness draw counter exhausted")]
fn randomness_draw_panics_on_counter_exhaustion() {
    ensure_init();
    let r = Randomness::from_keys_at([1u8; 32], [2u8; 32], u64::MAX);
    let _ = r.draw();
}

#[test]
fn randomness_state_file_lifecycle_and_concurrency() {
    let state = temp_state_dir("lifecycle");
    assert_eq!(Randomness::initialize(&state).unwrap_err().kind(), ErrorKind::NotFound);
    assert!(!state.exists());

    Randomness::create(&state).unwrap();
    assert_eq!(Randomness::create(&state).unwrap_err().kind(), ErrorKind::AlreadyExists);

    let init_bytes = fs::read(&state).unwrap();
    assert_eq!(init_bytes.len(), SEED_FILE_LEN);
    assert_ne!(init_bytes.as_slice(), &[0u8; 32]);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&state).unwrap().permissions().mode() & 0o077, 0);
    }

    let state_other = temp_state_dir("lifecycle-other");
    Randomness::create(&state_other).unwrap();
    assert_ne!(init_bytes, fs::read(&state_other).unwrap());
    let _ = fs::remove_dir_all(state_other.parent().unwrap());

    let rng1 = Randomness::initialize(&state).unwrap();
    let after1 = fs::read(&state).unwrap();
    assert_eq!(after1.len(), SEED_FILE_LEN);
    assert_ne!(after1, init_bytes);

    let rng2 = Randomness::initialize(&state).unwrap();
    let after2 = fs::read(&state).unwrap();
    assert_eq!(after2.len(), SEED_FILE_LEN);
    assert_ne!(after2, after1);
    assert_ne!(rng1.draw(), rng2.draw());
    assert_eq!(fs::read_dir(state.parent().unwrap()).unwrap().count(), 1);

    let shared = Arc::new(state.clone());
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let p = Arc::clone(&shared);
            thread::spawn(move || (0..10).map(|_| Randomness::initialize(&*p).unwrap().draw()).collect::<Vec<_>>())
        })
        .collect();
    let mut draws: Vec<[u8; 32]> = handles.into_iter().flat_map(|h| h.join().unwrap()).collect();
    draws.sort_unstable();
    draws.dedup();
    assert_eq!(draws.len(), 80);
    assert_eq!(fs::read(&state).unwrap().len(), SEED_FILE_LEN);
    assert_eq!(fs::read_dir(state.parent().unwrap()).unwrap().count(), 1);

    let os_a = read_os_randomness().unwrap();
    let os_b = read_os_randomness().unwrap();
    assert_ne!(os_a, os_b);
    assert_ne!(os_a, [0u8; 32]);
    assert_ne!(os_a, [1u8; 32]);

    let _ = fs::remove_dir_all(state.parent().unwrap());
}

#[test]
fn hostile_state_path_and_bad_files_are_rejected_without_clobbering() {
    let base = std::env::temp_dir().join(format!("signet160-hostile-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    let dir = base.join("a-dir");
    fs::create_dir_all(&dir).unwrap();
    assert_eq!(Randomness::initialize(&dir).unwrap_err().kind(), ErrorKind::InvalidInput);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let pub_file = base.join("public.salt");
        Randomness::create(&pub_file).unwrap();
        let before = fs::read(&pub_file).unwrap();
        fs::set_permissions(&pub_file, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(Randomness::initialize(&pub_file).unwrap_err().kind(), ErrorKind::PermissionDenied);
        assert_eq!(fs::read(&pub_file).unwrap(), before);
    }

    for (tag, bad_bytes) in [("zero", vec![]), ("short", vec![0x66u8; 31]), ("over", vec![0x77u8; 33])] {
        let f = base.join(format!("badsize-{tag}.salt"));
        fs::write(&f, &bad_bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(Randomness::initialize(&f).unwrap_err().kind(), ErrorKind::InvalidData);
        assert_eq!(fs::read(&f).unwrap(), bad_bytes);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let real_file = base.join("real.salt");
        Randomness::create(&real_file).unwrap();
        let before = fs::read(&real_file).unwrap();
        let sym = base.join("link.salt");
        symlink(&real_file, &sym).unwrap();
        assert_eq!(Randomness::initialize(&sym).unwrap_err().kind(), ErrorKind::InvalidInput);
        assert_eq!(fs::read(&real_file).unwrap(), before);
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn monotonic_clock_advances_and_is_nontrivial() {
    ensure_init();
    let c1 = read_monotonic_clock();
    thread::sleep(std::time::Duration::from_millis(2));
    let c2 = read_monotonic_clock();
    assert!(c1.len() >= 8 && c2.len() >= 8);
    assert_ne!(c1, c2);
    let p1 = mix_pool(Some(&[0x10u8; 32]), &[0x20u8; 32], 1, &c1);
    let p2 = mix_pool(Some(&[0x10u8; 32]), &[0x20u8; 32], 1, &c2);
    assert_ne!(p1, p2);
}

#[test]
fn signet_generate_produces_distinct_valid_signets() {
    ensure_init();
    let local_a = [0x11u8; 32];
    let local_b = [0x22u8; 32];
    let os_a = [0x33u8; 32];
    let os_b = [0x44u8; 32];
    let s_aa = generate_seed(&local_a, &os_a);
    let s_ba = generate_seed(&local_b, &os_a);
    let s_ab = generate_seed(&local_a, &os_b);
    assert_ne!(s_aa, s_ba);
    assert_ne!(s_aa, s_ab);
    assert_ne!(s_ba, s_ab);
    let mut expected_input = [0u8; 64];
    expected_input[..32].copy_from_slice(&local_a);
    expected_input[32..].copy_from_slice(&os_a);
    assert_eq!(s_aa, derive_key(CTX_GENERATE_SIGNET, &expected_input));

    let dir = temp_state_dir("generate");
    Randomness::create(&dir).unwrap();
    let rng = Randomness::initialize(&dir).unwrap();

    let s1 = Signet::generate(&rng).unwrap();
    let s2 = Signet::generate(&rng).unwrap();
    assert_ne!(s1.seed(), s2.seed());
    assert_ne!(s1.id(), s2.id());
    assert_eq!(Signet::from_seed(s1.seed()).id(), s1.id());

    let imp1 = s1.imprint(&rng, TEST_CTX, b"release-1");
    s1.id().verify(TEST_CTX, b"release-1", &imp1).unwrap();
    assert_eq!(s2.id().verify(TEST_CTX, b"release-1", &imp1), Err(InvalidImprint));

    let _ = fs::remove_dir_all(dir.parent().unwrap());
}

#[test]
fn debug_redacts_secrets() {
    let seed = [0xabu8; SEED_LEN];
    let sk = Signet::from_seed(&seed);
    let s = format!("{sk:?}");
    assert!(!s.contains("abababab"), "Signet Debug leaked seed: {s}");
    assert!(s.contains(&to_hex(sk.id().as_bytes())));

    let rng = Randomness::from_keys_at([0xcdu8; 32], [0xefu8; 32], 0);
    assert_eq!(format!("{rng:?}"), "Randomness { .. }");

    let sig = sk.imprint_with_draw(&[1u8; 32], TEST_CTX, b"dbg");
    let sd = format!("{sig:?}");
    assert!(sd.contains(SUITE_NAME) && sd.contains("13232 bytes") && sd.contains(&to_hex(&sig.as_bytes()[..SALT_LEN])));
}

#[test]
fn create_alone_initializes_blake3_in_fresh_process() {
    let state = temp_state_dir("create-only");
    Randomness::create(&state).unwrap();
    assert_eq!(fs::read(&state).unwrap().len(), SEED_FILE_LEN);
    let _ = fs::remove_dir_all(state.parent().unwrap());
}

#[test]
fn initialize_alone_initializes_blake3_in_fresh_process() {
    let state = temp_state_dir("init-only");
    fs::write(&state, [0x42u8; 32]).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&state, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let rng = Randomness::initialize(&state).unwrap();
    let _ = rng.draw();
    let _ = fs::remove_dir_all(state.parent().unwrap());
}

#[test]
fn signing_key_alone_initializes_blake3_in_fresh_process() {
    let sk = Signet::from_seed(&[3u8; SEED_LEN]);
    assert_eq!(sk.id().as_bytes().len(), SIGNET_ID_LEN);
}

#[test]
fn reentrant_producer_can_sign_and_verify_without_borrowing_panic() {
    let sk = Signet::from_seed(&[0x44u8; SEED_LEN]);
    let vk = sk.id();
    let inner_sig = sk.imprint_with_draw(&[9u8; 32], TEST_CTX, b"inner");

    let produce = |prefix_len: usize, sink: &mut crate::Sink<'_>| -> io::Result<()> {
        if prefix_len > 0 {
            sink.update(&vec![0x41u8; prefix_len]);
        }
        let nested = sk.imprint_with_draw_stream(&[8u8; 32], TEST_CTX, |s| {
            s.update(b"nested");
            Ok::<(), io::Error>(())
        })?;
        vk.verify_with(TEST_CTX, &nested, |s| {
            s.update(b"nested");
            Ok::<(), io::Error>(())
        })
        .unwrap();
        vk.verify(TEST_CTX, b"inner", &inner_sig).unwrap();
        sink.update(b"outer");
        Ok(())
    };

    let outer = sk.imprint_with_draw_stream(&[7u8; 32], TEST_CTX, |s| produce(0, s)).unwrap();
    vk.verify(TEST_CTX, b"outer", &outer).unwrap();
    vk.verify_with(TEST_CTX, &outer, |s| produce(0, s)).unwrap();

    let mut expected_big = vec![0x41u8; 32 * 1024];
    expected_big.extend_from_slice(b"outer");
    let outer_big = sk.imprint_with_draw_stream(&[6u8; 32], TEST_CTX, |s| produce(32 * 1024, s)).unwrap();
    vk.verify(TEST_CTX, &expected_big, &outer_big).unwrap();
    vk.verify_with(TEST_CTX, &outer_big, |s| produce(32 * 1024, s)).unwrap();
}

#[test]
fn hypertree_layer_coordinates_match_spec_boundaries() {
    let max_j = BottomAddr::from_word((1u64 << HYPER_BITS) - 1);
    let expected_trees = [(1u64 << 35) - 1, (1u64 << 28) - 1, (1u64 << 21) - 1, (1u64 << 14) - 1, 0];
    for layer in Layer::ALL {
        let li = layer.index();
        let (global_idx, tree, local) = max_j.layer_coords(layer);
        assert_eq!(global_idx, max_j.as_u64() >> (li * HT_LOW_HEIGHT));
        assert_eq!(tree, expected_trees[li]);
        let max_local = if li == HT_LAYERS - 1 { (1usize << HT_TOP_HEIGHT) - 1 } else { (1usize << HT_LOW_HEIGHT) - 1 };
        assert_eq!(local, max_local);
    }
}

#[test]
fn public_sign_with_shared_randomness_works_on_fresh_thread() {
    let state = temp_state_dir("fresh-thread-sign");
    Randomness::create(&state).unwrap();
    let rng = Arc::new(Randomness::initialize(&state).unwrap());
    let sk = Arc::new(Signet::from_seed(&[0x77u8; SEED_LEN]));
    let vk = sk.id();

    let rng_t = Arc::clone(&rng);
    let sk_t = Arc::clone(&sk);
    let sig = thread::spawn(move || sk_t.imprint(&rng_t, TEST_CTX, b"fresh thread message")).join().unwrap();
    vk.verify(TEST_CTX, b"fresh thread message", &sig).unwrap();
    let _ = fs::remove_dir_all(state.parent().unwrap());
}

#[test]
fn all_public_operations_fit_within_128kib_stack_budget() {
    let handle = thread::Builder::new()
        .name("signet-stack-budget".to_owned())
        .stack_size(128 * 1024)
        .spawn(|| {
            let state = temp_state_dir("stack-128k");
            Randomness::create(&state).unwrap();
            let rng = Randomness::initialize(&state).unwrap();
            let sk = Signet::generate(&rng).unwrap();
            let vk = SignetId::from_bytes(sk.id().as_bytes());

            let small = b"bounded stack budget check";
            let s_small = sk.imprint(&rng, TEST_CTX, small);
            vk.verify(TEST_CTX, small, &s_small).unwrap();
            let s_small_r = sk
                .imprint_with(&rng, TEST_CTX, |sink| {
                    io::copy(&mut Cursor::new(small), sink)?;
                    Ok::<(), io::Error>(())
                })
                .unwrap();
            vk.verify_with(TEST_CTX, &s_small_r, |sink| {
                io::copy(&mut Cursor::new(small), sink)?;
                Ok::<(), io::Error>(())
            })
            .unwrap();

            let big = vec![0xA5u8; 100 * 1024];
            let s_big = sk
                .imprint_with(&rng, TEST_CTX, |sink| {
                    io::copy(&mut Cursor::new(&big), sink)?;
                    Ok::<(), io::Error>(())
                })
                .unwrap();
            vk.verify_with(TEST_CTX, &s_big, |sink| {
                io::copy(&mut Cursor::new(&big), sink)?;
                Ok::<(), io::Error>(())
            })
            .unwrap();
            vk.verify(TEST_CTX, &big, &s_big).unwrap();

            let _ = fs::remove_dir_all(state.parent().unwrap());
        })
        .unwrap();
    handle.join().unwrap();
}

#[test]
fn stateful_lifecycle_and_trait_contracts() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Signet>();
    assert_send_sync::<SignetId>();
    assert_send_sync::<Imprint>();
    assert_send_sync::<Randomness>();
    assert_send_sync::<Context<'static>>();
    assert_send_sync::<InvalidImprint>();
    assert_send_sync::<ContextTooLong>();
    assert_send_sync::<VerifyError>();

    let d1 = temp_state_dir("lifecycle-contract-1");
    let d2 = temp_state_dir("lifecycle-contract-2");
    Randomness::create(&d1).unwrap();
    Randomness::create(&d2).unwrap();
    let r1 = Randomness::initialize(&d1).unwrap();
    let r2 = Randomness::initialize(&d2).unwrap();

    let sk1 = Signet::from_seed(&[0x10u8; SEED_LEN]);
    let sk2 = Signet::from_seed(&[0x20u8; SEED_LEN]);
    let vk1 = sk1.id();
    let vk1_copy = vk1;
    let vk1_rt = SignetId::try_from(vk1.as_bytes().as_slice()).unwrap();
    let vk2 = sk2.id();
    assert_eq!(vk1, vk1_copy);
    assert_eq!(vk1, vk1_rt);
    assert_ne!(vk1, vk2);

    let s1a = sk1.imprint(&r1, TEST_CTX, b"alpha");
    let s1b = sk1.imprint(&r1, TEST_CTX, b"alpha");
    assert_ne!(s1a, s1b, "distinct draws must yield distinct signatures");
    let s1a_clone = s1a.clone();
    assert_eq!(s1a, s1a_clone);
    assert_eq!(Imprint::try_from(s1a.as_bytes().as_slice()).unwrap(), s1a);

    let s2 = sk2
        .imprint_with(&r2, TEST_CTX, |sink| {
            sink.update(b"beta");
            Ok::<(), io::Error>(())
        })
        .unwrap();
    vk1.verify(TEST_CTX, b"alpha", &s1a).unwrap();
    vk1_rt
        .verify_with(TEST_CTX, &s1b, |sink| {
            sink.update(b"alpha");
            Ok::<(), io::Error>(())
        })
        .unwrap();
    vk2.verify(TEST_CTX, b"beta", &s2).unwrap();
    assert_eq!(vk1.verify(TEST_CTX, b"beta", &s2), Err(InvalidImprint));
    assert_eq!(vk2.verify(TEST_CTX, b"alpha", &s1a), Err(InvalidImprint));

    let _ = fs::remove_dir_all(d1.parent().unwrap());
    let _ = fs::remove_dir_all(d2.parent().unwrap());
}

#[test]
fn hash_engine_primitives_match_reference_and_boundaries() {
    ensure_init();
    let pk_seed = [0x3cu8; N];
    let mut p_key = [0u8; 32];
    p_key[..N].copy_from_slice(&pk_seed);
    let pk = PublicKey::from_seed(&pk_seed);
    let core = pk.engine(Dispatch::OnCore);
    let bulk = pk.engine(Dispatch::Bulk);

    // 1. hash_short & hash_short_n match keyed(P, data) across 0..=64 bytes.
    for len in [0usize, 1, 16, 24, 40, 64] {
        let data: Vec<u8> = (0..len).map(|i| u8::try_from((i * 29 + 7) & 0xff).unwrap()).collect();
        let want = keyed(&p_key, &data);
        assert_eq!(core.hash_short(&data), want);
        assert_eq!(core.hash_short_n(&data), want[..N]);
        assert_eq!(bulk.hash_short(&data), want);
    }

    // 2. hash_many_64, hash_pairs_24_with_scratch, and hash_fors_leaves match scalar keyed hash across counts.
    let mut raw40 = [Block::ZERO; WOTS_LEN];
    let mut raw64 = [Block::ZERO; WOTS_LEN];
    let mut pair_children = [[0u8; N]; WOTS_LEN * 2];
    let pair_prefix = domain_prefix12(DomainTag::Node, 0xFF, 2, 0x1122_3344);
    for i in 0..WOTS_LEN {
        let hdr = domain_header(DomainTag::ForsLeaf, 0, 0, u64::try_from(i).unwrap(), u32::try_from(i).unwrap());
        let left: [u8; N] = core::array::from_fn(|j| u8::try_from((i * 31 + j * 17 + 1) & 0xff).unwrap());
        let right: [u8; N] = core::array::from_fn(|j| u8::try_from((i * 41 + j * 13 + 3) & 0xff).unwrap());
        write_40_block(&mut raw40[i].0, hdr, &left);
        write_64(&mut raw64[i].0, hdr, &left, &right);
        pair_children[2 * i] = left;
        pair_children[2 * i + 1] = right;
    }
    let mut scratch_blks = [Block::ZERO; WOTS_LEN];
    let mut scratch_out32 = [[0u8; 32]; WOTS_LEN];
    for count in [0usize, 1, 2, 7, 8, 9, 11, 15, 16, FORS_K, 31, 32, 33, WOTS_LEN] {
        let mut out40_b = vec![[0u8; N]; count];
        let mut out40_c = vec![[0u8; N]; count];
        let mut out64_b = vec![[0u8; N]; count];
        let mut out64_c = vec![[0u8; N]; count];
        let mut pairs_b = vec![[0u8; N]; count];
        let mut pairs_c = vec![[0u8; N]; count];
        bulk.hash_fors_leaves(&mut raw40[..count], &mut scratch_out32[..count], &mut out40_b);
        core.hash_fors_leaves(&mut raw40[..count], &mut scratch_out32[..count], &mut out40_c);
        bulk.hash_many_64(&raw64[..count], &mut scratch_out32[..count], &mut out64_b);
        core.hash_many_64(&raw64[..count], &mut scratch_out32[..count], &mut out64_c);
        bulk.hash_pairs_24_with_scratch(&pair_prefix, 13, &pair_children[..count * 2], &mut scratch_blks, &mut scratch_out32, &mut pairs_b);
        core.hash_pairs_24_with_scratch(&pair_prefix, 13, &pair_children[..count * 2], &mut scratch_blks, &mut scratch_out32, &mut pairs_c);
        for i in 0..count {
            assert_eq!(out40_b[i], keyed(&p_key, &raw40[i].0[..40])[..N]);
            assert_eq!(out40_c[i], keyed(&p_key, &raw40[i].0[..40])[..N]);
            assert_eq!(out64_b[i], keyed(&p_key, &raw64[i].0)[..N]);
            assert_eq!(out64_c[i], keyed(&p_key, &raw64[i].0)[..N]);
            let mut p64 = [0u8; 64];
            write_64(
                &mut p64,
                domain_header(DomainTag::Node, 0xFF, 2, 0x1122_3344, 13 + u32::try_from(i).unwrap()),
                &pair_children[2 * i],
                &pair_children[2 * i + 1],
            );
            assert_eq!(pairs_b[i], keyed(&p_key, &p64)[..N]);
            assert_eq!(pairs_c[i], keyed(&p_key, &p64)[..N]);
        }
    }

    // 3. hash_chains_fixed and hash_chains_varlen_with_scratch match scalar chain stepping.
    let scalar_chain = |hdr: [u8; 16], val: [u8; N], steps: u32| -> [u8; N] {
        let mut cur = [0u8; 40];
        cur[..16].copy_from_slice(&hdr);
        cur[16..40].copy_from_slice(&val);
        let mut step = u32::from_le_bytes(hdr[12..16].try_into().unwrap());
        for _ in 0..steps {
            let h = keyed(&p_key, &cur);
            step += 1;
            cur[12..16].copy_from_slice(&step.to_le_bytes());
            cur[16..40].copy_from_slice(&h[..N]);
        }
        cur[16..40].try_into().unwrap()
    };

    let mut hdrs = [[0u8; 16]; WOTS_LEN];
    let mut vals = [[0u8; N]; WOTS_LEN];
    let mut fixed_in = [Block::ZERO; WOTS_LEN];
    for i in 0..WOTS_LEN {
        hdrs[i] = domain_header(DomainTag::ChainStep, 0, u8::try_from(i).unwrap(), 7, 0);
        vals[i] = core::array::from_fn(|k| u8::try_from((i * 19 + k * 23 + 7) & 0xff).unwrap());
        write_40_block(&mut fixed_in[i].0, hdrs[i], &vals[i]);
    }
    let mut fixed_out = [[0u8; N]; WOTS_LEN];
    for fixed_steps in [0u32, 1, 5, u32::from(WOTS_STEPS)] {
        let mut work = fixed_in;
        bulk.hash_chains_fixed(&mut work, fixed_steps, &mut scratch_out32, &mut fixed_out);
        for i in 0..WOTS_LEN {
            assert_eq!(fixed_out[i], scalar_chain(hdrs[i], vals[i], fixed_steps));
        }
    }
    let mut single_fixed = [[0u8; N]; 1];
    let mut single_blk = [fixed_in[0]];
    core.hash_chains_fixed(&mut single_blk, 5, &mut scratch_out32[..1], &mut single_fixed);
    assert_eq!(single_fixed[0], scalar_chain(hdrs[0], vals[0], 5));

    let mut var_steps: [u32; WOTS_LEN] = core::array::from_fn(|i| u32::try_from((i * 7) % 13).unwrap());
    var_steps[17] = u32::from(WOTS_STEPS); // Unique strict maximum -> exercises single-surviving-lane tail.
    assert_eq!(var_steps[0], 0);
    let mut var_hdrs = hdrs;
    let mut var_in = [Block::ZERO; WOTS_LEN];
    for i in 0..WOTS_LEN {
        let start = u32::from(WOTS_STEPS) - var_steps[i];
        var_hdrs[i][12..16].copy_from_slice(&start.to_le_bytes());
        write_40_block(&mut var_in[i].0, var_hdrs[i], &vals[i]);
    }
    let mut var_out = [[0u8; N]; WOTS_LEN];
    let mut active_idx = [0usize; WOTS_LEN];
    let mut active_rem = [0u32; WOTS_LEN];
    let mut varlen_sc = VarlenScratch { active_idx: &mut active_idx, active_rem: &mut active_rem, out32: &mut scratch_out32 };
    let mut var_work = var_in;
    core.hash_chains_varlen_in_place(&mut var_work, &var_steps, &mut varlen_sc, &mut var_out);
    assert_eq!(var_out[0], vals[0]);
    for i in 0..WOTS_LEN {
        assert_eq!(var_out[i], scalar_chain(var_hdrs[i], vals[i], var_steps[i]));
    }
    let mut empty_out: [[u8; N]; 0] = [];
    core.hash_chains_varlen_in_place(&mut [], &[], &mut varlen_sc, &mut empty_out);

    // 4. SecretKey PRF_PAIR matches scalar keyed_xof_48 for single, bulk, and FORS trees.
    let s_raw: [u8; 32] = core::array::from_fn(|i| u8::try_from((i * 43 + 11) & 0xff).unwrap());
    let sk_raw = SecretKey::from_raw(s_raw);
    let mut one_pairs = [[0u8; PRF_PAIR_LEN]; WOTS_PAIRS];
    sk_raw.derive_wots_secret_pairs_one(Layer::TOP, 99, &mut one_pairs);
    for (p, got) in one_pairs.iter().enumerate() {
        let hdr = domain_header(DomainTag::PrfPair, Layer::TOP.as_u8(), PRF_ROLE_WOTS, 99, u32::try_from(p).unwrap());
        assert_eq!(*got, keyed_xof_48(&s_raw, &hdr));
    }
    let leaves = [(Layer::ALL[0], 11u64), (Layer::ALL[2], 77u64), (Layer::TOP, 1234u64)];
    let mut many_pairs = vec![[0u8; PRF_PAIR_LEN]; leaves.len() * WOTS_PAIRS];
    sk_raw.derive_wots_secret_pairs_many(&leaves, &mut many_pairs);
    for (li, &(layer, gidx)) in leaves.iter().enumerate() {
        for p in 0..WOTS_PAIRS {
            let hdr = domain_header(DomainTag::PrfPair, layer.as_u8(), PRF_ROLE_WOTS, gidx, u32::try_from(p).unwrap());
            assert_eq!(many_pairs[li * WOTS_PAIRS + p], keyed_xof_48(&s_raw, &hdr));
        }
    }
    let mut fors_pairs = vec![[0u8; PRF_PAIR_LEN]; FORS_T / 2];
    let j_test = BottomAddr::from_word(0x123_4567);
    sk_raw.derive_fors_tree_secret_pairs(j_test, 3, &mut fors_pairs);
    for idx in [0usize, 1, 15, 16, 17, 31, 32, 1023, 2047] {
        let pair = u32::try_from(3 * (FORS_T / 2) + idx).unwrap();
        let hdr = domain_header(DomainTag::PrfPair, FORS_LAYER_BYTE, PRF_ROLE_FORS, j_test.as_u64(), pair);
        assert_eq!(fors_pairs[idx], keyed_xof_48(&s_raw, &hdr));
    }
    let _ = FORS_A;
}

#[test]
fn reference_vector_and_intermediate_kats_match_python_byte_for_byte() {
    assert_eq!(SUITE_NAME, "BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14");
    let seed: [u8; SEED_LEN] = core::array::from_fn(|i| u8::try_from(i).unwrap());
    let draw = [7u8; 32];
    let msg = b"hello, BLINCS-160";

    let sk = Signet::from_seed(&seed);
    assert_eq!(sk.seed(), &seed);
    assert_eq!(to_hex(sk.id().as_bytes()), REF_VK_HEX);
    assert_eq!(to_hex(sk.id().kv()), "cd7c1ba3059b0276a1d8b86decc4aadb623fd7ff37984ca976d4b9ef01784347");

    let expected = fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/test_vectors/reference-imprint-1.bin")).unwrap();
    assert_eq!(expected.len(), IMPRINT_LEN);
    let ref_sig = Imprint::try_from(expected.as_slice()).unwrap();

    // Intermediate Known Answer Tests matching `test_vectors/README.md` & `reference/blincs.py`.
    let s_key = SecretKey::derive(&seed);
    let ctx32 = REF_CTX.to_ctx32();
    assert_eq!(to_hex(&ctx32), "8bd5f8a3a15b9752570a6c11a37844c45f3ab582ffad0746ee96dada00dcdf1d");
    let k_salt = s_key.derive_salt_key(sk.id().as_bytes(), &draw, &ctx32);
    let r = hash_message_slice(&k_salt, msg);
    assert_eq!(to_hex(&r), "e2a5d22b689c9c076c44abaaa596a9bb20b37a945d340ec70bfa8f1a9de24f38");
    assert_eq!(&ref_sig.as_bytes()[..SALT_LEN], &r);
    let k_1 = compute_k1(sk.id().kv(), &r, &ctx32);
    assert_eq!(to_hex(&k_1), "daa4f344d31918a3e41783dfb63d201081a0179e72d48d42b24252115a4564dd");
    let mu = hash_message_slice(&k_1, msg);
    assert_eq!(to_hex(&mu), "0bc7391cc026599dcaaa77116d486388686387a4e7f379f82f7226119116904f");
    let j = BottomAddr::from_mu(&mu);
    assert_eq!(j.as_u64(), 0x2c0_1c39_c70b);
    let k_j = s_key.derive_subset_key(j);
    assert_eq!(to_hex(&k_j), "2485bd8b4647dab50c14f3db630b9d837bfb6257b6d877a4");
    assert_eq!(&ref_sig.as_bytes()[WIRE_KJ_OFF..WIRE_KJ_OFF + N], &k_j);
    let x = compute_subset_digest(sk.id().kv(), j, &k_j, &mu);
    assert_eq!(to_hex(&x), "a685cabcab95757821d4b4a46d8eef05072c493a817045c5d7d8af883480d827");

    let actual = sk.imprint_with_draw(&draw, REF_CTX, msg);
    assert_eq!(actual.as_bytes().as_slice(), expected.as_slice());

    let vk = SignetId::from_bytes(sk.id().as_bytes());
    vk.verify(REF_CTX, msg, &ref_sig).unwrap();
    assert_eq!(vk.verify(Context::EMPTY, msg, &ref_sig), Err(InvalidImprint));
    assert_eq!(vk.verify(REF_CTX, b"hello, blincs-160", &ref_sig), Err(InvalidImprint));
}

#[test]
fn verify_alone_initializes_blake3_in_fresh_process() {
    let raw = fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/test_vectors/reference-imprint-1.bin")).unwrap();
    let vk = SignetId::try_from(from_hex(REF_VK_HEX).as_slice()).unwrap();
    let sig = Imprint::try_from(raw.as_slice()).unwrap();
    let ref_ctx32: [u8; CTX32_LEN] = from_hex("8bd5f8a3a15b9752570a6c11a37844c45f3ab582ffad0746ee96dada00dcdf1d").try_into().unwrap();
    vk.verify(Context::from_ctx32(&ref_ctx32), b"hello, BLINCS-160", &sig).unwrap();
}

#[test]
fn context_to_ctx32_alone_initializes_blake3_in_fresh_process() {
    assert_eq!(to_hex(&REF_CTX.to_ctx32()), "8bd5f8a3a15b9752570a6c11a37844c45f3ab582ffad0746ee96dada00dcdf1d");
}

#[test]
fn verify_mu_rejects_mismatched_salt() {
    let raw = fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/test_vectors/reference-imprint-1.bin")).unwrap();
    let vk = SignetId::try_from(from_hex(REF_VK_HEX).as_slice()).unwrap();
    let sig = Imprint::try_from(raw.as_slice()).unwrap();
    let mut r: [u8; SALT_LEN] = sig.as_bytes()[..SALT_LEN].try_into().unwrap();
    let k_1 = compute_k1(vk.kv(), &r, &REF_CTX.to_ctx32());
    let mu = hash_message_slice(&k_1, b"hello, BLINCS-160");
    vk.verify_mu(&r, &mu, &sig).unwrap();

    r[0] ^= 1;
    assert_eq!(vk.verify_mu(&r, &mu, &sig), Err(InvalidImprint));
}

#[test]
fn every_signature_region_is_checked() {
    let raw = fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/test_vectors/reference-imprint-1.bin")).unwrap();
    let vk = SignetId::try_from(from_hex(REF_VK_HEX).as_slice()).unwrap();
    let sig = Imprint::try_from(raw.as_slice()).unwrap();
    let msg = b"hello, BLINCS-160";
    vk.verify(REF_CTX, msg, &sig).unwrap();

    // Flip a bit in EVERY 24-byte chunk across all 13,232 bytes (R, K_J, all 19 FORS records, all 5 HT layers).
    let mut buf = *sig.as_bytes();
    for pos in (0..IMPRINT_LEN).step_by(N).chain([
        SALT_LEN - 1,
        WIRE_KJ_OFF + N - 1,
        WIRE_FORS_OFF + FORS_RECORD_LEN - 1,
        WIRE_HT_OFF,
        WIRE_HT_TOP_OFF,
        IMPRINT_LEN - 1,
    ]) {
        buf[pos] ^= 0x01;
        assert_eq!(vk.verify(REF_CTX, msg, &Imprint::from_bytes(&buf)), Err(InvalidImprint), "bit flip at byte {pos} escaped verification");
        buf[pos] ^= 0x01;
    }

    assert!(Imprint::try_from(&raw[..IMPRINT_LEN - 1]).is_err());
    let mut over = raw.clone();
    over.push(0);
    assert!(Imprint::try_from(over.as_slice()).is_err());

    let mut bad_vk = *vk.as_bytes();
    bad_vk[0] ^= 1;
    assert_eq!(SignetId::from_bytes(&bad_vk).verify(REF_CTX, msg, &sig), Err(InvalidImprint));
    bad_vk[0] ^= 1;
    bad_vk[SIGNET_ID_LEN - 1] ^= 1;
    assert_eq!(SignetId::from_bytes(&bad_vk).verify(REF_CTX, msg, &sig), Err(InvalidImprint));
}

#[test]
fn arbitrary_imprints_never_panic_and_are_rejected() {
    let vk = SignetId::try_from(from_hex(REF_VK_HEX).as_slice()).unwrap();
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut raw = [0u8; IMPRINT_LEN];
    for iter in 0..1_000usize {
        if iter == 0 {
            raw.fill(0x00);
        } else if iter == 1 {
            raw.fill(0xff);
        } else {
            for chunk in raw.as_chunks_mut::<8>().0 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *chunk = state.to_le_bytes();
            }
        }
        let imp = Imprint::from_bytes(&raw);
        assert_eq!(vk.verify(REF_CTX, b"fuzz-target", &imp), Err(InvalidImprint));
    }
}

#[test]
fn edge_vectors_match_python_byte_for_byte() {
    let json = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/test_vectors/edge-vectors.json")).unwrap();
    let extract = |block: &str, key: &str| -> String {
        let pat = format!("\"{key}\": \"");
        let start = block.find(&pat).unwrap() + pat.len();
        let end = block[start..].find('"').unwrap();
        block[start..start + end].to_owned()
    };

    let seed: [u8; SEED_LEN] = core::array::from_fn(|i| u8::try_from(i).unwrap());
    let sk = Signet::from_seed(&seed);
    let vk = sk.id();

    let messages: [(&str, Vec<u8>); 5] = [
        ("empty", vec![]),
        ("one-byte-zero", vec![0u8]),
        ("chunk-1024", (0..1024usize).map(|i| u8::try_from((i * 31) & 0xff).unwrap()).collect()),
        ("stream-16385-high-leaf", (0..16_385usize).map(|i| u8::try_from((i * 37 + 5) & 0xff).unwrap()).collect()),
        ("raw-ctx32", vec![0x00, 0x80, 0xff]),
    ];

    let blocks: Vec<&str> = json.split("\"name\": \"").skip(1).collect();
    assert_eq!(blocks.len(), messages.len());
    for (block, (expected_name, msg)) in blocks.iter().zip(messages.iter()) {
        let name_end = block.find('"').unwrap();
        assert_eq!(&block[..name_end], *expected_name);
        let is_raw = block.contains("\"ctx_raw32\": true");
        let ctx_bytes = from_hex(&extract(block, "ctx_hex"));
        let raw_arr: [u8; CTX32_LEN];
        let ctx = if is_raw {
            raw_arr = ctx_bytes.as_slice().try_into().unwrap();
            Context::from_ctx32(&raw_arr)
        } else {
            Context::try_new(&ctx_bytes).unwrap()
        };
        assert_eq!(to_hex(&ctx.to_ctx32()), extract(block, "ctx32_hex"));
        let draw: [u8; 32] = from_hex(&extract(block, "draw_hex")).try_into().unwrap();
        let expected_sig = from_hex(&extract(block, "imprint_hex"));
        assert_eq!(expected_sig.len(), IMPRINT_LEN);

        let sig_slice = sk.imprint_with_draw(&draw, ctx, msg);
        assert_eq!(sig_slice.as_bytes().as_slice(), expected_sig.as_slice(), "slice mismatch on {expected_name}");
        let sig_stream = sk
            .imprint_with_draw_stream(&draw, ctx, |sink| {
                sink.update(msg);
                Ok::<(), io::Error>(())
            })
            .unwrap();
        assert_eq!(sig_stream, sig_slice, "stream mismatch on {expected_name}");
        vk.verify(ctx, msg, &sig_slice).unwrap();
        vk.verify_with(ctx, &sig_slice, |sink| {
            sink.update(msg);
            Ok::<(), io::Error>(())
        })
        .unwrap();

        let mut bad = *sig_slice.as_bytes();
        bad[IMPRINT_LEN - 1] ^= 1;
        assert_eq!(vk.verify(ctx, msg, &Imprint::from_bytes(&bad)), Err(InvalidImprint));
    }
}
