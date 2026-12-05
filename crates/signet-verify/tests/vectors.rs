include!("../../../tools/require_nextest.rs");

use signet_verify::{
    CTX32_LEN, Context, ContextTooLong, IMPRINT_LEN, ImprintRef, InvalidImprint, MAX_CONTEXT_LEN, PID, SIGNET_ID_LEN, SUITE_NAME, SignetId, StreamVerifyError,
};

fn hex_decode(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn json_str_field<'a>(block: &'a str, key: &str) -> &'a str {
    let needle = format!("\"{key}\": \"");
    let start = block.find(&needle).unwrap() + needle.len();
    let end = block[start..].find('"').unwrap() + start;
    &block[start..end]
}

fn json_u64_field(block: &str, key: &str) -> u64 {
    let needle = format!("\"{key}\": ");
    let start = block.find(&needle).unwrap() + needle.len();
    let rest = &block[start..];
    let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    rest[..end].parse().unwrap()
}

#[test]
fn reference_and_edge_vectors_verify_oneshot_and_streamed() {
    assert_eq!(SUITE_NAME, "BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14");
    assert_eq!(PID, 0x5A);
    assert_eq!(SIGNET_ID_LEN, 48);
    assert_eq!(CTX32_LEN, 32);
    assert_eq!(IMPRINT_LEN, 13_232);
    assert_eq!(MAX_CONTEXT_LEN, 255);
    assert_eq!(Context::try_new(&[0u8; 256]), Err(ContextTooLong { len: 256 }));
    assert_eq!(Context::EMPTY.to_ctx32(), [0u8; 32]);

    // 1. Primary reference vector (`test_vectors/reference-imprint-1.bin`).
    let id_bytes = hex_decode("83e7de46cf5fb57a8f0af89becb26eff239472f35c8483131b068aeb02b6f72f19a278f2bbca525f5853094209dfeccd");
    let id = SignetId::try_from(id_bytes.as_slice()).unwrap();
    let imp_bytes = include_bytes!("../../../test_vectors/reference-imprint-1.bin");
    let sig = ImprintRef::try_from(imp_bytes.as_slice()).unwrap();
    assert!(ImprintRef::try_from(&imp_bytes[..IMPRINT_LEN - 1]).is_err());

    let ctx = Context::new(b"BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14 reference vector v1");
    let msg = b"hello, BLINCS-160";
    assert_eq!(id.verify(ctx, msg, sig), Ok(()));

    // Wrong context, wrong message, wrong SignetId all fail closed.
    assert_eq!(id.verify(Context::EMPTY, msg, sig), Err(InvalidImprint));
    assert_eq!(id.verify(ctx, b"BLINCS-160 reference vector 2", sig), Err(InvalidImprint));
    let mut wrong_id_bytes = *id.as_bytes();
    wrong_id_bytes[SIGNET_ID_LEN - 1] ^= 1;
    let wrong_id = SignetId::from_bytes(&wrong_id_bytes);
    assert_eq!(wrong_id.verify(ctx, msg, sig), Err(InvalidImprint));

    // Mutate one byte in EVERY 24-byte chunk across all 13,232 B: every mutation rejects!
    let mut buf = *sig.as_bytes();
    for pos in (0..IMPRINT_LEN).step_by(24).chain([31usize, 55, 56, 5_984, 11_648, IMPRINT_LEN - 1]) {
        buf[pos] ^= 0x80;
        assert_eq!(id.verify(ctx, msg, ImprintRef::from_bytes(&buf)), Err(InvalidImprint), "byte {pos} escaped");
        buf[pos] ^= 0x80;
    }

    // Streaming `Verifier` across varied chunk sizes + empty updates.
    for chunk_size in [1usize, 3, 7, 16, 63, 64, 65] {
        let mut v = id.verifier(ctx, sig);
        v.update(b"").unwrap();
        for chunk in msg.chunks(chunk_size) {
            v.update(chunk).unwrap();
            v.update(b"").unwrap();
        }
        assert_eq!(v.finalize(), Ok(()));
    }
    let mut v_bad = id.verifier(Context::EMPTY, sig);
    v_bad.update(msg).unwrap();
    assert_eq!(v_bad.finalize(), Err(StreamVerifyError::InvalidImprint));

    // 2. All 5 edge vectors in `test_vectors/edge-vectors.json` (including 16,385 B, 255-B context, and raw ctx32).
    let edge_json = include_str!("../../../test_vectors/edge-vectors.json");
    let messages: [(&str, Vec<u8>); 5] = [
        ("empty", vec![]),
        ("one-byte-zero", vec![0u8]),
        ("chunk-1024", (0..1024usize).map(|i| u8::try_from((i * 31) & 0xff).unwrap()).collect()),
        ("stream-16385-high-leaf", (0..16_385usize).map(|i| u8::try_from((i * 37 + 5) & 0xff).unwrap()).collect()),
        ("raw-ctx32", vec![0x00, 0x80, 0xff]),
    ];
    let blocks: Vec<&str> = edge_json.split("\"name\": \"").skip(1).collect();
    assert_eq!(blocks.len(), messages.len());
    for (chunk, (expected_name, message)) in blocks.iter().zip(messages.iter()) {
        assert_eq!(&chunk[..chunk.find('"').unwrap()], *expected_name);
        let is_raw = chunk.contains("\"ctx_raw32\": true");
        let ctx_bytes = hex_decode(json_str_field(chunk, "ctx_hex"));
        let msg_len = usize::try_from(json_u64_field(chunk, "msg_len")).unwrap();
        assert_eq!(msg_len, message.len());
        let raw_imp = hex_decode(json_str_field(chunk, "imprint_hex"));
        let sig = ImprintRef::try_from(raw_imp.as_slice()).unwrap();
        let raw_arr: [u8; CTX32_LEN];
        let ctx = if is_raw {
            raw_arr = ctx_bytes.as_slice().try_into().unwrap();
            Context::from_ctx32(&raw_arr)
        } else {
            Context::try_new(&ctx_bytes).unwrap()
        };

        assert_eq!(id.verify(ctx, message, sig), Ok(()));
        for split in [1usize, 63, 64, 65, 1023, 1024, 1025, 16_383, 16_384, 16_385] {
            if msg_len == 0 && split > 1 {
                continue;
            }
            let mut v = id.verifier(ctx, sig);
            v.update(b"").unwrap();
            for part in message.chunks(split) {
                v.update(part).unwrap();
            }
            v.update(b"").unwrap();
            assert_eq!(v.finalize(), Ok(()));
        }
    }
}

#[test]
fn verify_alone_initializes_blake3_in_fresh_process() {
    let id = SignetId::from_bytes(&[0u8; SIGNET_ID_LEN]);
    let imp = [0u8; IMPRINT_LEN];
    assert_eq!(id.verify(Context::EMPTY, b"hello", ImprintRef::from_bytes(&imp)), Err(InvalidImprint));
}

#[test]
fn verifier_alone_initializes_blake3_in_fresh_process() {
    let id = SignetId::from_bytes(&[0u8; SIGNET_ID_LEN]);
    let imp = [0u8; IMPRINT_LEN];
    let mut v = id.verifier(Context::EMPTY, ImprintRef::from_bytes(&imp));
    v.update(b"hello").unwrap();
    assert_eq!(v.finalize(), Err(StreamVerifyError::InvalidImprint));
}

#[test]
fn context_to_ctx32_alone_initializes_blake3_in_fresh_process() {
    let ctx32 = Context::new(b"example-context").to_ctx32();
    let want: [u8; CTX32_LEN] = hex_decode("0f5347afd4de58315f8fbd1046730c70b6cfd8fbf1a68ba4a53affe91c962bc6").try_into().unwrap();
    assert_eq!(ctx32, want);
}

#[test]
fn verifier_auto_traits_and_128kib_stack_budget() {
    fn assert_ssu<T: Send + Sync + Unpin>() {}
    assert_ssu::<SignetId>();
    assert_ssu::<Context<'_>>();
    assert_ssu::<ImprintRef<'_>>();
    assert_ssu::<signet_verify::Verifier<'_>>();
    assert!(core::mem::size_of::<signet_verify::Verifier<'_>>() <= 32 * 1024);

    let handle = std::thread::Builder::new()
        .stack_size(128 * 1024)
        .spawn(|| {
            let id = SignetId::from_bytes(&[0u8; SIGNET_ID_LEN]);
            let imp = [0u8; IMPRINT_LEN];
            assert_eq!(id.verify(Context::EMPTY, b"stack-check", ImprintRef::from_bytes(&imp)), Err(InvalidImprint));
            let mut v = id.verifier(Context::new(b"example-context"), ImprintRef::from_bytes(&imp));
            v.update(b"stack-check").unwrap();
            assert_eq!(v.finalize(), Err(StreamVerifyError::InvalidImprint));
        })
        .unwrap();
    handle.join().unwrap();
}
