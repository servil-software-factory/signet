#!/usr/bin/env python3
"""Planted-fault positive controls for Signet BLINCS-128-0x5B (BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14, PID = 0x5B).

Runs all mutations inside a disposable temporary copy (sharing target/ for speed),
so the main repository checkout is never modified even if interrupted.
"""

import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

CONTROLS = [
    (
        "HC16 Phase-1 prefix-sum rank update writes remaining r128 in encode_wots()",
        "src/coding.rs",
        "        r128 = win[j] - target;",
        "        let _ = target;",
        "spec_section_6_1_and_6_3_domain_and_winternitz_kats",
    ),
    (
        "HC16 final digit v[35] receives remaining sum s_rem in encode_wots()",
        "src/coding.rs",
        "    v[WOTS_LEN - 1] = u8::try_from(s_rem).unwrap();",
        "    v[WOTS_LEN - 1] = 0;",
        "coding_winternitz_and_fors_indices_are_exact",
    ),
    (
        "FORS 12-bit index extraction starts at X[8..26] (not X[0..18]) in extract_fors_indices()",
        "src/coding.rs",
        "        let base = 8 + pair * 3;",
        "        let base = pair * 3;",
        "coding_winternitz_and_fors_indices_are_exact",
    ),
    (
        "42-bit BottomAddr masking in BottomAddr::from_word()",
        "src/params.rs",
        "        Self(word & HYPER_MASK)",
        "        Self(word)",
        "coding_winternitz_and_fors_indices_are_exact",
    ),
    (
        "Hypertree final top-root constant-time equality check (verify_mu)",
        "src/lib.rs",
        "        if ct_eq_n(&node, self.root()) { Ok(()) } else { Err(InvalidImprint) }",
        "        let _ = node;\n        Ok(())",
        "every_signature_region_is_checked",
    ),
    (
        "verify_mu rejects mismatched serialized R against expected_r",
        "src/lib.rs",
        "        if !ct_eq_32(imprint.salt(), expected_r) {\n            return Err(InvalidImprint);\n        }",
        "        let _ = expected_r;",
        "verify_mu_rejects_mismatched_salt",
    ),
    (
        "Per-signature salt R bound into KDF_MSG (kdf_msg_input)",
        "src/params.rs",
        "    out[32..64].copy_from_slice(r);",
        "    let _ = r;",
        "reference_vector_and_intermediate_kats_match_python_byte_for_byte",
    ),
    (
        "Application ctx32 bound into KDF_MSG (kdf_msg_input)",
        "src/params.rs",
        "    out[64..96].copy_from_slice(ctx32);",
        "    let _ = ctx32;",
        "context_validation_ctx32_and_error_contracts",
    ),
    (
        "H_COMMIT_NODE promotes odd 3rd node at h = 2 in h_commit()",
        "src/few_time.rs",
        "    buf_b[1] = buf_a[2];",
        "    buf_b[1] = [0u8; N];",
        "every_signature_region_is_checked",
    ),
    (
        "Streaming Sink::update feeds bytes into Hasher",
        "src/content.rs",
        "        let _ = self.0.push(bytes);",
        "        let _ = bytes;",
        "streaming_imprint_with_and_verify_with_match_slices",
    ),
    (
        "Streaming Sink::write feeds bytes into Hasher",
        "src/content.rs",
        "        if !self.0.push(buf) {",
        "        let _ = buf;\n        if false {",
        "streaming_imprint_with_and_verify_with_match_slices",
    ),
    (
        "Streaming Sink detects u64::MAX overflow and poisons verification",
        "src/lib.rs",
        "        let Some((mu, _)) = hash_message_with(&k_1, |sink| produce.take().unwrap()(sink)).map_err(VerifyError::Source)? else {\n            return Err(VerifyError::Invalid);\n        };",
        "        let Some((mu, _)) = hash_message_with(&k_1, |sink| produce.take().unwrap()(sink)).map_err(VerifyError::Source)? else {\n            return Ok(());\n        };",
        "streaming_imprint_with_and_verify_with_match_slices",
    ),
    (
        "imprint_with catches non-rewound producer emitting different lengths across passes",
        "src/lib.rs",
        '        assert_eq!(pass1.total_bytes, pass2.total_bytes, "imprint_with producer emitted different byte lengths across passes");',
        "        let _ = (pass1.total_bytes, pass2.total_bytes);",
        "imprint_with_panics_on_mismatched_pass_lengths",
    ),
    (
        "imprint_with catches producer emitting different bytes of equal length across passes (§5.4)",
        "src/lib.rs",
        '        assert!(pass1.check == pass2.check, "imprint_with producer emitted different bytes across passes");',
        "        let _ = (pass1.check, pass2.check);",
        "imprint_with_panics_on_mismatched_pass_bytes_of_equal_length",
    ),
    (
        "Randomness::initialize rejects non-regular files (directories/symlinks)",
        "src/randomness.rs",
        "    if !meta.file_type().is_file() {",
        "    if false {",
        "hostile_state_path_and_bad_files_are_rejected_without_clobbering",
    ),
    (
        "Randomness::initialize rejects non-private file permissions (mode & 0o077 != 0)",
        "src/randomness.rs",
        "        if meta.permissions().mode() & 0o077 != 0 {",
        "        if false {",
        "hostile_state_path_and_bad_files_are_rejected_without_clobbering",
    ),
    (
        "Randomness::initialize rejects state files not exactly 32 bytes",
        "src/randomness.rs",
        "    if filled != SEED_FILE_LEN {",
        "    if false {",
        "hostile_state_path_and_bad_files_are_rejected_without_clobbering",
    ),
    (
        "Randomness::create refuses to overwrite existing state file",
        "src/randomness.rs",
        "        let link_res = fs::hard_link(&tmp, path);",
        "        let link_res = fs::rename(&tmp, path);",
        "randomness_state_file_lifecycle_and_concurrency",
    ),
    (
        "SignetId::from_bytes initializes blake3-servil-core",
        "src/lib.rs",
        "    pub fn from_bytes(bytes: &[u8; SIGNET_ID_LEN]) -> Self {\n        ensure_init();",
        "    pub fn from_bytes(bytes: &[u8; SIGNET_ID_LEN]) -> Self {",
        "verify_alone_initializes_blake3_in_fresh_process",
    ),
    (
        "Signet::from_seed initializes blake3-servil-core",
        "src/lib.rs",
        "    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {\n        ensure_init();",
        "    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {",
        "signing_key_alone_initializes_blake3_in_fresh_process",
    ),
    (
        "Randomness::draw panics instead of wrapping at u64::MAX",
        "src/randomness.rs",
        '        self.count.try_update(Ordering::Relaxed, Ordering::Relaxed, |c| c.checked_add(1)).expect("randomness draw counter exhausted")',
        "        self.count.fetch_add(1, Ordering::Relaxed)",
        "randomness_draw_panics_on_counter_exhaustion",
    ),
    (
        "Randomness::initialize initializes blake3-servil-core",
        "src/randomness.rs",
        "    pub fn initialize(path: impl AsRef<Path>) -> io::Result<Self> {\n        ensure_init();",
        "    pub fn initialize(path: impl AsRef<Path>) -> io::Result<Self> {",
        "initialize_alone_initializes_blake3_in_fresh_process",
    ),
    (
        "signet-verify top-root constant-time equality check",
        "crates/signet-verify/src/lib.rs",
        "        if constant_time_eq::constant_time_eq_16(&node, &root) { Ok(()) } else { Err(InvalidImprint) }",
        "        let _ = (node, root);\n        Ok(())",
        "reference_and_edge_vectors_verify_oneshot_and_streamed",
    ),
    (
        "signet-verify backend::ensure_init initializes blake3-servil-core",
        "crates/signet-verify/src/lib.rs",
        "        blake3_servil_core::initialize();",
        "        // stripped",
        "verify_alone_initializes_blake3_in_fresh_process",
    ),
    (
        "signet-verify batched FORS climb checks odd/even child ordering in fors_verify()",
        "crates/signet-verify/src/lib.rs",
        "            if ((g >> h) & 1) == 0 {\n                dst[16..32].copy_from_slice(&src[r]);\n                dst[32..48].copy_from_slice(sib);\n            } else {\n                dst[16..32].copy_from_slice(sib);\n                dst[32..48].copy_from_slice(&src[r]);\n            }",
        "            dst[16..32].copy_from_slice(&src[r]);\n            dst[32..48].copy_from_slice(sib);",
        "reference_and_edge_vectors_verify_oneshot_and_streamed",
    ),
    (
        "0B KDF_VK binds public root into K_v (kdf_vk_input)",
        "src/params.rs",
        "    out[16..32].copy_from_slice(root);",
        "    let _ = root;",
        "spec_section_6_1_and_6_3_domain_and_winternitz_kats",
    ),
    (
        "05 H_SUBSET keys under derived K_v (not raw SignetId v) in verify_mu()",
        "src/lib.rs",
        "        let x = compute_subset_digest(&self.k_v, mu);",
        "        let x = compute_subset_digest(&self.bytes, mu);",
        "spec_pid5b_kats_full_conformance",
    ),
    (
        "BottomAddr J is parsed from X = H_SUBSET(K_v; mu) (not mu) in verify_mu()",
        "src/lib.rs",
        "        let x = compute_subset_digest(&self.k_v, mu);\n        let j = BottomAddr::from_x(&x);",
        "        let x = compute_subset_digest(&self.k_v, mu);\n        let j = BottomAddr::from_x(mu);",
        "spec_pid5b_kats_full_conformance",
    ),
]


def run_nextest(workdir, target_dir, test_filter=None):
    cmd = ["cargo", "nextest", "run", "--workspace", "--locked", "--no-fail-fast", "--color", "never"]
    if test_filter is not None:
        cmd += ["-E", f"test(/{test_filter}$/)"]
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = target_dir
    return subprocess.run(cmd, cwd=workdir, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=180)


def main():
    tmp_root = tempfile.mkdtemp(prefix="signet-controls-")
    work = os.path.join(tmp_root, "work")
    target_dir = os.path.join(tmp_root, "target")
    try:
        shutil.copytree(
            ROOT,
            work,
            ignore=shutil.ignore_patterns(".git", "target", "bench", "audits", "__pycache__"),
        )
        print("Baseline: checking unmutated tests pass in disposable copy...")
        base = run_nextest(work, target_dir)
        if base.returncode != 0:
            print(base.stdout, file=sys.stderr)
            print("FAIL: baseline tests did not pass", file=sys.stderr)
            return 1

        missed = []
        for idx, (label, rel_path, old, new, filt) in enumerate(CONTROLS, 1):
            path = os.path.join(work, rel_path)
            orig = open(path, "r", encoding="utf-8").read()
            if orig.count(old) != 1:
                print(f"FAIL: control #{idx} ({label}) pattern occurrence count = {orig.count(old)} in {rel_path}", file=sys.stderr)
                return 1
            open(path, "w", encoding="utf-8").write(orig.replace(old, new, 1))
            try:
                res = run_nextest(work, target_dir, filt)
            finally:
                open(path, "w", encoding="utf-8").write(orig)
            if res.returncode == 0:
                print(f"MISSED [{idx:02d}/{len(CONTROLS)}]: {label}", file=sys.stderr)
                missed.append(label)
            else:
                print(f"CAUGHT [{idx:02d}/{len(CONTROLS)}]: {label}")

        if missed:
            print(f"FAIL: {len(missed)} planted fault(s) escaped detection", file=sys.stderr)
            return 1
        print(f"ALL {len(CONTROLS)}/{len(CONTROLS)} PLANTED-FAULT CONTROLS CAUGHT.")
        return 0
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
