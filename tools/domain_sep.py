#!/usr/bin/env python3
"""Static and dynamic domain-separation & prefix-uniqueness check for Signet BLINCS-160 (PID = 0x5A)."""

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_DIR = os.path.join(ROOT, "src")

SECRET_TAGS = {"PrfPair", "PrfKey", "KdfSalt"}
VERIFY_KV_TAGS = {"KdfMsg", "HSubset"}
PUBLIC_TREE_TAGS = {"ForsLeaf", "ChainStep", "WotsOtkNode", "Node", "HCommitNode"}
PUBLIC_VK_TAGS = {"KdfVk"}
PUBLIC_P_TAGS = PUBLIC_TREE_TAGS | PUBLIC_VK_TAGS
ALL_TAGS = SECRET_TAGS | VERIFY_KV_TAGS | PUBLIC_P_TAGS

TAG_TO_SPEC = {
    "PrfPair": "PRF_PAIR",
    "PrfKey": "PRF_KEY",
    "KdfSalt": "KDF_SALT",
    "KdfMsg": "KDF_MSG",
    "HSubset": "H_SUBSET",
    "ForsLeaf": "FORS_LEAF",
    "ChainStep": "CHAIN_STEP",
    "WotsOtkNode": "WOTS_OTK_NODE",
    "Node": "NODE",
    "HCommitNode": "H_COMMIT_NODE",
    "KdfVk": "KDF_VK",
}


def strip_cfg_test_items(src):
    """Remove only #[cfg(test)] items without discarding shipped code that follows them."""
    out = []
    lines = src.splitlines()
    i = 0
    while i < len(lines):
        if re.match(r"^\s*#\[cfg\(test\)\]\s*$", lines[i]):
            i += 1
            if i < len(lines) and ";" in lines[i] and "{" not in lines[i]:
                i += 1
                continue
            depth = 0
            started = False
            while i < len(lines):
                depth += lines[i].count("{") - lines[i].count("}")
                if lines[i].count("{") > 0:
                    started = True
                i += 1
                if started and depth <= 0:
                    break
            continue
        out.append(lines[i])
        i += 1
    return "\n".join(out)


def parse_spec_contexts(spec_text):
    """Parse exact name -> value table from SPEC.md Key-Derivation Contexts, rejecting duplicate rows."""
    m = re.search(r"## (?:\d+\.\s+)?Key-[Dd]erivation [Cc]ontexts(.*?)(?=\n## |\Z)", spec_text, re.S)
    if not m:
        return None, ["Key-derivation contexts table not found in SPEC.md"]
    rows = re.findall(r'^\|\s*`([A-Z0-9_]+)`\s*\|\s*`"([^"]+)"`\s*\|', m.group(1), re.M)
    out = {}
    errs = []
    for name, val in rows:
        if name in out:
            errs.append(f"duplicate SPEC.md context row for {name}")
        out[name] = val
    return out, errs


def parse_spec_domains(spec_text):
    """Parse exact hex tag -> (SPEC_NAME, key_role) table from SPEC.md Keyed BLAKE3 Domains."""
    m = re.search(r"## (?:\d+\.\s+)?Keyed BLAKE3 Domains(.*?)(?=\n## |\Z)", spec_text, re.S)
    if not m:
        return None, ["Keyed BLAKE3 Domains table not found in SPEC.md"]
    rows = re.findall(r"^\|\s*`(S|K_v|P)`\s*\|\s*`0x([0-9A-Fa-f]{2})\s+([A-Z0-9_]+)`\s*\|", m.group(1), re.M)
    out = {}
    errs = []
    for role, tag_hex, name in rows:
        tag = int(tag_hex, 16)
        if tag in out:
            errs.append(f"duplicate SPEC.md domain tag 0x{tag:02x}")
        out[tag] = (name, role)
    return out, errs


def tag_role(name):
    if name in SECRET_TAGS:
        return "S"
    if name in VERIFY_KV_TAGS:
        return "K_v"
    return "P"


def check_static(params_src, spec_text, shipped_sources, verify_src=None):
    errors = []

    # 1. Exact 1-to-1 CTX_* name -> value equality between src/params.rs and SPEC.md table.
    ctxs = re.findall(r'const\s+CTX_([A-Z0-9_]+)\s*:\s*&str\s*=\s*"([^"]+)";', params_src)
    if len(ctxs) != 8:
        errors.append(f"expected 8 CTX_* constants in src/params.rs, found {len(ctxs)}")
    rust_ctx_map = {}
    seen_vals = {}
    for name, val in ctxs:
        if val in seen_vals:
            errors.append(f"duplicate context string {val!r} for CTX_{name} and CTX_{seen_vals[val]}")
        seen_vals[val] = name
        rust_ctx_map[name] = val

    spec_ctx_map, spec_ctx_errs = parse_spec_contexts(spec_text)
    errors.extend(spec_ctx_errs)
    if spec_ctx_map is not None and rust_ctx_map != spec_ctx_map:
        errors.append(f"src/params.rs CTX_* map != SPEC.md table (rust={sorted(rust_ctx_map.items())}, spec={sorted(spec_ctx_map.items())})")

    # 2. Exact 1-to-1 DomainTag tag -> (SPEC_NAME, key_role) match between src/params.rs and SPEC.md table.
    m = re.search(r"enum\s+DomainTag\s*\{([^}]+)\}", params_src, re.S)
    if not m:
        errors.append("enum DomainTag not found in src/params.rs")
        return errors
    kinds = re.findall(r"([A-Za-z0-9_]+)\s*=\s*(0x[0-9A-Fa-f]+|\d+)", m.group(1))
    kind_names = {k for k, _ in kinds}
    if kind_names != ALL_TAGS:
        errors.append(f"DomainTag variants {sorted(kind_names)} != expected {sorted(ALL_TAGS)}")

    rust_domain_map = {}
    for name, raw_tag in kinds:
        tag = int(raw_tag, 0)
        if not (1 <= tag <= 11):
            errors.append(f"DomainTag::{name} tag 0x{tag:02x} outside 0x01..=0x0B")
        if tag in rust_domain_map:
            errors.append(f"duplicate DomainTag tag 0x{tag:02x} for {name} and {rust_domain_map[tag]}")
        rust_domain_map[tag] = (TAG_TO_SPEC.get(name, name), tag_role(name))

    spec_domain_map, spec_domain_errs = parse_spec_domains(spec_text)
    errors.extend(spec_domain_errs)
    if spec_domain_map is not None and rust_domain_map != spec_domain_map:
        errors.append(f"src/params.rs DomainTag table != SPEC.md table (rust={rust_domain_map}, spec={spec_domain_map})")

    # 2b. Verify standalone #![no_std] signet-verify matches SPEC.md verifier context and non-secret domain tags.
    if verify_src is not None and spec_ctx_map is not None and spec_domain_map is not None:
        v_ctxs = dict(re.findall(r'const\s+CTX_([A-Z0-9_]+)\s*:\s*&str\s*=\s*"([^"]+)";', verify_src))
        want_v_ctxs = {"CTX32": spec_ctx_map["CTX32"]}
        if v_ctxs != want_v_ctxs:
            errors.append(f"signet-verify CTX_* {v_ctxs} != expected {want_v_ctxs}")
        vm = re.search(r"enum\s+DomainTag\s*\{([^}]+)\}", verify_src, re.S)
        if not vm:
            errors.append("enum DomainTag not found in crates/signet-verify/src/lib.rs")
        else:
            v_domains = {
                int(t, 0): (TAG_TO_SPEC.get(n, n), tag_role(n))
                for n, t in re.findall(r"([A-Za-z0-9_]+)\s*=\s*(0x[0-9A-Fa-f]+|\d+)", vm.group(1))
            }
            want_v_domains = {t: v for t, v in spec_domain_map.items() if v[1] != "S"}
            if v_domains != want_v_domains:
                errors.append(f"signet-verify DomainTag {v_domains} != expected {want_v_domains}")

    # 3. Structural key-role boundary: SecretKey never exports a raw TreeHasher or key, and secret domain tags
    # (PrfPair, PrfKey, KdfSalt) may appear ONLY inside src/params.rs, while public tree/chain P tags appear
    # only in algorithm modules outside src/params.rs.
    sec_impl = re.search(r"impl\s+SecretKey\s*\{(.*?)\n\}", params_src, re.S)
    if not sec_impl or re.search(r"\bfn\s+hasher\b|->\s*TreeHasher\b", sec_impl.group(1)):
        errors.append("SecretKey must not expose a raw TreeHasher (use narrow secret-domain methods)")
    used_tags = set()
    for rel, src in shipped_sources.items():
        code = strip_cfg_test_items(src)
        for tag in re.findall(r"DomainTag::([A-Za-z0-9_]+)", code):
            used_tags.add(tag)
            if tag in SECRET_TAGS and rel != "src/params.rs":
                errors.append(f"{rel}: secret tag DomainTag::{tag} used outside SecretKey in src/params.rs")
            elif tag in PUBLIC_TREE_TAGS and rel == "src/params.rs":
                errors.append(f"{rel}: public tree tag DomainTag::{tag} used inside src/params.rs")
            elif tag not in ALL_TAGS:
                errors.append(f"{rel}: unknown DomainTag::{tag}")

    if used_tags != ALL_TAGS:
        errors.append(f"unused DomainTag variants in shipped src/: {sorted(ALL_TAGS - used_tags)}")

    return errors


def self_test(params_src, spec_text, shipped_sources, verify_src):
    bad_ctx = params_src.replace('"BLINCS-ctx32-v1"', '"Signet 2026-11-28 randomness: mix"', 1)
    ctx_errs = check_static(bad_ctx, spec_text, shipped_sources, verify_src)
    if not any("duplicate context string" in e for e in ctx_errs):
        raise RuntimeError(f"self-test failed: duplicate CTX diagnostic not triggered: {ctx_errs}")

    bad_spec = spec_text.replace('| `CTX32` | `"BLINCS-ctx32-v1"` |', '| `CTX32` | `"BLINCS-ctx32-wrong"` |', 1)
    if not check_static(params_src, bad_spec, shipped_sources, verify_src):
        raise RuntimeError("self-test failed: SPEC.md context mismatch escaped")

    bad_tag = params_src.replace("KdfVk = 0x0B,", "KdfVk = 0x0A,", 1)
    tag_errs = check_static(bad_tag, spec_text, shipped_sources, verify_src)
    if not any("duplicate DomainTag tag" in e for e in tag_errs):
        raise RuntimeError(f"self-test failed: duplicate DomainTag tag escaped: {tag_errs}")

    bad_role = dict(shipped_sources)
    bad_role["src/few_time.rs"] = bad_role["src/few_time.rs"] + "\nlet _ = DomainTag::PrfPair;\n"
    if not check_static(params_src, spec_text, bad_role, verify_src):
        raise RuntimeError("self-test failed: secret tag outside SecretKey escaped")

    bad_verify = verify_src.replace("KdfVk = 0x0B,", "KdfVk = 0x0A,", 1)
    if not check_static(params_src, spec_text, shipped_sources, bad_verify):
        raise RuntimeError("self-test failed: signet-verify DomainTag mismatch escaped")


def check_dynamic_reference():
    sys.path.insert(0, os.path.join(ROOT, "reference"))
    import blake3
    import blincs

    orig_keyed = blake3.keyed_hash
    orig_keyed_xof = blake3.keyed_hash_xof
    orig_derive = blake3.derive_key

    derived_ctxs = set()
    ver_s_inputs = []
    ver_kv_inputs = []
    ver_p_inputs = []
    fors_s_inputs = []
    fors_p_inputs = []
    wots_s_inputs = []
    wots_p_inputs = []

    seed = bytes(range(32))
    s_key = orig_derive(blincs.CTX_SECRET_SEED, seed)
    pk_seed = orig_derive(blincs.CTX_PUBLIC_SEED, seed)[: blincs.N]
    p_key = pk_seed + (b"\x00" * (32 - blincs.N))
    id_bytes = bytes.fromhex("83e7de46cf5fb57a8f0af89becb26eff239472f35c8483131b068aeb02b6f72f19a278f2bbca525f5853094209dfeccd")
    kv_key = orig_keyed(p_key, blincs.kdf_vk_input(id_bytes[blincs.N :]))
    imp_bytes = open(os.path.join(ROOT, "test_vectors", "reference-imprint-1.bin"), "rb").read()
    ref_ctx = b"BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14 reference vector v1"

    bucket = [ver_s_inputs, ver_kv_inputs, ver_p_inputs]

    def traced_derive(ctx, data):
        derived_ctxs.add(ctx)
        return orig_derive(ctx, data)

    def traced_keyed(key, data):
        if key == s_key:
            bucket[0].append(data[:16])
        elif key == kv_key:
            bucket[1].append(data[:16])
        elif key == p_key:
            bucket[2].append(data[:16])
        return orig_keyed(key, data)

    def traced_keyed_xof(key, data, out_len):
        if key == s_key:
            bucket[0].append(data[:16])
        return orig_keyed_xof(key, data, out_len)

    blake3.derive_key = traced_derive
    blake3.keyed_hash = traced_keyed
    blake3.keyed_hash_xof = traced_keyed_xof
    try:
        sid = blincs.SignetId(id_bytes)
        if not sid.verify(ref_ctx, b"hello, BLINCS-160", imp_bytes):
            raise RuntimeError("reference verification failed")

        bucket[0], bucket[1], bucket[2] = fors_s_inputs, [], fors_p_inputs
        fors_leaves = []
        for g in range(0, 8, 2):
            pair = blincs.prf_pair(s_key, blincs.FORS_LAYER_BYTE, blincs.PRF_ROLE_FORS, 42, g >> 1)
            fors_leaves.append(blake3.keyed_hash(p_key, blincs.fors_leaf_input(42, g, pair[: blincs.N]))[: blincs.N])
            fors_leaves.append(blake3.keyed_hash(p_key, blincs.fors_leaf_input(42, g + 1, pair[blincs.N :]))[: blincs.N])
        _ = blincs.merkle_tree(p_key, blincs.FORS_LAYER_BYTE, 42, fors_leaves)

        bucket[0], bucket[1], bucket[2] = wots_s_inputs, [], wots_p_inputs
        wots_leaves = [blincs.wots_leaf_pk(s_key, p_key, 0, leaf) for leaf in range(4)]
        _ = blincs.merkle_tree(p_key, 0, 0, wots_leaves)
    finally:
        blake3.derive_key = orig_derive
        blake3.keyed_hash = orig_keyed
        blake3.keyed_hash_xof = orig_keyed_xof

    if len(ver_s_inputs) != 0 or len(ver_kv_inputs) != 2 or len(ver_p_inputs) == 0 or len(ver_p_inputs) != len(set(ver_p_inputs)):
        raise RuntimeError(f"verify domain invariant failed: S={len(ver_s_inputs)} K_v={len(ver_kv_inputs)} P={len(ver_p_inputs)} unique={len(set(ver_p_inputs))}")
    if len(fors_s_inputs) != 4 or len(set(fors_s_inputs)) != 4 or len(fors_p_inputs) != len(set(fors_p_inputs)):
        raise RuntimeError("FORS prefix uniqueness invariant failed")
    if len(wots_s_inputs) != 4 * blincs.WOTS_PAIRS or len(set(wots_s_inputs)) != 4 * blincs.WOTS_PAIRS or len(wots_p_inputs) != len(set(wots_p_inputs)):
        raise RuntimeError("WOTS/HT prefix uniqueness invariant failed")
    if not set(fors_s_inputs).isdisjoint(wots_s_inputs) or not set(fors_p_inputs).isdisjoint(wots_p_inputs):
        raise RuntimeError("FORS and WOTS/HT prefixes overlapped")
    return len(ver_p_inputs), len(fors_p_inputs), len(wots_p_inputs), len(derived_ctxs)


def main():
    params_src = open(os.path.join(SRC_DIR, "params.rs")).read()
    spec_text = open(os.path.join(ROOT, "SPEC.md")).read()
    shipped = {}
    for fname in sorted(os.listdir(SRC_DIR)):
        if fname.endswith(".rs") and fname != "test.rs":
            shipped[f"src/{fname}"] = open(os.path.join(SRC_DIR, fname)).read()
    verify_src = open(os.path.join(ROOT, "crates", "signet-verify", "src", "lib.rs")).read()

    self_test(params_src, spec_text, shipped, verify_src)
    errors = check_static(params_src, spec_text, shipped, verify_src)
    if errors:
        for e in errors:
            print("FAIL:", e, file=sys.stderr)
        return 1

    n_ver, n_fors, n_wots, n_ctx = check_dynamic_reference()
    print(
        f"domain_sep.py PASSED (self-test 5/5 caught; 8 CTX + {len(ALL_TAGS)} DomainTag SPEC-table exact match, SecretKey boundary & signet-verify parity; "
        f"dynamic trace: {n_ver} unique verify P / 2 K_v / 0 S, {n_fors} FORS + {n_wots} WOTS/HT disjoint prefixes, {n_ctx} contexts)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
