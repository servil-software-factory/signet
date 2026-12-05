#!/usr/bin/env python3
"""Exact-commit landing gate for Signet BLINCS-128-0x5B (BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14, PID = 0x5B).

Runs every check required before pushing a commit:
  - clean working tree (unless --skip-clean-check)
  - Python BLAKE3 official 35-vector check
  - BLINCS-128-0x5B Section 6 KAT vectors (Python)
  - exact parameter, HC16 slice, wire-layout & compression-count self-check (tools/optimize.py)
  - shipped-code safety counts (0 unsafe, 0 debug_assert!, 0 truncation allows, 0 Drop)
  - static & dynamic domain separation + SPEC.md table check (tools/domain_sep.py)
  - checked-in reference, edge & spec KAT test vectors (SHA-256 + BLAKE3 + Python + Node 24 TypeScript)
  - cargo fetch --locked + Cargo.lock BLAKE3 & SHA-256 hashsets
  - cargo fmt -- --check
  - cargo clippy --all-targets --locked -- -D warnings
  - RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked
  - cargo nextest run --locked + cargo test --doc --locked
  - cargo package --locked (verifies unpacked .crate archive compiles cleanly)
  - freestanding wasm32-unknown-unknown build + Node 24 execution (signet-verify)
  - 27 planted-fault controls in a disposable copy (tools/controls.py)
  - 7 Causal Testing self-tests (tools/test_causal_check.py)
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "reference"))
import blake3  # noqa: E402
import blincs  # noqa: E402

REF_IMP = os.path.join(ROOT, "test_vectors", "reference-imprint-1.bin")
REF_CTX = b"BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14 reference vector v1"
REF_SHA256 = "e397e4bccfff2fd8abe19ec92d08328215e57c26deb39898c7bec5c8f760009e"
REF_BLAKE3 = "387f769b4cc023ed2466ed37bdaaf0972872a874eaa774c1d00ee64fa5ab4c9b"
EDGE_VEC = os.path.join(ROOT, "test_vectors", "edge-vectors.json")
EDGE_SHA256 = "3c86d4c80e237b51f7d7484aae3724233dbea754ef141967efc45745092110fe"
EDGE_BLAKE3 = "8b5fa624a3de0b5064bd6ca176d07f9289ab55fc1ebf7a1e2baf998dc5f173f8"
SPEC_KAT = os.path.join(ROOT, "test_vectors", "blincs_0x5b_kat.json")
SPEC_KAT_SHA256 = "b5df8ab078f9122b88f1d02acf997b6ee844b4ca9357b953ccf2c1893a6bebfe"
SPEC_KAT_BLAKE3 = "beb94fdb680da5a65e2c435a7de63ef11ff29105fc47ae23e2289df68a3107ac"
REF_SIGNET_ID = "d08c77634bbdd863058fb08aba5fd287544a2ce7eee153c98085d26ff1403773"

EDGE_MSGS = {
    "empty": b"",
    "one-byte-zero": b"\x00",
    "chunk-1024": bytes((i * 31) & 0xFF for i in range(1024)),
    "stream-16385-high-leaf": bytes((i * 37 + 5) & 0xFF for i in range(16385)),
    "raw-ctx32": bytes([0x00, 0x80, 0xFF]),
}


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def run(label, cmd, extra_env=None):
    print(f"==> {label}: {' '.join(cmd)}")
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    res = subprocess.run(cmd, cwd=ROOT, env=env)
    if res.returncode != 0:
        fail(f"{label} (exit {res.returncode})")


def check_vectors_and_references():
    print("==> Checking reference-imprint-1.bin digests (SHA-256 + BLAKE3)")
    raw = open(REF_IMP, "rb").read()
    if len(raw) != 6080:
        fail(f"unexpected length {len(raw)}")
    got_sha256 = hashlib.sha256(raw).hexdigest()
    got_blake3 = blake3.hash(raw).hex()
    if got_sha256 != REF_SHA256:
        fail(f"SHA-256 mismatch: {got_sha256}")
    if got_blake3 != REF_BLAKE3:
        fail(f"BLAKE3 mismatch: {got_blake3}")

    sid = blincs.SignetId(bytes.fromhex(REF_SIGNET_ID))
    if not sid.verify(REF_CTX, b"hello, BLINCS", raw):
        fail("Python reference rejected reference-imprint-1.bin")
    if sid.verify(b"", b"hello, BLINCS", raw):
        fail("Python reference accepted wrong context on reference-imprint-1.bin")

    print("==> Checking edge-vectors.json digests (SHA-256 + BLAKE3) and Python verification")
    edge_raw = open(EDGE_VEC, "rb").read()
    if hashlib.sha256(edge_raw).hexdigest() != EDGE_SHA256:
        fail("edge-vectors.json SHA-256 mismatch")
    if blake3.hash(edge_raw).hex() != EDGE_BLAKE3:
        fail("edge-vectors.json BLAKE3 mismatch")
    edge_doc = json.loads(edge_raw.decode("utf-8"))
    if edge_doc["suite"] != "BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14" or edge_doc["pid"] != 0x5B or edge_doc["signet_id_hex"] != REF_SIGNET_ID:
        fail("edge-vectors.json header mismatch")
    for entry in edge_doc["vectors"]:
        imp = bytes.fromhex(entry["imprint_hex"])
        if blake3.hash(imp).hex() != entry["imprint_blake3"]:
            fail(f"edge vector BLAKE3 mismatch: {entry['name']}")
        if entry["ctx_raw32"]:
            ok = sid.verify_ctx32(bytes.fromhex(entry["ctx32_hex"]), EDGE_MSGS[entry["name"]], imp)
        else:
            ok = sid.verify(bytes.fromhex(entry["ctx_hex"]), EDGE_MSGS[entry["name"]], imp)
        if not ok:
            fail(f"Python reference rejected edge vector {entry['name']}")

    print("==> Checking blincs_0x5b_kat.json digests (SHA-256 + BLAKE3) and Python verification")
    kat_raw = open(SPEC_KAT, "rb").read()
    if hashlib.sha256(kat_raw).hexdigest() != SPEC_KAT_SHA256:
        fail("blincs_0x5b_kat.json SHA-256 mismatch")
    if blake3.hash(kat_raw).hex() != SPEC_KAT_BLAKE3:
        fail("blincs_0x5b_kat.json BLAKE3 mismatch")
    kat_doc = json.loads(kat_raw.decode("utf-8"))
    kat_sid = blincs.SignetId(bytes.fromhex(kat_doc["keypair"]["v"]))
    for vname, vec in kat_doc["end_to_end"].items():
        sig = bytes.fromhex(vec["sig_hex"])
        ctx32 = bytes.fromhex(vec["ctx32"])
        msg = bytes.fromhex(vec["message_hex"])
        if blake3.hash(sig).hex() != vec["sig_blake3"] or hashlib.sha256(sig).hexdigest() != vec["sig_sha256"]:
            fail(f"blincs_0x5b_kat.json digest mismatch on {vname}")
        if not kat_sid.verify_ctx32(ctx32, msg, sig):
            fail(f"Python reference rejected spec KAT {vname}")
        # All 17 required §6.2 negative checks per vector = 51 total in Python:
        if kat_sid.verify_ctx32(ctx32, msg, sig[:-1]) or kat_sid.verify_ctx32(ctx32, msg, sig + b"\x00"):
            fail(f"Python reference accepted wrong-length sig on {vname}")
        for bad_len_v in (bytes.fromhex(kat_doc["keypair"]["v"])[:-1], bytes.fromhex(kat_doc["keypair"]["v"]) + b"\x00"):
            try:
                blincs.SignetId(bad_len_v)
                fail(f"Python reference accepted wrong-length v on {vname}")
            except ValueError:
                pass
        for bad_len_c in (ctx32[:-1], ctx32 + b"\x00"):
            try:
                kat_sid.verify_ctx32(bad_len_c, msg, sig)
                fail(f"Python reference accepted wrong-length ctx32 on {vname}")
            except ValueError:
                pass
        for off in (0, 32, 48, 2528, 5280, 6065, 6079):
            bad = bytearray(sig)
            bad[off] ^= 1
            if kat_sid.verify_ctx32(ctx32, msg, bytes(bad)):
                fail(f"Python reference accepted tampered byte {off} on {vname}")
        bad_c = bytearray(ctx32); bad_c[0] ^= 1
        if kat_sid.verify_ctx32(bytes(bad_c), msg, sig):
            fail(f"Python reference accepted tampered ctx32 on {vname}")
        for v_off in (0, 31):
            bad_v = bytearray(bytes.fromhex(kat_doc["keypair"]["v"])); bad_v[v_off] ^= 1
            if blincs.SignetId(bytes(bad_v)).verify_ctx32(ctx32, msg, sig):
                fail(f"Python reference accepted tampered v[{v_off}] on {vname}")
        bad_m = b"\x00" if len(msg) == 0 else bytes([msg[0] ^ 1]) + msg[1:]
        if kat_sid.verify_ctx32(ctx32, bad_m, sig):
            fail(f"Python reference accepted tampered message on {vname}")

    run(
        "Python -O reference validation",
        [
            sys.executable,
            "-O",
            "-c",
            (
                "import sys; sys.path.insert(0, 'reference'); import blincs\n"
                "for fn, args in [(blincs.SignetId,(b'x',)),(blincs.Signet,(b'x',)),"
                "(blincs.ctx_to_ctx32,(b'0'*256,)),(blincs.encode_wots,(b'0'*15,)),"
                "(blincs.mix_pool,(b'0'*33,b'0'*32,0,b'')),(blincs.expand_pool,(b'x',)),(blincs.draw,(b'x',0))]:\n"
                "    try:\n        fn(*args)\n        raise SystemExit(1)\n"
                "    except ValueError:\n        pass\n"
                f"ba = bytearray(bytes.fromhex('{REF_SIGNET_ID}'))\n"
                "sid = blincs.SignetId(ba)\n"
                "ba[0] ^= 0xff\n"
                "if sid.bytes[0] != 0xd0: raise SystemExit(1)\n"
            ),
        ],
    )

    node = shutil.which("node")
    if not node:
        fail("node not found in PATH (required to verify reference/blincs.ts)")
    print("==> Checking Node TypeScript reference (reference/blincs.ts) against all 6 vectors + RNG mix")
    ts_path = os.path.join(ROOT, "reference", "blincs.ts")
    ts_check_script = f"""
import {{ readFileSync }} from "node:fs";
import {{ verify, verifyCtx32, mixPool, expandPool, draw }} from {json.dumps(ts_path)};
const hex = (s) => Uint8Array.from(s.match(/../g) ?? [], (b) => parseInt(b, 16));
const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const enc = new TextEncoder();
const vk = hex({json.dumps(REF_SIGNET_ID)});
const refCtx = hex({json.dumps(REF_CTX.hex())});
const refMsg = enc.encode("hello, BLINCS");
const refSig = new Uint8Array(readFileSync({json.dumps(REF_IMP)}));
if (!verify(vk, refCtx, refMsg, refSig)) throw new Error("rejected reference-imprint-1.bin");
if (verify(vk, new Uint8Array(0), refMsg, refSig)) throw new Error("accepted wrong context");
const tampered = Uint8Array.from(refSig); tampered[3200] ^= 1;
if (verify(vk, refCtx, refMsg, tampered)) throw new Error("accepted tampered sig");
const wrongId = Uint8Array.from(vk); wrongId[0] ^= 1;
if (verify(wrongId, refCtx, refMsg, refSig)) throw new Error("accepted wrong SignetId");
if (verify(vk, refCtx, refMsg, refSig.slice(0, -1))) throw new Error("accepted truncated sig");
const edges = JSON.parse(readFileSync({json.dumps(EDGE_VEC)}, "utf8")).vectors;
const edgeMsgs = {{
  "empty": new Uint8Array(0),
  "one-byte-zero": new Uint8Array([0]),
  "chunk-1024": Uint8Array.from({{ length: 1024 }}, (_, i) => (i * 31) & 0xff),
  "stream-16385-high-leaf": Uint8Array.from({{ length: 16385 }}, (_, i) => (i * 37 + 5) & 0xff),
  "raw-ctx32": new Uint8Array([0x00, 0x80, 0xff]),
}};
for (const e of edges) {{
  const ok = e.ctx_raw32
    ? verifyCtx32(vk, hex(e.ctx32_hex), edgeMsgs[e.name], hex(e.imprint_hex))
    : verify(vk, hex(e.ctx_hex), edgeMsgs[e.name], hex(e.imprint_hex));
  if (!ok) throw new Error("rejected edge vector " + e.name);
}}
const specKat = JSON.parse(readFileSync({json.dumps(SPEC_KAT)}, "utf8"));
const katVk = hex(specKat.keypair.v);
for (const [kname, kv] of Object.entries(specKat.end_to_end)) {{
  const kSig = hex(kv.sig_hex);
  const kCtx = hex(kv.ctx32);
  const kMsg = hex(kv.message_hex);
  if (!verifyCtx32(katVk, kCtx, kMsg, kSig)) throw new Error("rejected spec KAT " + kname);
  // All 17 required §6.2 negative checks per vector = 51 total in TypeScript:
  if (verifyCtx32(katVk, kCtx, kMsg, kSig.slice(0, -1))) throw new Error("accepted truncated sig " + kname);
  const kExtSig = new Uint8Array(kSig.length + 1); kExtSig.set(kSig);
  if (verifyCtx32(katVk, kCtx, kMsg, kExtSig)) throw new Error("accepted extended sig " + kname);
  if (verifyCtx32(katVk.slice(0, -1), kCtx, kMsg, kSig)) throw new Error("accepted 31B vk " + kname);
  const kExtVk = new Uint8Array(katVk.length + 1); kExtVk.set(katVk);
  if (verifyCtx32(kExtVk, kCtx, kMsg, kSig)) throw new Error("accepted 33B vk " + kname);
  for (const badC of [kCtx.slice(0, -1), new Uint8Array(33)]) {{
    let threw = false;
    try {{ verifyCtx32(katVk, badC, kMsg, kSig); }} catch {{ threw = true; }}
    if (!threw) throw new Error("accepted wrong-len ctx32 " + kname);
  }}
  for (const off of [0, 32, 48, 2528, 5280, 6065, 6079]) {{
    const kBad = Uint8Array.from(kSig); kBad[off] ^= 1;
    if (verifyCtx32(katVk, kCtx, kMsg, kBad)) throw new Error(`accepted tampered byte ${{off}} on ${{kname}}`);
  }}
  const badCtx = Uint8Array.from(kCtx); badCtx[0] ^= 1;
  if (verifyCtx32(katVk, badCtx, kMsg, kSig)) throw new Error("accepted tampered ctx32 " + kname);
  for (const vOff of [0, 31]) {{
    const badVk = Uint8Array.from(katVk); badVk[vOff] ^= 1;
    if (verifyCtx32(badVk, kCtx, kMsg, kSig)) throw new Error(`accepted tampered vk[${{vOff}}] on ${{kname}}`);
  }}
  const badMsg = kMsg.length === 0 ? new Uint8Array([0]) : (() => {{ const b = Uint8Array.from(kMsg); b[0] ^= 1; return b; }})();
  if (verifyCtx32(katVk, kCtx, badMsg, kSig)) throw new Error("accepted tampered msg " + kname);
}}
const [ns, rk, kk] = expandPool(mixPool(hex("01".repeat(32)), hex("02".repeat(32)), 4242, enc.encode("clock-reading")));
const got = [ns, rk, kk, draw(rk, 0n)].map(toHex);
const want = [
  "773fb8a24a04c9493d079d7a0b66c7c4a939a293c5121727266d4dab22b98047",
  "f52bcba17888d99e13c13003720e57f254851b3b2231b28b2f90b487ff8fbaae",
  "714e99e336731b6df45c1ffe85e1b2c8e72829b66691f0d84e8e70319287b97d",
  "6371148f39d4c4b1db3157415242e067b62b55f2f91a7b7fb79f957f658e3e46",
];
if (JSON.stringify(got) !== JSON.stringify(want)) throw new Error("mixPool/draw mismatch: " + got.join(" "));
"""
    r_inproc = subprocess.run([node, "--input-type=module", "-e", ts_check_script], text=True, capture_output=True)
    if r_inproc.returncode != 0:
        fail(f"blincs.ts verification failed: rc={r_inproc.returncode} out={r_inproc.stdout!r} err={r_inproc.stderr!r}")
    with tempfile.TemporaryDirectory(prefix="signet-ts-") as td:
        msg1 = os.path.join(td, "msg1.bin")
        open(msg1, "wb").write(b"hello, BLINCS")
        r = subprocess.run([node, ts_path, "--verify", REF_SIGNET_ID, REF_CTX.hex(), REF_IMP, msg1], text=True, capture_output=True)
        if r.returncode != 0 or r.stdout.strip() != "true":
            fail(f"blincs.ts CLI rejected reference-imprint-1.bin: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
        rb = subprocess.run([node, ts_path, "--verify", REF_SIGNET_ID, "", REF_IMP, msg1], text=True, capture_output=True)
        if rb.returncode != 1 or rb.stdout.strip() != "false":
            fail(f"blincs.ts CLI did not reject wrong context: rc={rb.returncode} out={rb.stdout!r}")


def main():
    if not __debug__:
        fail("tools/land.py must not be run with python -O")

    args = set(sys.argv[1:])
    unknown = args - {"--skip-clean-check", "--skip-rust"}
    if unknown:
        print(f"unknown option(s): {sorted(unknown)}\n{__doc__}", file=sys.stderr)
        return 2

    skipped = []
    if "--skip-clean-check" not in args:
        st = subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True, check=True)
        if st.stdout.strip():
            fail("working tree is not clean:\n" + st.stdout)
        sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
        print(f"Landing gate on exact commit: {sha}")
    else:
        skipped.append("clean-working-tree")

    run("BLAKE3 official test vectors (Python)", [sys.executable, "reference/blake3.py"])
    run("BLINCS-128-0x5B Section 6 KAT vectors (Python)", [sys.executable, "reference/blincs.py", "kat"])
    run("Exact parameters & compression counts check", [sys.executable, "tools/optimize.py", "--check"])
    run("Shipped-code safety counts", [sys.executable, "tools/counts.py"])
    run("Static + dynamic domain separation", [sys.executable, "tools/domain_sep.py"])
    check_vectors_and_references()

    if "--skip-rust" not in args:
        run("cargo fetch", ["cargo", "fetch", "--locked"])
        run("Cargo.lock hashsets (BLAKE3 + SHA-256)", [sys.executable, "tools/cargo_lock_hashsets.py"])
        run("rustfmt", ["cargo", "fmt", "--all", "--", "--check"])
        run("clippy", ["cargo", "clippy", "--workspace", "--all-targets", "--locked", "--", "-D", "warnings"])
        run("rustdoc", ["cargo", "doc", "--workspace", "--no-deps", "--locked"], extra_env={"RUSTDOCFLAGS": "-D warnings"})
        run("nextest", ["cargo", "nextest", "run", "--workspace", "--locked"])
        run("doctests", ["cargo", "test", "--workspace", "--doc", "--locked"])
        pkg_allow = ["--allow-dirty"] if "--skip-clean-check" in args else []
        run("cargo package signet", ["cargo", "package", "-p", "signet", "--locked", *pkg_allow])
        run("cargo package signet-verify", ["cargo", "package", "-p", "signet-verify", "--locked", *pkg_allow])
        run(
            "freestanding wasm32-unknown-unknown build (signet-verify)",
            ["cargo", "build", "--manifest-path", "wasm-test/Cargo.toml", "--target", "wasm32-unknown-unknown", "--release", "--locked"],
        )
        run("freestanding wasm32-unknown-unknown execution (Node 24)", ["node", "wasm-test/run_wasm.mjs"])
        run("planted-fault controls", [sys.executable, "tools/controls.py"])
        run("causal_check self-tests", [sys.executable, "tools/test_causal_check.py"])
    else:
        skipped.append("rust-gates")

    if skipped:
        print(f"\nGATES PASSED (skipped: {', '.join(skipped)}).")
    else:
        print("\nALL GATES PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
