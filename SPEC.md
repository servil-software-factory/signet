# BLINCS-128-0x5B Specification (`BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14`, `PID = 0x5B`)

> **Pre-1.0 — Experimental & Unsupported.** This document specifies Signet's implementation of **`BLINCS-128-0x5B`** (normative suite **`BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14`**, **`PID = 0x5B`**, superseding `PID = 0x58`, [`BLINCS_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/releases/download/v2026.12/BLINCS_SPEC.pdf), SHA-256 `547860b2b50982f46c72b8ac3a75a4453565b13aeb344a0b843d0026cee4fa3d`, BLAKE3 `72a60f5fedcbb178f15c9f7d44bffea565065fb7545e510dbb8e15fa444e7907`, cross-verified against `blincs_0x5b_kat.json`), plus Signet's deterministic 32-byte master-seed expansion, variable-length `Context` mapping, and lock-free local randomness state file. **Note on crash-only memory retention:** Signet intentionally preserves its crash-only / zero-`Drop` policy (Nothing is wiped on drop). **No independent human cryptographic audit has been performed.** Do not rely on Signet / BLINCS-128-0x5B to protect production assets.

---

## 1. Parameters and Byte Conventions

| Parameter | Value |
|---|---|
| Suite identifier | `BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14` |
| Protocol identifier byte (`PID`) | `0x5B` |
| Maximum signing budget $q_s$ | $2^{40}$ signatures per key pair |
| Public node, chain state, forest secret width ($n$) | `16` bytes (`128` bits) |
| Secret seed $S$, verifying key $v$, derived VK key $K_v$, salt $R$, `opt_rand`, context `ctx32`, digest $\mu$, subset digest $X$ width ($\kappa$) | `32` bytes (`256` bits) |
| Public seed `pk_seed`, public root `root` | `16` bytes each |
| Verifying key $v$ (`SignetId`) | `pk_seed \|\| root` (`32` bytes) |
| Public compression key $P$ | `pk_seed \|\| 0^16` (`32` bytes) |
| Derived verifying-key binding key $K_v$ | `0B KDF_VK(P; root)` (`32` bytes) |
| Bottom address width ($h$) | `42` bits ($J \in [0, 2^{42})$) |
| FORS forest | $k = 12$ binary trees of height $a = 12$ ($t = 4{,}096$ leaves/tree, $49{,}152$ leaves total) |
| Hypertree layers ($d = 5$), bottom to top | Heights $(h_0, h_1, h_2, h_3, h_4) = (7, 7, 7, 7, 14)$, shifts $(0, 7, 14, 21, 28)$ |
| Hypercube Winternitz (`HC16`) base ($w$), chains ($\mathrm{len}$), fixed sum ($\Sigma$) | $w = 16$, $\mathrm{len} = 36$ (even, 18 `PRF_PAIR` calls), max steps $15$, exact constant sum $\Sigma = 169$ |
| Fixed signature length (`Imprint`) | **`6,080` bytes** (`5.9375 KiB`, `95 × 64 B`, zero padding bits) |
| Optional layer-4 internal-node signing cache | `16,383` nodes (`262,128` bytes; Signet holds a 1-indexed `16,384`-slot `256 KiB` heap) |

**Notation.** All multi-byte integers are unsigned little-endian. Write `||` for byte concatenation, `0^m` for `m` zero bytes, and `le_k(x)` for the fixed-width `k`-bit little-endian encoding of `x`. Write `Keyed(K, I)` for BLAKE3 keyed hash (`KEYED_HASH`) on byte string `I` under 32-byte key `K`; a 16-byte output is the **first** 16 bytes (`[..16]`) of the 32-byte digest. Write `Derive(ctx, M)` for BLAKE3 key derivation (`DERIVE_KEY`). No XOF mode is used.

**Terminology.** Signet calls the signing key a **`Signet`**, its 32-byte verifying key $v = \text{pk\_seed} \parallel \text{root}$ a **`SignetId`**, and the 6,080-byte signature an **`Imprint`**.

**Application context (`ctx32` and `Context`).** Normative BLINCS-128-0x5B takes a fixed 32-byte context `ctx32` alongside the message $M$ (`0^32` when no context is used). Signet's `Context` type supports both:
- Raw 32-byte normative contexts via `Context::from_ctx32(&[u8; 32])` (passed directly as `ctx32`).
- Variable-length FIPS 204/205–style labels (`0..=255` bytes) via `Context::new` / `Context::try_new`: empty (`Context::EMPTY`, `b""`) maps to `ctx32 = 0^32`, and any non-empty label maps via `Derive("BLINCS-ctx32-v1", ctx)` (`BLINCS_SPEC.pdf` §1).

---

## 2. Key-Derivation Contexts

Normative BLINCS-128-0x5B uses `KEYED_HASH` for all 12 core domains in Section 3 (`0x02` is reserved/unused). Signet uses `DERIVE_KEY` with 8 distinct UTF-8 context strings for variable-length `Context` hashing, deterministic expansion of a 32-byte master seed into independent `(S, pk_seed)`, key generation, and the local randomness state file:

| Name | Context string |
|---|---|
| `CTX32` | `"BLINCS-ctx32-v1"` |
| `SECRET_SEED` | `"Signet BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14 2026-12-05 secret seed"` |
| `PUBLIC_SEED` | `"Signet BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14 2026-12-05 public seed"` |
| `GENERATE_SIGNET` | `"Signet BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14 2026-12-05 generate signet"` |
| `MIX` | `"Signet 2026-11-28 randomness: mix"` |
| `NEXT_SEED` | `"Signet 2026-11-28 randomness: next seed"` |
| `RUN_KEY` | `"Signet 2026-11-28 randomness: key of this run"` |
| `KEYGEN_KEY` | `"Signet 2026-11-28 randomness: keygen key"` |

---

## 3. Keyed BLAKE3 Domains

Define the 12-byte structured prefix:

```text
D(t, a, b, i) = 0x5B || t || a || b || le64(i)
```

where `0x5B` (`PID`), `t`, `a`, and `b` are 1-byte fields. Let `L, R'` denote ordered 16-byte children and `s', z` denote 16-byte values. Tag `0x02` is reserved/unused.

| Key (32 B) | Tag & Domain | Input layout | Input B | Output B | Comps |
|---|---|---|---:|---:|---:|
| `S` | `0x01 PRF_PAIR` | `D(0x01, l, role, i) \|\| le32(pair)` | 16 | 32 | 1 |
| `S` | `0x03 KDF_SALT` | `5B 03 \|\| 0^30 \|\| v \|\| opt_rand \|\| ctx32` | 128 | 32 | 2 |
| `K_salt` | `H_SALT` (raw) | raw message `M` | `\|M\|` | 32 | `c(\|M\|)` |
| `P` | `0x0B KDF_VK` | `5B 0B \|\| 0^14 \|\| root` | 32 | 32 | 1 |
| `K_v` | `0x04 KDF_MSG` | `5B 04 \|\| 0^30 \|\| R \|\| ctx32` | 96 | 32 | 2 |
| `K_v` | `0x05 H_SUBSET` | `5B 05 \|\| 0^30 \|\| mu` | 64 | 32 | 1 |
| `K_1` | `H_MSG` (raw) | raw message `M` | `\|M\|` | 32 | `c(\|M\|)` |
| `P` | `0x06 FORS_LEAF` | `D(0x06, 0, 0, J) \|\| le32(g) \|\| s'` | 32 | 16 | 1 |
| `P` | `0x07 CHAIN_STEP` | `D(0x07, l, c, i) \|\| le32(p) \|\| z` | 32 | 16 | 1 |
| `P` | `0x08 WOTS_OTK_NODE` | `D(0x08, l, h, i) \|\| le32(u) \|\| L \|\| R'` | 48 | 16 | 1 |
| `P` | `0x09 NODE` | `D(0x09, l, h, tree) \|\| le32(u) \|\| L \|\| R'` | 48 | 16 | 1 |
| `P` | `0x0A H_COMMIT_NODE` | `D(0x0A, 0, h, J) \|\| le32(u) \|\| L \|\| R'` | 48 | 16 | 1 |

The two raw-message domains (`H_SALT` and `H_MSG`) carry no serialized prefix tag and hash `M` directly from byte 0. For an `m`-byte message, the BLAKE3 compression count is `c(0) = 1` and `c(m) = ceil(m / 64) + ceil(m / 1024) - 1` for `m > 0`.

**Secret pair extraction.** `PRF_PAIR` outputs 32 bytes: bytes `[0..16)` give the even-indexed 16-byte secret, and bytes `[16..32)` give the odd-indexed 16-byte secret.
- For FORS leaf `g in [0, 49152)` at bottom address `J`: `(l, role, i, pair) = (0xFF, 0x00, J, g >> 1)`.
- For Winternitz chain `c in [0, 36)` at layer `l in [0, 5)` and global layer key index `i`: `(l, role, i, pair) = (l, 0x01, i, c >> 1)`.

---

## 4. Forest, Commitment, Hypertree, and Hypercube Winternitz (`HC16`) Encoding

### 4.1 Message Digestion, Joint `(J, X)` Finalizer, and FORS Forest

1. **Verifying-key binding key `K_v`:** Compute `K_v = KDF_VK(P; root)` (`32` B), where `P = pk_seed || 0^16`. (`signet::SignetId` caches `K_v` on construction.)
2. **Joint finalizer `(J, X)`:** Compute `K_1 = KDF_MSG(K_v; R, ctx32)`, `mu = H_MSG(K_1; M)`, and single-block `X = H_SUBSET(K_v; mu)` (`64 B -> 32 B`).
   - **Bottom address `J`:** Decode `X[0..8]` as unsigned little-endian `u64` and take the low 42 bits: `J = le64decode(X[0..8]) & ((1 << 42) - 1)`.
   - **FORS subset indices:** Number bits of `X[8..26]` (`18` bytes = `144` bits) from 0, least-significant bit first within each byte. For `r = 0..12`, bits `12r .. 12r + 12` form the 12-bit leaf index `x_r in [0, 4096)` in tree `r`; bytes `X[26..32]` are unused.
3. **FORS trees:** Global leaf index is `g = 4096 * r + x_r`. Hash leaf secret `s'` via `FORS_LEAF(P; J, g, s')`. Climb child heights `h = 0..12` via `NODE(P; 0xFF, h, J, g >> (h + 1), L, R')`, ordering `(running, sibling)` when `((g >> h) & 1) == 0` and `(sibling, running)` when `1`.
4. **FORS commitment:** Fold the 12 FORS tree roots `(root_0, ..., root_11)` via 11 calls to `H_COMMIT_NODE(P; 0, h, J, u, L, R')` with trailing-singleton promotion at `h = 2`:
   `12 -> 6 -> 3 -> 2 (1 + prom) -> 1` to obtain the 16-byte layer-0 target `val_0`.

### 4.2 Hypercube Constant-Sum Winternitz (`HC16`) Encoding and Endpoint Fold

Define the constant-sum slice `S_{36, 16, 169} = {(v_0, ..., v_35) in {0..=15}^36 : sum v_c = 169}` (`Sigma = 169`). Bounded-composition counts satisfy `T[0, s] = 1_{s=0}` and `T[c, s] = sum_{d=0..=min(15, s)} T[c-1, s-d]`. Because `T[36, 169] = 351,094,431,949,340,104,254,875,397,079,246,121,088 > 2^128` (minimal `Sigma` with `T[36, Sigma] >= 2^128`) and every `T[0..=35, 0..=169] < 2^126 < 2^128`, lexicographic unranking maps every 16-byte little-endian target `y` deterministically and injectively into `S_{36, 16, 169}` with zero checksum chains, zero grinding, and exact constant verifier step sum `V = 169` per layer (`5 * 169 = 845` steps across 5 layers).

Chain `c in 0..36` has states `z_0, ..., z_15`, where `z_0` comes from `PRF_PAIR` and `z_{p+1} = CHAIN_STEP(P; l, c, i, p, z_p)` for `p = 0..15`. Signing releases `z_{15 - v_c}`; verification advances `v_c` steps from `15 - v_c` to `z_15`.

The 36 endpoints `z_15` fold into a 16-byte Winternitz public key via 35 calls to `WOTS_OTK_NODE` with trailing-singleton promotion at `h = 2, 3, 4`:
`36 -> 18 -> 9 -> 5 (4 + prom) -> 3 (2 + prom) -> 2 (1 + prom) -> 1`.

### 4.3 Five-Layer Hypertree Addressing

At layer `l in 0..5` with cumulative shift `s_l = 7 * l` (`[0, 7, 14, 21, 28]`):
- Global layer key index: `i = J >> s_l` (used in `PRF_PAIR`, `CHAIN_STEP`, `WOTS_OTK_NODE`).
- Subtree identifier: `tree = i >> h_l` (`tree = 0` at layer `4`).
- Local leaf index: `k_l = i & ((1 << h_l) - 1)`.
- Merkle climb: for child height `h = 0..h_l`, invoke `NODE(P; l, h, tree, k_l >> (h + 1), L, R')`, ordering left/right by path bit `(k_l >> h) & 1`.

---

## 5. Algorithms, Wire Layout, and Exact Zero-Variance Compression Counts

### 5.1 Key Generation, Signing, and Verification

- **Master seed expansion (Signet):** Given a 32-byte master `seed`, Signet derives independent uniform `S = Derive(SECRET_SEED, seed)` (32 B) and `pk_seed = Derive(PUBLIC_SEED, seed)[..16]` (16 B). `Signet::generate(&rng)` constructs `seed = Derive(GENERATE_SIGNET, rng.draw_for_keygen() || os_randomness)`.
- **`KeyGen(S, pk_seed)`:** Set `P = pk_seed || 0^16`. Compute all `16,384` layer-4 Winternitz public keys (`593` compressions/leaf) and fold the height-14 Merkle tree (`16,383` `NODE` calls) to obtain `root`. Output `v = pk_seed || root` (`32` B) and retain `(S, v, K_v)` plus the `16,383`-node internal Merkle cache (`262,128` bytes; `16,384` 1-indexed slots = `256 KiB` in memory).
- **`Sign(S, v, cache, ctx32, M, opt_rand)`:**
  1. Derive `K_v = KDF_VK(P; root)` (cached in `SignetId`), `K_salt = KDF_SALT(S; v, opt_rand, ctx32)`, and `R = H_SALT(K_salt; M)`.
  2. Compute `K_1 = KDF_MSG(K_v; R, ctx32)`, `mu = H_MSG(K_1; M)`, and `X = H_SUBSET(K_v; mu)`. Parse `J = low_42(X[0..8])` and 12-bit FORS indices `x_0..x_11` from `X[8..26]`.
  3. Build the 12 FORS trees at `J`, emit 12 × 208-byte records, and fold `(root_0..11)` -> `val_0` via 11 `H_COMMIT_NODE` calls.
  4. For `l = 0..4`: build height-7 subtree `(l, tree)`, emit active leaf's 36 Winternitz states + 7 siblings, set `val_{l+1}` to subtree root.
  5. At layer `4`: compute active leaf's 36 Winternitz states and height-0 sibling leaf `k_4 ^ 1`, read remaining 13 siblings from the `256 KiB` internal-node cache, and emit the 800-byte layer-4 record.
  6. Self-verify before releasing the imprint (`Signet::imprint` executes full `Verify(v, ctx32, M, sig)`; streaming `Signet::imprint_with` compares both byte length and an independent per-pass BLAKE3 digest across the two streaming passes per §5.4 and verifies against `(R, mu)`).
- **`Verify(v, ctx32, M, sig)`:**
  1. Reject unless `|sig| == 6,080`.
  2. Read `R = sig[0..32)`. Derive `K_v = KDF_VK(P; root)` (cached in `signet::SignetId`), `K_1 = KDF_MSG(K_v; R, ctx32)`, stream raw `M` **once** to compute `mu = H_MSG(K_1; M)`, compute `X = H_SUBSET(K_v; mu)`, and parse `J = low_42(X[0..8])` and `x_0..x_11` from `X[8..26]`.
  3. Verify the 12 FORS records (`[32..2528)`) -> `root_0..11` -> `val_0`.
  4. Verify hypertree layers `l = 0..5` (`[2528..6080)`) -> `val_5`.
  5. Accept iff `constant_time_eq_16(val_5, v[16..32))`.

### 5.2 Exact Wire Layout (`6,080` Bytes, Zero Padding Bits, 64-Byte Multiple)

| Half-open byte interval | Length (B) | Contents |
|---|---:|---|
| `[0, 32)` | 32 | Salt `R` |
| `[32, 2528)` | 2,496 | 12 FORS records (`r = 0..11`), each 208 B: leaf secret (16 B) `\|\|` 12 siblings bottom-to-top (192 B) |
| `[2528, 5280)` | 2,752 | Hypertree layers `l = 0..3`, each 688 B: 36 Winternitz states `z_{15-v_c}` (576 B) `\|\|` 7 siblings bottom-to-top (112 B) |
| `[5280, 6080)` | 800 | Hypertree layer `4`: 36 Winternitz states `z_{15-v_c}` (576 B) `\|\|` 14 siblings bottom-to-top (224 B) |

### 5.3 Exact Zero-Variance BLAKE3 Compression Counts

| Operation | Exact formula (`c_M = c(\|M\|)`) | Exact (`0` or `64` B) | Exact (`1 KiB` / `4 KiB`) |
|---|---|---:|---:|
| `KeyGen` | `16,384 * 593 + 16,383` | `9,732,095` | `9,732,095` |
| `Sign` (spec `256 KiB` cache, recomputing `K_v`) | `427,991 + 2*c_M` | `427,993` | `428,023` / `428,125` |
| `Sign` (spec `256 KiB` cache + self-verify) | `429,224 + 3*c_M` | `429,227` | `429,272` / `429,425` |
| `Verify` (recomputing `K_v`; `-1` with cached `K_v`) | `1,233 + c_M` | `1,234` (`1,233` cached) | `1,249` / `1,300` |

---

## 6. Signer Randomness State File (Signet)

Signet's lock-free `Randomness` generator supplies 32-byte `opt_rand` draws from a private 32-byte regular state file (`0600` on Unix):
- `mix_pool(prior_salt, system, pid, clock) = Derive(MIX, prefix || system || le32(pid) || clock)`, where `prefix = 0x00` if `prior_salt` is absent else `0x20 || prior_salt`.
- `expand_pool(pool) = (Derive(NEXT_SEED, pool), Derive(RUN_KEY, pool), Derive(KEYGEN_KEY, pool))`.
- Per-imprint draw `count` (`u64`, checked increment panicking on exhaustion): `Keyed(run_key, le64(count))`.
- Keygen draw: `Keyed(keygen_key, le64(count))`.

---

## 7. Conformance Test Vectors (`BLINCS_SPEC.pdf` §6)

All 13 §6.1 domain KATs, `CtxHash`, 5 multi-chunk `H_MSG` boundaries (`0/64/65/1024/1025` B), Row-35 SHA-256 (`25c86f57...`) and 3 §6.3 Hypercube Winternitz vectors, KeyGen leaves `0`/`1`, root (`f4e142e8...`), and `K_v` (`80e9fbcf...`), all 3 full 6,080-byte §6.2 end-to-end signatures (`vec_a`, `vec_b`, `vec_c`), and all 51 required negative rejection checks (all 17 per vector in Python and TypeScript; all 15 runtime checks plus compile-time `&[u8; 32]` `ctx32` width enforcement in `signet` and `signet-verify`; and all 13 dynamic mutation/ctx32-length checks per vector in freestanding WASM) are pinned in `test_vectors/blincs_0x5b_kat.json`.
