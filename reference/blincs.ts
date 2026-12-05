// EDUCATIONAL / SPECIFICATION-CONFORMANCE REFERENCE ONLY — FOR READING, NOT PRODUCTION EXECUTION.
//
// BLINCS-128-0x5B (BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14, PID = 0x5B) verifier.
// Runs without dependencies under Node 24 native TypeScript type-stripping.

import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

// ---------------- BLAKE3 ----------------
const IV = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
const PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const CHUNK_START = 1, CHUNK_END = 2, PARENT = 4, ROOT = 8, KEYED_HASH = 16, DK_CTX = 32, DK_MAT = 64;

const rotr = (x: number, n: number): number => (x >>> n) | (x << (32 - n));
function g(v: Uint32Array, a: number, b: number, c: number, d: number, x: number, y: number): void {
  v[a] = v[a] + v[b] + x; v[d] = rotr(v[d] ^ v[a], 16);
  v[c] = v[c] + v[d];     v[b] = rotr(v[b] ^ v[c], 12);
  v[a] = v[a] + v[b] + y; v[d] = rotr(v[d] ^ v[a], 8);
  v[c] = v[c] + v[d];     v[b] = rotr(v[b] ^ v[c], 7);
}
function compress(cv: Uint32Array, block: Uint32Array, ctr: number, len: number, flags: number): Uint32Array {
  const v = new Uint32Array(16);
  v.set(cv.subarray(0, 8), 0); v.set(IV.subarray(0, 4), 8);
  v[12] = ctr >>> 0; v[13] = Math.floor(ctr / 0x100000000); v[14] = len; v[15] = flags;
  let m = Uint32Array.from(block);
  for (let r = 0; r < 7; r++) {
    g(v, 0, 4, 8, 12, m[0], m[1]);   g(v, 1, 5, 9, 13, m[2], m[3]);
    g(v, 2, 6, 10, 14, m[4], m[5]);  g(v, 3, 7, 11, 15, m[6], m[7]);
    g(v, 0, 5, 10, 15, m[8], m[9]);  g(v, 1, 6, 11, 12, m[10], m[11]);
    g(v, 2, 7, 8, 13, m[12], m[13]); g(v, 3, 4, 9, 14, m[14], m[15]);
    const p = new Uint32Array(16); for (let i = 0; i < 16; i++) p[i] = m[PERM[i]]; m = p;
  }
  for (let i = 0; i < 8; i++) { v[i] ^= v[i + 8]; v[i + 8] ^= cv[i]; }
  return v;
}
function toWords(b: Uint8Array, off: number, len: number, count: number): Uint32Array {
  const w = new Uint32Array(count);
  for (let i = 0; i < len; i++) w[i >> 2] |= b[off + i] << (8 * (i & 3));
  return w;
}
function cat32(a: Uint32Array, b: Uint32Array): Uint32Array { const r = new Uint32Array(16); r.set(a.subarray(0, 8)); r.set(b.subarray(0, 8), 8); return r; }

function b3(key: Uint32Array, flags: number, input: Uint8Array): Uint8Array {
  const n = Math.max(1, Math.ceil(input.length / 1024));
  const stack: Uint32Array[] = [];
  let out: [Uint32Array, Uint32Array, number, number, number] = [key, new Uint32Array(16), 0, 0, flags];
  for (let ci = 0; ci < n; ci++) {
    const start = ci * 1024, end = Math.min(start + 1024, input.length);
    const nb = Math.max(1, Math.ceil((end - start) / 64));
    let cv = key;
    for (let bi = 0; bi < nb; bi++) {
      const bs = start + bi * 64, bl = Math.min(64, end - bs);
      const m = toWords(input, bs, bl, 16);
      const f = flags | (bi === 0 ? CHUNK_START : 0) | (bi === nb - 1 ? CHUNK_END : 0);
      if (bi === nb - 1 && ci === n - 1) out = [cv, m, ci, bl, f];
      else cv = compress(cv, m, ci, bl, f).slice(0, 8);
    }
    if (ci < n - 1) {
      let t = ci + 1;
      while ((t & 1) === 0) { cv = compress(key, cat32(stack.pop()!, cv), 0, 64, flags | PARENT).slice(0, 8); t = Math.floor(t / 2); }
      stack.push(cv);
    }
  }
  while (stack.length) {
    const cv = compress(out[0], out[1], out[2], out[3], out[4]).slice(0, 8);
    out = [key, cat32(stack.pop()!, cv), 0, 64, flags | PARENT];
  }
  const r = compress(out[0], out[1], out[2], out[3], out[4] | ROOT);
  const o = new Uint8Array(32);
  for (let i = 0; i < 8; i++) for (let j = 0; j < 4; j++) o[4 * i + j] = (r[i] >>> (8 * j)) & 0xff;
  return o;
}
export const blake3 = (m: Uint8Array): Uint8Array => b3(IV, 0, m);
export function keyed(k: Uint8Array, m: Uint8Array): Uint8Array {
  if (k.length !== 32) throw new Error("key must be 32 bytes");
  return b3(toWords(k, 0, 32, 8), KEYED_HASH, m);
}
const enc = new TextEncoder();
export const derive = (ctx: string, m: Uint8Array): Uint8Array =>
  b3(toWords(b3(IV, DK_CTX, enc.encode(ctx)), 0, 32, 8), DK_MAT, m);

// ---------------- BLINCS-128-0x5B (BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14, PID = 0x5B) ----------------
const PID = 0x5b, N = 16, SALT_LEN = 32, SIG_LEN = 6080, MAX_CTX = 255;
const HT_HEIGHTS = [7, 7, 7, 7, 14] as const;
const HT_SHIFTS = [0n, 7n, 14n, 21n, 28n] as const;
const HYPER_MASK = (1n << 42n) - 1n;
const WOTS_W = 16, WOTS_STEPS = 15, WOTS_LEN = 36, WOTS_SIGMA = 169;
const FORS_K = 12, FORS_A = 12, FORS_T = 4096, FORS_LAYER = 0xff;

const CTX_CTX32 = "BLINCS-ctx32-v1";
const SP = "Signet 2026-11-28 randomness: ";
const CTX_MIX = SP + "mix", CTX_NEXT_SEED = SP + "next seed",
  CTX_RUN_KEY = SP + "key of this run", CTX_KEYGEN_KEY = SP + "keygen key";

const TAG_KDF_MSG = 0x04, TAG_H_SUBSET = 0x05, TAG_FORS_LEAF = 0x06,
  TAG_CHAIN_STEP = 0x07, TAG_WOTS_OTK_NODE = 0x08, TAG_NODE = 0x09, TAG_H_COMMIT_NODE = 0x0a, TAG_KDF_VK = 0x0b;

function cat(...xs: Uint8Array[]): Uint8Array {
  const r = new Uint8Array(xs.reduce((s, x) => s + x.length, 0));
  let o = 0; for (const x of xs) { r.set(x, o); o += x.length; } return r;
}
function u64le(x: bigint): Uint8Array {
  if (x < 0n || x >= (1n << 64n)) throw new Error("u64 out of range");
  const r = new Uint8Array(8); for (let i = 0; i < 8; i++) r[i] = Number((x >> BigInt(8 * i)) & 0xffn); return r;
}
function domainHeader(tag: number, a: number, b: number, index: bigint, word: number): Uint8Array {
  const h = new Uint8Array(16);
  h[0] = PID; h[1] = tag; h[2] = a; h[3] = b;
  h.set(u64le(index), 4);
  h[12] = word & 0xff; h[13] = (word >>> 8) & 0xff; h[14] = (word >>> 16) & 0xff; h[15] = (word >>> 24) & 0xff;
  return h;
}
const shortHash = (k: Uint8Array, h: Uint8Array, d: Uint8Array): Uint8Array => keyed(k, cat(h, d)).slice(0, N);

export function ctxToCtx32(ctx: Uint8Array): Uint8Array {
  if (ctx.length > MAX_CTX) throw new Error("context exceeds 255 bytes");
  if (ctx.length === 0) return new Uint8Array(32);
  return derive(CTX_CTX32, ctx);
}

const HC16_T: bigint[][] = (() => {
  const t: bigint[][] = Array.from({ length: WOTS_LEN + 1 }, () => new Array<bigint>(WOTS_SIGMA + 1).fill(0n));
  t[0][0] = 1n;
  for (let c = 1; c <= WOTS_LEN; c++) {
    let running = 0n;
    const prev = t[c - 1], cur = t[c];
    for (let s = 0; s <= WOTS_SIGMA; s++) {
      running += prev[s];
      if (s >= WOTS_W) running -= prev[s - WOTS_W];
      cur[s] = running;
    }
  }
  return t;
})();

function encodeWots(y: Uint8Array): number[] {
  let r = 0n;
  for (let i = 15; i >= 0; i--) r = (r << 8n) | BigInt(y[i]);
  let sRem = WOTS_SIGMA;
  const v: number[] = [];
  for (let c = 0; c < WOTS_LEN; c++) {
    const row = HC16_T[WOTS_LEN - 1 - c];
    const maxD = Math.min(WOTS_STEPS, sRem);
    let chosen = -1;
    for (let d = 0; d <= maxD; d++) {
      const cnt = row[sRem - d];
      if (r < cnt) { chosen = d; break; }
      r -= cnt;
    }
    if (chosen < 0) throw new Error("HC16 rank out of slice bound");
    v.push(chosen);
    sRem -= chosen;
  }
  if (r !== 0n || sRem !== 0) throw new Error("HC16 invariant failed");
  return v;
}

function extractForsIndices(x: Uint8Array): number[] {
  let val = 0n;
  for (let i = 25; i >= 8; i--) val = (val << 8n) | BigInt(x[i]);
  const out: number[] = [];
  for (let r = 0; r < FORS_K; r++) out.push(Number((val >> BigInt(12 * r)) & 0xfffn));
  return out;
}

function foldWotsOtk(pKey: Uint8Array, layer: number, globalIdx: bigint, ends: Uint8Array[]): Uint8Array {
  let cur = ends;
  let h = 0;
  while (cur.length > 1) {
    const parents = cur.length >> 1;
    const nxt: Uint8Array[] = [];
    for (let u = 0; u < parents; u++) {
      nxt.push(shortHash(pKey, domainHeader(TAG_WOTS_OTK_NODE, layer, h, globalIdx, u), cat(cur[2 * u], cur[2 * u + 1])));
    }
    if ((cur.length & 1) === 1) nxt.push(cur[cur.length - 1]);
    cur = nxt;
    h++;
  }
  return cur[0];
}

export function verifyCtx32(vk: Uint8Array, ctx32: Uint8Array, message: Uint8Array, sig: Uint8Array): boolean {
  if (ctx32.length !== 32) throw new Error("ctx32 must be 32 bytes");
  if (vk.length !== 32 || sig.length !== SIG_LEN) return false;

  const pKey = cat(vk.slice(0, 16), new Uint8Array(16));
  const root = vk.slice(16, 32);
  const kV = keyed(pKey, cat(new Uint8Array([PID, TAG_KDF_VK]), new Uint8Array(14), root));
  const r = sig.slice(0, SALT_LEN);

  const k1 = keyed(kV, cat(new Uint8Array([PID, TAG_KDF_MSG]), new Uint8Array(30), r, ctx32));
  const mu = keyed(k1, message);
  const x = keyed(kV, cat(new Uint8Array([PID, TAG_H_SUBSET]), new Uint8Array(30), mu));
  let j = 0n;
  for (let i = 7; i >= 0; i--) j = (j << 8n) | BigInt(x[i]);
  j &= HYPER_MASK;

  const indices = extractForsIndices(x);

  // FORS verification
  let off = SALT_LEN;
  const commit: Uint8Array[] = [];
  for (let treeR = 0; treeR < FORS_K; treeR++) {
    const g = treeR * FORS_T + indices[treeR];
    const secret = sig.slice(off, off + N); off += N;
    let cur = shortHash(pKey, domainHeader(TAG_FORS_LEAF, 0, 0, j, g), secret);
    for (let h = 0; h < FORS_A; h++) {
      const sib = sig.slice(off, off + N); off += N;
      const pair = ((g >>> h) & 1) === 0 ? cat(cur, sib) : cat(sib, cur);
      cur = shortHash(pKey, domainHeader(TAG_NODE, FORS_LAYER, h, j, g >>> (h + 1)), pair);
    }
    commit.push(cur);
  }
  let cLevel = commit;
  let ch = 0;
  while (cLevel.length > 1) {
    const parents = cLevel.length >> 1;
    const nxt: Uint8Array[] = [];
    for (let u = 0; u < parents; u++) {
      nxt.push(shortHash(pKey, domainHeader(TAG_H_COMMIT_NODE, 0, ch, j, u), cat(cLevel[2 * u], cLevel[2 * u + 1])));
    }
    if ((cLevel.length & 1) === 1) nxt.push(cLevel[cLevel.length - 1]);
    cLevel = nxt;
    ch++;
  }
  let node = cLevel[0];

  // Hypertree verification (5 layers: 7, 7, 7, 7, 14)
  for (let layer = 0; layer < HT_HEIGHTS.length; layer++) {
    const hL = HT_HEIGHTS[layer];
    const globalIdx = j >> HT_SHIFTS[layer];
    const tree = globalIdx >> BigInt(hL);
    const local = Number(globalIdx & ((1n << BigInt(hL)) - 1n));
    const digits = encodeWots(node);
    const ends: Uint8Array[] = [];
    for (let c = 0; c < WOTS_LEN; c++) {
      let cur: Uint8Array = sig.slice(off, off + N); off += N;
      for (let pos = WOTS_STEPS - digits[c]; pos < WOTS_STEPS; pos++) {
        cur = shortHash(pKey, domainHeader(TAG_CHAIN_STEP, layer, c, globalIdx, pos), cur);
      }
      ends.push(cur);
    }
    let cur = foldWotsOtk(pKey, layer, globalIdx, ends);
    for (let h = 0; h < hL; h++) {
      const sib = sig.slice(off, off + N); off += N;
      const pair = ((local >>> h) & 1) === 0 ? cat(cur, sib) : cat(sib, cur);
      cur = shortHash(pKey, domainHeader(TAG_NODE, layer, h, tree, local >>> (h + 1)), pair);
    }
    node = cur;
  }

  let diff = off ^ SIG_LEN;
  for (let i = 0; i < N; i++) diff |= node[i] ^ root[i];
  return diff === 0;
}

export function verify(vk: Uint8Array, ctx: Uint8Array, message: Uint8Array, sig: Uint8Array): boolean {
  return verifyCtx32(vk, ctxToCtx32(ctx), message, sig);
}

// ---------------- Local randomness state mixing ----------------
export function mixPool(prior: Uint8Array | null, sys: Uint8Array, pid: number, clock: Uint8Array): Uint8Array {
  if (sys.length !== 32 || (prior !== null && prior.length !== 32)) throw new Error("expected 32-byte inputs");
  if (!Number.isInteger(pid) || pid < 0 || pid >= 0x100000000) throw new Error("pid must be a u32");
  const p = new Uint8Array([pid & 0xff, (pid >>> 8) & 0xff, (pid >>> 16) & 0xff, (pid >>> 24) & 0xff]);
  return derive(CTX_MIX, prior ? cat(new Uint8Array([32]), prior, sys, p, clock) : cat(new Uint8Array([0]), sys, p, clock));
}
export const expandPool = (pool: Uint8Array): [Uint8Array, Uint8Array, Uint8Array] =>
  [derive(CTX_NEXT_SEED, pool), derive(CTX_RUN_KEY, pool), derive(CTX_KEYGEN_KEY, pool)];
export const draw = (key: Uint8Array, count: bigint): Uint8Array => keyed(key, u64le(count));

// ---------------- CLI ----------------
const hex = (s: string): Uint8Array => {
  if (s.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(s)) throw new Error("invalid hex string");
  return Uint8Array.from(s.match(/../g) ?? [], (b) => parseInt(b, 16));
};
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [cmd, vkHex, ctxHex, sigPath, msgPath] = process.argv.slice(2);
  if ((cmd !== "--verify" && cmd !== "--verify-ctx32") || !msgPath) {
    console.error("usage: node reference/blincs.ts --verify|--verify-ctx32 <vk_hex> <ctx_hex> <sig_path> <msg_path>");
    process.exit(2);
  }
  const ok = cmd === "--verify-ctx32"
    ? verifyCtx32(hex(vkHex), hex(ctxHex), new Uint8Array(readFileSync(msgPath)), new Uint8Array(readFileSync(sigPath)))
    : verify(hex(vkHex), hex(ctxHex), new Uint8Array(readFileSync(msgPath)), new Uint8Array(readFileSync(sigPath)));
  console.log(ok ? "true" : "false");
  process.exit(ok ? 0 : 1);
}
