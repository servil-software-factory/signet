#!/usr/bin/env python3
"""Exact parameter, wire-layout, Hypercube slice cardinality, and zero-variance compression-count checker for
BLINCS-160 (BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14, PID = 0x5A) (`BLINCS160_SPEC.pdf` §§1–4).

Usage:
    python3 tools/optimize.py --check
"""

import argparse
import hashlib
import math
import sys

N = 24
SALT_LEN = 32
FORS_K = 19
FORS_A = 12
FORS_T = 1 << FORS_A
HT_HEIGHTS = (7, 7, 7, 7, 14)
WOTS_W = 16
WOTS_STEPS = 15
WOTS_LEN = 52
WOTS_PAIRS = 26
WOTS_SIGMA = 270


def c_msg(m):
    """Exact BLAKE3 compression count for an m-byte raw message (`BLINCS160_SPEC.pdf` §2)."""
    if m == 0:
        return 1
    return math.ceil(m / 64) + math.ceil(m / 1024) - 1


def build_hc16_table():
    """Exact bounded-composition DP T[m, s] for L = 52, w = 16, Sigma = 270 (`BLINCS160_SPEC.pdf` §3.2)."""
    t = [[0] * (WOTS_SIGMA + 1) for _ in range(WOTS_LEN + 1)]
    t[0][0] = 1
    for m in range(1, WOTS_LEN + 1):
        running = 0
        for s in range(WOTS_SIGMA + 1):
            running += t[m - 1][s]
            if s >= WOTS_W:
                running -= t[m - 1][s - WOTS_W]
            t[m][s] = running
    return t


def run_check():
    # 1. Exact wire layout (`BLINCS160_SPEC.pdf` §4.2: 13,232 bytes, zero padding bits).
    fors_bytes = FORS_K * (N + FORS_A * N)
    low_ht_bytes = 4 * (WOTS_LEN + 7) * N
    top_ht_bytes = (WOTS_LEN + 14) * N
    sig_bytes = SALT_LEN + N + fors_bytes + low_ht_bytes + top_ht_bytes
    if (fors_bytes, low_ht_bytes, top_ht_bytes, sig_bytes) != (5928, 5664, 1584, 13232):
        raise RuntimeError(f"wire layout mismatch: {(fors_bytes, low_ht_bytes, top_ht_bytes, sig_bytes)}")

    # 2. Exact Hypercube slice cardinality T[52, 270] > 2^192 and Row-51 SHA-256 (`BLINCS160_SPEC.pdf` §3.2 & §6.3).
    t = build_hc16_table()
    if t[52][270] != 6_632_458_169_110_191_761_092_707_571_209_928_231_839_206_098_749_326_225_856:
        raise RuntimeError(f"unexpected T[52, 270] = {t[52][270]}")
    if not (t[52][269] < (1 << 192) < t[52][270]):
        raise RuntimeError("Sigma = 270 is not minimal with T[52, Sigma] >= 2^192")
    row51_bytes = b"".join(t[51][s].to_bytes(24, "little") for s in range(WOTS_SIGMA + 1))
    row51_sha = hashlib.sha256(row51_bytes).hexdigest()
    if row51_sha != "fb3b1372695352b6135c207f098f204913bd2fcf40b31a400c8c44ce8ff83654":
        raise RuntimeError(f"Row-51 SHA-256 mismatch: {row51_sha}")

    # 3. Exact zero-variance BLAKE3 compression counts (`BLINCS160_SPEC.pdf` §4.4).
    per_wots_leaf = WOTS_PAIRS + WOTS_LEN * WOTS_STEPS + (WOTS_LEN - 1)  # 26 + 780 + 51 = 857
    keygen_comps = (1 << 14) * per_wots_leaf + ((1 << 14) - 1)
    if keygen_comps != 14_057_471:
        raise RuntimeError(f"KeyGen compression count mismatch: {keygen_comps}")

    fors_sign_comps = (FORS_K * FORS_T) // 2 + (FORS_K * FORS_T) + FORS_K * (FORS_T - 1) + FORS_K
    if fors_sign_comps != 194_560:
        raise RuntimeError(f"FORS build+commit count mismatch: {fors_sign_comps}")

    low_subtree_comps = 128 * per_wots_leaf + 127
    if low_subtree_comps != 109_823:
        raise RuntimeError(f"lower subtree count mismatch: {low_subtree_comps}")

    # Verify fixed: KDF_VK(1) + KDF_MSG(2) + H_SUBSET(1) + FORS(19*(1+12)=247) + H_COMMIT(19) + 5*51(255) + HT_NODE(42) + 5*270(1350) = 1,917
    verify_fixed = 1 + 2 + 1 + FORS_K * (1 + FORS_A) + FORS_K + 5 * (WOTS_LEN - 1) + sum(HT_HEIGHTS) + 5 * WOTS_SIGMA
    if verify_fixed != 1_917:
        raise RuntimeError(f"Verify fixed count mismatch: {verify_fixed}")

    # Sign (cache, without self-verify): preamble(7) + FORS(194,560) + 4*low(439,292) + L4 active(26 + 780 - 270 = 536) + L4 sib0(857) = 635,252
    sign_cache_fixed = 7 + fors_sign_comps + 4 * low_subtree_comps + (WOTS_PAIRS + WOTS_LEN * WOTS_STEPS - WOTS_SIGMA) + per_wots_leaf
    if sign_cache_fixed != 635_252:
        raise RuntimeError(f"Sign (cache) fixed count mismatch: {sign_cache_fixed}")

    # Sign (cache + self-verify): 635,252 + 1,917 = 637,169
    sign_ver_fixed = sign_cache_fixed + verify_fixed
    if sign_ver_fixed != 637_169:
        raise RuntimeError(f"Sign (cache+ver) fixed count mismatch: {sign_ver_fixed}")

    if (c_msg(0), c_msg(64), c_msg(1024), c_msg(4096)) != (1, 1, 16, 67):
        raise RuntimeError("c(m) mismatch")
    sign_64 = sign_cache_fixed + 2 * c_msg(64)
    sign_ver_64 = sign_ver_fixed + 3 * c_msg(64)
    verify_64 = verify_fixed + c_msg(64)
    if (sign_64, sign_ver_64, verify_64) != (635_254, 637_172, 1_918):
        raise RuntimeError(f"64 B exact counts mismatch: {(sign_64, sign_ver_64, verify_64)}")

    # 4. Exact layer-4 internal cache size: 16,383 * 24 = 393,192 bytes.
    cache_bytes = ((1 << 14) - 1) * N
    if cache_bytes != 393_192:
        raise RuntimeError(f"cache_bytes mismatch: {cache_bytes}")

    print(
        f"optimize.py --check PASSED: BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14 (PID=0x5A, {sig_bytes} B, cache={cache_bytes} B); "
        f"V={WOTS_SIGMA} exact; KeyGen={keygen_comps:,}; Sign(64B)={sign_64:,} (cache+ver {sign_ver_64:,}); Verify(64B)={verify_64:,} exact."
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="verify exact BLINCS160_SPEC.pdf parameters, wire layout, HC16 table, and compression counts")
    args = ap.parse_args()
    if not args.check:
        ap.print_help()
        return 2
    run_check()
    return 0


if __name__ == "__main__":
    sys.exit(main())
