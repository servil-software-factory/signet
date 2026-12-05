#!/usr/bin/env python3
"""Exact parameter, wire-layout, HC16 constant-sum slice, and compression-count checker for
BLINCS-128-0x5B (BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14, PID = 0x5B) (`BLINCS_SPEC.pdf` §§1–4).

Usage:
    python3 tools/optimize.py --check
"""

import argparse
import math
import sys

N = 16
SALT_LEN = 32
FORS_K = 12
FORS_A = 12
FORS_T = 1 << FORS_A
HT_HEIGHTS = (7, 7, 7, 7, 14)
WOTS_W = 16
WOTS_STEPS = 15
WOTS_LEN = 36
WOTS_PAIRS = 18
WOTS_SIGMA = 169


def c_msg(m):
    """Exact BLAKE3 compression count for an m-byte raw message (`BLINCS_SPEC.pdf` §2)."""
    if m == 0:
        return 1
    return math.ceil(m / 64) + math.ceil(m / 1024) - 1


def hc16_slice_size(length, base, sigma):
    t = [0] * (sigma + 1)
    t[0] = 1
    for _ in range(length):
        running = 0
        nxt = [0] * (sigma + 1)
        for s in range(sigma + 1):
            running += t[s]
            if s >= base:
                running -= t[s - base]
            nxt[s] = running
        t = nxt
    return t[sigma]


def run_check():
    # 1. Exact wire layout (`BLINCS_SPEC.pdf` §4.2: 6,080 bytes, zero padding bits, 64-byte multiple).
    fors_bytes = FORS_K * (N + FORS_A * N)
    low_ht_bytes = 4 * (WOTS_LEN + 7) * N
    top_ht_bytes = (WOTS_LEN + 14) * N
    sig_bytes = SALT_LEN + fors_bytes + low_ht_bytes + top_ht_bytes
    if (fors_bytes, low_ht_bytes, top_ht_bytes, sig_bytes) != (2496, 2752, 800, 6080):
        raise RuntimeError(f"wire layout mismatch: {(fors_bytes, low_ht_bytes, top_ht_bytes, sig_bytes)}")

    # 2. Exact HC16 slice cardinality (`BLINCS_SPEC.pdf` §3.2: T[36, 169] > 2^128, minimal Sigma).
    t36_169 = hc16_slice_size(WOTS_LEN, WOTS_W, WOTS_SIGMA)
    t36_168 = hc16_slice_size(WOTS_LEN, WOTS_W, WOTS_SIGMA - 1)
    if t36_169 != 351_094_431_949_340_104_254_875_397_079_246_121_088:
        raise RuntimeError(f"unexpected T[36, 169] = {t36_169}")
    if not (t36_168 < (1 << 128) < t36_169):
        raise RuntimeError("Sigma=169 minimality check failed")

    # 3. Exact zero-variance BLAKE3 compression counts (`BLINCS_SPEC.pdf` §4.4).
    per_wots_leaf = WOTS_PAIRS + WOTS_LEN * WOTS_STEPS + (WOTS_LEN - 1)  # 18 + 540 + 35 = 593
    assert per_wots_leaf == 593
    keygen_comps = (1 << 14) * per_wots_leaf + ((1 << 14) - 1)
    if keygen_comps != 9_732_095:
        raise RuntimeError(f"KeyGen compression count mismatch: {keygen_comps}")

    fors_sign_comps = (FORS_K * FORS_T) // 2 + (FORS_K * FORS_T) + FORS_K * (FORS_T - 1) + (FORS_K - 1)
    if fors_sign_comps != 122_879:
        raise RuntimeError(f"FORS build+commit count mismatch: {fors_sign_comps}")

    low_subtree_comps = 128 * per_wots_leaf + 127
    if low_subtree_comps != 76_031:
        raise RuntimeError(f"lower subtree count mismatch: {low_subtree_comps}")

    # Verify (recomputing K_v): 1 KDF_VK + 2 KDF_MSG + 1 H_SUBSET + 12*13 FORS + 11 H_COMMIT + 5*169 + 5*35 + 42 = 1,233 + c_M
    verify_base = 1 + 2 + 1 + FORS_K * (1 + FORS_A) + (FORS_K - 1) + 5 * WOTS_SIGMA + 5 * (WOTS_LEN - 1) + sum(HT_HEIGHTS)
    if verify_base != 1_233:
        raise RuntimeError(f"Verify base count mismatch: {verify_base}")

    # Sign (cached, recomputing K_v, 0-64 B, c_M = 1):
    # preamble(6 + 2*c_M: 1 KDF_VK + 2 KDF_SALT + 2 KDF_MSG + 1 H_SUBSET) + FORS(122,879) + 4*low(304,124)
    # + L4 active(18 + 540 - 169 = 389) + L4 sib0(593) = 427,991 + 2*c_M
    sign_base = 6 + fors_sign_comps + 4 * low_subtree_comps + (WOTS_PAIRS + WOTS_LEN * WOTS_STEPS - WOTS_SIGMA) + per_wots_leaf
    if sign_base != 427_991:
        raise RuntimeError(f"Sign base count mismatch: {sign_base}")

    if (c_msg(0), c_msg(64), c_msg(1024), c_msg(4096)) != (1, 1, 16, 67):
        raise RuntimeError("c(m) mismatch")

    sign_64 = sign_base + 2 * c_msg(64)
    sign_ver_64 = sign_base + verify_base + 3 * c_msg(64)
    verify_64 = verify_base + c_msg(64)
    if (sign_64, sign_ver_64, verify_64) != (427_993, 429_227, 1_234):
        raise RuntimeError(f"64 B exact count mismatch: {(sign_64, sign_ver_64, verify_64)}")

    # 4. Exact layer-4 internal cache size: 16,383 * 16 = 262,128 bytes.
    cache_bytes = ((1 << 14) - 1) * N
    if cache_bytes != 262_128:
        raise RuntimeError(f"cache_bytes mismatch: {cache_bytes}")

    print(
        f"optimize.py --check PASSED: BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14 (PID=0x5B, {sig_bytes} B, cache={cache_bytes} B); "
        f"V={WOTS_SIGMA} exact; KeyGen={keygen_comps:,}; Sign(64B)={sign_64:,} (cache+ver {sign_ver_64:,}); Verify(64B)={verify_64:,} exact."
    )


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--check", action="store_true", help="verify exact BLINCS-128-0x5B parameters and compression counts")
    args = p.parse_args()
    if not args.check:
        p.print_help()
        return 2
    run_check()
    return 0


if __name__ == "__main__":
    sys.exit(main())
