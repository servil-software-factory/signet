#!/usr/bin/env python3
"""Exact parameter, wire-layout, Hypercube slice cardinality, and zero-variance compression-count checker for
BLINCS-144 (BLINCS-BLAKE3-q40-160-hc16-7-7-7-7-14, PID = 0x59) (`BLINCS144_SPEC.pdf` (`PID = 0x59`) §§1–4).

Usage:
    python3 tools/optimize.py --check
"""

import argparse
import hashlib
import math
import sys

N = 20
SALT_LEN = 32
FORS_K = 17
FORS_A = 12
FORS_T = 1 << FORS_A
HT_HEIGHTS = (7, 7, 7, 7, 14)
WOTS_W = 16
WOTS_STEPS = 15
WOTS_LEN = 44
WOTS_PAIRS = 22
WOTS_SIGMA = 219


def c_msg(m):
    """Exact BLAKE3 compression count for an m-byte raw message (`BLINCS144_SPEC.pdf` §2)."""
    if m == 0:
        return 1
    return math.ceil(m / 64) + math.ceil(m / 1024) - 1


def build_hc16_table():
    """Exact bounded-composition DP T[m, s] for L = 44, w = 16, Sigma = 219 (`BLINCS144_SPEC.pdf` (`PID = 0x59`) §3.2)."""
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
    # 1. Exact wire layout (`BLINCS144_SPEC.pdf` (`PID = 0x59`) §4.2: 9,712 bytes, zero padding bits).
    fors_bytes = FORS_K * (N + FORS_A * N)
    low_ht_bytes = 4 * (WOTS_LEN + 7) * N
    top_ht_bytes = (WOTS_LEN + 14) * N
    sig_bytes = SALT_LEN + N + fors_bytes + low_ht_bytes + top_ht_bytes
    if (fors_bytes, low_ht_bytes, top_ht_bytes, sig_bytes) != (4420, 4080, 1160, 9712):
        raise RuntimeError(f"wire layout mismatch: {(fors_bytes, low_ht_bytes, top_ht_bytes, sig_bytes)}")

    # 2. Exact Hypercube slice cardinality T[44, 219] > 2^160 and Row-43 SHA-256 (`BLINCS144_SPEC.pdf` (`PID = 0x59`) §3.2 & §6.3).
    t = build_hc16_table()
    if t[44][219] != 1_526_061_977_854_536_335_079_901_097_985_625_972_757_457_692_416:
        raise RuntimeError(f"unexpected T[44, 219] = {t[44][219]}")
    if not (t[44][218] < (1 << 160) < t[44][219]):
        raise RuntimeError("Sigma = 219 is not minimal with T[44, Sigma] >= 2^160")
    row43_bytes = b"".join(t[43][s].to_bytes(20, "little") for s in range(WOTS_SIGMA + 1))
    row43_sha = hashlib.sha256(row43_bytes).hexdigest()
    if row43_sha != "214e1e15c7f4e13504055b6113a46a189d7292673ce8543a300d9d5ae1f29cc9":
        raise RuntimeError(f"Row-43 SHA-256 mismatch: {row43_sha}")

    # 3. Exact zero-variance BLAKE3 compression counts (`BLINCS144_SPEC.pdf` (`PID = 0x59`) §4.4).
    per_wots_leaf = WOTS_PAIRS + WOTS_LEN * WOTS_STEPS + (WOTS_LEN - 1)  # 22 + 660 + 43 = 725
    keygen_comps = (1 << 14) * per_wots_leaf + ((1 << 14) - 1)
    if keygen_comps != 11_894_783:
        raise RuntimeError(f"KeyGen compression count mismatch: {keygen_comps}")

    fors_sign_comps = (FORS_K * FORS_T) // 2 + (FORS_K * FORS_T) + FORS_K * (FORS_T - 1) + 17
    if fors_sign_comps != 174_080:
        raise RuntimeError(f"FORS build+commit count mismatch: {fors_sign_comps}")

    low_subtree_comps = 128 * per_wots_leaf + 127
    if low_subtree_comps != 92_927:
        raise RuntimeError(f"lower subtree count mismatch: {low_subtree_comps}")

    # Verify fixed: KDF_VK(1) + KDF_MSG(2) + H_SUBSET(1) + FORS(17*(1+12)=221) + H_COMMIT(17) + 5*43(215) + HT_NODE(42) + 5*219(1095) = 1,594
    verify_fixed = 1 + 2 + 1 + FORS_K * (1 + FORS_A) + 17 + 5 * (WOTS_LEN - 1) + sum(HT_HEIGHTS) + 5 * WOTS_SIGMA
    if verify_fixed != 1_594:
        raise RuntimeError(f"Verify fixed count mismatch: {verify_fixed}")

    # Sign (cache, without self-verify): preamble(7) + FORS(174,080) + 4*low(371,708) + L4 active(22 + 660 - 219 = 463) + L4 sib0(725) = 546,983
    sign_cache_fixed = 7 + fors_sign_comps + 4 * low_subtree_comps + (WOTS_PAIRS + WOTS_LEN * WOTS_STEPS - WOTS_SIGMA) + per_wots_leaf
    if sign_cache_fixed != 546_983:
        raise RuntimeError(f"Sign (cache) fixed count mismatch: {sign_cache_fixed}")

    # Sign (cache + self-verify): 546,983 + 1,594 = 548,577
    sign_ver_fixed = sign_cache_fixed + verify_fixed
    if sign_ver_fixed != 548_577:
        raise RuntimeError(f"Sign (cache+ver) fixed count mismatch: {sign_ver_fixed}")

    if (c_msg(0), c_msg(64), c_msg(1024), c_msg(4096)) != (1, 1, 16, 67):
        raise RuntimeError("c(m) mismatch")
    sign_64 = sign_cache_fixed + 2 * c_msg(64)
    sign_ver_64 = sign_ver_fixed + 3 * c_msg(64)
    verify_64 = verify_fixed + c_msg(64)
    if (sign_64, sign_ver_64, verify_64) != (546_985, 548_580, 1_595):
        raise RuntimeError(f"64 B exact counts mismatch: {(sign_64, sign_ver_64, verify_64)}")

    # 4. Exact layer-4 internal cache size: 16,383 * 20 = 327,660 bytes.
    cache_bytes = ((1 << 14) - 1) * N
    if cache_bytes != 327_660:
        raise RuntimeError(f"cache_bytes mismatch: {cache_bytes}")

    print(
        f"optimize.py --check PASSED: BLINCS-BLAKE3-q40-160-hc16-7-7-7-7-14 (PID=0x59, {sig_bytes} B, cache={cache_bytes} B); "
        f"V={WOTS_SIGMA} exact; KeyGen={keygen_comps:,}; Sign(64B)={sign_64:,} (cache+ver {sign_ver_64:,}); Verify(64B)={verify_64:,} exact."
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="verify exact BLINCS144_SPEC.pdf (PID = 0x59) parameters, wire layout, HC16 table, and compression counts")
    args = ap.parse_args()
    if not args.check:
        ap.print_help()
        return 2
    run_check()
    return 0


if __name__ == "__main__":
    sys.exit(main())
