#!/usr/bin/env python3
"""Exact deviation of pq-rerand's base-packet sampler from D_{Z,sigma}
(the constant `delta` of Lemma 6.1 / Appendix C.4).

pq-rerand (rust_implem/src/sampling.rs, `cdt_table`, revision 6c28848)
samples a base-packet coordinate with a constant-time cumulative table:
40 thresholds `cdt[k] = floor(2^63 * P(|x| <= k))` for the magnitude,
built once in double precision over the folded weights w(0) = rho(0),
w(k) = 2 rho(k), rho(k) = exp(-k^2 / 2 sigma^2), normalised over k < 40,
then a uniform sign. A 63-bit uniform u gives magnitude #{k : u >= cdt[k]}.

This script rebuilds that table bit for bit (Python floats are IEEE
doubles, the summation order is the same, `int()` truncates like `as u64`),
derives the implemented law P~ exactly as rationals over 2^63, compares it
with the exact discrete Gaussian computed to 60 digits, and prints
TV(P~, D_{Z,sigma}), KL(P~ || D), the variance, and the atoms that carry
the deviation. Lemma 6.1 uses delta = TV = 6.44e-16 (2^-50.5).

    python3 sampler_deviation.py            # sigma = 3.2, 40 entries
"""

import argparse
import math

from mpmath import inf, log, mp, mpf, nsum
from mpmath import exp as mexp


def cdt_table(sigma, n):
    """pq-rerand's `cdt_table`, reproduced operation for operation."""
    norm = 0.0
    w = [0.0] * n
    for k in range(n):
        rho = math.exp(-float(k * k) / (2.0 * sigma * sigma))
        w[k] = rho if k == 0 else 2.0 * rho
        norm += w[k]
    scale = float(1 << 63)
    cdt = []
    acc = 0.0
    for k in range(n):
        acc += w[k] / norm
        v = acc * scale
        cdt.append(min(int(v), 1 << 63))  # `as u64`: truncating, saturating
    return cdt


def implemented_law(cdt):
    """P~(x) as exact rationals (mpf at 60 digits is exact for these)."""
    two63 = mpf(1 << 63)
    fold = {}
    prev = 0
    for m, c in enumerate(cdt):
        fold[m] = mpf(c - prev) / two63
        prev = c
    fold[len(cdt)] = mpf((1 << 63) - prev) / two63  # u >= every threshold

    def p(x):
        m = abs(x)
        if m == 0:
            return fold[0]
        return fold.get(m, mpf(0)) / 2

    return p, fold


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sigma", type=float, default=3.2)
    ap.add_argument("--entries", type=int, default=40)
    args = ap.parse_args()
    mp.dps = 60

    cdt = cdt_table(args.sigma, args.entries)
    pt, fold = implemented_law(cdt)
    s = mpf(args.sigma)
    Z = nsum(lambda x: mexp(-x * x / (2 * s * s)), [-inf, inf])

    def p(x):
        return mexp(-mpf(x) * x / (2 * s * s)) / Z

    span = range(-4 * args.entries, 4 * args.entries + 1)
    tv = sum(abs(pt(x) - p(x)) for x in span) / 2
    kl = sum(pt(x) * log(pt(x) / p(x)) for x in span if pt(x) > 0)
    var_impl = sum(pt(x) * x * x for x in span)
    var_exact = sum(p(x) * x * x for x in span)
    print(f"sigma = {args.sigma}, {args.entries} thresholds, last threshold 2^63 - {(1 << 63) - cdt[-1]}")
    print(f"TV(P~, D)  = {float(tv):.4e}  (2^{float(log(tv, 2)):.2f})")
    print(f"KL(P~||D)  = {float(kl):.4e}")
    print(f"variance   = {float(var_impl):.13f} implemented, {float(var_exact):.13f} exact")
    print(f"mass at |x| = {args.entries}: {float(fold[args.entries]):.3e} implemented, "
          f"{float(2 * p(args.entries)):.3e} exact")
    worst = sorted(((abs(pt(x) - p(x)), x) for x in span), reverse=True)[:5]
    print("largest per-atom deviations:", ", ".join(f"x={x}: {float(d):.2e}" for d, x in worst))
    n = 4096
    kappa_f = 858_000_000
    ratio = kappa_f * tv * math.sqrt(24 * n)
    print(f"eps_samp = 3N delta sum(Delta_b) = {float(3 * n * tv):.3e} * sum(Delta_b); "
          f"relative to the flooding term: <= {float(ratio):.2e} * sqrt(n_blocks) "
          f"({float(ratio * math.sqrt(2048)):.2e} at 2,048 blocks, {float(ratio * math.sqrt(16384)):.2e} at 16,384)")
    w = 21_000
    print(f"headline workload (W = {w} appends, sum(Delta_b) ~ 4W): eps_samp = {float(3 * n * tv * 4 * w):.2e}")


if __name__ == "__main__":
    main()
