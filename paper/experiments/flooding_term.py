#!/usr/bin/env python3
"""Single-image statistical term of the flooding bound (Lemma 6.1, Theorem 6.2).

Setting
-------
To the holder of its key, a disclosed (decoy) block's ciphertext randomness
is a vector of 3N i.i.d. centred Gaussian coordinates (N = 4096 lattice
dimension, three polynomials per block) whose variance is proportional to

    kappa_f + 1 + r,

where kappa_f is the flooding parameter (noise packets folded in at
encryption), "+1" is the encryption's own packet and r is the block's
re-randomization AGE (packets accumulated by re-randomizations since the
encryption). The paper's proof (Appendix C.4) reaches this continuous
Gaussian model from pq-rerand's actual distributions: the flood packet is
an exact discrete Gaussian (Karney's algorithm); the base packets come from
a constant-time table within TV delta = 6.4e-16 of the discrete Gaussian
(sampler_deviation.py). The proof swaps only the Delta_b packets that
distinguish the two ages for exact ones (cost 3N delta Delta_b, the lemma's
eps_samp) and removes the shared packets by data processing, which yields
the simplified bound below with kappa_f in the denominator; the exact-KL
form with kappa_f + 1 + r_b, computed here as a refinement, holds for ideal
base packets. A sum of discrete Gaussians is one discrete Gaussian up to
2^-127 (convolution fact), and at these widths the KL divergence between
two discrete Gaussians equals the continuous one below up to a
Poisson-summation term under 2^-1000. Hidden activity changes the ages of
disclosed blocks. In the
two worlds the adversary compares, block b's age differs by Delta_b >= 0, so
for that block the holder compares (the common scale s_b^2 cancels)

    N(0, s_b^2 (kappa_f + 1 + r_b) I_3N)  vs  N(0, s_b^2 (kappa_f + 1 + r_b + Delta_b) I_3N).

Write delta_b = Delta_b / (kappa_f + 1 + r_b).

Derivation
----------
Per coordinate, with v the H0 variance,

    KL( N(0, v) || N(0, v (1 + delta)) )
        = 1/2 ( v / (v(1+delta)) - 1 - ln( v / (v(1+delta)) ) )
        = 1/2 ( ln(1 + delta) - delta / (1 + delta) ).

Over the 3N independent coordinates of block b:

    KL_b = (3N/2) ( ln(1 + delta_b) - delta_b / (1 + delta_b) )  <=  3N delta_b^2 / 4,

because f(delta) = ln(1+delta) - delta/(1+delta) has f(0) = f'(0) = 0 and
f'(delta) = delta / (1+delta)^2 <= delta, hence f(delta) <= delta^2 / 2.
Distinct blocks carry independent randomness, so KL adds over blocks:

    KL_total = sum_b KL_b.

Pinsker's inequality then bounds the statistical distance (= the optimal
single-snapshot distinguishing advantage of the key holder):

    TV <= sqrt( KL_total / 2 ) <= sqrt(3N/8) * sqrt( sum_b delta_b^2 ).

The bound is largest at r_b = 0 (fresh blocks), where delta_b ~= Delta_b /
kappa_f, giving the simplified, worst-case form

    TV <= sqrt(3N/8) * sqrt( sum_b Delta_b^2 ) / kappa_f.

Workload model (worked numbers)
-------------------------------
d disclosed slots, an idle decoy (no writes of its own), W hidden one-block
appends by an undisclosed session. Every hidden append re-randomizes one NEW
data stripe, which ages the d disclosed blocks living in that stripe by one:
d*W blocks with Delta = 1. It also rewrites one of the two metadata stripes,
the hidden session's length record ping-ponging between stripes 0 and 1:
the 2d disclosed blocks there get Delta = W/2 each. Hence

    sum_b Delta_b^2 = d W * 1^2 + 2d (W/2)^2 = d W (1 + W/2),

and the metadata term dominates as soon as W > 2.

Usage
-----
    python3 flooding_term.py                  # defaults: N=4096, kappa_f=8.58e8, r=0
    python3 flooding_term.py --kappa 1e9      # other flooding parameter
    python3 flooding_term.py --r 1000         # every disclosed block already aged r

Requires only the standard library.
"""

import argparse
from math import log1p, sqrt

N_DEFAULT = 4096
KAPPA_DEFAULT = 8.58e8
W_GRID = (1, 10, 100, 1_000, 10_000, 100_000, 1_000_000)
EPS_GRID = (1e-4, 1e-3, 1e-2, 0.05)


def f_kl(delta):
    """f(delta) = ln(1+delta) - delta/(1+delta), the per-coordinate KL times 2.
    Series for small delta (the direct form cancels catastrophically when
    delta ~ 1e-9): f = sum_{k>=2} (-1)^k (k-1)/k delta^k."""
    if delta < 1e-3:
        return sum((-1) ** k * (k - 1) / k * delta ** k for k in range(2, 12))
    return log1p(delta) - delta / (1.0 + delta)


def kl_block(Delta, r, kappa, N):
    """Exact KL of one disclosed block whose age differs by Delta between the
    two worlds, at age r in the smaller world."""
    delta = Delta / (kappa + 1.0 + r)
    return 1.5 * N * f_kl(delta)


def kl_block_quadratic(Delta, r, kappa, N):
    """The upper bound 3N delta^2 / 4 on `kl_block`."""
    delta = Delta / (kappa + 1.0 + r)
    return 0.75 * N * delta * delta


def tv_bound_exact(blocks, kappa, N, r=0):
    """Pinsker bound sqrt(KL_total/2) with the exact per-block KL.
    `blocks` is an iterable of (Delta, multiplicity) pairs; every block is at
    age r in the smaller world."""
    kl = sum(mult * kl_block(Delta, r, kappa, N) for Delta, mult in blocks)
    return sqrt(kl / 2.0)


def tv_bound_simplified(blocks, kappa, N):
    """Worst-case closed form sqrt(3N/8) * sqrt(sum Delta^2) / kappa."""
    s2 = sum(mult * Delta * Delta for Delta, mult in blocks)
    return sqrt(3.0 * N / 8.0) * sqrt(s2) / kappa


def workload(d, W):
    """Blocks whose age differs under the worked model: d*W data blocks with
    Delta = 1, 2d metadata blocks with Delta = W/2."""
    return ((1.0, d * W), (W / 2.0, 2 * d))


def sum_delta2(d, W):
    return sum(mult * Delta * Delta for Delta, mult in workload(d, W))


def max_w_exact(eps, d, kappa, N, r=0, hi=10 ** 10):
    """Largest integer W with the exact-KL Pinsker bound < eps (bound is
    increasing in W); 0 if even W = 1 exceeds eps."""
    lo, hi = 0, hi
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if tv_bound_exact(workload(d, mid), kappa, N, r) < eps:
            lo = mid
        else:
            hi = mid - 1
    return lo


def max_w_simplified(eps, d, kappa, N):
    """Real solution of sqrt(3N/8) sqrt(d W (1 + W/2)) / kappa = eps:
    W^2 + 2 W - 2Q/d = 0 with Q = (eps kappa)^2 / (3N/8), i.e.
    W = sqrt(1 + 2Q/d) - 1."""
    Q = (eps * kappa) ** 2 / (3.0 * N / 8.0)
    return sqrt(1.0 + 2.0 * Q / d) - 1.0


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--N", type=int, default=N_DEFAULT, help="lattice dimension")
    ap.add_argument("--kappa", type=float, default=KAPPA_DEFAULT,
                    help="flooding parameter kappa_f")
    ap.add_argument("--r", type=float, default=0.0,
                    help="re-randomization age of every disclosed block in the "
                         "smaller world (0 = worst case)")
    args = ap.parse_args()
    N, kappa, r = args.N, args.kappa, args.r
    pref = sqrt(3.0 * N / 8.0)

    print("# Single-snapshot statistical term of the flooding bound "
          "(disclosed-key holder, one snapshot).")
    print(f"# N = {N}, kappa_f = {kappa:.4g}, 3N/2 = {1.5 * N:.0f}, "
          f"sqrt(3N/8) = {pref:.4f}.")
    print("# General formula: delta_b = Delta_b / (kappa_f + 1 + r_b);")
    print("#   KL_b = (3N/2) (ln(1 + delta_b) - delta_b/(1 + delta_b)) "
          "<= 3N delta_b^2 / 4;")
    print("#   TV <= sqrt(sum_b KL_b / 2) <= sqrt(3N/8) sqrt(sum_b delta_b^2)")
    print("#      <= sqrt(3N/8) sqrt(sum_b Delta_b^2) / kappa_f   (r_b = 0).")
    one = ((1.0, 1),)
    print(f"# Single block, Delta = 1, r = {r:g}: exact-KL bound "
          f"{tv_bound_exact(one, kappa, N, r):.4e}, simplified "
          f"{tv_bound_simplified(one, kappa, N):.4e} "
          f"(= sqrt(3N/8) / kappa_f).")

    print(f"\n# Worked workload (d disclosed slots, idle decoy, W hidden appends; "
          f"all disclosed blocks at age r = {r:g}):")
    print("# blocks = d W data blocks with Delta = 1 plus 2d metadata blocks "
          "with Delta = W/2;")
    print("# sumD2 = sum_b Delta_b^2 = d W (1 + W/2); KL = exact KL_total; "
          "exact = sqrt(KL/2); simpl = sqrt(3N/8) sqrt(sumD2) / kappa_f.")
    print(f"{'d':>3} {'W':>9} {'sumD2':>12} {'KL':>12} {'exact':>12} {'simpl':>12}")
    for d in (1, 2):
        for W in W_GRID:
            blocks = workload(d, W)
            kl = sum(mult * kl_block(Delta, r, kappa, N) for Delta, mult in blocks)
            print(f"{d:>3} {W:>9} {sum_delta2(d, W):>12.4g} {kl:>12.4e} "
                  f"{tv_bound_exact(blocks, kappa, N, r):>12.4e} "
                  f"{tv_bound_simplified(blocks, kappa, N):>12.4e}")

    print(f"\n# Largest W with the bound below eps (d = 2, r = {r:g}):")
    print("# exact = integer search on the exact-KL form; "
          "simpl = closed form sqrt(1 + 2 Q / d) - 1, Q = (eps kappa_f)^2 / (3N/8).")
    print(f"{'eps':>8} {'exact':>12} {'simpl':>14}")
    for eps in EPS_GRID:
        print(f"{eps:>8g} {max_w_exact(eps, 2, kappa, N, r):>12} "
              f"{max_w_simplified(eps, 2, kappa, N):>14.1f}")


if __name__ == "__main__":
    main()
