#!/usr/bin/env python3
"""Position channel of the changed-stripe set under append placement.

bordercrypt's fixed placement puts session block b at stripe b, so W hidden
appends force W CONSECUTIVE data stripes (the session's secret frontier),
while append-shaped cover hits uniformly random stripes. The changed-stripe
set therefore carries positional information beyond the count statistic of
simulate_deniability.py. This script computes that channel exactly.

Model: Poissonized cover (as in simulate_deniability.py; the coupling to the
exact occupancy law is <0.005): each of Td data stripes is changed by cover
independently with p = 1 - exp(-lam/Td). Under H1, Wtot forced consecutive
stripes are changed with probability 1 (Wtot = total hidden one-block appends
across all unscrubbed intervals; runs concatenate at the advancing frontier).

(1) Worst case over frontier priors: conditioned on the frontier, H1 is
    exactly H0 conditioned on "all forced stripes changed", so
        TV = 1 - p^Wtot            (exact; metadata factor saturates),
    attained by a frontier-knowing adversary and an upper bound for every
    prior by convexity. Inverting gives the position-safe budget
        lam >= Td * ln(1 / (1 - (1-alpha)^(1/Wtot)))
            ~= Td * ln(Wtot / alpha).
(2) Uniform frontier prior: exact Bayes advantage via the likelihood-ratio
    identity TV = 0.5 * E_H0 |LR - 1| with
        LR = N_w / ((Td - W + 1) p^W),
    N_w = number of all-changed W-windows (Monte Carlo over H0, exact LR).
(3) Scan attack (union bound): advantage >= 1 - (Td - W + 1) p^W
    (detection probability 1; rigorous false-alarm upper bound).
"""
import argparse
from math import exp, log

import numpy as np

T_D = 1022  # T = 1024 minus the two metadata stripes


def p_of(lam):
    return 1.0 - exp(-lam / T_D)


def adv_worst(lam, wtot):
    """Exact worst-case (any-prior) set-channel advantage: 1 - p^Wtot."""
    return 1.0 - p_of(lam) ** wtot


def budget_worst(wtot, alpha=0.05):
    """Smallest lam with adv_worst <= alpha (exact closed form)."""
    x = 1.0 - (1.0 - alpha) ** (1.0 / wtot)  # required 1 - p
    return T_D * log(1.0 / x)


def scan_adv_lower(lam, w):
    """Rigorous lower bound on the advantage of the all-changed-window scan."""
    return max(0.0, 1.0 - (T_D - w + 1) * p_of(lam) ** w)


def tv_uniform(lam, w, reps=400_000, seed=1, chunk=20_000):
    """Exact uniform-prior Bayes advantage, by Monte Carlo over H0 with the
    exact likelihood ratio (TV = 0.5 E_H0 |LR - 1|)."""
    rng = np.random.default_rng(seed)
    p = p_of(lam)
    mean = (T_D - w + 1) * p ** w
    tot, n = 0.0, 0
    while n < reps:
        bits = rng.random((chunk, T_D)) < p
        csum = np.cumsum(bits, axis=1, dtype=np.int32)
        wsum = csum[:, w - 1:].astype(np.int32).copy()
        wsum[:, 1:] -= csum[:, :-w]
        n_w = (wsum == w).sum(axis=1)
        tot += np.abs(n_w / mean - 1.0).sum()
        n += chunk
    return 0.5 * tot / n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=400_000)
    args = ap.parse_args()

    print("# Position channel vs. the count statistic (T=1024, Td=1022).")
    print("\n## Count-only 'optimality' fails at light cover:")
    for lam, w, count_tv in ((100, 10, 0.3754), (1000, 100, 0.7868)):
        print(f"lam={lam:>5} W={w:>3}: count TV={count_tv:.3f}   "
              f"scan advantage >= {scan_adv_lower(lam, w):.6f}   "
              f"worst case = {adv_worst(lam, w):.4f}")

    print("\n## At the count budgets (0.05 points of simulate_deniability.py):")
    for lam, w in ((62, 1), (2025, 10), (6678, 100)):
        print(f"lam={lam:>5} W={w:>3}: uniform-prior TV="
              f"{tv_uniform(lam, w, args.reps):.4f}   "
              f"worst case = {adv_worst(lam, w):.4f}")

    print("\n## Chained crossings (lam=2025, W=10 per interval, uniform prior):")
    p = p_of(2025)
    for k in (2, 4, 6, 8):
        sw = 10 * k
        fa = (T_D - sw + 1) * p ** sw
        print(f"k={k}: union-bound false alarm={fa:.4f}  ->  "
              f"advantage >= {max(0.0, 1.0 - fa):.4f}")

    print("\n## Position-safe budgets: 1 - p^Wtot <= 0.05 (any prior):")
    for sw in (1, 10, 100):
        lam = budget_worst(sw)
        print(f"Wtot={sw:>4}: lam={lam:8.1f}   writes={lam * 1.5 / 1024:.2f} GiB"
              f"   time={lam * 0.0087:.0f}s..{lam * 0.0488 / 60:.1f}min")

    print("\n## Uniform-prior TV at the position-safe budgets (<= 0.05):")
    for sw in (10, 100):
        lam = budget_worst(sw)
        print(f"Wtot={sw}: lam={lam:.0f}   uniform-prior TV="
              f"{tv_uniform(lam, sw, args.reps):.4f}")


if __name__ == "__main__":
    main()
