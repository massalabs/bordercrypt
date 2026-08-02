#!/usr/bin/env python3
"""Exact multi-snapshot distinguishing advantage for bordercrypt.

Model (matches the paper's "changed-stripe channel" analysis)
-------------------------------------------------------------
A container has T stripes: META metadata stripes and Td = T - META data
stripes. Between two adversary snapshots:

* Cover traffic is a Poisson process of `cover_tick`s (mean `lam` in the
  interval), each re-randomizing one uniformly chosen stripe. Under a Poisson
  process, the hits to distinct stripes are *independent*, so each stripe is
  independently "changed by cover" with probability
      p = 1 - exp(-lam / T).
  (This is exact, not an approximation: it is the defining property of a
  Poisson process split over T uniform destinations.)

* Under H1 the hidden session performs W append-style writes between the
  snapshots. These deterministically change
      hd = min(Td, W * blocks_per_write)   distinct data stripes, and
      hm = min(META, W)                    distinct metadata stripes
  (the ping-pong length record alternates over the META metadata stripes).

The adversary observes only the changed/unchanged bitmap and must decide H0
(no hidden activity) vs H1. Data stripes and metadata stripes are each
exchangeable up to the unknown, uniformly-placed hidden set, so the pair
    (number of changed data stripes, number of changed metadata stripes)
is a sufficient statistic. Its two laws are:
    H0:  D ~ Binom(Td, p),          M ~ Binom(META, p)
    H1:  D = hd + Binom(Td-hd, p),  M = hm + Binom(META-hm, p)
(independent). The optimal distinguishing advantage is the total-variation
distance between the H0 and H1 joint laws, computed here exactly.

Outputs a table and, unless --no-plot, a heatmap `deniability_heatmap.png`.
"""

import argparse
import numpy as np
from math import exp, lgamma


def binom_pmf(n, p):
    """Exact PMF vector of Binom(n, p) over k = 0..n (log-gamma stable)."""
    if n == 0:
        return np.array([1.0])
    k = np.arange(n + 1)
    logc = lgamma(n + 1) - np.array(
        [lgamma(int(i) + 1) + lgamma(n - int(i) + 1) for i in k]
    )
    if p <= 0.0:
        out = np.zeros(n + 1)
        out[0] = 1.0
        return out
    if p >= 1.0:
        out = np.zeros(n + 1)
        out[n] = 1.0
        return out
    logp = k * np.log(p)
    logq = (n - k) * np.log(1 - p)
    return np.exp(logc + logp + logq)


def shift(pmf, s):
    """Shift a PMF right by s (deterministic +s)."""
    if s == 0:
        return pmf
    out = np.zeros(len(pmf) + s)
    out[s:] = pmf
    return out


def tv_distance(T, meta, lam, W, bpw):
    Td = T - meta
    p = 1.0 - exp(-lam / T)
    hd = min(Td, W * bpw)
    hm = min(meta, W)

    d0 = binom_pmf(Td, p)
    d1 = shift(binom_pmf(Td - hd, p), hd)
    m0 = binom_pmf(meta, p)
    m1 = shift(binom_pmf(meta - hm, p), hm)

    L = max(len(d0), len(d1))
    d0 = np.pad(d0, (0, L - len(d0)))
    d1 = np.pad(d1, (0, L - len(d1)))
    Lm = max(len(m0), len(m1))
    m0 = np.pad(m0, (0, Lm - len(m0)))
    m1 = np.pad(m1, (0, Lm - len(m1)))

    joint0 = np.outer(d0, m0)
    joint1 = np.outer(d1, m1)
    return 0.5 * np.abs(joint0 - joint1).sum()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-plot", action="store_true")
    ap.add_argument("--meta", type=int, default=2)
    args = ap.parse_args()
    meta = args.meta

    print("# Optimal distinguishing advantage (exact TV) vs. cover rate")
    print("# T total stripes, lam mean cover ticks per snapshot interval,")
    print("# W hidden 1-block writes per interval.")
    print(f"{'T':>7} {'lam':>9} {'W':>5} {'Adv (TV)':>10}")
    for T in (1_024, 16_384):
        for W in (1, 10, 100):
            for lam in (10, 100, 1_000, 10_000, 100_000):
                adv = tv_distance(T, meta, lam, W, bpw=1)
                print(f"{T:>7} {lam:>9} {W:>5} {adv:>10.5f}")

    if args.no_plot:
        return

    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    T = 1_024
    lams = np.unique(np.round(np.logspace(1, 5.5, 60)).astype(int))
    Ws = [1, 3, 10, 30, 100]
    # Sized and scaled for a single USENIX column (~3.33 in wide): large
    # fonts and thick lines so labels stay readable at print size.
    plt.rcParams.update({"font.size": 16})
    fig, ax = plt.subplots(figsize=(6.8, 4.8))
    for W in Ws:
        advs = [tv_distance(T, meta, lam, W, 1) for lam in lams]
        ax.plot(lams, advs, marker="", lw=2.5, label=f"W = {W}")
    ax.set_xscale("log")
    ax.set_xlabel("mean cover ticks between snapshots (λ)", fontsize=16)
    ax.set_ylabel("optimal advantage", fontsize=16)
    ax.tick_params(labelsize=14)
    ax.axhline(0.05, ls="--", lw=1.2, color="grey")
    ax.text(lams[0], 0.08, "Adv = 0.05", color="dimgrey", fontsize=13)
    ax.grid(True, which="both", alpha=0.25)
    ax.legend(title="hidden writes", fontsize=13, title_fontsize=13)
    fig.tight_layout()
    out = "deniability_heatmap.png"
    fig.savefig(out, dpi=200)
    print(f"\nwrote {out}")

    # Cover budget: cover ticks needed to push Adv below a target, per W.
    print("\n# Cover ticks (λ) needed for Adv ≤ 0.05 (T = 1024):")
    for W in (1, 10, 100):
        lo, hi = 1, 5_000_000
        while lo < hi:
            mid = (lo + hi) // 2
            if tv_distance(T, meta, mid, W, 1) <= 0.05:
                hi = mid
            else:
                lo = mid + 1
        print(f"  W = {W:>3}:  λ ≈ {lo}")


if __name__ == "__main__":
    main()
