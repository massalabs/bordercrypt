#!/usr/bin/env python3
"""Exact multi-snapshot distinguishing advantage for bordercrypt.

Two distinct channels, two distinct adversaries
------------------------------------------------
A container has T stripes: META metadata stripes and Td = T - META data
stripes. Between two adversary snapshots, cover traffic is a Poisson process
of `cover_tick`s (mean `lam`), each re-randomizing one uniformly chosen
stripe; under H1 a hidden session performs W append-style one-block writes,
each rewriting one *new* data stripe and one metadata stripe (the length
record), i.e. 2W stripe rewrites in total.

(1) OUTSIDER "changed-stripe SET" channel  [tv_set]
    An adversary WITHOUT any session key sees only the changed/unchanged
    bitmap (every block is IND$). Each stripe is independently changed-by-
    cover with probability p = 1 - exp(-lam/T) (exact Poisson split). The
    sufficient statistic is (#changed data stripes, #changed metadata
    stripes):
        H0:  D ~ Binom(Td, p),          M ~ Binom(META, p)
        H1:  D = hd + Binom(Td-hd, p),  M = hm + Binom(META-hm, p)
    with hd = min(Td, W), hm = min(META, W).

(2) DISCLOSED-KEY "rewrite-COUNT" channel  [tv_count_total]
    A coerced holder of a disclosed session's key recovers that session's
    per-stripe decryption noise in BOTH snapshots. Because the flood packet
    is per-encryption, it is present in both and CANCELS under subtraction:
    nu(C') - nu(C) is a sum of exactly r fresh re-randomization packets, so
    the holder reads each stripe's rewrite COUNT r (to ~sqrt(2/N) ~ 2%
    relative error at N=4096 -- effectively exactly), not merely whether it
    changed. After subtracting the holder's own known writes, the residual
    per-stripe counts are cover + hidden. We report the coarse but clean
    TOTAL-count statistic (a lower bound on the optimal count-channel
    advantage; the full per-stripe vector is at least as informative):
        H0:  C ~ Poisson(lam)
        H1:  C ~ 2W + Poisson(lam).

The optimal distinguishing advantage for each channel is the total-variation
distance between its H0 and H1 laws, computed here exactly (no Monte Carlo).

Outputs both tables and, unless --no-plot, a two-curve figure
`deniability_heatmap.png`.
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


def tv_set(T, meta, lam, W, bpw=1):
    """Outsider changed-stripe SET channel (no key): exact joint TV."""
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


# Backwards-compatible alias (older callers / docs).
tv_distance = tv_set


def poisson_pmf(lam, kmax):
    """Exact PMF vector of Poisson(lam) over k = 0..kmax (log-stable)."""
    k = np.arange(kmax + 1)
    logp = -lam + k * np.log(lam) - np.array([lgamma(int(i) + 1) for i in k])
    return np.exp(logp)


def tv_count_total(lam, W):
    """Disclosed-key rewrite-COUNT channel, total-count statistic:
    TV(Poisson(lam), 2W + Poisson(lam)). A lower bound on the optimal
    count-channel advantage (the full per-stripe vector is >= this)."""
    s = 2 * W
    # Cover the mass: a few sigma above lam + s.
    kmax = int(lam + s + 12 * (lam ** 0.5) + 12 * s + 40)
    p0 = poisson_pmf(lam, kmax)
    p1 = np.zeros(kmax + 1)
    p1[s:] = poisson_pmf(lam, kmax - s)
    return 0.5 * np.abs(p0 - p1).sum()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-plot", action="store_true")
    ap.add_argument("--meta", type=int, default=2)
    args = ap.parse_args()
    meta = args.meta

    print("# Optimal distinguishing advantage (exact TV) vs. cover rate")
    print("# T total stripes, lam mean cover ticks per snapshot interval,")
    print("# W hidden 1-block writes per interval.")
    print("# set   = outsider changed-stripe SET channel (no key)")
    print("# count = disclosed-key rewrite-COUNT channel (total-count stat)")
    print(f"{'T':>7} {'lam':>9} {'W':>5} {'set':>10} {'count':>10}")
    for T in (1_024, 16_384):
        for W in (1, 10, 100):
            for lam in (10, 100, 1_000, 10_000, 100_000):
                a_set = tv_set(T, meta, lam, W)
                a_cnt = tv_count_total(lam, W)  # independent of T
                print(f"{T:>7} {lam:>9} {W:>5} {a_set:>10.5f} {a_cnt:>10.5f}")

    if args.no_plot:
        return

    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    T = 1_024
    lams = np.unique(np.round(np.logspace(1, 5.5, 60)).astype(int))
    Ws = [1, 10, 100]
    # Sized and scaled for a single USENIX column (~3.33 in wide): large
    # fonts and thick lines so labels stay readable at print size. Solid =
    # outsider set channel, dashed = disclosed-key count channel.
    plt.rcParams.update({"font.size": 16})
    fig, ax = plt.subplots(figsize=(6.8, 4.8))
    colors = {}
    for W in Ws:
        (line,) = ax.plot(
            lams, [tv_set(T, meta, lam, W) for lam in lams],
            lw=2.5, label=f"W = {W}",
        )
        colors[W] = line.get_color()
    for W in Ws:
        ax.plot(
            lams, [tv_count_total(lam, W) for lam in lams],
            lw=2.5, ls="--", color=colors[W],
        )
    ax.set_xscale("log")
    ax.set_xlabel("mean cover ticks between snapshots (λ)", fontsize=16)
    ax.set_ylabel("optimal advantage", fontsize=16)
    ax.tick_params(labelsize=14)
    ax.axhline(0.05, ls=":", lw=1.2, color="grey")
    ax.text(lams[0], 0.08, "Adv = 0.05", color="dimgrey", fontsize=13)
    ax.grid(True, which="both", alpha=0.25)
    ax.legend(
        title="hidden writes (solid: set, dashed: count)",
        fontsize=12, title_fontsize=11,
    )
    fig.tight_layout()
    out = "deniability_heatmap.png"
    fig.savefig(out, dpi=200)
    print(f"\nwrote {out}")

    # Cover budget: cover ticks to push BOTH channels below a target, per W.
    print("\n# Cover ticks (λ) needed for Adv ≤ 0.05 (T = 1024):")
    print(f"{'W':>5} {'set':>12} {'count':>12}")
    for W in (1, 10, 100):
        def budget(fn):
            lo, hi = 1, 50_000_000
            while lo < hi:
                mid = (lo + hi) // 2
                if fn(mid) <= 0.05:
                    hi = mid
                else:
                    lo = mid + 1
            return lo
        b_set = budget(lambda lam: tv_set(T, meta, lam, W))
        b_cnt = budget(lambda lam: tv_count_total(lam, W))
        print(f"{W:>5} {b_set:>12} {b_cnt:>12}")


if __name__ == "__main__":
    main()
