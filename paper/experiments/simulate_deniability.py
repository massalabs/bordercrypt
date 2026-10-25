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

(1) OUTSIDER "changed-stripe COUNT" statistic  [tv_set]
    An adversary WITHOUT any session key sees only the changed/unchanged
    bitmap (every block is IND$). Each stripe is independently changed-by-
    cover with probability p = 1 - exp(-lam/T) (exact Poisson split). This
    computes the exact TV of the count statistic (#changed data stripes,
    #changed metadata stripes) -- position-oblivious. For append placement
    the changed set also carries POSITION structure (hidden appends are
    consecutive at the session frontier); that channel, which dominates at
    light cover, is computed in position_channel.py:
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
        H0:  C = 2R,       R ~ Poisson(lam)   (one data + one metadata
        H1:  C = 2(R + W)                      rewrite per tick / append),
    so its TV is TV(Poisson(lam), W + Poisson(lam)), the metadata-sum law.

(3) DISCLOSED-KEY "AGE-VECTOR" channel, frontier window  [tv_age_window,
    tv_age_window_est]
    The same holder reads the full per-stripe age vector (r_b)_b, not just
    its total. Under append-shaped cover each data stripe receives
    Pois(m) cover re-randomizations, m = lam / Td; under H1 the W hidden
    one-block appends add +1 to W CONSECUTIVE data stripes (the hidden
    session's frontier window). The frontier-informed attack sums the ages
    over that window:
        H0:  S ~ Pois(W m)
        H1:  S ~ W + Pois(W m).
    Two models of what the holder reads:
      (a) ORACLE, exact counts: TV computed exactly (Gaussian/erf tail for
          very large means). Its small-advantage Gaussian form
          TV ~ W / sqrt(2 pi W m) inverts to the paper's budget
              lam >~ Td W / (2 pi alpha^2)            (target advantage alpha).
      (b) ESTIMATOR, noisy counts: the holder recovers r_hat_b = r_b + noise
          with relative std c (the paper's N-coordinate estimator has
          c = sqrt(2/N) = 0.0221 at N = 4096 under i.i.d. noise; --c
          overrides it with a measured value). Gaussian approximation with
          per-stripe variance m + c^2 m^2 (Poisson count variance plus the
          estimator noise at the typical count c*m):
              TV ~ erf( W / (2 sqrt(2 W (m + c^2 m^2))) ).
          Accurate in the budget regime (W m >> 1); at light cover it reads
          ~1.0 where the exact Poisson law gives 0.99.

The optimal distinguishing advantage for each channel is the total-variation
distance between its H0 and H1 laws, computed here exactly (no Monte Carlo)
except where a Gaussian approximation is stated.

Outputs the tables and, unless --no-plot, a two-curve figure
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


def tv_set_approx(T, meta, lam, W, bpw=1):
    """Product-binomial APPROXIMATION of the set channel: treats #changed data
    and #changed metadata as independent. Marginals are exact
    (Bin(Td, 1-e^{-lam/Td}), Bin(meta, 1-e^{-lam/meta})) but the two are weakly
    coupled through the shared tick count, so this differs from the exact
    coupled law (`tv_set`) by <0.005; kept for speed at large lambda."""
    Td = T - meta
    p_d = 1.0 - exp(-lam / Td)
    p_m = 1.0 - exp(-lam / meta)
    hd = min(Td, W * bpw)
    hm = min(meta, W)
    d0 = binom_pmf(Td, p_d)
    d1 = shift(binom_pmf(Td - hd, p_d), hd)
    m0 = binom_pmf(meta, p_m)
    m1 = shift(binom_pmf(meta - hm, p_m), hm)
    L = max(len(d0), len(d1))
    d0 = np.pad(d0, (0, L - len(d0)))
    d1 = np.pad(d1, (0, L - len(d1)))
    Lm = max(len(m0), len(m1))
    m0 = np.pad(m0, (0, Lm - len(m0)))
    m1 = np.pad(m1, (0, Lm - len(m1)))
    return 0.5 * np.abs(np.outer(d0, m0) - np.outer(d1, m1)).sum()


def tv_set(T, meta, lam, W, bpw=1):
    """Outsider changed-stripe SET channel (no key): EXACT joint TV under
    APPEND-SHAPED cover. Each of R~Pois(lam) ticks hits one uniform data
    stripe (of Td) and one uniform metadata stripe (of `meta`). Conditional on
    R=r the data and metadata occupancies are independent; the joint law is the
    Poisson mixture of the two occupancy laws. H1 forces hd=min(Td,W) data and
    hm=min(meta,W) stripes into the support (the hidden writes) and cover
    occupies the rest. Occupancies of a size-`s` subset of `n` bins after `b`
    balls follow occ(r,k) = occ(r-1,k)(1-(s-k)/n) + occ(r-1,k-1)(s-k+1)/n; we
    run all four recurrences (data full/sub, meta full/sub) in one pass over r
    and accumulate the joint on the fly.

    Exact but O(kmax * Td); for lam > 2000 the coupling is negligible and both
    marginals saturate, so we defer to `tv_set_approx` (they agree to <1e-4)."""
    if lam > 2000:
        return tv_set_approx(T, meta, lam, W, bpw)
    Td = T - meta
    hd = min(Td, W * bpw)
    hm = min(meta, W)
    kmax = int(lam + 12 * lam ** 0.5 + 60)
    pr = poisson_pmf(lam, kmax)

    def occ_row(n, s):
        """Yield occupancy pmf (over 0..s) of an s-subset of n bins after
        r = 0,1,...,kmax balls, as a generator of numpy vectors."""
        cur = np.zeros(s + 1)
        cur[0] = 1.0
        yield cur
        k = np.arange(s + 1)
        for _ in range(1, kmax + 1):
            add = (s - k) / n  # prob this ball occupies a new subset bin
            nxt = cur * (1.0 - add)
            nxt[1:] += cur[:-1] * ((s - (k[1:] - 1)) / n)
            cur = nxt
            yield cur

    gd0, gm0 = occ_row(Td, Td), occ_row(meta, meta)          # H0 occupancies
    gd1, gm1 = occ_row(Td, Td - hd), occ_row(meta, meta - hm)  # H1 extra occupancies
    H0 = np.zeros((Td + 1, meta + 1))
    H1 = np.zeros((Td + 1, meta + 1))
    for r in range(kmax + 1):
        d0, m0, dc, mc = next(gd0), next(gm0), next(gd1), next(gm1)
        if pr[r] < 1e-16:
            continue
        H0 += pr[r] * np.outer(d0, m0)
        d1 = np.zeros(Td + 1)
        d1[hd:hd + len(dc)] = dc
        m1 = np.zeros(meta + 1)
        m1[hm:hm + len(mc)] = mc
        H1 += pr[r] * np.outer(d1, m1)
    return 0.5 * np.abs(H0 - H1).sum()


# Backwards-compatible alias (older callers / docs).
tv_distance = tv_set


# --- Budgeted cover: a hidden write consumes the next scheduled tick ---------

def tv_set_budgeted(T, meta, lam, W):
    """Outsider changed-stripe COUNT statistic under BUDGETED cover: the
    application schedules R ~ Pois(lam) append-shaped ticks and every hidden
    append consumes the next scheduled tick, so under H1 the interval holds W
    appends (hd = min(Td, W) forced consecutive data stripes, hm = min(meta, W)
    forced metadata stripes) plus max(R - W, 0) ticks instead of R + W
    rewrites. Exact joint TV of (#changed data, #changed metadata), as in
    `tv_set`; a product-binomial approximation above lam = 2000 (there both
    marginals saturate and the Poisson coupling is negligible)."""
    Td = T - meta
    hd = min(Td, W)
    hm = min(meta, W)
    if lam > 2000:
        p0 = 1.0 - np.exp(-lam / Td)
        p1 = 1.0 - np.exp(-max(lam - W, 0) / Td)
        a = binom_pmf(Td, p0)
        b = shift(binom_pmf(Td - hd, p1), hd)
        L = max(len(a), len(b))
        a = np.pad(a, (0, L - len(a)))
        b = np.pad(b, (0, L - len(b)))
        return 0.5 * np.abs(a - b).sum()  # metadata saturated in both worlds
    kmax = int(lam + 12 * lam ** 0.5 + 60) + W
    pr = poisson_pmf(lam, kmax)

    def occ_rows(n, s):
        rows = np.zeros((kmax + 1, s + 1))
        rows[0, 0] = 1.0
        k = np.arange(s + 1)
        for r in range(1, kmax + 1):
            cur = rows[r - 1]
            nxt = cur * (1.0 - (s - k) / n)
            nxt[1:] += cur[:-1] * ((s - (k[1:] - 1)) / n)
            rows[r] = nxt
        return rows

    d0, m0 = occ_rows(Td, Td), occ_rows(meta, meta)
    d1, m1 = occ_rows(Td, Td - hd), occ_rows(meta, meta - hm)
    H0 = np.zeros((Td + 1, meta + 1))
    H1 = np.zeros((Td + 1, meta + 1))
    for r in range(kmax + 1):
        if pr[r] < 1e-16:
            continue
        H0 += pr[r] * np.outer(d0[r], m0[r])
        rc = max(r - W, 0)  # ticks that survive the budget
        dd = np.zeros(Td + 1)
        dd[hd:hd + d1.shape[1]] = d1[rc]
        mm = np.zeros(meta + 1)
        mm[hm:hm + m1.shape[1]] = m1[rc]
        H1 += pr[r] * np.outer(dd, mm)
    return 0.5 * np.abs(H0 - H1).sum()


def tv_meta_pair_budgeted(lam, W):
    """Disclosed-key METADATA attack under BUDGETED cover. The key holder
    reads the exact ages (r_0, r_1) of the two metadata stripes. Their sum is
    R in both worlds (every tick and every append rewrites one metadata
    stripe), so the only remaining statistic is the split: H0: r_0 ~ Bin(R,
    1/2); H1: the W appends alternate between the two stripes (ceil(W/2) on
    one, floor(W/2) on the other, which one being uniformly random) and the
    surviving max(R - W, 0) ticks split Bin(., 1/2). When R < W the budget
    is exhausted: the pair's sum is W > R and the worlds are disjoint (TV 1
    for that R). Exact, mixed over R, for lam <= 2000; beyond that the
    Gaussian form: variance ratio 1 - W/R gives TV ~ W / (2 sqrt(2) R)."""
    from math import sqrt
    if lam > 2000:
        return W / (2.0 * sqrt(2.0) * lam)
    kmax = int(lam + 12 * lam ** 0.5 + 60) + W
    pr = poisson_pmf(lam, kmax)
    tv = 0.0
    hi, lo = (W + 1) // 2, W // 2
    for r in range(kmax + 1):
        if pr[r] < 1e-16:
            continue
        if r < W:
            tv += pr[r]  # sums differ (W vs r): perfectly distinguishable
            continue
        p0 = binom_pmf(r, 0.5)
        b = binom_pmf(r - W, 0.5)
        s_hi, s_lo = shift(b, hi), shift(b, lo)
        s_lo = np.pad(s_lo, (0, len(s_hi) - len(s_lo)))
        p1 = 0.5 * (s_hi + s_lo)
        L = max(len(p0), len(p1))
        p0 = np.pad(p0, (0, L - len(p0)))
        p1 = np.pad(p1, (0, L - len(p1)))
        tv += pr[r] * 0.5 * np.abs(p0 - p1).sum()
    return tv


def poisson_pmf(lam, kmax):
    """Exact PMF vector of Poisson(lam) over k = 0..kmax (log-stable)."""
    k = np.arange(kmax + 1)
    logp = -lam + k * np.log(lam) - np.array([lgamma(int(i) + 1) for i in k])
    return np.exp(logp)


def tv_shifted_poisson(bg_mean, shift):
    """TV(Poisson(bg_mean), shift + Poisson(bg_mean)); Gaussian tail for
    large means (exact Poisson arrays get huge otherwise)."""
    from math import erf, sqrt
    if bg_mean > 2e5:
        return erf(shift / (2.0 * sqrt(2.0 * bg_mean)))
    kmax = int(bg_mean + shift + 12 * (bg_mean ** 0.5) + 12 * shift + 60)
    p0 = poisson_pmf(bg_mean, kmax)
    p1 = np.zeros(kmax + 1)
    p1[shift:] = poisson_pmf(bg_mean, kmax - shift)
    return 0.5 * np.abs(p0 - p1).sum()


def tv_count_total(lam, W):
    """Disclosed-key rewrite-COUNT channel, total-count statistic under the
    (now default) APPEND-SHAPED cover: each tick rewrites one data stripe AND
    one metadata stripe and each hidden append does the same, so the total
    is C = 2(R + W) with R ~ Pois(lam): a bijection of R + W, whose TV is
    TV(Pois(lam), W + Pois(lam)) -- the same law as the metadata sum.
    (An earlier version modelled C as Pois(2 lam) + 2W, which overstates the
    advantage; the measured total-sum statistic in attack_validation.py
    matches this corrected law.) A lower bound on the optimal count-vector
    advantage."""
    return tv_shifted_poisson(lam, W)


def tv_meta_sum(T, lam, W, append_shaped=True):
    """Disclosed-key METADATA-SUM attack (2-coordinate statistic), the cheap
    detector a coerced-key holder gets from the two metadata stripes alone.

    Under UNIFORM cover, each of the two metadata stripes sees cover at rate
    lam/T, so the sum background is Poisson(2*lam/T) -- tiny -- and the W
    hidden metadata rewrites stand out. Under APPEND-SHAPED cover, every tick
    also touches a metadata stripe, so the sum background is Poisson(lam),
    matching the genuine metadata rate and drowning the W-shift."""
    bg = float(lam) if append_shaped else 2.0 * lam / T
    return tv_shifted_poisson(bg, W)


# --- Disclosed-key AGE-VECTOR channel: frontier-window attack -----------------

N_LATTICE = 4096
C_DEFAULT = (2.0 / N_LATTICE) ** 0.5  # relative std of the age estimator, i.i.d.


def tv_age_window(T, lam, W, meta=2):
    """ORACLE model (exact counts). The holder sums the exact ages of the W
    frontier data stripes: TV(Pois(W m), W + Pois(W m)), m = lam / Td.
    Exact Poisson arrays for moderate means, erf Gaussian tail beyond."""
    Td = T - meta
    m = lam / Td
    return tv_shifted_poisson(W * m, W)


def tv_age_window_est(T, lam, W, c=C_DEFAULT, meta=2):
    """ESTIMATOR model (noisy counts). Each age is read as r_hat_b = r_b +
    noise with std c * m (relative std c at the typical count m = lam / Td);
    the window sum has variance W (m + c^2 m^2) under both hypotheses and
    mean shift W, so the Gaussian TV is
        erf( W / (2 sqrt(2 W (m + c^2 m^2))) ).
    At c = 0 this is the Gaussian approximation of `tv_age_window`."""
    from math import erf, sqrt
    Td = T - meta
    m = lam / Td
    var = W * (m + c * c * m * m)
    return erf(W / (2.0 * sqrt(2.0 * var)))


def adv_window_scan(T, lam, W, trials=20000, seed=1, meta=2):
    """Key holder who does NOT know where the hidden log ends: it scans the
    data stripes for the W-window with the largest age sum (the driver's
    `window_best`). Monte Carlo in the exact-age model: under H0 every data
    stripe has Pois(lam/Td) refreshes; under H1 one uniformly placed window of
    W consecutive stripes has one more. Returns the best-threshold advantage
    (two-sample Kolmogorov-Smirnov distance) of the max-window statistic; with
    `trials` samples per world its upward bias is ~0.87*sqrt(2/trials)."""
    rng = np.random.default_rng(seed)
    Td = T - meta
    m = lam / Td

    def max_window(counts):
        c = np.concatenate([np.zeros((counts.shape[0], 1)), np.cumsum(counts, axis=1)], axis=1)
        return (c[:, W:] - c[:, :-W]).max(axis=1)

    x0 = max_window(rng.poisson(m, size=(trials, Td)).astype(float))
    c1 = rng.poisson(m, size=(trials, Td)).astype(float)
    starts = rng.integers(0, Td - W + 1, size=trials)
    idx = starts[:, None] + np.arange(W)[None, :]
    np.put_along_axis(c1, idx, np.take_along_axis(c1, idx, axis=1) + 1.0, axis=1)
    x1 = max_window(c1)
    pts = np.concatenate([x0, x1])
    f0 = np.searchsorted(np.sort(x0), pts, side="right") / trials
    f1 = np.searchsorted(np.sort(x1), pts, side="right") / trials
    return float(np.abs(f1 - f0).max())


# --- Disclosed-key AGE-VECTOR channel: the optimal (likelihood-ratio) test --

PAYLOAD_BYTES = 15_840  # payload bytes per 64 KiB block (bordercrypt PLAINTEXT_SIZE)


def pattern_messages(n_msgs, msg_bytes=1024, start=0, payload=PAYLOAD_BYTES):
    """Hidden-write pattern of a messenger: `n_msgs` appends of `msg_bytes`
    bytes from logical offset `start` (block-aligned by default) are packed
    into blocks, so consecutive messages rewrite the SAME stripe. Returns the
    number of hidden rewrites per touched stripe, in stripe order (the
    driver's `hidden_pattern` with `--msg-bytes`). 1 KiB messages: 15 per
    block, the 16th straddling two blocks."""
    counts = {}
    for j in range(n_msgs):
        lo = start + j * msg_bytes
        hi = lo + msg_bytes - 1
        for b in range(lo // payload, hi // payload + 1):
            counts[b] = counts.get(b, 0) + 1
    return [counts[b] for b in sorted(counts)]


def _as_pattern(W):
    """`W` may be an int (W one-block writes: W stripes with one hidden
    rewrite each) or an explicit list of per-stripe hidden counts."""
    return [1] * int(W) if np.isscalar(W) else list(W)


def adv_frontier(T, lam, W, meta=2):
    """Outsider who knows where the hidden log ends: the pattern's L distinct
    stripes have all changed under H1; under H0 each changed independently
    with probability p = 1 - exp(-lam/Td). Exact: 1 - p^L."""
    from math import exp
    L = len(_as_pattern(W))
    p = 1.0 - exp(-lam / (T - meta))
    return 1.0 - p ** L


def adv_window_lr(T, lam, W, samples=1_000_000, seed=1, meta=2):
    """Key holder who knows where the hidden log ends, with EXACT ages:
    the optimal test (Neyman-Pearson). With independent Pois(m) refreshes
    per data stripe under H0 (m = lam/Td) and k_i more on the pattern's
    stripes under H1,
        P1(x)/P0(x) = prod_i x_i! / ((x_i - k_i)! m^{k_i}),
    zero if some x_i < k_i. This depends on the PRODUCT of the ages, not on
    their sum: the sum test (`tv_age_window`) is a valid attack but not the
    optimal one (W = 1 excepted, where they coincide). The advantage is
    TV = P1(LR > 1) - P0(LR > 1). Exact for a single stripe (any k); Monte
    Carlo with `samples` draws per world otherwise (standard error below
    1/sqrt(2 samples), i.e. 0.0007 at the default). When m <= 1 and every
    k_i = 1, LR > 1 iff every pattern stripe changed, so the test is the
    outsider's frontier test and TV = 1 - p^W exactly."""
    ks = np.asarray(_as_pattern(W), dtype=np.int64)
    Td = T - meta
    m = lam / Td
    if len(ks) == 1:
        return tv_shifted_poisson(m, int(ks[0]))
    rng = np.random.default_rng(seed)
    K = int(ks.sum())

    def log_lr(x):
        ok = (x >= ks[None, :]).all(axis=1)
        xf = x.astype(float)
        s = np.zeros(x.shape[0])
        for i, k in enumerate(ks):
            xi = xf[:, i]
            for j in range(int(k)):
                s += np.log(np.maximum(xi - j, 1e-300))
        s -= K * np.log(m)
        s[~ok] = -np.inf
        return s

    a0 = a1 = 0.0
    done = 0
    chunk = max(1, min(samples, 20_000_000 // max(1, len(ks))))
    while done < samples:
        n = min(chunk, samples - done)
        x0 = rng.poisson(m, size=(n, len(ks)))
        x1 = rng.poisson(m, size=(n, len(ks))) + ks[None, :]
        a0 += float((log_lr(x0) > 0).sum())
        a1 += float((log_lr(x1) > 0).sum())
        done += n
    return (a1 - a0) / samples


def adv_window_scan_pattern(T, lam, W, trials=20000, seed=1, meta=2):
    """`adv_window_scan` for an arbitrary hidden pattern: the key holder
    scans all windows of L = len(pattern) consecutive data stripes for the
    largest age sum; under H1 one uniformly placed window carries the
    pattern's extra refreshes. Monte Carlo, best-threshold advantage."""
    ks = np.asarray(_as_pattern(W), dtype=float)
    L = len(ks)
    rng = np.random.default_rng(seed)
    Td = T - meta
    m = lam / Td

    def max_window(counts):
        c = np.concatenate([np.zeros((counts.shape[0], 1)), np.cumsum(counts, axis=1)], axis=1)
        return (c[:, L:] - c[:, :-L]).max(axis=1)

    x0 = max_window(rng.poisson(m, size=(trials, Td)).astype(float))
    c1 = rng.poisson(m, size=(trials, Td)).astype(float)
    starts = rng.integers(0, Td - L + 1, size=trials)
    idx = starts[:, None] + np.arange(L)[None, :]
    np.put_along_axis(c1, idx, np.take_along_axis(c1, idx, axis=1) + ks[None, :], axis=1)
    x1 = max_window(c1)
    pts = np.concatenate([x0, x1])
    f0 = np.searchsorted(np.sort(x0), pts, side="right") / trials
    f1 = np.searchsorted(np.sort(x1), pts, side="right") / trials
    return float(np.abs(f1 - f0).max())


# --- The position attacks under BUDGETED cover, and the blind key holder ----
#
# Section 6.3 computes the two position attacks (outsider frontier test, key
# holder's end-of-log likelihood-ratio test) in the ADDITIVE model: hidden
# rewrites are added to R ~ Pois(lam) ticks, so every data stripe has an
# independent Pois(lam/Td) number of cover refreshes. The deployment uses
# BUDGETED cover: each hidden rewrite replaces a scheduled tick, so under H1
# there are max(R - K, 0) random placements instead of R (K = total hidden
# rewrites). The functions below compute the best tests in that model
# exactly (outsider) or by Monte Carlo (key holder), so that the additive
# numbers quoted in the text can be checked against the deployed model.
# `adv_window_lr_blind` is the best test for a key holder who does NOT know
# where the hidden log ends, under a uniform prior on the position; the scan
# for the most-refreshed window (`adv_window_scan_pattern`) is one
# particular attack, not necessarily the best one.


def _occ_rows(n, s, kmax):
    """rows[r, x] = P[exactly x bins of a fixed s-subset of n bins are hit
    after r uniform draws], for r = 0..kmax (the recurrence of `tv_set`)."""
    rows = np.zeros((kmax + 1, s + 1))
    rows[0, 0] = 1.0
    k = np.arange(s + 1)
    for r in range(1, kmax + 1):
        cur = rows[r - 1]
        nxt = cur * (1.0 - (s - k) / n)
        nxt[1:] += cur[:-1] * ((s - (k[1:] - 1)) / n)
        rows[r] = nxt
    return rows


def adv_frontier_best(T, lam, W, meta=2, budgeted=True):
    """Outsider who knows where the hidden log ends: the BEST test on the
    changed set, exact. Outside the pattern's L stripes the changed set is
    exchangeable in both worlds, and inside it every stripe is changed under
    H1, so the best test depends only on F (are all L pattern stripes
    changed?) and d (how many stripes changed in total). Under H0 the R ~
    Pois(lam) placements are uniform: P0[d] is the occupancy law of the Td
    bins and, given d, the changed set is a uniform d-subset, so
        P0[F=1, d] = P0[d] * C(Td-L, d-L) / C(Td, d).
    Under H1, F = 1 and d = L + (distinct stripes hit outside the window) by
    R' placements, R' = R (additive) or max(R - K, 0) (budgeted; K = total
    hidden rewrites, one tick replaced per hidden rewrite). The advantage is
        TV = (1/2) sum_d |P1[d] - P0[F=1, d]| + (1/2) P0[F=0].
    In the additive model this equals 1 - p^L with p = 1 - exp(-lam/Td):
    the frontier test alone is already the best test. Under budgeting the
    count outside the window carries a little extra information."""
    from math import lgamma, exp as _exp
    ks = _as_pattern(W)
    L = len(ks)
    K = int(sum(ks))
    Td = T - meta
    kmax = int(lam + 12 * lam ** 0.5 + 60) + K
    pr = poisson_pmf(lam, kmax)
    occ_all = _occ_rows(Td, Td, kmax)       # P[d distinct | r draws]
    occ_out = _occ_rows(Td, Td - L, kmax)   # P[y distinct outside | r draws]
    # C(Td-L, d-L) / C(Td, d) for d = L..Td (0 below L)
    d = np.arange(Td + 1)
    with np.errstate(divide="ignore", invalid="ignore"):
        logratio = np.full(Td + 1, -np.inf)
        for dd in range(L, Td + 1):
            logratio[dd] = (lgamma(Td - L + 1) - lgamma(dd - L + 1) - lgamma(Td - dd + 1)
                            - (lgamma(Td + 1) - lgamma(dd + 1) - lgamma(Td - dd + 1)))
    frac = np.exp(logratio)
    P0_F1 = np.zeros(Td + 1)   # P0[F=1, d]
    P0_d = np.zeros(Td + 1)
    P1_d = np.zeros(Td + 1)
    for r in range(kmax + 1):
        if pr[r] < 1e-16:
            continue
        P0_d += pr[r] * occ_all[r]
        rp = r if not budgeted else max(r - K, 0)
        y = occ_out[rp]
        P1_d[L:L + len(y)] += pr[r] * y
    P0_F1 = P0_d * frac
    P0_F0 = 1.0 - P0_F1.sum()
    return 0.5 * np.abs(P1_d - P0_F1).sum() + 0.5 * P0_F0


def _split_uniform(rng, n, L):
    """Multinomial(n, 1/L, ..., 1/L) for a vector of totals n: L columns."""
    out = np.zeros((len(n), L), dtype=np.int64)
    left = n.astype(np.int64).copy()
    for i in range(L - 1):
        draw = rng.binomial(left, 1.0 / (L - i))
        out[:, i] = draw
        left -= draw
    out[:, L - 1] = left
    return out


try:  # log Gamma on arrays: scipy if present, else math.lgamma element-wise
    from scipy.special import gammaln as _gammaln
except ImportError:  # pragma: no cover
    _gammaln = np.vectorize(lgamma)


def adv_window_lr_budgeted(T, lam, W, samples=1_000_000, seed=1, meta=2):
    """Key holder who knows where the hidden log ends, exact ages, BUDGETED
    cover: the best test on all Td data-stripe ages. The ages sum to the
    number R of rewrites, the same in both worlds once K hidden rewrites have
    replaced K ticks, and given R they are a uniform multinomial allocation
    of R placements (H0) or of R - K placements plus the pattern (H1), so
        P1(x)/P0(x) = Td^K (R-K)!/R! * prod_i x_i!/(x_i-k_i)!     (0 if some x_i < k_i),
    the additive statistic of `adv_window_lr` with the observed rate R/Td in
    place of lam/Td. Monte Carlo over R ~ Pois(lam) and the window's counts
    (Bin(R', L/Td) placements split uniformly over the L stripes); if R < K
    the excess K - R rewrites are additive and the totals differ."""
    ks = np.asarray(_as_pattern(W), dtype=np.int64)
    L = len(ks)
    K = int(ks.sum())
    Td = T - meta
    rng = np.random.default_rng(seed)

    def log_lr(x, R):
        # x: (n, L) window ages; R: (n,) observed totals
        ok = (x >= ks[None, :]).all(axis=1) & (R >= K)
        xf = x.astype(float)
        Rf = R.astype(float)
        s = K * np.log(Td) + _gammaln(np.maximum(Rf - K, 0) + 1.0) - _gammaln(Rf + 1.0)
        s = s + (_gammaln(xf + 1.0) - _gammaln(np.maximum(xf - ks[None, :], 0) + 1.0)).sum(axis=1)
        s[~ok] = -np.inf
        return s

    a0 = a1 = 0.0
    done = 0
    chunk = min(samples, 500_000)
    while done < samples:
        n = min(chunk, samples - done)
        R = rng.poisson(lam, size=n)
        # H0: R placements
        nw0 = rng.binomial(R, L / Td)
        x0 = _split_uniform(rng, nw0, L)
        a0 += float((log_lr(x0, R) > 0).sum())
        # H1: max(R-K, 0) placements plus the pattern; total max(R, K)
        Rp = np.maximum(R - K, 0)
        nw1 = rng.binomial(Rp, L / Td)
        x1 = _split_uniform(rng, nw1, L) + ks[None, :]
        a1 += float((log_lr(x1, np.maximum(R, K)) > 0).sum())
        done += n
    return (a1 - a0) / samples


def adv_window_lr_blind(T, lam, W, samples=200_000, seed=1, meta=2, positions=None):
    """Key holder who does NOT know where the hidden log ends, exact ages,
    additive cover: the best test for a UNIFORM prior on the position of the
    hidden window. The likelihood ratio averages the known-end ratio over
    the candidate positions s,
        LR(x) = mean_s prod_i x_{s+i}! / ((x_{s+i} - k_i)! mu^{k_i}),
    and the advantage is P1[LR > 1] - P0[LR > 1]. By default the prior is
    uniform over all Td - L + 1 positions; `positions=M` restricts it to M
    consecutive candidate positions containing the true one (an adversary
    who has narrowed the end of the log down to M stripes; M = 1 is the
    known-end test). Stripes outside the candidate windows have the same
    law in both worlds and drop out of the ratio, so only M + L - 1 ages are
    sampled. Monte Carlo over age vectors (`samples` per world). The scan
    for the most-refreshed window (`adv_window_scan_pattern`) is one
    particular test for this adversary; this is the best one for the
    prior."""
    ks = np.asarray(_as_pattern(W), dtype=np.int64)
    L = len(ks)
    Td = T - meta
    m = lam / Td
    rng = np.random.default_rng(seed)
    gammaln = _gammaln
    npos = Td - L + 1 if positions is None else int(positions)
    Td = npos + L - 1  # ages that enter the ratio

    def log_lr(x):
        # x: (n, Td) ages. term[s] = sum_i log x_{s+i}!/(x_{s+i}-k_i)! - k_i log m
        xf = x.astype(float)
        term = np.zeros((x.shape[0], npos))
        ok = np.ones((x.shape[0], npos), dtype=bool)
        for i, k in enumerate(ks):
            xi = xf[:, i:i + npos]
            ok &= xi >= k
            term += gammaln(xi + 1.0) - gammaln(np.maximum(xi - k, 0) + 1.0) - k * np.log(m)
        term[~ok] = -np.inf
        mx = term.max(axis=1)
        mx = np.where(np.isfinite(mx), mx, 0.0)
        with np.errstate(divide="ignore"):  # all positions impossible: LR = 0
            lse = mx + np.log(np.exp(term - mx[:, None]).sum(axis=1))
        return lse - np.log(npos)

    a0 = a1 = 0.0
    done = 0
    chunk = max(1, min(samples, 20_000_000 // Td))
    while done < samples:
        n = min(chunk, samples - done)
        x0 = rng.poisson(m, size=(n, Td))
        a0 += float((log_lr(x0) > 0).sum())
        x1 = rng.poisson(m, size=(n, Td))
        starts = rng.integers(0, npos, size=n)
        idx = starts[:, None] + np.arange(L)[None, :]
        np.put_along_axis(x1, idx, np.take_along_axis(x1, idx, axis=1) + ks[None, :], axis=1)
        a1 += float((log_lr(x1) > 0).sum())
        done += n
    return (a1 - a0) / samples


def _budgeted_age_vectors(rng, n, Td, lam, ks, hidden):
    """`n` full data-stripe age vectors under budgeted cover. R ~ Pois(lam)
    rewrites happened; under H0 all R are uniformly placed ticks; under H1
    (`hidden=True`) K = sum(ks) of them are the hidden pattern at a uniformly
    random position and max(R - K, 0) are ticks (if R < K the excess hidden
    rewrites are additive). Returns (ages, starts, totals); `starts` is the
    pattern's position (also drawn under H0, where it is only the candidate
    set's anchor for a restricted prior)."""
    L = len(ks)
    K = int(ks.sum())
    R = rng.poisson(lam, size=n)
    placements = R if not hidden else np.maximum(R - K, 0)
    total = int(placements.sum())
    rows = np.repeat(np.arange(n), placements)
    cols = rng.integers(0, Td, size=total)
    ages = np.bincount(rows * Td + cols, minlength=n * Td).reshape(n, Td)
    starts = rng.integers(0, Td - L + 1, size=n)
    if hidden:
        idx = starts[:, None] + np.arange(L)[None, :]
        np.put_along_axis(ages, idx, np.take_along_axis(ages, idx, axis=1) + ks[None, :], axis=1)
    return ages, starts, ages.sum(axis=1)


def adv_blind_budgeted(T, lam, W, samples=200_000, seed=1, meta=2, positions=None, scan=False):
    """Key holder who does NOT know where the hidden log ends, exact ages,
    BUDGETED cover (the deployment's model): the best test for a uniform
    prior on the position, on the full age vector. With R the observed total
    (the same in both worlds once the K hidden rewrites have replaced K
    ticks) and the pattern at position s,
        P1(x|s)/P0(x) = Td^K (R-K)!/R! * prod_i x_{s+i}!/(x_{s+i}-k_i)!,
    so the blind ratio is that common factor times the mean over the
    candidate positions of the window product (`positions=M` restricts the
    prior to M consecutive candidates containing the true one; M = 1 is the
    known-end test of `adv_window_lr_budgeted`). Monte Carlo on full age
    vectors, `samples` per world. With `scan=True` the same samples give the
    best-threshold advantage of the most-refreshed-window scan under
    budgeted cover instead (one particular test, for comparison)."""
    ks = np.asarray(_as_pattern(W), dtype=np.int64)
    L = len(ks)
    K = int(ks.sum())
    Td = T - meta
    rng = np.random.default_rng(seed)
    gammaln = _gammaln
    npos_all = Td - L + 1
    npos = npos_all if positions is None else int(positions)

    def window_terms(x):
        # term[:, s] = sum_i log x_{s+i}! / (x_{s+i} - k_i)!   over all positions s
        xf = x.astype(float)
        term = np.zeros((x.shape[0], npos_all))
        ok = np.ones((x.shape[0], npos_all), dtype=bool)
        for i, k in enumerate(ks):
            xi = xf[:, i:i + npos_all]
            ok &= xi >= k
            term += gammaln(xi + 1.0) - gammaln(np.maximum(xi - k, 0) + 1.0)
        term[~ok] = -np.inf
        return term

    def log_lr(x, starts, R):
        term = window_terms(x)
        if positions is not None:
            # candidate set: `npos` consecutive positions containing `starts`
            lo = np.clip(starts - rng.integers(0, npos, size=len(starts)), 0, npos_all - npos)
            mask = np.zeros_like(term, dtype=bool)
            cols = lo[:, None] + np.arange(npos)[None, :]
            np.put_along_axis(mask, cols, True, axis=1)
            term = np.where(mask, term, -np.inf)
        mx = term.max(axis=1)
        mx = np.where(np.isfinite(mx), mx, 0.0)
        with np.errstate(divide="ignore"):
            lse = mx + np.log(np.exp(term - mx[:, None]).sum(axis=1))
        Rf = R.astype(float)
        common = K * np.log(Td) + gammaln(np.maximum(Rf - K, 0) + 1.0) - gammaln(Rf + 1.0)
        out = common + lse - np.log(npos)
        out[R < K] = np.inf  # a total below K is impossible under H0 (additive excess)
        return out

    def max_window(x):
        c = np.concatenate([np.zeros((x.shape[0], 1)), np.cumsum(x, axis=1)], axis=1)
        return (c[:, L:] - c[:, :-L]).max(axis=1)

    a0 = a1 = 0.0
    s0 = []
    s1 = []
    done = 0
    chunk = max(1, min(samples, 8_000_000 // Td))
    while done < samples:
        n = min(chunk, samples - done)
        x0, st0, R0 = _budgeted_age_vectors(rng, n, Td, lam, ks, hidden=False)
        x1, st1, R1 = _budgeted_age_vectors(rng, n, Td, lam, ks, hidden=True)
        if scan:
            s0.append(max_window(x0.astype(float)))
            s1.append(max_window(x1.astype(float)))
        else:
            a0 += float((log_lr(x0, st0, R0) > 0).sum())
            a1 += float((log_lr(x1, st1, R1) > 0).sum())
        done += n
    if scan:
        v0 = np.sort(np.concatenate(s0))
        v1 = np.sort(np.concatenate(s1))
        pts = np.concatenate([v0, v1])
        f0 = np.searchsorted(v0, pts, side="right") / len(v0)
        f1 = np.searchsorted(v1, pts, side="right") / len(v1)
        return float(np.abs(f1 - f0).max())
    return (a1 - a0) / samples


def deployment_report(T=1024, lam=890, meta=2, samples=1_000_000, blind_samples=200_000):
    """The numbers behind Section 6.4 / Table 3: the position attacks in the
    additive model (as quoted in Section 6.3) next to the budgeted model the
    deployment actually runs, and the blind key holder's scan next to the
    best test under a uniform prior on the position."""
    Td = T - meta
    print(f"# Deployment check: T={T}, Td={Td}, lam={lam} (mu={lam / Td:.3f}), "
          f"1 KiB messages packed into {PAYLOAD_BYTES}-byte blocks.")
    print("# Known end: outsider frontier (additive exact = 1-p^L; budgeted exact best "
          "test on the changed set) and key holder's best test on the ages "
          f"(additive exact/MC; budgeted MC, {samples} draws per world).")
    print(f"{'case':>28} {'pattern':>14} {'out.add':>8} {'out.bud':>8} {'kh.add':>8} {'kh.bud':>8} {'meta.bud':>9}")
    cases = [
        ("3 msgs, day 1 (block start)", pattern_messages(3)),
        ("3 msgs, day 3 (offset 6 KiB)", pattern_messages(3, start=6 * 1024)),
        ("30 msgs, day 3 (offset 60 KiB)", pattern_messages(30, start=60 * 1024)),
        ("10 one-block writes", [1] * 10),
    ]
    for name, pat in cases:
        oa = adv_frontier(T, lam, pat, meta)
        ob = adv_frontier_best(T, lam, pat, meta, budgeted=True)
        oa2 = adv_frontier_best(T, lam, pat, meta, budgeted=False)
        assert abs(oa - oa2) < 1e-6, (oa, oa2)
        ka = adv_window_lr(T, lam, pat, samples=samples, meta=meta)
        kb = adv_window_lr_budgeted(T, lam, pat, samples=samples, meta=meta)
        mb = tv_meta_pair_budgeted(lam, int(sum(pat)))
        print(f"{name:>28} {str(pat):>14} {oa:>8.3f} {ob:>8.3f} {ka:>8.3f} {kb:>8.3f} {mb:>9.4f}")
    print("\n# End unknown, key holder: scan for the most-refreshed window vs best test "
          "under a uniform prior on the position, additive model (scan MC 20000 trials; "
          f"best {blind_samples} draws per world) and BUDGETED model (the deployment's; "
          f"both on full age vectors, {blind_samples // 2} / 20000 draws per world).")
    print(f"{'messages':>10} {'pattern':>14} {'scan.add':>9} {'best.add':>9} {'scan.bud':>9} {'best.bud':>9}")
    cases2 = [(n, pattern_messages(n)) for n in (3, 5, 7, 10)]
    cases2.append((30, pattern_messages(30, start=60 * 1024)))
    cases2.append(("3, boundary", [2, 2]))
    for n_msgs, pat in cases2:
        sc = adv_window_scan_pattern(T, lam, pat, trials=20000, meta=meta)
        bl = adv_window_lr_blind(T, lam, pat, samples=blind_samples // (4 if n_msgs == 30 else 1), meta=meta)
        scb = adv_blind_budgeted(T, lam, pat, samples=20000, meta=meta, scan=True)
        blb = adv_blind_budgeted(T, lam, pat, samples=blind_samples // 2, meta=meta)
        print(f"{str(n_msgs):>10} {str(pat):>14} {sc:>9.3f} {bl:>9.3f} {scb:>9.3f} {blb:>9.3f}")
    print("\n# Prior narrowed to M candidate positions (three messages in one block), "
          "best test, additive / budgeted:")
    print(f"{'M':>6} {'add':>8} {'bud':>8}")
    pat = pattern_messages(3)
    for M in (1, 3, 10, 30, 100, 300, None):
        ba = adv_window_lr_blind(T, lam, pat, samples=blind_samples // 2, meta=meta, positions=M)
        bb = adv_blind_budgeted(T, lam, pat, samples=blind_samples // 2, meta=meta, positions=M)
        print(f"{str(M if M else 'all'):>6} {ba:>8.3f} {bb:>8.3f}")
    print("\n# Cover needed for the blind best test to meet 0.05 (three messages, budgeted):")
    for lam2 in (1100, 1200, 1300):
        print(f"  lam = {lam2}: {adv_blind_budgeted(T, lam2, pat, samples=blind_samples, meta=meta):.3f}")
    print("\n# Known end, one-block writes, additive vs budgeted at the grid cells of "
          "Section 6.3 (W=10):")
    print(f"{'lam':>6} {'W':>4} {'out.add':>8} {'out.bud':>8} {'kh.add':>8} {'kh.bud':>8}")
    for lam2 in (100, 1000, 3000):
        pat = [1] * 10
        oa = adv_frontier(T, lam2, pat, meta)
        ob = adv_frontier_best(T, lam2, pat, meta, budgeted=True)
        ka = adv_window_lr(T, lam2, pat, samples=samples, meta=meta)
        kb = adv_window_lr_budgeted(T, lam2, pat, samples=samples, meta=meta)
        print(f"{lam2:>6} {10:>4} {oa:>8.3f} {ob:>8.3f} {ka:>8.3f} {kb:>8.3f}")
    print("\n# Missed evening pass (Section 6.4): two days of messages in one block, "
          "key holder known-end (budgeted) / blind best test (additive, budgeted) and "
          "outsider known-end (budgeted), with the second day's cover run (lam doubled) "
          "or missed too (lam unchanged).")
    print(f"{'messages':>10} {'lam':>6} {'kh.known':>9} {'blind.add':>10} {'blind.bud':>10} {'out.known':>10}")
    for n_msgs in (6, 9):
        pat = pattern_messages(n_msgs)
        for lam2 in (2 * lam, lam):
            kn = adv_window_lr_budgeted(T, lam2, pat, samples=samples, meta=meta)
            bl = adv_window_lr_blind(T, lam2, pat, samples=blind_samples, meta=meta)
            bb = adv_blind_budgeted(T, lam2, pat, samples=blind_samples // 2, meta=meta)
            ob = adv_frontier_best(T, lam2, pat, meta, budgeted=True)
            print(f"{n_msgs:>10} {lam2:>6} {kn:>9.3f} {bl:>10.3f} {bb:>10.3f} {ob:>10.3f}")


def age_budget_closed_form(T, W, alpha=0.05, meta=2):
    """The paper's Gaussian closed-form budget for the oracle model,
    lam >~ Td W / (2 pi alpha^2) (from TV ~ W / sqrt(2 pi W m))."""
    from math import pi
    return (T - meta) * W / (2.0 * pi * alpha * alpha)


def cover_budget(fn, alpha=0.05, hi=200_000_000):
    """Smallest integer lam in [1, hi] with fn(lam) <= alpha (fn monotone
    non-increasing in lam); returns hi if never reached."""
    lo = 1
    while lo < hi:
        mid = (lo + hi) // 2
        if fn(mid) <= alpha:
            hi = mid
        else:
            lo = mid + 1
    return lo


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-plot", action="store_true")
    ap.add_argument("--meta", type=int, default=2)
    ap.add_argument(
        "--c", type=float, default=C_DEFAULT,
        help="relative std of the disclosed-key age estimator for the "
             "ESTIMATOR model of the age-vector channel "
             f"(default sqrt(2/{N_LATTICE}) = {C_DEFAULT:.4f}; pass a "
             "measured value to re-run)",
    )
    ap.add_argument(
        "--deployment", action="store_true",
        help="only print the Section 6.4 check: position attacks in the "
             "additive vs. the budgeted model, and the blind key holder's "
             "scan vs. the best test under a uniform prior",
    )
    args = ap.parse_args()
    meta = args.meta
    c_est = args.c

    if args.deployment:
        deployment_report(meta=meta)
        return

    print("# Distinguishing advantage (exact TV) vs. cover rate.")
    print("# set   = outsider changed-stripe COUNT statistic (no key);")
    print("#         position-oblivious -- see position_channel.py.")
    print("# cnt   = disclosed-key total-COUNT statistic (lower bound).")
    print("# metaU = disclosed-key metadata-sum attack, UNIFORM cover.")
    print("# metaA = disclosed-key metadata-sum attack, APPEND-SHAPED cover.")
    print(f"{'T':>7} {'lam':>9} {'W':>5} {'set':>8} {'cnt':>8} {'metaU':>8} {'metaA':>8}")
    for T in (1_024,):
        for W in (1, 10, 100):
            for lam in (10, 100, 1_000, 10_000, 100_000):
                print(
                    f"{T:>7} {lam:>9} {W:>5} "
                    f"{tv_set(T, meta, lam, W):>8.4f} {tv_count_total(lam, W):>8.4f} "
                    f"{tv_meta_sum(T, lam, W, False):>8.4f} "
                    f"{tv_meta_sum(T, lam, W, True):>8.4f}"
                )

    # Budgets: cover needed to push each COUNT statistic below 0.05
    # (append-shaped). Position-safe set-channel budgets, which dominate
    # these for appends, come from position_channel.py.
    print("\n# Cover ticks lam for COUNT-statistic Adv <= 0.05 "
          "(T=1024, append-shaped cover):")
    print(f"{'W':>5} {'set':>12} {'metadata':>12}")
    for W in (1, 10, 100):
        def budget(fn):
            lo, hi = 1, 5_000_000
            while lo < hi:
                mid = (lo + hi) // 2
                if fn(mid) <= 0.05:
                    hi = mid
                else:
                    lo = mid + 1
            return lo
        b_set = budget(lambda lam: tv_set(1024, meta, lam, W))
        b_meta = budget(lambda lam: tv_meta_sum(1024, lam, W, True))
        print(f"{W:>5} {b_set:>12} {b_meta:>12}")

    # Disclosed-key AGE-VECTOR channel (frontier-window attack): budgets.
    T = 1_024
    alpha = 0.05
    c_grid = [c_est] + [c for c in (0.05, 0.1) if abs(c - c_est) > 1e-12]
    print("\n# Cover ticks lam for the disclosed-key AGE-VECTOR window attack, "
          f"Adv <= {alpha} (T={T}, Td={T - meta}, append-shaped cover).")
    print("# oracle = exact ages, TV(Pois(W m), W + Pois(W m)), m = lam/Td;")
    print("# closed = Gaussian closed form Td W / (2 pi alpha^2);")
    print("# est(c) = ESTIMATOR model, relative age-estimate std c, "
          "per-stripe variance m + c^2 m^2 (Gaussian);")
    print("# ratio  = est(c) / oracle.")
    hdr = f"{'W':>5} {'oracle':>10} {'closed':>10}"
    for c in c_grid:
        hdr += f" {'est(c=' + format(c, '.4g') + ')':>14} {'ratio':>7}"
    print(hdr)
    for W in (1, 10, 100):
        b_or = cover_budget(lambda lam: tv_age_window(T, lam, W, meta), alpha)
        b_cf = age_budget_closed_form(T, W, alpha, meta)
        row = f"{W:>5} {b_or:>10} {b_cf:>10.0f}"
        for c in c_grid:
            b_es = cover_budget(
                lambda lam: tv_age_window_est(T, lam, W, c, meta), alpha)
            row += f" {b_es:>14} {b_es / b_or:>7.3f}"
        print(row)

    # Disclosed-key AGE-VECTOR channel: advantage on the lambda grid.
    print("\n# Disclosed-key AGE-VECTOR window attack: advantage vs. cover rate "
          f"(T={T}).")
    print("# oracle = exact ages; est = ESTIMATOR model, "
          f"c = {c_est:.4f} (Gaussian; approximate where W m << 1).")
    print(f"{'T':>7} {'lam':>9} {'W':>5} {'oracle':>8} {'est':>8}")
    for W in (1, 10, 100):
        for lam in (10, 100, 1_000, 10_000, 100_000):
            print(
                f"{T:>7} {lam:>9} {W:>5} "
                f"{tv_age_window(T, lam, W, meta):>8.4f} "
                f"{tv_age_window_est(T, lam, W, c_est, meta):>8.4f}"
            )

    if args.no_plot:
        return

    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    T = 1_024
    lams = np.unique(np.round(np.logspace(1, 5.5, 60)).astype(int))
    Ws = [1, 10, 100]
    # Single USENIX column. Solid = outsider set channel; dashed = the cheap
    # metadata-sum attack under UNIFORM cover; dotted = the same attack under
    # APPEND-SHAPED cover (collapsed to the set-channel scale).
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
            lams, [tv_meta_sum(T, lam, W, False) for lam in lams],
            lw=2.0, ls="--", color=colors[W],
        )
        ax.plot(
            lams, [tv_meta_sum(T, lam, W, True) for lam in lams],
            lw=2.0, ls=":", color=colors[W],
        )
    ax.set_xscale("log")
    ax.set_xlabel("mean cover ticks between snapshots (λ)", fontsize=16)
    ax.set_ylabel("distinguishing advantage", fontsize=15)
    ax.tick_params(labelsize=14)
    ax.axhline(0.05, ls=":", lw=1.0, color="grey")
    ax.text(lams[0], 0.08, "Adv = 0.05", color="dimgrey", fontsize=13)
    ax.grid(True, which="both", alpha=0.25)
    ax.legend(
        title="hidden W (—count  --metaU  ⋯metaA)",
        fontsize=12, title_fontsize=10,
    )
    fig.tight_layout()
    out = "deniability_heatmap.png"
    fig.savefig(out, dpi=200)
    print(f"\nwrote {out}")


if __name__ == "__main__":
    main()
