#!/usr/bin/env python3
"""Empirical validation of the leakage model on real container images.

Reads the output of the attack driver (`cargo run --release --features
forensics --example attack`, see ../../examples/attack.rs):

    results/attack_trials.jsonl   one JSON object per trial
    results/attack_pairs.csv      (r_true, r_hat) pairs of the age estimator

and, for every cell (lambda, W) and every attack statistic, computes the
EMPIRICAL distinguishing advantage next to the ANALYTICAL total variation of
the paper's model (simulate_deniability.py / position_channel.py).

Empirical advantage of a 1-D statistic X with n0 trials under H0 and n1
under H1:

  * `adv`  = max_t |F1(t) - F0(t)|  (best threshold test, i.e. the two-sample
             Kolmogorov-Smirnov distance; for a monotone-likelihood-ratio
             family such as a shifted Poisson/binomial the best threshold
             test IS the optimal test, so this estimates the TV distance).
             Maximizing over the threshold on the sample biases it upward
             by ~0.87*sqrt((n0+n1)/(n0 n1)) (~0.09 at 200+200, ~0.12 at
             100+100) when the true advantage is small. The 95% CI is the
             *basic* (reverse-percentile) bootstrap interval, trials
             resampled within each world, which subtracts that bias
             (clipped to [0, 1]).
  * `cv`   = cross-fitted version: the threshold (and its direction) is
             chosen on the even-numbered trials and the advantage evaluated
             on the odd-numbered ones, and vice versa, averaged. Unbiased for
             the advantage of the selected test (<= TV), so it does not
             inherit the upward bias; it can be negative by noise. Its CI is
             the percentile bootstrap.
  * `p`    = permutation p-value of the statistic (labels shuffled).
  * binary statistics (`scan`, `frontier_hit`): adv = |P1 - P0|.

Statistics and the analytical counterpart each is compared with:

  outsider (byte diff, no key)
    D             #changed data stripes  -> tv_set (paper's "count", exact
                                            joint (D,M) law) and the exact
                                            D-marginal TV
    scan          some all-changed W-window exists -> exact 1 - P0[run >= W]
                                            (and the paper's union-bound
                                            lower bound scan_adv_lower)
    frontier_hit  the hidden session's own W stripes all changed (random
                  window under H0) -> adv_worst = 1 - p^W
  coerced key holder (slot 0's secret; per-stripe age estimates r_hat)
    meta_sum      r_hat_0 + r_hat_1     -> tv_meta_sum (paper's "meta",
                                            exact-count oracle)
    total_sum     sum over all stripes  -> under append-shaped cover the
                                            total is exactly 2R (+2W), so
                                            its TV is tv_meta_sum again
                                            (simulate_deniability's
                                            tv_count_total models it as
                                            Pois(2 lam) + 2W, which
                                            overstates it; both printed)
    window_true   sum over the hidden session's stripes (random window
                  under H0)             -> TV(Pois(W lam/Td), W + Pois(.))
    window_best   max W-window sum      -> (no closed form)

For the key-holder statistics a second analytical value, "est", is the
Gaussian estimator model with the MEASURED relative std c of the age
estimator: the oracle variance plus c^2 * sum of squared per-stripe ages
(the two metadata stripes dominate, each ~lam/2). It is where the oracle
and the measurement part ways at heavy cover and heavy W.

  coerced key holder, SINGLE image (S2 alone; the flooding-lemma check)
    single_meta   sum of the decoy's two metadata blocks' total noise
                  energy, in packet units (≈ κ_f + 1 + age each; hidden
                  appends add ≈ W/2 packets to each) -> Lemma "Flooding
                  closeness": TV <= sqrt(3N/8) sqrt(sum Δ_b²) / κ_f, with
                  sum Δ_b² ≈ W²/2 over the two metadata blocks of one decoy
    single_all    the same sum over every block of slot 0 under its key
  (these live in a separate results directory, --single-results, produced by
  a dedicated run of the driver; the main grid predates the statistic)

Also reports the measured relative error of the age estimator per true-age
bucket (the paper assumes relative std sqrt(2/N) = 0.0221 for i.i.d.
coordinates; a re-randomization packet is e*r' + e2' - e1'*s, a ring product
with the key, whose coordinates are correlated: a random-key approximation
of its squared-norm variance gives sqrt(3/N) = 0.0271), and the two
demonstrations (a plain `scrub` and a keyed `reset_scrub` between the
workload and the second image).

Writes attack_validation.pdf and .png (advantage vs lambda for the outsider count
statistic and the key-holder metadata-sum statistic).
"""

import argparse
import csv
import json
import os
import sys
from math import exp, sqrt

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from simulate_deniability import (  # noqa: E402
    binom_pmf, shift, tv_count_total, tv_meta_sum, tv_set, tv_shifted_poisson,
)
from position_channel import adv_worst, scan_adv_lower  # noqa: E402

T = 1024
META = 2
TD = T - META
N_LATTICE = 4096
KAPPA_F = 858_000_000  # pq-rerand flood "virtual re-randomization count"

OUTSIDER = ["D", "scan", "frontier_hit"]
KEYHOLDER = ["meta_sum", "total_sum", "window_true", "window_best"]
SINGLE = ["single_meta", "single_all"]
BINARY = {"scan", "frontier_hit"}
AGE_BUCKETS = [(1, 3), (4, 10), (11, 30), (31, 100), (101, 300),
               (301, 1000), (1001, 10 ** 12)]


# ---------------------------------------------------------------------------
# Analytical values
# ---------------------------------------------------------------------------

def p_of(lam):
    return 1.0 - exp(-lam / TD)


def tv_count_marginal(lam, W):
    """Exact TV of the D marginal: Bin(Td, p) vs h + Bin(Td - h, p)."""
    p = p_of(lam)
    h = min(TD, W)
    a = binom_pmf(TD, p)
    b = shift(binom_pmf(TD - h, p), h)
    L = max(len(a), len(b))
    a = np.pad(a, (0, L - len(a)))
    b = np.pad(b, (0, L - len(b)))
    return 0.5 * np.abs(a - b).sum()


def p_no_run(n, p, w):
    """P[a Bernoulli(p) sequence of length n has no run of >= w ones]."""
    if w > n:
        return 1.0
    a = [1.0] * (w + 1)
    a[w] = 1.0 - p ** w
    for i in range(w + 1, n + 1):
        a.append(a[i - 1] - (1.0 - p) * p ** w * a[i - w - 1])
    return a[n]


def scan_adv_exact(lam, W):
    """Exact advantage of the all-changed-window scan: detection probability
    is 1 under H1, so adv = 1 - P0[scan fires] = P0[no run of W]."""
    return max(0.0, p_no_run(TD, p_of(lam), W))


def tv_window_true(lam, W):
    return tv_shifted_poisson(W * lam / TD, W)


def analytical(stat, lam, W):
    """Exact-count (oracle) TV of the model for one statistic."""
    if stat == "D":
        return tv_set(T, META, lam, W)
    if stat == "scan":
        return scan_adv_exact(lam, W)
    if stat == "frontier_hit":
        return adv_worst(lam, W)
    if stat == "meta_sum":
        return tv_meta_sum(T, lam, W, True)
    if stat == "total_sum":
        # total = 2R (+2W): TV(2 Pois(lam), 2W + 2 Pois(lam)) = tv_meta_sum.
        return tv_shifted_poisson(lam, W)
    if stat == "window_true":
        return tv_window_true(lam, W)
    return None


def gauss_tv(shift, var):
    from math import erf
    return erf(shift / (2.0 * sqrt(2.0 * var)))


def analytical_est(stat, lam, W, c):
    """Gaussian estimator model with measured relative std c: the count
    variance plus c^2 times the sum of squared per-stripe ages."""
    if stat == "meta_sum":
        # R ~ Pois(lam) split over two stripes of ~lam/2 each.
        return gauss_tv(W, lam + c * c * lam * lam / 2.0)
    if stat == "total_sum":
        # 2R, metadata noise as above, data-stripe noise (ages ~1) negligible.
        return gauss_tv(2 * W, 4.0 * lam + c * c * lam * lam / 2.0)
    if stat == "window_true":
        m = lam / TD
        return gauss_tv(W, W * (m + c * c * m * m))
    return None


# ---------------------------------------------------------------------------
# Empirical advantage
# ---------------------------------------------------------------------------

def ks_adv(x0, x1):
    """max_t |F1(t) - F0(t)| over the pooled sample points (two-sample KS)."""
    pts = np.concatenate([x0, x1])
    f0 = np.searchsorted(np.sort(x0), pts, side="right") / len(x0)
    f1 = np.searchsorted(np.sort(x1), pts, side="right") / len(x1)
    return float(np.abs(f1 - f0).max())


def best_threshold(x0, x1):
    """Threshold t* and direction s* maximizing s*(F1(t) - F0(t))."""
    pts = np.concatenate([x0, x1])
    f0 = np.searchsorted(np.sort(x0), pts, side="right") / len(x0)
    f1 = np.searchsorted(np.sort(x1), pts, side="right") / len(x1)
    d = f1 - f0
    i = int(np.abs(d).argmax())
    return pts[i], (1.0 if d[i] >= 0 else -1.0)


def cv_adv(x0, x1):
    """Cross-fitted advantage: fit the threshold on one half (by position),
    evaluate on the other half, both ways, averaged."""
    if min(len(x0), len(x1)) < 2:
        return float("nan")
    out = []
    for fit, ev in ((0, 1), (1, 0)):
        t, s = best_threshold(x0[fit::2], x1[fit::2])
        f0 = np.mean(x0[ev::2] <= t)
        f1 = np.mean(x1[ev::2] <= t)
        out.append(s * (f1 - f0))
    return float(np.mean(out))


def binary_adv(x0, x1):
    return float(abs(np.mean(x1) - np.mean(x0)))


def bootstrap(fn, x0, x1, B, rng, basic=True):
    """95% bootstrap interval of fn, trials resampled within each world.
    `basic`: reverse-percentile interval [2 obs - q97.5, 2 obs - q2.5],
    which corrects the bias of a sup-type statistic; else percentile."""
    obs = fn(x0, x1)
    vals = np.empty(B)
    for b in range(B):
        r0 = x0[rng.integers(0, len(x0), len(x0))]
        r1 = x1[rng.integers(0, len(x1), len(x1))]
        vals[b] = fn(r0, r1)
    vals = vals[~np.isnan(vals)]
    q_lo, q_hi = np.percentile(vals, [2.5, 97.5])
    if basic:
        lo, hi = 2 * obs - q_hi, 2 * obs - q_lo
    else:
        lo, hi = q_lo, q_hi
    return float(max(0.0, lo)), float(min(1.0, hi))


def perm_p(fn, x0, x1, B, rng):
    """Permutation p-value of the two-sample statistic fn (labels shuffled);
    the probability under 'same law in both worlds' of a value >= observed."""
    obs = fn(x0, x1)
    pooled = np.concatenate([x0, x1])
    n0 = len(x0)
    hits = 0
    for _ in range(B):
        perm = rng.permutation(pooled)
        if fn(perm[:n0], perm[n0:]) >= obs - 1e-12:
            hits += 1
    return (hits + 1) / (B + 1)


def empirical(stat, x0, x1, B, rng):
    """Return (adv, lo, hi, cv, cv_lo, cv_hi, p) for one statistic."""
    if stat in BINARY:
        adv = binary_adv(x0, x1)
        lo, hi = bootstrap(binary_adv, x0, x1, B, rng)
        return adv, lo, hi, adv, lo, hi, perm_p(binary_adv, x0, x1, B, rng)
    adv = ks_adv(x0, x1)
    lo, hi = bootstrap(ks_adv, x0, x1, B, rng)
    cv = cv_adv(x0, x1)
    cv_lo, cv_hi = bootstrap(cv_adv, x0, x1, B, rng, basic=False)
    return adv, lo, hi, cv, cv_lo, cv_hi, perm_p(ks_adv, x0, x1, B, rng)


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------

def load_trials(path):
    rows = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                # A line still being written by a running driver.
                continue
    return rows


def cells(rows, demo):
    out = {}
    for r in rows:
        if r["demo"] != demo:
            continue
        out.setdefault((r["lambda"], r["W"]), {0: [], 1: []})[r["world"]].append(r)
    return dict(sorted(out.items()))


def column(trials, stat):
    return np.array([float(t[stat]) for t in sorted(trials, key=lambda t: t["trial"])])


def load_pairs(path):
    with open(path) as f:
        return list(csv.DictReader(f))


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------

def report_grid(rows, B, rng, c):
    """Print the main table; return {(lam, W, stat): (adv, lo, hi, cv, ana)}."""
    res = {}
    grid = cells(rows, "none")
    print("# Empirical vs analytical distinguishing advantage, T=1024, n_slots=4")
    print("# adv = max-threshold advantage [basic bootstrap 95% CI];")
    print("# cv = cross-fitted advantage [percentile bootstrap 95% CI];")
    print("# p = permutation p-value of the two-sample statistic (H0 law = H1 law);")
    print("# oracle = analytical TV of the exact-count model (D: tv_set joint /")
    print("# D-marginal; scan: exact / union-bound lower bound; total_sum: 2R law /")
    print(f"# tv_count_total); est = Gaussian estimator model with measured c = {c:.4f}.")
    hdr = (f"{'lam':>6} {'W':>4} {'n0':>4} {'n1':>4} {'statistic':<13} "
           f"{'adv':>6} {'[95% CI]':>16} {'cv':>7} {'[95% CI]':>16} {'p':>6} "
           f"{'oracle':>14} {'est':>6}")
    print(hdr)
    for (lam, W), worlds in grid.items():
        n0, n1 = len(worlds[0]), len(worlds[1])
        if n0 == 0 or n1 == 0:
            continue
        for stat in OUTSIDER + KEYHOLDER:
            x0, x1 = column(worlds[0], stat), column(worlds[1], stat)
            adv, lo, hi, cv, cv_lo, cv_hi, p = empirical(stat, x0, x1, B, rng)
            ana = analytical(stat, lam, W)
            est = analytical_est(stat, lam, W, c)
            if stat == "D":
                ana_s = f"{ana:.4f} /{tv_count_marginal(lam, W):.4f}"
            elif stat == "scan":
                ana_s = f"{ana:.4f} >={scan_adv_lower(lam, W):.3f}"
            elif stat == "total_sum":
                ana_s = f"{ana:.4f} /{tv_count_total(lam, W):.4f}"
            elif ana is None:
                ana_s = "-"
            else:
                ana_s = f"{ana:.4f}"
            est_s = "-" if est is None else f"{est:.3f}"
            res[(lam, W, stat)] = (adv, lo, hi, cv, ana)
            print(f"{lam:>6} {W:>4} {n0:>4} {n1:>4} {stat:<13} {adv:6.3f} "
                  f"[{lo:6.3f}, {hi:6.3f}] {cv:7.3f} [{cv_lo:6.3f}, {cv_hi:6.3f}] "
                  f"{p:6.3f} {ana_s:>14} {est_s:>6}")
    return res


def measured_c(pairs):
    """Pooled relative std of the age estimator over all real-interval and
    chain pairs with a positive true age (no pass between the images)."""
    rel = np.array([(float(r["r_hat"]) - float(r["r_true"])) / float(r["r_true"])
                    for r in pairs if r["demo"] == "none" and float(r["r_true"]) > 0])
    return float(rel.std(ddof=1)) if len(rel) > 1 else sqrt(2.0 / N_LATTICE)


def report_estimator(pairs):
    print("\n# Age estimator r_hat = ||nu(S2)-nu(S1)||^2 / E||eta||^2 vs true age")
    print(f"# reference relative std: sqrt(2/N) = {sqrt(2 / N_LATTICE):.4f} "
          f"(i.i.d. coordinates, paper); sqrt(3/N) = {sqrt(3 / N_LATTICE):.4f} "
          "(ring-product packets, random-key approximation)")
    rows = [r for r in pairs if r["demo"] == "none" and float(r["r_true"]) > 0]
    print(f"{'source':<8} {'true age':>10} {'n':>6} {'mean rel. err':>14} "
          f"{'rel. std':>9} {'pooled std/mean':>16}")
    out = {}
    # "trial" = sampled stripes of real intervals (data stripes carry the
    # small ages, the two metadata stripes the large ones); "meta" = the
    # metadata stripes alone; "chain" = 1000-step chains of one block.
    for src in ("chain", "trial", "meta", "all"):
        if src == "all":
            sel = rows
        elif src == "meta":
            sel = [r for r in rows if r["src"] == "trial" and int(r["stripe"]) < META]
        else:
            sel = [r for r in rows if r["src"] == src]
        for lo, hi in AGE_BUCKETS:
            rt = np.array([float(r["r_true"]) for r in sel if lo <= float(r["r_true"]) <= hi])
            rh = np.array([float(r["r_hat"]) for r in sel if lo <= float(r["r_true"]) <= hi])
            if len(rt) < 3:
                continue
            rel = (rh - rt) / rt
            label = f"{lo}-{hi}" if hi < 10 ** 9 else f"{lo}+"
            # Within-bucket ratio pooled across ages: std of r_hat/r_true.
            print(f"{src:<8} {label:>10} {len(rt):>6} {rel.mean():>+14.4f} "
                  f"{rel.std(ddof=1):>9.4f} {rel.std(ddof=1) / (1 + rel.mean()):>16.4f}")
            out[(src, label)] = (len(rt), rel.mean(), rel.std(ddof=1))
    return out


def flooding_bound(W, d=1):
    """Lemma 'Flooding closeness' for d disclosed slots and W hidden
    one-block appends since the decoy blocks' last fresh encryption: the
    two metadata blocks of each decoy differ in age by ≈ W/2, the W data
    blocks of a hidden append window by 1 (only if they overlap the
    decoy's own blocks; here they rarely do, so counted as an upper bound)."""
    sum_sq = d * (2 * (W / 2.0) ** 2 + W)
    return sqrt(3 * N_LATTICE / 8.0) * sqrt(sum_sq) / KAPPA_F


def report_single(rows, B, rng):
    """Single-image key-holder statistics vs the flooding lemma."""
    rows = [r for r in rows if "single_meta" in r]
    if not rows:
        return {}
    grid = cells(rows, "none")
    print("\n# Single-image key holder (S2 alone): total noise energy of the decoy's")
    print("# own blocks, packet units. H0/H1 means should sit at ~kappa_f per block")
    print(f"# (kappa_f = {KAPPA_F:.3e}); the lemma bound is the analytical maximum")
    print("# advantage of ANY test on these blocks (information-theoretic).")
    hdr = (f"{'lam':>6} {'W':>5} {'n0':>4} {'n1':>4} {'statistic':<12} "
           f"{'H0 mean':>12} {'H1 mean':>12} {'H1-H0':>10} {'std':>10} "
           f"{'adv':>6} {'[95% CI]':>16} {'cv':>7} {'p':>6} {'lemma':>9}")
    print(hdr)
    out = {}
    for (lam, W), worlds in grid.items():
        n0, n1 = len(worlds[0]), len(worlds[1])
        if n0 == 0 or n1 == 0:
            continue
        for stat in SINGLE:
            x0, x1 = column(worlds[0], stat), column(worlds[1], stat)
            adv, lo, hi, cv, _, _, p = empirical(stat, x0, x1, B, rng)
            pooled_std = sqrt(0.5 * (x0.var(ddof=1) + x1.var(ddof=1)))
            bound = flooding_bound(W)
            out[(lam, W, stat)] = (adv, lo, hi, cv, p, bound, x0.mean(), x1.mean(),
                                   pooled_std)
            print(f"{lam:>6} {W:>5} {n0:>4} {n1:>4} {stat:<12} {x0.mean():>12.5g} "
                  f"{x1.mean():>12.5g} {x1.mean() - x0.mean():>+10.3g} "
                  f"{pooled_std:>10.3g} {adv:6.3f} [{lo:6.3f}, {hi:6.3f}] "
                  f"{cv:7.3f} {p:6.3f} {bound:9.2e}")
        # Per-block flood level: energy / n blocks, pooled over both worlds.
        e_all = np.concatenate([column(worlds[0], "single_all"), column(worlds[1], "single_all")])
        n_all = np.concatenate([column(worlds[0], "single_n"), column(worlds[1], "single_n")])
        per_block = e_all / n_all
        print(f"       per-block energy / kappa_f: mean {per_block.mean() / KAPPA_F:.4f}, "
              f"blocks per trial {n_all.mean():.1f}; the hidden signal is W/2 = {W / 2:.0f} "
              f"packets against a per-block fluctuation of ~{0.028 * KAPPA_F:.2e}")
    return out


def report_budgeted(rows, B, rng):
    """Budgeted-cover run (driver flag --budgeted): each hidden append
    replaced one scheduled tick. Compares the measured advantages with the
    exact budgeted model (tv_set_budgeted / tv_meta_pair_budgeted) and with
    the additive model the main grid uses."""
    from simulate_deniability import tv_set_budgeted, tv_meta_pair_budgeted
    rows = [r for r in rows if r.get("budgeted") == 1]
    if not rows:
        return {}
    grid = cells(rows, "none")
    print("\n# Budgeted cover: a hidden append replaces the next scheduled tick.")
    print("# 'budgeted' = exact TV of the budgeted model; 'additive' = the same")
    print("# statistic when hidden writes are added to the cover (main grid model).")
    print("# scan / frontier_hit are position attacks: budgeting does not change them.")
    hdr = (f"{'lam':>6} {'W':>4} {'n0':>4} {'n1':>4} {'statistic':<13} "
           f"{'adv':>6} {'[95% CI]':>16} {'cv':>7} {'p':>6} {'budgeted':>9} {'additive':>9}")
    print(hdr)
    out = {}
    for (lam, W), worlds in grid.items():
        n0, n1 = len(worlds[0]), len(worlds[1])
        if n0 == 0 or n1 == 0:
            continue
        for stat in ["D", "meta_sum", "meta_diff", "scan", "frontier_hit", "window_true"]:
            x0, x1 = column(worlds[0], stat), column(worlds[1], stat)
            adv, lo, hi, cv, _, _, p = empirical(stat, x0, x1, B, rng)
            if stat == "D":
                bm, am = tv_set_budgeted(T, META, lam, W), tv_set(T, META, lam, W)
            elif stat == "meta_sum":
                bm, am = 0.0, tv_meta_sum(T, lam, W, True)
            elif stat == "meta_diff":
                bm, am = tv_meta_pair_budgeted(lam, W), float("nan")
            elif stat == "frontier_hit":
                bm, am = adv_worst(max(lam - W, 1), W), adv_worst(lam, W)
            else:
                bm, am = float("nan"), float("nan")
            out[(lam, W, stat)] = (adv, lo, hi, cv, p, bm, am)
            print(f"{lam:>6} {W:>4} {n0:>4} {n1:>4} {stat:<13} {adv:6.3f} "
                  f"[{lo:6.3f}, {hi:6.3f}] {cv:7.3f} {p:6.3f} {bm:9.4f} {am:9.4f}")
        r0, r1 = column(worlds[0], "R"), column(worlds[1], "R")
        print(f"       ticks actually run: H0 mean {r0.mean():.1f}, H1 mean {r1.mean():.1f} "
              f"(= scheduled - W when W <= scheduled)")
    return out


SCENARIO_STATS = ["D", "scan", "frontier_hit", "meta_sum", "age_gap", "window_best", "window_lr"]


def report_scenario(rows, B, rng, label):
    """Deployment scenario (driver --scenario): per image pair, the measured
    advantage of each statistic. Pairs: S1-S2 and S1-Sb straddle at least one
    completed keyed pass (expected: nothing); Sa-Sb is one day with no pass
    (expected: the one-day numbers of the paper); Sa-S2 crosses the final
    pass, complete or interrupted."""
    rows = [r for r in rows if r.get("demo") == "scenario"]
    if not rows:
        return {}
    days = rows[0]["days"]
    lam, w = rows[0]["lambda"], None
    print(f"\n# Deployment scenario ({label}): {days} days, lambda/day={lam}, "
          f"keyed pass every evening; n per world per pair below")
    print(f"{'pair':<7} {'n0':>4} {'n1':>4} {'statistic':<13} {'adv':>6} {'[95% CI]':>16} "
          f"{'cv':>7} {'p':>6} {'H0 mean':>12} {'H1 mean':>12}")
    out = {}
    for pair in ("S1-S2", "S1-Sb", "Sa-Sb", "Sa-S2"):
        sel = [r for r in rows if r["pair"] == pair]
        w0 = [r for r in sel if r["world"] == 0]
        w1 = [r for r in sel if r["world"] == 1]
        if not w0 or not w1:
            continue
        for stat in SCENARIO_STATS:
            if stat not in sel[0]:
                continue  # older runs predate this statistic
            x0 = np.array([float(r[stat]) for r in sorted(w0, key=lambda t: t["trial"])])
            x1 = np.array([float(r[stat]) for r in sorted(w1, key=lambda t: t["trial"])])
            adv, lo, hi, cv, _, _, p = empirical(stat, x0, x1, B, rng)
            out[(pair, stat)] = (adv, lo, hi, cv, p)
            print(f"{pair:<7} {len(x0):>4} {len(x1):>4} {stat:<13} {adv:6.3f} [{lo:6.3f}, {hi:6.3f}] "
                  f"{cv:7.3f} {p:6.3f} {x0.mean():>12.5g} {x1.mean():>12.5g}")
    cuts = [r["interrupted_at"] for r in rows if r["pair"] == "Sa-S2" and r.get("interrupted_at") is not None]
    if cuts:
        cuts = np.array(cuts, dtype=float)
        print(f"interrupted passes: {len(cuts)} trials, prefix rewritten before the cut: "
              f"min {cuts.min():.0f}, median {np.median(cuts):.0f}, max {cuts.max():.0f} stripes of {T}")
        # Split the Sa-S2 window_true statistic by whether the hidden window lies
        # inside the rewritten prefix (ages unreadable) or after it (readable).
        sel = [r for r in rows if r["pair"] == "Sa-S2" and r["world"] == 1]
        inside = [r for r in sel if r["interrupted_at"] is not None]
        if inside:
            print("Sa-S2, world 1: window_true (sum of the decoy's ages on the hidden window) by cut position:")
            big = [r["window_true"] for r in inside if r["window_true"] > 1e6]
            small = [r["window_true"] for r in inside if r["window_true"] <= 1e6]
            print(f"  flood-level (window inside the rewritten prefix): {len(big)} trials; "
                  f"readable (window after the cut): {len(small)} trials, mean {np.mean(small) if small else float('nan'):.2f} "
                  f"(expected ~ W + cover on the window)")
    return out


def report_demos(rows, pairs, B, rng):
    print("\n# Demonstrations: a scrub / keyed reset_scrub between the workload and S2")
    for demo in ("scrub", "reset"):
        grid = cells(rows, demo)
        for (lam, W), worlds in grid.items():
            n0, n1 = len(worlds[0]), len(worlds[1])
            if n0 == 0 or n1 == 0:
                continue
            print(f"\n## {demo}: lambda={lam} W={W}, n0={n0} n1={n1}")
            print(f"{'statistic':<13} {'H0 mean':>14} {'H0 std':>12} {'H1 mean':>14} "
                  f"{'H1 std':>12} {'adv':>6} {'[95% CI]':>16} {'p':>7} "
                  f"{'ana (no pass)':>14}")
            for stat in OUTSIDER + KEYHOLDER:
                x0, x1 = column(worlds[0], stat), column(worlds[1], stat)
                adv, lo, hi, _, _, _, p = empirical(stat, x0, x1, B, rng)
                ana = analytical(stat, lam, W)
                ana_s = "-" if ana is None else f"{ana:.4f}"
                print(f"{stat:<13} {x0.mean():>14.6g} {x0.std(ddof=1):>12.4g} "
                      f"{x1.mean():>14.6g} {x1.std(ddof=1):>12.4g} {adv:6.3f} "
                      f"[{lo:6.3f}, {hi:6.3f}] {p:7.3f} {ana_s:>14}")
            # The same cell without a pass, for the +1 shift of a scrub.
            base = cells(rows, "none").get((lam, W))
            if base and base[0]:
                m0 = column(base[0], "meta_sum").mean()
                m1 = column(base[1], "meta_sum").mean() if base[1] else float("nan")
                print(f"(no pass, same cell: meta_sum H0 mean {m0:.3f}, H1 mean {m1:.3f})")
        # Distribution of the per-stripe estimates after the pass.
        rh = np.array([float(r["r_hat"]) for r in pairs if r["demo"] == demo])
        rt = np.array([float(r["r_true"]) for r in pairs if r["demo"] == demo])
        if len(rh):
            q = np.percentile(rh, [0, 5, 50, 95, 100])
            print(f"per-stripe r_hat after {demo} (n={len(rh)}): min {q[0]:.4g}, "
                  f"5% {q[1]:.4g}, median {q[2]:.4g}, 95% {q[3]:.4g}, max {q[4]:.4g}")
            if demo == "reset":
                print(f"  (2 kappa_f = {2 * KAPPA_F:.4g}: two independent flood "
                      "packets; the pre-pass age is unrecoverable)")
            else:
                rel = (rh - rt) / rt
                print(f"  r_hat vs r_true (r_true includes the pass's +1): "
                      f"relative error mean {rel.mean():+.4f}, std {rel.std(ddof=1):.4f}; "
                      f"stripes with r_true = 1 (pass only): "
                      f"{int((rt == 1).sum())} of {len(rt)}")


# ---------------------------------------------------------------------------
# Figure
# ---------------------------------------------------------------------------

def plot(res, out, c):
    """Figure 2 of the paper: one column wide (3.34 in), two panels side by
    side sharing the y axis, fonts at the paper's footnote size. Written as
    a vector PDF (and a PNG for the README)."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    ws = [1, 10, 100]
    colors = {1: "#2a78d6", 10: "#eb6834", 100: "#1baf7a"}
    styles = {1: "-", 10: "--", 100: ":"}
    markers = {1: "o", 10: "s", 100: "^"}
    offsets = {1: 0.88, 10: 1.0, 100: 1.14}
    lams = np.unique(np.round(np.logspace(0.9, 3.75, 44)).astype(int))
    panels = [
        ("D", "outsider: changed stripes",
         lambda lam, W: tv_set(T, META, lam, W), None),
        ("meta_sum", "key holder: metadata ages",
         lambda lam, W: tv_meta_sum(T, lam, W, True),
         lambda lam, W: analytical_est("meta_sum", lam, W, c)),
    ]
    plt.rcParams.update({
        "font.size": 7, "axes.titlesize": 7, "axes.labelsize": 7,
        "xtick.labelsize": 6.5, "ytick.labelsize": 6.5, "legend.fontsize": 6.5,
        "pdf.fonttype": 42, "axes.linewidth": 0.6,
        "xtick.major.width": 0.6, "ytick.major.width": 0.6,
        "xtick.minor.width": 0.4, "ytick.minor.width": 0.4,
    })
    fig, axes = plt.subplots(1, 2, figsize=(3.34, 1.78), sharey=True)
    for ax, (stat, title, fn, fn_est) in zip(axes, panels):
        for W in ws:
            ax.plot(lams, [fn(lam, W) for lam in lams], lw=1.3,
                    ls=styles[W], color=colors[W], label=f"$W={W}$")
            # The thin estimator-error curve only where it is visibly
            # distinct from the exact-age curve (W = 100, right panel).
            if fn_est is not None and W == 100:
                ax.plot(lams, [fn_est(lam, W) for lam in lams], lw=0.6,
                        ls=styles[W], color=colors[W], alpha=0.75)
        for (lam, W, st), (adv, lo, hi, cv, _) in sorted(res.items()):
            if st != stat:
                continue
            x = lam * offsets[W]
            ax.plot([x, x], [lo, hi], color=colors[W], lw=0.8, zorder=4,
                    solid_capstyle="butt")
            ax.plot(x, adv, marker=markers[W], ms=3.6, color=colors[W],
                    mec="white", mew=0.5, ls="none", zorder=5)
            ax.plot(x, cv, marker=markers[W], ms=3.6, mfc="white",
                    mec=colors[W], mew=0.9, ls="none", zorder=6)
        ax.set_xscale("log")
        ax.set_xlim(6.5, 6500)
        ax.set_ylim(-0.12, 1.05)
        ax.set_xticks([10, 100, 1000])
        ax.set_xticklabels(["10", "100", "1000"])
        ax.axhline(0.05, ls=":", lw=0.6, color="grey")
        ax.axhline(0.0, lw=0.5, color="#bbbbbb")
        ax.grid(True, which="major", alpha=0.25, lw=0.4)
        ax.set_title(title, pad=2.5, fontsize=6.8)
        ax.tick_params(length=2.5, pad=1.5)
    axes[0].set_ylabel("advantage", labelpad=1.5)
    axes[0].text(8, 0.085, "0.05", color="dimgrey", fontsize=6)
    fig.supxlabel("mean cover ticks between the two images $\\lambda$", fontsize=7, y=0.135)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", ncol=3, frameon=False,
               handlelength=2.0, columnspacing=1.6, handletextpad=0.5,
               bbox_to_anchor=(0.55, -0.025))
    fig.subplots_adjust(left=0.115, right=0.995, top=0.91, bottom=0.285, wspace=0.08)
    root, _ = os.path.splitext(out)
    fig.savefig(root + ".pdf")
    fig.savefig(root + ".png", dpi=300)
    print(f"\nwrote {root}.pdf and {root}.png")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default=os.path.join(HERE, "results"))
    ap.add_argument("--single-results", default=os.path.join(HERE, "results", "single"),
                    help="directory of the dedicated single-image run (optional)")
    ap.add_argument("--budgeted-results", default=os.path.join(HERE, "results", "budgeted"),
                    help="directory of the budgeted-cover run (driver --budgeted; optional)")
    ap.add_argument("--boot", type=int, default=1000, help="bootstrap resamples")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--no-plot", action="store_true")
    ap.add_argument("--out", default=os.path.join(HERE, "attack_validation.pdf"))
    args = ap.parse_args()

    rows = load_trials(os.path.join(args.results, "attack_trials.jsonl"))
    pairs = load_pairs(os.path.join(args.results, "attack_pairs.csv"))
    rng = np.random.default_rng(args.seed)
    secs = sum(r["secs"] for r in rows)
    c = measured_c(pairs)
    print(f"# {len(rows)} trials, {len(pairs)} estimator pairs, "
          f"{secs / 3600:.2f} CPU-thread-hours of trial time; measured age-estimator "
          f"relative std c = {c:.4f}\n")
    res = report_grid(rows, args.boot, rng, c)
    report_estimator(pairs)
    report_demos(rows, pairs, args.boot, rng)
    single_path = os.path.join(args.single_results, "attack_trials.jsonl")
    if os.path.exists(single_path):
        report_single(load_trials(single_path), args.boot, rng)
    budgeted_path = os.path.join(args.budgeted_results, "attack_trials.jsonl")
    if os.path.exists(budgeted_path):
        report_budgeted(load_trials(budgeted_path), args.boot, rng)
    import glob as _glob
    scen_labels = {
        "scenario": "one-block appends, complete passes",
        "scenario_interrupted": "one-block appends, final pass interrupted",
        "scenario_msg3": "3 messages/day, complete passes",
        "scenario_msg3_interrupted": "3 messages/day, final pass interrupted",
        "scenario_msg30": "30 messages/day (heavy), complete passes",
        "scenario_msg3_boundary": "3 messages/day, last day's 2nd message crosses a block boundary (two tick-shaped appends)",
        "scenario_msg3_boundary_nosplit": "3 messages/day, boundary-crossing message in ONE two-stripe commit (--no-split)",
    }
    for sub in sorted(d for d in os.listdir(args.results)
                      if d.startswith("scenario") and
                      os.path.isdir(os.path.join(args.results, d))):
        path = os.path.join(args.results, sub, "attack_trials.jsonl")
        if os.path.exists(path):
            report_scenario(load_trials(path), args.boot, rng, scen_labels.get(sub, sub))
    if not args.no_plot and res:
        plot(res, args.out, c)


if __name__ == "__main__":
    main()
