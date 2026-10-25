#!/usr/bin/env python3
"""Figure 3 of the paper: what two same-day images reveal under the
deployment, as a function of how many 1 KiB messages the hidden session
wrote that day (budgeted cover, 890 ticks a day, T = 1024, messages packed
into blocks the way a messenger writes them).

Four curves, all model values (the best test on the stated information,
Section 6.3 / Appendix C.2), computed with `simulate_deniability.py` for
a day whose messages start at a block boundary (one stripe up to fifteen
messages, two up to thirty); the measured thirty-message day of the
scenario started 60 KiB into a block and touched three stripes (pattern
2, 17, 13), which is why its outsider points sit above the curves:

  outsider,   end known    adv_frontier_best(budgeted)   (exact)
  outsider,   end unknown  the count of changed stripes (exact; the best
                           blind outsider test when the pattern is one
                           stripe wide, Appendix C.2)
  key holder, end known    adv_window_lr_budgeted         (Monte Carlo)
  key holder, end unknown  adv_blind_budgeted             (Monte Carlo)

plus the measured values of the attack tool on real images for the
three-message and thirty-message days (`results/scenario_msg3`,
`results/scenario_msg30`, pair Sa-Sb: the two images framing the last day,
no pass between them), with 95% bootstrap intervals: frontier test
(outsider, end known), changed-stripe count (outsider, end unknown),
likelihood ratio (key holder, end known), most-refreshed-window scan (key
holder, end unknown; an attack value, the best blind test is the curve).

    python3 deployment_plot.py            # -> deployment_plot.pdf/.png
    python3 deployment_plot.py --quick    # fewer Monte Carlo draws
"""

import argparse
import os
import sys

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import attack_validation as av  # noqa: E402
import simulate_deniability as sd  # noqa: E402

T, META, LAM = 1024, 2, 890
MESSAGES = [1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 15, 20, 25, 30]


def adv_count_budgeted(T, lam, pattern, meta=2):
    """Outsider counting the changed data stripes, budgeted cover, any hidden
    pattern: K = sum(pattern) hidden rewrites on L = len(pattern) stripes
    replace K ticks, so under H1 the changed set is the L pattern stripes
    plus the distinct stripes hit by max(R - K, 0) uniform placements, under
    H0 the distinct stripes hit by R placements (R ~ Pois(lam)). Exact TV
    between the two laws of the count (the recurrence of `tv_set`)."""
    ks = sd._as_pattern(pattern)
    L, K = len(ks), int(sum(ks))
    Td = T - meta
    kmax = int(lam + 12 * lam ** 0.5 + 60) + K
    pr = sd.poisson_pmf(lam, kmax)
    occ_all = sd._occ_rows(Td, Td, kmax)
    occ_out = sd._occ_rows(Td, Td - L, kmax)
    p0 = np.zeros(Td + 1)
    p1 = np.zeros(Td + 1)
    for r in range(kmax + 1):
        if pr[r] < 1e-16:
            continue
        p0 += pr[r] * occ_all[r]
        y = occ_out[max(r - K, 0)]
        p1[L:L + len(y)] += pr[r] * y
    return 0.5 * float(np.abs(p1 - p0).sum())


def model_curves(samples_known, samples_blind):
    out = {k: [] for k in ("out_known", "out_count", "kh_known", "kh_blind")}
    for n in MESSAGES:
        pat = sd.pattern_messages(n)
        out["out_known"].append(sd.adv_frontier_best(T, LAM, pat, META, budgeted=True))
        out["out_count"].append(adv_count_budgeted(T, LAM, pat, META))
        out["kh_known"].append(sd.adv_window_lr_budgeted(T, LAM, pat, samples=samples_known, meta=META))
        out["kh_blind"].append(sd.adv_blind_budgeted(T, LAM, pat, samples=samples_blind, meta=META))
        print(f"  {n:>3} messages {str(pat):>14}: outsider known {out['out_known'][-1]:.3f} "
              f"count {out['out_count'][-1]:.3f} | key holder known {out['kh_known'][-1]:.3f} "
              f"blind {out['kh_blind'][-1]:.3f}", flush=True)
    return out


def measured(results_dir, boot, rng):
    """Measured advantages of the Sa-Sb pair (same day, no pass) for the
    3- and 30-message scenario runs: (adv, lo, hi) per statistic, plus the
    model value for the day's actual hidden pattern (the thirty-message day
    of the scenario started 60 KiB into a block and spread over three
    stripes, pattern 2, 17, 13, where the curves assume a block-aligned
    day)."""
    pts = {}
    for n, sub, pat in ((3, "scenario_msg3", sd.pattern_messages(3, start=6 * 1024)),
                        (30, "scenario_msg30", sd.pattern_messages(30, start=60 * 1024))):
        path = os.path.join(results_dir, sub, "attack_trials.jsonl")
        if not os.path.exists(path):
            continue
        rows = [r for r in av.load_trials(path) if r.get("demo") == "scenario" and r["pair"] == "Sa-Sb"]
        w0 = sorted((r for r in rows if r["world"] == 0), key=lambda t: t["trial"])
        w1 = sorted((r for r in rows if r["world"] == 1), key=lambda t: t["trial"])
        model = {
            "out_known": sd.adv_frontier_best(T, LAM, pat, META, budgeted=True),
            "out_count": adv_count_budgeted(T, LAM, pat, META),
            "kh_known": sd.adv_window_lr_budgeted(T, LAM, pat, samples=200_000, meta=META),
            "kh_blind": sd.adv_blind_budgeted(T, LAM, pat, samples=20_000, meta=META),
        }
        for key, stat in (("out_known", "frontier_hit"), ("out_count", "D"),
                          ("kh_known", "window_lr"), ("kh_blind", "window_best")):
            x0 = np.array([float(r[stat]) for r in w0])
            x1 = np.array([float(r[stat]) for r in w1])
            adv, lo, hi, cv, cv_lo, cv_hi, _ = av.empirical(stat, x0, x1, boot, rng)
            # Continuous statistics: the cross-fitted value (no optimistic
            # bias); binary ones have none. A cross-fitted estimate can come
            # out slightly negative at the floor; it is shown at zero.
            est = (adv, lo, hi) if stat in av.BINARY else (max(cv, 0.0), cv_lo, cv_hi)
            pts[(n, key)] = est + (model[key],)
    return pts


def plot(curves, pts, out):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.lines import Line2D

    plt.rcParams.update({
        "font.size": 7, "axes.titlesize": 7, "axes.labelsize": 7,
        "xtick.labelsize": 6.5, "ytick.labelsize": 6.5, "legend.fontsize": 6.0,
        "pdf.fonttype": 42, "axes.linewidth": 0.6,
        "xtick.major.width": 0.6, "ytick.major.width": 0.6,
    })
    blue, orange = "#2a78d6", "#eb6834"
    style = {
        "out_known": dict(color=blue, ls="-", label="outsider, end known (frontier)"),
        "out_count": dict(color=blue, ls="--", label="outsider, end unknown (count)"),
        "kh_known": dict(color=orange, ls="-", label="key holder, end known (ratio)"),
        "kh_blind": dict(color=orange, ls="--", label="key holder, end unknown (best test)"),
    }
    markers = {"kh_known": "s", "kh_blind": "s", "out_known": "o", "out_count": "o"}
    fig, ax = plt.subplots(figsize=(3.34, 2.35))
    ax.axvspan(2.75, 3.27, color="#eeeeee", lw=0, zorder=0)
    ax.axvspan(27.5, 32.7, color="#eeeeee", lw=0, zorder=0)
    for key in ("kh_known", "kh_blind", "out_known", "out_count"):
        ax.plot(MESSAGES, curves[key], lw=1.3, **style[key])
    for (n, key), (adv, lo, hi, model) in sorted(pts.items()):
        x = n * (0.965 if key.startswith("out") else 1.035)
        c = style[key]["color"]
        open_marker = key.endswith("blind") or key.endswith("count")
        # model value for the measured day's own pattern: a short grey dash
        ax.plot([x / 1.05, x * 1.05], [model, model], color="#555555", lw=1.1, zorder=6,
                solid_capstyle="butt")
        ax.plot([x, x], [lo, hi], color=c, lw=0.8, zorder=4, solid_capstyle="butt")
        ax.plot(x, adv, marker=markers[key], ms=4.0, ls="none", zorder=7,
                mfc="white" if open_marker else c, mec=c, mew=0.9)
    ax.axhline(0.05, ls=":", lw=0.6, color="grey")
    ax.text(1.05, 0.085, "0.05 target", color="dimgrey", fontsize=6)
    ax.text(3.0, 1.04, "ordinary day", ha="center", fontsize=6, color="dimgrey")
    ax.text(30, 1.04, "heavy day", ha="center", fontsize=6, color="dimgrey")
    ax.text(7.5, 0.455, "messages in one block", color=blue, fontsize=5.8, ha="center")
    ax.text(22, 0.715, "two blocks", color=blue, fontsize=5.8, ha="center")
    ax.set_xscale("log")
    ax.set_xlim(0.9, 44)
    ax.set_ylim(-0.03, 1.1)
    ax.set_xticks([1, 2, 3, 5, 10, 20, 30])
    ax.set_xticklabels(["1", "2", "3", "5", "10", "20", "30"])
    ax.set_yticks([0, 0.2, 0.4, 0.6, 0.8, 1.0])
    ax.grid(True, which="major", alpha=0.25, lw=0.4)
    ax.tick_params(length=2.5, pad=1.5)
    ax.set_xlabel("hidden 1 KiB messages written that day", labelpad=1.5)
    ax.set_ylabel("attacker's advantage", labelpad=1.5)
    handles, labels = ax.get_legend_handles_labels()
    order = [2, 3, 0, 1]
    handles = [handles[i] for i in order] + [
        Line2D([], [], color="#555555", lw=1.1),
        Line2D([], [], color="grey", marker="o", mfc="grey", mec="grey", ms=4, ls="none"),
        Line2D([], [], color="grey", marker="o", mfc="white", mec="grey", ms=4, ls="none"),
    ]
    labels = [labels[i] for i in order] + [
        "model, measured pattern",
        "measured, end known",
        "measured, end unknown",
    ]
    fig.legend(handles, labels, loc="lower center", ncol=2, frameon=False,
               handlelength=1.8, columnspacing=0.9, handletextpad=0.45,
               labelspacing=0.25, bbox_to_anchor=(0.52, -0.012))
    fig.subplots_adjust(left=0.115, right=0.99, top=0.94, bottom=0.36)
    root, _ = os.path.splitext(out)
    fig.savefig(root + ".pdf")
    fig.savefig(root + ".png", dpi=300)
    print(f"wrote {root}.pdf and {root}.png")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default=os.path.join(HERE, "results"))
    ap.add_argument("--out", default=os.path.join(HERE, "deployment_plot.pdf"))
    ap.add_argument("--boot", type=int, default=1000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--quick", action="store_true")
    args = ap.parse_args()
    print("# model curves (budgeted cover, lam = 890, T = 1024):")
    curves = model_curves(50_000 if args.quick else 400_000, 10_000 if args.quick else 60_000)
    pts = measured(args.results, args.boot, np.random.default_rng(args.seed))
    for (n, key), (adv, lo, hi, model) in sorted(pts.items()):
        print(f"# measured {n:>2} messages {key:<9}: {adv:.3f} [{lo:.3f}, {hi:.3f}]  model for that day's pattern {model:.3f}")
    plot(curves, pts, args.out)


if __name__ == "__main__":
    main()
