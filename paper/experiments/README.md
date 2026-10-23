# bordercrypt experiments

Reproduces the quantitative deniability results in the paper (`../main.tex`):
Table 2 (advantage vs. cover), Table 3 (cover budgets), Figure 2 (measured
vs. predicted advantage), and the single-image flooding term of Lemma 6.1.

## Multi-snapshot distinguishing advantage

`simulate_deniability.py` computes the **exact** distinguishing advantage of
the changed-stripe **count** statistic under the Poisson-process cover model
(no Monte-Carlo needed; see the module docstring for the derivation). The
count statistic is position-oblivious; for append placement the changed set
also carries position structure.

`position_channel.py` computes that **position** channel: the exact
worst-case (any frontier prior) advantage `1 - p^Wtot` and its closed-form
position-safe budgets, the exact uniform-prior Bayes advantage via the
likelihood-ratio identity (Monte Carlo over H0, exact LR), and the
chained-crossing scan bounds. These are the set-channel budgets used in the
paper's cover-cost table.

`simulate_deniability.py` also computes the **budgeted-cover** variant of
Section 6.3, in which each hidden append replaces the next scheduled cover
tick instead of adding to it: `tv_set_budgeted` (exact joint law of the
outsider's changed-stripe counts) and `tv_meta_pair_budgeted` (the key
holder's metadata attack, reduced to the split between the two metadata
stripes since their sum no longer depends on the world). These give the
"budgeted" rows of Table 3. `adv_window_scan` is a Monte Carlo (in the same
exact-age model) of the key holder's end-of-log attack when it does *not*
know where the hidden log ends and must scan for the most-refreshed window;
it reproduces the driver's measured `window_best` and gives the worked-week
figure of Section 6.4.

`simulate_deniability.py` also prices the disclosed-key **age-vector**
channel: a coerced holder of a decoy key compares two snapshots and reads,
for every stripe, the number of re-randomizations in between (the flood
cancels under subtraction). Under append-shaped cover each data stripe
collects `Pois(m)` cover re-randomizations, `m = lambda / T_d`, and `W`
hidden appends add `+1` to the `W` consecutive frontier stripes, so the
frontier-informed window-sum attack is `H0: Pois(W m)` vs
`H1: W + Pois(W m)`. Two models are reported: **oracle** (exact ages; exact
TV, next to the paper's closed-form budget `T_d W / (2 pi alpha^2)`) and
**estimator** (ages read with relative standard deviation `c`, default
`sqrt(2/4096) = 0.0221`; Gaussian TV with per-stripe variance
`m + c^2 m^2`). `--c` re-runs the estimator model with a measured value.

```bash
python3 simulate_deniability.py            # count table + heatmap PNG + budgets + age-vector tables
python3 simulate_deniability.py --no-plot  # tables only (no matplotlib needed)
python3 simulate_deniability.py --c 0.05   # estimator model with another relative std
python3 position_channel.py                # position channel + safe budgets
```

Outputs:
- a table of count-statistic advantage vs. `(T, lambda, W)`;
- `deniability_heatmap.png` (analytical advantage vs. cover rate for several
  hidden-write volumes; not used in the paper, whose Figure 2 shows the same
  curves together with the measurements);
- the cover budget `lambda` for count advantage below 0.05, and the
  position-safe budget for full set-channel advantage below 0.05;
- the age-vector budgets (`lambda` for advantage below 0.05 at
  `W = 1, 10, 100`) in the oracle model, the closed form, and the estimator
  model at `c = 0.0221, 0.05, 0.1`, with the estimator/oracle ratio;
- the age-vector advantage of both models on the `lambda` grid of the
  count table.

Requires `numpy` (and `matplotlib` for the plot).

## Single-snapshot flooding term

`flooding_term.py` computes the statistical term of the single-image bound
(Lemma 6.1, Theorem 6.2). To the holder of its key, a
disclosed block's ciphertext randomness is `3N` i.i.d. Gaussian coordinates
of variance proportional to `kappa_f + 1 + r` (`r` = re-randomization age);
if block `b`'s age differs by `Delta_b` between the two worlds, with
`delta_b = Delta_b / (kappa_f + 1 + r_b)`, the per-block KL is
`(3N/2) (ln(1 + delta_b) - delta_b / (1 + delta_b)) <= 3N delta_b^2 / 4`,
KL adds over independent blocks, and Pinsker gives
`TV <= sqrt(KL_total / 2) <= sqrt(3N/8) sqrt(sum_b Delta_b^2) / kappa_f`
(worst case `r_b = 0`). The module docstring carries the derivation.

```bash
python3 flooding_term.py                   # N = 4096, kappa_f = 8.58e8, r = 0
python3 flooding_term.py --kappa 1e9 --r 0 # other flooding parameter / block age
```

Outputs (standard library only):
- the general formula and the single-block (`Delta = 1`) bound;
- for `d = 1, 2` disclosed slots and `W = 1 .. 1e6` hidden appends (idle
  decoy; `d W` data blocks with `Delta = 1` plus `2d` metadata blocks with
  `Delta = W/2`), the exact-KL and the simplified bound;
- the largest `W` keeping the `d = 2` bound below `1e-4, 1e-3, 1e-2, 0.05`.

## Empirical validation on real container images (attack tool)

The advantages above are *computed*; `attack_validation.py` *measures* them.
The crate's `forensics` feature (off by default) exposes a session's lattice
secret key and the pq-rerand decryption-noise recovery, and
`examples/attack.rs` runs the two attacks the paper proves optimal on real
images: the outsider's byte diff (changed-stripe set: count, all-changed
window scan, frontier test) and the coerced decoy-key holder's per-stripe
re-randomization-age estimates (`‖ν(S2) − ν(S1)‖² / E‖η‖²`, with `E‖η‖²`
calibrated by the attacker itself from 64 public re-randomizations of one
of its own blocks). Each trial is one container (`n_slots = 4`, `T = 1024`:
a decoy whose key the attacker holds, a second decoy, and under `H1` a
hidden session at a uniformly random frontier) and one interval of
`Poisson(λ)` append-shaped cover ticks plus, under `H1`, `W` hidden
one-block appends in uniformly random interleaving. The driver also records
the ground-truth per-stripe rewrite counts (from the journaled home writes)
to measure the estimator's accuracy, and runs the two propositions of
Section 6.3 (a `scrub` and a keyed `reset_scrub` between the workload and
the second image). Two further statistics and one mode were added for the
PoPETs version: `single_meta` / `single_all` (the key holder's total noise
energy on its own blocks in the *second image alone*, i.e. the
single-image case of Lemma 6.1) and `--budgeted` (each hidden append
replaces the next scheduled tick).

```bash
cd ../..
# ~1 h on 16 cores (≈11 GB RAM): 200 trials per (world, λ, W) cell for
# λ ∈ {10, 100, 1000, 3000}, W ∈ {1, 10, 100}, plus 2×50 trials of each
# demonstration. Use `cargo +stable` if the default cargo is older than 1.85.
cargo run --release --features forensics --example attack -- \
    --lambdas 10,100,1000,3000 --ws 1,10,100 --trials 200 --demo-trials 50 \
    --threads 16 --out paper/experiments/results
# quick smoke run (~1 min):
cargo run --release --features forensics --example attack -- \
    --lambdas 10,100 --ws 1,10 --trials 4 --demo-trials 2 --out /tmp/attack-quick
# single-image key holder (Lemma 6.1 check), ~12 min on 12 cores:
cargo run --release --features forensics --example attack -- \
    --lambdas 100,1000 --ws 100,1000 --trials 100 --no-demo --chain-every 0 \
    --seed 7 --out paper/experiments/results/single
# budgeted cover (Section 6.3), ~10 min on 12 cores:
cargo run --release --features forensics --example attack -- --budgeted \
    --lambdas 100,1000 --ws 10,100 --trials 100 --no-demo --chain-every 0 \
    --seed 11 --out paper/experiments/results/budgeted
cd paper/experiments
python3 attack_validation.py            # table + estimator accuracy + demos + single + budgeted + PNG
python3 attack_validation.py --no-plot  # without matplotlib
```

Outputs:
- `results/attack_trials.jsonl` — one JSON line per trial (`world`, `lambda`,
  `W`, `demo`, outsider statistics `D`, `M`, `scan`, `frontier_hit`,
  key-holder statistics `meta_sum`, `total_sum`, `window_best`,
  `window_true`, and bookkeeping);
- `results/attack_pairs.csv` — `(r_true, r_hat)` pairs of the age estimator
  (sampled stripes of every trial, plus 1000-step re-randomization chains);
- a table of empirical advantage (best-threshold estimate with bootstrap
  95% CI, and a cross-fitted estimate free of the max-over-thresholds bias)
  next to the analytical TV for every cell and statistic; the measured
  relative error of the age estimator per true-age bucket; the scrub /
  keyed-reset demonstration numbers;
- `results/single/` and `results/budgeted/` — the same two files for the
  single-image and budgeted-cover runs; `attack_validation.py` reports them
  (measured advantage vs. the flooding-lemma bound; measured budgeted
  advantages vs. the exact budgeted and additive models) when present;
- `attack_validation.png` — advantage vs. λ, analytical curves and measured
  points, for the outsider count statistic and the key-holder metadata-sum
  statistic (Figure 2 of the paper).

## Library benchmarks

Per-primitive and end-to-end costs are measured in the crate itself:

```bash
cd ../..
cargo run --release --example microbench   # per-primitive timings
cargo bench                                # criterion end-to-end benchmarks
```

The cross-platform suite behind the paper's device table (desktop + physical
Android/iOS phones via Firebase Test Lab, RAM + durable-file backends,
messenger and disk-encryption workloads) lives in [`../bench`](../bench),
with raw JSON results in `../bench/results/`.
