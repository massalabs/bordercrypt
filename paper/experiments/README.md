# bordercrypt experiments

Reproduces the quantitative deniability results in the paper (`../main.tex`):
Table 2 (cover budgets), Table 3 and Figure 2 (what two same-day images
reveal under the deployment, against the number of messages), Figure 4
(measured vs. predicted advantage on the additive grid), the budgeted-cover
and end-unknown checks of Appendix C.2, and the single-image flooding term
of Lemma 6.1.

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

`simulate_deniability.py` also computes the **optimal end-of-log
(likelihood-ratio) advantage** — `adv_window_lr`, exact for one stripe and
Monte Carlo (10^6 draws) otherwise — and the packed-message patterns
(`pattern_messages`), alongside the sum test (`tv_age_window`) and the
scan with the end unknown (`adv_window_scan`, `adv_window_scan_pattern`).
It also computes the **budgeted-cover** variant of
Section 6.3, in which each hidden append replaces the next scheduled cover
tick instead of adding to it: `tv_set_budgeted` (exact joint law of the
outsider's changed-stripe counts) and `tv_meta_pair_budgeted` (the key
holder's metadata attack, reduced to the split between the two metadata
stripes since their sum no longer depends on the world). These give the
"budgeted" rows of Table 2. The **position attacks under budgeted cover**
(Appendix C.2) are `adv_frontier_best` (the outsider's best test on the
changed set with the end known, exact, additive or budgeted; in the
additive model it reproduces `1 - p^L`) and `adv_window_lr_budgeted` (the
key holder's best test on all data ages, whose ratio uses the observed
number of rewrites in place of λ; Monte Carlo). `adv_window_lr_blind` is
the best test for a key holder who does **not** know where the log ends,
under a uniform prior on the position (the ratio averaged over all
positions; Monte Carlo on full age vectors), to compare with the
most-refreshed-window scan; `adv_blind_budgeted` is the same test under
budgeted cover (the deployment's model: the known-end ratio carries the
observed total, a common factor over positions, so the blind ratio is
that factor times the average window product; `scan=True` gives the
scan under budgeting instead, `positions=M` a prior narrowed to M
candidates). Table 3 and Section 6.4 quote the budgeted values (0.071
blind best test at three messages, 0.041 scan), Section 6.3 the additive
ones (0.082 / 0.044); the two differ by at most 0.01 at every quoted
cell. `python3 simulate_deniability.py --deployment`
prints the Section 6.4 / Appendix C.2 check: additive vs. budgeted values
at the deployment's cells (known end), the scan vs. the best blind test in
both models, the prior narrowed to M positions, the cover level at which
the blind test meets 0.05 (about 1,200 ticks a day), and the
missed-evening-pass cases (six or nine messages over two days, with the
second day's cover run, λ = 1,780, or missed as well, λ = 890)
(`results/deployment_check.txt` holds one run's output; about ten
minutes). `adv_window_scan` is a Monte Carlo (in the same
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
python3 simulate_deniability.py --deployment  # Appendix C.2: additive vs budgeted, scan vs best blind test
python3 position_channel.py                # position channel + safe budgets
```

Outputs:
- a table of count-statistic advantage vs. `(T, lambda, W)`;
- `deniability_heatmap.png` (analytical advantage vs. cover rate for several
  hidden-write volumes; not used in the paper, whose Figure 4 shows the same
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

`sampler_deviation.py` computes the constant `delta` of the lemma's sampler
term `eps_samp = 3N delta sum_b Delta_b`: it rebuilds pq-rerand's
base-packet cumulative table bit for bit (40 thresholds `floor(2^63 P(|x|
<= k))` built in double precision, revision 6c28848 of the crate), derives
the implemented law exactly, and compares it with the discrete Gaussian
`D_{Z,3.2}` computed to 60 digits: `TV = 6.44e-16` (2^-50.5), the
double-precision rounding of the cumulative sums plus the mass the last
threshold leaves at `|x| = 40`. It also prints `eps_samp` relative to the
flooding term (`1.7e-4 sqrt(n_blocks)`) and at the headline workload
(needs `mpmath`).

```bash
python3 sampler_deviation.py
```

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
the second image). Two further statistics and two modes were added for
the PoPETs version: `single_meta` / `single_all` (the key holder's total
noise energy on its own blocks in the *second image alone*, i.e. the
single-image case of Lemma 6.1); `--budgeted` (each hidden append replaces
the next scheduled tick); and `--scenario`, the paper's deployment model
(Section 6.4 and "The deployment, measured" in Section 8): `--days` days
of `--w-day` hidden appends under `Pois(--lam-day)` budgeted ticks, each
day ending with a keyed `reset_scrub` with the decoy keys, framed by an
entry image `S1`, an exit image `S2`, and two images around the last day
(`Sa` after the previous evening's pass, `Sb` before the final pass).
Both attacks run on four pairs: `S1-S2` and `S1-Sb` straddle a completed
pass, `Sa-Sb` is the same-day exposure, `Sa-S2` crosses the final pass.
With `--interrupt`, the final pass is cut by a simulated power loss after
a uniformly random number of writes and recovery runs; the JSON line then
records `interrupted_at` (the last committed stripe). With `--msg-bytes B`
the hidden appends are `B`-byte messages packed into blocks the way a
messenger writes them (fifteen 1 KiB messages share one 15,840-byte
block), so consecutive messages refresh the *same* stripe; the per-stripe
hidden-write pattern handed to the key-holder attacks is then recorded in
`pattern`. Every hidden operation has a tick's shape (one data stripe and
one metadata stripe): a message that would cross a block boundary is
written as two appends, each taking a scheduled tick, the deployment's
rule (Section 6.4). `--no-split` writes such a message in one two-stripe
commit instead, and `--prefill BYTES` starts the hidden log that many bytes
into a block so that a light day crosses a boundary. Every pair reports
`window_lr`, the likelihood-ratio statistic of a key holder who knows where
the hidden log ends (the optimal test on the exact ages; `tv_age_window`'s
sum test is a lower bound), and `age_gap`, the key holder's data-age total
minus its metadata-age total, which is zero for tick-shaped operations and
`d - 1` for an append over `d` blocks (Appendix C.2, "Operation shapes").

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
# deployment scenario (Section 6.4 / Section 8), 3 days x 3 hidden appends
# under ~890 ticks a day with a keyed pass every evening; ~15 min each on 8 cores:
cargo run --release --features forensics --example attack -- --scenario \
    --days 3 --w-day 3 --lam-day 890 --trials 200 --threads 8 \
    --out paper/experiments/results/scenario
cargo run --release --features forensics --example attack -- --scenario --interrupt \
    --days 3 --w-day 3 --lam-day 890 --trials 200 --threads 8 \
    --out paper/experiments/results/scenario_interrupted
# the same deployment with a realistic 1 KiB messenger (messages packed into
# blocks): three messages a day, complete and interrupted passes, and a heavy
# thirty-message day; ~30 min each on 8 cores:
cargo run --release --features forensics --example attack -- --scenario --msg-bytes 1024 \
    --days 3 --w-day 3 --lam-day 890 --trials 200 --threads 8 \
    --out paper/experiments/results/scenario_msg3
cargo run --release --features forensics --example attack -- --scenario --msg-bytes 1024 --interrupt \
    --days 3 --w-day 3 --lam-day 890 --trials 200 --threads 8 \
    --out paper/experiments/results/scenario_msg3_interrupted
cargo run --release --features forensics --example attack -- --scenario --msg-bytes 1024 \
    --days 3 --w-day 30 --lam-day 890 --trials 200 --threads 8 \
    --out paper/experiments/results/scenario_msg30
# a light day whose second message crosses a block boundary (pattern 2,2),
# with the deployment's rule (two tick-shaped appends) and without it
# (--no-split: one two-stripe commit, which the age_gap statistic counts
# exactly in the exact-age model); ~30 min each on 8 cores:
cargo run --release --features forensics --example attack -- --scenario --msg-bytes 1024 \
    --prefill 8160 --days 3 --w-day 3 --lam-day 890 --trials 200 --threads 8 \
    --out paper/experiments/results/scenario_msg3_boundary
cargo run --release --features forensics --example attack -- --scenario --msg-bytes 1024 \
    --prefill 8160 --no-split --days 3 --w-day 3 --lam-day 890 --trials 200 --threads 8 \
    --out paper/experiments/results/scenario_msg3_boundary_nosplit
# likelihood-ratio statistic where it exceeds both the sum test and the
# frontier test (mu = lam/Td > 1); ~15 min on 8 cores:
cargo run --release --features forensics --example attack -- \
    --lambdas 3000 --ws 10 --trials 80 --no-demo --chain-every 0 \
    --seed 2 --threads 8 --out paper/experiments/results/grid_lr
cd paper/experiments
python3 attack_validation.py            # table + estimator accuracy + demos + single + budgeted + scenario + PNG
python3 attack_validation.py --no-plot  # without matplotlib
```

**Provenance (flood sampler).** `results/single/` (the single-image check
of Lemma 6.1, the one experiment whose subject is the flood packet) was
re-run after bordercrypt switched to pq-rerand's exact discrete-Gaussian
flood sampler (`FloodSampler::KARNEY`; paper Appendix C.4). The other
result directories were produced with pq-rerand's earlier approximate
flood sampler and were not re-run: the two-image attacks subtract the
recovered noise of two images of the same block, which cancels the flood
packet exactly, and the base packets (what the attacks measure) are
sampled as before, so the flood sampler does not enter those statistics.

Outputs:
- `results/attack_trials.jsonl` — one JSON line per trial (`world`, `lambda`,
  `W`, `demo`, outsider statistics `D`, `M`, `scan`, `frontier_hit`,
  key-holder statistics `meta_sum`, `total_sum`, `window_best`,
  `window_true`, `window_lr` (the likelihood-ratio statistic), and
  bookkeeping);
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
- `results/scenario*/` — one JSON line per image pair (`pair`, `days`,
  `msg_bytes`, `pattern`, `interrupted_at`, plus the statistics above) for
  the deployment runs: one-block appends (`scenario`,
  `scenario_interrupted`) and the 1 KiB messenger (`scenario_msg3`,
  `scenario_msg3_interrupted`, `scenario_msg30`), each with the final pass
  completed or interrupted, and the boundary-crossing light day with and
  without the tick-shape rule (`scenario_msg3_boundary`,
  `scenario_msg3_boundary_nosplit`). `attack_validation.py` reports, per pair, the
  measured advantage of every statistic (expected: `0` for pairs that
  straddle a completed pass; the same-day numbers for `Sa-Sb`; about half
  of those for the interrupted crossing `Sa-S2`), and for the interrupted
  runs the cut position and how often the hidden window survives the
  partial pass;
- `results/grid_lr/` — the λ=3000, W=10 cell, where the likelihood-ratio
  statistic (`window_lr`) exceeds both the sum test and the frontier test;
  `attack_validation.py` reports it alongside the main grid;
- `attack_validation.pdf` / `.png` — advantage vs. λ, analytical curves and
  measured points, for the outsider count statistic and the key-holder
  metadata-sum statistic (Figure 4 of the paper, Appendix C.2).

`deployment_plot.py` draws Figure 2 of the paper: for two same-day images
under the deployment (budgeted cover, 890 ticks a day), the advantage of
the four adversaries (outsider / key holder, end of the hidden log known /
unknown) against the number of 1 KiB messages written that day, as model
curves from `simulate_deniability.py` (the end-unknown outsider curve is
the exact changed-stripe count under budgeting for the packed pattern), with
the measured values of the three- and thirty-message scenario runs (pair
`Sa-Sb`) as markers. About three minutes (`--quick` for a layout check).

```bash
python3 deployment_plot.py                 # -> deployment_plot.pdf / .png
```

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
