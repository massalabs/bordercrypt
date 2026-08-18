# bordercrypt experiments

Reproduces the quantitative deniability results in the paper
(`../`, Table 1 / Figure 2).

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

```bash
python3 simulate_deniability.py            # count table + heatmap PNG + budgets
python3 simulate_deniability.py --no-plot  # table only (no matplotlib needed)
python3 position_channel.py                # position channel + safe budgets
```

Outputs:
- a table of count-statistic advantage vs. `(T, lambda, W)`;
- `deniability_heatmap.png` (advantage vs. cover rate for several hidden-write
  volumes);
- the cover budget `lambda` for count advantage below 0.05, and the
  position-safe budget for full set-channel advantage below 0.05.

Requires `numpy` (and `matplotlib` for the plot).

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
