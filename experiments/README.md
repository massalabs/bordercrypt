# bordercrypt experiments

Reproduces the quantitative results in `../bordercrypt.md` (§9.4) and the paper
(`../paper/`, Table 1 / Figure 2).

## Multi-snapshot distinguishing advantage

`simulate_deniability.py` computes the **exact** optimal distinguishing
advantage of the changed-stripe channel under the Poisson-process cover model
(no Monte-Carlo needed; see the module docstring for the derivation).

```bash
python3 simulate_deniability.py            # table + heatmap PNG + cover budgets
python3 simulate_deniability.py --no-plot  # table only (no matplotlib needed)
```

Outputs:
- a table of advantage vs. `(T, lambda, W)`;
- `deniability_heatmap.png` (advantage vs. cover rate for several hidden-write
  volumes);
- the cover budget `lambda` needed to push the advantage below 0.05.

Requires `numpy` (and `matplotlib` for the plot).

## Library benchmarks

Per-primitive and end-to-end costs are measured in the crate itself:

```bash
cd ../bordercrypt-lib
cargo run --release --example microbench   # per-primitive timings
cargo bench                                # criterion end-to-end benchmarks
```

The cross-platform suite behind the paper's device table (desktop + physical
Android/iOS phones via Firebase Test Lab, RAM + durable-file backends,
messenger and disk-encryption workloads) lives in [`../bench`](../bench),
with raw JSON results in `../bench/results/`.
