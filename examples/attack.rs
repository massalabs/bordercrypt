//! Forensic attack driver: runs, on **real container images**, the two
//! residual-channel attacks the paper proves optimal, and records what they
//! measure so that `paper/experiments/attack_validation.py` can compare the
//! empirical distinguishing advantage with the analytical leakage model.
//!
//! ```sh
//! cargo run --release --features forensics --example attack -- --help
//! cargo run --release --features forensics --example attack -- \
//!     --lambdas 10,100,1000,3000 --ws 1,10,100 --trials 200 --demo-trials 50 \
//!     --out paper/experiments/results
//! ```
//!
//! # Scenario (the paper's running geometry: `n_slots = 4`, `T = 1024`)
//!
//! Every trial starts from a private byte copy of a freshly formatted
//! container (a small pool of base images is formatted once; see `main`)
//! and activates its own sessions with fresh keys:
//!
//! * slot 0: a **decoy** session (8 blocks) whose secret the attacker holds;
//! * slot 1: a second decoy (4 blocks), never used by the attacker;
//! * slot 2: under world `H1` a **hidden** session (random frontier, i.e. a
//!   uniformly random initial length); under `H0` the slot stays a dummy;
//! * slot 3: a dummy.
//!
//! Snapshot `S1` is a byte copy of the whole container. The interval
//! workload is `R ~ Poisson(λ)` append-shaped cover ticks and, under `H1`,
//! `W` one-block appends to the hidden session, interleaved in uniformly
//! random order. Snapshot `S2` is the container afterwards (optionally after
//! a `scrub` or a keyed `reset_scrub` — the two propositions of Section 6.3).
//!
//! # Attacks run on `(S1, S2)`
//!
//! * **Outsider (no key):** byte diff → changed-stripe set. Statistics:
//!   `D` changed data stripes, `M` changed metadata stripes, `scan` (some
//!   window of `W` consecutive data stripes entirely changed), and
//!   `frontier_hit` (the frontier-informed test: the hidden session's own
//!   `W` stripes — or a random window under `H0` — all changed).
//! * **Key holder (slot 0's secret):** for every stripe, the age estimate
//!   `r̂ = ‖ν(S2) − ν(S1)‖² / E‖η‖²` of slot 0's block, with `E‖η‖²`
//!   calibrated by the attacker itself (64 public re-randomizations of one
//!   of its own blocks). Statistics: `meta_sum = r̂₀ + r̂₁`, `total_sum`,
//!   `window_best` (max `W`-window sum over data stripes), `window_true`
//!   (sum over the hidden session's actual stripes / a random window), and
//!   `window_lr` (the likelihood-ratio statistic on those stripes: `−1` if
//!   some stripe of the window has fewer refreshes than the hidden pattern
//!   requires, otherwise `Σ_i ln(x_i!/(x_i−k_i)!)` on the rounded ages; with
//!   the end of the log known this is the optimal test on exact ages).
//! * **Key holder, single image (`S2` alone):** the flooding-lemma check.
//!   Without `S1` the flood packet does not cancel, so all the key holder
//!   can read is each of its own blocks' total noise energy
//!   `‖ν(S2)‖² / E‖η‖²` (in packet units, ≈ `κ_f + 1 + age`). Statistics:
//!   `single_meta` (sum over the decoy's two metadata blocks, where hidden
//!   appends add ≈ `W/2` packets each) and `single_all` (sum over every
//!   block of slot 0 that decrypts under its key, `single_n` of them).
//!
//! The driver also knows the ground truth (a recording `Storage` counts the
//! journaled home writes per stripe) and emits `(r_true, r̂)` pairs to
//! measure the estimator's accuracy, plus long re-randomization chains of
//! one block (ages 1..1000) for the per-age-bucket relative error.
//!
//! # Deployment scenario (`--scenario`)
//!
//! The paper's deployment model: cover ticks from a memoryless timer plus a
//! keyed `reset_scrub` (decoy keys) once a day while charging. One trial is
//! an entry image `S1`, then `--days` days of `--w-day` hidden appends (under
//! `H1`) interleaved with `Pois(--lam-day)` ticks, each day ending with a
//! keyed pass, then the exit image `S2`. Two more images frame the last day:
//! `Sa` right after the previous evening's pass and `Sb` right before the
//! final pass. With `--interrupt`, the final pass is cut by a simulated power
//! loss after a random number of writes and recovery runs, leaving a
//! committed prefix of batches (the crash suite's contract). Both attacks
//! run on four pairs: `(S1,S2)` and `(S1,Sb)` straddle at least one
//! completed pass; `(Sa,Sb)` is the one-day exposure; `(Sa,S2)` crosses the
//! final (possibly interrupted) pass. One JSON line per pair. With
//! `--msg-bytes B` (default 0 = whole blocks) the hidden appends are
//! `B`-byte messages packed into blocks the way a messenger would write
//! them (15 messages of 1 KiB share one 15,840-byte block), so consecutive
//! messages refresh the *same* stripe; the hidden pattern handed to the
//! window statistics is then the per-stripe rewrite count. Every hidden
//! operation has a tick's shape (one data stripe and one metadata stripe):
//! a message that would cross a block boundary is written as two appends,
//! each taking a scheduled tick (the deployment's rule). `--no-split`
//! writes it in one two-stripe commit instead, the shape mismatch that the
//! `age_gap` statistic (data ages minus metadata ages) detects exactly in
//! the exact-age model. `--prefill BYTES` starts the hidden session that
//! many bytes into a block, so that a light day crosses a boundary.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};

use bordercrypt::crypto::{
    age_estimate, decryption_noise, noise_sq_distance, packet_energy, pq_rerandomize,
    public_key_from_bytes, BLOCK_SIZE, PLAINTEXT_SIZE, PQ_PK_BYTES,
};
use bordercrypt::layout::Header;
use bordercrypt::{
    cover_tick, create_session, format, recover_container, reset_scrub, scrub, FormatOptions,
    MemoryStorage, Storage, Volume, META_STRIPES,
};

const DOMAIN: &[u8] = b"bordercrypt.attack-validation";
/// Decoy whose secret the attacker holds (slot 0).
const SECRET_DECOY: &[u8] = &[0x10; 32];
/// Second decoy (slot 1), live but not used by the attacker.
const SECRET_DECOY2: &[u8] = &[0x11; 32];
/// Hidden session (slot 2), exists only under `H1`.
const SECRET_HIDDEN: &[u8] = &[0x12; 32];

const N_SLOTS: u8 = 4;
/// Total stripes, metadata included (the paper's `T`); data stripes `T − 2`.
const T: u64 = 1024;
const DECOY_BLOCKS: u64 = 8;
const DECOY2_BLOCKS: u64 = 4;
/// Public re-randomizations the attacker spends on calibrating `E‖η‖²`.
const CAL_SAMPLES: usize = 64;
/// Ages at which a re-randomization chain reports `(r, r̂)`.
const CHAIN_CHECKPOINTS: &[u32] = &[
    1, 2, 3, 4, 5, 6, 8, 10, 13, 16, 20, 25, 30, 40, 50, 65, 80, 100, 130, 160, 200, 250, 300, 400,
    500, 650, 800, 1000,
];
/// Changed data stripes sampled per trial for `(r_true, r̂)` pairs (the two
/// metadata stripes are always reported).
const PAIR_DATA_SAMPLES: usize = 4;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

// ---------------------------------------------------------------------------
// Recording store: ground-truth per-stripe rewrite counts
// ---------------------------------------------------------------------------

/// `MemoryStorage` plus a per-stripe counter of journaled **home** writes.
/// Every rewrite of a stripe (append, cover tick, scrub, reset) lands as
/// exactly one `write_at` covering it (see `journal::commit_batch`), and
/// every rewrite re-randomizes slot 0's block once, so the counter is the
/// true re-randomization age of that block over the recorded interval.
struct Recorder {
    inner: MemoryStorage,
    data_offset: u64,
    stripe_bytes: u64,
    counts: Vec<u32>,
}

impl Recorder {
    /// A private copy of a formatted container image.
    fn from_image(image: &[u8]) -> Self {
        Self {
            inner: MemoryStorage::from_bytes(image.to_vec()),
            data_offset: u64::MAX,
            stripe_bytes: 1,
            counts: Vec::new(),
        }
    }

    /// Start counting (call once the container is formatted).
    fn arm(&mut self, header: &Header) {
        self.data_offset = header.data_offset();
        self.stripe_bytes = u64::from(header.n_slots) * BLOCK_SIZE as u64;
        self.counts = vec![0; header.n_stripes as usize];
    }

    fn reset_counts(&mut self) {
        self.counts.iter_mut().for_each(|c| *c = 0);
    }
}

impl Storage for Recorder {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> bordercrypt::Result<()> {
        self.inner.read_at(offset, buf)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> bordercrypt::Result<()> {
        let end = offset + data.len() as u64;
        if !self.counts.is_empty() && end > self.data_offset {
            let first = offset.saturating_sub(self.data_offset) / self.stripe_bytes;
            let last = (end - 1 - self.data_offset) / self.stripe_bytes;
            let n = self.counts.len() as u64;
            for s in first..=last.min(n - 1) {
                self.counts[s as usize] += 1;
            }
        }
        self.inner.write_at(offset, data)
    }

    fn len(&mut self) -> bordercrypt::Result<u64> {
        self.inner.len()
    }

    fn set_len(&mut self, len: u64) -> bordercrypt::Result<()> {
        self.inner.set_len(len)
    }

    fn flush(&mut self) -> bordercrypt::Result<()> {
        self.inner.flush()
    }
}

// ---------------------------------------------------------------------------
// Jobs
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Demo {
    /// Plain interval: cover (+ hidden appends under H1), then S2.
    None,
    /// A `scrub` between the workload and S2 (Proposition "scrub").
    Scrub,
    /// A keyed `reset_scrub` (slots 0 and 1) between the workload and S2
    /// (Proposition "keyed reset").
    Reset,
}

impl Demo {
    fn name(self) -> &'static str {
        match self {
            Demo::None => "none",
            Demo::Scrub => "scrub",
            Demo::Reset => "reset",
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Job {
    world: u8,
    lambda: u32,
    w: u32,
    demo: Demo,
    trial: u32,
    seed: u64,
    /// Also run the long re-randomization chain (estimator accuracy).
    chain: bool,
    /// Budgeted cover (see `Config::budgeted`).
    budgeted: bool,
    /// Deployment-scenario trial (see the module docs); `lambda` then holds
    /// the per-day tick mean and `w` the per-day hidden appends.
    scenario: bool,
    /// Hidden appends are messages of this many bytes (0 = whole blocks).
    msg_bytes: usize,
    /// Split a message at a block boundary into tick-shaped appends.
    split: bool,
    /// Bytes the hidden session holds past its whole-block frontier before
    /// the entry image (scenario mode).
    prefill: u64,
}

struct Config {
    lambdas: Vec<u32>,
    ws: Vec<u32>,
    trials: u32,
    demo_trials: u32,
    demo_lambda: u32,
    demo_w: u32,
    threads: usize,
    base_images: usize,
    out_dir: String,
    seed: u64,
    chain_every: u32,
    grid: bool,
    demos: bool,
    /// Append to existing output files (e.g. a second grid with another
    /// `--seed`) instead of truncating them.
    append: bool,
    /// Budgeted cover (paper, "Budgeted cover"): a hidden append consumes
    /// the next scheduled cover tick, so under `H1` the interval performs
    /// `W` appends and `max(R − W, 0)` ticks instead of `R` ticks plus `W`
    /// appends.
    budgeted: bool,
    /// Deployment-scenario mode (see the module docs).
    scenario: bool,
    days: u32,
    w_day: u32,
    lam_day: u32,
    interrupt: bool,
    msg_bytes: usize,
    split: bool,
    prefill: u64,
}

fn usage() -> ! {
    eprintln!(
        "usage: attack [--lambdas 10,100,1000,3000] [--ws 1,10,100] [--trials 200]\n\
         \x20             [--demo-trials 50] [--demo-lambda 100] [--demo-w 100]\n\
         \x20             [--threads N] [--base-images K] [--out DIR] [--seed N]\n\
         \x20             [--chain-every K] [--no-grid] [--no-demo] [--append] [--budgeted]\n\
         \x20             [--scenario [--days D] [--w-day W] [--lam-day L] [--interrupt]]\n\
         \x20             [--msg-bytes B] [--no-split] [--prefill BYTES]\n\
         Writes DIR/attack_trials.jsonl (one JSON line per trial, or per image\n\
         pair in --scenario mode) and DIR/attack_pairs.csv (estimator accuracy pairs)."
    );
    std::process::exit(2)
}

fn parse_list(s: &str) -> Vec<u32> {
    s.split(',')
        .filter(|x| !x.is_empty())
        .map(|x| x.trim().parse().unwrap_or_else(|_| usage()))
        .collect()
}

fn parse_args() -> Config {
    let mut cfg = Config {
        lambdas: vec![10, 100, 1000, 3000],
        ws: vec![1, 10, 100],
        trials: 200,
        demo_trials: 50,
        demo_lambda: 100,
        demo_w: 100,
        threads: std::thread::available_parallelism().map_or(4, |n| n.get()),
        base_images: 8,
        out_dir: "paper/experiments/results".to_string(),
        seed: 1,
        chain_every: 25,
        grid: true,
        demos: true,
        append: false,
        budgeted: false,
        scenario: false,
        days: 3,
        w_day: 3,
        lam_day: 890,
        interrupt: false,
        msg_bytes: 0,
        split: true,
        prefill: 0,
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    let value = |i: &mut usize| -> String {
        *i += 1;
        args.get(*i).cloned().unwrap_or_else(|| usage())
    };
    while i < args.len() {
        match args[i].as_str() {
            "--lambdas" => cfg.lambdas = parse_list(&value(&mut i)),
            "--ws" => cfg.ws = parse_list(&value(&mut i)),
            "--trials" => cfg.trials = value(&mut i).parse().unwrap_or_else(|_| usage()),
            "--demo-trials" => cfg.demo_trials = value(&mut i).parse().unwrap_or_else(|_| usage()),
            "--demo-lambda" => cfg.demo_lambda = value(&mut i).parse().unwrap_or_else(|_| usage()),
            "--demo-w" => cfg.demo_w = value(&mut i).parse().unwrap_or_else(|_| usage()),
            "--threads" => cfg.threads = value(&mut i).parse().unwrap_or_else(|_| usage()),
            "--base-images" => cfg.base_images = value(&mut i).parse().unwrap_or_else(|_| usage()),
            "--out" => cfg.out_dir = value(&mut i),
            "--seed" => cfg.seed = value(&mut i).parse().unwrap_or_else(|_| usage()),
            "--chain-every" => cfg.chain_every = value(&mut i).parse().unwrap_or_else(|_| usage()),
            "--no-grid" => cfg.grid = false,
            "--no-demo" => cfg.demos = false,
            "--append" => cfg.append = true,
            "--budgeted" => cfg.budgeted = true,
            "--scenario" => cfg.scenario = true,
            "--days" => cfg.days = value(&mut i).parse().unwrap_or_else(|_| usage()),
            "--w-day" => cfg.w_day = value(&mut i).parse().unwrap_or_else(|_| usage()),
            "--lam-day" => cfg.lam_day = value(&mut i).parse().unwrap_or_else(|_| usage()),
            "--interrupt" => cfg.interrupt = true,
            "--msg-bytes" => cfg.msg_bytes = value(&mut i).parse().unwrap_or_else(|_| usage()),
            "--no-split" => cfg.split = false,
            "--prefill" => cfg.prefill = value(&mut i).parse().unwrap_or_else(|_| usage()),
            _ => usage(),
        }
        i += 1;
    }
    if cfg.threads == 0 || cfg.base_images == 0 {
        usage();
    }
    cfg
}

fn build_jobs(cfg: &Config) -> Vec<Job> {
    let mut jobs = Vec::new();
    let mut idx = 0u64;
    let mut push = |world: u8, lambda: u32, w: u32, demo: Demo, trial: u32, jobs: &mut Vec<Job>| {
        jobs.push(Job {
            world,
            lambda,
            w,
            demo,
            trial,
            seed: cfg.seed.wrapping_mul(1_000_003).wrapping_add(idx),
            chain: demo == Demo::None && cfg.chain_every > 0 && trial % cfg.chain_every == 0,
            budgeted: cfg.budgeted,
            scenario: cfg.scenario,
            msg_bytes: cfg.msg_bytes,
            split: cfg.split,
            prefill: cfg.prefill,
        });
        idx += 1;
    };
    if cfg.scenario {
        for trial in 0..cfg.trials {
            for world in 0..2u8 {
                push(world, cfg.lam_day, cfg.w_day, Demo::None, trial, &mut jobs);
            }
        }
        return jobs;
    }
    if cfg.grid {
        for &lambda in &cfg.lambdas {
            for &w in &cfg.ws {
                for trial in 0..cfg.trials {
                    for world in 0..2u8 {
                        push(world, lambda, w, Demo::None, trial, &mut jobs);
                    }
                }
            }
        }
    }
    if cfg.demos {
        for demo in [Demo::Scrub, Demo::Reset] {
            for trial in 0..cfg.demo_trials {
                for world in 0..2u8 {
                    push(world, cfg.demo_lambda, cfg.demo_w, demo, trial, &mut jobs);
                }
            }
        }
    }
    // Trial-major order: every (world, λ, W, demo) cell fills at the same
    // pace, so an interrupted run still leaves balanced cells (the output
    // files are written incrementally); within a trial index, longest first.
    jobs.sort_by_key(|j| {
        (
            j.trial,
            std::cmp::Reverse((j.lambda, j.demo != Demo::None, j.w)),
        )
    });
    jobs
}

// ---------------------------------------------------------------------------
// Workload helpers
// ---------------------------------------------------------------------------

/// Poisson(λ) by Knuth's product method, in chunks of ≤ 500 so that
/// `exp(−λ)` never underflows (Poisson is infinitely divisible).
fn poisson(rng: &mut StdRng, lambda: f64) -> usize {
    let mut remaining = lambda;
    let mut total = 0usize;
    while remaining > 0.0 {
        let l = remaining.min(500.0);
        remaining -= l;
        let limit = (-l).exp();
        let mut p = 1.0f64;
        let mut k = 0usize;
        loop {
            p *= rng.gen::<f64>();
            if p <= limit {
                break;
            }
            k += 1;
        }
        total += k;
    }
    total
}

/// The bytes of stripe `s` (all `n_slots` blocks) inside an image.
fn stripe_slice<'a>(img: &'a [u8], header: &Header, s: u64) -> &'a [u8] {
    let o = header.stripe_offset(s) as usize;
    &img[o..o + usize::from(header.n_slots) * BLOCK_SIZE]
}

/// The bytes of `slot`'s block at stripe `s` inside an image.
fn block_slice<'a>(img: &'a [u8], header: &Header, slot: u8, s: u64) -> &'a [u8] {
    let o = header.block_offset(slot, s) as usize;
    &img[o..o + BLOCK_SIZE]
}

/// One block of payload (deterministic filler).
fn block_payload(seed: u8) -> Vec<u8> {
    (0..PLAINTEXT_SIZE)
        .map(|i| (i as u8).wrapping_mul(29).wrapping_add(seed))
        .collect()
}

/// Append `blocks` whole blocks to session `slot`.
fn fill(store: &mut Recorder, slot: u8, secret: &[u8], blocks: u64) -> Result<(), BoxError> {
    if blocks == 0 {
        return Ok(());
    }
    let mut vol = Volume::open(store, DOMAIN, slot, secret)?;
    let payload = block_payload(slot.wrapping_mul(37));
    let mut data = Vec::with_capacity(blocks as usize * PLAINTEXT_SIZE);
    for _ in 0..blocks {
        data.extend_from_slice(&payload);
    }
    let at = vol.len();
    vol.write_at(store, at, &data)?;
    Ok(())
}

/// The hidden session's write pattern over an interval: for every data
/// stripe it touches, `(stripe index, number of hidden writes that rewrote
/// it)`, in stripe order. `frontier` is the hidden log's length in whole
/// blocks at the start of the trial and `written` the bytes appended since;
/// `n` appends of `msg_bytes` bytes follow (`msg_bytes == 0`: whole blocks).
/// Under `H0` the same function names the hypothetical pattern.
fn hidden_pattern(frontier: u64, written: u64, msg_bytes: usize, n: usize) -> Vec<(usize, u32)> {
    let base = META_STRIPES as usize + frontier as usize;
    if msg_bytes == 0 {
        return (0..n)
            .map(|j| (base + (written / PLAINTEXT_SIZE as u64) as usize + j, 1))
            .collect();
    }
    let p = PLAINTEXT_SIZE as u64;
    let b = msg_bytes as u64;
    let mut counts: Vec<(usize, u32)> = Vec::new();
    for j in 0..n as u64 {
        let lo = written + j * b;
        let hi = lo + b - 1;
        for blk in (lo / p)..=(hi / p) {
            let s = base + blk as usize;
            match counts.last_mut() {
                Some((last, k)) if *last == s => *k += 1,
                _ => counts.push((s, 1)),
            }
        }
    }
    counts
}

/// Likelihood-ratio statistic of the key holder who knows the hidden
/// pattern: with independent `Pois(m)` refreshes per stripe under `H0` and
/// `k_i` more under `H1`, `log(P1/P0) = Σ_i ln(x_i!/(x_i−k_i)!) − K ln m`;
/// the constant is dropped (the analysis scans thresholds) and a window in
/// which some stripe has fewer refreshes than `k_i` is impossible under
/// `H1`, reported as `−1` (every possible value is `≥ 0`).
fn lr_statistic(rh: &[f64], pattern: &[(usize, u32)]) -> f64 {
    let mut s = 0.0f64;
    for &(st, k) in pattern {
        let x = rh[st].round();
        if x < f64::from(k) {
            return -1.0;
        }
        for j in 0..k {
            s += (x - f64::from(j)).ln();
        }
    }
    s
}

// ---------------------------------------------------------------------------
// The two attacks on one image pair
// ---------------------------------------------------------------------------

/// Everything the two attacks read from an image pair `(s1, s2)`.
struct PairStats {
    /// Per-stripe: did any byte of the stripe change between the images?
    changed: Vec<bool>,
    /// Per-stripe age estimate of slot 0's block (0 where unchanged).
    rh: Vec<f64>,
    d: usize,
    m: usize,
    scan: bool,
    frontier_hit: bool,
    meta_sum: f64,
    meta_diff: f64,
    total_sum: f64,
    /// Data ages minus metadata ages: zero for every tick-shaped operation,
    /// `d − 1` for an append that rewrites `d` data stripes in one commit.
    age_gap: f64,
    window_best: f64,
    window_true: f64,
    window_lr: f64,
    single_meta: f64,
    single_all: f64,
    single_n: usize,
}

/// Run the outsider attack (byte diff) and the key-holder attacks (age
/// estimates of slot 0's blocks; single-image noise energy on `s2`) on the
/// image pair. `pattern` is the hidden session's write pattern over the
/// interval (`hidden_pattern`; the hypothetical one under `H0`): the
/// position attacks look for a window of as many consecutive stripes as
/// the pattern touches, starting where it starts.
fn attack_pair(
    s1: &[u8],
    s2: &[u8],
    header: &Header,
    sk: &pq_rerand::keygen::SecretKey,
    energy: f64,
    pattern: &[(usize, u32)],
) -> Result<PairStats, BoxError> {
    let tu = T as usize;
    let wu = pattern.len();
    let fstart = pattern[0].0;

    // -- Attack 1, outsider: changed-stripe set from the byte diff.
    let changed: Vec<bool> = (0..T)
        .map(|s| stripe_slice(s1, header, s) != stripe_slice(s2, header, s))
        .collect();
    let d = changed[META_STRIPES as usize..]
        .iter()
        .filter(|&&c| c)
        .count();
    let m = changed[..META_STRIPES as usize]
        .iter()
        .filter(|&&c| c)
        .count();
    let scan = (META_STRIPES as usize..=tu - wu).any(|i| changed[i..i + wu].iter().all(|&c| c));
    let frontier_hit = pattern.iter().all(|&(s, _)| changed[s]);

    // -- Attack 2, key holder: per-stripe age estimates of slot 0's blocks.
    let mut rh = vec![0.0f64; tu];
    for (s, est) in rh.iter_mut().enumerate() {
        if changed[s] {
            *est = age_estimate(
                sk,
                block_slice(s1, header, 0, s as u64),
                block_slice(s2, header, 0, s as u64),
                energy,
            )
            .ok_or("malformed block in image")?;
        }
    }
    let meta_sum: f64 = rh[..META_STRIPES as usize].iter().sum();
    let meta_diff: f64 = (rh[0] - rh[1]).abs();
    let total_sum: f64 = rh.iter().sum();
    let age_gap = total_sum - 2.0 * meta_sum;

    // -- Attack 3, key holder with S2 only: total noise energy of slot 0's
    //    own blocks, in packet units. A block encrypted under slot 0's
    //    current key has energy ≈ κ_f + 1 + age (flood + base + packets);
    //    format-time filler of this slot was encrypted under the slot's
    //    pre-`create_session` key and reads as uniform mod q₂ (coordinates
    //    spread over the whole range, against ≲ 10⁸ for a genuine block),
    //    which is how the key holder — who could also simply decrypt —
    //    tells its own blocks apart here.
    let own_block_max_coord = f64::from(pq_rerand::params::Q2) / 8.0;
    let mut single_meta = 0.0f64;
    let mut single_all = 0.0f64;
    let mut single_n = 0usize;
    for s in 0..tu {
        let nu = decryption_noise(sk, block_slice(s2, header, 0, s as u64))
            .ok_or("malformed block in image")?;
        let max_coord = nu.iter().map(|&x| (x as f64).abs()).fold(0.0, f64::max);
        let e = nu.iter().map(|&x| (x as f64) * (x as f64)).sum::<f64>() / energy;
        if max_coord < own_block_max_coord {
            single_all += e;
            single_n += 1;
            if s < META_STRIPES as usize {
                single_meta += e;
            }
        }
    }
    let mut prefix = vec![0.0f64; tu + 1];
    for s in 0..tu {
        prefix[s + 1] = prefix[s] + rh[s];
    }
    let window = |i: usize| prefix[i + wu] - prefix[i];
    let window_best = (META_STRIPES as usize..=tu - wu)
        .map(window)
        .fold(f64::NEG_INFINITY, f64::max);
    let window_true = window(fstart);
    let window_lr = lr_statistic(&rh, pattern);

    Ok(PairStats {
        changed,
        rh,
        d,
        m,
        scan,
        frontier_hit,
        meta_sum,
        meta_diff,
        total_sum,
        age_gap,
        window_best,
        window_true,
        window_lr,
        single_meta,
        single_all,
        single_n,
    })
}

// ---------------------------------------------------------------------------
// One trial = one container, one interval, both attacks
// ---------------------------------------------------------------------------

struct TrialOutput {
    line: String,
    pairs: Vec<String>,
}

fn run_trial(job: &Job, base: &[u8]) -> Result<TrialOutput, BoxError> {
    let t0 = Instant::now();
    let mut rng = StdRng::seed_from_u64(job.seed);
    let td = T - META_STRIPES;
    let w = u64::from(job.w);
    if w == 0 || w > td {
        return Err("W must be in 1..=T-2".into());
    }

    // -- Private setup, on a private copy of a freshly formatted image:
    //    activate the decoys (fresh keys; and the hidden session under H1)
    //    and pre-fill them. Management is not snapshot-deniable, so all of
    //    it precedes S1.
    let mut store = Recorder::from_image(base);
    let header = Header::read_from(&mut store)?;
    store.arm(&header);
    create_session(&mut store, DOMAIN, 0, SECRET_DECOY)?;
    create_session(&mut store, DOMAIN, 1, SECRET_DECOY2)?;
    fill(&mut store, 0, SECRET_DECOY, DECOY_BLOCKS)?;
    fill(&mut store, 1, SECRET_DECOY2, DECOY2_BLOCKS)?;
    // Uniformly random frontier (hidden-log length in blocks) so the hidden
    // appends land on a uniformly random W-window of data stripes; under H0
    // the same draw names the random window `window_true` refers to.
    let frontier = rng.gen_range(0..=td - w);
    if job.world == 1 {
        create_session(&mut store, DOMAIN, 2, SECRET_HIDDEN)?;
        fill(&mut store, 2, SECRET_HIDDEN, frontier)?;
    }

    // -- Snapshot S1: the entire container image.
    let s1 = store.inner.as_bytes().to_vec();
    store.reset_counts();
    let setup_secs = t0.elapsed().as_secs_f64();

    // -- Interval workload: R ~ Pois(λ) cover ticks and (H1) W hidden
    //    one-block appends, in uniformly random interleaving.
    let r_sched = poisson(&mut rng, f64::from(job.lambda));
    let n_hidden = if job.world == 1 { job.w as usize } else { 0 };
    // Budgeted cover: each hidden append consumes one scheduled tick.
    let r_ticks = if job.budgeted {
        r_sched.saturating_sub(n_hidden)
    } else {
        r_sched
    };
    let mut ops: Vec<bool> = vec![false; r_ticks];
    ops.extend(std::iter::repeat(true).take(n_hidden));
    ops.shuffle(&mut rng);
    let mut hidden = if job.world == 1 {
        Some(Volume::open(&mut store, DOMAIN, 2, SECRET_HIDDEN)?)
    } else {
        None
    };
    let payload = block_payload(0xa5);
    for is_append in ops {
        if is_append {
            let vol = hidden.as_mut().expect("hidden session exists under H1");
            let at = vol.len();
            vol.write_at(&mut store, at, &payload)?;
        } else {
            cover_tick(&mut store)?;
        }
    }
    drop(hidden);
    match job.demo {
        Demo::None => {}
        Demo::Scrub => scrub(&mut store)?,
        Demo::Reset => reset_scrub(&mut store, DOMAIN, &[(0, SECRET_DECOY), (1, SECRET_DECOY2)])?,
    }
    let truth = store.counts.clone();

    // -- Snapshot S2 and the attacker's key material: slot 0's secret (the
    //    coerced disclosure) and slot 0's public key, read from the image.
    let sk = Volume::open(&mut store, DOMAIN, 0, SECRET_DECOY)?
        .lattice_secret_key()
        .clone();
    let s2: &[u8] = store.inner.as_bytes();
    let pk_off = header.pk_offset(0) as usize;
    let pk0 = public_key_from_bytes(&s2[pk_off..pk_off + PQ_PK_BYTES])?;

    let tu = T as usize;
    let energy = packet_energy(
        &sk,
        &pk0,
        block_slice(&s1, &header, 0, META_STRIPES),
        CAL_SAMPLES,
    )
    .ok_or("calibration block malformed")?;
    let pattern = hidden_pattern(frontier, 0, 0, job.w as usize);
    let st = attack_pair(&s1, s2, &header, &sk, energy, &pattern)?;
    let PairStats {
        changed,
        rh,
        d,
        m,
        scan,
        frontier_hit,
        meta_sum,
        meta_diff,
        total_sum,
        age_gap,
        window_best,
        window_true,
        window_lr,
        single_meta,
        single_all,
        single_n,
    } = st;

    // -- Ground-truth pairs for the estimator: both metadata stripes plus a
    //    few random changed data stripes.
    let tag = format!("{},{},{},{}", job.world, job.lambda, job.w, job.demo.name());
    let mut pairs = Vec::new();
    let mut cands: Vec<usize> = (META_STRIPES as usize..tu)
        .filter(|&s| changed[s])
        .collect();
    cands.shuffle(&mut rng);
    for s in (0..META_STRIPES as usize).chain(cands.into_iter().take(PAIR_DATA_SAMPLES)) {
        pairs.push(format!("trial,{tag},{s},{},{:.5}", truth[s], rh[s]));
    }
    // Long chain on one block (age 1..1000), same calibration constant.
    if job.chain {
        let base = block_slice(&s1, &header, 0, META_STRIPES + 1);
        let nu0 = decryption_noise(&sk, base).ok_or("chain block malformed")?;
        let mut cur = base.to_vec();
        let max = *CHAIN_CHECKPOINTS.last().unwrap_or(&0);
        for r in 1..=max {
            cur = pq_rerandomize(&pk0, &cur).ok_or("re-randomization failed")?;
            if CHAIN_CHECKPOINTS.contains(&r) {
                let nu = decryption_noise(&sk, &cur).ok_or("chain block malformed")?;
                let est = noise_sq_distance(&nu, &nu0) / energy;
                pairs.push(format!("chain,{tag},-1,{r},{est:.5}"));
            }
        }
    }

    let line = format!(
        "{{\"world\":{},\"lambda\":{},\"W\":{},\"demo\":\"{}\",\"trial\":{},\"R\":{},\
         \"budgeted\":{},\"D\":{},\"M\":{},\"scan\":{},\"frontier_hit\":{},\"meta_sum\":{:.4},\
         \"meta_diff\":{:.4},\"total_sum\":{:.4},\"age_gap\":{:.4},\"window_best\":{:.4},\
         \"window_true\":{:.4},\"window_lr\":{:.4},\
         \"single_meta\":{:.1},\"single_all\":{:.1},\"single_n\":{},\
         \"frontier\":{},\"energy\":{:.6e},\"setup_secs\":{:.2},\"secs\":{:.2}}}",
        job.world,
        job.lambda,
        job.w,
        job.demo.name(),
        job.trial,
        r_ticks,
        u8::from(job.budgeted),
        d,
        m,
        u8::from(scan),
        u8::from(frontier_hit),
        meta_sum,
        meta_diff,
        total_sum,
        age_gap,
        window_best,
        window_true,
        window_lr,
        single_meta,
        single_all,
        single_n,
        frontier,
        energy,
        setup_secs,
        t0.elapsed().as_secs_f64()
    );
    Ok(TrialOutput { line, pairs })
}

// ---------------------------------------------------------------------------
// Deployment scenario: daily keyed passes, four image pairs
// ---------------------------------------------------------------------------

/// A `Storage` that fails with an I/O error after a set number of
/// `write_at` calls: a simulated power loss in the middle of a pass. The
/// container is then reopened through `recover_container`, exactly as an
/// application would after a crash.
struct Fuse<'a> {
    inner: &'a mut Recorder,
    writes_left: usize,
}

impl Storage for Fuse<'_> {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> bordercrypt::Result<()> {
        self.inner.read_at(offset, buf)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> bordercrypt::Result<()> {
        if self.writes_left == 0 {
            return Err(bordercrypt::Error::Storage("simulated power loss".into()));
        }
        self.writes_left -= 1;
        self.inner.write_at(offset, data)
    }

    fn len(&mut self) -> bordercrypt::Result<u64> {
        self.inner.len()
    }

    fn set_len(&mut self, len: u64) -> bordercrypt::Result<()> {
        self.inner.set_len(len)
    }

    fn flush(&mut self) -> bordercrypt::Result<()> {
        self.inner.flush()
    }
}

/// The hidden operations of a day: `w` messages of `msg_bytes` bytes
/// (`0`: whole blocks) appended from logical offset `len`, as a list of
/// piece lengths. With `split`, a message that would cross a block boundary
/// is cut there, so every piece stays inside one block and every operation
/// rewrites exactly one data stripe and one metadata stripe, a tick's
/// shape; without it, the message is one append spanning two stripes.
fn day_pieces(len: u64, w: usize, msg_bytes: usize, split: bool) -> Vec<usize> {
    let p = PLAINTEXT_SIZE as u64;
    let b = if msg_bytes == 0 {
        PLAINTEXT_SIZE
    } else {
        msg_bytes.min(PLAINTEXT_SIZE)
    } as u64;
    let mut pieces = Vec::new();
    let mut at = len;
    for _ in 0..w {
        let end = at + b;
        let boundary = (at / p + 1) * p;
        if split && boundary < end {
            pieces.push((boundary - at) as usize);
            pieces.push((end - boundary) as usize);
        } else {
            pieces.push(b as usize);
        }
        at = end;
    }
    pieces
}

/// One day of use: the hidden operations of `day_pieces` (if `hidden` is
/// open) interleaved uniformly at random with `Pois(lam)` scheduled ticks.
/// Cover is budgeted: each hidden operation takes a scheduled tick's place.
fn one_day(
    store: &mut Recorder,
    rng: &mut StdRng,
    lam: f64,
    w: usize,
    msg_bytes: usize,
    split: bool,
    hidden: Option<&mut Volume>,
) -> Result<(), BoxError> {
    let mut hidden = hidden;
    let pieces = match hidden.as_ref() {
        Some(vol) => day_pieces(vol.len(), w, msg_bytes, split),
        None => Vec::new(),
    };
    let r_ticks = poisson(rng, lam).saturating_sub(pieces.len());
    let mut ops: Vec<bool> = vec![false; r_ticks];
    ops.extend(std::iter::repeat(true).take(pieces.len()));
    ops.shuffle(rng);
    let payload = block_payload(0xa5);
    let mut next = pieces.into_iter();
    for is_append in ops {
        if is_append {
            let vol = hidden.as_mut().expect("hidden session exists under H1");
            let n = next.next().expect("one piece per hidden operation");
            let at = vol.len();
            vol.write_at(store, at, &payload[..n])?;
        } else {
            cover_tick(store)?;
        }
    }
    Ok(())
}

fn keyed_pass(store: &mut Recorder) -> Result<(), BoxError> {
    reset_scrub(store, DOMAIN, &[(0, SECRET_DECOY), (1, SECRET_DECOY2)])?;
    Ok(())
}

/// Count the `write_at` calls a full keyed pass issues on an identical
/// container copy, so that an interruption point can be drawn uniformly
/// among them.
fn pass_write_count(image: &[u8], header: &Header) -> Result<usize, BoxError> {
    let mut copy = Recorder::from_image(image);
    copy.arm(header);
    let mut fuse = Fuse {
        inner: &mut copy,
        writes_left: usize::MAX,
    };
    reset_scrub(&mut fuse, DOMAIN, &[(0, SECRET_DECOY), (1, SECRET_DECOY2)])?;
    Ok(usize::MAX - fuse.writes_left)
}

fn pair_line(
    job: &Job,
    pair: &str,
    w: usize,
    pattern: &[(usize, u32)],
    st: &PairStats,
    interrupted_at: Option<u64>,
    days: u32,
) -> String {
    let ks: Vec<String> = pattern.iter().map(|&(_, k)| k.to_string()).collect();
    format!(
        "{{\"world\":{},\"lambda\":{},\"W\":{},\"demo\":\"scenario\",\"trial\":{},\"pair\":\"{}\",\
         \"days\":{},\"msg_bytes\":{},\"pattern\":[{}],\"interrupted_at\":{},\"D\":{},\"M\":{},\
         \"scan\":{},\"frontier_hit\":{},\"meta_sum\":{:.4},\"meta_diff\":{:.4},\"total_sum\":{:.4},\
         \"age_gap\":{:.4},\"split\":{},\"prefill\":{},\
         \"window_best\":{:.4},\"window_true\":{:.4},\"window_lr\":{:.4},\"single_meta\":{:.1},\
         \"single_all\":{:.1},\"single_n\":{}}}",
        job.world,
        job.lambda,
        w,
        job.trial,
        pair,
        days,
        job.msg_bytes,
        ks.join(","),
        interrupted_at.map_or("null".to_string(), |s| s.to_string()),
        st.d,
        st.m,
        u8::from(st.scan),
        u8::from(st.frontier_hit),
        st.meta_sum,
        st.meta_diff,
        st.total_sum,
        st.age_gap,
        u8::from(job.split),
        job.prefill,
        st.window_best,
        st.window_true,
        st.window_lr,
        st.single_meta,
        st.single_all,
        st.single_n,
    )
}

fn run_scenario_trial(
    job: &Job,
    base: &[u8],
    days: u32,
    interrupt: bool,
) -> Result<TrialOutput, BoxError> {
    let t0 = Instant::now();
    let mut rng = StdRng::seed_from_u64(job.seed);
    let td = T - META_STRIPES;
    let w_day = job.w as usize;
    let w_total = w_day * days as usize;
    // Blocks the whole trip's hidden appends can occupy (whole-block
    // appends: one each; messages: packed, rounded up).
    let blocks_total = if job.msg_bytes == 0 {
        w_total as u64 + job.prefill.div_ceil(PLAINTEXT_SIZE as u64)
    } else {
        (job.prefill + (w_total * job.msg_bytes) as u64).div_ceil(PLAINTEXT_SIZE as u64) + 1
    };
    if days == 0 || w_day == 0 || blocks_total > td / 2 || job.prefill >= PLAINTEXT_SIZE as u64 {
        return Err(
            "scenario: need days >= 1, 1 <= w_day, the trip's appends <= (T-2)/2 blocks, \
                    and --prefill below one block payload"
                .into(),
        );
    }

    // Private setup, as in `run_trial`.
    let mut store = Recorder::from_image(base);
    let header = Header::read_from(&mut store)?;
    store.arm(&header);
    create_session(&mut store, DOMAIN, 0, SECRET_DECOY)?;
    create_session(&mut store, DOMAIN, 1, SECRET_DECOY2)?;
    fill(&mut store, 0, SECRET_DECOY, DECOY_BLOCKS)?;
    fill(&mut store, 1, SECRET_DECOY2, DECOY2_BLOCKS)?;
    let frontier = rng.gen_range(0..=td - blocks_total);
    if job.world == 1 {
        create_session(&mut store, DOMAIN, 2, SECRET_HIDDEN)?;
        fill(&mut store, 2, SECRET_HIDDEN, frontier)?;
        if job.prefill > 0 {
            // Start the hidden log `prefill` bytes into a block.
            let mut vol = Volume::open(&mut store, DOMAIN, 2, SECRET_HIDDEN)?;
            let at = vol.len();
            vol.write_at(&mut store, at, &block_payload(0x5a)[..job.prefill as usize])?;
        }
    }
    let s1 = store.inner.as_bytes().to_vec();
    let msg_bytes = job.msg_bytes;
    let bytes_per_append = if msg_bytes == 0 {
        PLAINTEXT_SIZE
    } else {
        msg_bytes
    } as u64;

    let lam = f64::from(job.lambda);
    let mut hidden = if job.world == 1 {
        Some(Volume::open(&mut store, DOMAIN, 2, SECRET_HIDDEN)?)
    } else {
        None
    };
    let w_h = if job.world == 1 { w_day } else { 0 };

    // Days 1 .. days-1: use, then a keyed pass each evening.
    for _ in 1..days {
        one_day(
            &mut store,
            &mut rng,
            lam,
            w_h,
            msg_bytes,
            job.split,
            hidden.as_mut(),
        )?;
        drop(hidden.take());
        keyed_pass(&mut store)?;
        hidden = if job.world == 1 {
            Some(Volume::open(&mut store, DOMAIN, 2, SECRET_HIDDEN)?)
        } else {
            None
        };
    }
    // Last day, framed by Sa (morning, after the previous pass) and Sb
    // (evening, before the final pass).
    let sa = store.inner.as_bytes().to_vec();
    one_day(
        &mut store,
        &mut rng,
        lam,
        w_h,
        msg_bytes,
        job.split,
        hidden.as_mut(),
    )?;
    drop(hidden.take());
    let sb = store.inner.as_bytes().to_vec();

    // Final pass: complete, or cut by a simulated power loss then recovered.
    let mut interrupted_at: Option<u64> = None;
    if interrupt {
        let n_writes = pass_write_count(&sb, &header)?;
        let cut = rng.gen_range(1..n_writes);
        let mut fuse = Fuse {
            inner: &mut store,
            writes_left: cut,
        };
        let mut last_committed = 0u64;
        let res = bordercrypt::reset_scrub_from(
            &mut fuse,
            DOMAIN,
            &[(0, SECRET_DECOY), (1, SECRET_DECOY2)],
            0,
            |committed| last_committed = committed,
        );
        if res.is_ok() {
            // The cut landed after the last write: the pass completed.
            interrupted_at = Some(T);
        } else {
            recover_container(&mut store)?;
            interrupted_at = Some(last_committed);
        }
    } else {
        keyed_pass(&mut store)?;
    }

    // Attacker material and the four pairs.
    let sk = Volume::open(&mut store, DOMAIN, 0, SECRET_DECOY)?
        .lattice_secret_key()
        .clone();
    let s2: &[u8] = store.inner.as_bytes();
    let pk_off = header.pk_offset(0) as usize;
    let pk0 = public_key_from_bytes(&s2[pk_off..pk_off + PQ_PK_BYTES])?;
    let energy = packet_energy(
        &sk,
        &pk0,
        block_slice(&s1, &header, 0, META_STRIPES),
        CAL_SAMPLES,
    )
    .ok_or("calibration block malformed")?;
    // The hidden pattern of the whole trip and of the last day alone.
    let pat_all = hidden_pattern(frontier, job.prefill, msg_bytes, w_total);
    let written_before_last =
        job.prefill + bytes_per_append * (w_day as u64) * (u64::from(days) - 1);
    let pat_last = hidden_pattern(frontier, written_before_last, msg_bytes, w_day);

    let mut lines = Vec::new();
    let mut emit = |pair: &str,
                    a: &[u8],
                    b: &[u8],
                    w: usize,
                    pattern: &[(usize, u32)]|
     -> Result<(), BoxError> {
        let st = attack_pair(a, b, &header, &sk, energy, pattern)?;
        lines.push(pair_line(job, pair, w, pattern, &st, interrupted_at, days));
        Ok(())
    };
    emit("S1-S2", &s1, s2, w_total, &pat_all)?;
    emit("S1-Sb", &s1, &sb, w_total, &pat_all)?;
    emit("Sa-Sb", &sa, &sb, w_day, &pat_last)?;
    emit("Sa-S2", &sa, s2, w_day, &pat_last)?;

    let _ = t0;
    Ok(TrialOutput {
        line: lines.join("\n"),
        pairs: Vec::new(),
    })
}

// ---------------------------------------------------------------------------
// Driver
// ---------------------------------------------------------------------------

fn main() -> Result<(), BoxError> {
    let cfg = parse_args();
    let jobs = Arc::new(build_jobs(&cfg));
    if jobs.is_empty() {
        eprintln!("nothing to do");
        return Ok(());
    }
    std::fs::create_dir_all(&cfg.out_dir)?;
    let trials_path = format!("{}/attack_trials.jsonl", cfg.out_dir);
    let pairs_path = format!("{}/attack_pairs.csv", cfg.out_dir);
    let open = |path: &str| -> std::io::Result<File> {
        if cfg.append {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
        } else {
            File::create(path)
        }
    };
    let trials_file = BufWriter::new(open(&trials_path)?);
    let mut pairs_file = BufWriter::new(open(&pairs_path)?);
    if pairs_file.get_ref().metadata()?.len() == 0 {
        writeln!(pairs_file, "src,world,lambda,W,demo,stripe,r_true,r_hat")?;
    }
    let out = Arc::new(Mutex::new((trials_file, pairs_file)));
    eprintln!(
        "attack: {} trials on {} threads (n_slots={N_SLOTS}, T={T}); writing {} and {}",
        jobs.len(),
        cfg.threads,
        trials_path,
        pairs_path
    );

    // Freshly formatted base images (T stripes of filler under throwaway
    // keys, canonical clean journal). Each trial starts from a private byte
    // copy of one of them and activates its own sessions with fresh keys;
    // no measured statistic depends on the format-time randomness (the set
    // channel sees only the interval's rewrites; the age channel subtracts
    // the pre-interval noise). Formatting is kept out of the worker threads:
    // it costs 4·T encryptions per image, and pq-rerand's batch API drives a
    // shared rayon pool whose work-stealing recursion overflows its worker
    // stacks when many threads format at once.
    let t_fmt = Instant::now();
    let mut bases: Vec<Arc<Vec<u8>>> = Vec::with_capacity(cfg.base_images);
    for _ in 0..cfg.base_images {
        let mut st = MemoryStorage::new();
        format(&mut st, &FormatOptions::new(N_SLOTS, T - META_STRIPES))?;
        bases.push(Arc::new(st.into_bytes()));
    }
    eprintln!(
        "formatted {} base images ({} MiB each) in {:.1}s",
        bases.len(),
        bases[0].len() >> 20,
        t_fmt.elapsed().as_secs_f64()
    );

    let next = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(AtomicUsize::new(0));
    let failed = Arc::new(AtomicUsize::new(0));
    let start = Instant::now();
    let (cfg_days, cfg_interrupt) = (cfg.days, cfg.interrupt);
    let mut handles = Vec::new();
    for t in 0..cfg.threads {
        let base = Arc::clone(&bases[t % bases.len()]);
        let jobs = Arc::clone(&jobs);
        let next = Arc::clone(&next);
        let done = Arc::clone(&done);
        let failed = Arc::clone(&failed);
        let out = Arc::clone(&out);
        let handle = std::thread::Builder::new()
            .stack_size(64 << 20) // pq-rerand uses large stack frames
            .spawn(move || loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                if i >= jobs.len() {
                    break;
                }
                let job = jobs[i];
                let result = if job.scenario {
                    run_scenario_trial(&job, &base, cfg_days, cfg_interrupt)
                } else {
                    run_trial(&job, &base)
                };
                match result {
                    Ok(res) => {
                        let mut g = out.lock().expect("output lock");
                        let _ = writeln!(g.0, "{}", res.line);
                        for p in &res.pairs {
                            let _ = writeln!(g.1, "{p}");
                        }
                        let _ = g.0.flush();
                        let _ = g.1.flush();
                    }
                    Err(e) => {
                        failed.fetch_add(1, Ordering::SeqCst);
                        eprintln!("trial failed ({job:?}): {e}");
                    }
                }
                let n = done.fetch_add(1, Ordering::SeqCst) + 1;
                let elapsed = start.elapsed().as_secs_f64();
                let eta = elapsed / n as f64 * (jobs.len() - n) as f64;
                eprintln!(
                    "[{n}/{}] world={} lambda={} W={} demo={} trial={} | {:.0}s elapsed, ETA {:.0}s",
                    jobs.len(),
                    job.world,
                    job.lambda,
                    job.w,
                    job.demo.name(),
                    job.trial,
                    elapsed,
                    eta
                );
            })?;
        handles.push(handle);
    }
    for h in handles {
        h.join().map_err(|_| "worker thread panicked")?;
    }
    {
        let mut g = out.lock().expect("output lock");
        g.0.flush()?;
        g.1.flush()?;
    }
    let nf = failed.load(Ordering::SeqCst);
    eprintln!(
        "done: {} trials ({} failed) in {:.1}s",
        jobs.len(),
        nf,
        start.elapsed().as_secs_f64()
    );
    if nf > 0 {
        return Err(format!("{nf} trials failed").into());
    }
    Ok(())
}
