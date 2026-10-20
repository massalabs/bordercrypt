# Revision plan after the USENIX Security reviews

Source: `usenix_review.md` (reviews #2262A and #2262B, both "weak reject",
both "some familiarity"). Paper: `paper/bordercrypt.tex` at `91d994f`.

## 1. Triage

Neither reviewer disputes the idea, the construction, or the measurements.
Reviewer A's objections are entirely about exposition and theorem precision;
Reviewer B's are one genuine technical gap in Theorem 1, one modelling
inconsistency, and one missing experiment. Everything is fixable without
changing the design. Ranked by how much it would move a decision:

| # | Issue | Source | Verdict | Cost |
|---|-------|--------|---------|------|
| 1 | Theorem 1 is stronger than its proof: disclosed blocks' noise depends on hidden history | B-reject 1, B-Q1 | **Valid, must fix** (new lemma + term) | 1 day proof, ~0.4 col |
| 2 | Theorem/lemma statements imprecise; Thm 2 mixes definition, theorem, and remarks; concrete-vs-asymptotic confusion | A-reject 2, A-Q1/Q2 | Valid as exposition; the math is fine | 1 day, ~0 net space |
| 3 | No abstract-level presentation; jargon undefined (AAD, flood packet, "Cover") | A-reject 1, A-feedback | Valid | 1–2 days, +1 col paid by cuts |
| 4 | §5.3 unreadable: "residual channel" undefined, Poisson unmotivated | A-reject 3, A-Q3 | Valid | 0.5 day, +0.1 col |
| 5 | Exact-count oracle vs. noisy age estimate used inconsistently | B-reject 2 | Partially valid; needs one convention + recomputed age rows | 1 day (scripts) |
| 6 | Deniability between keyed resets is computed, never measured; interrupted reset unaddressed | B-reject 3, B-Q2 | Valid | 3–5 days (attack tool + experiment) |
| 7 | Abstract hard to follow | B-feedback | Valid | 0.5 day |

## 2. Point-by-point: what the reviewer says, what the paper actually does, what to change

### 2.1 Theorem 1 gap (B-reject 1, B-Q1) — the one real technical problem

**What the paper claims.** Thm 1 (l. 587–599): for any two assignments of the
undisclosed slots, a single at-rest image is indistinguishable with advantage
`≤ nT·ε_IND$ + U·ε_SIV$`. §3 item 3 (l. 353–363) and §4.1 (l. 430–433) assert
that flooding makes touched and untouched blocks indistinguishable "to a key
holder in a single image", but as a resolution argument (`√(2/N)·κ_f ≈ 2×10^7`),
not as a term in the theorem.

**Why the reviewer is right.** The proof (App. B.3) hybridises only
*undisclosed* keyslots and blocks; disclosed blocks are kept "real". But a
disclosed block at stripe `b` has recovered-noise variance `∝ κ_f + 1 + r_b`,
where `r_b` counts *every* re-randomisation since its last fresh encryption —
including those caused by a hidden session writing stripe `b`. So in world
`W_0` (no hidden session) `r_b = cover_b`, in `W_1` `r_b = cover_b + hidden_b`.
The two single-image distributions differ, and nothing in the bound charges
for it. The claim is still true in substance (the difference is statistically
tiny), but the theorem needs the term and the proof needs the step.

**Fix.**

1. Add **Lemma 2 (Flooding closeness)**, information-theoretic: for a disclosed
   block whose age is `r` in one world and `r+Δ` in the other, the TV between
   the two recovered-noise laws is at most `c·Δ/(κ_f + r)` with
   `c = √(N/8) ≈ 22.6` (Gaussian approximation; per-coordinate KL of two
   centred Gaussians with variance ratio `1+δ` is `≈ δ²/4`, Pinsker over `N`
   coordinates). Across all disclosed blocks KL adds, giving
   `ε_age(ΔH) ≤ √(N/8)·√(Σ_b Δ_b²)/κ_f ≈ 2.6×10⁻⁸·√(Σ_b Δ_b²)`.
   Two things to pin down against the pq-rerand paper's Lemma 4.1: the
   effective per-packet width `τ` (the re-randomisation packet is
   `e₂' + r'·e_pk − e₁'·s`, not a bare `σ` sample), and whether to state it
   via the Gaussian approximation or directly with a Rényi-divergence bound on
   discrete Gaussians (the standard tool in lattice noise-flooding
   analyses). Either way the constant is what matters, not the method.
2. **Restate Thm 1** with the extra term and an explicit history restriction:
   `Adv ≤ nT·ε_IND$ + U·ε_SIV$ + ε_age(ΔH)`, where `ΔH` is the per-disclosed-
   block age difference the two worlds induce and the bound holds for any
   history with `max_b r_b ≪ κ_f` (e.g. `r_b ≤ 10⁷`, decades of cover).
3. **Give the worked number** so the "no tuning required" story survives
   honestly. For an append workload the term is dominated by the two
   metadata stripes (an idle decoy's metadata blocks accumulate `Δ ≈ W/2`
   each): `Σ Δ² ≈ W + W²/2`. `W = 10⁴` hidden appends ⇒ `ε_age < 2×10⁻⁴`;
   `W = 10⁵` ⇒ `< 2×10⁻³`. The term depends on geometry and `κ_f`, never on
   cover, which is what the paper wanted to say all along.
4. Note that `ε_age` is **information-theoretic** (unbounded adversary), so it
   composes with the QPT terms trivially; this is a selling point, say it.
5. **Reconcile §3 item 3**: the `2×10⁷` resolution figure is one block's
   variance-estimator std; replace with a forward reference to Lemma 2 (which
   is the rigorous, multi-block version of the same observation).
6. **Rewrite every "parameter-free" sentence**: abstract l. 79–81, intro
   l. 228–230, §5.1 l. 626–630, conclusion. New phrasing: "up to a statistical
   flooding term below 10⁻³ for any realistic history, fixed by geometry and
   the flood width, with no cover or tuning parameter".
7. Game `G¹` (App. B.1): drop the implicit "same ages" assumption; the two
   worlds may induce different disclosed ages and the bound is a function of
   `ΔH`.

### 2.2 Theorem precision and structure (A-reject 2, A-Q1, A-Q2)

**Lemma 1 "fixed key sizes vs computational indistinguishability".** The
reviewer did not recognise concrete-security style (Bellare–Rogaway: fixed
parameters, explicit advantage bounds, no asymptotics). The paper never says
it is using it, and mixes "computationally indistinguishable" with explicit
`ε`'s. Fix: a 5-line **"Conventions"** paragraph at the top of §5: all
statements are concrete; "`ε`-indistinguishable" means every QPT adversary's
advantage is `≤ ε`; asymptotic statements follow by parametrising; the four
assumptions (A-IND$, A-Unl, A-Age, A-Sym) listed in one sentence each with
their `ε`. Rephrase Lemma 1's conclusion as "is `ε_SIV$`-close to
`16+|C|` uniform bytes".

**Theorem 2 "spans two paragraphs; what is the conditioning event".** The
statement (l. 638–668) contains the theorem, two remarks about estimators,
and the per-block-vs-per-stripe explanation. The game `G^k_L` that gives
"conditioned on these" its meaning lives in App. B.1 (l. 1691–1708). Fix,
in the main body:

- **Definition (leakage profile `L`)**: for `k` at-rest images, `L` = (public
  geometry; disclosed secrets and transcripts; per interval the changed-stripe
  set `C_j`; per disclosed block its re-randomisation age `r_{i,b}` at each
  snapshot). ~6 lines.
- **Definition (game `G^k_L`)**: two worlds inducing the same `L`; adversary
  gets all `k` images of one. ~4 lines, moved up from App. B.1.
- **Theorem 2**: there is a simulator from `L` alone; bound
  `U·ε_SIV$ + nT·ε_IND$ + (Σ_j c_j u)·ε_unl`. Five lines, nothing else.
- **Corollary**: anything not a function of `L` — writer identity,
  genuine-vs-cover, content — is hidden for any `k`. This *is* the sentence
  the reviewer could not parse, now with the event named.
- Move the estimator remarks (common-ancestor, per-block-not-per-stripe)
  into a plain paragraph after the corollary.

Net space ≈ 0 (the appendix text moves up; the theorem shrinks).

### 2.3 Abstract-level presentation and jargon (A-reject 1, A-feedback, B-feedback)

Currently: Intro (2.3 cols, dense) → Threat model → pq-rerand background →
"Decision 1/2/3" → durability → analysis. A reader meets "stripe", "slot",
"cover block", "cover tick", "flood packet", "AAD", "disclosed", "age",
"frontier", "residual channel", `H_0/H_1`, "position-oblivious" with no
place that defines them together. "Cover" has two meanings (format-time
filler ciphertexts, l. 424–425; background refresh operations, l. 449–454),
which is almost certainly why Reviewer A capitalised it as if it were a
component.

**Fix: new §2 "Overview" (~1 col), before the threat model**, written for
a systems reader with no lattice background:

1. *The object*: an `n×T` grid of 64 KiB cells, every cell random-looking.
   Row = session, column = stripe.
2. *The one operation*: writing one cell rewrites its whole column: the
   writer's cell gets new ciphertext, every other cell gets a keyless
   "refresh" that changes every byte but not the content. Two snapshots show
   which columns changed, nothing else.
3. *The one trick that makes it cheap*: the refresh needs only the public
   key (public re-randomisation), so nobody has to be logged in.
4. *The two knobs*: cover ticks (refresh random columns so hidden columns
   hide among them) and the keyed reset (re-encrypt everything you own, so
   even a coerced key reveals no history).
5. *What is proven, in one sentence each*: one image → nothing; many
   images → only "which columns, how often", never who or what.
6. A **terminology table** (10 rows): session/slot, stripe, filler block,
   cover tick, re-randomisation, flood packet (in words: a large one-time
   noise term added at encryption so the tiny per-refresh increments are
   swamped), age, disclosed/undisclosed, residual channel, frontier.

Then: rename format-time "cover blocks" to **filler blocks** everywhere
(l. 424, 504, 510, 1606, 1608, 1827 and the README/tests if the term is
user-facing there); keep "cover tick/traffic" for the operation. Expand
"AAD (associated data)" at l. 473. Move §3 (pq-rerand) *after* the overview
and shorten it to the four properties plus one line of parameters; the
security-estimate sentence can go to a footnote.

**Abstract** (B found it hard): cut to ~150 words, lead with the mechanism
in the grid language above, one sentence per theorem, one sentence of
numbers. Drop "a public-key capability symmetric cryptography cannot
provide" and the FY-2025 statistic from the abstract (keep it in the intro).

### 2.4 §5.3 readability (A-reject 3, A-Q3)

- Define **residual channel** at its first use (l. 559–560): "the components
  of `L` in Thm 2, i.e. what an adversary can still learn after the theorem
  has taken away attribution and content: the changed-stripe *set* (anyone)
  and the per-block *age* (key holder)". One sentence, plus the same words in
  the §2 overview.
- **Why Poisson** (l. 718): say that cover ticks are scheduled by the
  application from a memoryless timer so that the *number* of ticks carries no
  information about activity; a Poisson count is what that timer produces,
  and it also makes the data/metadata occupancies conditionally independent,
  which is what makes the law closed-form. Add the robustness remark the
  script already supports: with a deterministic count `R = λ` the marginals
  are the same binomials and the TVs move by `< 0.005`.
- Open §5.3 with a two-line **road map**: outsider/set → counts, then
  positions; key holder/age → metadata-sum attack, then the full vector; then
  the two erasers (scrub, keyed reset). Reviewer A got lost because the
  section currently starts with the Occ(·) formula.
- Move the dense numeric walkthrough at l. 762–780 into a small table
  (`W`, `λ`, count adv., position adv. uniform prior, position adv.
  frontier-informed) and keep two sentences of prose.

### 2.5 Oracle vs. estimate consistency (B-reject 2)

**What the paper does.** Thm 2 grants the *exact* age (l. 659–662,
"conservatively reveal the exact ages in all cases"); §5.3 computes every
key-holder attack and budget against exact counts; §3 and App. B.4 describe
the real estimator as "high-resolution" with relative std `√(2/N) ≈ 0.022`.
That is internally consistent as an *upper bound on leakage* but the paper
never says so in one place, and the "age" rows of Table 5 (65k–6.5M ticks,
up to 9.3 TiB) are computed for an oracle the real adversary does not have.

**How much it matters** (back-of-envelope, to be computed exactly in
`simulate_deniability.py`): with the real estimator `r̂ = r + N(0,(0.022r)²)`,
the per-stripe background at mean `m = λ/T_d` has variance `m + 4.8×10⁻⁴m²`
instead of `m`. The age-channel budget becomes the root of
`m + 4.8×10⁻⁴m² = 64W` (for α = 0.05): `W=1`: unchanged (≈63k); `W=10`:
≈ 0.8×; `W=100`: `λ ≈ 2.8M` instead of 6.5M (≈ 0.43×). So the oracle
overstates the cover needed by at most ≈ 2.3× in the table's range — the
conclusion ("cover is never the economical tool against a key holder;
reset is") is unchanged.

**Fix.**
- One **"Modelling convention"** paragraph at the start of the key-holder
  part of §5.3: theorems and all budgets use the exact-count oracle (upper
  bound on leakage, so every budget is sufficient); the real estimator has
  relative std 0.022 and is strictly weaker; we report it where it changes a
  number.
- Add an "age (estimator)" row or column to Table 5 with the recomputed
  budgets, and a sentence that the correction is ≤ 2.3× at `W = 100`.
- Make the intro/§3/§5 vocabulary uniform: "age estimate" for what the
  attacker computes, "age" for the oracle quantity in `L`.

### 2.6 Measuring deniability between resets; interrupted reset (B-reject 3, B-Q2)

**What the paper has.** All deniability figures (Table 3, Fig. 3, Table 5)
are exact TVs from scripts. Nothing is measured on real images: no
implemented attack, no check that the age estimator behaves as modelled on
real pq-rerand ciphertexts, no end-to-end scenario. The reset-interruption
case is covered by the fault-injection sweep (App. C) for *correctness*, but
its *deniability* consequence is never stated. The reviewer's question "what
protection remains between routine keyed resets" is answered only implicitly
(§5.3 last paragraphs, §6 "Cost of the statistical guarantee").

**Fix A — empirical validation of the leakage model (new §6 paragraph +
one figure).** Build the attacks the theorems say are optimal and run them
on real containers:

1. `examples/attack.rs` (or a test): (a) outsider — diff two images, output
   the changed-stripe set, run the count test and the all-changed-window
   scan; (b) key holder — given a decoy secret, decrypt its blocks in both
   images and compute `‖ν(C')−ν(C)‖²/(τ²N)` per block. This needs a noise
   extraction helper: `pq_rerand::decrypt_slot` returns only the message, so
   either expose `recover_noise` upstream or reimplement the `q₂`-limb lift in
   the tool (≈30 lines; the README of pq-rerand documents the trick).
2. Experiment: for `W ∈ {1,10,100}` and `λ` on the Table 3 grid, generate
   `H_0`/`H_1` container pairs (crate on `MemoryStorage`, few hundred
   trials), run both attacks, report empirical advantage with confidence
   intervals next to the analytical TV. They should coincide; if the age
   estimator's measured std is `0.022r` the oracle-vs-estimator discussion of
   §2.5 is validated on real ciphertexts.
3. Also run the attacks across a `reset_scrub` and across a `scrub`:
   measured advantage 0 for the age attack after reset, unchanged after
   scrub (Props. 1–2 demonstrated, not just stated).

This is the single most convincing addition for a reviewer who writes
"doesn't thoroughly measure": the leakage profile becomes something the
reader can reproduce with a tool, not a formula.

**Fix B — "between resets" analysis, explicit (new §5.4 "Operating
envelope", ~0.5 col, replacing the scattered guidance).** A timeline with
entry image `S_1`, hidden activity, optional reset, image `S_2`
(exit or surprise):

| Situation | Outsider (set) | Key holder (age) | Attribution/content |
|---|---|---|---|
| Reset completed between `S_1`,`S_2` | 0 | 0 | hidden (Thm 2) |
| No reset, cover `λ` | `≤ 1 − p^{W_tot}` (closed form) | masked only for light `W` (Table 5) | hidden |
| Reset interrupted after prefix `[0,p)` | all `T` changed ⇒ 0 for the set | 0 on `[0,p)`, full age channel on `[p,T)`; partial pass visible | hidden |
| Continuous snapshotter | → 1 | → 1 | hidden |

Then the operational recommendation the reviewer is asking for: make the
routine reset **daily while charging**, not weekly. Cost from Table 2:
≈12 s and 0.75 GiB per pass on the slowest phone, ≈270 GiB/year, negligible
against UFS endurance. The exposure to a coerced key holder then becomes
"hidden activity since the last charge", a quantity the app can show the
user. Weekly was chosen in the text (l. 893–896) for the behavioural
argument; daily keeps that argument (still routine, still no on-demand
button) and shrinks the window ~7×.

**Fix C — interrupted reset, code side.** Confirm in `src/container.rs`
what a crash leaves (batches are all-or-nothing; the sweep in App. C covers
`reset_scrub`). Add a `resume_from` / idempotent re-run so the app completes
the pass at the next opportunity, add that case to the fault-injection
sweep's contract list (App. C), and state the deniability consequence in the
table above. Small.

### 2.7 Things the reviewers did not raise but will on resubmission

- **Space.** USENIX body limit is 13 pages and the current body is already
  at it (commit `6e5e32e` "fit body in 13 pages"). §2 Overview (+1 col),
  Lemma 2 (+0.4), §5.4 envelope (+0.5), validation paragraph + figure (+0.6)
  need ≈ 2.5 cols. Pay with: contributions list l. 210–275 (cut to half),
  "The leakage profile is forced" paragraph l. 692–700 (fold into one
  sentence), cost-model paragraph l. 1079–1104 (move to App.), §5.3 numeric
  walkthrough → table (§2.4), related-work prose that repeats Table 6
  (l. 1270–1288 can go), pq-rerand security-estimate sentence → footnote.
- **Reviewer expertise.** Both reviewers had "some familiarity"; the paper
  was not read by a PD-storage expert. The §2 overview and the terminology
  table are also what gets the paper assigned sensibly. PoPETs (where
  DataLair, PD-DM, INFUSE and the SoK appeared) is the venue whose reviewers
  know this literature; worth considering alongside the next USENIX cycle.
- **Author-response questions as a checklist.** The revised text must
  answer each in place: A-Q1 → §5 conventions paragraph; A-Q2 → Definition
  + Thm 2 + Corollary; A-Q3 → first sentence of §5.3; B-Q1 → Lemma 2 and the
  restated Thm 1; B-Q2 → §5.4 table and the daily-reset recommendation.

## 3. Execution order

1. **Lemma 2 + Thm 1 restatement** (§2.1). Do first; it changes sentences in
   the abstract, intro, §3, §4.1, §5.1, conclusion, README.
2. **§5 restructure** (§2.2) and **§5.3 definitions/road map** (§2.4).
3. **Attack tool + validation experiment** (§2.6 A, C). Start in parallel
   with 1–2; it is the long pole and produces the new figure.
4. **Recompute age budgets with the estimator model** (§2.5) — a script
   change; feeds Table 5 and the validation figure.
5. **§2 Overview, terminology, rename filler blocks, abstract** (§2.3).
   Last, because the vocabulary must match the final §5.
6. **§5.4 operating envelope + daily reset** (§2.6 B) and the space cuts
   (§2.7); rebuild; check 13 pages.
7. Final pass: reread as Reviewer A (no undefined term before its
   definition) and as Reviewer B (every statistical claim has a term in a
   theorem or a number in a table).
