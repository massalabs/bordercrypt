# bordercrypt

**The first plausibly deniable storage that survives repeated device imaging,
stays deniable against quantum adversaries, and runs at full messaging speed
on an ordinary phone — in pure software, over any byte store.**

One `bordercrypt` container holds several independent, secret-protected
*sessions*. Each session looks and behaves like an ordinary growable file
(read / write / seek, durable on every write). To anyone who images the
storage — repeatedly, and even after coercing you into opening the sessions
you admit to — the container never reveals *who wrote what or any content*
of hidden sessions. What remains is the one signal every storage system
leaks unless it rewrites itself completely on every write: *how much*
changed between two images. The recommended deployment handles it in two
parts: cheap background cover hides light activity while the device is in
use, exactly as in other multi-snapshot schemes, and a keyed pass while
charging (6–18 s; daily in the paper's deployment, or on demand before a
border) erases the activity map, so that two images separated by a
completed pass reveal nothing beyond two small explicit terms
(see [Security](#security-exactly-what-you-get-and-what-you-dont)). The
cryptography underneath is lattice-based
([pq-rerand](https://github.com/massalabs/pq-rerand), Ring-LWE). The
public-key operation the design needs, re-randomizing a block without its
key, therefore costs no post-quantum security — unlike a Diffie–Hellman
construction.

Measured on real phones in Google's device farms (fully durable writes — every
call fsync'd — and power-loss atomic through the built-in shadow journal,
including its canonical cleanup — the exact shipped protocol):

| | iPhone 16 Pro | Galaxy S24 | iPhone SE 3 | Pixel 8 | Galaxy A53 (2022 mid-range) |
|---|---|---|---|---|---|
| Deniable 1 KiB message append | 29.0 ms | 18.7 ms | 59.1 ms | 32.4 ms | 32.4 ms |
| Sustained messenger rate | 34 msg/s | 54 msg/s | 16 msg/s | 31 msg/s | 30 msg/s |
| Bulk write / read | 2.8 / 31 MiB/s | 2.7 / 22 MiB/s | 1.3 / 21 MiB/s | 1.2 / 15 MiB/s | 1.1 / 12 MiB/s |

That is fast enough for a WhatsApp-scale session log *and* for a
VeraCrypt-style personal document vault — on both major mobile platforms and
on desktops (89 msg/s, 4.0/50 MiB/s on a Ryzen 7 260). Full data below.

> **Status: research-grade, not yet externally audited.** The design and
> implementation are complete and heavily tested, but **do not use it to
> protect real people yet** — a third-party audit of `bordercrypt` is
> pending. See [Security: exactly what you get](#security-exactly-what-you-get-and-what-you-dont).

## Why it exists

Encryption alone does not help a traveler compelled to unlock their device:
an opaque encrypted blob is itself the thing that invites coercion. Deniable
storage lets you reveal decoy sessions while denying that anything else
exists. The hard part is surviving **more than one snapshot** — the
entry-and-exit border model — which defeats essentially every deployed
deniable volume (TrueCrypt/VeraCrypt hidden volumes, StegFS, Shufflecake, …).
Schemes that do survive multiple snapshots have so far paid with ORAM-scale
write amplification, lock-in to a specific flash translation layer, or
classical (quantum-breakable) assumptions. `bordercrypt` is designed and
analyzed specifically for the repeated-snapshot adversary, in pure software,
over any storage medium, at a cost a phone does not notice.

## The 60-second tour

```rust
use bordercrypt::{format, create_session, FormatOptions, MemoryStorage, Volume};
use std::io::{Read, Seek, SeekFrom, Write};

// A base domain separator. It namespaces every key derivation and AAD to
// your application, so identical secrets in different apps yield unrelated
// containers. Any stable byte string works; pick one and never change it.
const DOMAIN: &[u8] = b"com.example.myapp.vault";

// Unlock secrets are HIGH-ENTROPY bytes (>= 32 recommended), not passwords.
// Derive them yourself, e.g. Argon2id(password, salt = container_info(store).salt).
// The library deliberately has no password policy baked into the format.
let decoy_secret  = [0x11u8; 32]; // the session you would reveal under pressure
let hidden_secret = [0x22u8; 32]; // the session whose existence you deny

// Any backing store implementing the 5-method `Storage` trait works.
// `MemoryStorage` = RAM (this demo); `std::fs::File` = durable disk storage;
// `StdIoStorage` wraps any Read+Write+Seek. Or implement the trait yourself
// (mmap, raw partition, IndexedDB shim, network block device, ...).
let mut store = MemoryStorage::new();

// ONE-TIME SETUP — do this in private (management operations are visible
// across before/after snapshots; see "Operational guidance").
//
// FormatOptions::new(n_slots, capacity_blocks):
//   n_slots = 4      -> the deniability set: 4 identical slots, real or dummy,
//                       indistinguishable by construction. Write cost scales
//                       with n_slots (4-5 is the mobile sweet spot).
//   capacity = 1024  -> each session holds up to 1024 blocks x 15 840 B
//                       (≈15.5 MiB of payload); the container occupies
//                       ≈257 MiB. All slots always occupy identical space.
//   .growable(true)  -> allow growing capacity later, in coarse chunks
//                       (growth changes the public container size — a
//                       management event; fixed-size containers never do).
format(&mut store, &FormatOptions::new(4, 1024).growable(true)).unwrap();

// Activate two of the four slots. The other two remain dummies — and nothing
// on disk distinguishes a dummy from a session you simply did not reveal.
// Arguments: (store, domain, slot_index 0..n_slots, unlock_secret).
create_session(&mut store, DOMAIN, 0, &decoy_secret).unwrap();
create_session(&mut store, DOMAIN, 2, &hidden_secret).unwrap();

// DAILY USE — the deniable steady state.
// Volume::open unlocks one session by (slot, secret). A wrong secret, a
// dummy slot, and a corrupted keyslot all fail with the same generic error:
// there is deliberately no oracle telling an examiner "this slot is real".
let mut vol = Volume::open(&mut store, DOMAIN, 2, &hidden_secret).unwrap();

// An unlocked session is an ordinary file. Writes are DURABLE when the call
// returns (the store is flushed) and POWER-LOSS ATOMIC: every stripe rewrite
// commits through a built-in shadow journal (shadow + descriptor + fsync,
// home + fsync, then a two-step cleanup — scrub + fsync, fixed clean
// descriptor + fsync), and appends commit their data and length record in
// one atomic journal commit. Recovery runs automatically on open — a torn
// write can never damage this session OR the other sessions sharing its
// stripes, on any backing store. Under the hood, writing a block rewrites
// its whole "stripe": your fresh ciphertext plus a public re-randomization
// of the other 3 slots' blocks at the same offset — so all 4 slots change
// together and none can be singled out as the writer.
let mut file = vol.as_file(&mut store);
file.write_all(b"the real notes").unwrap();
file.seek(SeekFrom::Start(4)).unwrap();
let mut word = [0u8; 4];
file.read_exact(&mut word).unwrap();
assert_eq!(&word, b"real");

// COVER TRAFFIC — call this from a timer / on app-open / on message receipt.
// Each tick is APPEND-SHAPED: it re-randomizes one random data stripe AND one
// metadata stripe, so it is indistinguishable from a genuine message append
// (this also stops a coerced key holder from isolating hidden appends via the
// metadata stripes). Across snapshots, genuine writes hide among cover ticks;
// the more ticks, the closer the adversary's advantage gets to zero.
bordercrypt::cover_tick(&mut store).unwrap();

// DAILY PASS — run once a day while charging (6–18 s at T = 1024).
// `scrub` re-randomizes every stripe once: an OUTSIDER comparing two
// images then sees every stripe changed (zero information).
bordercrypt::scrub(&mut store).unwrap();

// A coerced holder of a DISCLOSED session's key, comparing two images, can
// additionally read per-stripe rewrite *counts* (never who/what — just how
// much activity). `reset_scrub`, given your own secrets, freshly re-encrypts
// your sessions so no count history survives — closing that channel too.
// This is the pass the deployment runs daily; `scrub` is the keyless form.
bordercrypt::reset_scrub(&mut store, DOMAIN, &[(2, &hidden_secret)]).unwrap();
```

Run the complete file-backed demo (decoy + hidden sessions, reopen,
cover, scrub):

```sh
cargo run --release --example vault
```

## Security: exactly what you get (and what you don't)

Formal statements, proofs, and the quantified residual channel are in the
accompanying paper ([`paper/`](paper)). In plain
words:

**Guaranteed (reductions to Ring-LWE via pq-rerand):**

- **One snapshot leaks nothing (computationally).** Every block of every
  slot is indistinguishable from uniform random bytes; all slots occupy
  identical space by construction; dummies are filled with the same
  re-randomizable ciphertexts as live slots. Whether *any* hidden session
  exists is hidden regardless of tuning parameters, up to one explicit
  statistical term: a disclosed (decoy) block's decryption noise grows by a
  tiny increment each time hidden writes refresh its stripe, and the paper's
  flooding lemma bounds what that reveals at ≈4.6×10⁻⁸·√ΣΔ² (below 10⁻³ for
  up to ~21,000 hidden appends since the decoy's blocks were last freshly
  encrypted; `paper/experiments/flooding_term.py`).
- **Any number of snapshots leak at most a coarse activity map.** Comparing
  images, an *outsider* sees only *which stripes changed* between each pair,
  and a coerced holder of a *disclosed* session's key additionally *how many
  times each* (the noise-flood packet cancels under snapshot subtraction, so
  a key holder can count re-randomizations). Provably nothing beyond what
  those two things imply, jointly across all snapshots: not any content,
  and not which hidden session changed a stripe or whether a rewrite was a
  genuine write or a cover tick, except to the extent the changed stripes
  and the counts themselves imply it (with a single hidden session, for
  instance, a hidden rewrite is that session's). This is *bounded* leakage,
  not *zero* leakage: how distinguishable two activity patterns actually are
  is the subject of the residual-channel analysis below, not of the theorem.
- **The activity map is yours to erase.** Cover ticks make hidden writes
  statistically indistinguishable from ambient noise; the spec gives exact
  budgets for both channels (the outsider set channel: advantage ≤ 0.05 at
  a few thousand ticks between snapshots for `T = 1024`; the disclosed-key
  count channel needs more cover as hidden write volume grows, and against a
  coerced key holder cover alone only masks *light* activity — heavy
  activity shows as volume, as in every scheme that does not rewrite its
  whole store per write). Letting each hidden write *replace* the next
  scheduled cover tick instead of adding to it ("budgeted cover") makes
  the total-count attacks blind as long as hidden writes stay below the tick
  count; the paper computes this exactly. `scrub` zeroes the outsider
  channel and `reset_scrub` (with your own secrets) additionally zeroes
  the count channel, for every pair of images that straddles a completed
  pass — see the operational guidance below. The attacks are implemented
  (`cargo run --release --features forensics --example attack`) and
  validated on real container images against the analytical model,
  including budgeted cover, the single-image case, and a three-day run of
  the recommended deployment with the last pass completed or interrupted.
- **Post-quantum.** All of the above reduces to the IND$ security and
  unlinkable re-randomization of `pq-rerand` (Ring-LWE, targeting ≈128-bit
  classical / post-quantum core-SVP hardness), plus standard symmetric
  primitives (AES-256-SIV, HKDF-SHA256). No DDH/RSA anywhere. Prior
  deniable storage uses symmetric cryptography, which is not
  quantum-vulnerable either; what is new here is a post-quantum
  *public-key* operation (re-randomization without the key), which
  symmetric primitives cannot provide.
- **No unlock oracle.** Wrong secret, wrong domain, dummy slot, and corrupt
  keyslot collapse into one indistinguishable error.
- **Why re-randomization, not symmetric encryption?** A symmetric design
  with this fixed layout would have to re-encrypt every block of a stripe on
  each write, which needs *every* live session's key (a block it cannot
  decrypt it cannot refresh) — so the hidden key would be in memory whenever
  the decoy is in use, and cover could not run in the background without it.
  Public re-randomization refreshes a block with its public key alone: a
  write needs only the writer's key, a cover tick needs none, and a session
  can be carried whose key its carrier does not have. That is what the 4×
  storage, the ~1 ms/block lattice cost, and the key holder's age channel
  pay for (the paper's Table 5 compares the two at a matched privacy
  target).
- **Crash atomicity on any backing store.** Every mutation commits through
  a shadow journal (validated by exhaustive power-loss fault injection at
  every write/flush boundary): after a crash, recovery leaves each affected
  operation either fully applied or fully absent — co-resident sessions are
  never damaged by a torn write, and appends additionally keep a ping-pong
  replicated length record as a second line of defense. The only atomicity
  assumed from the medium is a single 512 B sector write (the journal
  descriptor).
- **The journal keeps no secrets after the fact.** Every completed
  operation ends with a cleanup phase that restores the journal region to
  one **public constant**: the fixed clean descriptor over an all-zero
  shadow, bit-identical across operations, containers, and snapshots — so
  an at-rest image carries no journal record of what its last operation
  was, touched, or how big it was, and *comparing* two at-rest images
  reveals nothing from the journal either (a random scrub filler would
  have leaked the last operation's span via which bytes changed). Recovery
  re-verifies this canonical state on every open, erasing any residue an
  interrupted operation left. Only an image of a genuinely crashed,
  not-yet-reopened container can retain the interrupted operation's
  journal state (its target range, or an attempted payload whose
  disclosed-session blocks a coercer holding those keys could read —
  never a hidden session's writer or content).

**Not guaranteed — the honest caveats:**

- **Management is visible.** `format`, `create_session`, `delete_session`,
  `change_secret`, and container growth modify key material or the public
  size, and an adversary comparing snapshots across such an event can see
  *that* management happened (still not what, or for whom). Do management in
  private; routine reads/writes/cover are the deniable steady state.
- **A continuous, per-write snapshotter defeats the activity channel.** An
  adversary imaging around every single operation can tell *that* some
  undisclosed write happened (never who/what). Hiding activity itself from
  such an adversary requires whole-container work per write — that cost
  survives as the explicit `scrub`, not as a hidden tax on every write.
- **The container's existence is not hidden.** `bordercrypt` provides
  deniability of *sessions within* the container, not steganography of the
  tool itself.
- **Below-interface history is out of scope.** Guarantees cover the bytes
  presented to the `Storage` backend. Media that silently retain old data
  underneath (some flash FTLs without secure erase) can leak history; so can
  OS artifacts outside the container (search indexes, thumbnails, swap).
- **Availability is not protected.** Anyone who can write to the raw store
  can destroy data (as with any storage).
- **No live-compromise protection.** An unlocked session on a compromised
  device is readable — deniability concerns data at rest.
- **Not yet audited.** `bordercrypt` has not had a third-party audit yet.

## Performance

All numbers below are medians from one shared harness
([`paper/bench/harness`](paper/bench/harness)) at the recommended mobile geometry
(`n_slots = 4`, `capacity = 1024` → ≈15.5 MiB payload per session, 257 MiB
container), on the **durable file backend** (every mutating call ends in an
fsync) with the **shadow journal enabled** — the shipped default, so these
are the numbers of the exact configuration whose crash guarantees are
claimed above. Phones are physical devices in Google's device farms
(Firebase Test Lab for Android, its successor Developer Device Platform
for iOS), running the stock portable arm64 build. Desktop is Linux x86-64
(AMD Ryzen 7 260, `-C target-cpu=native`, performance governor, turbo off).

| operation | Desktop | iPhone 16 Pro | Galaxy S24 | iPhone SE 3 | Pixel 8 | Galaxy A53 |
|---|---|---|---|---|---|---|
| open session (ms) | 1.6 | 2.9 | 3.8 | 4.3 | 5.7 | 6.0 |
| read 1 block (ms) | 0.3 | 0.5 | 0.7 | 0.7 | 0.8 | 1.4 |
| overwrite 1 block (ms) | 6.7 | 24.0 | 7.6 | 25.6 | 11.1 | 18.3 |
| append 1 block, durable+atomic (ms) | 10.0 | 27.0 | 16.0 | 61.0 | 33.9 | 31.9 |
| 1 KiB message append (ms) | 10.9 | 29.0 | 18.7 | 59.1 | 32.4 | 32.4 |
| 1 KiB message append, p95 (ms) | 14.2 | 35.1 | 24.0 | 88.9 | 42.0 | 46.0 |
| messenger rate (msg/s) | 89 | 34 | 54 | 16 | 31 | 30 |
| bulk write (MiB/s) | 4.0 | 2.8 | 2.7 | 1.3 | 1.2 | 1.1 |
| bulk read (MiB/s) | 50.3 | 31.3 | 21.5 | 21.2 | 15.3 | 11.7 |
| cover tick, append-shaped (ms) | 7.8 | 25.0 | 9.0 | 29.9 | 22.9 | 26.7 |
| scrub (ms/stripe) | 2.7 | 3.8 | 4.1 | 9.7 | 11.2 | 11.1 |
| reset_scrub (ms/stripe) | 5.4 | 6.9 | 8.2 | 12.7 | 15.5 | 17.6 |

All columns measure the final protocol (four flushes per single-batch
commit, canonical shadow verified on open — `open` includes that
verification read — and batch-amortized cleanup).

**Flood sampler.** Every fresh encryption adds one wide *flood packet* (an
encryption of zero that hides a block's re-randomization count in a
single image). bordercrypt samples it with pq-rerand's **exact**
discrete-Gaussian sampler (Karney's algorithm, `FloodSampler::KARNEY`),
so the flood packet has exactly the distribution the paper's flooding
lemma is proved for. The exact sampler costs 0.74 ms per encryption on
the desktop and 0.5–2 ms on the phones (two encryptions per append, one
per overwritten or `reset_scrub` stripe; reads, re-randomization, cover
ticks and `scrub` are unaffected). Every column above was measured with
it.

Desktop per-primitive costs (harness primitives; also
`cargo run --release --example microbench`): keygen 0.83 ms, encrypt
1.59 ms (0.74 ms of it the exact flood sampler), decrypt 0.27 ms,
re-randomize 0.55 ms, cover 1.61 ms per 64 KiB block. The phones run
these 0.7–4.9× the desktop's time (encrypt 1.6–4.6 ms; the iPhone 16 Pro
re-randomizes faster than the desktop). For comparison, a plain
AES-256-SIV re-encryption of a whole 64 KiB block (the symmetric
alternative's per-block refresh) is ≈0.09 ms — cheaper, but it needs the
block's key, which is exactly what re-randomization avoids. A matched
symmetric baseline (`cargo run --release --example symmetric_baseline --
<dir>`: same geometry, same shadow-journal protocol, same durable 1 KiB
messenger workload, AES-256-SIV blocks re-encrypted at every stripe
rewrite) measures 5.0 ms per durable 1 KiB append with the 64 KiB layout
and 2.6 ms at equal capacity (0.38 MiB per message), against 11.0 ms for
bordercrypt on the same file system in the same run
(`paper/bench/results/desktop-symmetric-baseline.json`). It was not run on
phones, where `fsync` dominates both.

Reading the table:

- **Messaging is easy.** Even the slowest measured device sustains 19
  durable, crash-atomic, deniable messages per second at ≤ 66 ms p95 — far
  above human messaging rates. Reads (history load) are ≈10× cheaper than
  writes, which fits read-heavy messenger workloads.
- **Vault workloads are practical.** 1.2–3.0 MiB/s deniable bulk write and
  11–31 MiB/s read on phones is ample for a personal document vault; it is
  deliberately well below raw flash speed — the `n_slots`× write
  amplification is the *deniability tax* of touching every slot
  symmetrically (plus the journal's 3× on writes: shadow, home, cleanup
  scrub), and it applies only to the blocks you touch.
- **Crash atomicity has an honest, measured price.** The raw results ship
  the same runs without the journal: with the full protocol (commit +
  cleanup) single-stripe writes cost ≈1.1–1.4× on the RAM backend and
  1.6×–5× on the durable file backend (worst on the fsync-heaviest device,
  the SE 3 this run), while batched operations (bulk writes, scrub) amortize
  the cleanup (≈1.1–3×). Without the
  journal, a torn write could destroy a co-resident session's block and
  the journal would retain each operation's target ranges, so it stays on
  by default.
- **Flash fsync is the floor, not crypto.** The iPhone 16 Pro's raw crypto
  is desktop-class (175 msg/s on the RAM backend, above the desktop's
  158); its file-backend cost is dominated by the four fsyncs per commit.
- **Deniability upkeep.** An append-shaped cover tick costs about a
  one-block append; a full scrub of the 257 MiB container takes 5–12 s on
  phones (reset_scrub 1.0–1.5× that) — cheap enough to run routinely while
  charging (≈0.75 GiB of writes per pass at `T = 1024`).
- **Scaling is exactly linear in `n_slots`.** Desktop RAM-backend
  overwrites cost 2.1/3.5/6.5 ms at `n_slots` = 2/4/8: doubling the
  deniability set doubles the write tax, nothing else. One-time costs are
  small (format 257 MiB: ≈1 s desktop; a 16 MiB growth event: ≈70 ms).

Reproduce: `cargo run --release -p bordercrypt-devbench` on desktop; see
[`paper/bench/`](paper/bench) for the Android/iOS device-farm apps and raw JSON results.

## API at a glance

| Item | Purpose |
|---|---|
| `format(store, opts)` | One-time container creation (all slots dummy) |
| `container_info(store)` | Public geometry + container salt (no secrets needed) |
| `create_session(store, domain, slot, secret)` | Activate a slot *(management; do in private)* |
| `delete_session(store, domain, slot, secret)` | Crypto-erase a slot *(management)* |
| `change_secret(store, domain, slot, old, new)` | Re-wrap a slot's keys *(management)* |
| `cover_tick(store)` | One unit of cover traffic (one stripe re-randomized) |
| `scrub(store)` | Re-randomize every stripe (zeroes the outsider channel for one snapshot pair) |
| `reset_scrub(store, domain, &[(slot, secret), ..])` | Freshly re-encrypt your sessions and re-randomize the rest (zeroes the key-holder count channel too) |
| `scrub_from(store, start, progress)` / `reset_scrub_from(.., start, progress)` | Resumable forms: start at a stripe, get each committed batch boundary via `progress`, resume after a crash |
| feature `forensics` | Off by default; exposes a session's lattice secret key and decryption-noise extractor for the self-assessment attack tool (`examples/attack.rs`) |
| `Volume::open(store, domain, slot, secret)` | Unlock a session |
| `Volume::{read_at, write_at, set_len, len, capacity}` | Positional file API |
| `Volume::as_file(store)` | `std::io::Read + Write + Seek` adapter |
| `Storage` (impl'd by `std::fs::File`) / `MemoryStorage` / `StdIoStorage` | Backing-store abstraction |

## Operational guidance

- **Management is not deniable.** `format`, `create_session`,
  `delete_session`, and `change_secret` change key material that an
  adversary comparing before/after snapshots can see. Perform them in
  private; routine reads/writes and cover ticks are the deniable steady
  state.
- **The deployment: cover while in use, a keyed pass once a day.**
  Schedule `cover_tick` from the app (on open, on message receipt, on a
  memoryless timer; about 900 ticks a day costs ≈1.3 GiB of writes and
  under a minute of device time) to keep an outsider's multi-snapshot
  advantage low continuously; the decoys' own writes count as free cover
  against an outsider. Write hidden appends *at tick times*: at each tick
  time (the timer's, or the one that fires when the app closes) write the
  oldest pending hidden append if there is one, a cover tick otherwise
  ("budgeted cover"). Every interval then holds exactly the schedule's
  number of operations whether or not a hidden session is active, so the
  total-count attacks, including a coerced key holder's metadata-stripe
  attack, see no difference at any moment, at the price of a durability
  delay for hidden messages (one tick interval, about 12 s on average at
  900 ticks over three hours of use; the message is kept in memory
  meanwhile). Keep every hidden write *tick-shaped* (one data stripe plus
  the length record): a message that would cross a block boundary must be
  written as two appends at two tick times, because an append spanning two
  blocks rewrites two data stripes but one length record, and a key holder
  comparing its data-age total with its metadata-age total would count such
  appends exactly (paper, Appendix C.2). The two appends are each atomic but
  the message is not, so frame records (length prefix and checksum), keep
  the pending message in memory only until both pieces are durable (never
  in a file or queue outside the container, which would expose it), and
  complete or void an incomplete record at open (paper, Appendix B; this
  framing is the application's job, not the library's).
  What cover does not hide is the end-of-log attack by a coerced key
  holder who knows where the hidden log ends — the optimal (likelihood-ratio)
  test on the exact ages of those stripes — and, because real messages pack
  many to a block, a heavy day of messaging: one stripe's refresh count
  jumps by the message count and a key holder who merely scans for the
  most-refreshed stripe finds it (heavy activity shows as volume, never
  attributed). Run `reset_scrub` (with your own secrets)
  once a day while charging — 6–18 s and ≈0.75 GiB at `T = 1024` — and the
  age history is erased: two images separated by a completed pass then
  reveal nothing about activity beyond two small single-image terms, as
  measured on real images in the paper. The boundary is the completed
  pass, not the calendar: two images with no completed pass between them
  are protected by the cover of that interval only, and a missed pass
  extends the exposed interval. If the pass is interrupted by power loss, the stripes already
  passed are protected and the rest are not; the resumable
  `reset_scrub_from` finishes it on the next charge, and the paper
  measures the interrupted case too.
- **A whole-container pass is itself a visible event — make it routine,
  not reactive.** An adversary comparing two images sees that *every*
  stripe changed, which is recognizable as a deliberate pass. That diff
  carries zero attribution or content information, but a pass that only
  ever happens right before a crossing can itself arouse suspicion, much
  like a freshly wiped phone. Scheduled routinely, a scrubbed interval is
  the norm and there is no deliberate request to explain.
- **Treat a failed read as tampering: never rewrite the block, and lock
  the session.** pq-rerand is re-randomizable, hence malleable and not
  CCA-secure: Olejnik and Naskrecki (arXiv:2608.21986, §4.6) recover a
  lattice secret key from a captured ciphertext with ~131k adaptive
  tamper-and-observe queries against an *accept/reject oracle*.
  bordercrypt's adversary has no such oracle: only the owner decrypts,
  reads write nothing, a failed authentication returns one generic error
  and changes no stored byte, and recovery rewrites only the journal's
  public constant, so a tampered block leaves no reaction in any later
  image. Keep it that way in the application: do not "repair" or
  re-encrypt a block that failed to decrypt (the rewrite would correlate
  the next image with the outcome), and lock the session on a failed read,
  so that even a live observer pays a user-visible lockout for every
  rejected query. A recovered lattice key would not expose content (the
  AES-SIV root key is independent), but it would expose that session's
  existence: its holder can tell fresh encryptions from re-randomized
  blocks.
- **An interrupted pass is safe and resumable.** Both passes commit in
  batches of 8 stripes; a power loss leaves a prefix of whole batches
  rewritten and the rest untouched, every session still readable (the
  crash-injection suite asserts exactly this). The key-holder channel is
  closed only on that prefix and the diff shows a visibly partial pass, so
  complete it: persist the boundary from the `progress` callback and call
  `scrub_from` / `reset_scrub_from`, or simply re-run the plain pass.
- **Track your own slots.** Deniability *requires* that the library cannot
  tell whether a slot is in use without its secret, so `create_session`
  will silently overwrite a live slot. Record which indices you own (e.g.
  in one of your sessions).
- **One writer at a time.** The crate does no internal locking. Serialize
  all access to a container — every session, cover tick, and scrub — behind
  a single owner, exactly as you would for a raw block device.
- **Secrets, not passwords.** Pass high-entropy bytes (≥ 32 recommended;
  `MIN_SECRET_LEN` is only a footgun floor). Derive them from passwords
  yourself with a memory-hard KDF (e.g. Argon2id) over the public container
  salt from `container_info`.
- **Durability depends on your backend.** `std::fs::File` used directly
  gives durable flushes (`sync_data`); the generic `StdIoStorage` wrapper
  only flushes userspace buffers.
- **Stack size.** pq-rerand uses large stack frames; on hosts with small
  default stacks (some mobile/wasm threads), run bordercrypt calls on a
  thread with ≥ 8 MiB of stack.

## Geometry and costs

With `n` slots (64 KiB blocks, 15 840 payload bytes per block):

| Operation | Crypto cost | I/O |
|---|---|---|
| Read of `k` blocks | `k` pq decryptions | `k × n × 64 KiB` read (whole stripes) |
| Write of `k` blocks | `k` pq enc + `k(n−1)` rerands (+1 stripe for the length record) | `(k+1) × n × 64 KiB` read + write |
| `cover_tick` | `n` rerands | `n × 64 KiB` read + write |
| Unlock | 1 keyslot unwrap + 2 pq decryptions | ≈`(n+2·n/16) × 64 KiB` read |
| `scrub` | `T × n` rerands | full data-region read + write |
| Format | `n × (capacity+2)` pq encryptions | container size |

Disk usage is `64 B + n × 96 KiB + (capacity+2) × n × 64 KiB` ≈ `n ×`
per-session size (≈4.1× payload expansion from pq-rerand, times the `n`-slot
deniability set — spent on commodity storage). Peak RAM is one batched
stripe span plus cached public keys (< 5 MiB). The hot path is
single-threaded for portability (wasm included); the `(n−1)` re-randomizations
per stripe are embarrassingly parallel if you want the latency cut by
`min(n−1, cores)`.

## Install

```toml
[dependencies]
bordercrypt = { path = "path/to/bordercrypt" }  # from a checkout of this repository; not yet published to crates.io
```

## Development

```sh
cargo test              # unit + e2e + doc tests
cargo clippy --all-targets
cargo run --release --example vault      # end-to-end demo
cargo run --release --example microbench # per-primitive timings
cargo bench             # criterion end-to-end benchmarks
```

The cross-platform benchmark suite (desktop + Android + iOS on Google's
device farms) lives in [`paper/bench/`](paper/bench).

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option. Unless you explicitly state
otherwise, any contribution intentionally submitted for inclusion in this
crate by you, as defined in the Apache-2.0 license, shall be dual licensed
as above, without any additional terms or conditions.
