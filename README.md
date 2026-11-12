# bordercrypt

**The first plausibly deniable storage that survives repeated device imaging,
stays deniable against quantum adversaries, and runs at full messaging speed
on an ordinary phone — in pure software, over any byte store.**

One `bordercrypt` container holds several independent, secret-protected
*sessions*. Each session looks and behaves like an ordinary growable file
(read / write / seek, durable on every write). To anyone who images the
storage — repeatedly, and even after coercing you into opening the sessions
you admit to — the container never reveals *who wrote what or any content*
of hidden sessions; the residual is a quantified activity signal (*which*
stripes changed, never by whom or with what), which cheap background cover
drives below any target and one routine keyed pass erases (see
[Security](#security-exactly-what-you-get-and-what-you-dont)). The
cryptography underneath is lattice-based
([pq-rerand](https://github.com/massalabs/pq-rerand), Ring-LWE), so a seized
image cannot be broken retroactively by a future quantum computer.

Measured on real phones via Firebase Test Lab (fully durable writes — every
call fsync'd — and power-loss atomic through the built-in shadow journal,
including its canonical cleanup — the exact shipped protocol):

| | iPhone 16 Pro | Galaxy S24 | iPhone SE 3 | Pixel 8 | Galaxy A53 (2022 mid-range) |
|---|---|---|---|---|---|
| Deniable 1 KiB message append | 30.0 ms | 11.9 ms | 48.9 ms | 30.4 ms | 30.7 ms |
| Sustained messenger rate | 32 msg/s | 68 msg/s | 19 msg/s | 32 msg/s | 32 msg/s |
| Bulk write / read | 2.7 / 31 MiB/s | 3.0 / 19 MiB/s | 1.4 / 21 MiB/s | 1.3 / 15 MiB/s | 1.2 / 12 MiB/s |

That is fast enough for a WhatsApp-scale session log *and* for a
VeraCrypt-style personal document vault — on both major mobile platforms and
on desktops (109 msg/s, 5.0/49 MiB/s on a Ryzen 7 260). Full data below.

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

// ROUTINE PASS — scheduled (e.g. daily, while charging), not on demand:
// re-randomize every stripe once. `scrub` closes the changed-stripe channel
// for an OUTSIDER (every stripe changed in both worlds → zero information).
bordercrypt::scrub(&mut store).unwrap();

// A coerced holder of a DISCLOSED session's key, comparing two images, can
// additionally read per-stripe rewrite *counts* (never who/what — just how
// much activity). `reset_scrub`, given your own secrets, freshly re-encrypts
// your sessions so no count history survives — closing that channel too.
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
  a key holder can count re-randomizations). Provably nothing more: not
  which session changed a stripe, not genuine-write vs cover, not any
  content, jointly across all snapshots. Deniability of *who wrote and what
  was written* never degrades — only aggregate per-stripe activity *volume*
  leaks, and only to a coerced key holder.
- **The activity map is yours to erase.** Cover ticks make hidden writes
  statistically indistinguishable from ambient noise; the spec gives exact
  budgets for both channels (the outsider set channel: advantage ≤ 0.05 at
  a few thousand ticks between snapshots for `T = 1024`; the disclosed-key
  count channel needs more cover as hidden write volume grows, and against a
  coerced key holder cover alone only masks *light* activity). `scrub`
  zeroes the outsider channel and `reset_scrub` (with your own secrets)
  additionally zeroes the count channel; run it as a routine daily pass,
  because what a key holder can detect between two resets is exactly the
  hidden activity accumulated since the last completed one — see the
  operational guidance below. The attacks are implemented
  (`cargo run --release --features forensics --example attack`) and
  validated on real container images against the analytical model.
- **Post-quantum.** All of the above reduces to the IND$ security and
  unlinkable re-randomization of `pq-rerand` (Ring-LWE, targeting ≈128-bit
  classical / post-quantum core-SVP hardness), plus standard symmetric
  primitives (AES-256-SIV, HKDF-SHA256). No DDH/RSA anywhere. A border image
  archived today does not become readable when quantum computers arrive.
- **No unlock oracle.** Wrong secret, wrong domain, dummy slot, and corrupt
  keyslot collapse into one indistinguishable error.
- **Crash atomicity on any backing store.** Every mutation commits through
  a shadow journal (validated by exhaustive power-loss fault injection at
  every write/flush boundary): after a crash, recovery leaves each affected
  operation either fully applied or fully absent — co-resident sessions are
  never damaged by a torn write, and appends additionally keep a ping-pong
  replicated length record (salvageable with `Volume::open_degraded` if
  one copy is later damaged). The only atomicity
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
claimed above. Phones are physical devices measured through Firebase Test
Lab, running the stock portable arm64 build. Desktop is Linux x86-64
(AMD Ryzen 7 260, `-C target-cpu=native`).

| operation | Desktop | iPhone 16 Pro | Galaxy S24 | iPhone SE 3 | Pixel 8 | Galaxy A53 |
|---|---|---|---|---|---|---|
| open session (ms) | 2.1 | 3.2 | 4.6 | 4.8 | 7.3 | 6.1 |
| read 1 block (ms) | 0.3 | 0.5 | 0.8 | 0.8 | 1.2 | 1.2 |
| overwrite 1 block (ms) | 6.1 | 22.0 | 7.9 | 36.5 | 17.1 | 17.1 |
| append 1 block, durable+atomic (ms) | 8.7 | 30.0 | 13.2 | 48.8 | 27.9 | 29.9 |
| 1 KiB message append (ms) | 9.0 | 30.0 | 11.9 | 48.9 | 30.4 | 30.7 |
| 1 KiB message append, p95 (ms) | 11.6 | 37.0 | 21.2 | 66.0 | 45.8 | 42.4 |
| messenger rate (msg/s) | 109 | 32 | 68 | 19 | 32 | 32 |
| bulk write (MiB/s) | 5.0 | 2.7 | 3.0 | 1.4 | 1.3 | 1.2 |
| bulk read (MiB/s) | 49.2 | 31.0 | 19.1 | 21.0 | 15.1 | 11.8 |
| cover tick, append-shaped (ms) | 8.3 | 29.4 | 9.7 | 47.0 | 29.3 | 29.6 |
| scrub (ms/stripe) | 2.7 | 4.4 | 4.4 | 10.0 | 11.5 | 11.1 |
| reset_scrub (ms/stripe) | 3.9 | 4.5 | 6.4 | 12.1 | 14.0 | 15.1 |

All columns measure the final protocol (four flushes per single-batch
commit, canonical shadow verified on open — `open` includes that
verification read — and batch-amortized cleanup).

Desktop per-primitive costs (`cargo run --release --example microbench`):
keygen 0.82 ms, encrypt 0.86 ms, decrypt 0.28 ms, re-randomize 0.55 ms,
cover 0.89 ms per 64 KiB block. Phones run these 1.3–5× slower.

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
  phones (reset_scrub 1.0–1.5× that) — cheap enough to run daily while
  charging (≈0.75 GiB of writes per pass at `T = 1024`).
- **Scaling is exactly linear in `n_slots`.** Desktop RAM-backend
  overwrites cost 2.1/3.5/6.5 ms at `n_slots` = 2/4/8: doubling the
  deniability set doubles the write tax, nothing else. One-time costs are
  small (format 257 MiB: ≈1 s desktop; a 16 MiB growth event: ≈70 ms).

Reproduce: `cargo run --release -p bordercrypt-devbench` on desktop; see
[`paper/bench/`](paper/bench) for the Android/iOS Test Lab apps and raw JSON results.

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
| `Volume::open(store, domain, slot, secret)` | Unlock a session (refuses if either length record or the slot's public key fails to authenticate) |
| `Volume::open_degraded(..)` | Recovery only: fall back to the surviving length record |
| `Volume::{read_at, write_at, set_len, len, capacity}` | Positional file API |
| `Volume::as_file(store)` | `std::io::Read + Write + Seek` adapter |
| `Storage` (impl'd by `std::fs::File`) / `MemoryStorage` / `StdIoStorage` | Backing-store abstraction |

## Operational guidance

- **Management is not deniable.** `format`, `create_session`,
  `delete_session`, and `change_secret` change key material that an
  adversary comparing before/after snapshots can see. Perform them in
  private; routine reads/writes and cover ticks are the deniable steady
  state.
- **Cover for outsiders, routine keyed resets for coerced keys.** Schedule
  `cover_tick` from the app (on open, on message receipt, on a timer) to
  keep an outsider's multi-snapshot advantage low continuously. Against a
  coerced holder of a decoy key, cover only masks light hidden activity;
  what such an adversary can detect from an unexpected second image is the
  hidden activity accumulated since the last *completed* `reset_scrub`.
  So run `reset_scrub` (with your own secrets) as a routine **daily** pass
  while charging — 4–16 s and ≈0.75 GiB at `T = 1024` — which shrinks that
  exposure to "activity since the last charge".
- **A whole-container pass is itself a visible event — make it routine,
  not reactive.** An adversary comparing two images sees that *every*
  stripe changed, which is recognizable as a deliberate pass. That diff
  carries zero attribution or content information, but a pass that only
  ever happens right before a crossing can itself arouse suspicion, much
  like a freshly wiped phone. Scheduled daily, a scrubbed interval is the
  norm and there is no deliberate request to explain.
- **Treat a failed read as tampering: never rewrite the block, and lock
  the session.** pq-rerand is re-randomizable, hence malleable and not
  CCA-secure: Olejnik and Naskrecki (arXiv:2608.21986, §4.6) recover a
  lattice secret key from a captured ciphertext with ~131k adaptive
  tamper-and-observe queries against an *accept/reject oracle*.
  bordercrypt's adversary has no such oracle: only the owner decrypts,
  reads write nothing, a failed authentication returns one generic error
  and changes no stored byte, and recovery rewrites only the journal's
  public constant, and `Volume::open` refuses a session unless *both*
  copies of its length record authenticate (falling back to the surviving
  copy would let the outcome choose which metadata stripe the next append
  rewrites), so a tampered block leaves no reaction in any later image. Keep it that way in the application: do not "repair" or
  re-encrypt a block that failed to decrypt (the rewrite would correlate
  the next image with the outcome), and lock the session on a failed read,
  so that even a live observer pays a user-visible lockout for every
  rejected query. A recovered lattice key would not expose content (the
  AES-SIV root key is independent), but it would expose that session's
  existence: its holder can tell fresh encryptions from re-randomized
  blocks.
- **`Error::Corrupted` at `open` means tampering or media failure.** Tell
  the user; do not retry automatically. `Volume::open_degraded` salvages a
  session whose newest length record is damaged by falling back to the
  other copy, but that fallback is exactly the reaction a tampering
  adversary wants to observe: use it only as a deliberate, user-confirmed
  recovery step.
- **Public keys are bound to their keyslot.** The slot public keys are
  stored in the clear (anyone must be able to re-randomize), so anyone
  with write access can replace them. A session that encrypted under a
  substituted key would reveal its fresh writes to whoever generated it.
  Each keyslot therefore authenticates its slot's stored public key:
  unlocking a slot whose key was replaced fails with the generic
  `WrongSecret`, and nothing is written. Replacing *other* slots' keys
  still corrupts those slots' blocks at the next re-randomization
  (denial of service, which raw write access always allows).
- **Memory after lock.** pq-rerand returns keys and large temporaries by
  value, which leaves copies in dead stack frames that zeroize-on-drop
  never reaches. bordercrypt keeps lattice keys on the heap and overwrites
  the stack region of every lattice operation after it returns (6 to 9%
  per lattice operation). `tests/stack_residue.rs` scans 3 MiB of stack after
  session creation and after unlock, use and lock: without the overwrite
  it finds the whole key, with it nothing. The AES-SIV root key is
  likewise created and unwrapped on the heap and covered by the scan. This is best effort (the
  compiler may place temporaries elsewhere) and is checked on x86-64
  Linux only; swap, hibernation and crash dumps taken while a session is
  unlocked remain the platform's job.
- **Target CPU.** pq-rerand's samplers are branch-free on secrets on
  aarch64 and on x86-64-v2 or later. On baseline x86-64 without SSE4.1
  and on armv7 the flood sampler's rounding is not constant-time; build
  for `x86-64-v2` or newer.
- **Re-randomization budget.** A block decrypts reliably for about
  1.4 × 10^10 re-randomizations since its last fresh encryption, and
  nothing counts them. An idle session's two metadata blocks age fastest
  (once per two appends or cover ticks by anyone): centuries at human
  rates, a few years at sustained maximum throughput. The session's own
  writes and any `reset_scrub` holding its secret reset the count, so the
  routine keyed pass also keeps every held session far from the limit.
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

The cross-platform benchmark suite (desktop + Android + iOS via Firebase
Test Lab) lives in [`paper/bench/`](paper/bench).

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option. Unless you explicitly state
otherwise, any contribution intentionally submitted for inclusion in this
crate by you, as defined in the Apache-2.0 license, shall be dual licensed
as above, without any additional terms or conditions.
