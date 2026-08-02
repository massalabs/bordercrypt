# bordercrypt

**Plausibly deniable, post-quantum, multi-session encrypted storage over a
single generic backing store.**

`bordercrypt` lets one container hold several independent, secret-protected
*sessions* — each an ordinary read/write/seek file — so that an adversary who
images your storage (even repeatedly, and even after coercing you into
revealing some sessions) cannot tell whether *other*, hidden sessions exist.
It is built on [pq-rerand](https://github.com/massalabs/pq-rerand), a lattice-based public-key scheme
with public re-randomization, so its guarantees are post-quantum.

```rust
use bordercrypt::{format, create_session, FormatOptions, MemoryStorage, Volume};
use std::io::{Read, Seek, SeekFrom, Write};

const DOMAIN: &[u8] = b"com.example.myapp.vault";
// Unlock secrets are caller-derived high-entropy bytes (e.g. Argon2id output).
let decoy_secret  = [0x11u8; 32];
let hidden_secret = [0x22u8; 32];

let mut store = MemoryStorage::new();

// One-time setup, in private: 4 slots x 1024 blocks (~15.5 MiB payload each).
format(&mut store, &FormatOptions::new(4, 1024).growable(true)).unwrap();
create_session(&mut store, DOMAIN, 0, &decoy_secret).unwrap();   // a session you'll reveal
create_session(&mut store, DOMAIN, 2, &hidden_secret).unwrap();  // one you'll deny

// Daily use: open a session by (index, secret) and treat it like a file.
let mut vol = Volume::open(&mut store, DOMAIN, 2, &hidden_secret).unwrap();
vol.as_file(&mut store).write_all(b"the real notes").unwrap();   // durable before return

// Cover traffic: schedule freely to blur the multi-snapshot signal.
bordercrypt::cover_tick(&mut store).unwrap();
```

> **Status: research-grade, not yet externally audited.** The design and this
> implementation are complete and tested, but **do not use it to protect
> real people yet** — it is pending a third-party audit of both `bordercrypt`
> and `pq-rerand`. See [Security status](#security-status).

## Why it exists

Encryption alone does not help a traveler compelled to unlock a device: an
opaque encrypted blob is itself the thing that invites coercion. Deniable
storage lets you reveal decoys while denying that anything else is there. The
hard part is surviving **more than one snapshot** — the entry-and-exit border
model — which defeats essentially every deployed deniable volume. `bordercrypt`
is designed and analyzed specifically for that repeated-snapshot adversary, in
pure software, at a cost a phone does not notice.

## What one snapshot leaks, and what many leak

- **One snapshot: nothing.** Every block of every slot is indistinguishable
  from random; all slots occupy identical space by construction. Whether a
  hidden session exists is *unconditionally* hidden (it reduces to `pq-rerand`
  being IND\$).
- **Any number of snapshots: at most a coarse activity map.** A write rewrites
  a whole *stripe* — the writer's fresh ciphertext plus a public
  re-randomization of every other slot's block at that offset — so all `n`
  blocks change together. Across snapshots the adversary can see *which stripes
  changed*, but never *which session* changed them, whether the change was a
  genuine write or cover, or any content. You drive that residual signal down
  with cover traffic, or to exactly zero before a planned crossing with one
  [`scrub`](#operational-guidance).

The full protocol, threat model, security theorems, and honest limits are in
[`bordercrypt.md`](../bordercrypt.md).

## Highlights

- **One backing store, interlaced stripes.** A write is one contiguous read, an
  in-memory left-to-right pass, and one contiguous write. Cost is `O(n_slots)`
  per touched block — proportional to the data written, never a whole-container
  refresh.
- **Post-quantum.** Session-set deniability and confidentiality reduce to
  Ring-LWE via `pq-rerand`; a seized image does not become readable later.
- **Generic I/O, no specialization.** All I/O goes through a five-method
  [`Storage`] trait. Backends included: [`std::fs::File`] itself (durable
  on-disk — `flush` fsyncs), `MemoryStorage` (in-RAM), and `StdIoStorage` (any
  `Read + Write + Seek`). Implement the trait for anything else (mmap, a raw
  partition, an IndexedDB shim under wasm, a network block device). The same
  code runs on servers, desktops, mobile, and wasm, and can back a
  VeraCrypt-style virtual disk.
- **Ordinary file interface.** An unlocked session is a `Volume` with positional
  `read_at`/`write_at`/`set_len`, plus `as_file()` implementing
  `std::io::{Read, Write, Seek}`.
- **Immediate, crash-atomic durability.** Every mutating call flushes before
  returning; appends are crash-atomic (data first, then a ping-pong replicated
  length record). Exact crash semantics are documented on the `session` module.
- **Minimal and unopinionated.** Six small dependencies. The library takes
  high-entropy *unlock secrets*, not passwords (do password hashing externally,
  e.g. Argon2id over the public salt), and an application-chosen *base domain
  separator* mixed into every derivation and AAD with collision-free encoding.
- **Safety-first Rust.** `#![forbid(unsafe_code)]`, keys zeroized on drop,
  misuse-resistant AEAD (AES-256-SIV), HKDF-SHA256 key schedule, untrusted
  headers validated with overflow-checked arithmetic.

## Install

```toml
[dependencies]
# Not yet published on crates.io; depend on the repository directly.
bordercrypt = { git = "https://github.com/massalabs/bordercrypt.git" }
```

Then run the end-to-end demo (formats a file, creates a decoy and a hidden
session, writes/reads through the file API, covers, scrubs, and reopens):

```sh
cargo run --release --example vault
```

## API at a glance

| Item | Purpose |
|---|---|
| `format(store, opts)` | One-time container creation (all slots dummy) |
| `container_info(store)` | Public geometry + container salt (no secrets needed) |
| `create_session(store, domain, slot, secret)` | Activate a slot *(management; do in private)* |
| `delete_session(store, domain, slot, secret)` | Crypto-erase a slot *(management)* |
| `change_secret(store, domain, slot, old, new)` | Re-wrap a slot's keys *(management)* |
| `cover_tick(store)` | One unit of cover traffic |
| `scrub(store)` | Re-randomize every stripe (closes the multi-snapshot channel for one snapshot pair) |
| `Volume::open(store, domain, slot, secret)` | Unlock a session |
| `Volume::{read_at, write_at, set_len, len, capacity}` | Positional file API |
| `Volume::as_file(store)` | `std::io::Read + Write + Seek` adapter |
| `Storage` (impl'd by `std::fs::File`) / `MemoryStorage` / `StdIoStorage` | Backing-store abstraction |

## Operational guidance

- **Management is not deniable.** `format`, `create_session`, `delete_session`,
  and `change_secret` change a slot's key material, which an adversary comparing
  before/after snapshots can see. Perform them in private; routine
  reads/writes and cover ticks are the deniable steady state.
- **Cover for unplanned snapshots, scrub for planned ones.** Schedule
  `cover_tick` from the app (on open, on message receipt, on a timer) to keep
  the multi-snapshot advantage low continuously; run one `scrub` right before an
  anticipated imaging (e.g. a border crossing) to make that snapshot pair leak
  exactly nothing.
- **Track your own slots.** Deniability *requires* that the library cannot tell
  whether a slot is in use without its secret, so `create_session` will silently
  overwrite a live slot. Record which indices you own (e.g. in one session).
- **One writer at a time.** The crate does no internal locking. Serialize all
  access to a container — every session, cover tick, and scrub — behind a single
  owner, exactly as you would for a raw block device.
- **Secrets, not passwords.** Pass high-entropy bytes (≥ 32 recommended;
  `MIN_SECRET_LEN` is only a footgun floor). Derive them from passwords yourself
  with a memory-hard KDF over the public container salt from `container_info`.
- **Durability depends on your backend.** `std::fs::File` used directly gives
  durable flushes (`sync_data`); the generic `StdIoStorage` wrapper only flushes
  userspace buffers.
- pq-rerand uses large stack frames; on hosts with small default stacks, run
  bordercrypt calls on a thread with ≥ 8 MiB of stack.

## Geometry and costs

With `n` slots (64 KiB blocks, 15 840 payload bytes per block):

| Operation | Crypto cost | I/O |
|---|---|---|
| Read of `k` blocks | `k` pq decryptions | `k × n × 64 KiB` read (whole stripes) |
| Write of `k` blocks | `k` pq enc + `k(n−1)` rerands (+1 stripe for the length record) | `(k+1) × n × 64 KiB` read + write |
| `cover_tick` | `n` rerands | `n × 64 KiB` read + write |
| Unlock | 1 keyslot unwrap + 2 pq decryptions | ~`(n+2·n/16) × 64 KiB` read |
| `scrub` | `T × n` rerands | full data-region read + write |
| Format | `n × (capacity+2)` pq encryptions (parallel) | container size |

Disk usage is `64 B + n × 96 KiB + (capacity+2) × n × 64 KiB` ≈ `n ×`
per-session size — the deliberate price of a size-uniform deniability set.
Indicative timings (x86-64, `--release`, in-memory, `n = 4`): unlock ~0.8 ms,
read one block ~0.26 ms, write one block ~52 ms, cover tick ~46 ms. The
`(n−1)` re-randomizations per stripe are the deniability tax and are
embarrassingly parallel; the reference hot path is single-threaded for
portability.

## Security status

This crate has **not** been externally audited, and neither has `pq-rerand`
yet. The design makes explicit, honest limits — management operations and
container growth are visible across snapshots; a continuous per-write
snapshotter defeats the *activity* channel (never content or attribution);
media that retain history below the `Storage` interface (some flash FTLs) and
OS artifacts outside the container are out of scope. Read §1 and §9 of
[`bordercrypt.md`](../bordercrypt.md) before relying on it for anything.

## Development

```sh
cargo test              # unit + e2e + doc tests
cargo clippy --all-targets
cargo run --release --example vault      # end-to-end demo
cargo run --release --example microbench # per-primitive timings
cargo bench             # criterion end-to-end benchmarks
```

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option. Unless you explicitly state
otherwise, any contribution intentionally submitted for inclusion in this crate
by you, as defined in the Apache-2.0 license, shall be dual licensed as above,
without any additional terms or conditions.
