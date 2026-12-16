# bordercrypt

**Plausibly deniable, post-quantum encrypted storage that survives repeated device searches, at messaging speed on an ordinary phone.**

> [!WARNING]
> **Research-grade software (`bordercrypt` itself is not yet externally audited).**
> The underlying lattice primitive ([`pq-rerand`](https://crates.io/crates/pq-rerand) v1.0) has passed an independent third-party cryptographic implementation audit (26 of 27 findings fixed upstream; the one remaining item is the application-level requirement to hide decryption outcomes, addressed here). `bordercrypt` itself has not yet had an external audit, so **do not use it to protect real people yet**.

---

## What problem does it solve?

Normal encryption hides *what* is in your files, not *that* you have secret files. If you are forced to unlock your phone or laptop (at a border crossing, checkpoint, or device seizure), an unreadable encrypted vault only invites further coercion.

Plausibly deniable storage lets you reveal an ordinary "decoy" workspace while keeping a hidden one undetectable. The hard problem is surviving **more than one inspection** (for example, entering and leaving a country):

- **Traditional hidden volumes fail on the second copy.** Tools like VeraCrypt hide a second volume inside "free" space. If an examiner copies your drive twice, anything that changed inside the supposedly empty space exposes the hidden volume.
- **`bordercrypt` is built for repeated inspections.** One container holds a fixed number of identical *slots* (e.g., 4 slots: one decoy you can reveal, one hidden session, and two unused dummies). Whenever you write to any slot, `bordercrypt` refreshes **every** slot at that position together, without needing the other slots' keys. Comparing two copies never shows *who* wrote or *what* was written.
- **Post-quantum by default.** Everything runs in pure software over Ring-LWE ([`pq-rerand`](https://crates.io/crates/pq-rerand) v1.0) plus AES-256-SIV, so an image archived today cannot be decrypted later by a quantum computer.

### How it works in 30 seconds

1. **One container, several independent files.** Each slot behaves like a normal growable file (`Read`, `Write`, `Seek`), backed by a flat file (`std::fs::File`), RAM, or any key-value store (SQLite, RocksDB, LMDB, redb, ...).
2. **Every write blends in.** Writing a block re-encrypts your block and publicly re-randomizes the matching block in every other slot, so all slots change together.
3. **Cover ticks and routine scrubs erase the activity footprint.** Comparing two snapshots still shows *which* positions changed (never by whom or with what). Cheap background `cover_tick()` calls blur that signal continuously, and a scheduled `reset_scrub()` wipes the slate clean.

---

## Performance

Measured on **8 physical devices** with the standard mobile geometry (`4` slots, `1024` blocks = ~15.5 MiB payload per session, 257 MiB container), durable writes on every commit, across all three persistent storage modes:

![bordercrypt performance across 8 physical devices](docs/benchmarks.png)

**What those numbers mean in practice:**

- **Fast enough for real-time messaging on every phone.** Even a 2022 mid-range phone sustains 51 to 73 durable, deniable 1 KiB messages/sec, and flagship phones hit 140 to 222 msg/s (far above human messaging speeds). Reads are 5x to 10x faster than writes.
- **Practical for document vaults.** 1.4 to 7.9 MiB/s sustained write and 13 to 75 MiB/s read on flat files (and up to 7.0 MiB/s write / 35 MiB/s read on SQLite WAL). Throughput is intentionally lower than raw flash speed because every write touches all 4 slots symmetrically (the deniability tax).
- **Pick the backend that matches your storage stack:**
  - **File + shadow journal (default):** Power-loss crash-atomic over any raw file (4 flushes per commit). Best standalone choice for strict in-place overwrite hygiene when nothing below provides atomicity.
  - **File, unjournaled (`.journaled(false)`):** **1.3x to 4.1x faster** messaging (1 flush per commit, no shadow copy or 2 MiB recovery scan). Use when crash atomicity is already handled below (e.g. copy-on-write snapshots or a higher-level WAL).
  - **SQLite WAL KV (`KvStorage` over C `libsqlite3`, 16 KiB `WITHOUT ROWID`, `synchronous = FULL`):** Batched reads and writes over lexicographically consecutive keys match or beat journaled flat files on **all 8 devices**: **2.7x to 6.0x faster** on Apple hardware (118 to 222 msg/s on Mac mini M2 and iPhones), **1.43x faster** on Linux `ext4` (199 vs 139 msg/s), and **1.00x to 1.40x** on Android (140 msg/s on Galaxy S24, 56 vs 40 msg/s on Pixel 8, 51 msg/s on Galaxy A53). Bulk reads pay modest B-tree / overflow-page overhead vs. contiguous flat files.

<details>
<summary><strong>Full 8-device benchmark tables &amp; methodology</strong></summary>

All runs use [`paper/bench/harness`](paper/bench/harness) (schema `bordercrypt-devbench-v4`), `n_slots = 4`, `capacity = 1024`, `block_size = 65536`, `plaintext_size = 15840`. Desktop and Mac mini use `--release` with `RUSTFLAGS="-C target-cpu=native"`; phones run stock portable `aarch64` builds via Firebase Device Run (iOS XCTest) and Firebase Test Lab (Android). All 8 devices run the same C `SqliteKvStore` adapter (`libsqlite3` from the OS on Linux/macOS/iOS, statically bundled `libsqlite3-sys` on Android to avoid JNI overhead) with `PRAGMA page_size = 16384`, `PRAGMA journal_mode = WAL`, `PRAGMA synchronous = FULL`, and a clustered `WITHOUT ROWID` primary key.

> **Apple durability note:** On macOS and iOS, Rust's `File::sync_data()` issues `fcntl(F_FULLFSYNC)` on every flush (~4 to 8 ms each). Apple's system `libsqlite3` uses `F_BARRIERFSYNC` on `PRAGMA synchronous = FULL` WAL commits and `F_FULLFSYNC` on checkpoints. On Linux `ext4` and Android `F2FS`, SQLite `synchronous = FULL` issues a full `fdatasync()` on every commit plus periodic autocheckpoints (every 1,000 16 KiB pages = 16 MiB).

#### Cryptographic Primitives (median ms, CPU-only)

| Device | OS / Hardware | `pq_keygen` | `encrypt` | `decrypt` | `rerand` | `cover` |
|---|---|---:|---:|---:|---:|---:|
| Linux Desktop | Linux 7.0 / Ryzen 7 260 (16T) | 0.40 | 0.56 | 0.16 | 0.26 | 0.57 |
| Mac mini M2 | macOS 25.6 / Apple M2 (8C) | 0.96 | 1.41 | 0.51 | 0.27 | 0.82 |
| iPhone 17 Pro | iOS 26.5.1 (`iPhone18,1`) | 0.23 | 0.85 | 0.39 | 0.20 | 0.55 |
| iPhone 16 Pro | iOS 18.3.2 (`iPhone17,1`) | 0.26 | 0.92 | 0.44 | 0.23 | 0.60 |
| iPhone SE 3 | iOS 26.3.1 (`iPhone14,6`) | 0.44 | 1.30 | 0.60 | 0.32 | 0.86 |
| Galaxy S24 | Android 16 / Snapdragon 8 Gen 3 | 0.46 | 1.48 | 0.58 | 0.38 | 1.00 |
| Pixel 8 | Android 15 / Tensor G3 | 0.81 | 3.02 | 1.24 | 0.51 | 1.47 |
| Galaxy A53 5G | Android 16 / Exynos 1280 | 0.79 | 2.85 | 1.31 | 0.84 | 2.16 |

#### Messaging &amp; Single-Block Latency Across Backends

Format: `1 KiB append median / p95 (ms)` and sustained `msg/s`.

| Device | `memory` (RAM) | `file` (journaled) | `file_unjournaled` | `kv` (SQLite WAL) |
|---|---:|---:|---:|---:|
| Linux Desktop | 4.1 / 5.6 ms (236 msg/s) | 7.0 / 8.7 ms (139 msg/s) | 3.7 / 5.0 ms (267 msg/s) | 4.7 / 6.9 ms (199 msg/s) |
| Mac mini M2 | 5.4 / 7.5 ms (181 msg/s) | 21.0 / 23.0 ms (48 msg/s) | 8.0 / 10.0 ms (117 msg/s) | 5.6 / 8.1 ms (170 msg/s) |
| iPhone 17 Pro | 4.0 / 5.6 ms (242 msg/s) | 26.0 / 32.0 ms (37 msg/s) | 7.0 / 8.3 ms (140 msg/s) | 4.3 / 6.2 ms (222 msg/s) |
| iPhone 16 Pro | 4.7 / 6.4 ms (210 msg/s) | 32.0 / 36.9 ms (31 msg/s) | 7.9 / 9.9 ms (127 msg/s) | 5.2 / 9.3 ms (169 msg/s) |
| iPhone SE 3 | 6.2 / 8.7 ms (156 msg/s) | 18.2 / 45.7 ms (44 msg/s) | 14.2 / 18.6 ms (67 msg/s) | 8.0 / 11.7 ms (118 msg/s) |
| Galaxy S24 | 7.6 / 10.6 ms (128 msg/s) | 7.6 / 10.8 ms (125 msg/s) | 5.8 / 8.5 ms (167 msg/s) | 6.8 / 10.0 ms (140 msg/s) |
| Pixel 8 | 9.4 / 12.5 ms (102 msg/s) | 25.1 / 33.9 ms (40 msg/s) | 10.5 / 13.8 ms (94 msg/s) | 15.5 / 25.6 ms (56 msg/s) |
| Galaxy A53 5G | 17.1 / 29.9 ms (54 msg/s) | 18.8 / 26.2 ms (51 msg/s) | 13.1 / 18.7 ms (73 msg/s) | 18.9 / 27.0 ms (51 msg/s) |

#### Maintenance, Overwrite &amp; Bulk I/O (Default Journaled `file` vs. `file_unjournaled` vs. `kv`)

| Device | `open` (ms) `file / unj / kv` | `overwrite` (ms) `file / unj / kv` | `bulk W` (MiB/s) `file / unj / kv` | `bulk R` (MiB/s) `file / unj / kv` | `scrub` (ms/stripe) `file / unj / kv` | `reset_scrub` (ms/stripe) `file / unj / kv` |
|---|---:|---:|---:|---:|---:|---:|
| Linux Desktop | 1.6 / 0.6 / 1.2 | 5.4 / 2.3 / 2.6 | 7.8 / 7.9 / 5.8 | 74.8 / 74.4 / 35.3 | 1.6 / 4.9 / 2.3 | 2.6 / 5.7 / 3.3 |
| Mac mini M2 | 4.2 / 2.0 / 2.6 | 20.0 / 6.0 / 3.1 | 4.8 / 5.8 / 5.4 | 28.8 / 28.8 / 21.3 | 2.2 / 1.7 / 1.9 | 4.6 / 4.1 / 4.3 |
| iPhone 17 Pro | 2.6 / 1.6 / 2.5 | 17.0 / 5.0 / 2.6 | 4.7 / 6.6 / 7.0 | 37.2 / 37.1 / 26.9 | 2.6 / 1.8 / 1.5 | 4.3 / 3.1 / 3.3 |
| iPhone 16 Pro | 4.8 / 2.1 / 2.4 | 25.9 / 6.8 / 2.6 | 4.8 / 6.4 / 5.3 | 33.7 / 32.1 / 23.0 | 4.1 / 1.6 / 2.0 | 5.8 / 3.6 / 4.4 |
| iPhone SE 3 | 3.2 / 4.7 / 4.0 | 16.0 / 9.5 / 4.3 | 1.4 / 4.8 / 1.8 | 22.0 / 23.6 / 13.1 | 10.5 / 4.9 / 6.0 | 11.7 / 7.6 / 6.7 |
| Galaxy S24 | 3.1 / 2.3 / 2.9 | 4.7 / 3.2 / 3.8 | 4.1 / 4.8 / 3.7 | 24.3 / 25.0 / 18.2 | 2.8 / 2.7 / 3.2 | 5.3 / 4.8 / 5.7 |
| Pixel 8 | 8.1 / 6.8 / 7.4 | 9.1 / 4.2 / 4.8 | 1.4 / 1.9 / 1.4 | 14.1 / 16.0 / 12.3 | 10.0 / 7.7 / 9.6 | 13.0 / 10.3 / 12.5 |
| Galaxy A53 5G | 5.7 / 4.3 / 7.1 | 11.2 / 7.4 / 10.5 | 1.5 / 2.2 / 1.1 | 13.3 / 13.1 / 7.2 | 8.8 / 5.6 / 10.3 | 13.0 / 10.8 / 15.3 |

#### Scaling &amp; Growth Extras (Linux Desktop / Mac mini M2)

- **Linear in `n_slots` (`memory`, `capacity = 256`):** `overwrite` takes 1.55 / 2.63 / 4.97 ms on Linux (2.33 / 3.26 / 5.13 ms on Mac mini M2) at `n_slots` = 2 / 4 / 8.
- **64-stripe growth event (16 MiB):** Linux 59.1 / 61.1 / 56.6 / 95.3 ms (`memory / file / file_unjournaled / kv`); Mac mini M2 57.0 / 82.0 / 71.0 / 86.5 ms.
- **Reproduce locally:** `cargo run --release --manifest-path paper/bench/harness/Cargo.toml`.

</details>

---

## Quickstart: Two End-to-End Examples

Add `bordercrypt` to `Cargo.toml` (not yet published to crates.io):

```toml
[dependencies]
bordercrypt = { path = "path/to/bordercrypt" }
```

### Example 1: Durable file-backed vault (decoy + hidden session)

Every write is fsync'd and power-loss atomic through the built-in shadow journal. In a real app, derive unlock secrets from passwords with Argon2id using `container_info(&mut store)?.salt`.

```rust
use bordercrypt::{
    cover_tick, create_session, format, reset_scrub, FormatOptions, Volume,
};
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};

const DOMAIN: &[u8] = b"com.example.myapp.vault";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::temp_dir().join("vault.bordercrypt");
    let mut store = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)?;

    // High-entropy unlock secrets (>= 32 bytes; derive from passwords via Argon2id).
    let decoy_secret  = [0x11u8; 32]; // reveal under coercion
    let hidden_secret = [0x22u8; 32]; // deny this slot exists

    // 1. One-time setup (perform in private): 4 slots x 64 blocks (~1 MiB/session).
    format(&mut store, &FormatOptions::new(4, 64).growable(true))?;
    create_session(&mut store, DOMAIN, 0, &decoy_secret)?;
    create_session(&mut store, DOMAIN, 2, &hidden_secret)?;

    // 2. Daily use: open a session by (slot, secret) and use it like a normal file.
    let mut decoy = Volume::open(&mut store, DOMAIN, 0, &decoy_secret)?;
    decoy.as_file(&mut store).write_all(b"grocery list, travel itinerary")?;

    let mut hidden = Volume::open(&mut store, DOMAIN, 2, &hidden_secret)?;
    {
        let mut f = hidden.as_file(&mut store);
        f.write_all(b"the real notes")?;
        f.seek(SeekFrom::Start(4))?;
        let mut word = [0u8; 4];
        f.read_exact(&mut word)?;
        assert_eq!(&word, b"real");
    }

    // Wrong secrets and unused dummy slots return the same generic error.
    assert!(Volume::open(&mut store, DOMAIN, 1, &hidden_secret).is_err());

    // 3. Ongoing deniability maintenance:
    //    - Call cover_tick() periodically (on app open / timer / incoming message).
    //    - Run reset_scrub() on a routine schedule (e.g. daily while charging).
    cover_tick(&mut store)?;
    reset_scrub(&mut store, DOMAIN, &[(0, &decoy_secret), (2, &hidden_secret)])?;

    std::fs::remove_file(&path)?;
    Ok(())
}
```

Run the repository's complete on-disk demo with `cargo run --release --example vault`.

### Example 2: Using a key-value store (or disabling the shadow journal)

If your app already persists state in a KV store (SQLite, redb, LMDB, IndexedDB, ...), implement the two-method [`KvStore`](src/storage.rs) trait (`atomic_batch_read` and `atomic_batch_write`) and wrap it in `KvStorage::new(kv, prefix)`. Keys are ordered so contiguously read and written blocks are consecutive in lexicographical / prefix-sorted KV stores, and every batch arrives in ascending key order. If a store does not support atomic batches natively, wrap its single-key operations in a thin adapter; `bordercrypt` never uses its shadow journal on KV backends.

```rust
use bordercrypt::{
    create_session, format, FormatOptions, KvStorage, KvStore, MemoryKvStore, Result, Volume,
};
use std::io::Write;

const DOMAIN: &[u8] = b"com.example.myapp.kv";

// Implementing `KvStore` for SQLite, redb, LMDB, etc. is just two methods:
struct MyKv(MemoryKvStore);
impl KvStore for MyKv {
    fn atomic_batch_read(&mut self, keys: &[&[u8]]) -> Result<Vec<Option<Vec<u8>>>> {
        self.0.atomic_batch_read(keys)
    }
    fn atomic_batch_write(&mut self, entries: &[(&[u8], &[u8])]) -> Result<()> {
        self.0.atomic_batch_write(entries)
    }
}

fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let secret = [0x33u8; 32];

    // All entries live under the caller-chosen prefix (e.g. b"vault:"):
    //   prefix || 0x00                       -> container header
    //   prefix || 0x01 || slot               -> slot public key
    //   prefix || 0x02 || slot               -> slot keyslot
    //   prefix || 0x03 || block_be64 || slot -> ciphertext block
    let mut store = KvStorage::new(MyKv(MemoryKvStore::new()), b"vault:");

    format(&mut store, &FormatOptions::new(4, 32))?;
    create_session(&mut store, DOMAIN, 0, &secret)?;

    let mut vol = Volume::open(&mut store, DOMAIN, 0, &secret)?;
    vol.as_file(&mut store).write_all(b"stored inside a KV backend")?;

    let mut out = vec![0u8; vol.len() as usize];
    vol.read_at(&mut store, 0, &mut out)?;
    assert_eq!(&out, b"stored inside a KV backend");
    Ok(())
}
```

On flat files where the layer below already provides crash atomicity (or for scratch/reconstructible volumes), you can also disable the shadow journal directly:

```rust
format(&mut file, &FormatOptions::new(4, 1024).journaled(false))?;
```

---

## Security: What You Get, and What You Don't

Formal definitions, proofs, and quantified bounds are in the accompanying paper ([`paper/`](paper)). In plain, honest terms:

### What is guaranteed (reduces to Ring-LWE via `pq-rerand` v1.0)

- **One snapshot reveals nothing.** Every block of every slot is computationally indistinguishable from random bytes, all slots occupy identical space, and empty dummy slots look identical to active hidden sessions. A single statistical term from decryption-noise growth on a revealed decoy block is bounded from `pq-rerand` v1.0's exact discrete tables at `~4.77 x 10^-8 * sqrt(sum(Delta^2))` (below `10^-3` for up to ~21,000 hidden appends since the decoy was last freshly encrypted).
- **Multiple snapshots reveal at most an activity map, never who or what.**
  - An **outsider** comparing snapshots sees only *which stripes changed* between copies.
  - A **coerced key holder** (who forced you to unlock a decoy slot) can additionally count *how many times* each stripe was re-randomized between copies.
  - Neither can tell *which* slot wrote, whether a change was a real write or a `cover_tick`, or anything about hidden content, jointly across any number of snapshots.
- **You control and can erase the activity map.** Routine `cover_tick()` calls mask light activity in ambient noise; `scrub()` zeroes the outsider channel completely; `reset_scrub()` (given your own secrets) freshly re-encrypts your slots and zeroes the key-holder count channel as well. The attacks are implemented and tested on real containers (`cargo run --release --features forensics --example attack`).
- **Post-quantum confidentiality and deniability.** Built on Ring-LWE (`pq-rerand` v1.0, targeting ~128-bit classical/post-quantum core-SVP security) plus AES-256-SIV and HKDF-SHA256. No RSA or elliptic curves anywhere.
- **No unlock oracle.** Wrong secret, wrong domain, dummy slot, and tampered keyslot all fail with one identical generic error.
- **Power-loss atomicity and a silent journal.** With journaling enabled (the default for flat files), every commit is validated under exhaustive power-loss fault injection and ends by wiping the journal back to a single fixed public constant (zero bytes + fixed clean header), so clean snapshots leave no trace of the last operation's size or location.

### What is NOT guaranteed (honest limits)

- **Setup and management are visible across snapshots.** `format`, `create_session`, `delete_session`, `change_secret`, and container growth alter key material or container size. Do these in private; daily reads, writes, and cover ticks are the deniable steady state.
- **A continuous, per-write observer sees activity.** If an adversary images your device after every single write, they can see *that* something changed (still never who or what). Hiding activity against a per-write observer requires rewriting the whole container per write (`scrub`).
- **The container itself is not hidden.** `bordercrypt` hides *sessions inside a container*, not the fact that `bordercrypt` is installed or that a container file exists.
- **Storage and OS leaks below the interface are out of scope.** Guarantees cover the bytes handed to the storage backend. Flash wear-leveling / FTLs retaining old physical pages, OS search indexes, thumbnails, swap, and crash dumps must be handled by the platform and app. Likewise, KV engines can retain pre-overwrite ciphertexts internally (uncheckpointed WAL frames, CoW B-tree freelists, or LSM SSTables): on SQLite WAL, checkpoint and truncate (`PRAGMA wal_checkpoint(TRUNCATE)`) after a `scrub` / `reset_scrub`, avoid LSM-trees when strict at-rest history erasure matters, or use in-place flat files.
- **No tamper-proof availability or live-compromise defense.** Anyone with raw write access can destroy data, and a compromised device running while a session is unlocked can read that session in RAM.
- **Not yet externally audited.** `pq-rerand` v1.0 is audited; `bordercrypt` itself is not yet audited.

<details>
<summary><strong>Operational &amp; integrator security checklist (for experts)</strong></summary>

- **Cover vs. routine keyed resets:** Schedule `cover_tick()` continuously (on app open, message receipt, timer) to keep an outsider's multi-snapshot advantage low. Against a coerced decoy key holder, cover alone only hides *light* activity; schedule `reset_scrub()` routinely (e.g., daily while charging, ~2.5 to 19 s at `capacity = 1024`) so the exposure window is only activity since the last completed pass. Run scrubs on a fixed routine rather than right before travel so the all-stripes-changed diff is normal behavior.
- **Never retry or rewrite on a failed read (CCA / malleability defense):** Re-randomizable ciphertexts are malleable; Olejnik and Naskrecki (arXiv:2608.21986, sec. 4.6) show key recovery in ~16k to 131k adaptive queries against an *accept/reject oracle*. `bordercrypt` exposes no such oracle: reads never mutate storage, authentication failures collapse into one generic error, and `Volume::open` refuses to open unless *both* replicated length records authenticate. Applications must uphold this: never "auto-repair" a block that failed decryption, and lock the session immediately on `Error::Corrupted`. Use `Volume::open_degraded` only as an explicit, user-confirmed data-recovery action.
- **Public-key binding:** Slot public keys are public (needed for keyless re-randomization). Each keyslot binds its own public key in AAD and `Volume::open` verifies `PublicKey::verify_against` in constant time, turning key substitution on your slot into a clean `WrongSecret` refusal with zero writes.
- **Memory &amp; stack hygiene:** `pq-rerand` v1.0 and `bordercrypt` keep keys in zeroized heap buffers, wipe transient frames, and use pure-integer constant-time samplers with branchless NTT/decryption (`tests/stack_residue.rs` verifies zero residue across 3 MiB of dead stack; `tests/e2e.rs` verifies operation within a 256 KiB thread stack). Swap, hibernation, and live crash dumps remain platform responsibilities.
- **Re-randomization noise budget:** Each block tolerates ~`1.4 x 10^10` re-randomizations since its last fresh encryption (centuries at human rates; years even at saturated throughput). Any write by that slot or any `reset_scrub` holding its secret resets the noise budget.
- **Resumable passes:** `scrub_from` and `reset_scrub_from` commit in stripe batches and report each durable boundary via a callback so an interrupted pass can resume cleanly. A partial pass leaves a visibly partial prefix, so always finish an interrupted pass.
- **Application invariants:** Track your own slot indices (`create_session` intentionally cannot detect an occupied slot without its secret and will overwrite it). Serialize all access to a container behind a single writer (no internal locking). Derive high-entropy secrets (>= 32 bytes) with a memory-hard KDF (e.g., Argon2id) over `container_info(store)?.salt`. Check backend durability: `std::fs::File` calls `sync_data()`, whereas `StdIoStorage` only flushes userspace buffers.

</details>

---

## API at a Glance

| Item | Purpose |
|---|---|
| `format(store, opts)` | Create a new container (all slots start as dummies; `.growable(bool)`, `.journaled(bool)`) |
| `container_info(store)` | Public geometry, journal flag, and KDF salt (no secrets needed) |
| `create_session` / `delete_session` / `change_secret` | Slot lifecycle *(management operations: perform in private)* |
| `Volume::open` / `Volume::open_degraded` | Unlock a session (`open_degraded` is for explicit user-confirmed salvage only) |
| `Volume::{read_at, write_at, set_len, len, capacity}` | Positional file I/O |
| `Volume::as_file(store)` | `std::io::{Read, Write, Seek}` adapter |
| `cover_tick(store)` | One append-shaped cover tick (1 random data stripe + 1 metadata stripe) |
| `scrub` / `scrub_from` | Re-randomize every stripe (erases outsider snapshot diff) |
| `reset_scrub` / `reset_scrub_from` | Freshly re-encrypt held slots + re-randomize others (erases key-holder count channel too) |
| `Storage` (`File`, `MemoryStorage`, `StdIoStorage`, `FlatStorage`) | Continuous byte-store backends (shadow journal on by default) |
| `KvStore` / `KvStorage::new(kv, prefix)` / `MemoryKvStore` | Key-value store backend (`atomic_batch_read` / `atomic_batch_write`, sorted consecutive keys, no shadow journal) |
| Feature `forensics` | Off by default; exposes secret-key / noise extraction for self-assessment (`examples/attack.rs`) |

<details>
<summary><strong>Container geometry &amp; resource costs</strong></summary>

With `n` slots, 64 KiB ciphertext blocks, and 15,840 payload bytes per block:

| Operation | Crypto cost | Storage I/O |
|---|---|---|
| Read `k` blocks | `k` decryptions | `k * n * 64 KiB` read |
| Write `k` blocks | `k` encrypts + `k(n - 1)` rerands (+1 metadata stripe on append) | `(k + 1) * n * 64 KiB` read + write |
| `cover_tick` | `2n` rerands (1 data + 1 metadata stripe) | `2n * 64 KiB` read + write |
| `Volume::open` | 1 keyslot unwrap + 2 decryptions | `~(n + 2n/16) * 64 KiB` read |
| `scrub` | `T * n` rerands | Full container read + write |
| `format` | `n * (capacity + 2)` encryptions | Full container write |

- **Space:** `64 B + n * 96 KiB + (capacity + 2) * n * 64 KiB` (plus shadow journal region when journaled) = `~4.1x` lattice expansion times `n` slots.
- **Peak RAM:** < 5 MiB (one batched stripe span + cached public keys).
- **Parallelism:** Hot path is single-threaded for portability (including wasm); the `(n - 1)` re-randomizations per stripe are embarrassingly parallel.

</details>

---

## Development & Benchmarks

```sh
cargo test                               # unit, e2e, crash-injection, stack-residue & doc tests
cargo clippy --all-targets               # lint check
cargo run --release --example vault      # end-to-end file-backed demo
cargo run --release --example microbench # per-primitive timings
cargo bench                              # criterion benchmarks
```

The cross-platform mobile and desktop benchmark suite lives in [`paper/bench/`](paper/bench).

## License

Dual-licensed under [Apache License 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
