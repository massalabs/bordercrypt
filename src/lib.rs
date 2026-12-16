//! # bordercrypt
//!
//! Plausibly deniable multi-session encrypted storage over a single, generic
//! backing store, built on the post-quantum re-randomizable encryption scheme
//! **pq-rerand**.
//!
//! A bordercrypt *container* holds `n` secret-protected *sessions* of
//! identical on-disk size. Each session behaves like an ordinary growable file
//! (read / write / seek). The container is designed so that a **single storage
//! snapshot reveals nothing** about how many sessions are real, which are
//! dummies, or how much data any of them holds: every slot's contents are
//! indistinguishable from uniform randomness (IND$), and all slots occupy
//! identical space by construction. Across *multiple* snapshots, symmetric
//! stripe rewrites plus caller-scheduled [`cover_tick`] traffic make hidden
//! writes statistically indistinguishable from cover re-randomization; see the
//! protocol specification for the quantified analysis and honest limitations
//! (management operations, container growth, continuous observation).
//!
//! ## Design at a glance
//!
//! * **One backing store, interlaced.** Block `b` of every slot forms one
//!   contiguous *stripe*; a write to any session rewrites its whole stripe
//!   (genuine block for the writer, public re-randomization for everyone else)
//!   as one contiguous read, an in-memory left-to-right pass, and one
//!   contiguous write. Within a rewritten stripe, *which* session wrote is
//!   cryptographically hidden. Write amplification is `n_slots`×; nothing else
//!   is touched, so costs stay proportional to the data written
//!   (mobile-friendly). Pure reads also fetch whole stripes, blurring
//!   backing-store read patterns.
//! * **Synchronous durability with optional shadow journal.** Every mutating
//!   call writes through and flushes before returning. On continuous byte
//!   storage, stripe rewrites commit through a built-in shadow [`journal`] by
//!   default (power-loss atomic on any store; disable with
//!   [`FormatOptions::journaled`]`(false)` when atomicity is provided below
//!   the interface or not needed). On key-value storage ([`KvStorage`]), no
//!   shadow journal is used and crash atomicity is delegated to the KV store
//!   via [`KvStore::atomic_batch_write`]. See [`session`] and [`journal`] for exact
//!   boundaries.
//! * **Generic I/O (continuous or key-value).** Container and session
//!   operations accept any [`Backend`]:
//!   - **Continuous byte storage ([`Storage`]):** [`std::fs::File`] (durable
//!     on-disk, `sync_data` on flush), [`MemoryStorage`] (in-RAM),
//!     [`StdIoStorage`] (any `Read + Write + Seek`), or any custom `Storage`
//!     wrapped in [`FlatStorage::new`].
//!   - **Key-value storage ([`KvStore`] + [`KvStorage`]):** wrap any generic
//!     KV store (`atomic_batch_read`, `atomic_batch_write`) with a
//!     caller-chosen key prefix via [`KvStorage::new(kv, prefix)`].
//!     [`MemoryKvStore`] provides an in-memory reference implementation.
//!
//!   The library never touches a file system itself, so the same code runs on
//!   servers, mobile, and wasm, and can back a VeraCrypt-style virtual disk.
//! * **Minimal and unopinionated.** The library takes high-entropy *unlock
//!   secrets*, not passwords; do password hashing externally (e.g. Argon2id
//!   with the public container salt from [`container_info`]). All key
//!   derivations and AADs are domain-separated under an application-chosen
//!   base domain string, with length-prefixed (collision-free) encoding.
//! * **Pure software.** No secure hardware, enclaves, or monotonic counters.
//!
//! ## Quick start
//!
//! ```
//! use bordercrypt::{format, create_session, FormatOptions, MemoryStorage, Volume};
//! use std::io::{Read, Seek, SeekFrom, Write};
//!
//! const DOMAIN: &[u8] = b"com.example.myapp.vault";
//! let mut store = MemoryStorage::new();
//!
//! // One-time setup (do this in private): 4 slots × 32 data blocks (~495 KiB each).
//! format(&mut store, &FormatOptions::new(4, 32).growable(true)).unwrap();
//! // Unlock secrets are caller-derived high-entropy bytes (e.g. Argon2id of a
//! // password, computed by the application).
//! create_session(&mut store, DOMAIN, 0, &[0x11; 32]).unwrap();
//! create_session(&mut store, DOMAIN, 2, &[0x22; 32]).unwrap();
//!
//! // Daily use: open one session by (index, secret) and use it like a file.
//! let mut vol = Volume::open(&mut store, DOMAIN, 2, &[0x22; 32]).unwrap();
//! let mut file = vol.as_file(&mut store);
//! file.write_all(b"the archive").unwrap();
//! file.seek(SeekFrom::Start(4)).unwrap();
//! let mut word = [0u8; 7];
//! file.read_exact(&mut word).unwrap();
//! assert_eq!(&word, b"archive");
//!
//! // Cover traffic: schedule freely (timer, app-open, ...).
//! bordercrypt::cover_tick(&mut store).unwrap();
//! ```
//!
//! ## Operational guidance
//!
//! * [`format()`], [`create_session`], [`delete_session`] and [`change_secret`]
//!   are **management operations**: they modify a slot's key material, which
//!   is observable across snapshots. Perform them in private.
//! * Routine [`Volume`] reads/writes and [`cover_tick`]s are the deniable
//!   steady state.
//! * **One writer at a time.** The library performs no internal locking;
//!   serialize all access to a container behind a single owner (see the
//!   [`session`] module docs for the precise contract).
//! * **Memory and stack hygiene.** `pq-rerand` v1.0 stores all keys,
//!   ciphertexts, and transient lattice secrets in zeroized heap buffers and
//!   wipes its sampling/encryption stack frames; `bordercrypt` likewise keeps
//!   the AES-SIV root key on the heap and runs AEAD verification inside
//!   `pq_rerand::decrypt_slot`'s single-call zeroized buffer. Operations run
//!   comfortably on standard mobile secondary thread stacks (≤ 512 KiB).
//! * This crate (`bordercrypt`) has **not yet been externally audited**
//!   (the underlying `pq-rerand` v1.0 primitive has undergone an
//!   independent cryptographic implementation audit).
//!
//! ## Non-goals
//!
//! Hiding the *existence* of the container, availability under vandalism (any
//! raw-store writer can destroy data), rollback protection, and security under
//! live compromise of an unlocked device are out of scope; see the spec.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

// Container offsets are `u64` and I/O buffers are `usize`-indexed; the crate
// assumes they interconvert losslessly. 64 KiB-block containers make no
// sense under a 32-bit address space, so reject such targets outright
// rather than audit every cast for truncation.
#[cfg(not(target_pointer_width = "64"))]
compile_error!("bordercrypt requires a 64-bit target (u64 offsets are used as buffer sizes)");

pub mod container;
pub mod crypto;
pub mod error;
pub mod journal;
pub mod layout;
pub mod session;
pub mod storage;

pub use container::{
    change_secret, container_info, cover_tick, create_session, delete_session, format, reset_scrub,
    reset_scrub_from, scrub, scrub_from, ContainerInfo, FormatOptions, META_STRIPES,
    MIN_SECRET_LEN,
};
pub use crypto::{BLOCK_SIZE, PLAINTEXT_SIZE};
pub use error::{Error, Result};
pub use journal::recover_container;
pub use session::{SessionFile, Volume, MAX_IO_STRIPES};
pub use storage::{
    Backend, FlatStorage, KvStorage, KvStore, MemoryKvStore, MemoryStorage, StdIoStorage, Storage,
};
