//! Unlocked sessions: [`Volume`] (positional API) and [`SessionFile`]
//! (`std::io::Read + Write + Seek` adapter).
//!
//! A `Volume` is the minimal state of one unlocked session: its secret key,
//! its root key, the cached (public) container geometry, and the session's
//! current logical length. It does **not** own the backing store — every
//! operation borrows the caller's [`Storage`], so the library stays agnostic
//! of where bytes live and callers keep full control of I/O.
//!
//! # I/O pattern
//!
//! Both reads and writes operate on whole **stripe spans**:
//!
//! 1. one contiguous [`Storage::read_at`] covering all `n_slots` blocks of
//!    every touched stripe (plus consecutive stripes when the access spans
//!    several blocks);
//! 2. an in-memory left-to-right pass over the loaded blocks — re-randomize
//!    the other slots' blocks, re-encrypt this session's blocks that changed;
//! 3. for writes, one contiguous [`Storage::write_at`] putting the whole span
//!    back (reads write nothing).
//!
//! Spans longer than [`MAX_IO_STRIPES`] are processed in bounded-memory
//! batches. Because even pure reads fetch entire stripes, the backing-store
//! *read* access pattern does not reveal which slot inside a stripe was of
//! interest either.
//!
//! # Durability and what is (and isn't) crash-atomic
//!
//! Every mutating call issues all of its backing-store writes and calls
//! [`Storage::flush`] **before returning** — no write-back cache, nothing
//! deferred — so a crash or power loss immediately after a *successful* call
//! cannot lose that call's data (given a durable `flush`, e.g.
//! [`std::fs::File`]'s `sync_data`).
//!
//! Crash *atomicity* is provided for the operations a messaging workload
//! relies on, and its boundaries are stated precisely.
//!
//! **Stripe-write atomicity assumption.** Every stripe rewrite also
//! re-randomizes the *other* sessions' blocks at that offset in one
//! contiguous write. The guarantees below fully protect the **writing**
//! session by ordering alone; protecting **co-resident** sessions' blocks
//! (data or metadata) inside a stripe torn mid-write by power loss
//! additionally assumes the backing [`Storage`] persists an individual
//! stripe write (`n_slots × 64 KiB` contiguous) all-or-nothing. A torn
//! co-resident block is detected as corrupt on read (never mis-decrypted)
//! and is replaced with cover by the next rewrite of that stripe — i.e.
//! without the assumption, a crash at the worst moment can destroy another
//! session's block at the torn offset. Backing stores without atomic
//! multi-block writes should sit behind a journaling/shadow layer if this
//! matters to the deployment.
//!
//! The per-operation boundaries:
//!
//! * **Appends and grows are atomic.** New data stripes are persisted before
//!   the length record, so a crash mid-append leaves the old length in force
//!   and the half-written tail simply invisible — never corrupt. The length
//!   record is ping-pong replicated across two metadata blocks, so a torn
//!   metadata write recovers the previous record ([`Volume::open`] takes the
//!   newest that authenticates).
//! * **Shrink is atomic in the safe direction.** Truncation crypto-shreds the
//!   discarded tail *before* committing the shorter length, so a committed
//!   short length always implies the tail is gone. A crash mid-shrink leaves
//!   the *old* length with a partially-shredded tail; re-running the same
//!   `set_len` completes it. Until then, reads within the truncated range may
//!   return [`Error::Corrupted`] rather than the old bytes — acceptable
//!   because that data was being deleted, but callers that must survive a
//!   crash mid-shrink should re-apply the intended length on reopen.
//! * **In-place overwrites of already-live data are durable-on-return but not
//!   transactional.** Like writing to an ordinary file, a crash *during* an
//!   overwrite that spans multiple stripes can leave some stripes updated and
//!   others not (each individual stripe write is assumed all-or-nothing at the
//!   granularity the backing [`Storage`] provides; a genuinely torn stripe is
//!   detected as [`Error::Corrupted`] on read, never mis-decrypted). If you
//!   need overwrite transactions, layer them above `bordercrypt` (e.g. a small
//!   write-ahead log inside a session, or copy-on-write at the application
//!   level).
//!
//! # Concurrency contract (single writer)
//!
//! The library performs no internal locking. A container must have **at most
//! one writer at a time** across all sessions, processes, and machines: a
//! [`Volume`] caches the container geometry and its session's length/sequence
//! state at [`open`](Volume::open) time, and stripe rewrites are
//! read-modify-write cycles that assume exclusive access to the store.
//! Concurrent writers (two `Volume`s on any slots, or a `Volume` plus
//! [`cover_tick`](crate::cover_tick)/[`scrub`](crate::scrub) in another
//! thread) can silently corrupt data. Readers are only safe if nothing is
//! writing. Serialize all access to one container behind one owner — e.g. a
//! mutex or a single I/O task — exactly as you would for a raw block device.

use zeroize::Zeroizing;

use pq_rerand::keygen::{PublicKey, SecretKey};

use crate::container::{encrypt_meta_block, grow, read_all_pks, unlock_keyslot, META_STRIPES};
use crate::crypto::{
    block_aad, block_key, cover_block, decrypt_block, encrypt_block, rerandomize_or_cover,
    BLOCK_SIZE, PLAINTEXT_SIZE, ROOT_KEY_SIZE,
};
use crate::error::{Error, Result};
use crate::layout::Header;
use crate::storage::Storage;

const PT: u64 = PLAINTEXT_SIZE as u64;

/// Maximum stripes per backing-store I/O batch. Bounds peak buffer memory at
/// `MAX_IO_STRIPES × n_slots × 64 KiB` (e.g. 4 MiB for 8 slots) while keeping
/// large accesses down to a handful of contiguous I/O calls.
pub const MAX_IO_STRIPES: u64 = 8;

/// What to do with this session's own block while rewriting a stripe span.
enum OwnOp<'a> {
    /// Patch payload bytes `[start, end)` (absolute session offsets) from
    /// `src` (`None` = zeros); blocks starting past `old_total` are treated as
    /// fresh (all-zero) rather than decrypted.
    Patch {
        start: u64,
        end: u64,
        src: Option<&'a [u8]>,
        old_total: u64,
    },
    /// Zero the payload tail from absolute session offset `from` (truncation
    /// boundary block).
    ZeroTail { from: u64 },
    /// Write a metadata record (ping-pong length record).
    Meta { seq: u64, total: u64 },
    /// Replace with a fresh cover block (crypto-shred).
    Shred,
}

/// An unlocked session: keys plus cached geometry. Secrets are zeroized on
/// drop. Obtain one with [`Volume::open`]; then use
/// [`read_at`](Volume::read_at) / [`write_at`](Volume::write_at) /
/// [`set_len`](Volume::set_len), or wrap it into a standard file-like object
/// with [`as_file`](Volume::as_file).
pub struct Volume {
    slot: u8,
    domain: Vec<u8>,
    header: Header,
    sk: SecretKey,
    root_key: Zeroizing<[u8; ROOT_KEY_SIZE]>,
    /// All slots' public keys (public data), cached for stripe rewrites.
    pks: Vec<PublicKey>,
    total_len: u64,
    meta_seq: u64,
    /// Metadata block (0 or 1) that the *next* length record will go to.
    meta_next: u64,
}

impl Volume {
    /// Unlock session `slot` with the caller-derived unlock `secret` under the
    /// application's base `domain` separator (must match the values used at
    /// [`create_session`](crate::create_session) time).
    ///
    /// Returns [`Error::WrongSecret`] for a wrong secret, wrong domain, and
    /// dummy (unused) slot alike — these are **indistinguishable by design**,
    /// which is exactly the property that hides whether a slot is in use.
    ///
    /// [`Error::Corrupted`] is returned only *after* the secret has correctly
    /// unwrapped the keyslot but the session's metadata does not authenticate
    /// (a damaged container). This is not a deniability oracle: reaching it
    /// requires already holding the correct secret, so it reveals nothing to
    /// an adversary who does not. Callers holding the secret can treat
    /// `Corrupted` as "right key, damaged data".
    pub fn open<S: Storage>(store: &mut S, domain: &[u8], slot: u8, secret: &[u8]) -> Result<Self> {
        let header = Header::read_from(store)?;
        header.check_slot(slot)?;
        let (sk, root_key) = unlock_keyslot(store, &header, domain, slot, secret)?;
        let pks = read_all_pks(store, &header)?;

        let mut vol = Volume {
            slot,
            domain: domain.to_vec(),
            header,
            sk,
            root_key,
            pks,
            total_len: 0,
            meta_seq: 0,
            meta_next: 1,
        };

        // Read both metadata stripes with one contiguous read; newest valid
        // record wins (ping-pong recovery).
        let n = usize::from(vol.header.n_slots);
        let mut span = vec![0u8; META_STRIPES as usize * n * BLOCK_SIZE];
        store.read_at(vol.header.stripe_offset(0), &mut span)?;
        let mut best: Option<(u64, u64, u64)> = None; // (seq, len, block)
        for meta_block in 0..META_STRIPES {
            if let Some(pt) = vol.decrypt_own_in_span(&span, 0, meta_block) {
                let seq = u64::from_be_bytes(pt[0..8].try_into().unwrap());
                let len = u64::from_be_bytes(pt[8..16].try_into().unwrap());
                if best.map_or(true, |(s, _, _)| seq > s) {
                    best = Some((seq, len, meta_block));
                }
            }
        }
        let (seq, len, block) = best.ok_or(Error::Corrupted)?;
        // A recovered length that exceeds capacity means the metadata (or the
        // header it is interpreted against) is inconsistent; refuse rather
        // than expose an out-of-range length that later reads would trip over.
        if len > (vol.header.n_stripes - META_STRIPES) * PT {
            return Err(Error::Corrupted);
        }
        vol.meta_seq = seq;
        vol.total_len = len;
        vol.meta_next = 1 - block;
        Ok(vol)
    }

    /// This session's slot index.
    #[must_use]
    pub fn slot(&self) -> u8 {
        self.slot
    }

    /// Current logical length of the session's data, in bytes.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.total_len
    }

    /// Whether the session currently holds no data.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.total_len == 0
    }

    /// Current capacity in bytes (grows automatically on growable containers).
    #[must_use]
    pub fn capacity(&self) -> u64 {
        (self.header.n_stripes - META_STRIPES) * PT
    }

    /// Read up to `buf.len()` bytes at `offset`. Returns the number of bytes
    /// read (short only at end-of-data; `0` iff `offset ≥ len`). Reads never
    /// mutate the container, and always fetch whole stripes (see module docs).
    pub fn read_at<S: Storage>(
        &mut self,
        store: &mut S,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        if offset >= self.total_len || buf.is_empty() {
            return Ok(0);
        }
        let end = self.total_len.min(
            offset
                .checked_add(buf.len() as u64)
                .ok_or(Error::OutOfBounds)?,
        );
        let first = META_STRIPES + offset / PT;
        let last = META_STRIPES + (end - 1) / PT;
        let n = usize::from(self.header.n_slots);

        let mut done = 0usize;
        let mut batch_first = first;
        while batch_first <= last {
            let batch_last = last.min(batch_first + MAX_IO_STRIPES - 1);
            let stripes = (batch_last - batch_first + 1) as usize;
            let mut span = vec![0u8; stripes * n * BLOCK_SIZE];
            store.read_at(self.header.stripe_offset(batch_first), &mut span)?;
            for b in batch_first..=batch_last {
                let pt = self
                    .decrypt_own_in_span(&span, batch_first, b)
                    .ok_or(Error::Corrupted)?;
                let block_start = (b - META_STRIPES) * PT;
                let from = offset.max(block_start);
                let to = end.min(block_start + PT);
                let a = (from - block_start) as usize;
                let z = (to - block_start) as usize;
                buf[done..done + (z - a)].copy_from_slice(&pt[a..z]);
                done += z - a;
            }
            batch_first = batch_last + 1;
        }
        Ok(done)
    }

    /// Write all of `data` at `offset`, extending the session as needed (any
    /// gap between the previous end and `offset` reads back as zeros). On a
    /// fixed-capacity container, writes past capacity fail with
    /// [`Error::OutOfBounds`]; growable containers grow transparently (in
    /// growth-chunk units).
    ///
    /// Durable before return: data stripes first, then the length record, then
    /// [`Storage::flush`].
    pub fn write_at<S: Storage>(&mut self, store: &mut S, offset: u64, data: &[u8]) -> Result<()> {
        if offset > self.total_len {
            // Zero-fill the gap first (its own span writes + length record).
            self.write_range(store, self.total_len, offset - self.total_len, None)?;
        }
        self.write_range(store, offset, data.len() as u64, Some(data))?;
        store.flush()
    }

    /// Set the session length. Growing zero-fills; shrinking crypto-shreds the
    /// truncated blocks (they are overwritten with fresh cover, so the data is
    /// gone from the container, not merely unreferenced).
    pub fn set_len<S: Storage>(&mut self, store: &mut S, new_len: u64) -> Result<()> {
        use core::cmp::Ordering;
        match new_len.cmp(&self.total_len) {
            Ordering::Equal => return Ok(()),
            Ordering::Greater => {
                self.write_range(store, self.total_len, new_len - self.total_len, None)?;
            }
            Ordering::Less => {
                let old_len = self.total_len;
                // Crypto-shred the truncated data BEFORE committing the shorter
                // length. This ordering makes shrink retry-safe: while shredding
                // runs, `total_len` is still `old_len`, so if any step fails a
                // retry re-enters this `Less` branch and redoes the whole shrink
                // (shredding is idempotent). The short length therefore only
                // becomes visible once the tail is provably gone — a committed
                // short length can never coexist with recoverable tail data.
                //
                // Zero the tail of the boundary block, if partial.
                if new_len % PT != 0 {
                    let b = META_STRIPES + new_len / PT;
                    self.process_span(store, b, b, OwnOp::ZeroTail { from: new_len })?;
                }
                // Replace fully truncated blocks with fresh cover.
                let first_dead = META_STRIPES + new_len.div_ceil(PT);
                let last_old = META_STRIPES + (old_len - 1) / PT; // old_len ≥ 1 here
                if first_dead <= last_old {
                    self.process_span(store, first_dead, last_old, OwnOp::Shred)?;
                }
                // Commit the new length last.
                self.write_meta(store, new_len)?;
            }
        }
        store.flush()
    }

    /// Flush the backing store (mutating calls already flush; provided for
    /// symmetry with file APIs).
    pub fn flush<S: Storage>(&mut self, store: &mut S) -> Result<()> {
        store.flush()
    }

    /// Borrow this volume together with a store as a standard file-like object
    /// implementing `std::io::Read + Write + Seek`, cursor at 0.
    pub fn as_file<'a, S: Storage>(&'a mut self, store: &'a mut S) -> SessionFile<'a, S> {
        SessionFile {
            vol: self,
            store,
            pos: 0,
        }
    }

    // -- internals ---------------------------------------------------------

    /// AEAD key for one of this session's blocks.
    fn key_for(&self, block: u64) -> Zeroizing<[u8; crate::crypto::AEAD_KEY_SIZE]> {
        block_key(
            &self.domain,
            &self.header.salt,
            &self.root_key,
            self.slot,
            block,
        )
    }

    /// Decrypt this session's block `block` out of a loaded span starting at
    /// stripe `span_first`. `None` if it is not a genuine block.
    fn decrypt_own_in_span(
        &self,
        span: &[u8],
        span_first: u64,
        block: u64,
    ) -> Option<Zeroizing<Vec<u8>>> {
        let n = usize::from(self.header.n_slots);
        let idx = (block - span_first) as usize * n + usize::from(self.slot);
        let seg = &span[idx * BLOCK_SIZE..(idx + 1) * BLOCK_SIZE];
        decrypt_block(
            &self.sk,
            &self.key_for(block),
            &block_aad(&self.domain, self.slot, block),
            seg,
        )
    }

    /// Encrypt `pt` as this session's genuine block `block`.
    fn encrypt_own(&self, block: u64, pt: &[u8]) -> Vec<u8> {
        encrypt_block(
            &self.pks[usize::from(self.slot)],
            &self.key_for(block),
            &block_aad(&self.domain, self.slot, block),
            pt,
        )
    }

    /// Rewrite blocks `[b_first, b_last]` of this session (with the stripe-span
    /// I/O pattern from the module docs), applying `op` to this session's
    /// column and re-randomizing every other slot's blocks.
    fn process_span<S: Storage>(
        &mut self,
        store: &mut S,
        b_first: u64,
        b_last: u64,
        op: OwnOp<'_>,
    ) -> Result<()> {
        let n = usize::from(self.header.n_slots);
        let own = usize::from(self.slot);

        let mut batch_first = b_first;
        while batch_first <= b_last {
            let batch_last = b_last.min(batch_first + MAX_IO_STRIPES - 1);
            let stripes = (batch_last - batch_first + 1) as usize;
            let off = self.header.stripe_offset(batch_first);

            // 1. One contiguous read of the whole span.
            let mut span = vec![0u8; stripes * n * BLOCK_SIZE];
            store.read_at(off, &mut span)?;

            // 2. In-memory pass, strictly left to right across the span.
            for i in 0..stripes {
                let b = batch_first + i as u64;
                for j in 0..n {
                    let seg_range = (i * n + j) * BLOCK_SIZE..(i * n + j + 1) * BLOCK_SIZE;
                    if j != own {
                        let fresh = rerandomize_or_cover(&self.pks[j], &span[seg_range.clone()]);
                        span[seg_range].copy_from_slice(&fresh);
                        continue;
                    }
                    let genuine = match &op {
                        OwnOp::Patch {
                            start,
                            end,
                            src,
                            old_total,
                        } => {
                            let block_start = (b - META_STRIPES) * PT;
                            let mut pt = if block_start < *old_total {
                                decrypt_block(
                                    &self.sk,
                                    &self.key_for(b),
                                    &block_aad(&self.domain, self.slot, b),
                                    &span[seg_range.clone()],
                                )
                                .ok_or(Error::Corrupted)?
                            } else {
                                Zeroizing::new(vec![0u8; PLAINTEXT_SIZE])
                            };
                            let from = (*start).max(block_start);
                            let to = (*end).min(block_start + PT);
                            let a = (from - block_start) as usize;
                            let z = (to - block_start) as usize;
                            match src {
                                Some(s) => pt[a..z].copy_from_slice(
                                    &s[(from - start) as usize..(to - start) as usize],
                                ),
                                None => pt[a..z].fill(0),
                            }
                            self.encrypt_own(b, &pt)
                        }
                        OwnOp::ZeroTail { from } => {
                            let mut pt = decrypt_block(
                                &self.sk,
                                &self.key_for(b),
                                &block_aad(&self.domain, self.slot, b),
                                &span[seg_range.clone()],
                            )
                            .ok_or(Error::Corrupted)?;
                            pt[(*from % PT) as usize..].fill(0);
                            self.encrypt_own(b, &pt)
                        }
                        OwnOp::Meta { seq, total } => encrypt_meta_block(
                            &self.header,
                            &self.domain,
                            &self.pks[own],
                            &self.root_key,
                            self.slot,
                            b,
                            *seq,
                            *total,
                        ),
                        OwnOp::Shred => cover_block(&self.pks[own]),
                    };
                    span[seg_range].copy_from_slice(&genuine);
                }
            }

            // 3. One contiguous write of the whole span.
            store.write_at(off, &span)?;
            batch_first = batch_last + 1;
        }
        Ok(())
    }

    /// Write `len` bytes at `start` from `src` (`None` = zeros), assuming
    /// `start ≤ total_len` (no gap). Grows capacity if allowed and needed,
    /// then rewrites the data span, then the length record if the length grew.
    fn write_range<S: Storage>(
        &mut self,
        store: &mut S,
        start: u64,
        len: u64,
        src: Option<&[u8]>,
    ) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        debug_assert!(start <= self.total_len);
        let end = start.checked_add(len).ok_or(Error::OutOfBounds)?;
        self.ensure_capacity(store, end)?;
        let new_total = self.total_len.max(end);

        let b_first = META_STRIPES + start / PT;
        let b_last = META_STRIPES + (end - 1) / PT;
        self.process_span(
            store,
            b_first,
            b_last,
            OwnOp::Patch {
                start,
                end,
                src,
                old_total: self.total_len,
            },
        )?;

        if new_total != self.total_len {
            self.write_meta(store, new_total)?;
        }
        Ok(())
    }

    /// Write the next length record into the ping-pong metadata pair.
    fn write_meta<S: Storage>(&mut self, store: &mut S, new_total: u64) -> Result<()> {
        let seq = self.meta_seq + 1;
        let b = self.meta_next;
        self.process_span(
            store,
            b,
            b,
            OwnOp::Meta {
                seq,
                total: new_total,
            },
        )?;
        self.meta_seq = seq;
        self.total_len = new_total;
        self.meta_next = 1 - b;
        Ok(())
    }

    /// Ensure capacity for `end_bytes` of payload; grow if allowed.
    fn ensure_capacity<S: Storage>(&mut self, store: &mut S, end_bytes: u64) -> Result<()> {
        let needed_blocks = end_bytes.div_ceil(PT);
        let have = self.header.n_stripes - META_STRIPES;
        if needed_blocks <= have {
            return Ok(());
        }
        if !self.header.growable {
            return Err(Error::OutOfBounds);
        }
        grow(store, &mut self.header, &self.pks, needed_blocks - have)
    }
}

// ---------------------------------------------------------------------------
// std::io adapter
// ---------------------------------------------------------------------------

/// A borrowed file-like view of an unlocked session, with a seek cursor.
/// Implements [`std::io::Read`], [`std::io::Write`] and [`std::io::Seek`], so
/// it can be handed to any code that expects a standard file.
pub struct SessionFile<'a, S: Storage> {
    vol: &'a mut Volume,
    store: &'a mut S,
    pos: u64,
}

impl<S: Storage> SessionFile<'_, S> {
    /// Current cursor position.
    #[must_use]
    pub fn position(&self) -> u64 {
        self.pos
    }

    /// Session length in bytes.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.vol.len()
    }

    /// Whether the session currently holds no data.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.vol.is_empty()
    }

    /// Truncate / extend the session (see [`Volume::set_len`]).
    pub fn set_len(&mut self, new_len: u64) -> Result<()> {
        self.vol.set_len(self.store, new_len)
    }
}

fn to_io(e: Error) -> std::io::Error {
    std::io::Error::other(e)
}

impl<S: Storage> std::io::Read for SessionFile<'_, S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.vol.read_at(self.store, self.pos, buf).map_err(to_io)?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl<S: Storage> std::io::Write for SessionFile<'_, S> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.vol
            .write_at(self.store, self.pos, buf)
            .map_err(to_io)?;
        self.pos += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.vol.flush(self.store).map_err(to_io)
    }
}

impl<S: Storage> std::io::Seek for SessionFile<'_, S> {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        use std::io::SeekFrom;
        let new = match pos {
            SeekFrom::Start(x) => Some(x),
            SeekFrom::End(d) => self.vol.len().checked_add_signed(d),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        };
        match new {
            Some(p) => {
                self.pos = p;
                Ok(p)
            }
            None => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "seek before start or overflow",
            )),
        }
    }
}
