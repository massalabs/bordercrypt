//! Shadow journal: power-loss-atomic multi-block commits.
//!
//! Every mutation of already-committed container bytes (stripe rewrites,
//! keyslot and public-key updates) goes through `commit`:
//!
//! 1. the new bytes are written to the **shadow area**;
//! 2. a **descriptor** — target ranges plus a SHA-256 over
//!    `salt ‖ ranges ‖ payload` — is written (128 B, one disk sector) and
//!    the store is flushed. *This flush is the commit point.*
//! 3. the bytes are written to their home locations and the store is
//!    flushed again.
//!
//! `recover` (run at open and at the start of every mutating operation)
//! replays the last committed operation if its home locations do not yet
//! match the shadow. Replay is **idempotent**: the latest descriptor's
//! payload is by construction the newest committed content for its target
//! ranges, so re-applying it is always safe and no "clear" step (or third
//! flush) is needed. A descriptor torn mid-write fails its hash and is
//! ignored — the operation simply never committed, and the home locations
//! still hold the previous consistent state.
//!
//! # What the journal reveals (deniability)
//!
//! The shadow payload is ciphertext (indistinguishable-from-random bytes)
//! and any unused shadow tail is overwritten with fresh OS randomness
//! whenever it would otherwise retain bytes from an older operation — a
//! single image therefore never contains a stale copy of any stripe. What a
//! single image *does* reveal is the descriptor: **the target range of the
//! most recent mutating operation**. This is one sample of the same
//! stripe-activity channel the security analysis already quantifies
//! (genuine writes and cover ticks produce identically-shaped entries); an
//! application can make it independent of hidden activity by ending a
//! private session with one [`crate::cover_tick`].
//!
//! The descriptor hash is unkeyed: an adversary with raw store access can
//! forge a valid descriptor, but such an adversary can already write
//! arbitrary bytes anywhere; the journal adds no new capability
//! (availability under vandalism is out of scope, as everywhere else).

use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::crypto::BLOCK_SIZE;
use crate::error::{Error, Result};
use crate::layout::{Header, HEADER_SIZE, JOURNAL_DESC_SIZE};
use crate::storage::Storage;

const DESC_MAGIC: [u8; 8] = *b"bcjrnl02";

/// One target range of a journaled operation.
struct Range {
    offset: u64,
    len: u64,
}

fn desc_hash(header: &Header, ranges: &[Range], payloads: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"bordercrypt.journal.v2");
    h.update(header.salt);
    h.update([ranges.len() as u8]);
    for r in ranges {
        h.update(r.offset.to_be_bytes());
        h.update(r.len.to_be_bytes());
    }
    for p in payloads {
        h.update(p);
    }
    h.finalize().into()
}

/// A target range is acceptable iff it lies entirely inside the container,
/// past the header, and does not overlap the journal region itself.
fn range_ok(header: &Header, offset: u64, len: u64) -> bool {
    let Some(end) = offset.checked_add(len) else {
        return false;
    };
    len > 0
        && offset >= HEADER_SIZE as u64
        && end <= header.container_len()
        && (end <= header.journal_desc_offset() || offset >= header.data_offset())
}

/// Commit `ranges` (up to two `(home_offset, payload)` pairs) atomically with
/// respect to power loss: shadow + descriptor + flush, then home + flush.
///
/// If the combined payload is shorter than the previously journaled one, the
/// stale shadow tail is overwritten with fresh OS randomness in the same
/// contiguous write, so no old stripe copy ever lingers in the shadow area.
pub(crate) fn commit<S: Storage>(
    store: &mut S,
    header: &Header,
    ranges: &[(u64, &[u8])],
) -> Result<()> {
    // Hard internal-invariant checks (not just debug asserts): an oversized
    // payload would overrun the shadow area into the data region and
    // silently corrupt co-resident stripes.
    let total: u64 = ranges.iter().map(|(_, p)| p.len() as u64).sum();
    if ranges.is_empty()
        || ranges.len() > 2
        || total > header.journal_shadow_capacity()
        || ranges
            .iter()
            .any(|(off, p)| !range_ok(header, *off, p.len() as u64))
    {
        return Err(Error::InvalidArgument(
            "internal: journal commit ranges out of bounds",
        ));
    }

    // How much of the shadow area the *previous* commit used (conservatively
    // the full area if the descriptor is unreadable), so the stale tail can
    // be erased.
    let prev_len = read_desc(store, header)?.map_or(header.journal_shadow_capacity(), |(r, _)| {
        r.iter().map(|x| x.len).sum()
    });

    // One contiguous shadow write: payloads, then a fresh-random erase tail.
    let mut shadow = Vec::with_capacity(total.max(prev_len) as usize);
    for (_, p) in ranges {
        shadow.extend_from_slice(p);
    }
    if prev_len > total {
        let mut tail = vec![0u8; (prev_len - total) as usize];
        rand::rngs::OsRng.fill_bytes(&mut tail);
        shadow.extend_from_slice(&tail);
    }
    store.write_at(header.journal_shadow_offset(), &shadow)?;

    // Descriptor: magic ‖ n ‖ ranges ‖ hash, padded to JOURNAL_DESC_SIZE.
    let rs: Vec<Range> = ranges
        .iter()
        .map(|(o, p)| Range {
            offset: *o,
            len: p.len() as u64,
        })
        .collect();
    let ps: Vec<&[u8]> = ranges.iter().map(|(_, p)| *p).collect();
    let mut desc = [0u8; JOURNAL_DESC_SIZE];
    desc[0..8].copy_from_slice(&DESC_MAGIC);
    desc[8] = ranges.len() as u8;
    for (i, r) in rs.iter().enumerate() {
        desc[16 + i * 16..24 + i * 16].copy_from_slice(&r.offset.to_be_bytes());
        desc[24 + i * 16..32 + i * 16].copy_from_slice(&r.len.to_be_bytes());
    }
    desc[48..80].copy_from_slice(&desc_hash(header, &rs, &ps));
    store.write_at(header.journal_desc_offset(), &desc)?;
    store.flush()?; // commit point

    for (off, p) in ranges {
        store.write_at(*off, p)?;
    }
    store.flush()
}

/// Parse and validate the descriptor; returns the ranges and the shadow
/// payload (concatenated) if a well-formed committed entry is present.
fn read_desc<S: Storage>(store: &mut S, header: &Header) -> Result<Option<(Vec<Range>, Vec<u8>)>> {
    let mut desc = [0u8; JOURNAL_DESC_SIZE];
    store.read_at(header.journal_desc_offset(), &mut desc)?;
    if desc[0..8] != DESC_MAGIC {
        return Ok(None);
    }
    let n = desc[8] as usize;
    if n == 0 || n > 2 {
        return Ok(None);
    }
    let mut ranges = Vec::with_capacity(n);
    let mut total: u64 = 0;
    for i in 0..n {
        let offset = u64::from_be_bytes(desc[16 + i * 16..24 + i * 16].try_into().unwrap());
        let len = u64::from_be_bytes(desc[24 + i * 16..32 + i * 16].try_into().unwrap());
        if !range_ok(header, offset, len) {
            return Ok(None);
        }
        total = match total.checked_add(len) {
            Some(t) if t <= header.journal_shadow_capacity() => t,
            _ => return Ok(None),
        };
        ranges.push(Range { offset, len });
    }
    let mut payload = vec![0u8; total as usize];
    store.read_at(header.journal_shadow_offset(), &mut payload)?;
    let ps: Vec<&[u8]> = {
        let mut v = Vec::with_capacity(n);
        let mut at = 0usize;
        for r in &ranges {
            v.push(&payload[at..at + r.len as usize]);
            at += r.len as usize;
        }
        v
    };
    if desc[48..80] != desc_hash(header, &ranges, &ps) {
        return Ok(None);
    }
    Ok(Some((ranges, payload)))
}

/// Replay the last committed operation if its home locations do not match
/// the shadow. Idempotent; called at open and at the start of every
/// mutating operation. Flushes only if something was replayed.
pub(crate) fn recover<S: Storage>(store: &mut S, header: &Header) -> Result<()> {
    let Some((ranges, payload)) = read_desc(store, header)? else {
        return Ok(());
    };
    let mut at = 0usize;
    let mut replayed = false;
    for r in &ranges {
        let want = &payload[at..at + r.len as usize];
        at += r.len as usize;
        let mut have = vec![0u8; r.len as usize];
        store.read_at(r.offset, &mut have)?;
        if have != want {
            store.write_at(r.offset, want)?;
            replayed = true;
        }
    }
    if replayed {
        store.flush()?;
    }
    Ok(())
}

/// Initialize the journal region at format time: fill the descriptor block
/// and the whole shadow area with OS randomness (no valid entry yet; the
/// final step of [`crate::format`] — a journaled cover tick — leaves the
/// descriptor valid and pointing at a uniformly random stripe).
pub(crate) fn init_region<S: Storage>(store: &mut S, header: &Header) -> Result<()> {
    let len = BLOCK_SIZE as u64 + header.journal_shadow_capacity();
    let mut buf = vec![0u8; len as usize];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    store.write_at(header.journal_offset(), &buf)?;
    Ok(())
}

/// Explicitly run crash recovery on a container.
///
/// This happens automatically inside [`crate::Volume::open`] and at the
/// start of every mutating operation; call it directly only if you want to
/// complete a potentially interrupted operation without opening any session
/// (e.g. a repair tool).
pub fn recover_container<S: Storage>(store: &mut S) -> Result<()> {
    let header = Header::read_from(store)?;
    recover(store, &header)
}
