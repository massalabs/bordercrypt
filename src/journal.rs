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
//!    flushed again;
//! 4. **cleanup**: the used shadow span is overwritten with fresh OS
//!    randomness and flushed; only then is the descriptor restored to the
//!    fixed CLEAN value (magic, zero ranges) and flushed. Four flushes per
//!    commit in total — the barrier between scrub and CLEAN is what makes
//!    a validating CLEAN descriptor *imply* a durable scrub (writes may
//!    persist in any order between flushes).
//!
//! Cleanup means a completed operation leaves the journal in one
//! **canonical state** — a constant descriptor over random-looking shadow
//! bytes — revealing nothing about the operation: not its target, size,
//! shape, or kind, and never a shadow copy byte-identical to a home range.
//! Non-clean state exists only in genuinely crashed, never-reopened
//! images: the interrupted operation's descriptor (crash after the commit
//! point) or the uncommitted attempt's ciphertext in the shadow (crash
//! before it, indistinguishable from random and never equal to any home
//! bytes).
//!
//! `recover` (run at open and at the start of every mutating operation)
//! normalizes any non-clean state: a valid descriptor is replayed onto its
//! home ranges (idempotent — the payload is by construction the newest
//! committed content for those ranges), made durable, and then cleaned up;
//! a torn or garbage descriptor means the interrupted operation never
//! committed, so the whole shadow area is scrubbed and the CLEAN
//! descriptor written. A crash *during* cleanup is safe in every ordering:
//! the descriptor hash covers the payload, so a partially scrubbed shadow
//! fails validation and is never replayed, and the home bytes were already
//! durable before cleanup began.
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

/// The canonical at-rest descriptor: magic, zero ranges, zero padding.
/// Identical for every container after every completed operation.
fn clean_desc() -> [u8; JOURNAL_DESC_SIZE] {
    let mut d = [0u8; JOURNAL_DESC_SIZE];
    d[0..8].copy_from_slice(&DESC_MAGIC);
    d
}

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
/// respect to power loss: shadow + descriptor + flush (commit point), home +
/// flush, then cleanup (shadow scrub + flush, CLEAN descriptor + flush).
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

    // One contiguous shadow write of the concatenated payloads. (Anything
    // beyond them in the shadow area is fresh randomness from an earlier
    // cleanup, never a stale committed copy.)
    let mut shadow = Vec::with_capacity(total as usize);
    for (_, p) in ranges {
        shadow.extend_from_slice(p);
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
    store.flush()?;

    cleanup(store, header, total)
}

/// Erase the first `used` bytes of the shadow area with fresh OS randomness
/// and flush; only then write the CLEAN descriptor and flush again. The
/// intermediate flush is what makes the CLEAN descriptor trustworthy: since
/// writes may persist in any order up to a flush, writing both in one
/// barrier interval could persist CLEAN while losing the scrub — leaving a
/// stale shadow copy that recovery (seeing CLEAN) would never remove. With
/// the barrier, a validating CLEAN descriptor *implies* the scrub beneath
/// it is durable. A crash anywhere inside cleanup is safe: the home bytes
/// are already durable, and the old descriptor over a partially scrubbed
/// shadow fails its hash, so recovery can never replay garbage.
fn cleanup<S: Storage>(store: &mut S, header: &Header, used: u64) -> Result<()> {
    if used > 0 {
        let mut junk = vec![0u8; used as usize];
        rand::rngs::OsRng.fill_bytes(&mut junk);
        store.write_at(header.journal_shadow_offset(), &junk)?;
        store.flush()?;
    }
    store.write_at(header.journal_desc_offset(), &clean_desc())?;
    store.flush()
}

/// Validate a descriptor against the shadow payload; returns the ranges and
/// the payload (concatenated) if a well-formed committed entry is present.
fn parse_desc<S: Storage>(
    store: &mut S,
    header: &Header,
    desc: &[u8; JOURNAL_DESC_SIZE],
) -> Result<Option<(Vec<Range>, Vec<u8>)>> {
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

/// Normalize the journal to the canonical clean state. If a committed
/// operation was interrupted (valid descriptor), replay it onto its home
/// ranges, make that durable, then clean up; a torn or garbage descriptor
/// means nothing committed, so the whole shadow area is scrubbed and the
/// CLEAN descriptor restored. A no-op (no store mutation) when the journal
/// is already clean — i.e. after any cleanly completed operation.
///
/// Called at open and at the start of every mutating operation.
pub(crate) fn recover<S: Storage>(store: &mut S, header: &Header) -> Result<()> {
    let mut desc = [0u8; JOURNAL_DESC_SIZE];
    store.read_at(header.journal_desc_offset(), &mut desc)?;
    if desc == clean_desc() {
        return Ok(());
    }
    let Some((ranges, payload)) = parse_desc(store, header, &desc)? else {
        // Torn descriptor or foreign bytes: the interrupted operation never
        // committed and the home locations hold the previous consistent
        // state. Scrub the whole shadow area (it may hold an uncommitted
        // attempted payload) and restore the canonical descriptor.
        return cleanup(store, header, header.journal_shadow_capacity());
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
        // The home ranges must be durable before the shadow copy backing
        // them is destroyed; otherwise a crash inside cleanup could lose
        // both (writes may be reordered up to the next flush).
        store.flush()?;
    }
    cleanup(store, header, payload.len() as u64)
}

/// Initialize the journal region at format time: fill the shadow area with
/// OS randomness and write the canonical CLEAN descriptor — the same at-rest
/// state every completed operation leaves behind.
pub(crate) fn init_region<S: Storage>(store: &mut S, header: &Header) -> Result<()> {
    let mut buf = vec![0u8; BLOCK_SIZE];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    buf[..JOURNAL_DESC_SIZE].copy_from_slice(&clean_desc());
    store.write_at(header.journal_offset(), &buf)?;
    let mut shadow = vec![0u8; header.journal_shadow_capacity() as usize];
    rand::rngs::OsRng.fill_bytes(&mut shadow);
    store.write_at(header.journal_shadow_offset(), &shadow)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::SALT_SIZE;
    use crate::storage::MemoryStorage;

    fn setup() -> (MemoryStorage, Header) {
        let header = Header {
            n_slots: 2,
            growable: false,
            growth_chunk: 0,
            n_stripes: 4,
            salt: [9u8; SALT_SIZE],
        };
        let mut store = MemoryStorage::new();
        store.set_len(header.container_len()).unwrap();
        init_region(&mut store, &header).unwrap();
        (store, header)
    }

    fn read_desc_bytes(store: &mut MemoryStorage, header: &Header) -> [u8; JOURNAL_DESC_SIZE] {
        let mut d = [0u8; JOURNAL_DESC_SIZE];
        store.read_at(header.journal_desc_offset(), &mut d).unwrap();
        d
    }

    fn read_shadow(store: &mut MemoryStorage, header: &Header, len: usize) -> Vec<u8> {
        let mut s = vec![0u8; len];
        store
            .read_at(header.journal_shadow_offset(), &mut s)
            .unwrap();
        s
    }

    /// After every completed commit the journal is in the canonical clean
    /// state: CLEAN descriptor, and the shadow no longer holds a copy of the
    /// committed payload.
    #[test]
    fn commit_leaves_canonical_clean_state() {
        let (mut store, header) = setup();
        let payload = vec![0xABu8; BLOCK_SIZE];
        let off = header.stripe_offset(1);
        commit(&mut store, &header, &[(off, &payload)]).unwrap();

        assert_eq!(read_desc_bytes(&mut store, &header), clean_desc());
        // Home applied…
        let mut home = vec![0u8; BLOCK_SIZE];
        store.read_at(off, &mut home).unwrap();
        assert_eq!(home, payload);
        // …and the shadow retains no byte-identical copy of it.
        assert_ne!(read_shadow(&mut store, &header, BLOCK_SIZE), payload);
    }

    /// A committed-but-unapplied entry (crash between the commit point and
    /// the home flush) is replayed on recover, then normalized to clean.
    #[test]
    fn recover_replays_then_cleans() {
        let (mut store, header) = setup();
        let payload = vec![0x5Au8; BLOCK_SIZE];
        let off = header.stripe_offset(2);
        commit(&mut store, &header, &[(off, &payload)]).unwrap();

        // Reconstruct the pre-cleanup crash state by hand: shadow + valid
        // descriptor present, home range still old.
        store
            .write_at(header.journal_shadow_offset(), &payload)
            .unwrap();
        let r = [Range {
            offset: off,
            len: payload.len() as u64,
        }];
        let mut desc = [0u8; JOURNAL_DESC_SIZE];
        desc[0..8].copy_from_slice(&DESC_MAGIC);
        desc[8] = 1;
        desc[16..24].copy_from_slice(&r[0].offset.to_be_bytes());
        desc[24..32].copy_from_slice(&r[0].len.to_be_bytes());
        desc[48..80].copy_from_slice(&desc_hash(&header, &r, &[&payload]));
        store.write_at(header.journal_desc_offset(), &desc).unwrap();
        store.write_at(off, &vec![0u8; BLOCK_SIZE]).unwrap(); // "old" home

        recover(&mut store, &header).unwrap();

        let mut home = vec![0u8; BLOCK_SIZE];
        store.read_at(off, &mut home).unwrap();
        assert_eq!(home, payload, "recover must replay the committed payload");
        assert_eq!(read_desc_bytes(&mut store, &header), clean_desc());
        assert_ne!(read_shadow(&mut store, &header, BLOCK_SIZE), payload);
    }

    /// A partially scrubbed shadow under a stale valid descriptor (crash
    /// mid-cleanup) fails the hash and must never be replayed onto home.
    #[test]
    fn recover_never_replays_corrupt_shadow() {
        let (mut store, header) = setup();
        let payload = vec![0x5Au8; BLOCK_SIZE];
        let off = header.stripe_offset(2);
        commit(&mut store, &header, &[(off, &payload)]).unwrap();

        // Valid descriptor for `payload`, but the shadow already scrubbed
        // (random from cleanup): hash mismatch.
        let r = [Range {
            offset: off,
            len: payload.len() as u64,
        }];
        let mut desc = [0u8; JOURNAL_DESC_SIZE];
        desc[0..8].copy_from_slice(&DESC_MAGIC);
        desc[8] = 1;
        desc[16..24].copy_from_slice(&r[0].offset.to_be_bytes());
        desc[24..32].copy_from_slice(&r[0].len.to_be_bytes());
        desc[48..80].copy_from_slice(&desc_hash(&header, &r, &[&payload]));
        store.write_at(header.journal_desc_offset(), &desc).unwrap();

        recover(&mut store, &header).unwrap();

        let mut home = vec![0u8; BLOCK_SIZE];
        store.read_at(off, &mut home).unwrap();
        assert_eq!(home, payload, "home bytes must be left untouched");
        assert_eq!(read_desc_bytes(&mut store, &header), clean_desc());
    }

    /// Garbage descriptor bytes: nothing committed; recover normalizes the
    /// whole region to the canonical clean state.
    #[test]
    fn recover_normalizes_garbage_descriptor() {
        let (mut store, header) = setup();
        let payload = vec![0x77u8; BLOCK_SIZE];
        let off = header.stripe_offset(1);
        commit(&mut store, &header, &[(off, &payload)]).unwrap();

        // Simulate a crash before the descriptor write completed: attempted
        // payload in the shadow, torn descriptor.
        store
            .write_at(header.journal_shadow_offset(), &payload)
            .unwrap();
        store
            .write_at(header.journal_desc_offset(), &[0xFFu8; JOURNAL_DESC_SIZE])
            .unwrap();

        recover(&mut store, &header).unwrap();

        assert_eq!(read_desc_bytes(&mut store, &header), clean_desc());
        assert_ne!(
            read_shadow(&mut store, &header, BLOCK_SIZE),
            payload,
            "attempted payload must be scrubbed from the shadow"
        );
        let mut home = vec![0u8; BLOCK_SIZE];
        store.read_at(off, &mut home).unwrap();
        assert_eq!(home, payload, "home bytes must be left untouched");
    }

    /// Recover is a strict no-op (no store mutation) on a clean journal.
    #[test]
    fn recover_is_noop_when_clean() {
        let (mut store, header) = setup();
        let payload = vec![0x11u8; BLOCK_SIZE];
        commit(&mut store, &header, &[(header.stripe_offset(3), &payload)]).unwrap();
        let before = store.as_bytes().to_vec();
        recover(&mut store, &header).unwrap();
        assert_eq!(store.as_bytes(), &before[..]);
    }
}
