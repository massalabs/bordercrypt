//! Shadow journal: power-loss-atomic multi-block commits.
//!
//! Every mutation of already-committed container bytes (stripe rewrites,
//! keyslot and public-key updates) goes through `commit`:
//!
//! 1. the new bytes are written to the **shadow area**;
//! 2. a **descriptor** (target ranges plus a SHA-256 over
//!    `salt ‖ ranges ‖ payload`) is written (128 B, one disk sector) and
//!    the store is flushed. *This flush is the commit point.*
//! 3. the bytes are written to their home locations and the store is
//!    flushed again;
//! 4. **cleanup**: the used shadow span is restored to the canonical
//!    filler (zero bytes) and flushed; only then is the descriptor
//!    restored to the fixed CLEAN value (magic, zero ranges) and flushed.
//!    Four flushes per commit in total: the barrier between scrub and
//!    CLEAN is what makes a validating CLEAN descriptor *imply* a durable
//!    scrub (writes may persist in any order between flushes).
//!
//! Multi-batch operations amortize step 4: intermediate batches defer the
//! cleanup (each next commit supersedes the previous entry, whose home
//! bytes are already durable) and the call's final batch performs one
//! terminal cleanup (two flushes per batch plus two at the end). The
//! descriptor carries an authenticated *scrub high-water mark* so that
//! both the terminal cleanup and crash recovery erase the full shadow
//! extent any deferred predecessor used.
//!
//! Cleanup means a completed operation leaves the journal in one
//! **canonical state**: the CLEAN descriptor over an all-zero shadow, a
//! public constant, bit-identical for every container after every
//! operation of every kind. An at-rest image reveals nothing about the
//! last operation, and *comparing two at-rest images reveals nothing
//! either*: the journal region is byte-identical across snapshots (with a
//! random filler, the changed-byte extent between snapshots would have
//! leaked the last operation's span, and thus its size and shape).
//! Non-clean state exists only in genuinely crashed, never-reopened
//! images: the interrupted operation's descriptor (crash after the commit
//! point) or the uncommitted attempt's ciphertext in the shadow (crash
//! before it).
//!
//! `recover` (run at open and at the start of every mutating operation)
//! restores the canonical state from *any* condition: a valid descriptor
//! is replayed onto its home ranges (idempotent, since the payload is by
//! construction the newest committed content for those ranges), made
//! durable, and then cleaned up; a torn or garbage descriptor means the
//! interrupted operation never committed, so the whole shadow area is
//! zeroed and the CLEAN descriptor written; and under a CLEAN descriptor
//! the shadow is verified all-zero and any residue (an uncommitted
//! attempt's payload, left by a crash before a commit point) is erased,
//! because such residue contains blocks decryptable by disclosed sessions'
//! keys and must not survive to an at-rest image. A crash *during* cleanup is
//! safe in every ordering: the descriptor hash covers the payload, so a
//! partially scrubbed shadow fails validation and is never replayed, and
//! the home bytes were already durable before cleanup began.
//!
//! The descriptor hash is unkeyed: an adversary with raw store access can
//! forge a valid descriptor, but such an adversary can already write
//! arbitrary bytes anywhere; the journal adds no new capability
//! (availability under vandalism is out of scope, as everywhere else).

use sha2::{Digest, Sha256};

use crate::crypto::BLOCK_SIZE;
use crate::error::{Error, Result};
use crate::layout::{Header, HEADER_SIZE, JOURNAL_DESC_SIZE};
use crate::storage::{Backend, Storage};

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

fn desc_hash(header: &Header, ranges: &[Range], payloads: &[&[u8]], scrub_hint: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"bordercrypt.journal.v2");
    h.update(header.salt);
    h.update([ranges.len() as u8]);
    for r in ranges {
        h.update(r.offset.to_be_bytes());
        h.update(r.len.to_be_bytes());
    }
    h.update(scrub_hint.to_be_bytes());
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
#[cfg(test)]
pub(crate) fn commit<S: Storage>(
    store: &mut S,
    header: &Header,
    ranges: &[(u64, &[u8])],
) -> Result<()> {
    commit_batch(store, header, ranges, true)
}

/// [`commit`] with the cleanup phase made optional. A **non-final** batch
/// (`finalize = false`) may skip cleanup **only when the caller guarantees a
/// further journaled commit in the same library call**: the next batch's
/// commit overwrites the descriptor and shadow (superseding this entry, since
/// its home bytes are already durable), and the call's final batch performs
/// the one terminal cleanup, so the container is in the canonical clean
/// state by the time the call returns. This halves the flush count of long
/// multi-batch operations (scrub, bulk writes) without changing the at-rest
/// state or the crash-window class: power loss between batches was already
/// a "crashed image" (pending descriptor) that recovery normalizes.
pub(crate) fn commit_batch<S: Storage + ?Sized>(
    store: &mut S,
    header: &Header,
    ranges: &[(u64, &[u8])],
    finalize: bool,
) -> Result<()> {
    // Hard internal-invariant checks (not just debug asserts): an oversized
    // payload would overrun the shadow area into the data region and
    // silently corrupt co-resident stripes.
    if ranges.is_empty()
        || ranges.len() > 2
        || ranges
            .iter()
            .any(|(off, p)| !range_ok(header, *off, p.len() as u64))
    {
        return Err(Error::InvalidArgument(
            "internal: journal commit ranges out of bounds",
        ));
    }

    // Journaling disabled: write home ranges directly (preserving caller order,
    // e.g. data before metadata on appends) and flush once.
    if !header.journaled {
        for (off, p) in ranges {
            store.write_at(*off, p)?;
        }
        return store.flush();
    }

    let total: u64 = ranges.iter().map(|(_, p)| p.len() as u64).sum();
    if total > header.journal_shadow_capacity() {
        return Err(Error::InvalidArgument(
            "internal: journal commit ranges out of bounds",
        ));
    }

    // Canonical range order (ascending offset). The descriptor stores its
    // ranges in cleartext, so a crashed, never-reopened image exposes them;
    // if call sites listed ranges in operation-specific order (an append's
    // (data, meta) vs a cover tick's (meta, data)), that order alone would
    // distinguish an interrupted append from an interrupted cover tick,
    // a genuineness bit the crashed-image analysis promises not to leak.
    // Recovery replays disjoint ranges, so the order is otherwise inert.
    let mut ranges: Vec<(u64, &[u8])> = ranges.to_vec();
    ranges.sort_by_key(|(off, _)| *off);
    let ranges = &ranges[..];

    // Scrub high-water mark: how many shadow bytes must the eventual
    // cleanup erase? A deferred predecessor's payload may extend past this
    // batch's, so take the maximum of this batch's total and the previous
    // descriptor's (authenticated) hint. The hint travels *in* the
    // descriptor so that crash recovery scrubs the same extent. A clean
    // descriptor carries hint 0; anything unparsable is treated as "whole
    // area" (recovery normalizes such states anyway; this is belt and
    // braces).
    let mut prev = [0u8; JOURNAL_DESC_SIZE];
    store.read_at(header.journal_desc_offset(), &mut prev)?;
    let prev_hint = if prev[0..8] == DESC_MAGIC && prev[8] <= 2 {
        u64::from_be_bytes(prev[80..88].try_into().unwrap()).min(header.journal_shadow_capacity())
    } else {
        header.journal_shadow_capacity()
    };
    let scrub_hint = total.max(prev_hint);

    // One contiguous shadow write of the concatenated payloads. (Anything
    // beyond `scrub_hint` in the shadow area is canonical zeros from an
    // earlier cleanup, never a stale committed copy.)
    let mut shadow = Vec::with_capacity(total as usize);
    for (_, p) in ranges {
        shadow.extend_from_slice(p);
    }
    store.write_at(header.journal_shadow_offset(), &shadow)?;

    // Descriptor: magic ‖ n ‖ ranges ‖ hash ‖ scrub hint, padded to
    // JOURNAL_DESC_SIZE.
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
    desc[48..80].copy_from_slice(&desc_hash(header, &rs, &ps, scrub_hint));
    desc[80..88].copy_from_slice(&scrub_hint.to_be_bytes());
    store.write_at(header.journal_desc_offset(), &desc)?;
    store.flush()?; // commit point

    for (off, p) in ranges {
        store.write_at(*off, p)?;
    }
    store.flush()?;

    if finalize {
        cleanup(store, header, scrub_hint)?;
    }
    Ok(())
}

/// Restore the first `used` bytes of the shadow area to the canonical
/// filler (zero bytes) and flush; only then write the CLEAN descriptor and
/// flush again. The intermediate flush is what makes the CLEAN descriptor
/// trustworthy: since writes may persist in any order up to a flush,
/// writing both in one barrier interval could persist CLEAN while losing
/// the scrub, leaving a stale shadow copy that recovery (seeing CLEAN)
/// would never remove. With the barrier, a validating CLEAN descriptor
/// *implies* the scrub beneath it is durable. A crash anywhere inside
/// cleanup is safe: the home bytes are already durable, and the old
/// descriptor over a partially scrubbed shadow fails its hash, so recovery
/// can never replay garbage.
///
/// The filler is a *public constant* (not fresh randomness) so that the
/// whole at-rest journal region is bit-identical for every container after
/// every operation: comparing two clean snapshots reveals nothing, not
/// even *which shadow bytes changed*, which with random filler would have
/// leaked the used span (and thus operation size and shape).
fn cleanup<S: Storage + ?Sized>(store: &mut S, header: &Header, used: u64) -> Result<()> {
    if used > 0 {
        store.write_at(header.journal_shadow_offset(), &vec![0u8; used as usize])?;
        store.flush()?;
    }
    store.write_at(header.journal_desc_offset(), &clean_desc())?;
    store.flush()
}

/// A validated committed entry: target ranges, concatenated payload, and
/// the authenticated scrub high-water mark.
type Entry = (Vec<Range>, Vec<u8>, u64);

/// Validate a descriptor against the shadow payload; returns the entry if
/// a well-formed committed one is present.
fn parse_desc<S: Storage + ?Sized>(
    store: &mut S,
    header: &Header,
    desc: &[u8; JOURNAL_DESC_SIZE],
) -> Result<Option<Entry>> {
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
    let scrub_hint = u64::from_be_bytes(desc[80..88].try_into().unwrap());
    if scrub_hint < total || scrub_hint > header.journal_shadow_capacity() {
        return Ok(None);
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
    if desc[48..80] != desc_hash(header, &ranges, &ps, scrub_hint) {
        return Ok(None);
    }
    Ok(Some((ranges, payload, scrub_hint)))
}

/// Normalize the journal to the canonical clean state. If a committed
/// operation was interrupted (valid descriptor), replay it onto its home
/// ranges, make that durable, then clean up; a torn or garbage descriptor
/// means nothing committed, so the whole shadow area is scrubbed and the
/// CLEAN descriptor restored. A no-op (no store mutation) when the journal
/// is already clean (i.e. after any cleanly completed operation).
///
/// Called at open and at the start of every mutating operation.
pub(crate) fn recover<S: Storage + ?Sized>(store: &mut S, header: &Header) -> Result<()> {
    if !header.journaled {
        return Ok(());
    }
    let mut desc = [0u8; JOURNAL_DESC_SIZE];
    store.read_at(header.journal_desc_offset(), &mut desc)?;
    if desc == clean_desc() {
        // Clean descriptor, but a crash *before* a commit point can leave
        // an uncommitted attempt's payload in the shadow beneath it (those
        // bytes include blocks decryptable by disclosed sessions' keys, so
        // they must not survive to an at-rest image). Verify the canonical
        // all-zero shadow and restore any residue. In steady state this is
        // one contiguous (page-cached) read.
        let cap = header.journal_shadow_capacity();
        let mut residue_end = 0u64;
        let mut buf = vec![0u8; (256 * 1024).min(cap as usize)];
        let mut at = 0u64;
        while at < cap {
            let n = buf.len().min((cap - at) as usize);
            store.read_at(header.journal_shadow_offset() + at, &mut buf[..n])?;
            if let Some(last) = buf[..n].iter().rposition(|&b| b != 0) {
                residue_end = at + last as u64 + 1;
            }
            at += n as u64;
        }
        if residue_end > 0 {
            store.write_at(
                header.journal_shadow_offset(),
                &vec![0u8; residue_end as usize],
            )?;
            store.flush()?;
        }
        return Ok(());
    }
    let Some((ranges, payload, scrub_hint)) = parse_desc(store, header, &desc)? else {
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
    // Scrub the descriptor's authenticated high-water mark, not just this
    // entry's payload: a deferred predecessor batch in the same interrupted
    // call may have used more of the shadow area.
    cleanup(store, header, scrub_hint)
}

/// Initialize the journal region at format time to the canonical at-rest
/// state every completed operation leaves behind: the CLEAN descriptor
/// over an all-zero region (a public constant, identical for every
/// container).
pub(crate) fn init_region<S: Storage + ?Sized>(store: &mut S, header: &Header) -> Result<()> {
    if !header.journaled {
        return Ok(());
    }
    let len = BLOCK_SIZE as u64 + header.journal_shadow_capacity();
    let mut buf = vec![0u8; len as usize];
    buf[..JOURNAL_DESC_SIZE].copy_from_slice(&clean_desc());
    store.write_at(header.journal_offset(), &buf)?;
    Ok(())
}

/// Explicitly run crash recovery on a container.
///
/// This happens automatically inside [`crate::Volume::open`] and at the
/// start of every mutating operation; call it directly only if you want to
/// complete a potentially interrupted operation without opening any session
/// (e.g. a repair tool). A no-op on unjournaled containers and KV backends.
pub fn recover_container<B: Backend>(store: &mut B) -> Result<()> {
    let header = store.read_header()?;
    store.recover(&header)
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
            journaled: true,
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
        // …and the shadow is back to the canonical all-zero state.
        assert!(read_shadow(&mut store, &header, BLOCK_SIZE)
            .iter()
            .all(|&b| b == 0));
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
        desc[48..80].copy_from_slice(&desc_hash(&header, &r, &[&payload], payload.len() as u64));
        desc[80..88].copy_from_slice(&(payload.len() as u64).to_be_bytes());
        store.write_at(header.journal_desc_offset(), &desc).unwrap();
        store.write_at(off, &vec![0u8; BLOCK_SIZE]).unwrap(); // "old" home

        recover(&mut store, &header).unwrap();

        let mut home = vec![0u8; BLOCK_SIZE];
        store.read_at(off, &mut home).unwrap();
        assert_eq!(home, payload, "recover must replay the committed payload");
        assert_eq!(read_desc_bytes(&mut store, &header), clean_desc());
        assert!(read_shadow(&mut store, &header, BLOCK_SIZE)
            .iter()
            .all(|&b| b == 0));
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
        desc[48..80].copy_from_slice(&desc_hash(&header, &r, &[&payload], payload.len() as u64));
        desc[80..88].copy_from_slice(&(payload.len() as u64).to_be_bytes());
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
        assert!(
            read_shadow(&mut store, &header, BLOCK_SIZE)
                .iter()
                .all(|&b| b == 0),
            "attempted payload must be erased from the shadow"
        );
        let mut home = vec![0u8; BLOCK_SIZE];
        store.read_at(off, &mut home).unwrap();
        assert_eq!(home, payload, "home bytes must be left untouched");
    }

    /// A deferred (non-final) large batch followed by a small finalizing
    /// batch: the terminal cleanup must scrub the *high-water mark*, not
    /// just the final batch's span; otherwise the large batch's committed
    /// payload would survive in the shadow tail as a home-range duplicate.
    #[test]
    fn deferred_batches_scrub_high_water_mark() {
        let (mut store, header) = setup();
        let big = vec![0xC3u8; 3 * BLOCK_SIZE]; // stripes 1..=3 span
        let small = vec![0x3Cu8; BLOCK_SIZE];
        commit_batch(
            &mut store,
            &header,
            &[(header.stripe_offset(1), &big)],
            false,
        )
        .unwrap();
        commit_batch(
            &mut store,
            &header,
            &[(header.stripe_offset(0), &small)],
            true,
        )
        .unwrap();

        assert_eq!(read_desc_bytes(&mut store, &header), clean_desc());
        let shadow = read_shadow(&mut store, &header, 3 * BLOCK_SIZE);
        assert!(
            shadow.iter().all(|&b| b == 0),
            "deferred batch's payload must not survive in the shadow tail"
        );
    }

    /// A crash before the commit point leaves an uncommitted attempt's
    /// payload in the shadow under a still-valid CLEAN descriptor. Those
    /// bytes include blocks decryptable by disclosed sessions' keys, so
    /// recovery must detect and erase them (canonical-shadow verification).
    #[test]
    fn recover_erases_precommit_attempt_residue() {
        let (mut store, header) = setup();
        commit(
            &mut store,
            &header,
            &[(header.stripe_offset(1), &vec![0x42u8; BLOCK_SIZE])],
        )
        .unwrap();
        // Simulate the crash: attempt bytes land in the shadow, descriptor
        // write never happened (still CLEAN from the completed op above).
        store
            .write_at(
                header.journal_shadow_offset() + 100,
                &vec![0x99u8; 2 * BLOCK_SIZE],
            )
            .unwrap();

        recover(&mut store, &header).unwrap();

        assert_eq!(read_desc_bytes(&mut store, &header), clean_desc());
        let cap = header.journal_shadow_capacity() as usize;
        assert!(
            read_shadow(&mut store, &header, cap)
                .iter()
                .all(|&b| b == 0),
            "pre-commit attempt residue must be erased on recover"
        );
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

    /// With journaling disabled, `init_region` and `recover` are no-ops and
    /// `commit` writes directly to home locations without touching any journal.
    #[test]
    fn unjournaled_commit_writes_directly() {
        let header = Header {
            n_slots: 2,
            growable: false,
            journaled: false,
            growth_chunk: 0,
            n_stripes: 4,
            salt: [9u8; SALT_SIZE],
        };
        let mut store = MemoryStorage::new();
        store.set_len(header.container_len()).unwrap();
        init_region(&mut store, &header).unwrap();
        let payload = vec![0xCDu8; BLOCK_SIZE];
        let off = header.stripe_offset(1);
        commit(&mut store, &header, &[(off, &payload)]).unwrap();
        let mut home = vec![0u8; BLOCK_SIZE];
        store.read_at(off, &mut home).unwrap();
        assert_eq!(home, payload);
        let snap = store.as_bytes().to_vec();
        recover(&mut store, &header).unwrap();
        assert_eq!(store.as_bytes(), &snap[..]);
    }
}
