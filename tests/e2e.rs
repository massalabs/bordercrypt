//! End-to-end tests: lifecycle, file semantics, isolation, durability,
//! crash-consistency, and structural deniability properties.

use bordercrypt::{
    change_secret, container_info, cover_tick, create_session, delete_session, format,
    layout::Header, storage::Storage, Error, FlatStorage, FormatOptions, MemoryStorage,
    StdIoStorage, Volume, BLOCK_SIZE, MAX_IO_STRIPES, META_STRIPES, MIN_SECRET_LEN, PLAINTEXT_SIZE,
};
use std::io::{Read, Seek, SeekFrom, Write};

const DOMAIN: &[u8] = b"test.bordercrypt.e2e";
const S0: &[u8] = &[0x01; 32];
const S1: &[u8] = &[0x02; 32];
const S2: &[u8] = &[0x03; 32];

fn fresh(n_slots: u8, capacity: u64, growable: bool) -> MemoryStorage {
    let mut store = MemoryStorage::new();
    format(
        &mut store,
        &FormatOptions::new(n_slots, capacity)
            .growable(growable)
            .growth_chunk(4),
    )
    .unwrap();
    store
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

#[test]
fn format_and_info() {
    let mut store = fresh(4, 8, false);
    let info = container_info(&mut store).unwrap();
    assert_eq!(info.n_slots, 4);
    assert!(!info.growable);
    assert_eq!(info.capacity_blocks, 8);
    assert_eq!(info.capacity_bytes, 8 * PLAINTEXT_SIZE as u64);
    assert_eq!(info.container_bytes, store.len().unwrap());
    assert_ne!(info.salt, [0u8; 32]);
}

#[test]
fn format_rejects_bad_arguments() {
    let mut store = MemoryStorage::new();
    assert!(matches!(
        format(&mut store, &FormatOptions::new(1, 8)),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        format(&mut store, &FormatOptions::new(4, 0)),
        Err(Error::InvalidArgument(_))
    ));
    // Non-empty store is refused.
    let mut used = fresh(2, 2, false);
    assert!(matches!(
        format(&mut used, &FormatOptions::new(2, 2)),
        Err(Error::InvalidArgument(_))
    ));
}

#[test]
fn create_open_roundtrip_and_persistence() {
    let mut store = fresh(3, 8, false);
    create_session(&mut store, DOMAIN, 1, S1).unwrap();

    let mut vol = Volume::open(&mut store, DOMAIN, 1, S1).unwrap();
    assert_eq!(vol.len(), 0);
    assert!(vol.is_empty());
    let data = pattern(3 * PLAINTEXT_SIZE + 123, 7);
    vol.write_at(&mut store, 0, &data).unwrap();
    assert_eq!(vol.len(), data.len() as u64);
    drop(vol);

    // Reopen from the persisted bytes only.
    let mut store2 = MemoryStorage::from_bytes(store.as_bytes().to_vec());
    let mut vol2 = Volume::open(&mut store2, DOMAIN, 1, S1).unwrap();
    assert_eq!(vol2.len(), data.len() as u64);
    let mut out = vec![0u8; data.len()];
    assert_eq!(vol2.read_at(&mut store2, 0, &mut out).unwrap(), data.len());
    assert_eq!(out, data);
}

#[test]
fn unlock_failures_are_uniform() {
    let mut store = fresh(3, 4, false);
    create_session(&mut store, DOMAIN, 0, S0).unwrap();

    // Wrong secret, wrong domain, dummy slot: same error.
    assert!(matches!(
        Volume::open(&mut store, DOMAIN, 0, S1),
        Err(Error::WrongSecret)
    ));
    assert!(matches!(
        Volume::open(&mut store, b"other.domain", 0, S0),
        Err(Error::WrongSecret)
    ));
    assert!(matches!(
        Volume::open(&mut store, DOMAIN, 2, S0),
        Err(Error::WrongSecret)
    ));
    // Out-of-range slot is a distinct, non-secret-dependent error.
    assert!(matches!(
        Volume::open(&mut store, DOMAIN, 3, S0),
        Err(Error::BadSlot)
    ));
}

#[test]
fn change_secret_works() {
    let mut store = fresh(2, 4, false);
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    let mut vol = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
    vol.write_at(&mut store, 0, b"survives rekey").unwrap();
    drop(vol);

    change_secret(&mut store, DOMAIN, 0, S0, S2).unwrap();
    assert!(matches!(
        Volume::open(&mut store, DOMAIN, 0, S0),
        Err(Error::WrongSecret)
    ));
    let mut vol = Volume::open(&mut store, DOMAIN, 0, S2).unwrap();
    let mut buf = vec![0u8; 14];
    vol.read_at(&mut store, 0, &mut buf).unwrap();
    assert_eq!(&buf, b"survives rekey");
}

#[test]
fn delete_and_recreate() {
    let mut store = fresh(2, 4, false);
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    let mut vol = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
    vol.write_at(&mut store, 0, b"soon gone").unwrap();
    drop(vol);

    // Deleting needs the right secret.
    assert!(matches!(
        delete_session(&mut store, DOMAIN, 0, S1),
        Err(Error::WrongSecret)
    ));
    delete_session(&mut store, DOMAIN, 0, S0).unwrap();
    assert!(matches!(
        Volume::open(&mut store, DOMAIN, 0, S0),
        Err(Error::WrongSecret)
    ));

    // The slot is reusable; the old data is unreachable.
    create_session(&mut store, DOMAIN, 0, S2).unwrap();
    let vol = Volume::open(&mut store, DOMAIN, 0, S2).unwrap();
    assert_eq!(vol.len(), 0);
}

// ---------------------------------------------------------------------------
// File semantics
// ---------------------------------------------------------------------------

#[test]
fn session_file_read_write_seek() {
    let mut store = fresh(2, 8, false);
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    let mut vol = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
    let mut f = vol.as_file(&mut store);

    f.write_all(b"hello world").unwrap();
    assert_eq!(f.len(), 11);
    f.seek(SeekFrom::Start(6)).unwrap();
    let mut w = [0u8; 5];
    f.read_exact(&mut w).unwrap();
    assert_eq!(&w, b"world");

    // Overwrite mid-file via Current seek.
    f.seek(SeekFrom::Current(-5)).unwrap();
    f.write_all(b"WORLD").unwrap();
    f.seek(SeekFrom::End(-11)).unwrap();
    let mut all = Vec::new();
    f.read_to_end(&mut all).unwrap();
    assert_eq!(all, b"hello WORLD");

    // EOF: read returns 0.
    let mut buf = [0u8; 4];
    assert_eq!(std::io::Read::read(&mut f, &mut buf).unwrap(), 0);
}

#[test]
fn sparse_write_reads_back_zeros() {
    let mut store = fresh(2, 8, false);
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    let mut vol = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();

    let off = PLAINTEXT_SIZE as u64 + 100; // gap crosses a block boundary
    vol.write_at(&mut store, off, b"tail").unwrap();
    assert_eq!(vol.len(), off + 4);
    let mut buf = vec![0xffu8; off as usize + 4];
    vol.read_at(&mut store, 0, &mut buf).unwrap();
    assert!(buf[..off as usize].iter().all(|&b| b == 0));
    assert_eq!(&buf[off as usize..], b"tail");
}

#[test]
fn multi_block_spanning_writes_and_reads() {
    let mut store = fresh(2, 32, false);
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    let mut vol = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();

    // Spans many blocks (> MAX_IO_STRIPES) with unaligned edges.
    let data = pattern(20 * PLAINTEXT_SIZE + 917, 3);
    vol.write_at(&mut store, 41, &data).unwrap();
    let mut out = vec![0u8; data.len()];
    assert_eq!(vol.read_at(&mut store, 41, &mut out).unwrap(), data.len());
    assert_eq!(out, data);

    // Partial overwrite in the middle, unaligned.
    let patch = pattern(2 * PLAINTEXT_SIZE + 5, 9);
    vol.write_at(&mut store, 12_345, &patch).unwrap();
    let mut out2 = vec![0u8; data.len()];
    vol.read_at(&mut store, 41, &mut out2).unwrap();
    let mut expect = data.clone();
    expect[(12_345 - 41)..(12_345 - 41) + patch.len()].copy_from_slice(&patch);
    assert_eq!(out2, expect);
}

#[test]
fn set_len_grow_and_shrink_shred() {
    let mut store = fresh(2, 8, false);
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    let mut vol = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();

    let data = pattern(4 * PLAINTEXT_SIZE, 1);
    vol.write_at(&mut store, 0, &data).unwrap();

    // Shrink to an unaligned midpoint.
    let cut = PLAINTEXT_SIZE as u64 + 777;
    vol.set_len(&mut store, cut).unwrap();
    assert_eq!(vol.len(), cut);
    let mut out = vec![0u8; cut as usize];
    vol.read_at(&mut store, 0, &mut out).unwrap();
    assert_eq!(out, data[..cut as usize]);

    // Grow again: the re-extended range must be zeros (tail was zeroed and
    // truncated blocks were shredded, not merely unreferenced).
    vol.set_len(&mut store, 3 * PLAINTEXT_SIZE as u64).unwrap();
    let mut out2 = vec![0xffu8; 3 * PLAINTEXT_SIZE];
    vol.read_at(&mut store, 0, &mut out2).unwrap();
    assert_eq!(&out2[..cut as usize], &data[..cut as usize]);
    assert!(out2[cut as usize..].iter().all(|&b| b == 0));
}

// ---------------------------------------------------------------------------
// Capacity and growth
// ---------------------------------------------------------------------------

#[test]
fn fixed_capacity_is_enforced() {
    let mut store = fresh(2, 4, false);
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    let mut vol = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
    assert_eq!(vol.capacity(), 4 * PLAINTEXT_SIZE as u64);

    let size_before = store.len().unwrap();
    vol.write_at(&mut store, 0, &vec![1u8; 4 * PLAINTEXT_SIZE])
        .unwrap();
    assert!(matches!(
        vol.write_at(&mut store, 4 * PLAINTEXT_SIZE as u64, b"x"),
        Err(Error::OutOfBounds)
    ));
    // A fixed-capacity container never changes size.
    assert_eq!(store.len().unwrap(), size_before);
}

#[test]
fn growable_container_grows_in_chunks() {
    let mut store = fresh(3, 2, true);
    create_session(&mut store, DOMAIN, 1, S1).unwrap();
    let mut vol = Volume::open(&mut store, DOMAIN, 1, S1).unwrap();

    let before = container_info(&mut store).unwrap();
    assert_eq!(before.capacity_blocks, 2);

    // Write past the pre-allocated capacity.
    let data = pattern(5 * PLAINTEXT_SIZE, 4);
    vol.write_at(&mut store, 0, &data).unwrap();
    let after = container_info(&mut store).unwrap();
    // Grew by whole growth chunks (4), keeping all slots at identical size.
    assert_eq!(after.capacity_blocks, 6);
    assert_eq!(
        after.container_bytes,
        store.len().unwrap(),
        "header and physical size stay consistent"
    );

    let mut out = vec![0u8; data.len()];
    vol.read_at(&mut store, 0, &mut out).unwrap();
    assert_eq!(out, data);
}

// ---------------------------------------------------------------------------
// Isolation between sessions
// ---------------------------------------------------------------------------

#[test]
fn sessions_are_isolated_and_survive_each_other() {
    let mut store = fresh(3, 8, false);
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    create_session(&mut store, DOMAIN, 2, S2).unwrap();

    let d0 = pattern(2 * PLAINTEXT_SIZE, 10);
    let d2 = pattern(3 * PLAINTEXT_SIZE, 20);
    {
        let mut v0 = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
        v0.write_at(&mut store, 0, &d0).unwrap();
    }
    {
        // Session 2's writes re-randomize session 0's blocks in every touched
        // stripe; session 0's data must survive unchanged.
        let mut v2 = Volume::open(&mut store, DOMAIN, 2, S2).unwrap();
        v2.write_at(&mut store, 0, &d2).unwrap();
    }
    for _ in 0..8 {
        cover_tick(&mut store).unwrap();
    }
    let mut v0 = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
    let mut out = vec![0u8; d0.len()];
    v0.read_at(&mut store, 0, &mut out).unwrap();
    assert_eq!(out, d0);
    let mut v2 = Volume::open(&mut store, DOMAIN, 2, S2).unwrap();
    let mut out2 = vec![0u8; d2.len()];
    v2.read_at(&mut store, 0, &mut out2).unwrap();
    assert_eq!(out2, d2);
}

// ---------------------------------------------------------------------------
// Structural deniability properties
// ---------------------------------------------------------------------------

/// Byte range of one stripe.
fn stripe_range(header: &Header, stripe: u64) -> std::ops::Range<usize> {
    let off = header.stripe_offset(stripe) as usize;
    off..off + usize::from(header.n_slots) * BLOCK_SIZE
}

#[test]
fn container_size_is_independent_of_session_count() {
    let empty = fresh(4, 8, false);
    let mut busy = fresh(4, 8, false);
    create_session(&mut busy, DOMAIN, 0, S0).unwrap();
    create_session(&mut busy, DOMAIN, 1, S1).unwrap();
    create_session(&mut busy, DOMAIN, 3, S2).unwrap();
    let mut v = Volume::open(&mut busy, DOMAIN, 1, S1).unwrap();
    v.write_at(&mut busy, 0, &pattern(5 * PLAINTEXT_SIZE, 5))
        .unwrap();
    drop(v);
    assert_eq!(empty.as_bytes().len(), busy.as_bytes().len());
}

#[test]
fn writes_rewrite_whole_stripes_symmetrically() {
    let mut store = fresh(4, 8, false);
    create_session(&mut store, DOMAIN, 2, S2).unwrap();
    let mut vol = Volume::open(&mut store, DOMAIN, 2, S2).unwrap();
    // Land the write in data block 0 (= stripe META_STRIPES).
    let header = Header::read_from(&mut store).unwrap();
    let before = store.as_bytes().to_vec();

    vol.write_at(&mut store, 0, b"one block write").unwrap();
    let after = store.as_bytes().to_vec();

    // The data stripe and one metadata stripe changed; within each changed
    // stripe, EVERY slot's block changed (no per-slot attribution possible).
    let mut changed_stripes = Vec::new();
    for s in 0..header.n_stripes {
        let r = stripe_range(&header, s);
        if before[r.clone()] != after[r.clone()] {
            changed_stripes.push(s);
            for j in 0..header.n_slots {
                let b0 = header.block_offset(j, s) as usize;
                assert_ne!(
                    &before[b0..b0 + BLOCK_SIZE],
                    &after[b0..b0 + BLOCK_SIZE],
                    "slot {j} block in stripe {s} was not rewritten"
                );
            }
        }
    }
    assert_eq!(
        changed_stripes,
        vec![1, META_STRIPES],
        "meta ping-pong + data stripe"
    );

    // Key regions (header, public keys, keyslots) are untouched by data
    // writes. (The journal region between them and the data region changes by
    // design: it holds the shadow copy of this very commit.)
    let journal_off = header.journal_offset() as usize;
    assert_eq!(&before[..journal_off], &after[..journal_off]);
}

#[test]
fn cover_tick_is_append_shaped() {
    // A cover tick rewrites exactly one metadata stripe and one data stripe,
    // like a genuine one-block append, so the metadata stripes see cover at
    // the same rate genuine appends drive them (closes the metadata-stripe
    // detector against a coerced-key holder; see the spec).
    let mut store = fresh(4, 8, false);
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    let header = Header::read_from(&mut store).unwrap();
    let before = store.as_bytes().to_vec();
    cover_tick(&mut store).unwrap();
    let after = store.as_bytes().to_vec();

    let changed: Vec<u64> = (0..header.n_stripes)
        .filter(|&s| {
            let r = stripe_range(&header, s);
            before[r.clone()] != after[r]
        })
        .collect();
    assert_eq!(changed.len(), 2, "one metadata + one data stripe changed");
    assert!(changed[0] < META_STRIPES, "one metadata stripe changed");
    assert!(changed[1] >= META_STRIPES, "one data stripe changed");
    for &s in &changed {
        for j in 0..header.n_slots {
            let b0 = header.block_offset(j, s) as usize;
            assert_ne!(&before[b0..b0 + BLOCK_SIZE], &after[b0..b0 + BLOCK_SIZE]);
        }
    }
    // Header, public keys, and keyslots untouched (the journal region changes
    // by design, identically for cover and genuine appends).
    assert_eq!(
        &before[..header.journal_offset() as usize],
        &after[..header.journal_offset() as usize]
    );
}

/// A backing store that fails the next `write_at` once armed (then disarms),
/// or fails a write to a specific offset, wrapping an in-memory store, used
/// to exercise mid-operation failure paths.
struct FaultStore {
    inner: MemoryStorage,
    fail_next: bool,
    fail_offset: Option<u64>,
}
impl FaultStore {
    fn new(inner: MemoryStorage) -> Self {
        Self {
            inner,
            fail_next: false,
            fail_offset: None,
        }
    }
    fn arm(&mut self) {
        self.fail_next = true;
    }
    fn fail_write_to(&mut self, off: u64) {
        self.fail_offset = Some(off);
    }
}
impl Storage for FaultStore {
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<(), Error> {
        self.inner.read_at(off, buf)
    }
    fn write_at(&mut self, off: u64, data: &[u8]) -> Result<(), Error> {
        if self.fail_next {
            self.fail_next = false;
            return Err(Error::Storage("injected fault".into()));
        }
        if self.fail_offset == Some(off) {
            self.fail_offset = None;
            return Err(Error::Storage("injected fault at offset".into()));
        }
        self.inner.write_at(off, data)
    }
    fn len(&mut self) -> Result<u64, Error> {
        self.inner.len()
    }
    fn set_len(&mut self, len: u64) -> Result<(), Error> {
        self.inner.set_len(len)
    }
    fn flush(&mut self) -> Result<(), Error> {
        self.inner.flush()
    }
}

/// Regression: a failed shred step during shrink must not commit the shorter
/// length, and a retry must complete the crypto-shred (no recoverable tail).
#[test]
fn shrink_is_retry_safe_after_shred_failure() {
    let mut store = FlatStorage::new(FaultStore::new(MemoryStorage::new()));
    format(&mut store, &FormatOptions::new(2, 8)).unwrap();
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    let mut vol = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();

    let data = pattern(4 * PLAINTEXT_SIZE, 2);
    vol.write_at(&mut store, 0, &data).unwrap();
    let old_len = vol.len();

    // Aligned target so shrink starts with the shred phase (no boundary tail).
    let new_len = PLAINTEXT_SIZE as u64; // keep block 0, shred blocks 1..=3
    store.get_mut().arm();
    assert!(
        vol.set_len(&mut store, new_len).is_err(),
        "fault should surface"
    );
    // The short length must NOT be visible after a failed shred.
    assert_eq!(vol.len(), old_len, "length committed despite failed shred");

    // Retry (fault cleared) completes the shrink and the shred.
    vol.set_len(&mut store, new_len).unwrap();
    assert_eq!(vol.len(), new_len);

    // Re-grow: the previously-truncated region must read back as zeros, proving
    // the old plaintext was shredded rather than left recoverable.
    vol.set_len(&mut store, old_len).unwrap();
    let mut out = vec![0xffu8; old_len as usize];
    vol.read_at(&mut store, 0, &mut out).unwrap();
    assert_eq!(&out[..new_len as usize], &data[..new_len as usize]);
    assert!(out[new_len as usize..].iter().all(|&b| b == 0));
}

#[test]
fn scrub_changes_every_stripe_and_preserves_data() {
    let mut store = fresh(3, 6, false);
    create_session(&mut store, DOMAIN, 1, S1).unwrap();
    let data = pattern(2 * PLAINTEXT_SIZE, 12);
    {
        let mut v = Volume::open(&mut store, DOMAIN, 1, S1).unwrap();
        v.write_at(&mut store, 0, &data).unwrap();
    }
    let header = Header::read_from(&mut store).unwrap();
    let before = store.as_bytes().to_vec();
    bordercrypt::scrub(&mut store).unwrap();
    let after = store.as_bytes().to_vec();

    // Every stripe changed: the changed-stripe channel is closed for this pair.
    for s in 0..header.n_stripes {
        for j in 0..header.n_slots {
            let b0 = header.block_offset(j, s) as usize;
            assert_ne!(&before[b0..b0 + BLOCK_SIZE], &after[b0..b0 + BLOCK_SIZE]);
        }
    }
    // Data survives.
    let mut v = Volume::open(&mut store, DOMAIN, 1, S1).unwrap();
    let mut out = vec![0u8; data.len()];
    v.read_at(&mut store, 0, &mut out).unwrap();
    assert_eq!(out, data);
}

#[test]
fn reset_scrub_changes_every_stripe_and_preserves_all_sessions() {
    // Two sessions with data; reset one by secret, leave the other unheld.
    let mut store = fresh(3, 6, false);
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    create_session(&mut store, DOMAIN, 1, S1).unwrap();
    let d0 = pattern(2 * PLAINTEXT_SIZE + 7, 21);
    let d1 = pattern(3 * PLAINTEXT_SIZE, 42);
    Volume::open(&mut store, DOMAIN, 0, S0)
        .unwrap()
        .write_at(&mut store, 0, &d0)
        .unwrap();
    Volume::open(&mut store, DOMAIN, 1, S1)
        .unwrap()
        .write_at(&mut store, 0, &d1)
        .unwrap();

    let header = Header::read_from(&mut store).unwrap();
    let before = store.as_bytes().to_vec();
    // Reset session 0 (held); session 1 is only re-randomized.
    bordercrypt::reset_scrub(&mut store, DOMAIN, &[(0u8, S0)]).unwrap();
    let after = store.as_bytes().to_vec();

    // Every block of every slot changed (all-stripes-changed, like scrub).
    for s in 0..header.n_stripes {
        for j in 0..header.n_slots {
            let b0 = header.block_offset(j, s) as usize;
            assert_ne!(&before[b0..b0 + BLOCK_SIZE], &after[b0..b0 + BLOCK_SIZE]);
        }
    }
    // Both sessions' data survive intact: the held one (freshly re-encrypted)
    // and the unheld one (re-randomized).
    let mut v0 = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
    let mut o0 = vec![0u8; d0.len()];
    v0.read_at(&mut store, 0, &mut o0).unwrap();
    assert_eq!(o0, d0);
    assert_eq!(v0.len(), d0.len() as u64);
    let mut v1 = Volume::open(&mut store, DOMAIN, 1, S1).unwrap();
    let mut o1 = vec![0u8; d1.len()];
    v1.read_at(&mut store, 0, &mut o1).unwrap();
    assert_eq!(o1, d1);

    // A wrong secret is rejected (ownership is verified before any rewrite).
    assert!(matches!(
        bordercrypt::reset_scrub(&mut store, DOMAIN, &[(0u8, S2)]),
        Err(Error::WrongSecret)
    ));
}

/// Assert that a pass from `start` rewrote exactly stripes `[start, T)`:
/// every block of every slot there differs between `before` and `after`,
/// and every stripe before `start` is byte-identical.
fn assert_rewritten_suffix(header: &Header, before: &[u8], after: &[u8], start: u64) {
    for s in 0..header.n_stripes {
        for j in 0..header.n_slots {
            let b0 = header.block_offset(j, s) as usize;
            let (old, new) = (&before[b0..b0 + BLOCK_SIZE], &after[b0..b0 + BLOCK_SIZE]);
            if s < start {
                assert_eq!(old, new, "stripe {s} slot {j} touched before start {start}");
            } else {
                assert_ne!(old, new, "stripe {s} slot {j} not rewritten");
            }
        }
    }
}

fn journal_is_canonical(store: &mut MemoryStorage) -> bool {
    let header = Header::read_from(store).unwrap();
    let mut desc = vec![0u8; bordercrypt::layout::JOURNAL_DESC_SIZE];
    store
        .read_at(header.journal_desc_offset(), &mut desc)
        .unwrap();
    let mut shadow = vec![0u8; header.journal_shadow_capacity() as usize];
    store
        .read_at(header.journal_shadow_offset(), &mut shadow)
        .unwrap();
    &desc[0..8] == b"bcjrnl02"
        && desc[8..].iter().all(|&b| b == 0)
        && shadow.iter().all(|&b| b == 0)
}

/// `scrub_from(start)` rewrites exactly `[start, T)` (the documented
/// partial-pass state: an untouched prefix, a fully rewritten suffix, data
/// intact, journal canonical) and reports the committed boundary once per
/// batch; `start == T` is a recovery-only no-op and `start > T` is rejected
/// without touching the store.
#[test]
fn scrub_from_rewrites_suffix_reports_progress_and_validates_start() {
    let mut store = fresh(3, 2 * MAX_IO_STRIPES + 3, false);
    create_session(&mut store, DOMAIN, 1, S1).unwrap();
    let data = pattern(2 * PLAINTEXT_SIZE + 5, 12);
    Volume::open(&mut store, DOMAIN, 1, S1)
        .unwrap()
        .write_at(&mut store, 0, &data)
        .unwrap();
    let header = Header::read_from(&mut store).unwrap();
    let t = header.n_stripes;
    let start = MAX_IO_STRIPES + 3; // an unaligned start is allowed
    assert!(t - start > MAX_IO_STRIPES, "need two batches past start");

    let before = store.as_bytes().to_vec();
    let mut reported = Vec::new();
    bordercrypt::scrub_from(&mut store, start, |p| reported.push(p)).unwrap();
    assert_eq!(reported, vec![start + MAX_IO_STRIPES, t]);
    assert_rewritten_suffix(&header, &before, store.as_bytes(), start);
    assert!(journal_is_canonical(&mut store));
    let mut v = Volume::open(&mut store, DOMAIN, 1, S1).unwrap();
    let mut out = vec![0u8; data.len()];
    v.read_at(&mut store, 0, &mut out).unwrap();
    assert_eq!(out, data);
    drop(v);

    // start == T: nothing rewritten, nothing reported, image unchanged.
    let before = store.as_bytes().to_vec();
    let mut called = false;
    bordercrypt::scrub_from(&mut store, t, |_| called = true).unwrap();
    assert!(!called);
    assert_eq!(store.as_bytes(), &before[..]);
    // start > T: rejected, image unchanged.
    assert!(matches!(
        bordercrypt::scrub_from(&mut store, t + 1, |_| {}),
        Err(Error::OutOfBounds)
    ));
    assert_eq!(store.as_bytes(), &before[..]);
}

/// `reset_scrub_from` has the same partial-pass, progress and start
/// semantics as `scrub_from`, preserves the held and unheld sessions, and
/// verifies every secret before touching any stripe.
#[test]
fn reset_scrub_from_rewrites_suffix_reports_progress_and_validates_start() {
    let mut store = fresh(3, 2 * MAX_IO_STRIPES + 3, false);
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    create_session(&mut store, DOMAIN, 1, S1).unwrap();
    let d0 = pattern(2 * PLAINTEXT_SIZE + 7, 21);
    let d1 = pattern(3 * PLAINTEXT_SIZE, 42);
    Volume::open(&mut store, DOMAIN, 0, S0)
        .unwrap()
        .write_at(&mut store, 0, &d0)
        .unwrap();
    Volume::open(&mut store, DOMAIN, 1, S1)
        .unwrap()
        .write_at(&mut store, 0, &d1)
        .unwrap();
    let header = Header::read_from(&mut store).unwrap();
    let t = header.n_stripes;
    let start = MAX_IO_STRIPES;

    // A wrong secret is rejected before any rewrite: image unchanged.
    let before = store.as_bytes().to_vec();
    assert!(matches!(
        bordercrypt::reset_scrub_from(&mut store, DOMAIN, &[(0u8, S2)], start, |_| {}),
        Err(Error::WrongSecret)
    ));
    assert_eq!(store.as_bytes(), &before[..]);

    let mut reported = Vec::new();
    bordercrypt::reset_scrub_from(&mut store, DOMAIN, &[(0u8, S0)], start, |p| {
        reported.push(p)
    })
    .unwrap();
    assert_eq!(reported, vec![start + MAX_IO_STRIPES, t]);
    assert_rewritten_suffix(&header, &before, store.as_bytes(), start);
    assert!(journal_is_canonical(&mut store));
    for (slot, secret, data) in [(0u8, S0, &d0), (1u8, S1, &d1)] {
        let mut v = Volume::open(&mut store, DOMAIN, slot, secret).unwrap();
        let mut out = vec![0u8; data.len()];
        v.read_at(&mut store, 0, &mut out).unwrap();
        assert_eq!(&out, data, "slot {slot}");
    }

    // start == T: recovery-only no-op (secrets still verified).
    let before = store.as_bytes().to_vec();
    let mut called = false;
    bordercrypt::reset_scrub_from(&mut store, DOMAIN, &[(0u8, S0)], t, |_| called = true).unwrap();
    assert!(!called);
    assert_eq!(store.as_bytes(), &before[..]);
    assert!(matches!(
        bordercrypt::reset_scrub_from(&mut store, DOMAIN, &[(0u8, S0)], t + 1, |_| {}),
        Err(Error::OutOfBounds)
    ));
    assert_eq!(store.as_bytes(), &before[..]);
}

#[test]
fn reads_do_not_mutate_the_container() {
    let mut store = fresh(3, 8, false);
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    let mut vol = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
    vol.write_at(&mut store, 0, &pattern(3 * PLAINTEXT_SIZE, 6))
        .unwrap();

    let image = store.as_bytes().to_vec();
    let mut buf = vec![0u8; 2 * PLAINTEXT_SIZE];
    vol.read_at(&mut store, 500, &mut buf).unwrap();
    drop(vol);
    let _ = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
    assert_eq!(image, store.as_bytes(), "reads and opens leave no trace");
}

/// Regression: an append whose data span filled the whole journal shadow
/// area used to journal one extra stripe (the length record) past the
/// shadow capacity, overrunning into stripe 0 (which holds *every*
/// session's metadata block 0) and silently regressing a co-resident
/// session's committed length.
#[test]
fn max_span_append_does_not_overrun_journal_shadow() {
    // Capacity must hold the cumulative appends: 1+2+…+9 = 45 blocks.
    let mut store = fresh(4, 64, false);
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    create_session(&mut store, DOMAIN, 1, S1).unwrap();

    // Two appends so session 1's NEWEST length record sits in meta block 0.
    let mut v1 = Volume::open(&mut store, DOMAIN, 1, S1).unwrap();
    v1.write_at(&mut store, 0, b"first").unwrap();
    v1.write_at(&mut store, 5, b" second").unwrap();
    assert_eq!(v1.len(), 12);
    drop(v1);

    // Session 0 appends, in one call, every span length up to and past the
    // maximal single-commit batch.
    for extra_blocks in 1..=(bordercrypt::MAX_IO_STRIPES as usize + 1) {
        let mut v0 = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
        let start = v0.len();
        let data = pattern(PLAINTEXT_SIZE * extra_blocks, extra_blocks as u8);
        v0.write_at(&mut store, start, &data).unwrap();
        drop(v0);

        let v1 = Volume::open(&mut store, DOMAIN, 1, S1).unwrap();
        assert_eq!(v1.len(), 12, "co-resident session lost committed data");
    }
}

// ---------------------------------------------------------------------------
// Crash consistency
// ---------------------------------------------------------------------------

#[test]
fn torn_metadata_write_recovers_previous_state() {
    let mut store = fresh(2, 8, false);
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    let mut vol = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
    vol.write_at(&mut store, 0, &pattern(PLAINTEXT_SIZE, 8))
        .unwrap(); // meta seq 2 → block 1
    let first_len = vol.len();
    vol.write_at(&mut store, first_len, b"second write")
        .unwrap(); // meta seq 3 → block 0
    drop(vol);

    // A completed operation leaves NO journal entry behind (the cleanup
    // phase scrubs it), so damage to the newest metadata block after
    // completion cannot be replayed away. The ping-pong pair is exactly the
    // second line of defense for this: open falls back to the previous
    // record instead of bricking the session.
    let header = Header::read_from(&mut store).unwrap();
    let off = header.block_offset(0, 0);
    store.write_at(off, &vec![0xAA; BLOCK_SIZE]).unwrap();

    // The routine open refuses: falling back automatically would let the
    // stripe rewritten by the next append depend on whether a (possibly
    // attacker-modified) record decrypted, creating a reaction oracle.
    let before = store.as_bytes().to_vec();
    assert!(matches!(
        Volume::open(&mut store, DOMAIN, 0, S0),
        Err(Error::Corrupted)
    ));
    assert_eq!(
        store.as_bytes(),
        &before[..],
        "a refused open writes nothing"
    );

    // The explicit recovery path still salvages the previous record.
    let vol = Volume::open_degraded(&mut store, DOMAIN, 0, S0).unwrap();
    assert_eq!(vol.len(), first_len);
}

/// The older length record is checked too: tampering with either metadata
/// block is reported, so no probe on one of them goes unnoticed.
#[test]
fn damaged_older_metadata_record_is_detected() {
    let mut store = fresh(2, 8, false);
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    let mut vol = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
    vol.write_at(&mut store, 0, b"x").unwrap(); // newest record → block 1
    drop(vol);
    let header = Header::read_from(&mut store).unwrap();
    store
        .write_at(header.block_offset(0, 0), &vec![0xAA; BLOCK_SIZE])
        .unwrap();
    assert!(matches!(
        Volume::open(&mut store, DOMAIN, 0, S0),
        Err(Error::Corrupted)
    ));
}

/// Public keys are stored in the clear and unauthenticated. A session must
/// never encrypt under a key other than the one it was created with:
/// otherwise whoever substituted the key could decrypt the session's fresh
/// blocks and tell its writes from cover. The keyslot AAD commits to the
/// stored key, so a substituted key fails the unlock (generic error) and
/// nothing is written.
#[test]
fn substituted_public_key_blocks_unlock_and_writes() {
    let mut store = fresh(2, 8, false);
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    create_session(&mut store, DOMAIN, 1, S1).unwrap();
    let header = Header::read_from(&mut store).unwrap();
    let genuine = store.as_bytes().to_vec();

    // The adversary replaces slot 1's public key with one it generated.
    let (evil_pk, _evil_sk) = bordercrypt::crypto::pq_keygen();
    store
        .write_at(header.pk_offset(1), &evil_pk.to_bytes())
        .unwrap();
    let tampered = store.as_bytes().to_vec();

    assert!(matches!(
        Volume::open(&mut store, DOMAIN, 1, S1),
        Err(Error::WrongSecret)
    ));
    assert!(matches!(
        bordercrypt::reset_scrub(&mut store, DOMAIN, &[(1u8, S1)]),
        Err(Error::WrongSecret)
    ));
    assert_eq!(store.as_bytes(), &tampered[..], "nothing written under it");

    // The untouched session is unaffected, and restoring the key restores
    // access.
    Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
    store
        .write_at(
            header.pk_offset(1),
            &genuine[header.pk_offset(1) as usize..][..bordercrypt::crypto::PQ_PK_BYTES],
        )
        .unwrap();
    Volume::open(&mut store, DOMAIN, 1, S1).unwrap();
}

/// Reaction-oracle freedom (Olejnik–Naskrecki / pq-rerand audit F11):
/// adding a chosen integer offset `delta` to coefficient 0 of `c0` in both
/// CRT limbs keeps decryption succeeding while `|nu_0 + delta| <= q2/2` and
/// fails it past the threshold. Neither a below-threshold (accepted) probe
/// nor an above-threshold (rejected) probe on a data block or on either
/// metadata block may leave any byte change in the store on read or open.
#[test]
fn reaction_oracle_probes_leave_no_store_trace() {
    const N: usize = pq_rerand::params::N;
    const T: u64 = pq_rerand::params::T as u64;
    const Q2: u64 = pq_rerand::params::Q2 as u64;

    let shift_c0_coeff0 = |block: &[u8], delta: u64| -> Vec<u8> {
        let mut out = block.to_vec();
        // Serialized CiphertextSlot: [c0_t, c0_q2, c1_t, c1_q2], N u32 LE each.
        let c0_t = u32::from_le_bytes(out[0..4].try_into().unwrap()) as u64;
        let c0_q2 = u32::from_le_bytes(out[N * 4..N * 4 + 4].try_into().unwrap()) as u64;
        let new_t = ((c0_t + delta) % T) as u32;
        let new_q2 = ((c0_q2 + delta) % Q2) as u32;
        out[0..4].copy_from_slice(&new_t.to_le_bytes());
        out[N * 4..N * 4 + 4].copy_from_slice(&new_q2.to_le_bytes());
        out
    };

    let mut store = fresh(2, 8, false);
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    {
        let mut vol = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
        vol.write_at(&mut store, 0, &pattern(PLAINTEXT_SIZE, 3))
            .unwrap();
    }
    let header = Header::read_from(&mut store).unwrap();
    let baseline = store.as_bytes().to_vec();

    // Small offset (accepted: stays well inside |nu_0| < q2/2) vs large offset
    // (rejected: pushes nu_0 + delta past q2/2 regardless of nu_0's sign,
    // wrapping the centered lift by -q2 and flipping coefficient 0 of M).
    let delta_accept: u64 = 1;
    let delta_reject: u64 = Q2 / 2 + 500_000_000;

    // 1. Data block probe: read_at accepts delta_accept and rejects delta_reject,
    //    and neither mutates a single byte of the store.
    for (delta, expect_ok) in [(delta_accept, true), (delta_reject, false)] {
        let mut s = MemoryStorage::from_bytes(baseline.clone());
        let off = header.block_offset(0, META_STRIPES) as usize;
        let probed = shift_c0_coeff0(&baseline[off..off + BLOCK_SIZE], delta);
        s.write_at(off as u64, &probed).unwrap();
        let before = s.as_bytes().to_vec();

        let mut vol = Volume::open(&mut s, DOMAIN, 0, S0).unwrap();
        let mut buf = vec![0u8; PLAINTEXT_SIZE];
        let res = vol.read_at(&mut s, 0, &mut buf);
        assert_eq!(res.is_ok(), expect_ok, "data probe delta={delta}");
        assert_eq!(
            s.as_bytes(),
            &before[..],
            "data probe must never mutate the store"
        );
    }

    // 2. Both metadata blocks (newest and older): accepted probe opens cleanly,
    //    rejected probe fails with Error::Corrupted, and neither mutates the
    //    store (no fallback stripe-selection oracle).
    for meta_stripe in 0..META_STRIPES {
        for (delta, expect_ok) in [(delta_accept, true), (delta_reject, false)] {
            let mut s = MemoryStorage::from_bytes(baseline.clone());
            let off = header.block_offset(0, meta_stripe) as usize;
            let probed = shift_c0_coeff0(&baseline[off..off + BLOCK_SIZE], delta);
            s.write_at(off as u64, &probed).unwrap();
            let before = s.as_bytes().to_vec();

            let res = Volume::open(&mut s, DOMAIN, 0, S0);
            assert_eq!(
                res.is_ok(),
                expect_ok,
                "meta stripe {meta_stripe} probe delta={delta}"
            );
            assert_eq!(
                s.as_bytes(),
                &before[..],
                "metadata probe must never mutate the store"
            );
        }
    }
}

/// Core session operations fit comfortably within mobile secondary thread
/// stacks (e.g. iOS's 512 KiB default) because pq-rerand v1.0 keeps all
/// key/ciphertext limbs on the heap.
#[test]
fn operations_fit_small_thread_stack() {
    std::thread::Builder::new()
        .stack_size(256 << 10)
        .spawn(|| {
            let mut store = fresh(2, 4, false);
            create_session(&mut store, DOMAIN, 0, S0).unwrap();
            let mut vol = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
            vol.write_at(&mut store, 0, b"fits on 256 KiB stack")
                .unwrap();
            let mut out = vec![0u8; 21];
            vol.read_at(&mut store, 0, &mut out).unwrap();
            assert_eq!(&out, b"fits on 256 KiB stack");
            bordercrypt::cover_tick(&mut store).unwrap();
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn both_meta_blocks_torn_is_detected() {
    let mut store = fresh(2, 4, false);
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    let header = Header::read_from(&mut store).unwrap();
    for b in 0..META_STRIPES {
        let off = header.block_offset(0, b);
        store.write_at(off, &vec![0xAA; BLOCK_SIZE]).unwrap();
    }
    assert!(matches!(
        Volume::open(&mut store, DOMAIN, 0, S0),
        Err(Error::Corrupted)
    ));
}

/// A stripe rewrite re-randomizes co-resident sessions' blocks in the same
/// contiguous write. Tears from the write *in flight* are repaired by
/// journal recovery (swept exhaustively in `tests/crash.rs`). Damage that
/// arrives AFTER the operation completed finds no journal entry (the
/// cleanup phase scrubbed it) and must be *detected* as corrupt on read,
/// never mis-decrypted into wrong plaintext.
#[test]
fn torn_data_stripe_is_detected_never_misdecrypted() {
    let mut store = fresh(2, 8, false);
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    create_session(&mut store, DOMAIN, 1, S1).unwrap();

    // Both sessions commit data in the same (first) data stripe.
    let data0 = pattern(PLAINTEXT_SIZE, 5);
    let data1 = pattern(PLAINTEXT_SIZE, 9);
    {
        let mut v1 = Volume::open(&mut store, DOMAIN, 1, S1).unwrap();
        v1.write_at(&mut store, 0, &data1).unwrap();
    }
    {
        // This rewrite re-randomizes session 1's co-resident block.
        let mut v0 = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
        v0.write_at(&mut store, 0, &data0).unwrap();
    }

    // Post-completion damage: half of session 1's block overwritten.
    let header = Header::read_from(&mut store).unwrap();
    let off = header.block_offset(1, META_STRIPES);
    store.write_at(off, &vec![0xAA; BLOCK_SIZE / 2]).unwrap();

    // Detected as corrupt, never silently mis-decrypted.
    let mut v1 = Volume::open(&mut store, DOMAIN, 1, S1).unwrap();
    let mut out = vec![0u8; data1.len()];
    assert!(matches!(
        v1.read_at(&mut store, 0, &mut out),
        Err(Error::Corrupted)
    ));

    // The other slot's block in the same stripe is untouched and readable.
    let mut v0 = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
    let mut out0 = vec![0u8; data0.len()];
    v0.read_at(&mut store, 0, &mut out0).unwrap();
    assert_eq!(out0, data0);
}

/// After any completed operation the journal region is in one canonical
/// state: the fixed CLEAN descriptor over random-looking shadow bytes, with
/// no shadow bytes equal to any home range they were committed to. This is
/// the "journal keeps no secrets after the fact" property, checked through
/// the public layout accessors on raw images.
#[test]
fn completed_ops_leave_canonical_journal_state() {
    let mut store = fresh(4, 8, false);
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    let header = Header::read_from(&mut store).unwrap();

    let desc_after = |store: &mut MemoryStorage| {
        let mut d = vec![0u8; bordercrypt::layout::JOURNAL_DESC_SIZE];
        store.read_at(header.journal_desc_offset(), &mut d).unwrap();
        d
    };

    // Reference clean descriptor: whatever format itself left behind.
    let clean = desc_after(&mut store);

    // A genuine write, an append, a cover tick, and a scrub must all leave
    // the descriptor bit-identical to the canonical clean state…
    let mut vol = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
    vol.write_at(&mut store, 0, &pattern(2 * PLAINTEXT_SIZE, 1))
        .unwrap();
    assert_eq!(desc_after(&mut store), clean, "after write");
    let end = vol.len();
    vol.write_at(&mut store, end, b"append").unwrap();
    assert_eq!(desc_after(&mut store), clean, "after append");
    drop(vol);
    bordercrypt::cover_tick(&mut store).unwrap();
    assert_eq!(desc_after(&mut store), clean, "after cover tick");
    bordercrypt::scrub(&mut store).unwrap();
    assert_eq!(desc_after(&mut store), clean, "after scrub");

    // …and the shadow area must be back to the canonical all-zero filler
    // (a public constant, which trivially implies no home-block copy and
    // no residue of any operation survives at rest).
    let mut shadow = vec![0u8; header.journal_shadow_capacity() as usize];
    store
        .read_at(header.journal_shadow_offset(), &mut shadow)
        .unwrap();
    assert!(
        shadow.iter().all(|&b| b == 0),
        "shadow area is not canonical after completed operations"
    );
}

// ---------------------------------------------------------------------------
// Storage adapters
// ---------------------------------------------------------------------------

#[test]
fn std_io_storage_adapter_works() {
    let cursor = std::io::Cursor::new(Vec::<u8>::new());
    let mut store = StdIoStorage::new(cursor);
    format(&mut store, &FormatOptions::new(2, 2)).unwrap();
    create_session(&mut store, DOMAIN, 1, S1).unwrap();
    let mut vol = Volume::open(&mut store, DOMAIN, 1, S1).unwrap();
    vol.write_at(&mut store, 0, b"via std::io").unwrap();
    let mut buf = vec![0u8; 11];
    vol.read_at(&mut store, 0, &mut buf).unwrap();
    assert_eq!(&buf, b"via std::io");
}

#[test]
fn file_storage_backend_persists_across_reopen() {
    let path = std::env::temp_dir().join(format!(
        "bordercrypt-e2e-{}-{}.bc",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));

    {
        let mut store = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        format(&mut store, &FormatOptions::new(2, 2)).unwrap();
        create_session(&mut store, DOMAIN, 0, S0).unwrap();
        let mut vol = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
        vol.write_at(&mut store, 0, b"on real disk").unwrap();
    } // file closed

    {
        let mut store = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let mut vol = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
        assert_eq!(vol.len(), 12);
        let mut buf = vec![0u8; 12];
        vol.read_at(&mut store, 0, &mut buf).unwrap();
        assert_eq!(&buf, b"on real disk");
        // Wrong secret still fails uniformly on the disk backend.
        assert!(matches!(
            Volume::open(&mut store, DOMAIN, 0, S1),
            Err(Error::WrongSecret)
        ));
    }

    std::fs::remove_file(&path).unwrap();
}

// ---------------------------------------------------------------------------
// Robustness / hostile input
// ---------------------------------------------------------------------------

#[test]
fn short_secrets_are_rejected_by_management() {
    let mut store = fresh(2, 4, false);
    let short = &[0x09u8; MIN_SECRET_LEN - 1];
    assert!(matches!(
        create_session(&mut store, DOMAIN, 0, short),
        Err(Error::InvalidArgument(_))
    ));
    // A valid create, then a too-short re-key is refused.
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    assert!(matches!(
        change_secret(&mut store, DOMAIN, 0, S0, short),
        Err(Error::InvalidArgument(_))
    ));
    // The original secret still works (nothing was mutated).
    Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
}

/// `create_session`'s commit point is the journal flush of its final
/// (keyslot) commit. A fault *after* that point (on the keyslot's home
/// write) surfaces an error but recovery completes the activation; a fault
/// *before* anything commits (the first shadow write) leaves the slot an
/// unopenable dummy, and unrelated slots are unaffected either way.
#[test]
fn create_session_keyslot_is_commit_point() {
    let mut store = FlatStorage::new(FaultStore::new(MemoryStorage::new()));
    format(&mut store, &FormatOptions::new(4, 4)).unwrap();
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    let header = Header::read_from(&mut store).unwrap();

    // Fault the keyslot home write: the journal already committed, so the
    // error surfaces but the next open recovers and completes the activation.
    store.get_mut().fail_write_to(header.keyslot_offset(1));
    assert!(
        create_session(&mut store, DOMAIN, 1, S1).is_err(),
        "keyslot write fault should surface"
    );
    Volume::open(&mut store, DOMAIN, 1, S1)
        .expect("journal recovery completes the committed activation");

    // Fault the very first shadow write: nothing ever commits, so the slot
    // stays indistinguishable from an unused dummy.
    store
        .get_mut()
        .fail_write_to(header.journal_shadow_offset());
    assert!(
        create_session(&mut store, DOMAIN, 2, S2).is_err(),
        "shadow write fault should surface"
    );
    assert!(matches!(
        Volume::open(&mut store, DOMAIN, 2, S2),
        Err(Error::WrongSecret)
    ));
    // Slot 0 is untouched and still opens.
    Volume::open(&mut store, DOMAIN, 0, S0).unwrap();

    // Re-running create_session on slot 2 now succeeds cleanly.
    create_session(&mut store, DOMAIN, 2, S2).unwrap();
    let mut vol = Volume::open(&mut store, DOMAIN, 2, S2).unwrap();
    vol.write_at(&mut store, 0, b"recovered").unwrap();
    assert_eq!(vol.len(), 9);
}

#[test]
fn hostile_header_fields_are_rejected() {
    let good = fresh(4, 8, false).into_bytes();

    // n_slots forced below the minimum.
    let mut bad = good.clone();
    bad[10] = 1;
    assert!(matches!(
        container_info(&mut MemoryStorage::from_bytes(bad)),
        Err(Error::BadContainer)
    ));

    // Corrupted magic.
    let mut bad = good.clone();
    bad[0] ^= 0xff;
    assert!(matches!(
        container_info(&mut MemoryStorage::from_bytes(bad)),
        Err(Error::BadContainer)
    ));

    // n_stripes with no data stripes (only metadata) is invalid.
    let mut bad = good.clone();
    bad[16..24].copy_from_slice(&META_STRIPES.to_be_bytes());
    assert!(matches!(
        container_info(&mut MemoryStorage::from_bytes(bad)),
        Err(Error::BadContainer)
    ));

    // A wildly large stripe count that would overflow offset arithmetic is
    // rejected at parse time rather than panicking later.
    let mut bad = good.clone();
    bad[16..24].copy_from_slice(&(u64::MAX / 2).to_be_bytes());
    assert!(matches!(
        container_info(&mut MemoryStorage::from_bytes(bad)),
        Err(Error::BadContainer)
    ));
}
