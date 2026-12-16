//! Exhaustive power-loss fault injection at every write/flush boundary.
//!
//! Model: `flush` is a durability barrier: everything written before a
//! completed flush is persisted; writes issued after the last completed
//! flush may each independently be **absent**, **torn** (a prefix applied),
//! or **fully applied** when power is lost (media may reorder freely
//! between barriers). For every mutating operation we record the exact
//! write/flush trace, reconstruct *every* such crash image (exhaustively
//! when the barrier interval holds few writes, structured schedules
//! otherwise), run recovery (implicit in `Volume::open`), and assert:
//!
//! * every co-resident session reads back its committed content, bit-exact;
//! * the *writing* session is in exactly its old or its new committed state
//!   (never a mix, never a committed length without its data); multi-batch
//!   in-place overwrites may land on any committed prefix of their batches;
//! * management operations either completed or left the slot in its
//!   previous state (and never brick an unrelated slot);
//! * the batched whole-container passes (`scrub`, `reset_scrub`) land on a
//!   **committed prefix of whole batches**: every block of every stripe
//!   before the boundary differs from the pre-pass image, every stripe
//!   after it is byte-identical to it, and the pass completes when resumed
//!   from that boundary or simply re-run from stripe 0;
//! * **journal hygiene**: after recovery the descriptor is back to the
//!   canonical clean form and no shadow chunk is byte-identical to any
//!   home block: no crash schedule may leave a journal record of the
//!   interrupted operation once the container has been reopened.

use std::collections::BTreeSet;

use bordercrypt::layout::Header;
use bordercrypt::{
    change_secret, cover_tick, create_session, delete_session, format, recover_container,
    reset_scrub, reset_scrub_from, scrub, scrub_from, Backend, Error, FlatStorage, FormatOptions,
    MemoryStorage, Result, Storage, Volume, BLOCK_SIZE, MAX_IO_STRIPES,
};

const DOMAIN: &[u8] = b"org.bordercrypt.crashtest";
const S0: &[u8] = b"crash-secret-session-zero!";
const S1: &[u8] = b"crash-secret-session-one!!";
const S2: &[u8] = b"crash-secret-session-two!!";

// ---------------------------------------------------------------------------
// Recording storage
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum Event {
    Write { offset: u64, data: Vec<u8> },
    SetLen(u64),
    Flush,
}

/// Wraps a `MemoryStorage`, recording every mutation and barrier.
struct RecordingStorage {
    inner: MemoryStorage,
    log: Vec<Event>,
}

impl RecordingStorage {
    fn new(inner: MemoryStorage) -> Self {
        Self {
            inner,
            log: Vec::new(),
        }
    }
}

impl Storage for RecordingStorage {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.inner.read_at(offset, buf)
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        self.log.push(Event::Write {
            offset,
            data: data.to_vec(),
        });
        self.inner.write_at(offset, data)
    }
    fn len(&mut self) -> Result<u64> {
        self.inner.len()
    }
    fn set_len(&mut self, len: u64) -> Result<()> {
        self.log.push(Event::SetLen(len));
        self.inner.set_len(len)
    }
    fn flush(&mut self) -> Result<()> {
        self.log.push(Event::Flush);
        self.inner.flush()
    }
}

// ---------------------------------------------------------------------------
// Crash-image reconstruction
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Fate {
    Absent,
    Torn, // prefix of half the bytes applied
    Full,
}

fn apply(image: &mut Vec<u8>, ev: &Event, fate: Fate) {
    match (ev, fate) {
        (_, Fate::Absent) => {}
        (Event::Write { offset, data }, fate) => {
            let n = match fate {
                Fate::Torn => data.len() / 2,
                _ => data.len(),
            };
            let end = *offset as usize + n;
            if image.len() < end {
                image.resize(end, 0);
            }
            image[*offset as usize..end].copy_from_slice(&data[..n]);
        }
        (Event::SetLen(l), _) => image.resize(*l as usize, 0),
        (Event::Flush, _) => {}
    }
}

/// All crash images of `log` run against `base`: for every barrier interval,
/// every per-write fate combination (exhaustive for ≤ 4 pending writes,
/// structured schedules (none / all / each-alone-torn / prefix+torn)
/// otherwise).
fn crash_images(base: &[u8], log: &[Event]) -> Vec<Vec<u8>> {
    let mut images = Vec::new();
    let mut checkpoint = base.to_vec();
    let mut i = 0;
    while i <= log.len() {
        // Pending events since the last barrier, up to the next Flush (or end).
        let mut j = i;
        while j < log.len() && !matches!(log[j], Event::Flush) {
            j += 1;
        }
        let pending = &log[i..j];
        let fates: &[Fate] = &[Fate::Absent, Fate::Torn, Fate::Full];
        if pending.len() <= 4 {
            // Exhaustive: 3^k combinations.
            let k = pending.len();
            let mut combo = vec![0usize; k];
            loop {
                let mut img = checkpoint.clone();
                for (e, &c) in pending.iter().zip(&combo) {
                    apply(&mut img, e, fates[c]);
                }
                images.push(img);
                // Next combination.
                let mut d = 0;
                while d < k {
                    combo[d] += 1;
                    if combo[d] < 3 {
                        break;
                    }
                    combo[d] = 0;
                    d += 1;
                }
                if d == k {
                    break;
                }
            }
        } else {
            // Structured schedules: none; all; each write alone (torn); each
            // prefix fully applied with the next write torn.
            images.push(checkpoint.clone());
            let mut all = checkpoint.clone();
            for e in pending {
                apply(&mut all, e, Fate::Full);
            }
            images.push(all);
            for t in 0..pending.len() {
                let mut img = checkpoint.clone();
                apply(&mut img, &pending[t], Fate::Torn);
                images.push(img);
                let mut img = checkpoint.clone();
                for e in &pending[..t] {
                    apply(&mut img, e, Fate::Full);
                }
                apply(&mut img, &pending[t], Fate::Torn);
                images.push(img);
            }
        }
        // Advance past the barrier: checkpoint = everything applied.
        for e in pending {
            apply(&mut checkpoint, e, Fate::Full);
        }
        i = j + 1;
    }
    images
}

// ---------------------------------------------------------------------------
// Invariant checking
// ---------------------------------------------------------------------------

/// What a session is allowed to look like after crash + recovery.
struct Expect<'a> {
    slot: u8,
    secret: &'a [u8],
    /// Allowed full contents (exactly one must match). `None` entry means
    /// "slot may be an unopenable dummy".
    allowed: Vec<Option<Vec<u8>>>,
}

fn read_all(store: &mut MemoryStorage, vol: &mut Volume) -> Vec<u8> {
    let mut out = vec![0u8; vol.len() as usize];
    let n = vol
        .read_at(store, 0, &mut out)
        .expect("committed data reads");
    assert_eq!(n, out.len());
    out
}

fn check_image(image: &[u8], expects: &[Expect<'_>], ctx: &str) {
    let mut store = MemoryStorage::from_bytes(image.to_vec());
    check_recovered(&mut store, expects, ctx);
}

/// Open every expected session on `store` (the first open runs recovery),
/// check its content against the allowed states, then assert journal
/// hygiene.
fn check_recovered(store: &mut MemoryStorage, expects: &[Expect<'_>], ctx: &str) {
    for e in expects {
        match Volume::open(store, DOMAIN, e.slot, e.secret) {
            Ok(mut vol) => {
                let got = read_all(store, &mut vol);
                assert!(
                    e.allowed.iter().any(|a| a.as_deref() == Some(&got[..])),
                    "{ctx}: slot {} recovered to a state that is neither old nor new \
                     (len {})",
                    e.slot,
                    got.len()
                );
            }
            Err(Error::WrongSecret) => {
                assert!(
                    e.allowed.iter().any(Option::is_none),
                    "{ctx}: slot {} unexpectedly unopenable",
                    e.slot
                );
            }
            Err(err) => panic!("{ctx}: slot {} open failed with {err:?}", e.slot),
        }
    }
    check_journal_hygiene(store, ctx);
}

/// Post-recovery journal hygiene, asserted on EVERY crash image after the
/// first `Volume::open` above ran recovery: the journal region must be
/// back to its full canonical state: the CLEAN descriptor (no committing
/// entry, i.e. no target ranges in cleartext) over an all-zero shadow
/// (which trivially implies no shadow/home duplicate and no readable
/// residue of any attempted operation). The at-rest journal region is a
/// public constant, bit-identical across containers and snapshots.
fn check_journal_hygiene(store: &mut MemoryStorage, ctx: &str) {
    let header = Header::read_from(store).expect("valid header");

    let mut desc = [0u8; bordercrypt::layout::JOURNAL_DESC_SIZE];
    store
        .read_at(header.journal_desc_offset(), &mut desc)
        .unwrap();
    assert_eq!(&desc[0..8], b"bcjrnl02", "{ctx}: descriptor magic lost");
    assert!(
        desc[8..].iter().all(|&b| b == 0),
        "{ctx}: descriptor is not the canonical CLEAN constant"
    );

    let mut shadow = vec![0u8; header.journal_shadow_capacity() as usize];
    store
        .read_at(header.journal_shadow_offset(), &mut shadow)
        .unwrap();
    assert!(
        shadow.iter().all(|&b| b == 0),
        "{ctx}: shadow area is not canonical (residue survived recovery)"
    );
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

fn pattern(len: usize, tag: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(31) ^ tag).collect()
}

/// A 3-session container with committed content in slots 0..2 (slot 3 dummy).
fn base_container() -> (MemoryStorage, [Vec<u8>; 3]) {
    let mut store = MemoryStorage::new();
    format(&mut store, &FormatOptions::new(4, 20)).unwrap();
    let mut contents: [Vec<u8>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    for (slot, (secret, tag)) in [(S0, 0x11u8), (S1, 0x22), (S2, 0x33)].iter().enumerate() {
        create_session(&mut store, DOMAIN, slot as u8, secret).unwrap();
        let mut vol = Volume::open(&mut store, DOMAIN, slot as u8, secret).unwrap();
        let data = pattern(3 * bordercrypt::PLAINTEXT_SIZE + 123, *tag);
        vol.write_at(&mut store, 0, &data).unwrap();
        contents[slot] = data;
    }
    (store, contents)
}

type RecStore = FlatStorage<RecordingStorage>;

/// Run `op` under recording, then check all crash images against `expects`
/// (built from the old contents and whatever `op` did).
fn crash_sweep<F>(name: &str, op: F, expects_for: impl Fn(&[Vec<u8>; 3]) -> Vec<Expect<'static>>)
where
    F: FnOnce(&mut RecStore),
{
    let (store, contents) = base_container();
    let base_bytes = store.as_bytes().to_vec();
    let mut rec = FlatStorage::new(RecordingStorage::new(store));
    op(&mut rec);
    let images = crash_images(&base_bytes, &rec.get_ref().log);
    assert!(!images.is_empty());
    let expects = expects_for(&contents);
    for (i, img) in images.iter().enumerate() {
        check_image(img, &expects, &format!("{name} (crash image {i})"));
    }
}

fn one_of(states: Vec<Vec<u8>>) -> Vec<Option<Vec<u8>>> {
    states.into_iter().map(Some).collect()
}

// ---------------------------------------------------------------------------
// The sweeps
// ---------------------------------------------------------------------------

#[test]
fn crash_during_overwrite() {
    crash_sweep(
        "overwrite",
        |store| {
            let mut vol = Volume::open(store, DOMAIN, 0, S0).unwrap();
            let patch = pattern(1000, 0x77);
            vol.write_at(store, 500, &patch).unwrap();
        },
        |c| {
            let mut new0 = c[0].clone();
            new0[500..1500].copy_from_slice(&pattern(1000, 0x77));
            vec![
                Expect {
                    slot: 0,
                    secret: S0,
                    allowed: one_of(vec![c[0].clone(), new0]),
                },
                Expect {
                    slot: 1,
                    secret: S1,
                    allowed: one_of(vec![c[1].clone()]),
                },
                Expect {
                    slot: 2,
                    secret: S2,
                    allowed: one_of(vec![c[2].clone()]),
                },
            ]
        },
    );
}

#[test]
fn crash_during_append() {
    crash_sweep(
        "append (merged data+length commit)",
        |store| {
            let mut vol = Volume::open(store, DOMAIN, 0, S0).unwrap();
            let old_len = vol.len();
            vol.write_at(store, old_len, &pattern(2048, 0x55)).unwrap();
        },
        |c| {
            let mut new0 = c[0].clone();
            new0.extend_from_slice(&pattern(2048, 0x55));
            vec![
                Expect {
                    slot: 0,
                    secret: S0,
                    allowed: one_of(vec![c[0].clone(), new0]),
                },
                Expect {
                    slot: 1,
                    secret: S1,
                    allowed: one_of(vec![c[1].clone()]),
                },
                Expect {
                    slot: 2,
                    secret: S2,
                    allowed: one_of(vec![c[2].clone()]),
                },
            ]
        },
    );
}

#[test]
fn crash_during_multi_span_write() {
    // 3 blocks: still a single-batch span commit (< MAX_IO_STRIPES), so the
    // writer must land on exactly old or exactly new. The genuinely
    // multi-batch case is covered by `crash_during_multi_batch_overwrite`.
    crash_sweep(
        "multi-span overwrite",
        |store| {
            let mut vol = Volume::open(store, DOMAIN, 0, S0).unwrap();
            vol.write_at(store, 0, &pattern(3 * bordercrypt::PLAINTEXT_SIZE, 0x99))
                .unwrap();
        },
        |c| {
            // Old length 3 blocks + 123 bytes; overwrite covers blocks 0..3.
            // Spans here are single-batch (3 blocks < 8), so old or new.
            let mut new0 = c[0].clone();
            new0[..3 * bordercrypt::PLAINTEXT_SIZE]
                .copy_from_slice(&pattern(3 * bordercrypt::PLAINTEXT_SIZE, 0x99));
            vec![
                Expect {
                    slot: 0,
                    secret: S0,
                    allowed: one_of(vec![c[0].clone(), new0]),
                },
                Expect {
                    slot: 1,
                    secret: S1,
                    allowed: one_of(vec![c[1].clone()]),
                },
                Expect {
                    slot: 2,
                    secret: S2,
                    allowed: one_of(vec![c[2].clone()]),
                },
            ]
        },
    );
}

#[test]
fn crash_during_multi_batch_overwrite() {
    // An in-place overwrite spanning MORE than MAX_IO_STRIPES blocks is
    // committed in several journal batches. The documented (and only
    // achievable) guarantee is per-batch: a crash may leave any committed
    // PREFIX of the batches applied, never a torn batch, and never any
    // damage to co-resident sessions. This test pins that exact contract.
    let pt = bordercrypt::PLAINTEXT_SIZE;
    let nblocks = bordercrypt::MAX_IO_STRIPES as usize + 1; // 9 blocks: batches of 8 + 1
    let old = pattern(nblocks * pt, 0x0F);
    let new_data = pattern(nblocks * pt, 0xF0);

    let mut store = MemoryStorage::new();
    format(&mut store, &FormatOptions::new(4, 20)).unwrap();
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    create_session(&mut store, DOMAIN, 1, S1).unwrap();
    let other = pattern(2 * pt, 0x3C);
    Volume::open(&mut store, DOMAIN, 1, S1)
        .unwrap()
        .write_at(&mut store, 0, &other)
        .unwrap();
    Volume::open(&mut store, DOMAIN, 0, S0)
        .unwrap()
        .write_at(&mut store, 0, &old)
        .unwrap();

    let base_bytes = store.as_bytes().to_vec();
    let mut rec = FlatStorage::new(RecordingStorage::new(store));
    Volume::open(&mut rec, DOMAIN, 0, S0)
        .unwrap()
        .write_at(&mut rec, 0, &new_data)
        .unwrap();

    // Allowed writer states: for each batch boundary, the prefix of batches
    // applied on top of the old content (length unchanged throughout).
    let batch = bordercrypt::MAX_IO_STRIPES as usize;
    let mut allowed = vec![old.clone()];
    let mut done = 0;
    while done < nblocks {
        done = (done + batch).min(nblocks);
        let mut s = old.clone();
        s[..done * pt].copy_from_slice(&new_data[..done * pt]);
        allowed.push(s);
    }

    for (i, img) in crash_images(&base_bytes, &rec.get_ref().log)
        .iter()
        .enumerate()
    {
        let mut store = MemoryStorage::from_bytes(img.clone());
        let mut v0 = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
        let got = read_all(&mut store, &mut v0);
        assert!(
            allowed.iter().any(|a| a == &got),
            "multi-batch overwrite (image {i}): writer is not a batch prefix"
        );
        let mut v1 = Volume::open(&mut store, DOMAIN, 1, S1).unwrap();
        assert_eq!(
            read_all(&mut store, &mut v1),
            other,
            "multi-batch overwrite (image {i}): co-resident session damaged"
        );
        check_journal_hygiene(&mut store, &format!("multi-batch overwrite (image {i})"));
    }
}

#[test]
fn crash_during_boundary_size_appends() {
    // Regression for the journal-shadow overrun: sweep appends at the exact
    // single-commit capacity boundary (MAX_IO_STRIPES - 1 data stripes plus
    // the length record fill the shadow area) and just past it (the split
    // data-then-length path).
    for blocks in [bordercrypt::MAX_IO_STRIPES - 1, bordercrypt::MAX_IO_STRIPES] {
        let data = pattern(blocks as usize * bordercrypt::PLAINTEXT_SIZE, 0x66);
        let expected = data.clone();
        crash_sweep(
            &format!("append of {blocks} blocks"),
            move |store| {
                let mut vol = Volume::open(store, DOMAIN, 0, S0).unwrap();
                let old_len = vol.len();
                vol.write_at(store, old_len, &data).unwrap();
            },
            move |c| {
                // Writer: old or new visible content. (On the split path the
                // data spans commit before the length record, but with the
                // old length in force that is visibly identical to "old".)
                let mut new0 = c[0].clone();
                new0.extend_from_slice(&expected);
                vec![
                    Expect {
                        slot: 0,
                        secret: S0,
                        allowed: one_of(vec![c[0].clone(), new0]),
                    },
                    Expect {
                        slot: 1,
                        secret: S1,
                        allowed: one_of(vec![c[1].clone()]),
                    },
                    Expect {
                        slot: 2,
                        secret: S2,
                        allowed: one_of(vec![c[2].clone()]),
                    },
                ]
            },
        );
    }
}

#[test]
fn crash_during_cover_tick() {
    crash_sweep(
        "cover tick",
        |store| cover_tick(store).unwrap(),
        exact_expects,
    );
}

// ---------------------------------------------------------------------------
// Batched whole-container passes: scrub / reset_scrub
// ---------------------------------------------------------------------------
//
// Both passes rewrite the data region in stripe order as journaled batches
// of MAX_IO_STRIPES stripes. The base container has 22 stripes (20 data +
// 2 metadata): three batches of 8, 8 and 6, so a crash can land on any of
// the four prefix lengths 0, 8, 16 and 22. The contract pinned here is the
// one the docs state: after recovery the data region is a BATCH-PREFIX
// state (every block of every slot in [0, k·MAX_IO_STRIPES) rewritten, the
// rest byte-identical to the pre-pass image), every session reads back
// exactly, the journal is canonical, and the pass is resumable from the
// boundary and retry-safe from 0.

/// Which batched pass a sweep exercises. `reset_scrub` holds sessions 0
/// and 1 (freshly re-encrypted) and re-randomizes slots 2 and 3.
#[derive(Clone, Copy)]
enum Pass {
    Scrub,
    ResetScrub,
}

const HELD: &[(u8, &[u8])] = &[(0, S0), (1, S1)];

impl Pass {
    fn name(self) -> &'static str {
        match self {
            Pass::Scrub => "scrub",
            Pass::ResetScrub => "reset_scrub",
        }
    }

    /// The plain API: the whole pass from stripe 0, unobserved.
    fn run<B: Backend>(self, store: &mut B) -> Result<()> {
        match self {
            Pass::Scrub => scrub(store),
            Pass::ResetScrub => reset_scrub(store, DOMAIN, HELD),
        }
    }

    /// The resumable API: from `start`, reporting each committed boundary.
    fn run_from<B: Backend>(
        self,
        store: &mut B,
        start: u64,
        progress: &mut dyn FnMut(u64),
    ) -> Result<()> {
        match self {
            Pass::Scrub => scrub_from(store, start, progress),
            Pass::ResetScrub => reset_scrub_from(store, DOMAIN, HELD, start, progress),
        }
    }
}

/// The committed boundaries a pass from `start` over `t` stripes reports:
/// one per batch, the last one `t`.
fn batch_boundaries(start: u64, t: u64) -> Vec<u64> {
    let mut v = Vec::new();
    let mut at = start;
    while at < t {
        at = (at + MAX_IO_STRIPES).min(t);
        v.push(at);
    }
    v
}

/// Every session must read back its committed content exactly (the passes
/// are content-preserving, whole or partial).
fn exact_expects(c: &[Vec<u8>; 3]) -> Vec<Expect<'static>> {
    (0..3)
        .map(|s| Expect {
            slot: s as u8,
            secret: [S0, S1, S2][s],
            allowed: one_of(vec![c[s].clone()]),
        })
        .collect()
}

/// Record a pass from stripe 0 over a fresh base container, checking that
/// progress reports exactly one committed boundary per batch. Returns the
/// pre-pass image, the write/flush log, the sessions' contents and the
/// stripe count.
fn recorded_pass(pass: Pass) -> (Vec<u8>, Vec<Event>, [Vec<u8>; 3], u64) {
    let (store, contents) = base_container();
    let pre = store.as_bytes().to_vec();
    let mut rec = FlatStorage::new(RecordingStorage::new(store));
    let t = Header::read_from(&mut rec).unwrap().n_stripes;
    assert!(
        t > 2 * MAX_IO_STRIPES && !t.is_multiple_of(MAX_IO_STRIPES),
        "need 3 uneven batches"
    );
    let mut reported = Vec::new();
    pass.run_from(&mut rec, 0, &mut |p| reported.push(p))
        .unwrap();
    assert_eq!(
        reported,
        batch_boundaries(0, t),
        "{}: progress must report each committed boundary once",
        pass.name()
    );
    (pre, rec.into_inner().log, contents, t)
}

/// Assert that the data region of a recovered image is a *batch-prefix*
/// state of a pass started at `start`, relative to the pre-pass image
/// `pre`: every block of every slot in stripes `[start, boundary)` differs
/// from `pre`, every stripe in `[boundary, T)` is byte-identical to `pre`
/// (no stripe is ever partially rewritten), and `boundary - start` is a
/// whole number of batches unless `boundary == T`. Returns `boundary`.
fn committed_prefix_boundary(store: &mut MemoryStorage, pre: &[u8], start: u64, ctx: &str) -> u64 {
    let header = Header::read_from(store).unwrap();
    let t = header.n_stripes;
    let image = store.as_bytes();
    // Per stripe: (every block changed, every block identical).
    let stripe_kind = |s: u64| -> (bool, bool) {
        let changed = (0..header.n_slots)
            .filter(|&j| {
                let b0 = header.block_offset(j, s) as usize;
                image[b0..b0 + BLOCK_SIZE] != pre[b0..b0 + BLOCK_SIZE]
            })
            .count();
        (changed == usize::from(header.n_slots), changed == 0)
    };
    let mut boundary = start;
    while boundary < t && stripe_kind(boundary).0 {
        boundary += 1;
    }
    assert!(
        boundary == t || (boundary - start).is_multiple_of(MAX_IO_STRIPES),
        "{ctx}: rewritten prefix [{start}, {boundary}) is not a whole number of batches"
    );
    for s in boundary..t {
        assert!(
            stripe_kind(s).1,
            "{ctx}: stripe {s} past the committed prefix [{start}, {boundary}) is not \
             byte-identical to the pre-pass image"
        );
    }
    boundary
}

/// Exhaustive power-loss sweep of a batched pass. On every crash image,
/// after recovery: every session reads back exactly, the journal region is
/// canonical, and the data region is a batch-prefix state of the pass. The
/// sweep must observe every prefix length (0, 8, 16 and 22 stripes) so it
/// has discriminating power.
fn pass_crash_sweep(pass: Pass) {
    let (pre, log, contents, t) = recorded_pass(pass);
    let expects = exact_expects(&contents);
    let images = crash_images(&pre, &log);
    assert!(!images.is_empty());
    let mut seen = BTreeSet::new();
    for (i, img) in images.iter().enumerate() {
        let ctx = format!("{} (crash image {i})", pass.name());
        let mut store = MemoryStorage::from_bytes(img.clone());
        check_recovered(&mut store, &expects, &ctx);
        seen.insert(committed_prefix_boundary(&mut store, &pre, 0, &ctx));
    }
    let mut all: BTreeSet<u64> = batch_boundaries(0, t).into_iter().collect();
    all.insert(0);
    assert_eq!(
        seen,
        all,
        "{}: the sweep must land on every batch prefix",
        pass.name()
    );
}

#[test]
fn crash_during_scrub() {
    pass_crash_sweep(Pass::Scrub);
}

#[test]
fn crash_during_reset_scrub() {
    pass_crash_sweep(Pass::ResetScrub);
}

/// How an interrupted pass is completed.
#[derive(Clone, Copy)]
enum Completion {
    /// `*_from(boundary)`: what an application that persisted the last
    /// progress report does.
    ResumeFromBoundary,
    /// The plain pass again, from stripe 0 (retry-safe).
    RerunFromZero,
}

/// On every crash image of a batched pass, completing it (by resuming
/// from the committed boundary, reporting exactly the remaining batches,
/// or by re-running it from 0) must leave every block of every stripe
/// different from the pre-pass image, every session reading back exactly,
/// and the journal canonical (the resumed pass's final batch performs the
/// terminal cleanup).
fn pass_completion_sweep(pass: Pass, how: Completion) {
    let (pre, log, contents, t) = recorded_pass(pass);
    let expects = exact_expects(&contents);
    let images = crash_images(&pre, &log);
    assert!(!images.is_empty());
    for (i, img) in images.iter().enumerate() {
        let name = pass.name();
        let mut store = MemoryStorage::from_bytes(img.clone());
        let ctx = match how {
            Completion::ResumeFromBoundary => {
                recover_container(&mut store).unwrap();
                let boundary = committed_prefix_boundary(
                    &mut store,
                    &pre,
                    0,
                    &format!("{name} (crash image {i})"),
                );
                let mut reported = Vec::new();
                pass.run_from(&mut store, boundary, &mut |p| reported.push(p))
                    .unwrap();
                let ctx = format!("{name} resumed from {boundary} (crash image {i})");
                assert_eq!(
                    reported,
                    batch_boundaries(boundary, t),
                    "{ctx}: progress must report exactly the remaining batches"
                );
                ctx
            }
            Completion::RerunFromZero => {
                // Straight on the crash image: recovery runs inside the pass.
                pass.run(&mut store).unwrap();
                format!("{name} re-run from 0 (crash image {i})")
            }
        };
        assert_eq!(
            committed_prefix_boundary(&mut store, &pre, 0, &ctx),
            t,
            "{ctx}: pass did not rewrite every stripe"
        );
        check_recovered(&mut store, &expects, &ctx);
    }
}

#[test]
fn scrub_resumes_from_committed_prefix_after_crash() {
    pass_completion_sweep(Pass::Scrub, Completion::ResumeFromBoundary);
}

#[test]
fn scrub_rerun_from_zero_after_crash() {
    pass_completion_sweep(Pass::Scrub, Completion::RerunFromZero);
}

#[test]
fn reset_scrub_resumes_from_committed_prefix_after_crash() {
    pass_completion_sweep(Pass::ResetScrub, Completion::ResumeFromBoundary);
}

#[test]
fn reset_scrub_rerun_from_zero_after_crash() {
    pass_completion_sweep(Pass::ResetScrub, Completion::RerunFromZero);
}

#[test]
fn crash_during_truncate() {
    crash_sweep(
        "truncate",
        |store| {
            let mut vol = Volume::open(store, DOMAIN, 0, S0).unwrap();
            vol.set_len(store, 1000).unwrap();
        },
        |c| {
            // Shrink is retry-safe rather than atomic: a crash mid-shred can
            // leave the writer's truncated tail reading as Corrupted
            // (documented; re-running set_len completes it). So this sweep
            // asserts only the property the journal must uphold: the
            // co-resident sessions are bit-exact through every crash image.
            vec![
                Expect {
                    slot: 1,
                    secret: S1,
                    allowed: one_of(vec![c[1].clone()]),
                },
                Expect {
                    slot: 2,
                    secret: S2,
                    allowed: one_of(vec![c[2].clone()]),
                },
            ]
        },
    );
}

#[test]
fn crash_during_management_ops() {
    // create_session over the dummy slot 3.
    crash_sweep(
        "create_session",
        |store| create_session(store, DOMAIN, 3, S0).unwrap(),
        |c| {
            let mut ex: Vec<Expect<'_>> = (0..3)
                .map(|s| Expect {
                    slot: s as u8,
                    secret: [S0, S1, S2][s],
                    allowed: one_of(vec![c[s].clone()]),
                })
                .collect();
            // Slot 3: dummy (crash before commit) or fresh empty session.
            ex.push(Expect {
                slot: 3,
                secret: S0,
                allowed: vec![None, Some(Vec::new())],
            });
            ex
        },
    );

    // delete_session of slot 2: stays intact or becomes a dummy.
    crash_sweep(
        "delete_session",
        |store| delete_session(store, DOMAIN, 2, S2).unwrap(),
        |c| {
            vec![
                Expect {
                    slot: 0,
                    secret: S0,
                    allowed: one_of(vec![c[0].clone()]),
                },
                Expect {
                    slot: 1,
                    secret: S1,
                    allowed: one_of(vec![c[1].clone()]),
                },
                Expect {
                    slot: 2,
                    secret: S2,
                    allowed: vec![None, Some(c[2].clone())],
                },
            ]
        },
    );
}

#[test]
fn crash_during_change_secret() {
    let (store, contents) = base_container();
    let base_bytes = store.as_bytes().to_vec();
    let mut rec = FlatStorage::new(RecordingStorage::new(store));
    let new_secret: &[u8] = b"crash-secret-session-two-NEW";
    change_secret(&mut rec, DOMAIN, 2, S2, new_secret).unwrap();

    for (i, img) in crash_images(&base_bytes, &rec.get_ref().log)
        .iter()
        .enumerate()
    {
        let mut store = MemoryStorage::from_bytes(img.clone());
        let old = Volume::open(&mut store, DOMAIN, 2, S2);
        let new = Volume::open(&mut store, DOMAIN, 2, new_secret);
        // Exactly one of the two secrets must unlock the slot: never both,
        // and NEVER neither (a bricked session).
        match (old, new) {
            (Ok(mut v), Err(Error::WrongSecret)) | (Err(Error::WrongSecret), Ok(mut v)) => {
                assert_eq!(read_all(&mut store, &mut v), contents[2], "image {i}");
            }
            (o, n) => panic!(
                "change_secret crash image {i}: old={:?} new={:?}",
                o.err(),
                n.err()
            ),
        }
        // Unrelated slot survives.
        let mut v0 = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
        assert_eq!(read_all(&mut store, &mut v0), contents[0]);
        check_journal_hygiene(&mut store, &format!("change_secret (image {i})"));
    }
}

/// A crashed, never-reopened image exposes the pending journal descriptor's
/// target ranges in cleartext. A one-block append and a cover tick must
/// therefore produce identically *shaped* descriptors (two ranges, offsets
/// in canonical ascending order, identical lengths), so the descriptor
/// carries no genuine-vs-cover bit (the crashed-image claim of the paper's
/// security analysis).
#[test]
fn pending_descriptors_of_append_and_cover_are_shape_identical() {
    /// Run `op` under recording and return every two-range commit descriptor
    /// written, parsed as (offset0, len0, offset1, len1).
    fn two_range_descriptors(
        base: Vec<u8>,
        op: impl FnOnce(&mut RecStore),
    ) -> Vec<(u64, u64, u64, u64)> {
        let mut rec = FlatStorage::new(RecordingStorage::new(MemoryStorage::from_bytes(base)));
        let desc_off = Header::read_from(&mut rec).unwrap().journal_desc_offset();
        op(&mut rec);
        let field = |d: &[u8], at: usize| u64::from_be_bytes(d[at..at + 8].try_into().unwrap());
        rec.get_ref()
            .log
            .iter()
            .filter_map(|e| match e {
                Event::Write { offset, data }
                    if *offset == desc_off && data.len() >= 88 && data[8] == 2 =>
                {
                    Some((
                        field(data, 16),
                        field(data, 24),
                        field(data, 32),
                        field(data, 40),
                    ))
                }
                _ => None,
            })
            .collect()
    }

    let mut store = MemoryStorage::new();
    format(&mut store, &FormatOptions::new(2, 8)).unwrap();
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    let mut vol = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
    vol.write_at(&mut store, 0, &[0xA5u8; 100]).unwrap();
    let base = store.as_bytes().to_vec();

    // One-block append: single two-range commit (data span + length record).
    let appends = two_range_descriptors(base.clone(), |rec| {
        let mut vol = Volume::open(rec, DOMAIN, 0, S0).unwrap();
        let end = vol.len();
        vol.write_at(rec, end, &[0x5Au8; 64]).unwrap();
    });
    // Cover tick: single two-range commit (metadata + data stripe).
    let covers = two_range_descriptors(base, |rec| cover_tick(rec).unwrap());

    assert_eq!(appends.len(), 1, "append: expected one two-range commit");
    assert_eq!(covers.len(), 1, "cover: expected one two-range commit");
    let (a0, al0, a1, al1) = appends[0];
    let (c0, cl0, c1, cl1) = covers[0];
    assert!(a0 < a1, "append descriptor must be offset-ascending");
    assert!(c0 < c1, "cover descriptor must be offset-ascending");
    assert_eq!(
        (al0, al1),
        (cl0, cl1),
        "append and cover descriptors must have identical length shape"
    );
}
