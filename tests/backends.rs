//! Integration tests for optional journaling on continuous storage and the
//! generic key-value storage backend (`KvStore` / `KvStorage`).

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};

use bordercrypt::crypto::{pq_keygen, PQ_PK_BYTES};
use bordercrypt::layout::{Header, HEADER_SIZE, KEYSLOT_SIZE};
use bordercrypt::{
    change_secret, container_info, cover_tick, create_session, delete_session, format,
    recover_container, reset_scrub, reset_scrub_from, scrub, scrub_from, Backend, Error,
    FlatStorage, FormatOptions, KvStorage, KvStore, MemoryKvStore, MemoryStorage, Result,
    StdIoStorage, Storage, Volume, BLOCK_SIZE, MAX_IO_STRIPES, META_STRIPES, PLAINTEXT_SIZE,
};

const DOMAIN: &[u8] = b"test.bordercrypt.backends";
const S0: &[u8] = &[0x11; 32];
const S1: &[u8] = &[0x22; 32];
const S2: &[u8] = &[0x33; 32];

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// Shared end-to-end lifecycle exercised identically across unjournaled
/// continuous backends and KV backends.
fn run_full_lifecycle<B: Backend>(store: &mut B, opts: &FormatOptions) {
    format(store, opts).unwrap();
    // Refuses formatting a non-empty container.
    assert!(matches!(
        format(store, opts),
        Err(Error::InvalidArgument(_))
    ));

    let info = container_info(store).unwrap();
    assert_eq!(info.n_slots, opts.n_slots);
    assert_eq!(info.growable, opts.growable);
    assert!(!info.journaled);
    assert_eq!(info.capacity_blocks, opts.capacity_blocks);
    assert_eq!(
        info.capacity_bytes,
        opts.capacity_blocks * PLAINTEXT_SIZE as u64
    );

    create_session(store, DOMAIN, 0, S0).unwrap();
    create_session(store, DOMAIN, 2, S2).unwrap();

    // Uniform unlock failures: wrong secret, wrong domain, dummy slot.
    assert!(matches!(
        Volume::open(store, DOMAIN, 0, S1),
        Err(Error::WrongSecret)
    ));
    assert!(matches!(
        Volume::open(store, b"wrong.domain", 0, S0),
        Err(Error::WrongSecret)
    ));
    assert!(matches!(
        Volume::open(store, DOMAIN, 1, S0),
        Err(Error::WrongSecret)
    ));
    assert!(matches!(
        Volume::open(store, DOMAIN, opts.n_slots, S0),
        Err(Error::BadSlot)
    ));

    // SessionFile Read + Write + Seek on slot 0.
    {
        let mut v0 = Volume::open(store, DOMAIN, 0, S0).unwrap();
        let mut f = v0.as_file(store);
        f.write_all(b"hello world").unwrap();
        f.seek(SeekFrom::Start(6)).unwrap();
        f.write_all(b"KV/NJ").unwrap();
        f.seek(SeekFrom::Start(0)).unwrap();
        let mut all = Vec::new();
        f.read_to_end(&mut all).unwrap();
        assert_eq!(all, b"hello KV/NJ");
    }

    // Multi-block spanning write (> MAX_IO_STRIPES) + sparse gap + shrink shred on slot 2.
    let big = pattern((MAX_IO_STRIPES as usize + 2) * PLAINTEXT_SIZE + 333, 5);
    {
        let mut v2 = Volume::open(store, DOMAIN, 2, S2).unwrap();
        v2.write_at(store, 0, &big).unwrap();
        let mut back = vec![0u8; big.len()];
        assert_eq!(v2.read_at(store, 0, &mut back).unwrap(), big.len());
        assert_eq!(back, big);

        // Shrink mid-block, then re-grow and verify shredded tail reads as zeros.
        let cut = PLAINTEXT_SIZE as u64 + 512;
        v2.set_len(store, cut).unwrap();
        assert_eq!(v2.len(), cut);
        let regrow = 3 * PLAINTEXT_SIZE as u64;
        v2.set_len(store, regrow).unwrap();
        let mut out = vec![0xffu8; regrow as usize];
        v2.read_at(store, 0, &mut out).unwrap();
        assert_eq!(&out[..cut as usize], &big[..cut as usize]);
        assert!(out[cut as usize..].iter().all(|&b| b == 0));

        // Sparse write past current length.
        let gap_off = regrow + PLAINTEXT_SIZE as u64 + 17;
        v2.write_at(store, gap_off, b"tail").unwrap();
        let mut sparse = vec![0xffu8; gap_off as usize + 4];
        v2.read_at(store, 0, &mut sparse).unwrap();
        assert!(sparse[regrow as usize..gap_off as usize]
            .iter()
            .all(|&b| b == 0));
        assert_eq!(&sparse[gap_off as usize..], b"tail");
    }

    // Upkeep: cover_tick, scrub, scrub_from, reset_scrub, reset_scrub_from, recover_container.
    for _ in 0..4 {
        cover_tick(store).unwrap();
    }
    scrub(store).unwrap();
    let total_stripes = container_info(store).unwrap().capacity_blocks + META_STRIPES;
    let mut progress = Vec::new();
    scrub_from(store, MAX_IO_STRIPES, |p| progress.push(p)).unwrap();
    assert_eq!(*progress.last().unwrap(), total_stripes);

    reset_scrub(store, DOMAIN, &[(0, S0)]).unwrap();
    let mut rprog = Vec::new();
    reset_scrub_from(store, DOMAIN, &[(2, S2)], MAX_IO_STRIPES, |p| rprog.push(p)).unwrap();
    assert_eq!(*rprog.last().unwrap(), total_stripes);
    recover_container(store).unwrap();

    // Co-resident session 0 survived everything bit-exact.
    {
        let mut v0 = Volume::open(store, DOMAIN, 0, S0).unwrap();
        let mut out = vec![0u8; v0.len() as usize];
        v0.read_at(store, 0, &mut out).unwrap();
        assert_eq!(out, b"hello KV/NJ");
    }

    // Re-key and delete.
    change_secret(store, DOMAIN, 0, S0, S1).unwrap();
    assert!(matches!(
        Volume::open(store, DOMAIN, 0, S0),
        Err(Error::WrongSecret)
    ));
    {
        let mut v0 = Volume::open(store, DOMAIN, 0, S1).unwrap();
        let mut out = vec![0u8; v0.len() as usize];
        v0.read_at(store, 0, &mut out).unwrap();
        assert_eq!(out, b"hello KV/NJ");
    }
    delete_session(store, DOMAIN, 0, S1).unwrap();
    assert!(matches!(
        Volume::open(store, DOMAIN, 0, S1),
        Err(Error::WrongSecret)
    ));

    // Capacity growth (or fixed-capacity rejection).
    let cap_bytes = container_info(store).unwrap().capacity_bytes;
    let mut v2 = Volume::open(store, DOMAIN, 2, S2).unwrap();
    if opts.growable {
        let past = pattern(PLAINTEXT_SIZE * 2, 9);
        v2.write_at(store, cap_bytes, &past).unwrap();
        assert!(container_info(store).unwrap().capacity_blocks > opts.capacity_blocks);
        let mut back = vec![0u8; past.len()];
        v2.read_at(store, cap_bytes, &mut back).unwrap();
        assert_eq!(back, past);
    } else {
        assert!(matches!(
            v2.write_at(store, cap_bytes, b"x"),
            Err(Error::OutOfBounds)
        ));
    }
}

// ---------------------------------------------------------------------------
// Unjournaled continuous storage
// ---------------------------------------------------------------------------

#[test]
fn unjournaled_memory_and_stdio_full_lifecycle() {
    let fixed = FormatOptions::new(4, MAX_IO_STRIPES + 4).journaled(false);
    let mut mem = MemoryStorage::new();
    run_full_lifecycle(&mut mem, &fixed);

    let growable = FormatOptions::new(4, MAX_IO_STRIPES + 4)
        .growable(true)
        .growth_chunk(4)
        .journaled(false);
    let mut stdio = StdIoStorage::new(Cursor::new(Vec::<u8>::new()));
    run_full_lifecycle(&mut stdio, &growable);
}

#[test]
fn unjournaled_file_persists_across_reopen() {
    let path = std::env::temp_dir().join(format!(
        "bordercrypt-unjournaled-{}-{}.bc",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let payload = pattern(2 * PLAINTEXT_SIZE + 77, 13);
    {
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        format(&mut file, &FormatOptions::new(3, 6).journaled(false)).unwrap();
        create_session(&mut file, DOMAIN, 1, S1).unwrap();
        let mut vol = Volume::open(&mut file, DOMAIN, 1, S1).unwrap();
        vol.write_at(&mut file, 0, &payload).unwrap();
        cover_tick(&mut file).unwrap();
    }
    {
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let info = container_info(&mut file).unwrap();
        assert!(!info.journaled);
        assert_eq!(info.container_bytes, Storage::len(&mut file).unwrap());
        let mut vol = Volume::open(&mut file, DOMAIN, 1, S1).unwrap();
        let mut out = vec![0u8; payload.len()];
        vol.read_at(&mut file, 0, &mut out).unwrap();
        assert_eq!(out, payload);
    }
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn unjournaled_omits_journal_region_and_saves_space() {
    let mut journaled = MemoryStorage::new();
    let mut unjournaled = MemoryStorage::new();
    format(&mut journaled, &FormatOptions::new(4, 8).journaled(true)).unwrap();
    format(&mut unjournaled, &FormatOptions::new(4, 8).journaled(false)).unwrap();

    let ji = container_info(&mut journaled).unwrap();
    let ui = container_info(&mut unjournaled).unwrap();
    assert!(ji.journaled);
    assert!(!ui.journaled);
    assert_eq!(ji.container_bytes, journaled.as_bytes().len() as u64);
    assert_eq!(ui.container_bytes, unjournaled.as_bytes().len() as u64);

    let expected_journal_bytes =
        BLOCK_SIZE as u64 + MAX_IO_STRIPES * u64::from(ji.n_slots) * BLOCK_SIZE as u64;
    assert_eq!(
        ji.container_bytes - ui.container_bytes,
        expected_journal_bytes
    );
}

/// Tracking continuous `Storage` counting writes (with offsets) and flushes.
struct CountingStorage {
    inner: MemoryStorage,
    writes: Vec<(u64, usize)>,
    flushes: usize,
}

impl CountingStorage {
    fn new() -> Self {
        Self {
            inner: MemoryStorage::new(),
            writes: Vec::new(),
            flushes: 0,
        }
    }
    fn reset(&mut self) {
        self.writes.clear();
        self.flushes = 0;
    }
}

impl Storage for CountingStorage {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.inner.read_at(offset, buf)
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        self.writes.push((offset, data.len()));
        self.inner.write_at(offset, data)
    }
    fn len(&mut self) -> Result<u64> {
        self.inner.len()
    }
    fn set_len(&mut self, len: u64) -> Result<()> {
        self.inner.set_len(len)
    }
    fn flush(&mut self) -> Result<()> {
        self.flushes += 1;
        self.inner.flush()
    }
}

#[test]
fn unjournaled_uses_single_flush_and_writes_data_before_meta() {
    let mut store = FlatStorage::new(CountingStorage::new());
    format(&mut store, &FormatOptions::new(4, 8).journaled(false)).unwrap();
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    let header = Header::read_from(&mut store).unwrap();

    // Open and read must do zero writes and zero flushes.
    store.get_mut().reset();
    let mut vol = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
    assert!(store.get_ref().writes.is_empty());
    assert_eq!(store.get_ref().flushes, 0);

    // Single-block append: 2 direct writes (data stripe FIRST, then meta stripe) + 1 flush.
    store.get_mut().reset();
    vol.write_at(&mut store, 0, b"first append").unwrap();
    assert_eq!(store.get_ref().flushes, 1);
    assert_eq!(store.get_ref().writes.len(), 2);
    assert_eq!(
        store.get_ref().writes[0].0,
        header.stripe_offset(META_STRIPES)
    );
    assert!(store.get_ref().writes[1].0 < header.stripe_offset(META_STRIPES));

    // Overwrite: 1 direct write + 1 flush.
    store.get_mut().reset();
    vol.write_at(&mut store, 0, b"patch").unwrap();
    assert_eq!(store.get_ref().flushes, 1);
    assert_eq!(store.get_ref().writes.len(), 1);
    assert_eq!(
        store.get_ref().writes[0].0,
        header.stripe_offset(META_STRIPES)
    );

    // Cover tick: 2 direct writes (data stripe + meta stripe) + 1 flush.
    store.get_mut().reset();
    cover_tick(&mut store).unwrap();
    assert_eq!(store.get_ref().flushes, 1);
    assert_eq!(store.get_ref().writes.len(), 2);

    // Pure read: 0 writes, 0 flushes.
    store.get_mut().reset();
    let mut buf = [0u8; 5];
    vol.read_at(&mut store, 0, &mut buf).unwrap();
    assert_eq!(&buf, b"patch");
    assert!(store.get_ref().writes.is_empty());
    assert_eq!(store.get_ref().flushes, 0);

    // Contrast with journaled mode: single-block append takes 4 flushes.
    let mut jstore = FlatStorage::new(CountingStorage::new());
    format(&mut jstore, &FormatOptions::new(4, 8).journaled(true)).unwrap();
    create_session(&mut jstore, DOMAIN, 0, S0).unwrap();
    let mut jvol = Volume::open(&mut jstore, DOMAIN, 0, S0).unwrap();
    jstore.get_mut().reset();
    jvol.write_at(&mut jstore, 0, b"journaled append").unwrap();
    assert_eq!(jstore.get_ref().flushes, 4);
}

#[test]
fn unjournaled_symmetric_rewrites_and_tamper_checks() {
    let mut store = MemoryStorage::new();
    format(&mut store, &FormatOptions::new(3, 6).journaled(false)).unwrap();
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    let header = Header::read_from(&mut store).unwrap();

    // Symmetric stripe rewrite on append.
    let before = store.as_bytes().to_vec();
    {
        let mut vol = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
        vol.write_at(&mut store, 0, b"secret payload").unwrap();
    }
    let after = store.as_bytes().to_vec();
    // Header, PKs, and keyslots untouched.
    assert_eq!(
        &before[..header.data_offset() as usize],
        &after[..header.data_offset() as usize]
    );
    // Data stripe 2 and meta stripe 1 changed across every slot.
    let changed: Vec<u64> = (0..header.n_stripes)
        .filter(|&s| {
            let off = header.stripe_offset(s) as usize;
            let len = usize::from(header.n_slots) * BLOCK_SIZE;
            before[off..off + len] != after[off..off + len]
        })
        .collect();
    assert_eq!(changed, vec![1, META_STRIPES]);
    for &s in &changed {
        for j in 0..header.n_slots {
            let o = header.block_offset(j, s) as usize;
            assert_ne!(&before[o..o + BLOCK_SIZE], &after[o..o + BLOCK_SIZE]);
        }
    }

    // Substituted PK fails unlock with WrongSecret and writes nothing.
    let mut pk_tampered = store.clone();
    let (evil_pk, _) = pq_keygen();
    pk_tampered
        .write_at(header.pk_offset(0), &evil_pk.to_bytes())
        .unwrap();
    let snap = pk_tampered.as_bytes().to_vec();
    assert!(matches!(
        Volume::open(&mut pk_tampered, DOMAIN, 0, S0),
        Err(Error::WrongSecret)
    ));
    assert_eq!(pk_tampered.as_bytes(), &snap[..]);

    // Damaged metadata block fails strict open, salvages via open_degraded.
    let mut meta_tampered = store.clone();
    meta_tampered
        .write_at(header.block_offset(0, 1), &vec![0xAA; BLOCK_SIZE])
        .unwrap();
    let snap = meta_tampered.as_bytes().to_vec();
    assert!(matches!(
        Volume::open(&mut meta_tampered, DOMAIN, 0, S0),
        Err(Error::Corrupted)
    ));
    assert_eq!(meta_tampered.as_bytes(), &snap[..]);
    let vol = Volume::open_degraded(&mut meta_tampered, DOMAIN, 0, S0).unwrap();
    assert_eq!(vol.len(), 0); // fell back to initial seq=1 meta block 0
}

// ---------------------------------------------------------------------------
// KV-store backend
// ---------------------------------------------------------------------------

#[test]
fn kv_memory_full_lifecycle_fixed_growable_and_empty_prefix() {
    let fixed = FormatOptions::new(4, MAX_IO_STRIPES + 4); // default journaled=true is ignored on KV
    let mut kv1 = KvStorage::new(MemoryKvStore::new(), b"myapp/vault/");
    run_full_lifecycle(&mut kv1, &fixed);

    let growable = FormatOptions::new(4, MAX_IO_STRIPES + 4)
        .growable(true)
        .growth_chunk(4);
    let mut kv2 = KvStorage::new(MemoryKvStore::new(), b"");
    run_full_lifecycle(&mut kv2, &growable);
}

#[test]
fn kv_key_layout_and_entry_count_have_no_journal() {
    let n_slots = 4u8;
    let capacity = 6u64;
    let prefix = b"bc:v1:";
    let mut store = KvStorage::new(MemoryKvStore::new(), prefix);
    assert_eq!(store.prefix(), prefix);

    // Even with explicit journaled(true), KV mode stores journaled = false and
    // creates zero journal entries.
    format(
        &mut store,
        &FormatOptions::new(n_slots, capacity).journaled(true),
    )
    .unwrap();
    let info = container_info(&mut store).unwrap();
    assert!(!info.journaled);

    let n_stripes = capacity + META_STRIPES;
    let expected_entries = 1 + 2 * usize::from(n_slots) + usize::from(n_slots) * n_stripes as usize;
    let map = store.get_ref().entries();
    assert_eq!(map.len(), expected_entries);
    assert!(map.keys().all(|k| k.starts_with(prefix)));

    // Verify every single expected key and value length.
    assert_eq!(map.get(&store.header_key()).unwrap().len(), HEADER_SIZE);
    for slot in 0..n_slots {
        assert_eq!(map.get(&store.pk_key(slot)).unwrap().len(), PQ_PK_BYTES);
        assert_eq!(
            map.get(&store.keyslot_key(slot)).unwrap().len(),
            KEYSLOT_SIZE
        );
        for block in 0..n_stripes {
            assert_eq!(
                map.get(&store.block_key(block, slot)).unwrap().len(),
                BLOCK_SIZE
            );
        }
    }
}

#[test]
fn kv_prefix_isolation_in_shared_store() {
    let mut shared = MemoryKvStore::new();
    // Unrelated application data in the same KV store.
    shared
        .atomic_batch_write(&[(b"other/config", b"keep-me")])
        .unwrap();

    // Format two independent containers with different geometries in one KV store.
    {
        let mut a = KvStorage::new(&mut shared, b"vault-a/");
        format(&mut a, &FormatOptions::new(2, 4)).unwrap();
        create_session(&mut a, DOMAIN, 0, S0).unwrap();
        let mut vol = Volume::open(&mut a, DOMAIN, 0, S0).unwrap();
        vol.write_at(&mut a, 0, b"data in container A").unwrap();
    }
    {
        let mut b = KvStorage::new(&mut shared, b"vault-b/");
        format(
            &mut b,
            &FormatOptions::new(4, 2).growable(true).growth_chunk(4),
        )
        .unwrap();
        create_session(&mut b, DOMAIN, 3, S2).unwrap();
        let mut vol = Volume::open(&mut b, DOMAIN, 3, S2).unwrap();
        let big = pattern(5 * PLAINTEXT_SIZE, 42);
        vol.write_at(&mut b, 0, &big).unwrap();
        cover_tick(&mut b).unwrap();
        scrub(&mut b).unwrap();
        reset_scrub(&mut b, DOMAIN, &[(3, S2)]).unwrap();
    }

    // Container A and unrelated app entry are completely untouched.
    assert_eq!(
        shared.atomic_batch_read(&[b"other/config"]).unwrap()[0].as_deref(),
        Some(&b"keep-me"[..])
    );
    {
        let mut a = KvStorage::new(&mut shared, b"vault-a/");
        let info_a = container_info(&mut a).unwrap();
        assert_eq!(info_a.n_slots, 2);
        assert_eq!(info_a.capacity_blocks, 4);
        let mut vol = Volume::open(&mut a, DOMAIN, 0, S0).unwrap();
        let mut buf = vec![0u8; vol.len() as usize];
        vol.read_at(&mut a, 0, &mut buf).unwrap();
        assert_eq!(&buf, b"data in container A");
    }
    {
        let mut b = KvStorage::new(&mut shared, b"vault-b/");
        let info_b = container_info(&mut b).unwrap();
        assert_eq!(info_b.n_slots, 4);
        assert_eq!(info_b.capacity_blocks, 6);
        let mut vol = Volume::open(&mut b, DOMAIN, 3, S2).unwrap();
        let mut buf = vec![0u8; vol.len() as usize];
        vol.read_at(&mut b, 0, &mut buf).unwrap();
        assert_eq!(buf, pattern(5 * PLAINTEXT_SIZE, 42));
    }
}

/// Adapter showing how a store without native atomic batches plugs into
/// `KvStore`: wrap single-key reads/writes in `atomic_batch_read` /
/// `atomic_batch_write`; bordercrypt still needs no shadow journal.
struct SingleKeyAdapterKv {
    map: BTreeMap<Vec<u8>, Vec<u8>>,
    read_batches: usize,
    write_batches: usize,
    single_puts: usize,
}

impl SingleKeyAdapterKv {
    fn new() -> Self {
        Self {
            map: BTreeMap::new(),
            read_batches: 0,
            write_batches: 0,
            single_puts: 0,
        }
    }
}

impl KvStore for SingleKeyAdapterKv {
    fn atomic_batch_read(&mut self, keys: &[&[u8]]) -> Result<Vec<Option<Vec<u8>>>> {
        self.read_batches += 1;
        Ok(keys.iter().map(|k| self.map.get(*k).cloned()).collect())
    }

    fn atomic_batch_write(&mut self, entries: &[(&[u8], &[u8])]) -> Result<()> {
        self.write_batches += 1;
        for &(k, v) in entries {
            self.single_puts += 1;
            self.map.insert(k.to_vec(), v.to_vec());
        }
        Ok(())
    }
}

#[test]
fn kv_single_key_adapter_batches_reads_and_writes() {
    let mut store = KvStorage::new(SingleKeyAdapterKv::new(), b"min:");
    format(
        &mut store,
        &FormatOptions::new(3, 4).growable(true).growth_chunk(2),
    )
    .unwrap();
    assert!(!container_info(&mut store).unwrap().journaled);
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    let mut vol = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();

    // 1-block append: ONE atomic_batch_read (data + meta = 6 keys) and
    // ONE atomic_batch_write (6 entries).
    let rb0 = store.get_ref().read_batches;
    let wb0 = store.get_ref().write_batches;
    let puts0 = store.get_ref().single_puts;
    vol.write_at(&mut store, 0, b"batch adapter works").unwrap();
    assert_eq!(store.get_ref().read_batches - rb0, 1);
    assert_eq!(store.get_ref().write_batches - wb0, 1);
    assert_eq!(store.get_ref().single_puts - puts0, 6);

    let mut out = vec![0u8; vol.len() as usize];
    let rb1 = store.get_ref().read_batches;
    vol.read_at(&mut store, 0, &mut out).unwrap();
    assert_eq!(store.get_ref().read_batches - rb1, 1);
    assert_eq!(&out, b"batch adapter works");
}

/// Transactional `KvStore` with atomic staging, read/write batch tracing,
/// lexicographical ordering verification, and optional fault injection.
struct AtomicBatchKv {
    map: BTreeMap<Vec<u8>, Vec<u8>>,
    read_batches: Vec<Vec<Vec<u8>>>,
    write_batches: Vec<Vec<Vec<u8>>>,
    /// Fail the `n`-th upcoming `atomic_batch_write` call (0-indexed).
    fail_on_batch: Option<usize>,
    /// Fail the next `atomic_batch_write` containing this exact key.
    fail_write_key: Option<Vec<u8>>,
}

impl AtomicBatchKv {
    fn new() -> Self {
        Self {
            map: BTreeMap::new(),
            read_batches: Vec::new(),
            write_batches: Vec::new(),
            fail_on_batch: None,
            fail_write_key: None,
        }
    }
    fn reset_trace(&mut self) {
        self.read_batches.clear();
        self.write_batches.clear();
    }
}

impl KvStore for AtomicBatchKv {
    fn atomic_batch_read(&mut self, keys: &[&[u8]]) -> Result<Vec<Option<Vec<u8>>>> {
        // Every multi-key read batch must arrive in strictly ascending lex order.
        for w in keys.windows(2) {
            assert!(
                w[0] < w[1],
                "atomic_batch_read keys not strictly sorted: {:?} >= {:?}",
                w[0],
                w[1]
            );
        }
        self.read_batches
            .push(keys.iter().map(|k| k.to_vec()).collect());
        Ok(keys.iter().map(|k| self.map.get(*k).cloned()).collect())
    }

    fn atomic_batch_write(&mut self, entries: &[(&[u8], &[u8])]) -> Result<()> {
        // Every write batch must arrive in strictly ascending lex order.
        for w in entries.windows(2) {
            assert!(
                w[0].0 < w[1].0,
                "atomic_batch_write keys not strictly sorted: {:?} >= {:?}",
                w[0].0,
                w[1].0
            );
        }
        if let Some(target) = self.fail_write_key.as_deref() {
            if entries.iter().any(|&(k, _)| k == target) {
                self.fail_write_key = None;
                return Err(Error::Storage("simulated KV key write failure".into()));
            }
        }
        if let Some(remaining) = self.fail_on_batch {
            if remaining == 0 {
                self.fail_on_batch = None;
                return Err(Error::Storage("simulated KV transaction abort".into()));
            }
            self.fail_on_batch = Some(remaining - 1);
        }
        // Atomic commit: stage first, then apply all together.
        let mut staged = self.map.clone();
        let mut keys = Vec::with_capacity(entries.len());
        for &(k, v) in entries {
            keys.push(k.to_vec());
            staged.insert(k.to_vec(), v.to_vec());
        }
        self.map = staged;
        self.write_batches.push(keys);
        Ok(())
    }
}

#[test]
fn kv_atomic_batch_shape_isolation_and_fault_recovery() {
    let mut store = KvStorage::new(AtomicBatchKv::new(), b"wal/");
    let n = 4usize;
    format(&mut store, &FormatOptions::new(n as u8, 12)).unwrap();

    // Format wrote PKs+keyslots in 1 batch, then cover stripes in monotonically
    // ascending contiguous stripe-major batches, then the header last.
    let fmt_batches = store.get_ref().write_batches.clone();
    assert!(fmt_batches.len() >= 4);
    assert_eq!(fmt_batches[0].len(), 2 * n);
    assert_eq!(fmt_batches.last().unwrap(), &vec![store.header_key()]);
    // Cover-stripe batches progress strictly forward in key order across batches.
    for w in fmt_batches[1..fmt_batches.len() - 1].windows(2) {
        assert!(w[0].last().unwrap() < w[1].first().unwrap());
    }

    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    create_session(&mut store, DOMAIN, 1, S1).unwrap();

    // Seed session 1 so we verify co-resident durability across faults.
    let s1_data = pattern(2 * PLAINTEXT_SIZE, 77);
    {
        let mut v1 = Volume::open(&mut store, DOMAIN, 1, S1).unwrap();
        v1.write_at(&mut store, 0, &s1_data).unwrap();
    }

    // Open must do zero writes and batch its reads (header, keyslot+pk, all_pks, meta stripes).
    store.get_mut().reset_trace();
    let mut v0 = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
    assert!(store.get_ref().write_batches.is_empty());
    assert_eq!(store.get_ref().read_batches.len(), 4);
    assert_eq!(store.get_ref().read_batches[3].len(), 2 * n);

    // 1-block append reads BOTH meta & data in ONE atomic_batch_read and
    // commits BOTH in ONE atomic_batch_write in canonical ascending key order:
    // meta stripe (1, 0..n), then data stripe (META_STRIPES, 0..n).
    let before_append = store.get_ref().map.clone();
    store.get_mut().reset_trace();
    v0.write_at(&mut store, 0, b"atomic append").unwrap();
    assert_eq!(store.get_ref().read_batches.len(), 1);
    assert_eq!(store.get_ref().write_batches.len(), 1);
    let append_read_keys = store.get_ref().read_batches[0].clone();
    let append_keys = store.get_ref().write_batches[0].clone();
    assert_eq!(append_read_keys, append_keys);
    assert_eq!(append_keys.len(), 2 * n);
    for slot in 0..n as u8 {
        assert_eq!(append_keys[usize::from(slot)], store.block_key(1, slot));
        assert_eq!(
            append_keys[n + usize::from(slot)],
            store.block_key(META_STRIPES, slot)
        );
        // Symmetric rewrite: every slot in both touched stripes actually changed.
        assert_ne!(
            before_append.get(&store.block_key(META_STRIPES, slot)),
            store
                .get_ref()
                .map
                .get(&store.block_key(META_STRIPES, slot))
        );
        assert_ne!(
            before_append.get(&store.block_key(1, slot)),
            store.get_ref().map.get(&store.block_key(1, slot))
        );
    }
    // Header, PKs, and keyslots untouched.
    assert_eq!(
        before_append.get(&store.header_key()),
        store.get_ref().map.get(&store.header_key())
    );
    for slot in 0..n as u8 {
        assert_eq!(
            before_append.get(&store.pk_key(slot)),
            store.get_ref().map.get(&store.pk_key(slot))
        );
        assert_eq!(
            before_append.get(&store.keyslot_key(slot)),
            store.get_ref().map.get(&store.keyslot_key(slot))
        );
    }

    // cover_tick reads meta + data in ONE atomic_batch_read (after header + all_pks)
    // and commits in ONE atomic_batch_write with identical canonical ascending shape:
    // meta stripe (0..2, 0..n), then data stripe (>= META_STRIPES, 0..n).
    store.get_mut().reset_trace();
    cover_tick(&mut store).unwrap();
    assert_eq!(store.get_ref().read_batches.len(), 3);
    assert_eq!(store.get_ref().write_batches.len(), 1);
    let cover_keys = &store.get_ref().write_batches[0];
    assert_eq!(cover_keys, &store.get_ref().read_batches[2]);
    assert_eq!(cover_keys.len(), 2 * n);
    let parse_block = |k: &[u8]| -> (u64, u8) {
        let p = store.prefix().len();
        let stripe = u64::from_be_bytes(k[p + 1..p + 9].try_into().unwrap());
        let slot = k[p + 9];
        (stripe, slot)
    };
    let (meta_s, _) = parse_block(&cover_keys[0]);
    let (data_s, _) = parse_block(&cover_keys[n]);
    assert!(meta_s < META_STRIPES);
    assert!(data_s >= META_STRIPES);
    for slot in 0..n as u8 {
        assert_eq!(parse_block(&cover_keys[usize::from(slot)]), (meta_s, slot));
        assert_eq!(
            parse_block(&cover_keys[n + usize::from(slot)]),
            (data_s, slot)
        );
    }

    // Simulated atomic batch abort on append: neither session 0 nor session 1 is damaged.
    store.get_mut().fail_on_batch = Some(0);
    let end = v0.len();
    assert!(matches!(
        v0.write_at(&mut store, end, b"aborted append"),
        Err(Error::Storage(_))
    ));
    drop(v0);
    let mut v0 = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
    let mut out0 = vec![0u8; v0.len() as usize];
    v0.read_at(&mut store, 0, &mut out0).unwrap();
    assert_eq!(&out0, b"atomic append");
    let mut v1 = Volume::open(&mut store, DOMAIN, 1, S1).unwrap();
    let mut out1 = vec![0u8; v1.len() as usize];
    v1.read_at(&mut store, 0, &mut out1).unwrap();
    assert_eq!(out1, s1_data);

    // Mid-pass failure on resumable scrub_from: batch 1 [0..8) commits and
    // reports 8, batch 2 [8..14) aborts leaving [8..14) byte-identical to
    // pre-pass; resuming from 8 completes the pass cleanly.
    let pre_scrub = store.get_ref().map.clone();
    store.get_mut().fail_on_batch = Some(1);
    let mut reported = Vec::new();
    assert!(matches!(
        scrub_from(&mut store, 0, |p| reported.push(p)),
        Err(Error::Storage(_))
    ));
    assert_eq!(reported, vec![MAX_IO_STRIPES]);
    for stripe in 0..14u64 {
        for slot in 0..n as u8 {
            let k = store.block_key(stripe, slot);
            if stripe < MAX_IO_STRIPES {
                assert_ne!(pre_scrub.get(&k), store.get_ref().map.get(&k));
            } else {
                assert_eq!(pre_scrub.get(&k), store.get_ref().map.get(&k));
            }
        }
    }
    let mut resumed = Vec::new();
    scrub_from(&mut store, MAX_IO_STRIPES, |p| resumed.push(p)).unwrap();
    assert_eq!(resumed, vec![14]);
    for stripe in 0..14u64 {
        for slot in 0..n as u8 {
            let k = store.block_key(stripe, slot);
            assert_ne!(pre_scrub.get(&k), store.get_ref().map.get(&k));
        }
    }

    // Resumable reset_scrub_from also handles mid-pass abort and resumes cleanly.
    store.get_mut().fail_on_batch = Some(1);
    let mut rrep = Vec::new();
    assert!(matches!(
        reset_scrub_from(&mut store, DOMAIN, &[(0, S0)], 0, |p| rrep.push(p)),
        Err(Error::Storage(_))
    ));
    assert_eq!(rrep, vec![MAX_IO_STRIPES]);
    reset_scrub_from(&mut store, DOMAIN, &[(0, S0)], MAX_IO_STRIPES, |p| {
        rrep.push(p)
    })
    .unwrap();
    assert_eq!(rrep, vec![MAX_IO_STRIPES, 14]);
    let mut v0 = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
    let mut out0 = vec![0u8; v0.len() as usize];
    v0.read_at(&mut store, 0, &mut out0).unwrap();
    assert_eq!(&out0, b"atomic append");
}

#[test]
fn kv_failed_format_and_grow_header_commits_are_retry_safe() {
    let mut store = KvStorage::new(AtomicBatchKv::new(), b"retry/");
    let hk = store.header_key();

    // Inject failure when format writes the final header: container remains
    // unformatted and retrying format succeeds cleanly.
    store.get_mut().fail_write_key = Some(hk.clone());
    assert!(matches!(
        format(
            &mut store,
            &FormatOptions::new(2, 2).growable(true).growth_chunk(2)
        ),
        Err(Error::Storage(_))
    ));
    assert!(matches!(
        container_info(&mut store),
        Err(Error::BadContainer)
    ));
    format(
        &mut store,
        &FormatOptions::new(2, 2).growable(true).growth_chunk(2),
    )
    .unwrap();
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    let initial = pattern(PLAINTEXT_SIZE, 3);
    Volume::open(&mut store, DOMAIN, 0, S0)
        .unwrap()
        .write_at(&mut store, 0, &initial)
        .unwrap();

    // Inject failure when grow writes the updated header: old capacity and
    // existing data remain intact, and retrying the growing write succeeds.
    store.get_mut().fail_write_key = Some(hk);
    let extra = pattern(2 * PLAINTEXT_SIZE, 9);
    {
        let mut vol = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
        assert!(matches!(
            vol.write_at(&mut store, PLAINTEXT_SIZE as u64, &extra),
            Err(Error::Storage(_))
        ));
    }
    assert_eq!(container_info(&mut store).unwrap().capacity_blocks, 2);
    {
        let mut vol = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
        let mut back = vec![0u8; initial.len()];
        vol.read_at(&mut store, 0, &mut back).unwrap();
        assert_eq!(back, initial);
        vol.write_at(&mut store, PLAINTEXT_SIZE as u64, &extra)
            .unwrap();
    }
    assert_eq!(container_info(&mut store).unwrap().capacity_blocks, 4);
    let mut vol = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
    let mut all = vec![0u8; vol.len() as usize];
    vol.read_at(&mut store, 0, &mut all).unwrap();
    assert_eq!(&all[..initial.len()], &initial[..]);
    assert_eq!(&all[initial.len()..], &extra[..]);
}

#[test]
fn kv_operations_fit_small_thread_stack() {
    std::thread::Builder::new()
        .stack_size(256 << 10)
        .spawn(|| {
            let mut store = KvStorage::new(MemoryKvStore::new(), b"stack:");
            format(&mut store, &FormatOptions::new(2, 4)).unwrap();
            create_session(&mut store, DOMAIN, 0, S0).unwrap();
            let mut vol = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
            vol.write_at(&mut store, 0, b"kv on 256 KiB stack").unwrap();
            let mut out = vec![0u8; 19];
            vol.read_at(&mut store, 0, &mut out).unwrap();
            assert_eq!(&out, b"kv on 256 KiB stack");
            cover_tick(&mut store).unwrap();
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn kv_tampering_and_missing_entries_handled_cleanly() {
    // Missing header => BadContainer.
    let mut empty = KvStorage::new(MemoryKvStore::new(), b"t/");
    assert!(matches!(
        container_info(&mut empty),
        Err(Error::BadContainer)
    ));
    // Truncated header => BadContainer.
    let hk = empty.header_key();
    empty
        .get_mut()
        .atomic_batch_write(&[(&hk, &[0u8; 10])])
        .unwrap();
    assert!(matches!(
        container_info(&mut empty),
        Err(Error::BadContainer)
    ));

    let mut store = KvStorage::new(MemoryKvStore::new(), b"t/");
    format(&mut store, &FormatOptions::new(2, 4)).unwrap();
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    create_session(&mut store, DOMAIN, 1, S1).unwrap();
    let data0 = pattern(PLAINTEXT_SIZE, 1);
    let data1 = pattern(PLAINTEXT_SIZE, 2);
    Volume::open(&mut store, DOMAIN, 0, S0)
        .unwrap()
        .write_at(&mut store, 0, &data0)
        .unwrap();
    Volume::open(&mut store, DOMAIN, 1, S1)
        .unwrap()
        .write_at(&mut store, 0, &data1)
        .unwrap();

    // Substituted PK => WrongSecret, nothing mutated.
    let mut bad_pk = store.clone();
    let (evil_pk, _) = pq_keygen();
    let pk0 = bad_pk.pk_key(0);
    bad_pk
        .get_mut()
        .atomic_batch_write(&[(&pk0, &evil_pk.to_bytes())])
        .unwrap();
    let snap = bad_pk.get_ref().entries().clone();
    assert!(matches!(
        Volume::open(&mut bad_pk, DOMAIN, 0, S0),
        Err(Error::WrongSecret)
    ));
    assert_eq!(bad_pk.get_ref().entries(), &snap);

    // Corrupted metadata block => strict open fails Corrupted (no writes), open_degraded salvages.
    let mut bad_meta = store.clone();
    let m1 = bad_meta.block_key(1, 0);
    let corrupt_meta = vec![0xAA; BLOCK_SIZE];
    bad_meta
        .get_mut()
        .atomic_batch_write(&[(&m1, &corrupt_meta)])
        .unwrap();
    let snap = bad_meta.get_ref().entries().clone();
    assert!(matches!(
        Volume::open(&mut bad_meta, DOMAIN, 0, S0),
        Err(Error::Corrupted)
    ));
    assert_eq!(bad_meta.get_ref().entries(), &snap);
    let vol = Volume::open_degraded(&mut bad_meta, DOMAIN, 0, S0).unwrap();
    assert_eq!(vol.len(), 0);

    // Corrupted data block => read_at returns Corrupted; co-resident slot 1 intact.
    let mut bad_data = store.clone();
    let d0 = bad_data.block_key(META_STRIPES, 0);
    let corrupt_data = vec![0xBB; BLOCK_SIZE];
    bad_data
        .get_mut()
        .atomic_batch_write(&[(&d0, &corrupt_data)])
        .unwrap();
    let mut v0 = Volume::open(&mut bad_data, DOMAIN, 0, S0).unwrap();
    let mut buf = vec![0u8; PLAINTEXT_SIZE];
    assert!(matches!(
        v0.read_at(&mut bad_data, 0, &mut buf),
        Err(Error::Corrupted)
    ));
    let mut v1 = Volume::open(&mut bad_data, DOMAIN, 1, S1).unwrap();
    v1.read_at(&mut bad_data, 0, &mut buf).unwrap();
    assert_eq!(buf, data1);

    // Missing or wrong-length KV entries => Error::Storage, never panics.
    let mut missing_block = store.clone();
    let k = missing_block.block_key(META_STRIPES, 0);
    missing_block.get_mut().entries_mut().remove(&k);
    let mut v0 = Volume::open(&mut missing_block, DOMAIN, 0, S0).unwrap();
    assert!(matches!(
        v0.read_at(&mut missing_block, 0, &mut buf),
        Err(Error::Storage(_))
    ));

    let mut short_ks = store.clone();
    let ksk = short_ks.keyslot_key(0);
    short_ks
        .get_mut()
        .atomic_batch_write(&[(&ksk, &[0u8; 16])])
        .unwrap();
    assert!(matches!(
        Volume::open(&mut short_ks, DOMAIN, 0, S0),
        Err(Error::Storage(_))
    ));

    // Buggy KvStore returning wrong batch length => Error::Storage, never panics.
    struct BadLenKv;
    impl KvStore for BadLenKv {
        fn atomic_batch_read(&mut self, _keys: &[&[u8]]) -> Result<Vec<Option<Vec<u8>>>> {
            Ok(Vec::new())
        }
        fn atomic_batch_write(&mut self, _entries: &[(&[u8], &[u8])]) -> Result<()> {
            Ok(())
        }
    }
    let mut bad_len = KvStorage::new(BadLenKv, b"bad:");
    assert!(matches!(
        container_info(&mut bad_len),
        Err(Error::Storage(_))
    ));
}
