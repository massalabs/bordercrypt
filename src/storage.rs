//! The generic backing-store abstractions.
//!
//! bordercrypt makes **no assumption** about where bytes live. Two styles of
//! backing store are supported behind the unified [`Backend`] trait:
//!
//! 1. **Continuous byte-addressed storage ([`Storage`]):** a file, memory
//!    buffer, raw partition, or custom random-access store. Three ready-made
//!    implementations ship with the crate and implement [`Backend`] directly:
//!    * [`std::fs::File`] (the durable on-disk backend; `flush` calls
//!      [`File::sync_data`](std::fs::File::sync_data));
//!    * [`MemoryStorage`] (in-RAM `Vec<u8>`);
//!    * [`StdIoStorage`] (generic `Read + Write + Seek`; **durability caveat:**
//!      its `flush` calls [`std::io::Write::flush`], not `fsync`).
//!
//!    Any custom `Storage` implementation plugs into bordercrypt via
//!    [`FlatStorage::new`]. On continuous storage, the built-in shadow journal
//!    is enabled by default and can be toggled at format time with
//!    [`FormatOptions::journaled`](crate::FormatOptions::journaled).
//! 2. **Key-value storage ([`KvStore`] + [`KvStorage`]):** any generic
//!    key-value store providing [`atomic_batch_read`](KvStore::atomic_batch_read)
//!    and [`atomic_batch_write`](KvStore::atomic_batch_write). Wrap it in
//!    [`KvStorage::new(kv, prefix)`] with a user-defined key prefix; blocks are
//!    indexed by `(prefix, block_number, session_number)` so contiguous stripes
//!    are consecutive in lexicographical key order, and no shadow journal is
//!    used (crash atomicity and durability are delegated to the KV store).
//!    [`MemoryKvStore`] provides an in-memory reference implementation.
//!
//! Durability is ultimately the implementation's responsibility: bordercrypt
//! guarantees it *issues* every byte of a mutating operation (and flushes or
//! commits a batch) before the call returns. Both [`Storage`] and [`KvStore`]
//! (as well as [`Backend`]) are implemented for `&mut T`, so stores can be
//! passed through by reference.

use std::collections::BTreeMap;

use zeroize::Zeroizing;

use crate::crypto::{BLOCK_SIZE, PQ_PK_BYTES};
use crate::error::{Error, Result};
use crate::journal;
use crate::layout::{Header, HEADER_SIZE, KEYSLOT_SIZE};

/// A positional, byte-addressed backing store.
///
/// Implementations must behave like a fixed-or-growable array of bytes with
/// absolute addressing. Reads and writes never move an implicit cursor.
pub trait Storage {
    /// Read exactly `buf.len()` bytes starting at absolute `offset`.
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()>;

    /// Write all of `data` starting at absolute `offset`, extending the store if
    /// needed. After this returns, the bytes must be recoverable after a crash
    /// once [`flush`](Storage::flush) has succeeded.
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()>;

    /// Current length of the store in bytes.
    fn len(&mut self) -> Result<u64>;

    /// Set the length of the store in bytes (grow with zero/unspecified fill, or
    /// shrink). bordercrypt only ever grows.
    fn set_len(&mut self, len: u64) -> Result<()>;

    /// Flush any buffered writes to durable storage. Called by bordercrypt at the
    /// end of every mutating operation.
    fn flush(&mut self) -> Result<()>;

    /// Whether the store is currently empty (`len == 0`). Provided for readability.
    fn is_empty(&mut self) -> Result<bool> {
        Ok(self.len()? == 0)
    }
}

impl<S: Storage + ?Sized> Storage for &mut S {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        (**self).read_at(offset, buf)
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        (**self).write_at(offset, data)
    }
    fn len(&mut self) -> Result<u64> {
        (**self).len()
    }
    fn set_len(&mut self, len: u64) -> Result<()> {
        (**self).set_len(len)
    }
    fn flush(&mut self) -> Result<()> {
        (**self).flush()
    }
}

/// The primary on-disk backend: a [`std::fs::File`] used directly as a
/// [`Storage`].
///
/// `flush` calls [`File::sync_data`](std::fs::File::sync_data), so every
/// bordercrypt mutating operation is durable on disk before it returns,
/// exactly the crash-consistency contract the container's write ordering
/// relies on. Open the file with both read and write access:
///
/// ```no_run
/// use std::fs::OpenOptions;
/// use bordercrypt::{format, FormatOptions};
///
/// let mut store = OpenOptions::new()
///     .read(true)
///     .write(true)
///     .create(true)
///     .open("vault.bc")
///     .unwrap();
/// format(&mut store, &FormatOptions::new(4, 1024)).unwrap();
/// ```
impl Storage for std::fs::File {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        std::io::Seek::seek(self, std::io::SeekFrom::Start(offset)).map_err(io_err)?;
        std::io::Read::read_exact(self, buf).map_err(io_err)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        std::io::Seek::seek(self, std::io::SeekFrom::Start(offset)).map_err(io_err)?;
        std::io::Write::write_all(self, data).map_err(io_err)
    }

    fn len(&mut self) -> Result<u64> {
        self.metadata().map(|m| m.len()).map_err(io_err)
    }

    fn set_len(&mut self, len: u64) -> Result<()> {
        std::fs::File::set_len(self, len).map_err(io_err)
    }

    fn flush(&mut self) -> Result<()> {
        self.sync_data().map_err(io_err)
    }
}

/// In-memory backing store backed by a growable byte vector.
#[derive(Default, Clone)]
pub struct MemoryStorage {
    bytes: Vec<u8>,
}

impl MemoryStorage {
    /// Create an empty in-memory store.
    #[must_use]
    pub fn new() -> Self {
        Self { bytes: Vec::new() }
    }

    /// Create from existing bytes (e.g. to reopen a persisted image).
    #[must_use]
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Borrow the raw bytes (e.g. to persist or to snapshot for analysis).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consume and return the raw bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

impl Storage for MemoryStorage {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let start = usize::try_from(offset).map_err(|_| Error::OutOfBounds)?;
        let end = start.checked_add(buf.len()).ok_or(Error::OutOfBounds)?;
        if end > self.bytes.len() {
            return Err(Error::Storage("read past end of memory store".into()));
        }
        buf.copy_from_slice(&self.bytes[start..end]);
        Ok(())
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        let start = usize::try_from(offset).map_err(|_| Error::OutOfBounds)?;
        let end = start.checked_add(data.len()).ok_or(Error::OutOfBounds)?;
        if end > self.bytes.len() {
            self.bytes.resize(end, 0);
        }
        self.bytes[start..end].copy_from_slice(data);
        Ok(())
    }

    fn len(&mut self) -> Result<u64> {
        Ok(self.bytes.len() as u64)
    }

    fn set_len(&mut self, len: u64) -> Result<()> {
        let n = usize::try_from(len).map_err(|_| Error::OutOfBounds)?;
        self.bytes.resize(n, 0);
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

/// Adapter turning any `std::io::Read + Write + Seek` into a [`Storage`].
///
/// **Durability caveat:** `flush` maps to [`std::io::Write::flush`], which
/// empties userspace buffers but does **not** fsync. For on-disk containers,
/// use [`std::fs::File`] directly as a `Storage` (implemented by this crate
/// with `sync_data` on flush) rather than wrapping it here.
///
/// ```no_run
/// use std::io::Cursor;
/// use bordercrypt::storage::StdIoStorage;
///
/// let mut store = StdIoStorage::new(Cursor::new(Vec::<u8>::new()));
/// ```
pub struct StdIoStorage<T> {
    inner: T,
}

impl<T> StdIoStorage<T> {
    /// Wrap an I/O object.
    pub fn new(inner: T) -> Self {
        Self { inner }
    }

    /// Recover the wrapped object.
    pub fn into_inner(self) -> T {
        self.inner
    }

    /// Borrow the wrapped object.
    pub fn get_ref(&self) -> &T {
        &self.inner
    }

    /// Mutably borrow the wrapped object.
    pub fn get_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

impl<T: std::io::Read + std::io::Write + std::io::Seek> Storage for StdIoStorage<T> {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.inner
            .seek(std::io::SeekFrom::Start(offset))
            .map_err(io_err)?;
        self.inner.read_exact(buf).map_err(io_err)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        self.inner
            .seek(std::io::SeekFrom::Start(offset))
            .map_err(io_err)?;
        self.inner.write_all(data).map_err(io_err)
    }

    fn len(&mut self) -> Result<u64> {
        self.inner.seek(std::io::SeekFrom::End(0)).map_err(io_err)
    }

    fn set_len(&mut self, len: u64) -> Result<()> {
        // Grow by writing a single zero byte at len-1 if the store is shorter.
        // (Generic Read+Write+Seek has no truncate; bordercrypt only grows.)
        let cur = self.len()?;
        if len > cur {
            self.inner
                .seek(std::io::SeekFrom::Start(len - 1))
                .map_err(io_err)?;
            self.inner.write_all(&[0u8]).map_err(io_err)?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        self.inner.flush().map_err(io_err)
    }
}

fn io_err(e: std::io::Error) -> Error {
    Error::Storage(e.to_string())
}

// ---------------------------------------------------------------------------
// Custom byte-store adapter: FlatStorage<S>
// ---------------------------------------------------------------------------

/// Adapter exposing any custom [`Storage`] implementation as a [`Backend`].
///
/// Built-in byte stores ([`std::fs::File`], [`MemoryStorage`], [`StdIoStorage`])
/// already implement [`Backend`] directly and do not need this wrapper.
#[derive(Clone)]
pub struct FlatStorage<S> {
    inner: S,
}

impl<S> FlatStorage<S> {
    /// Wrap a byte-addressed [`Storage`] implementation.
    pub fn new(inner: S) -> Self {
        Self { inner }
    }

    /// Recover the wrapped store.
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// Borrow the wrapped store.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Mutably borrow the wrapped store.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S: Storage> Storage for FlatStorage<S> {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.inner.read_at(offset, buf)
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        self.inner.write_at(offset, data)
    }
    fn len(&mut self) -> Result<u64> {
        self.inner.len()
    }
    fn set_len(&mut self, len: u64) -> Result<()> {
        self.inner.set_len(len)
    }
    fn flush(&mut self) -> Result<()> {
        self.inner.flush()
    }
}

// ---------------------------------------------------------------------------
// Key-value storage: KvStore, MemoryKvStore, KvStorage<K>
// ---------------------------------------------------------------------------

/// A generic key-value backing store.
///
/// Implementors provide only two operations: [`atomic_batch_read`](Self::atomic_batch_read)
/// and [`atomic_batch_write`](Self::atomic_batch_write). bordercrypt batches
/// multi-block reads and writes (stripes, appends, cover ticks, scrubs, format)
/// and passes keys in ascending lexicographical order so sorted KV stores
/// (SQLite `WITHOUT ROWID`, RocksDB, LMDB, redb, ...) benefit from contiguous
/// page/block locality and single-transaction commits without a shadow journal.
///
/// If an underlying store does not natively support atomic batches, wrap its
/// single-key operations in a thin adapter implementing this trait; bordercrypt
/// still runs without its shadow journal on KV backends.
///
/// Wrap any `KvStore` in [`KvStorage::new`] to use it with bordercrypt.
pub trait KvStore {
    /// Atomically read a batch of `keys` from one consistent snapshot.
    ///
    /// Returns a `Vec` with the exact same length and order as `keys`, with
    /// `None` for any key that does not exist.
    fn atomic_batch_read(&mut self, keys: &[&[u8]]) -> Result<Vec<Option<Vec<u8>>>>;

    /// Atomically and durably insert or overwrite all `(key, value)` entries.
    ///
    /// Either every entry in `entries` persists across a crash or none do.
    /// Entries must be durable when this method returns `Ok(())`.
    fn atomic_batch_write(&mut self, entries: &[(&[u8], &[u8])]) -> Result<()>;
}

impl<K: KvStore + ?Sized> KvStore for &mut K {
    fn atomic_batch_read(&mut self, keys: &[&[u8]]) -> Result<Vec<Option<Vec<u8>>>> {
        (**self).atomic_batch_read(keys)
    }
    fn atomic_batch_write(&mut self, entries: &[(&[u8], &[u8])]) -> Result<()> {
        (**self).atomic_batch_write(entries)
    }
}

/// In-memory key-value backing store backed by a [`BTreeMap`].
#[derive(Default, Clone)]
pub struct MemoryKvStore {
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl MemoryKvStore {
    /// Create an empty in-memory KV store.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Number of stored entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no entries are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Borrow the underlying key-value map (e.g. for inspection or snapshotting).
    #[must_use]
    pub fn entries(&self) -> &BTreeMap<Vec<u8>, Vec<u8>> {
        &self.entries
    }

    /// Mutably borrow the underlying key-value map.
    #[must_use]
    pub fn entries_mut(&mut self) -> &mut BTreeMap<Vec<u8>, Vec<u8>> {
        &mut self.entries
    }
}

impl KvStore for MemoryKvStore {
    fn atomic_batch_read(&mut self, keys: &[&[u8]]) -> Result<Vec<Option<Vec<u8>>>> {
        Ok(keys.iter().map(|k| self.entries.get(*k).cloned()).collect())
    }

    fn atomic_batch_write(&mut self, entries: &[(&[u8], &[u8])]) -> Result<()> {
        for &(k, v) in entries {
            self.entries.insert(k.to_vec(), v.to_vec());
        }
        Ok(())
    }
}

const KV_TAG_HEADER: u8 = 0;
const KV_TAG_PK: u8 = 1;
const KV_TAG_KEYSLOT: u8 = 2;
const KV_TAG_BLOCK: u8 = 3;

fn kv_key(prefix: &[u8], tag: u8, suffix: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(prefix.len() + 1 + suffix.len());
    k.extend_from_slice(prefix);
    k.push(tag);
    k.extend_from_slice(suffix);
    k
}

fn kv_block_key(prefix: &[u8], block: u64, slot: u8) -> Vec<u8> {
    let mut suffix = [0u8; 9];
    suffix[..8].copy_from_slice(&block.to_be_bytes());
    suffix[8] = slot;
    kv_key(prefix, KV_TAG_BLOCK, &suffix)
}

/// Adapter storing a bordercrypt container inside any [`KvStore`] under a
/// user-defined key `prefix`.
///
/// Key layout (all prefixed with `prefix`, ordered so contiguously read and
/// written entries are consecutive in lexicographical / prefix-sorted KV
/// stores):
/// * header: `prefix ‖ 0x00`
/// * slot public key: `prefix ‖ 0x01 ‖ slot` (consecutive across `0..n_slots`)
/// * slot keyslot: `prefix ‖ 0x02 ‖ slot` (consecutive across `0..n_slots`)
/// * block `(block_number, session_number)`: `prefix ‖ 0x03 ‖ block_be64 ‖ slot`
///   (consecutive across slots within each stripe and across consecutive
///   stripes, with metadata stripes 0 and 1 adjacent at the front)
///
/// Distinct containers sharing one KV store should use non-overlapping
/// prefixes (e.g. `b"vault-a/"` and `b"vault-b/"`). No shadow journal is used
/// in KV mode: crash atomicity and WAL durability are delegated to the
/// underlying [`KvStore`] via [`KvStore::atomic_batch_write`].
#[derive(Clone)]
pub struct KvStorage<K> {
    kv: K,
    prefix: Vec<u8>,
}

impl<K> KvStorage<K> {
    /// Wrap `kv` and namespace all container entries under `prefix`.
    pub fn new(kv: K, prefix: impl Into<Vec<u8>>) -> Self {
        Self {
            kv,
            prefix: prefix.into(),
        }
    }

    /// Configured key prefix.
    #[must_use]
    pub fn prefix(&self) -> &[u8] {
        &self.prefix
    }

    /// Recover the wrapped KV store.
    pub fn into_inner(self) -> K {
        self.kv
    }

    /// Borrow the wrapped KV store.
    pub fn get_ref(&self) -> &K {
        &self.kv
    }

    /// Mutably borrow the wrapped KV store.
    pub fn get_mut(&mut self) -> &mut K {
        &mut self.kv
    }

    /// Key for the container header (`prefix ‖ 0x00`).
    #[must_use]
    pub fn header_key(&self) -> Vec<u8> {
        kv_key(&self.prefix, KV_TAG_HEADER, &[])
    }

    /// Key for slot `slot`'s public key (`prefix ‖ 0x01 ‖ slot`).
    #[must_use]
    pub fn pk_key(&self, slot: u8) -> Vec<u8> {
        kv_key(&self.prefix, KV_TAG_PK, &[slot])
    }

    /// Key for slot `slot`'s keyslot (`prefix ‖ 0x02 ‖ slot`).
    #[must_use]
    pub fn keyslot_key(&self, slot: u8) -> Vec<u8> {
        kv_key(&self.prefix, KV_TAG_KEYSLOT, &[slot])
    }

    /// Key for block `(block, slot)` (`prefix ‖ 0x03 ‖ block_be64 ‖ slot`).
    #[must_use]
    pub fn block_key(&self, block: u64, slot: u8) -> Vec<u8> {
        kv_block_key(&self.prefix, block, slot)
    }
}

// ---------------------------------------------------------------------------
// Unified container backend (sealed; implemented by continuous & KV stores)
// ---------------------------------------------------------------------------

/// A logical write targeting one container entity or contiguous stripe span.
pub(crate) enum WriteOp<'a> {
    Pk { slot: u8, bytes: &'a [u8] },
    Keyslot { slot: u8, bytes: &'a [u8] },
    Stripes { first: u64, data: &'a [u8] },
}

pub(crate) enum BackendRef<'a> {
    Flat(&'a mut dyn Storage),
    Kv {
        kv: &'a mut dyn KvStore,
        prefix: &'a [u8],
    },
}

fn flat_range<'a>(header: &Header, op: &WriteOp<'a>) -> (u64, &'a [u8]) {
    match *op {
        WriteOp::Pk { slot, bytes } => (header.pk_offset(slot), bytes),
        WriteOp::Keyslot { slot, bytes } => (header.keyslot_offset(slot), bytes),
        WriteOp::Stripes { first, data } => (header.stripe_offset(first), data),
    }
}

fn kv_batch_read(kv: &mut dyn KvStore, keys: &[&[u8]]) -> Result<Vec<Option<Vec<u8>>>> {
    let vals = kv.atomic_batch_read(keys)?;
    if vals.len() != keys.len() {
        return Err(Error::Storage(
            "KV atomic_batch_read returned wrong entry count".into(),
        ));
    }
    Ok(vals)
}

fn kv_batch_read_exact(
    kv: &mut dyn KvStore,
    keys: &[&[u8]],
    expected_lens: &[usize],
) -> Result<Vec<Vec<u8>>> {
    debug_assert_eq!(keys.len(), expected_lens.len());
    let vals = kv_batch_read(kv, keys)?;
    let mut out = Vec::with_capacity(vals.len());
    for (val, &want) in vals.into_iter().zip(expected_lens) {
        match val {
            Some(v) if v.len() == want => out.push(v),
            Some(_) => return Err(Error::Storage("KV entry has unexpected length".into())),
            None => return Err(Error::Storage("missing KV entry".into())),
        }
    }
    Ok(out)
}

fn kv_get_exact(kv: &mut dyn KvStore, key: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    Ok(kv_batch_read_exact(kv, &[key], &[expected_len])?
        .pop()
        .unwrap())
}

fn kv_push_op<'a>(prefix: &[u8], n: usize, op: &WriteOp<'a>, out: &mut Vec<(Vec<u8>, &'a [u8])>) {
    match *op {
        WriteOp::Pk { slot, bytes } => out.push((kv_key(prefix, KV_TAG_PK, &[slot]), bytes)),
        WriteOp::Keyslot { slot, bytes } => {
            out.push((kv_key(prefix, KV_TAG_KEYSLOT, &[slot]), bytes));
        }
        WriteOp::Stripes { first, data } => {
            debug_assert_eq!(data.len() % (n * BLOCK_SIZE), 0);
            for (i, chunk) in data.as_chunks::<BLOCK_SIZE>().0.iter().enumerate() {
                let stripe = first + (i / n) as u64;
                let slot = (i % n) as u8;
                out.push((kv_block_key(prefix, stripe, slot), chunk));
            }
        }
    }
}

fn kv_write_ops(kv: &mut dyn KvStore, prefix: &[u8], n: usize, ops: &[WriteOp<'_>]) -> Result<()> {
    let mut owned = Vec::new();
    for op in ops {
        kv_push_op(prefix, n, op, &mut owned);
    }
    // Canonical ascending key order: preserves sorted-insert locality in B-tree
    // and LSM stores and matches the flat journal's canonical range ordering.
    owned.sort_by(|a, b| a.0.cmp(&b.0));
    let refs: Vec<(&[u8], &[u8])> = owned.iter().map(|(k, v)| (k.as_slice(), *v)).collect();
    kv.atomic_batch_write(&refs)
}

pub(crate) mod sealed {
    use super::*;

    pub(crate) trait BackendOps {
        fn as_backend(&mut self) -> BackendRef<'_>;

        fn supports_journal(&mut self) -> bool {
            matches!(self.as_backend(), BackendRef::Flat(_))
        }

        fn is_empty_container(&mut self) -> Result<bool> {
            match self.as_backend() {
                BackendRef::Flat(s) => s.is_empty(),
                BackendRef::Kv { kv, prefix } => {
                    let k = kv_key(prefix, KV_TAG_HEADER, &[]);
                    Ok(kv_batch_read(kv, &[k.as_slice()])?[0].is_none())
                }
            }
        }

        fn init_container(&mut self, header: &Header) -> Result<()> {
            match self.as_backend() {
                BackendRef::Flat(s) => {
                    s.set_len(header.container_len())?;
                    journal::init_region(s, header)
                }
                BackendRef::Kv { .. } => Ok(()),
            }
        }

        fn prepare_grow(&mut self, grown: &Header) -> Result<()> {
            match self.as_backend() {
                BackendRef::Flat(s) => s.set_len(grown.container_len()),
                BackendRef::Kv { .. } => Ok(()),
            }
        }

        fn read_header(&mut self) -> Result<Header> {
            match self.as_backend() {
                BackendRef::Flat(s) => Header::read_from(s),
                BackendRef::Kv { kv, prefix } => {
                    let k = kv_key(prefix, KV_TAG_HEADER, &[]);
                    let Some(bytes) = kv_batch_read(kv, &[k.as_slice()])?.pop().unwrap() else {
                        return Err(Error::BadContainer);
                    };
                    let arr: [u8; HEADER_SIZE] =
                        bytes.try_into().map_err(|_| Error::BadContainer)?;
                    Header::from_bytes(&arr)
                }
            }
        }

        fn write_header(&mut self, header: &Header) -> Result<()> {
            match self.as_backend() {
                BackendRef::Flat(s) => header.write_to(s),
                BackendRef::Kv { kv, prefix } => {
                    let k = kv_key(prefix, KV_TAG_HEADER, &[]);
                    let bytes = header.to_bytes();
                    kv.atomic_batch_write(&[(k.as_slice(), &bytes)])
                }
            }
        }

        fn read_pk_bytes(&mut self, header: &Header, slot: u8) -> Result<Vec<u8>> {
            match self.as_backend() {
                BackendRef::Flat(s) => {
                    let mut buf = vec![0u8; PQ_PK_BYTES];
                    s.read_at(header.pk_offset(slot), &mut buf)?;
                    Ok(buf)
                }
                BackendRef::Kv { kv, prefix } => {
                    kv_get_exact(kv, &kv_key(prefix, KV_TAG_PK, &[slot]), PQ_PK_BYTES)
                }
            }
        }

        fn read_all_pk_bytes(&mut self, header: &Header) -> Result<Vec<Vec<u8>>> {
            let n = usize::from(header.n_slots);
            match self.as_backend() {
                BackendRef::Flat(s) => {
                    let mut all = vec![0u8; n * PQ_PK_BYTES];
                    s.read_at(header.pk_offset(0), &mut all)?;
                    Ok(all
                        .as_chunks::<PQ_PK_BYTES>()
                        .0
                        .iter()
                        .map(|c| c.to_vec())
                        .collect())
                }
                BackendRef::Kv { kv, prefix } => {
                    let keys: Vec<Vec<u8>> = (0..header.n_slots)
                        .map(|slot| kv_key(prefix, KV_TAG_PK, &[slot]))
                        .collect();
                    let refs: Vec<&[u8]> = keys.iter().map(Vec::as_slice).collect();
                    let lens = vec![PQ_PK_BYTES; n];
                    kv_batch_read_exact(kv, &refs, &lens)
                }
            }
        }

        fn read_keyslot_and_pk(
            &mut self,
            header: &Header,
            slot: u8,
        ) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
            match self.as_backend() {
                BackendRef::Flat(s) => {
                    let mut ks = Zeroizing::new(vec![0u8; KEYSLOT_SIZE]);
                    s.read_at(header.keyslot_offset(slot), &mut ks)?;
                    let mut pk = vec![0u8; PQ_PK_BYTES];
                    s.read_at(header.pk_offset(slot), &mut pk)?;
                    Ok((ks, pk))
                }
                BackendRef::Kv { kv, prefix } => {
                    let k_pk = kv_key(prefix, KV_TAG_PK, &[slot]);
                    let k_ks = kv_key(prefix, KV_TAG_KEYSLOT, &[slot]);
                    let mut vals = kv_batch_read_exact(
                        kv,
                        &[k_pk.as_slice(), k_ks.as_slice()],
                        &[PQ_PK_BYTES, KEYSLOT_SIZE],
                    )?;
                    let ks = Zeroizing::new(vals.pop().unwrap());
                    let pk = vals.pop().unwrap();
                    Ok((ks, pk))
                }
            }
        }

        fn read_stripe_ranges(
            &mut self,
            header: &Header,
            ranges: &[(u64, u64)],
        ) -> Result<Vec<Vec<u8>>> {
            let n = usize::from(header.n_slots);
            match self.as_backend() {
                BackendRef::Flat(s) => {
                    let mut out = Vec::with_capacity(ranges.len());
                    for &(first, count) in ranges {
                        let mut span = vec![0u8; count as usize * n * BLOCK_SIZE];
                        s.read_at(header.stripe_offset(first), &mut span)?;
                        out.push(span);
                    }
                    Ok(out)
                }
                BackendRef::Kv { kv, prefix } => {
                    // Request ranges in ascending stripe order so the key batch
                    // is strictly sorted for B-tree / LSM locality, then scatter
                    // spans back to the caller's range order.
                    let mut order: Vec<usize> = (0..ranges.len()).collect();
                    order.sort_by_key(|&r| ranges[r].0);

                    let total_blocks: usize = ranges.iter().map(|&(_, c)| c as usize * n).sum();
                    let mut keys = Vec::with_capacity(total_blocks);
                    for &r in &order {
                        let (first, count) = ranges[r];
                        for i in 0..count {
                            for slot in 0..header.n_slots {
                                keys.push(kv_block_key(prefix, first + i, slot));
                            }
                        }
                    }
                    let refs: Vec<&[u8]> = keys.iter().map(Vec::as_slice).collect();
                    let lens = vec![BLOCK_SIZE; total_blocks];
                    let vals = kv_batch_read_exact(kv, &refs, &lens)?;

                    let mut out = vec![Vec::new(); ranges.len()];
                    let mut cursor = 0usize;
                    for &r in &order {
                        let count = ranges[r].1 as usize;
                        let mut span = vec![0u8; count * n * BLOCK_SIZE];
                        for idx in 0..(count * n) {
                            span[idx * BLOCK_SIZE..(idx + 1) * BLOCK_SIZE]
                                .copy_from_slice(&vals[cursor]);
                            cursor += 1;
                        }
                        out[r] = span;
                    }
                    Ok(out)
                }
            }
        }

        fn read_stripes(&mut self, header: &Header, first: u64, count: u64) -> Result<Vec<u8>> {
            Ok(self
                .read_stripe_ranges(header, &[(first, count)])?
                .pop()
                .unwrap())
        }

        fn write_uncommitted_batch(&mut self, header: &Header, ops: &[WriteOp<'_>]) -> Result<()> {
            match self.as_backend() {
                BackendRef::Flat(s) => {
                    for op in ops {
                        let (off, data) = flat_range(header, op);
                        s.write_at(off, data)?;
                    }
                    Ok(())
                }
                BackendRef::Kv { kv, prefix } => {
                    kv_write_ops(kv, prefix, usize::from(header.n_slots), ops)
                }
            }
        }

        fn commit_batch(
            &mut self,
            header: &Header,
            ops: &[WriteOp<'_>],
            finalize: bool,
        ) -> Result<()> {
            match self.as_backend() {
                BackendRef::Flat(s) => {
                    let ranges: Vec<(u64, &[u8])> =
                        ops.iter().map(|op| flat_range(header, op)).collect();
                    journal::commit_batch(s, header, &ranges, finalize)
                }
                BackendRef::Kv { kv, prefix } => {
                    kv_write_ops(kv, prefix, usize::from(header.n_slots), ops)
                }
            }
        }

        fn recover(&mut self, header: &Header) -> Result<()> {
            match self.as_backend() {
                BackendRef::Flat(s) => journal::recover(s, header),
                BackendRef::Kv { .. } => Ok(()),
            }
        }

        fn flush_store(&mut self) -> Result<()> {
            match self.as_backend() {
                BackendRef::Flat(s) => s.flush(),
                // Every KvStore::atomic_batch_write is durable on return.
                BackendRef::Kv { .. } => Ok(()),
            }
        }
    }
}

/// Unified storage backend accepted by all bordercrypt container and session
/// operations.
///
/// This trait is sealed: implement [`Storage`] (and wrap custom types with
/// [`FlatStorage::new`]) for continuous byte stores, or implement [`KvStore`]
/// and wrap with [`KvStorage::new`] for key-value stores. Built-in byte stores
/// ([`std::fs::File`], [`MemoryStorage`], [`StdIoStorage`]) implement
/// `Backend` directly.
#[allow(private_bounds)]
pub trait Backend: sealed::BackendOps {}

impl<B: Backend + ?Sized> sealed::BackendOps for &mut B {
    fn as_backend(&mut self) -> BackendRef<'_> {
        (**self).as_backend()
    }
}
impl<B: Backend + ?Sized> Backend for &mut B {}

impl sealed::BackendOps for std::fs::File {
    fn as_backend(&mut self) -> BackendRef<'_> {
        BackendRef::Flat(self)
    }
}
impl Backend for std::fs::File {}

impl sealed::BackendOps for MemoryStorage {
    fn as_backend(&mut self) -> BackendRef<'_> {
        BackendRef::Flat(self)
    }
}
impl Backend for MemoryStorage {}

impl<T: std::io::Read + std::io::Write + std::io::Seek> sealed::BackendOps for StdIoStorage<T> {
    fn as_backend(&mut self) -> BackendRef<'_> {
        BackendRef::Flat(self)
    }
}
impl<T: std::io::Read + std::io::Write + std::io::Seek> Backend for StdIoStorage<T> {}

impl<S: Storage> sealed::BackendOps for FlatStorage<S> {
    fn as_backend(&mut self) -> BackendRef<'_> {
        BackendRef::Flat(&mut self.inner)
    }
}
impl<S: Storage> Backend for FlatStorage<S> {}

impl<K: KvStore> sealed::BackendOps for KvStorage<K> {
    fn as_backend(&mut self) -> BackendRef<'_> {
        BackendRef::Kv {
            kv: &mut self.kv,
            prefix: &self.prefix,
        }
    }
}
impl<K: KvStore> Backend for KvStorage<K> {}
