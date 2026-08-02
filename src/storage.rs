//! The generic backing-store abstraction.
//!
//! bordercrypt makes **no assumption** about where bytes live. The caller supplies
//! any type implementing [`Storage`]: a file, a memory-mapped region, an IndexedDB
//! shim (wasm), a raw partition (for a VeraCrypt-style volume), a network block
//! device, etc. All bordercrypt operations are expressed as positional byte reads
//! and writes against this trait.
//!
//! Three ready-made implementations are provided, all in std, none
//! platform-specific:
//! * [`std::fs::File`] implements [`Storage`] directly — the on-disk backend.
//!   Its `flush` calls [`File::sync_data`](std::fs::File::sync_data), so
//!   bordercrypt's durability promise holds through OS crashes and power loss.
//! * [`MemoryStorage`] — an in-RAM `Vec<u8>` store (tests, wasm scratch,
//!   ramdisks, or staging an image that the caller persists itself).
//! * [`StdIoStorage`] — a generic adapter for any `std::io::Read + Write + Seek`.
//!   **Durability caveat:** its `flush` maps to [`std::io::Write::flush`], which
//!   for a plain `File` does *not* reach the disk platter. Use `File` directly
//!   as a `Storage` when you need real durability; use `StdIoStorage` for
//!   cursors, custom channels, and other I/O objects.
//!
//! Durability is ultimately the implementation's responsibility: bordercrypt
//! guarantees it *issues* every byte of a mutating operation (and calls
//! [`Storage::flush`]) before the call returns, so that a crash or power loss
//! after a successful call cannot lose the just-written data — provided the
//! `Storage` implementation makes `flush` durable.
//!
//! `Storage` is also implemented for `&mut S` where `S: Storage`, so stores can
//! be passed through by reference.

use crate::error::{Error, Result};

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
/// bordercrypt mutating operation is durable on disk before it returns —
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
