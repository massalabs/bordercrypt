//! Error types.

use core::fmt;

/// Result alias used throughout the crate.
pub type Result<T> = core::result::Result<T, Error>;

/// Errors returned by bordercrypt operations.
///
/// Authentication-style failures ([`Error::WrongSecret`], [`Error::Corrupted`])
/// are deliberately coarse: they carry no information about *why* verification
/// failed, so they cannot be used as a decryption oracle (a tampered block and
/// a wrong key produce the same error).
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The backing store returned an I/O error. The message is
    /// storage-implementation defined.
    Storage(String),
    /// The container header is missing, truncated, or not a bordercrypt
    /// container (or an unsupported version).
    BadContainer,
    /// The requested session slot index is out of range for this container.
    BadSlot,
    /// The supplied unlock secret did not open the requested slot — wrong
    /// secret, wrong domain, dummy slot, and corrupt keyslot are
    /// indistinguishable by design.
    WrongSecret,
    /// A block failed authenticated decryption: tampered, corrupted, or not
    /// part of the session's live data. (Coarse on purpose.)
    Corrupted,
    /// A read or write went past the session's capacity on a fixed-capacity
    /// container, or an offset computation overflowed.
    OutOfBounds,
    /// An argument was invalid (e.g. `n_slots < 2`, zero capacity, formatting
    /// a non-empty store).
    InvalidArgument(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Storage(m) => write!(f, "backing store error: {m}"),
            Error::BadContainer => write!(f, "not a valid bordercrypt container"),
            Error::BadSlot => write!(f, "session slot index out of range"),
            Error::WrongSecret => write!(f, "unlock failed (wrong secret, domain, or empty slot)"),
            Error::Corrupted => write!(f, "authenticated decryption failed"),
            Error::OutOfBounds => write!(f, "access beyond capacity or offset overflow"),
            Error::InvalidArgument(m) => write!(f, "invalid argument: {m}"),
        }
    }
}

impl std::error::Error for Error {}
