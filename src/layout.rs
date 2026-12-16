//! On-disk container layout.
//!
//! Everything lives in **one** backing store, deterministically addressed:
//!
//! ```text
//! offset 0        ┌──────────────────────────────────────────────┐
//!                 │ header (64 B): magic, version, n_slots,      │
//!                 │ flags, growth chunk, n_stripes, public salt  │
//!                 ├──────────────────────────────────────────────┤
//! PK region       │ pk[0] … pk[n-1]      (65 537 B each, cleartext,│
//!                 │                       immutable after format)│
//!                 ├──────────────────────────────────────────────┤
//! keyslot region  │ ks[0] … ks[n-1]      (32 833 B each: nonce ‖ │
//!                 │  AEAD-wrapped sk ‖ root key; random if dummy)│
//!                 ├──── padding to 64 KiB alignment ─────────────┤
//! JOURNAL         │ descriptor block (64 KiB; 128 B used)        │
//!                 │ shadow area (MAX_IO_STRIPES × n × 64 KiB)    │
//!                 ├──────────────────────────────────────────────┤
//! DATA_OFFSET     │ stripe 0: blk(s0) blk(s1) … blk(s{n-1})      │
//!                 │ stripe 1: blk(s0) blk(s1) … blk(s{n-1})      │
//!                 │   …                                          │
//!                 │ stripe T-1: …                                │
//!                 └──────────────────────────────────────────────┘
//! ```
//!
//! A **stripe** is one logical block index across all `n` slots; it is
//! *contiguous* on disk so a symmetric stripe rewrite is a single sequential
//! write. Every slot therefore always occupies exactly `T` blocks (identical
//! sizes by construction, with no per-slot metadata that could differ.
//!
//! The **journal** makes every multi-block mutation power-loss atomic (see
//! [`crate::journal`]): new bytes are committed to the shadow area first,
//! sealed by the descriptor, and only then written to their home location;
//! recovery replays the last committed operation idempotently. The journal
//! sits *before* the data region so growth (which appends stripes at the
//! container end) never moves it.

use crate::crypto::{
    AEAD_NONCE_SIZE, AEAD_TAG_SIZE, BLOCK_SIZE, PQ_PK_BYTES, PQ_SK_BYTES, ROOT_KEY_SIZE,
};
use crate::error::{Error, Result};
use crate::storage::Storage;

/// Container magic bytes.
pub const MAGIC: [u8; 8] = *b"bordrcpt";
/// Container format version (3: shadow journal, keyslot-bound public keys,
/// versioned pq-rerand v1.0 keys).
pub const VERSION: u16 = 3;
/// Serialized header size (fixed).
pub const HEADER_SIZE: usize = 64;
/// Container salt length (public, random per container; used as the KDF salt
/// by this crate and available to callers for their external password KDF).
pub const SALT_SIZE: usize = 32;

/// Stripes reserved at the start of the data region for session metadata.
/// Blocks 0 and 1 of every session hold a ping-pong replicated
/// `(sequence, total_length)` record so that a torn metadata write can never
/// brick a session. Application data starts at logical block
/// `META_STRIPES`.
pub const META_STRIPES: u64 = 2;

/// Size of one keyslot: nonce ‖ AEAD(wrap_key, sk_bytes ‖ root_key) ‖ tag.
pub const KEYSLOT_SIZE: usize = AEAD_NONCE_SIZE + PQ_SK_BYTES + ROOT_KEY_SIZE + AEAD_TAG_SIZE; // 32 833

/// Maximum stripes per backing-store I/O batch. Bounds peak buffer memory
/// (and the journal shadow area) at `MAX_IO_STRIPES × n_slots × 64 KiB`
/// (e.g. 4 MiB for 8 slots) while keeping large accesses down to a handful
/// of contiguous I/O calls.
pub const MAX_IO_STRIPES: u64 = 8;

/// Serialized journal descriptor size (fits in one 512 B disk sector, whose
/// write is assumed atomic, the standard sector-atomicity assumption).
pub const JOURNAL_DESC_SIZE: usize = 128;

/// Header flag bits (stored in byte 11 of the serialized header).
/// Bit 0: growable container. Bit 1: shadow journal disabled (0 = journaled,
/// matching existing v3 containers).
const FLAG_GROWABLE: u8 = 1 << 0;
const FLAG_UNJOURNALED: u8 = 1 << 1;

/// Parsed container header. `n_stripes` is the only field that ever mutates
/// (and only in growable containers).
#[derive(Clone, Debug)]
pub struct Header {
    /// Number of session slots (fixed at format time).
    pub n_slots: u8,
    /// Whether the data region may grow beyond the formatted capacity.
    pub growable: bool,
    /// Whether mutations commit through the on-disk shadow journal. Always
    /// `false` for backends without a shadow journal (such as KV stores).
    pub journaled: bool,
    /// Stripes added per growth event (amortizes growth, coarsens the size signal).
    pub growth_chunk: u16,
    /// Current number of stripes (per-slot capacity in blocks).
    pub n_stripes: u64,
    /// Public per-container random salt: the HKDF salt for every key
    /// derivation in this crate, and available to callers (via
    /// [`crate::container_info`]) for their external password KDF.
    pub salt: [u8; SALT_SIZE],
}

impl Header {
    /// Serialize to the fixed `HEADER_SIZE` byte representation.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HEADER_SIZE] {
        let mut buf = [0u8; HEADER_SIZE];
        buf[0..8].copy_from_slice(&MAGIC);
        buf[8..10].copy_from_slice(&VERSION.to_be_bytes());
        buf[10] = self.n_slots;
        let mut flags = 0u8;
        if self.growable {
            flags |= FLAG_GROWABLE;
        }
        if !self.journaled {
            flags |= FLAG_UNJOURNALED;
        }
        buf[11] = flags;
        buf[12..14].copy_from_slice(&self.growth_chunk.to_be_bytes());
        // buf[14..16] reserved
        buf[16..24].copy_from_slice(&self.n_stripes.to_be_bytes());
        buf[24..24 + SALT_SIZE].copy_from_slice(&self.salt);
        buf
    }

    /// Parse and validate a header.
    ///
    /// Validation establishes the invariants the rest of the crate relies on
    /// for **untrusted input** (a container image is attacker-supplied data):
    /// `n_slots ≥ 2`, `n_stripes ≥ META_STRIPES + 1` (metadata plus at least
    /// one data stripe), and all offset arithmetic up to
    /// [`container_len`](Header::container_len) is overflow-free. After a
    /// successful parse, the plain (unchecked) offset helpers below are safe.
    pub fn from_bytes(buf: &[u8; HEADER_SIZE]) -> Result<Self> {
        if buf[0..8] != MAGIC {
            return Err(Error::BadContainer);
        }
        let version = u16::from_be_bytes([buf[8], buf[9]]);
        if version != VERSION {
            return Err(Error::BadContainer);
        }
        let n_slots = buf[10];
        if n_slots < 2 {
            return Err(Error::BadContainer);
        }
        let flags = buf[11];
        if flags & !(FLAG_GROWABLE | FLAG_UNJOURNALED) != 0 {
            return Err(Error::BadContainer);
        }
        let growable = (flags & FLAG_GROWABLE) != 0;
        let journaled = (flags & FLAG_UNJOURNALED) == 0;
        let growth_chunk = u16::from_be_bytes([buf[12], buf[13]]);
        let n_stripes = u64::from_be_bytes(buf[16..24].try_into().unwrap());
        let mut salt = [0u8; SALT_SIZE];
        salt.copy_from_slice(&buf[24..24 + SALT_SIZE]);
        let header = Header {
            n_slots,
            growable,
            journaled,
            growth_chunk,
            n_stripes,
            salt,
        };
        if n_stripes <= META_STRIPES || header.checked_container_len().is_none() {
            return Err(Error::BadContainer);
        }
        Ok(header)
    }

    /// Read + parse the header from a store.
    pub fn read_from<S: Storage + ?Sized>(store: &mut S) -> Result<Self> {
        if store.len()? < HEADER_SIZE as u64 {
            return Err(Error::BadContainer);
        }
        let mut buf = [0u8; HEADER_SIZE];
        store.read_at(0, &mut buf)?;
        Self::from_bytes(&buf)
    }

    /// Write the header to a store.
    pub fn write_to<S: Storage + ?Sized>(&self, store: &mut S) -> Result<()> {
        store.write_at(0, &self.to_bytes())
    }

    // ---- offsets -------------------------------------------------------

    /// Offset of slot `i`'s cleartext public key.
    #[must_use]
    pub fn pk_offset(&self, slot: u8) -> u64 {
        HEADER_SIZE as u64 + u64::from(slot) * PQ_PK_BYTES as u64
    }

    /// Offset of slot `i`'s keyslot.
    #[must_use]
    pub fn keyslot_offset(&self, slot: u8) -> u64 {
        HEADER_SIZE as u64
            + u64::from(self.n_slots) * PQ_PK_BYTES as u64
            + u64::from(slot) * KEYSLOT_SIZE as u64
    }

    /// Start of the block-aligned journal region (descriptor block, then
    /// shadow area).
    #[must_use]
    pub fn journal_offset(&self) -> u64 {
        let end = HEADER_SIZE as u64
            + u64::from(self.n_slots) * (PQ_PK_BYTES as u64 + KEYSLOT_SIZE as u64);
        end.div_ceil(BLOCK_SIZE as u64) * BLOCK_SIZE as u64
    }

    /// Offset of the journal descriptor (one reserved block; only the first
    /// [`JOURNAL_DESC_SIZE`] bytes are used).
    #[must_use]
    pub fn journal_desc_offset(&self) -> u64 {
        self.journal_offset()
    }

    /// Offset of the journal shadow area.
    #[must_use]
    pub fn journal_shadow_offset(&self) -> u64 {
        self.journal_offset() + BLOCK_SIZE as u64
    }

    /// Capacity of the journal shadow area in bytes (one maximal I/O span,
    /// or `0` when journaling is disabled).
    #[must_use]
    pub fn journal_shadow_capacity(&self) -> u64 {
        if self.journaled {
            MAX_IO_STRIPES * u64::from(self.n_slots) * BLOCK_SIZE as u64
        } else {
            0
        }
    }

    /// Start of the block-aligned data region (right after the journal when
    /// journaled, or right after the keyslot padding when unjournaled).
    #[must_use]
    pub fn data_offset(&self) -> u64 {
        if self.journaled {
            self.journal_shadow_offset() + self.journal_shadow_capacity()
        } else {
            self.journal_offset()
        }
    }

    /// Offset of the (contiguous) stripe `b`.
    #[must_use]
    pub fn stripe_offset(&self, stripe: u64) -> u64 {
        self.data_offset() + stripe * u64::from(self.n_slots) * BLOCK_SIZE as u64
    }

    /// Offset of the block belonging to `slot` inside stripe `b`.
    #[must_use]
    pub fn block_offset(&self, slot: u8, stripe: u64) -> u64 {
        self.stripe_offset(stripe) + u64::from(slot) * BLOCK_SIZE as u64
    }

    /// Total container size in bytes for the current stripe count.
    #[must_use]
    pub fn container_len(&self) -> u64 {
        self.stripe_offset(self.n_stripes)
    }

    /// Overflow-checked total container size. `None` if the geometry does not
    /// fit in `u64`. Used to validate untrusted headers and growth targets;
    /// once it returns `Some`, every offset helper on this header is
    /// overflow-free (all block/stripe offsets are bounded by the result).
    #[must_use]
    pub fn checked_container_len(&self) -> Option<u64> {
        let stripe_bytes = u64::from(self.n_slots).checked_mul(BLOCK_SIZE as u64)?;
        self.n_stripes
            .checked_mul(stripe_bytes)?
            .checked_add(self.data_offset())
    }

    /// Validate a slot index.
    pub fn check_slot(&self, slot: u8) -> Result<()> {
        if slot < self.n_slots {
            Ok(())
        } else {
            Err(Error::BadSlot)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_header() -> Header {
        Header {
            n_slots: 4,
            growable: false,
            journaled: true,
            growth_chunk: 16,
            n_stripes: 10,
            salt: [7u8; SALT_SIZE],
        }
    }

    #[test]
    fn header_roundtrip() {
        for growable in [false, true] {
            for journaled in [false, true] {
                let mut h = valid_header();
                h.growable = growable;
                h.journaled = journaled;
                let bytes = h.to_bytes();
                let expected_flags = u8::from(growable) | (u8::from(!journaled) << 1);
                assert_eq!(bytes[11], expected_flags);
                let parsed = Header::from_bytes(&bytes).unwrap();
                assert_eq!(parsed.n_slots, h.n_slots);
                assert_eq!(parsed.growable, growable);
                assert_eq!(parsed.journaled, journaled);
                assert_eq!(parsed.growth_chunk, h.growth_chunk);
                assert_eq!(parsed.n_stripes, h.n_stripes);
                assert_eq!(parsed.salt, h.salt);
            }
        }
        // Unjournaled containers omit the journal region entirely.
        let j = valid_header();
        let mut u = valid_header();
        u.journaled = false;
        assert_eq!(u.journal_shadow_capacity(), 0);
        assert_eq!(u.data_offset(), u.journal_offset());
        assert_eq!(
            j.container_len() - u.container_len(),
            BLOCK_SIZE as u64 + j.journal_shadow_capacity()
        );
    }

    #[test]
    fn header_rejects_hostile_fields() {
        // Bad magic.
        let mut buf = valid_header().to_bytes();
        buf[0] ^= 1;
        assert!(Header::from_bytes(&buf).is_err());

        // Unsupported version.
        let mut buf = valid_header().to_bytes();
        buf[9] = 99;
        assert!(Header::from_bytes(&buf).is_err());

        // n_slots < 2.
        for bad in [0u8, 1] {
            let mut h = valid_header();
            h.n_slots = bad;
            assert!(Header::from_bytes(&h.to_bytes()).is_err());
        }

        // Invalid flag bits (only bits 0 and 1 are defined).
        let mut buf = valid_header().to_bytes();
        buf[11] = 4;
        assert!(Header::from_bytes(&buf).is_err());

        // No data stripes.
        let mut h = valid_header();
        h.n_stripes = META_STRIPES;
        assert!(Header::from_bytes(&h.to_bytes()).is_err());

        // Geometry that overflows u64 offset arithmetic must be rejected at
        // parse time, not panic later in an offset computation.
        let mut h = valid_header();
        h.n_stripes = u64::MAX / 2;
        assert!(Header::from_bytes(&h.to_bytes()).is_err());
    }
}
