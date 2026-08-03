//! Container lifecycle and management operations.
//!
//! * [`format()`] — one-time creation of a container (all slots dummy).
//! * [`create_session`] / [`delete_session`] / [`change_secret`] — slot
//!   management. **These mutate a slot's keyslot (and public key) and are
//!   therefore *not* snapshot-deniable**: an adversary comparing images taken
//!   before and after can see that a management operation touched that slot.
//!   Perform them in private, never while under observation. Routine reads and
//!   writes through [`crate::session::Volume`] do not have this property.
//! * [`cover_tick`] — one unit of cover traffic (re-randomizes one uniformly
//!   random stripe). Schedule it from the application; the multi-snapshot
//!   deniability margin grows with the number of cover ticks between adversary
//!   snapshots (see the spec).
//!
//! # Secrets and domains
//!
//! The library never handles passwords. Callers pass:
//! * a **base domain separator** (`domain`) — an application-chosen constant
//!   (e.g. `b"com.example.myapp"`) mixed into every key derivation and AAD, and
//! * a per-session **unlock secret** — high-entropy bytes (≥ 32 recommended).
//!   If sessions are password-protected, derive the secret externally with a
//!   memory-hard KDF, e.g. `Argon2id(password, salt = container salt ‖ slot)`;
//!   the public container salt is available via [`container_info`].

use rand::{Rng, RngCore};
use zeroize::Zeroizing;

use pq_rerand::keygen::{PublicKey, SecretKey};

use crate::crypto::{
    self, aead_decrypt, aead_encrypt, block_aad, block_key, cover_block, cover_blocks_batch,
    decrypt_block, encrypt_block, keyslot_aad, keyslot_wrap_key, public_key_from_bytes,
    rerandomize_or_cover, secret_key_from_bytes, AEAD_NONCE_SIZE, BLOCK_SIZE, PLAINTEXT_SIZE,
    PQ_PK_BYTES, PQ_SK_BYTES, ROOT_KEY_SIZE,
};
use crate::error::{Error, Result};
use crate::journal;
use crate::layout::{Header, KEYSLOT_SIZE, MAX_IO_STRIPES, SALT_SIZE};
use crate::storage::Storage;

pub use crate::layout::META_STRIPES;

/// Shortest unlock secret the management API will accept. This is a
/// footgun guard, **not** a security parameter: callers are responsible for
/// supplying high-entropy secrets (≥ 32 bytes recommended; see the crate
/// docs on deriving them from passwords with a memory-hard KDF). Rejecting
/// trivially short secrets catches obvious integration mistakes (e.g. an
/// empty buffer) without imposing a policy on the format.
pub const MIN_SECRET_LEN: usize = 16;

fn check_secret(secret: &[u8]) -> Result<()> {
    if secret.len() < MIN_SECRET_LEN {
        return Err(Error::InvalidArgument(
            "unlock secret too short (see MIN_SECRET_LEN; derive high-entropy secrets externally)",
        ));
    }
    Ok(())
}

/// Options for [`format()`].
#[derive(Clone, Debug)]
pub struct FormatOptions {
    /// Number of session slots. All slots always occupy identical space; a
    /// larger value buys a larger deniability set at `n_slots`× write
    /// amplification. Typical: 4–8.
    pub n_slots: u8,
    /// Pre-allocated capacity, in data blocks per session
    /// (1 block = [`PLAINTEXT_SIZE`] = 15 840 usable bytes).
    pub capacity_blocks: u64,
    /// Allow the container to grow beyond the pre-allocated capacity. Growth
    /// changes the container size, which is observable across snapshots; a
    /// fixed-capacity container never changes size. See the spec.
    pub growable: bool,
    /// Data stripes added per growth event. Larger chunks amortize growth cost
    /// and coarsen the size signal. Ignored when `growable` is false.
    pub growth_chunk: u16,
}

impl FormatOptions {
    /// Sensible defaults: fixed capacity, growth chunk 16 (if growth is later
    /// enabled: ≈ 247 KiB of payload, `16 × n_slots × 64 KiB` on disk, per event).
    #[must_use]
    pub fn new(n_slots: u8, capacity_blocks: u64) -> Self {
        Self {
            n_slots,
            capacity_blocks,
            growable: false,
            growth_chunk: 16,
        }
    }

    /// Enable growth beyond the pre-allocated capacity.
    #[must_use]
    pub fn growable(mut self, growable: bool) -> Self {
        self.growable = growable;
        self
    }

    /// Set the growth chunk (data stripes per growth event).
    #[must_use]
    pub fn growth_chunk(mut self, stripes: u16) -> Self {
        self.growth_chunk = stripes;
        self
    }
}

/// Public information about an existing container (readable without secrets).
#[derive(Clone, Debug)]
pub struct ContainerInfo {
    /// Number of session slots.
    pub n_slots: u8,
    /// Whether the container may grow.
    pub growable: bool,
    /// Current per-session capacity in data blocks.
    pub capacity_blocks: u64,
    /// Current per-session capacity in payload bytes.
    pub capacity_bytes: u64,
    /// Current total container size in bytes.
    pub container_bytes: u64,
    /// The public per-container random salt. Feed it (e.g. together with the
    /// slot index) into your external password KDF so that equal passwords in
    /// different containers or slots yield unrelated unlock secrets.
    pub salt: [u8; SALT_SIZE],
}

/// Format a fresh container into an **empty** backing store.
///
/// Creates `n_slots` identical slots, each with a real public key and a dummy
/// (random) keyslot, and fills the whole data region with cover blocks — valid
/// ciphertexts of random messages. No slot is unlockable yet; activate slots
/// with [`create_session`].
///
/// Cost: `n_slots × (capacity_blocks + 2)` pq encryptions (parallelized across
/// cores) plus the corresponding writes; proportional to the pre-allocated size.
pub fn format<S: Storage>(store: &mut S, opts: &FormatOptions) -> Result<()> {
    if opts.n_slots < 2 {
        return Err(Error::InvalidArgument("n_slots must be at least 2"));
    }
    if opts.capacity_blocks == 0 {
        return Err(Error::InvalidArgument("capacity_blocks must be at least 1"));
    }
    if opts.growable && opts.growth_chunk == 0 {
        return Err(Error::InvalidArgument("growth_chunk must be at least 1"));
    }
    if !store.is_empty()? {
        return Err(Error::InvalidArgument(
            "refusing to format a non-empty store",
        ));
    }

    let mut salt = [0u8; SALT_SIZE];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    let header = Header {
        n_slots: opts.n_slots,
        growable: opts.growable,
        growth_chunk: opts.growth_chunk,
        n_stripes: opts
            .capacity_blocks
            .checked_add(META_STRIPES)
            .ok_or(Error::InvalidArgument("capacity_blocks too large"))?,
        salt,
    };
    if header.checked_container_len().is_none() {
        return Err(Error::InvalidArgument("capacity_blocks too large"));
    }
    header.write_to(store)?;

    // Per-slot key material: real public key, dummy keyslot, secret key
    // dropped. Direct (unjournaled) writes are fine throughout format: the
    // store holds no committed data yet, and a crash mid-format simply means
    // reformatting.
    let mut pks = Vec::with_capacity(usize::from(opts.n_slots));
    for slot in 0..opts.n_slots {
        let (pk, sk) = crypto::pq_keygen();
        store.write_at(header.pk_offset(slot), &pk.to_bytes())?;
        let mut ks = vec![0u8; KEYSLOT_SIZE];
        rand::rngs::OsRng.fill_bytes(&mut ks);
        store.write_at(header.keyslot_offset(slot), &ks)?;
        pks.push(pk);
        drop(sk);
    }

    journal::init_region(store, &header)?;
    fill_cover_range(store, &header, &pks, 0, header.n_stripes)?;
    store.set_len(header.container_len())?;
    store.flush()?;

    // Final step: one journaled cover tick. It exercises the full commit
    // path and leaves the journal in the same canonical clean state every
    // completed operation does — a freshly formatted container is
    // indistinguishable from one already in use.
    let stripe = rand::rngs::OsRng.gen_range(0..header.n_stripes);
    write_stripe(store, &header, &pks, stripe, None, true)
}

/// Read public information about a container.
pub fn container_info<S: Storage>(store: &mut S) -> Result<ContainerInfo> {
    let header = Header::read_from(store)?;
    let capacity_blocks = header.n_stripes.saturating_sub(META_STRIPES);
    Ok(ContainerInfo {
        n_slots: header.n_slots,
        growable: header.growable,
        capacity_blocks,
        capacity_bytes: capacity_blocks.saturating_mul(PLAINTEXT_SIZE as u64),
        container_bytes: header.container_len(),
        salt: header.salt,
    })
}

/// Activate slot `slot` with an unlock secret, creating an empty session.
///
/// **Warning (irreversible):** any session previously living in this slot
/// becomes permanently unrecoverable. This is fundamental, not a limitation
/// we can lift: deniability *requires* that the library cannot tell whether a
/// slot is already in use without its secret, so `create_session` cannot
/// refuse to overwrite a live slot. **The caller must track which slots it
/// owns** and never `create_session` over a slot it still needs. (An
/// application typically records the set of allocated slot indices in one of
/// its own sessions.)
///
/// `secret` must be at least [`MIN_SECRET_LEN`] bytes; supply a high-entropy
/// value (see the crate docs).
///
/// **Not snapshot-deniable**; see the module docs.
pub fn create_session<S: Storage>(
    store: &mut S,
    domain: &[u8],
    slot: u8,
    secret: &[u8],
) -> Result<()> {
    check_secret(secret)?;
    let header = Header::read_from(store)?;
    header.check_slot(slot)?;
    journal::recover(store, &header)?;

    // Fresh keypair for the slot: any previous secret key is gone forever.
    let (pk, sk) = crypto::pq_keygen();
    let root_key = random_root_key();

    // Crash-safe activation: publish the public key and the (freshly keyed)
    // metadata blocks — each a journaled, power-loss-atomic commit, deferring
    // their journal cleanup to the final commit — and only then write the
    // keyslot that makes the slot openable. The keyslot is the single commit
    // point: a crash before it lands leaves the slot indistinguishable from
    // an unused dummy (its metadata is unreadable without the keyslot),
    // never a half-activated session.
    journal::commit_batch(
        store,
        &header,
        &[(header.pk_offset(slot), &pk.to_bytes())],
        false,
    )?;
    let pks = read_all_pks(store, &header)?;
    for (meta_block, seq) in [(0u64, 1u64), (1u64, 0u64)] {
        let genuine = encrypt_meta_block(&header, domain, &pk, &root_key, slot, meta_block, seq, 0);
        write_stripe(
            store,
            &header,
            &pks,
            meta_block,
            Some((slot, &genuine)),
            false,
        )?;
    }
    write_wrapped_keyslot(store, &header, domain, slot, secret, &sk, &root_key)
}

/// Permanently destroy the session in `slot` (crypto-erase).
///
/// Requires the session's unlock secret as confirmation against accidental
/// destruction (note that raw store access always suffices to *corrupt* any
/// slot; availability under vandalism is out of scope). After deletion the
/// slot is a dummy again: its key material is replaced by a fresh keypair with
/// no surviving secret, so all previous content is cryptographically
/// unrecoverable.
///
/// **Not snapshot-deniable**; see the module docs.
pub fn delete_session<S: Storage>(
    store: &mut S,
    domain: &[u8],
    slot: u8,
    secret: &[u8],
) -> Result<()> {
    let header = Header::read_from(store)?;
    header.check_slot(slot)?;
    journal::recover(store, &header)?;
    // Verify ownership; the unlocked keys are dropped immediately.
    let _ = unlock_keyslot(store, &header, domain, slot, secret)?;

    let (pk, sk) = crypto::pq_keygen();
    drop(sk); // nobody ever learns this secret key
    journal::commit_batch(
        store,
        &header,
        &[(header.pk_offset(slot), &pk.to_bytes())],
        false,
    )?;
    write_random_keyslot(store, &header, slot)
}

/// Re-wrap the key material of `slot` under a new unlock secret.
///
/// **Not snapshot-deniable**; see the module docs.
pub fn change_secret<S: Storage>(
    store: &mut S,
    domain: &[u8],
    slot: u8,
    old_secret: &[u8],
    new_secret: &[u8],
) -> Result<()> {
    check_secret(new_secret)?;
    let header = Header::read_from(store)?;
    header.check_slot(slot)?;
    journal::recover(store, &header)?;
    let (sk, root_key) = unlock_keyslot(store, &header, domain, slot, old_secret)?;
    // Journaled: a keyslot spans many sectors, and a torn rewrite would
    // otherwise brick the session (old wrap gone, new wrap incomplete).
    write_wrapped_keyslot(store, &header, domain, slot, new_secret, &sk, &root_key)
}

/// One unit of cover traffic, shaped like a genuine one-block **append**: it
/// re-randomizes one uniformly random *data* stripe **and** one metadata
/// stripe (the ping-pong length-record pair), committed atomically as a
/// single two-range journal commit — the same backing-store footprint and
/// stripe-touch pattern as an append.
///
/// # Why append-shaped, not one uniform stripe
///
/// A genuine append always rewrites its data stripe *and* a metadata stripe
/// (\[0,1\]). If cover instead touched a single uniformly random stripe, the
/// two metadata stripes would see cover at rate `~2λ/T` while appends drive
/// them at the full hidden rate — so a coerced session-key holder comparing
/// two snapshots (who can read per-stripe re-randomization *counts*, since the
/// noise flood cancels under subtraction) could isolate hidden appends from
/// the metadata stripes alone, a cheap two-coordinate detector no realistic
/// uniform-cover budget can drown. Shaping cover like an append makes the
/// metadata stripes statistically indistinguishable between cover and genuine
/// activity (see the spec/paper's count-channel analysis). It roughly doubles
/// a tick's cost — the footprint of one append — which is the honest price.
pub fn cover_tick<S: Storage>(store: &mut S) -> Result<()> {
    let header = Header::read_from(store)?;
    journal::recover(store, &header)?;
    let pks = read_all_pks(store, &header)?;

    // One random data stripe (indices META_STRIPES..n_stripes) and one
    // metadata stripe (0 or 1), re-randomized and committed together.
    let data_stripe = rand::rngs::OsRng.gen_range(META_STRIPES..header.n_stripes);
    let meta_stripe = u64::from(rand::rngs::OsRng.gen_range(0..META_STRIPES as u32));
    let data_span = rerandomized_stripe(store, &header, &pks, data_stripe)?;
    let meta_span = rerandomized_stripe(store, &header, &pks, meta_stripe)?;
    journal::commit(
        store,
        &header,
        &[
            (header.stripe_offset(meta_stripe), &meta_span),
            (header.stripe_offset(data_stripe), &data_span),
        ],
    )
}

/// Read stripe `stripe` and return its bytes with every slot's block
/// re-randomized (or healed with fresh cover if unparsable). Does not write.
fn rerandomized_stripe<S: Storage>(
    store: &mut S,
    header: &Header,
    pks: &[PublicKey],
    stripe: u64,
) -> Result<Vec<u8>> {
    let n = usize::from(header.n_slots);
    let mut buf = vec![0u8; n * BLOCK_SIZE];
    store.read_at(header.stripe_offset(stripe), &mut buf)?;
    for (j, chunk) in buf.chunks_mut(BLOCK_SIZE).enumerate() {
        let fresh = rerandomize_or_cover(&pks[j], chunk);
        chunk.copy_from_slice(&fresh);
    }
    Ok(buf)
}

/// Re-randomize **every** stripe of the container (a full scrub pass).
///
/// After a scrub, every block of every slot has changed relative to any
/// earlier snapshot, so a subsequent snapshot's diff against that earlier
/// snapshot carries **zero** information about which stripes were genuinely
/// written in between — the changed-stripe side channel is closed for that
/// snapshot pair. Intended as an occasional, caller-triggered hardening pass
/// (e.g. before a border crossing), not a per-write obligation.
///
/// **The scrub event is itself visible.** Precisely because it is explicit
/// and caller-triggered (a full container pass is too expensive to run
/// automatically around every write), an adversary comparing two snapshots
/// sees an all-stripes-changed diff and can recognize it as a deliberate
/// whole-container pass. The diff carries no attribution or content
/// information, but a scrub run *only* right before a crossing may itself
/// arouse suspicion — much like a freshly wiped phone. Schedule scrubs as
/// routine maintenance (e.g. weekly, while charging) so a scrubbed interval
/// is unremarkable, or rely on steady [`cover_tick`] traffic instead.
///
/// Cost: `n_stripes × n_slots` re-randomizations and a full rewrite of the
/// data region, in journaled spans of [`MAX_IO_STRIPES`] stripes (two
/// flushes per span — intermediate spans defer the journal cleanup — plus
/// one terminal cleanup). Interrupting a scrub is *integrity*-safe (each span
/// commits atomically and only re-randomizes existing ciphertexts), but a
/// partial scrub does **not** give the advantage-zero guarantee — only a
/// completed scrub does. Rerun it to completion before relying on that
/// property.
pub fn scrub<S: Storage>(store: &mut S) -> Result<()> {
    let header = Header::read_from(store)?;
    journal::recover(store, &header)?;
    let pks = read_all_pks(store, &header)?;
    let n = usize::from(header.n_slots);
    let mut first = 0u64;
    while first < header.n_stripes {
        let count = MAX_IO_STRIPES.min(header.n_stripes - first);
        let off = header.stripe_offset(first);
        let mut span = vec![0u8; count as usize * n * BLOCK_SIZE];
        store.read_at(off, &mut span)?;
        for (j, chunk) in span.chunks_mut(BLOCK_SIZE).enumerate() {
            let fresh = rerandomize_or_cover(&pks[j % n], chunk);
            chunk.copy_from_slice(&fresh);
        }
        first += count;
        journal::commit_batch(store, &header, &[(off, &span)], first >= header.n_stripes)?;
    }
    Ok(())
}

/// Keyed pre-flight pass: like [`scrub`], but for every session whose secret
/// the caller supplies in `secrets` (as `(slot, secret)` pairs), each block
/// is **freshly re-encrypted** — new nonce, new noise-flood packet —
/// preserving its plaintext, instead of merely re-randomized. Every other
/// slot is re-randomized as in [`scrub`].
///
/// # Why this exists (a channel `scrub` cannot close)
///
/// A holder of a session's secret who images the container *twice* can
/// recover that session's decryption noise in both images; because the flood
/// packet is per-encryption it cancels under subtraction, exposing the number
/// of times each stripe was re-randomized between the two images (the
/// *rewrite-count* channel — see the spec/paper). Since a stripe rewrite
/// re-randomizes **all** slots, this reveals per-stripe rewrite *multiplicity*
/// (aggregate activity volume — never a hidden session's writer or content) to
/// a coerced decoy-key holder. Ordinary [`scrub`] does not remove it: adding
/// one re-randomization to every stripe shifts every count by one but leaves
/// their differences intact.
///
/// Fresh re-encryption breaks the additive noise chain: the post-pass noise is
/// an independent fresh sample, so subtracting the pre-pass noise no longer
/// isolates a re-randomization-count sum. When the caller supplies **all** live
/// sessions' secrets (the single-owner case), the result is distributed exactly
/// like a fresh [`format()`], closing both the changed-stripe and rewrite-count
/// channels for that snapshot pair.
///
/// Cost: like [`format()`], one genuine encryption per held block plus one
/// re-randomization per other block, in journaled spans (crash-integrity-safe
/// and retry-safe exactly as [`scrub`]; content is preserved, so an
/// interrupted pass leaves every session readable).
///
/// **This pass is itself visible** (all stripes change), with the same
/// behavioral caveat as [`scrub`]; schedule it as routine maintenance.
pub fn reset_scrub<S: Storage>(
    store: &mut S,
    domain: &[u8],
    secrets: &[(u8, &[u8])],
) -> Result<()> {
    let header = Header::read_from(store)?;
    journal::recover(store, &header)?;
    let pks = read_all_pks(store, &header)?;
    let n = usize::from(header.n_slots);

    // Unlock each held session up front (verifies ownership; keys drop at end).
    let mut held: Vec<Option<(SecretKey, Zeroizing<[u8; ROOT_KEY_SIZE]>)>> =
        (0..n).map(|_| None).collect();
    for &(slot, secret) in secrets {
        header.check_slot(slot)?;
        held[usize::from(slot)] = Some(unlock_keyslot(store, &header, domain, slot, secret)?);
    }

    let mut first = 0u64;
    while first < header.n_stripes {
        let count = MAX_IO_STRIPES.min(header.n_stripes - first);
        let off = header.stripe_offset(first);
        let mut span = vec![0u8; count as usize * n * BLOCK_SIZE];
        store.read_at(off, &mut span)?;
        for i in 0..count as usize {
            let b = first + i as u64;
            for j in 0..n {
                let seg = &mut span[(i * n + j) * BLOCK_SIZE..(i * n + j + 1) * BLOCK_SIZE];
                let fresh = match &held[j] {
                    // Held session: decrypt its genuine content and re-encrypt
                    // it fresh; blocks that are not genuine for this session
                    // (cover past its length) become fresh cover.
                    Some((sk, root)) => {
                        let slot = j as u8;
                        let key = block_key(domain, &header.salt, root, slot, b);
                        let aad = block_aad(domain, slot, b);
                        match decrypt_block(sk, &key, &aad, seg) {
                            Some(pt) => encrypt_block(&pks[j], &key, &aad, &pt),
                            None => cover_block(&pks[j]),
                        }
                    }
                    // Slot the caller does not hold: re-randomize (its count is
                    // unreadable to an adversary lacking the key anyway).
                    None => rerandomize_or_cover(&pks[j], seg),
                };
                seg.copy_from_slice(&fresh);
            }
        }
        first += count;
        journal::commit_batch(store, &header, &[(off, &span)], first >= header.n_stripes)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// crate-internal helpers (shared with `session`)
// ---------------------------------------------------------------------------

/// Serialize a metadata record and produce the genuine metadata block.
#[allow(clippy::too_many_arguments)]
pub(crate) fn encrypt_meta_block(
    header: &Header,
    domain: &[u8],
    pk: &PublicKey,
    root_key: &[u8; ROOT_KEY_SIZE],
    slot: u8,
    meta_block: u64,
    seq: u64,
    total_len: u64,
) -> Vec<u8> {
    let mut pt = Zeroizing::new(vec![0u8; PLAINTEXT_SIZE]);
    pt[0..8].copy_from_slice(&seq.to_be_bytes());
    pt[8..16].copy_from_slice(&total_len.to_be_bytes());
    let key = block_key(domain, &header.salt, root_key, slot, meta_block);
    encrypt_block(pk, &key, &block_aad(domain, slot, meta_block), &pt)
}

/// Read a slot's public key.
pub(crate) fn read_pk<S: Storage>(store: &mut S, header: &Header, slot: u8) -> Result<PublicKey> {
    let mut buf = vec![0u8; PQ_PK_BYTES];
    store.read_at(header.pk_offset(slot), &mut buf)?;
    public_key_from_bytes(&buf)
}

/// Read all slots' public keys (cached by `Volume` for stripe rewrites).
pub(crate) fn read_all_pks<S: Storage>(store: &mut S, header: &Header) -> Result<Vec<PublicKey>> {
    (0..header.n_slots)
        .map(|s| read_pk(store, header, s))
        .collect()
}

/// Overwrite a slot's keyslot with uniform randomness (dummy state).
/// Journaled: a keyslot spans many sectors and must never be left torn.
fn write_random_keyslot<S: Storage>(store: &mut S, header: &Header, slot: u8) -> Result<()> {
    let mut buf = vec![0u8; KEYSLOT_SIZE];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    journal::commit(store, header, &[(header.keyslot_offset(slot), &buf)])
}

/// Wrap `(sk ‖ root_key)` under the unlock secret and write the keyslot.
fn write_wrapped_keyslot<S: Storage>(
    store: &mut S,
    header: &Header,
    domain: &[u8],
    slot: u8,
    secret: &[u8],
    sk: &SecretKey,
    root_key: &[u8; ROOT_KEY_SIZE],
) -> Result<()> {
    let wrap_key = keyslot_wrap_key(domain, &header.salt, secret, slot);

    let mut pt = Zeroizing::new(Vec::with_capacity(PQ_SK_BYTES + ROOT_KEY_SIZE));
    pt.extend_from_slice(&sk.to_bytes());
    pt.extend_from_slice(root_key);

    let mut nonce = [0u8; AEAD_NONCE_SIZE];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let ct = aead_encrypt(&wrap_key, &nonce, &pt, &keyslot_aad(domain, slot));

    let mut buf = Vec::with_capacity(KEYSLOT_SIZE);
    buf.extend_from_slice(&nonce);
    buf.extend_from_slice(&ct);
    debug_assert_eq!(buf.len(), KEYSLOT_SIZE);
    journal::commit(store, header, &[(header.keyslot_offset(slot), &buf)])
}

/// Unlock a slot's keyslot, returning its secret key and root key. Fails with
/// a single generic [`Error::WrongSecret`] for wrong secret, wrong domain,
/// dummy slot, and corrupt keyslot alike (no oracle).
pub(crate) fn unlock_keyslot<S: Storage>(
    store: &mut S,
    header: &Header,
    domain: &[u8],
    slot: u8,
    secret: &[u8],
) -> Result<(SecretKey, Zeroizing<[u8; ROOT_KEY_SIZE]>)> {
    let mut buf = Zeroizing::new(vec![0u8; KEYSLOT_SIZE]);
    store.read_at(header.keyslot_offset(slot), &mut buf)?;

    let wrap_key = keyslot_wrap_key(domain, &header.salt, secret, slot);
    let nonce: &[u8; AEAD_NONCE_SIZE] = buf[..AEAD_NONCE_SIZE].try_into().unwrap();
    let pt = aead_decrypt(
        &wrap_key,
        nonce,
        &buf[AEAD_NONCE_SIZE..],
        &keyslot_aad(domain, slot),
    )
    .ok_or(Error::WrongSecret)?;
    if pt.len() != PQ_SK_BYTES + ROOT_KEY_SIZE {
        return Err(Error::WrongSecret);
    }
    let sk = secret_key_from_bytes(&pt[..PQ_SK_BYTES]).map_err(|_| Error::WrongSecret)?;
    let mut root = Zeroizing::new([0u8; ROOT_KEY_SIZE]);
    root.copy_from_slice(&pt[PQ_SK_BYTES..]);
    Ok((sk, root))
}

fn random_root_key() -> Zeroizing<[u8; ROOT_KEY_SIZE]> {
    let mut k = Zeroizing::new([0u8; ROOT_KEY_SIZE]);
    rand::rngs::OsRng.fill_bytes(k.as_mut());
    k
}

/// Rewrite one whole stripe symmetrically: one contiguous read, an in-memory
/// left-to-right pass over the `n_slots` blocks (genuine replacement for the
/// writer's slot, public re-randomization for every other slot, healing
/// unparsable regions with fresh cover), then one journaled commit
/// (cleanup deferred to a later commit in the same call iff `!finalize`).
/// Within a rewritten stripe, *which* slot wrote is cryptographically
/// hidden, and a power loss at any point either applies the whole stripe or
/// leaves the previous one intact (after recovery).
pub(crate) fn write_stripe<S: Storage>(
    store: &mut S,
    header: &Header,
    pks: &[PublicKey],
    stripe: u64,
    genuine: Option<(u8, &[u8])>,
    finalize: bool,
) -> Result<()> {
    debug_assert_eq!(pks.len(), usize::from(header.n_slots));
    if stripe >= header.n_stripes {
        return Err(Error::OutOfBounds);
    }
    let off = header.stripe_offset(stripe);
    let n = usize::from(header.n_slots);
    let mut buf = vec![0u8; n * BLOCK_SIZE];
    store.read_at(off, &mut buf)?;
    for (j, chunk) in buf.chunks_mut(BLOCK_SIZE).enumerate() {
        match genuine {
            Some((slot, block)) if usize::from(slot) == j => {
                debug_assert_eq!(block.len(), BLOCK_SIZE);
                chunk.copy_from_slice(block);
            }
            _ => {
                let fresh = rerandomize_or_cover(&pks[j], chunk);
                chunk.copy_from_slice(&fresh);
            }
        }
    }
    journal::commit_batch(store, header, &[(off, &buf)], finalize)
}

/// Fill stripes `[from, to)` with cover blocks for every slot (format /
/// growth). Parallelized per slot via the pq-rerand batch API, in
/// bounded-memory chunks.
pub(crate) fn fill_cover_range<S: Storage>(
    store: &mut S,
    header: &Header,
    pks: &[PublicKey],
    from: u64,
    to: u64,
) -> Result<()> {
    const CHUNK: u64 = 16;
    for (j, pk) in pks.iter().enumerate() {
        let mut b = from;
        while b < to {
            let count = CHUNK.min(to - b);
            let blocks = cover_blocks_batch(pk, count as usize);
            for (k, block) in blocks.iter().enumerate() {
                store.write_at(header.block_offset(j as u8, b + k as u64), block)?;
            }
            b += count;
        }
    }
    Ok(())
}

/// Grow the container by at least `needed` additional data stripes (rounded up
/// to the growth chunk). New capacity is filled with cover **and flushed**
/// before the header is updated, so a crash mid-growth leaves the old,
/// intact capacity in force. The fill itself is unjournaled (it targets
/// stripes past the committed capacity, invisible until the header lands);
/// the 64-byte header rewrite relies on single-sector write atomicity.
pub(crate) fn grow<S: Storage>(
    store: &mut S,
    header: &mut Header,
    pks: &[PublicKey],
    needed: u64,
) -> Result<()> {
    debug_assert!(header.growable);
    let add = needed.max(u64::from(header.growth_chunk));
    let old = header.n_stripes;
    let new = old.checked_add(add).ok_or(Error::OutOfBounds)?;
    let mut grown = header.clone();
    grown.n_stripes = new;
    let new_len = grown.checked_container_len().ok_or(Error::OutOfBounds)?;
    store.set_len(new_len)?;
    fill_cover_range(store, &grown, pks, old, new)?;
    // Make the cover fill durable before the header can claim the new
    // capacity; otherwise a crash could leave a header pointing at
    // unwritten stripes.
    store.flush()?;
    grown.write_to(store)?;
    store.flush()?;
    *header = grown;
    Ok(())
}
