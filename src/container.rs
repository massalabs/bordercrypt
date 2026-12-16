//! Container lifecycle and management operations.
//!
//! * [`format()`]: one-time creation of a container (all slots dummy).
//! * [`create_session`] / [`delete_session`] / [`change_secret`]: slot
//!   management. **These mutate a slot's keyslot (and public key) and are
//!   therefore *not* snapshot-deniable**: an adversary comparing images taken
//!   before and after can see that a management operation touched that slot.
//!   Perform them in private, never while under observation. Routine reads and
//!   writes through [`crate::session::Volume`] do not have this property.
//! * [`cover_tick`]: one unit of cover traffic (re-randomizes one uniformly
//!   random stripe). Schedule it from the application; the multi-snapshot
//!   deniability margin grows with the number of cover ticks between adversary
//!   snapshots (see the spec).
//!
//! # Secrets and domains
//!
//! The library never handles passwords. Callers pass:
//! * a **base domain separator** (`domain`): an application-chosen constant
//!   (e.g. `b"com.example.myapp"`) mixed into every key derivation and AAD, and
//! * a per-session **unlock secret**: high-entropy bytes (≥ 32 recommended).
//!   If sessions are password-protected, derive the secret externally with a
//!   memory-hard KDF, e.g. `Argon2id(password, salt = container salt ‖ slot)`;
//!   the public container salt is available via [`container_info`].

use zeroize::Zeroizing;

use pq_rerand::{PublicKey, SecretKey};

use crate::crypto::{
    self, aead_decrypt, aead_encrypt, block_aad, block_key, cover_block, cover_blocks_batch,
    decrypt_block, encrypt_block, keyslot_aad, keyslot_wrap_key, os_fill_bytes, os_random_range,
    public_key_from_bytes, rerandomize_or_cover, secret_key_from_bytes, AEAD_NONCE_SIZE,
    BLOCK_SIZE, PLAINTEXT_SIZE, PQ_SK_BYTES, ROOT_KEY_SIZE,
};
use crate::error::{Error, Result};
use crate::layout::{Header, KEYSLOT_SIZE, MAX_IO_STRIPES, SALT_SIZE};
use crate::storage::{Backend, WriteOp};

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
    /// Enable the built-in shadow journal on continuous byte storage (default:
    /// `true`). Disabling it omits the journal region and writes directly to
    /// home locations (fewer flushes and writes, no power-loss atomicity).
    /// Ignored on backends without a shadow journal (such as
    /// [`KvStorage`](crate::KvStorage)), which always record `journaled = false`.
    pub journaled: bool,
}

impl FormatOptions {
    /// Sensible defaults: fixed capacity, shadow journal enabled, growth chunk
    /// 16 (if growth is later enabled: ≈ 247 KiB of payload,
    /// `16 × n_slots × 64 KiB` on disk, per event).
    #[must_use]
    pub fn new(n_slots: u8, capacity_blocks: u64) -> Self {
        Self {
            n_slots,
            capacity_blocks,
            growable: false,
            growth_chunk: 16,
            journaled: true,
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

    /// Enable or disable the built-in shadow journal on continuous storage
    /// (default: `true`). Ignored by KV backends, which delegate atomicity to
    /// the underlying KV store.
    #[must_use]
    pub fn journaled(mut self, journaled: bool) -> Self {
        self.journaled = journaled;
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
    /// Whether the container uses the built-in shadow journal (`false` on
    /// unjournaled flat containers and on KV backends).
    pub journaled: bool,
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
/// (random) keyslot, and fills the whole data region with cover blocks (valid
/// ciphertexts of random messages. No slot is unlockable yet; activate slots
/// with [`create_session`].
///
/// Cost: `n_slots × (capacity_blocks + 2)` pq encryptions (parallelized across
/// cores) plus the corresponding writes; proportional to the pre-allocated size.
pub fn format<B: Backend>(store: &mut B, opts: &FormatOptions) -> Result<()> {
    if opts.n_slots < 2 {
        return Err(Error::InvalidArgument("n_slots must be at least 2"));
    }
    if opts.capacity_blocks == 0 {
        return Err(Error::InvalidArgument("capacity_blocks must be at least 1"));
    }
    if opts.growable && opts.growth_chunk == 0 {
        return Err(Error::InvalidArgument("growth_chunk must be at least 1"));
    }
    if !store.is_empty_container()? {
        return Err(Error::InvalidArgument(
            "refusing to format a non-empty store",
        ));
    }

    let mut salt = [0u8; SALT_SIZE];
    os_fill_bytes(&mut salt);
    let header = Header {
        n_slots: opts.n_slots,
        growable: opts.growable,
        journaled: opts.journaled && store.supports_journal(),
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
    store.init_container(&header)?;

    // Per-slot key material: real public key, dummy keyslot, secret key
    // dropped. Direct (unjournaled) writes are fine throughout format: the
    // store holds no committed data yet, and a crash mid-format simply means
    // reformatting.
    let n = usize::from(opts.n_slots);
    let mut pks = Vec::with_capacity(n);
    let mut pk_bytes = Vec::with_capacity(n);
    let mut keyslots = Vec::with_capacity(n);
    for _ in 0..n {
        let (pk, sk) = crypto::pq_keygen();
        pk_bytes.push(pk.to_bytes());
        let mut ks = vec![0u8; KEYSLOT_SIZE];
        os_fill_bytes(&mut ks);
        keyslots.push(ks);
        pks.push(pk);
        drop(sk);
    }
    let mut meta_ops = Vec::with_capacity(2 * n);
    for (slot, bytes) in pk_bytes.iter().enumerate() {
        meta_ops.push(WriteOp::Pk {
            slot: slot as u8,
            bytes,
        });
    }
    for (slot, bytes) in keyslots.iter().enumerate() {
        meta_ops.push(WriteOp::Keyslot {
            slot: slot as u8,
            bytes,
        });
    }
    store.write_uncommitted_batch(&header, &meta_ops)?;

    fill_cover_range(store, &header, &pks, 0, header.n_stripes)?;
    store.write_header(&header)?;
    store.flush_store()?;

    // When journaled, finish with one journaled cover tick: it exercises the
    // full commit path and leaves the journal in the same canonical clean
    // state every completed operation does, so a freshly formatted container
    // is indistinguishable from one already in use.
    if header.journaled {
        let stripe = os_random_range(0..header.n_stripes);
        write_stripe(store, &header, &pks, stripe, None, true)?;
    }
    Ok(())
}

/// Read public information about a container.
pub fn container_info<B: Backend>(store: &mut B) -> Result<ContainerInfo> {
    let header = store.read_header()?;
    let capacity_blocks = header.n_stripes.saturating_sub(META_STRIPES);
    Ok(ContainerInfo {
        n_slots: header.n_slots,
        growable: header.growable,
        journaled: header.journaled,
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
pub fn create_session<B: Backend>(
    store: &mut B,
    domain: &[u8],
    slot: u8,
    secret: &[u8],
) -> Result<()> {
    check_secret(secret)?;
    let header = store.read_header()?;
    header.check_slot(slot)?;
    store.recover(&header)?;

    // Fresh keypair for the slot: any previous secret key is gone forever.
    let (pk, sk) = crypto::pq_keygen();
    let root_key = random_root_key();

    // Crash-safe activation: publish the public key and the (freshly keyed)
    // metadata blocks (each committed atomically, deferring journal cleanup to
    // the final commit when journaled) and only then write the keyslot that
    // makes the slot openable. The keyslot is the single commit point: a crash
    // before it lands leaves the slot indistinguishable from an unused dummy
    // (its metadata is unreadable without the keyslot), never a half-activated
    // session.
    store.commit_batch(
        &header,
        &[WriteOp::Pk {
            slot,
            bytes: &pk.to_bytes(),
        }],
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
pub fn delete_session<B: Backend>(
    store: &mut B,
    domain: &[u8],
    slot: u8,
    secret: &[u8],
) -> Result<()> {
    let header = store.read_header()?;
    header.check_slot(slot)?;
    store.recover(&header)?;
    // Verify ownership; the unlocked keys are dropped immediately.
    let _ = unlock_keyslot(store, &header, domain, slot, secret)?;

    let (pk, sk) = crypto::pq_keygen();
    drop(sk); // nobody ever learns this secret key
    store.commit_batch(
        &header,
        &[WriteOp::Pk {
            slot,
            bytes: &pk.to_bytes(),
        }],
        false,
    )?;
    write_random_keyslot(store, &header, slot)
}

/// Re-wrap the key material of `slot` under a new unlock secret.
///
/// **Not snapshot-deniable**; see the module docs.
pub fn change_secret<B: Backend>(
    store: &mut B,
    domain: &[u8],
    slot: u8,
    old_secret: &[u8],
    new_secret: &[u8],
) -> Result<()> {
    check_secret(new_secret)?;
    let header = store.read_header()?;
    header.check_slot(slot)?;
    store.recover(&header)?;
    let (sk, root_key) = unlock_keyslot(store, &header, domain, slot, old_secret)?;
    // Atomic commit (journaled or KV batch): a keyslot spans many sectors, and
    // a torn rewrite would otherwise brick the session.
    write_wrapped_keyslot(store, &header, domain, slot, new_secret, &sk, &root_key)
}

/// One unit of cover traffic, shaped like a genuine one-block **append**: it
/// re-randomizes one uniformly random *data* stripe **and** one metadata
/// stripe (the ping-pong length-record pair), committed atomically as a
/// single two-range journal commit, with the same backing-store footprint and
/// stripe-touch pattern as an append.
///
/// # Why append-shaped, not one uniform stripe
///
/// A genuine append always rewrites its data stripe *and* a metadata stripe
/// (\[0,1\]). If cover instead touched a single uniformly random stripe, the
/// two metadata stripes would see cover at rate `~2λ/T` while appends drive
/// them at the full hidden rate, so a coerced session-key holder comparing
/// two snapshots (who can read per-stripe re-randomization *counts*, since the
/// noise flood cancels under subtraction) could isolate hidden appends from
/// the metadata stripes alone, a cheap two-coordinate detector no realistic
/// uniform-cover budget can drown. Shaping cover like an append makes the
/// metadata stripes statistically indistinguishable between cover and genuine
/// activity (see the spec/paper's count-channel analysis). It roughly doubles
/// a tick's cost (the footprint of one append), which is the honest price.
pub fn cover_tick<B: Backend>(store: &mut B) -> Result<()> {
    let header = store.read_header()?;
    store.recover(&header)?;
    let pks = read_all_pks(store, &header)?;

    // One random data stripe (indices META_STRIPES..n_stripes) and one
    // metadata stripe (0 or 1), read in one batch, re-randomized, and
    // committed together in the same (data, meta) shape as a genuine append.
    let data_stripe = os_random_range(META_STRIPES..header.n_stripes);
    let meta_stripe = os_random_range(0..META_STRIPES);
    let mut spans = store.read_stripe_ranges(&header, &[(data_stripe, 1), (meta_stripe, 1)])?;
    let mut meta_span = spans.pop().unwrap();
    let mut data_span = spans.pop().unwrap();
    rerandomize_stripe_in_place(&pks, &mut data_span);
    rerandomize_stripe_in_place(&pks, &mut meta_span);
    store.commit_batch(
        &header,
        &[
            WriteOp::Stripes {
                first: data_stripe,
                data: &data_span,
            },
            WriteOp::Stripes {
                first: meta_stripe,
                data: &meta_span,
            },
        ],
        true,
    )
}

/// Re-randomize every slot's block in a single-stripe buffer (or heal with
/// fresh cover if unparsable).
fn rerandomize_stripe_in_place(pks: &[PublicKey], buf: &mut [u8]) {
    for (j, chunk) in buf.chunks_mut(BLOCK_SIZE).enumerate() {
        let fresh = rerandomize_or_cover(&pks[j], chunk);
        chunk.copy_from_slice(&fresh);
    }
}

/// Re-randomize **every** stripe of the container (a full scrub pass).
/// Equivalent to [`scrub_from`]`(store, 0, |_| {})`.
///
/// After a scrub, every block of every slot has changed relative to any
/// earlier snapshot, so a subsequent snapshot's diff against that earlier
/// snapshot carries **zero** information about which stripes were genuinely
/// written in between: the changed-stripe side channel is closed for that
/// snapshot pair. Intended as an occasional, caller-triggered hardening pass
/// (e.g. before a border crossing), not a per-write obligation.
///
/// **The scrub event is itself visible.** Precisely because it is explicit
/// and caller-triggered (a full container pass is too expensive to run
/// automatically around every write), an adversary comparing two snapshots
/// sees an all-stripes-changed diff and can recognize it as a deliberate
/// whole-container pass. The diff carries no attribution or content
/// information, but a scrub run *only* right before a crossing may itself
/// arouse suspicion, much like a freshly wiped phone. Schedule scrubs as
/// routine maintenance (e.g. weekly, while charging) so a scrubbed interval
/// is unremarkable, or rely on steady [`cover_tick`] traffic instead.
///
/// # Cost and batching
///
/// `n_stripes × n_slots` re-randomizations and a full rewrite of the data
/// region, committed **in stripe order as journaled batches** of
/// [`MAX_IO_STRIPES`] stripes (two flushes per batch; intermediate batches
/// defer the journal cleanup and the final batch performs it, leaving the
/// journal in its canonical clean state). Each batch is power-loss-atomic.
///
/// # Interruption: what a partial pass leaves
///
/// A pass interrupted by power loss or an I/O error leaves, after the
/// recovery that runs on the next open or mutating call, exactly a
/// **committed prefix of whole batches**: for some `k`, every block of every
/// slot in stripes `[0, k·MAX_IO_STRIPES)` is rewritten and every stripe
/// from `k·MAX_IO_STRIPES` on is byte-identical to its pre-pass state. No
/// stripe is ever torn, every session reads back its committed content
/// throughout, and the journal is back to canonical. Only re-randomized
/// ciphertexts are involved, so a partial scrub is *integrity*-safe.
///
/// **Deniability consequence.** The changed-stripe channel is closed only
/// on the rewritten prefix. For a snapshot pair straddling the interrupted
/// pass, genuine writes inside the prefix are hidden (every stripe there
/// changed anyway) while genuine writes past it remain exactly as visible
/// as without a scrub, and the diff itself (a fully changed prefix followed
/// by sparse changes) reveals that a pass was interrupted and where: a
/// *visibly partial* pass. A partial pass is therefore **not** the
/// advantage-zero guarantee; only a completed pass is.
///
/// # Resuming
///
/// The pass is resumable and retry-safe. [`scrub_from`] reports the
/// committed stripe boundary after every batch; an application that
/// persists the last report can complete an interrupted pass with
/// `scrub_from(store, boundary, …)`, which rewrites `[boundary, n_stripes)`
/// and ends with the same terminal journal cleanup. Simply re-running
/// `scrub` from 0 also completes it (re-randomizing a stripe twice is
/// harmless). Either way, the full guarantee is restored for every snapshot
/// pair that does not include an image of the partial state itself.
pub fn scrub<B: Backend>(store: &mut B) -> Result<()> {
    scrub_from(store, 0, |_| {})
}

/// [`scrub`] restricted to stripes `[start_stripe, n_stripes)`, reporting
/// progress (the resumable form).
///
/// `start_stripe` must be `≤ n_stripes` (else [`Error::OutOfBounds`]);
/// `start_stripe == n_stripes` rewrites nothing but still runs journal
/// recovery. Batches are `[start_stripe, start_stripe + MAX_IO_STRIPES)`,
/// … (the last one truncated to `n_stripes`), each committed atomically;
/// the final batch performs the terminal journal cleanup, so a resumed pass
/// leaves the container in the same canonical state as an uninterrupted one.
///
/// `progress(committed)` is called once per batch, **after** that batch is
/// durably committed, with the stripe index up to which the pass is now
/// complete (`start_stripe < committed ≤ n_stripes`; the last call reports
/// `n_stripes`). Stripes `[start_stripe, committed)` have been rewritten by
/// this call and no stripe at or past `committed` has been touched. Persist
/// the latest value; after a crash, `scrub_from(store, value, …)` completes
/// the pass (resuming from any smaller index, including 0, is also
/// correct, merely redundant). See [`scrub`] for what an interrupted pass
/// leaves and what it means for deniability.
pub fn scrub_from<B: Backend, F: FnMut(u64)>(
    store: &mut B,
    start_stripe: u64,
    progress: F,
) -> Result<()> {
    let header = store.read_header()?;
    check_start_stripe(&header, start_stripe)?;
    store.recover(&header)?;
    let pks = read_all_pks(store, &header)?;
    rewrite_pass(store, &header, start_stripe, progress, |_, slot, block| {
        rerandomize_or_cover(&pks[slot], block)
    })
}

/// Keyed pre-flight pass: like [`scrub`], but for every session whose secret
/// the caller supplies in `secrets` (as `(slot, secret)` pairs), each block
/// is **freshly re-encrypted** (new nonce, new noise-flood packet),
/// preserving its plaintext, instead of merely re-randomized. Every other
/// slot is re-randomized as in [`scrub`]. Equivalent to
/// [`reset_scrub_from`]`(store, domain, secrets, 0, |_| {})`.
///
/// # Why this exists (a channel `scrub` cannot close)
///
/// A holder of a session's secret who images the container *twice* can
/// recover that session's decryption noise in both images; because the flood
/// packet is per-encryption it cancels under subtraction, exposing the number
/// of times each stripe was re-randomized between the two images (the
/// *rewrite-count* channel; see the spec/paper). Since a stripe rewrite
/// re-randomizes **all** slots, this reveals per-stripe rewrite *multiplicity*
/// (aggregate activity volume, never a hidden session's writer or content) to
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
/// # Cost and batching
///
/// Like [`format()`]: one genuine encryption per held block plus one
/// re-randomization per other block, committed in stripe order as journaled
/// batches of [`MAX_IO_STRIPES`] stripes exactly as [`scrub`] (each batch
/// power-loss-atomic; the final batch performs the terminal journal
/// cleanup). All secrets are verified before the first batch is written.
///
/// # Interruption: what a partial pass leaves
///
/// As for [`scrub`], an interrupted pass leaves (after recovery) exactly a
/// **committed prefix of whole batches**: for some `k`, every block of every
/// slot in stripes `[0, k·MAX_IO_STRIPES)` is rewritten (held sessions'
/// blocks freshly re-encrypted, the others re-randomized) and every stripe
/// from `k·MAX_IO_STRIPES` on is byte-identical to its pre-pass state.
/// Content is preserved block by block, so every session, held or not,
/// reads back its committed content throughout; no stripe is ever torn.
///
/// **Deniability consequence.** Both channels are closed only on the
/// rewritten prefix. For a snapshot pair straddling the interrupted pass, a
/// key holder's rewrite-count (session-age) channel is reset on the prefix
/// (the post-pass noise there is a fresh, independent sample), but the
/// additive noise chain is intact on the untouched suffix, where per-stripe
/// rewrite counts between the two images remain readable; and, exactly as
/// for [`scrub`], the changed-stripe set is a fully changed prefix followed
/// by sparse changes, which reveals a *visibly partial* pass and where it
/// stopped. A partial pass therefore does **not** give the fresh-`format`
/// distribution; only a completed pass does.
///
/// # Resuming
///
/// Resumable and retry-safe exactly like [`scrub`]: [`reset_scrub_from`]
/// reports the committed boundary after every batch, and completing the
/// pass from that boundary (or simply re-running `reset_scrub` from 0)
/// restores the full guarantee for every snapshot pair that does not
/// include an image of the partial state itself.
///
/// **This pass is itself visible** (all stripes change), with the same
/// behavioral caveat as [`scrub`]; schedule it as routine maintenance.
pub fn reset_scrub<B: Backend>(
    store: &mut B,
    domain: &[u8],
    secrets: &[(u8, &[u8])],
) -> Result<()> {
    reset_scrub_from(store, domain, secrets, 0, |_| {})
}

/// [`reset_scrub`] restricted to stripes `[start_stripe, n_stripes)`,
/// reporting progress (the resumable form).
///
/// `start_stripe`, batching, the terminal journal cleanup and the
/// `progress(committed)` contract are exactly those of [`scrub_from`]: an
/// error for `start_stripe > n_stripes`, a recovery-only no-op for
/// `start_stripe == n_stripes`, and one callback per durably committed
/// batch with the stripe index up to which the pass is complete, to persist
/// and pass back as `start_stripe` after a crash. Every secret is verified
/// before any stripe is rewritten ([`Error::WrongSecret`] leaves the store
/// untouched). Supply the same `secrets` when resuming, so that the
/// completed pass treats the same slots as held throughout.
pub fn reset_scrub_from<B: Backend, F: FnMut(u64)>(
    store: &mut B,
    domain: &[u8],
    secrets: &[(u8, &[u8])],
    start_stripe: u64,
    progress: F,
) -> Result<()> {
    let header = store.read_header()?;
    check_start_stripe(&header, start_stripe)?;
    store.recover(&header)?;
    let pks = read_all_pks(store, &header)?;
    let n = usize::from(header.n_slots);

    // Unlock each held session up front (verifies ownership; keys drop at end).
    let mut held: Vec<Option<UnlockedKeys>> = (0..n).map(|_| None).collect();
    for &(slot, secret) in secrets {
        header.check_slot(slot)?;
        held[usize::from(slot)] = Some(unlock_keyslot(store, &header, domain, slot, secret)?);
    }

    rewrite_pass(
        store,
        &header,
        start_stripe,
        progress,
        |stripe, j, block| {
            match &held[j] {
                // Held session: decrypt its genuine content and re-encrypt it
                // fresh; blocks that are not genuine for this session (cover
                // past its length) become fresh cover.
                Some((sk, root)) => {
                    let slot = j as u8;
                    let key = block_key(domain, &header.salt, root, slot, stripe);
                    let aad = block_aad(domain, slot, stripe);
                    match decrypt_block(sk, &key, &aad, block) {
                        Some(pt) => encrypt_block(&pks[j], &key, &aad, &pt),
                        None => cover_block(&pks[j]),
                    }
                }
                // Slot the caller does not hold: re-randomize (its count is
                // unreadable to an adversary lacking the key anyway).
                None => rerandomize_or_cover(&pks[j], block),
            }
        },
    )
}

/// Validate the start index of a resumable pass.
fn check_start_stripe(header: &Header, start_stripe: u64) -> Result<()> {
    if start_stripe > header.n_stripes {
        return Err(Error::OutOfBounds);
    }
    Ok(())
}

/// The shared engine of [`scrub_from`] and [`reset_scrub_from`]: rewrite
/// stripes `[start_stripe, n_stripes)` in order, in journaled batches of
/// [`MAX_IO_STRIPES`] stripes, replacing each block by
/// `fresh(stripe, slot, old_block)`. Intermediate batches defer the journal
/// cleanup; the final batch finalizes, so the call ends in the canonical
/// journal state whatever `start_stripe` was. `progress` is invoked after
/// each batch's commit is durable with the next stripe index to resume
/// from.
fn rewrite_pass<B: Backend>(
    store: &mut B,
    header: &Header,
    start_stripe: u64,
    mut progress: impl FnMut(u64),
    mut fresh: impl FnMut(u64, usize, &[u8]) -> Vec<u8>,
) -> Result<()> {
    let n = usize::from(header.n_slots);
    let mut first = start_stripe;
    while first < header.n_stripes {
        let count = MAX_IO_STRIPES.min(header.n_stripes - first);
        let mut span = store.read_stripes(header, first, count)?;
        for (i, chunk) in span.chunks_mut(BLOCK_SIZE).enumerate() {
            let new = fresh(first + (i / n) as u64, i % n, chunk);
            chunk.copy_from_slice(&new);
        }
        let batch_start = first;
        first += count;
        store.commit_batch(
            header,
            &[WriteOp::Stripes {
                first: batch_start,
                data: &span,
            }],
            first >= header.n_stripes,
        )?;
        progress(first);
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

/// Read all slots' public keys (cached by `Volume` for stripe rewrites).
pub(crate) fn read_all_pks<B: Backend>(store: &mut B, header: &Header) -> Result<Vec<PublicKey>> {
    store
        .read_all_pk_bytes(header)?
        .iter()
        .map(|b| public_key_from_bytes(b))
        .collect()
}

/// Overwrite a slot's keyslot with uniform randomness (dummy state).
fn write_random_keyslot<B: Backend>(store: &mut B, header: &Header, slot: u8) -> Result<()> {
    let mut buf = vec![0u8; KEYSLOT_SIZE];
    os_fill_bytes(&mut buf);
    store.commit_batch(header, &[WriteOp::Keyslot { slot, bytes: &buf }], true)
}

/// Wrap `(sk ‖ root_key)` under the unlock secret and write the keyslot.
fn write_wrapped_keyslot<B: Backend>(
    store: &mut B,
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
    os_fill_bytes(&mut nonce);
    let pk_bytes = store.read_pk_bytes(header, slot)?;
    let ct = aead_encrypt(
        &wrap_key,
        &nonce,
        &pt,
        &keyslot_aad(domain, slot, &pk_bytes),
    );

    let mut buf = Vec::with_capacity(KEYSLOT_SIZE);
    buf.extend_from_slice(&nonce);
    buf.extend_from_slice(&ct);
    debug_assert_eq!(buf.len(), KEYSLOT_SIZE);
    store.commit_batch(header, &[WriteOp::Keyslot { slot, bytes: &buf }], true)
}

/// A session's unlocked key material: heap-held lattice secret key and root
/// key, both zeroized on drop.
pub(crate) type UnlockedKeys = (Box<SecretKey>, Box<Zeroizing<[u8; ROOT_KEY_SIZE]>>);

/// Unlock a slot's keyslot, returning its secret key and root key. Fails with
/// a single generic [`Error::WrongSecret`] for wrong secret, wrong domain,
/// dummy slot, and corrupt keyslot alike (no oracle).
pub(crate) fn unlock_keyslot<B: Backend>(
    store: &mut B,
    header: &Header,
    domain: &[u8],
    slot: u8,
    secret: &[u8],
) -> Result<UnlockedKeys> {
    // The AAD commits to the slot's stored public key: a substituted key
    // fails the unlock, so the session never encrypts under it.
    let (buf, pk_bytes) = store.read_keyslot_and_pk(header, slot)?;

    let wrap_key = keyslot_wrap_key(domain, &header.salt, secret, slot);
    let nonce: &[u8; AEAD_NONCE_SIZE] = buf[..AEAD_NONCE_SIZE].try_into().unwrap();
    let pt = aead_decrypt(
        &wrap_key,
        nonce,
        &buf[AEAD_NONCE_SIZE..],
        &keyslot_aad(domain, slot, &pk_bytes),
    )
    .ok_or(Error::WrongSecret)?;
    if pt.len() != PQ_SK_BYTES + ROOT_KEY_SIZE {
        return Err(Error::WrongSecret);
    }
    let sk = secret_key_from_bytes(&pt[..PQ_SK_BYTES]).map_err(|_| Error::WrongSecret)?;
    // Defense-in-depth alongside keyslot AAD binding: verify the stored
    // public key mathematically matches `sk` (constant-time in pq-rerand).
    let pk = public_key_from_bytes(&pk_bytes).map_err(|_| Error::WrongSecret)?;
    if !pk.verify_against(&sk) {
        return Err(Error::WrongSecret);
    }
    let mut root = Box::new(Zeroizing::new([0u8; ROOT_KEY_SIZE]));
    root.copy_from_slice(&pt[PQ_SK_BYTES..]);
    Ok((sk, root))
}

fn random_root_key() -> Box<Zeroizing<[u8; ROOT_KEY_SIZE]>> {
    let mut k = Box::new(Zeroizing::new([0u8; ROOT_KEY_SIZE]));
    os_fill_bytes(&mut k[..]);
    k
}

/// Rewrite one whole stripe symmetrically: one read, an in-memory
/// left-to-right pass over the `n_slots` blocks (genuine replacement for the
/// writer's slot, public re-randomization for every other slot, healing
/// unparsable regions with fresh cover), then one committed write
/// (cleanup deferred to a later commit in the same call iff `!finalize`).
/// Within a rewritten stripe, *which* slot wrote is cryptographically hidden.
pub(crate) fn write_stripe<B: Backend>(
    store: &mut B,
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
    let mut buf = store.read_stripes(header, stripe, 1)?;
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
    store.commit_batch(
        header,
        &[WriteOp::Stripes {
            first: stripe,
            data: &buf,
        }],
        finalize,
    )
}

/// Fill stripes `[from, to)` with cover blocks for every slot (format /
/// growth), emitted stripe-major in bounded-memory chunks of [`MAX_IO_STRIPES`]
/// stripes so both flat files and sorted KV stores receive strictly sequential
/// contiguous writes.
pub(crate) fn fill_cover_range<B: Backend>(
    store: &mut B,
    header: &Header,
    pks: &[PublicKey],
    from: u64,
    to: u64,
) -> Result<()> {
    let n = pks.len();
    let mut b = from;
    while b < to {
        let count = MAX_IO_STRIPES.min(to - b) as usize;
        let mut span = vec![0u8; count * n * BLOCK_SIZE];
        for (j, pk) in pks.iter().enumerate() {
            let blocks = cover_blocks_batch(pk, count);
            for (k, block) in blocks.iter().enumerate() {
                let idx = k * n + j;
                span[idx * BLOCK_SIZE..(idx + 1) * BLOCK_SIZE].copy_from_slice(block);
            }
        }
        store.write_uncommitted_batch(
            header,
            &[WriteOp::Stripes {
                first: b,
                data: &span,
            }],
        )?;
        b += count as u64;
    }
    Ok(())
}

/// Grow the container by at least `needed` additional data stripes (rounded up
/// to the growth chunk). New capacity is filled with cover **and flushed**
/// before the header is updated, so a crash mid-growth leaves the old,
/// intact capacity in force.
pub(crate) fn grow<B: Backend>(
    store: &mut B,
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
    let _ = grown.checked_container_len().ok_or(Error::OutOfBounds)?;
    store.prepare_grow(&grown)?;
    fill_cover_range(store, &grown, pks, old, new)?;
    // Make the cover fill durable before the header can claim the new
    // capacity; otherwise a crash could leave a header pointing at
    // unwritten stripes.
    store.flush_store()?;
    store.write_header(&grown)?;
    store.flush_store()?;
    *header = grown;
    Ok(())
}
