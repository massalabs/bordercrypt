# bordercrypt: plausibly deniable multi-session storage on a single generic container

**Protocol specification — v3 (August 2026)**

This document specifies **bordercrypt**, an on-device storage scheme that gives
*plausible deniability* to a set of independent, password-/secret-protected
sessions against an adversary who images the device storage one or more times
and may coerce the disclosure of some session secrets. bordercrypt is built on
[pq-rerand](https://github.com/massalabs/pq-rerand), a post-quantum public-key
encryption scheme with public re-randomization (IND$ and unlinkable), and is
designed to be *practical on mobile* — an entire WhatsApp-like multi-session
messenger can run on top of it.

It refines the design in
[gossip discussion #380](https://github.com/massalabs/gossip/discussions/380)
and the earlier `specs/bordercrypt-spec.md`. The companion, self-contained Rust
implementation lives in `bordercrypt-lib/`; every mechanism below is
implemented and tested there.

The guiding principle is **honesty**: we state precisely what a single snapshot
leaks (nothing), what multiple snapshots leak (a quantified statistical
signal), and what is out of scope, and we give the operator concrete knobs
(cover traffic, scrub, session count) to move the residual leakage wherever the
deployment needs it.

---

## 0. Design goals and the three decisions that shape the protocol

Deniable storage has a small number of forced choices. bordercrypt makes them
as follows; the rest of the document is the consequence.

1. **Uniform, interlaced container (not one file per session).** All sessions
   live in one backing store. Block index `b` of every session forms a
   contiguous *stripe*. Every session occupies exactly the same number of
   blocks, so a single image is size-uniform by construction and carries no
   per-session length. This kills the space/topology leaks that a
   file-per-session layout has.

2. **Per-stripe symmetric rewrite (not whole-container refresh).** A write to
   *(session i, block b)* rewrites the *whole stripe b*: the genuine ciphertext
   for session i, and a fresh **public re-randomization** of every other
   session's block b. Cost is `O(n_slots)` per touched block and one contiguous
   I/O — proportional to the data written, so it scales to huge sessions on
   mobile. Whole-container refresh (as in v2) is retained only as an *optional*,
   caller-triggered `scrub`, not a per-write obligation.

3. **Runtime session management with an explicit honesty boundary.** Sessions
   can be created, deleted, and re-keyed at any time. These operations mutate a
   slot's key material and are therefore *not* snapshot-deniable; they are
   confined to a clearly delimited "management" API and must be performed in
   private. Everything on the steady-state read/write path *is* deniable.

Compared with v2 (fixed provisioning ceremony, whole-container oblivious refresh
on every commit, one keypair+blockstream file per session), v3 keeps v2's
size-uniformity and symmetric-stripe idea but (a) makes capacity optional and
growable, (b) removes the unsustainable per-commit full refresh, (c) allows
runtime create/delete, and (d) is honest that the residual cross-snapshot
signal is statistical and closed on demand by `scrub`.

---

## 1. Threat model

### 1.1 Setting

A single device holds one bordercrypt *container* (one backing store — a file, a
partition, a browser origin's storage, …). The user runs an application (e.g. a
messenger) that keeps `n` sessions inside it; some are "decoy" sessions whose
secrets the user is willing to reveal, and some are "hidden" sessions whose
existence the user wants to deny.

### 1.2 What is public

* The application and the fact that it uses bordercrypt (the container is *not*
  hidden; hiding container existence is a non-goal — see §1.6).
* The container geometry: number of slots `n`, block size, current stripe count
  `T` (hence total size). These are stored in a small cleartext header.
* The per-container random salt (public by design; used as the KDF salt).

### 1.3 Adversary capabilities

* **Snapshot access.** The adversary can read the entire backing store at one or
  more points in time ("snapshots"). The number and spacing of snapshots is a
  key parameter.
* **Coercion / partial disclosure.** The adversary may compel the user to reveal
  the secrets of some sessions (the decoys). The user complies for those and
  denies the rest. The adversary knows `n` and can see there are `n` slots.
* **Public randomization material.** All public keys are on disk in the clear;
  the adversary has them.

The adversary does **not** get: the secrets of hidden sessions; the ability to
run code on the device while a hidden session is unlocked (that is live
compromise, §1.6); or a trusted external time/counter oracle.

### 1.4 Two adversary profiles

* **A1 — the border adversary (primary).** Takes a *small number* of snapshots,
  widely spaced in time (e.g. one per border crossing), and may coerce decoy
  secrets. This is the motivating scenario. Between two of its snapshots, a long
  interval of ordinary use (and cover traffic) elapses.
* **A2 — the continuous snapshotter (secondary).** Can image the store very
  frequently, approaching once per write (resident forensic agent, malicious
  backup daemon). This is a strictly harder model; bordercrypt's guarantee
  against A2 is weaker and is stated explicitly (§9.5).

### 1.5 Security goals

* **G1 — session-set deniability.** The adversary cannot distinguish a container
  in which a hidden session exists and is used from one in which it does not,
  beyond a bounded advantage that we quantify.
  * **G1-single (unconditional).** For a *single* snapshot, the advantage is
    cryptographically negligible (reduces to pq-rerand IND$ + AEAD IND$),
    independent of any tuning parameter.
  * **G1-multi (statistical, quantified).** For multiple snapshots, the
    advantage is bounded by the total-variation distance of the "changed-stripe"
    statistic (§9.4), which the operator drives to zero with cover traffic or a
    `scrub`.
* **G2 — confidentiality.** Without a session's secret, its contents are
  indistinguishable from random (IND$).
* **G3 — integrity/authenticity of unlocked data.** A session that unlocks reads
  back exactly what it wrote, or fails with a single generic error; undetected
  tampering with a session's own live blocks is infeasible.

### 1.6 Non-goals (explicitly out of scope)

* **Hiding container existence.** The header is cleartext; steganographic
  concealment of the whole container is not attempted.
* **Availability / anti-vandalism.** Anyone with write access to the raw store
  can corrupt or erase data. We provide crash-consistency, not protection
  against a malicious writer.
* **Rollback / freshness.** With pure software and no trusted counter (§1.3),
  an adversary who can *restore* an old image can roll a session back. Detecting
  rollback needs trusted external state, which we deliberately do not require.
* **Live compromise.** If the adversary runs code while a session is unlocked,
  keys are in RAM and deniability is lost.
* **Management-operation deniability.** create/delete/re-key are detectable
  across snapshots (§7.3); they must be done in private.
* **Traffic/covert-channel analysis** outside the storage image (timing on the
  wire, power, etc.).

---

## 2. Cryptographic primitives

bordercrypt is primitive-agnostic; the reference implementation pins the
following. All are pinned in `bordercrypt-lib/src/crypto.rs`.

### 2.1 pq-rerand — post-quantum re-randomizable PKE

Ring-LWE (BFV/LPR) encryption with a two-limb CRT "noise-limb" trick, providing
public re-randomization. Relevant facts (from the pq-rerand paper, accepted to
*Journal of Cryptographic Engineering*):

* Ring dimension `N = 4096`, `log₂ q ≈ 63` (two ~32-bit CRT primes).
* Message slot `PQ_MSG_SIZE = 15 872` bytes; ciphertext slot
  `PQ_CT_SIZE = 65 536` bytes (= our block size). Public key 65 536 B, secret
  key 32 768 B.
* **IND$** (Thm 5.3): ciphertexts are computationally indistinguishable from
  uniform random bytes to anyone without the secret key.
* **Unlinkability** (Thm 5.7): a re-randomized ciphertext is unlinkable to its
  parent; `Enc(pk,m)` and `Rerand(pk,Enc(pk,m))` are indistinguishable from two
  independent encryptions.
* **Noise flooding** (σ_f ≈ 93 733, κ_f ≈ 8.58×10⁸): fresh encryptions and long
  re-randomization chains have *statistically indistinguishable noise profiles*,
  so "age" (number of re-randomizations) does not leak even to the key holder.
* **Budget** `K_MAX_RERAND ≈ 1.4×10¹⁰` re-randomizations per ciphertext before
  the correctness bound degrades — effectively unbounded for our use (§9.6).
* Constant-time samplers, NTT, and decryption; keys zeroized on drop.

### 2.2 AEAD — AES-256-SIV

Misuse-resistant AEAD (RFC 5297) with 64-byte key, 16-byte nonce, 16-byte tag.
Chosen because (a) its ciphertexts are indistinguishable from random, preserving
IND$ inside the pq layer, and (b) nonce-misuse resistance removes a whole class
of implementation footguns. Used as the inner authenticity/confidentiality
layer of every genuine block and for wrapping key material.

### 2.3 KDF — HKDF-SHA256

Used for all key derivation from high-entropy inputs (unlock secrets, session
root keys). Extract-then-expand with the container salt as the extract salt and
a length-prefixed, domain-separated `info` string (§5).

### 2.4 What the library does *not* do: password hashing

Deliberately, bordercrypt takes a high-entropy **unlock secret** per session,
never a password. Password→secret stretching (e.g. Argon2id) is the caller's
responsibility, using the public container salt. Rationale: it keeps the library
minimal and generic (a caller may already have per-session keys from elsewhere —
a hardware token, a server-side blob, an existing keychain — and should not be
forced through a password KDF), and it keeps the memory-hard-KDF policy (which
must evolve with hardware) out of the storage format. The implementation
rejects trivially short secrets (`MIN_SECRET_LEN`) as an integration-error
guard only; it is **not** an entropy check and imposes no policy — callers
remain responsible for supplying high-entropy secrets (≥ 32 bytes
recommended).

---

## 3. Constants and container geometry

| Symbol | Value | Meaning |
|---|---|---|
| `BLOCK_SIZE` | 65 536 B | one pq-rerand ciphertext = one on-disk block |
| `PLAINTEXT_SIZE` | 15 840 B | usable payload per block (after nonce+tag) |
| `PQ_PK_BYTES` | 65 536 B | public key on disk (cleartext, immutable) |
| `KEYSLOT_SIZE` | 32 832 B | nonce ‖ AEAD(sk ‖ root_key) ‖ tag, per slot |
| `n_slots` (`n`) | 2..255 | number of sessions (deniability-set size) |
| `META_STRIPES` | 2 | metadata blocks reserved per session |
| `T` | ≥ `META_STRIPES`+1 | total stripes = per-session capacity in blocks |
| `SALT_SIZE` | 32 B | public per-container random salt |

Payload framing per block: `PQ_MSG_SIZE (15 872) = nonce(16) + AEAD_ct(15 856)`,
where `AEAD_ct = SIV(PLAINTEXT_SIZE=15 840) + tag(16)`.

Every session occupies exactly `T` blocks. Usable bytes per session
`= (T − META_STRIPES) × PLAINTEXT_SIZE`.

---

## 4. Storage layout

Everything is addressed deterministically inside one backing store:

```
offset 0        ┌───────────────────────────────────────────────┐
                │ header (64 B): magic, version, n_slots, flags, │
                │ growth_chunk, n_stripes (T), salt              │
                ├───────────────────────────────────────────────┤
PK region       │ pk[0] … pk[n-1]   (64 KiB each, cleartext,     │
                │                    immutable after format)     │
                ├───────────────────────────────────────────────┤
keyslot region  │ ks[0] … ks[n-1]   (32 832 B each: random if a  │
                │                    dummy slot, else wrapped)    │
                ├──── pad to BLOCK_SIZE alignment ───────────────┤
DATA_OFFSET     │ stripe 0 : blk(s0) blk(s1) … blk(s_{n-1})      │
                │ stripe 1 : blk(s0) blk(s1) … blk(s_{n-1})      │
                │   …                                            │
                │ stripe T-1 : …                                 │
                └───────────────────────────────────────────────┘
```

Absolute offsets (implemented in `layout.rs`):

* `pk_offset(i)      = HEADER_SIZE + i·PQ_PK_BYTES`
* `keyslot_offset(i) = HEADER_SIZE + n·PQ_PK_BYTES + i·KEYSLOT_SIZE`
* `data_offset       = align_up(HEADER_SIZE + n·(PQ_PK_BYTES+KEYSLOT_SIZE), BLOCK_SIZE)`
* `block_offset(i,b) = data_offset + (b·n + i)·BLOCK_SIZE`  ← **stripe interlacing**

A **stripe** `b` is the `n` contiguous blocks `block_offset(0,b) … block_offset(n-1,b)`.

### 4.1 What each region reveals

* **Header** — public geometry only (§1.2). Changes only on growth (T).
* **PK region** — `n` valid public keys, generated at format for *every* slot
  (real and dummy alike) and **never changed afterward**. A single snapshot sees
  `n` high-entropy blobs; across snapshots they never diff. No leak. (Exception:
  create/delete/re-key regenerate one slot's keypair — a management event, §7.3.)
* **Keyslot region** — `n` fixed-size blobs. A dummy slot's keyslot is uniform
  random; a live slot's is `nonce ‖ AES-SIV(wrap_key, sk ‖ root_key) ‖ tag`,
  which is also uniform to anyone without the unlock secret. Indistinguishable in
  a single snapshot; changes only on management ops.
* **Data region** — every block is a valid pq-rerand ciphertext (IND$). Genuine,
  cover, and re-randomized blocks are mutually indistinguishable without the
  session secret.

### 4.2 Global invariants

1. Every physical block is always a well-formed pq-rerand ciphertext under its
   slot's public key. (Format writes valid cover everywhere; see §4.3.)
2. All slots have identical block count `T` at all times (interlacing enforces
   it: growth adds whole stripes, i.e. one block to every slot at once).
3. The header, PK region, and keyslot region are untouched by steady-state
   reads/writes and cover traffic — only the data region changes.

### 4.3 Why cover blocks are *real* ciphertexts, not raw randomness

A random 64 KiB block is IND$-indistinguishable from a ciphertext *to an
observer without the secret key*. But a slot owner, who *has* the key, can tell a
genuine/cover ciphertext (small flooded noise) from raw random bytes (huge
noise) by inspecting the decryption residue. If dummy/untouched regions were raw
randomness, a coerced slot owner could point at their own untouched regions and
argue about which stripes had "ever been touched." To prevent even this
owner-side distinguisher, **format fills the entire data region with valid,
noise-flooded cover ciphertexts** (`cover_block`), so touched and untouched
blocks are indistinguishable even to a key holder. (Also, raw randomness rarely
deserializes as a ciphertext, so re-randomizing it would fail; the
implementation heals any unparsable block with fresh cover — see `rerandomize_or_cover` —
but after `format` this never triggers.)

---

## 5. Key schedule and domain separation

The library takes, per call: an application-chosen **base domain separator**
`domain` (a fixed constant such as `b"com.example.app.vault"`), and a per-session
**unlock secret**.

### 5.1 Collision-free encoding

All KDF `info` strings and AEAD AAD strings are built with `encode_parts`, which
length-prefixes each field (`u64` big-endian length ‖ bytes). This is an
injective encoding, so no two distinct field sequences — even adversarially
chosen `domain` values — can ever collide. Every context embeds, in order:
`[domain, crate-unique-label, indices…]`. No label is reused anywhere in the
crate; the labels are literal constants (`"bordercrypt.v1.keyslot-wrap"`,
`"bordercrypt.v1.block-key"`, `"bordercrypt.v1.keyslot-aad"`,
`"bordercrypt.v1.block-aad"`).

### 5.2 Derivations

Let `salt` be the public container salt.

```
keyslot_wrap_key(domain, salt, secret, slot)
    = HKDF(ikm = secret, salt = salt,
           info = enc[domain, "bordercrypt.v1.keyslot-wrap", slot])   → 64 B

block_key(domain, salt, root_key, slot, block)
    = HKDF(ikm = root_key, salt = salt,
           info = enc[domain, "bordercrypt.v1.block-key", slot, block]) → 64 B
```

`root_key` is a fresh 32-byte random value per session, generated at
create-session time and stored (with the pq secret key) inside the keyslot. It
is the root for all of the session's per-block AEAD keys, so each block gets an
independent AEAD key. AAD strings:

```
keyslot_aad(domain, slot)       = enc[domain, "bordercrypt.v1.keyslot-aad", slot]
block_aad(domain, slot, block)  = enc[domain, "bordercrypt.v1.block-aad", slot, block]
```

The `block_aad` binds each ciphertext to its `(slot, block)` position, so a block
cannot be replayed at another position (a within-session integrity property).

### 5.3 Keyslot contents and unlock

A live slot's keyslot is `nonce(16) ‖ AES-SIV(keyslot_wrap_key, sk ‖ root_key, keyslot_aad)`.
`sk` is the 32 768-byte pq secret key; `root_key` is 32 bytes.

**Unlock(store, domain, slot, secret):** read the keyslot, derive the wrap key,
AES-SIV-decrypt. On success, parse `sk` and `root_key`; on any failure (wrong
secret, wrong domain, dummy slot, corrupt keyslot) return the single generic
`WrongSecret`. There is deliberately **no** trial-decryption over all slots: the
caller names the slot index it wants (the application knows which session it is
opening), so unlock is one Argon2-free HKDF + one AEAD open. This also means the
user is never asked for "all passwords".

---

## 6. Block primitives

### 6.1 Genuine block

```
encrypt_block(pk, key, aad, plaintext[15840]):
    nonce  ← random 16 B
    frame  ← nonce ‖ AES-SIV(key, nonce, plaintext, aad)      # 15 872 B
    return pq.Enc(pk, frame)                                    # 65 536 B, flooded
```

### 6.2 Cover block

`cover_block(pk) = pq.Enc(pk, random 15 872 B)` — a valid, flooded ciphertext
that never AES-SIV-verifies under any session key.

### 6.3 Re-randomization

`pq.Rerand(pk, block)` produces a fresh, unlinkable ciphertext of the same
plaintext. Applied to every non-writer slot in a stripe rewrite. Because of
noise flooding, the re-randomized block's noise profile is indistinguishable
from a fresh encryption's, so repeated re-randomization does not leak.

### 6.4 The stripe rewrite (core mechanism)

```
write_stripe(store, header, pks, b, genuine = Some((i, block)) | None):
    span ← store.read(stripe_offset(b), n · BLOCK_SIZE)          # 1 contiguous read
    for j in 0..n (left to right):                               # in-memory pass
        if genuine = Some((i, block)) and j == i:
            span[j] ← block                                      # writer's genuine ct
        else:
            span[j] ← pq.Rerand(pks[j], span[j])                 # everyone else
    store.write(stripe_offset(b), span)                          # 1 contiguous write
```

`genuine = None` is a **cover tick**: every slot in the stripe is
re-randomized, indistinguishable from a genuine one-block write. Within any
rewritten stripe, *all `n` blocks change*, so a snapshot diff of that stripe
reveals nothing about which slot (if any) wrote genuine data — this is the
structural core of G1 (§9.2).

---

## 7. Operations

The I/O discipline is uniform (`session.rs`): reads and writes operate on whole
**stripe spans** — one contiguous read of all `n` blocks of every touched
stripe (batched at `MAX_IO_STRIPES` stripes to bound RAM), an in-memory
left-to-right pass, and (for writes) one contiguous write-back. Even pure reads
fetch the whole stripe, so the backing-store *read* pattern does not reveal which
slot within a stripe was of interest.

### 7.1 Format (one-time, in private)

`format(store, {n_slots, capacity_blocks, growable, growth_chunk})`:

1. Write the header with `T = capacity_blocks + META_STRIPES` and a fresh random
   salt.
2. For each slot: generate a real keypair, write its public key (cleartext),
   write a **random** (dummy) keyslot, discard the secret key.
3. Fill the entire data region with cover blocks (parallelized per slot via the
   pq-rerand batch API).

Cost `≈ n·T` pq encryptions (parallel). No slot is unlockable yet.

### 7.2 Create / open / read / write

* **`create_session(store, domain, slot, secret)`** — generate a fresh keypair
  for the slot (any previous content becomes permanently unrecoverable), write
  its public key, initialize the two metadata blocks to `(seq, len=0)`, and
  wrap `sk ‖ root_key` into the keyslot under `secret`. The **keyslot is the
  single commit point**: the public key and metadata are written and flushed
  *before* the keyslot, so a crash before the keyslot lands leaves the slot
  indistinguishable from an unused dummy (its metadata is unreadable without
  the keyslot), never a half-activated session. The `secret` must be at least
  a small floor (`MIN_SECRET_LEN`, a footgun guard, not a security parameter;
  §2.4). *Management op (§7.3).*

* **`Volume::open(store, domain, slot, secret)`** — unlock the keyslot (§5.3),
  cache all `n` public keys, and recover the length record from the metadata
  ping-pong pair (newest valid `seq` wins). One keyslot read + one span read.
  A recovered length that exceeds the container's capacity is treated as a
  corrupt container (`Corrupted`), never served. `open` returns the generic
  `WrongSecret` for a wrong secret / wrong domain / dummy slot alike; it can
  return `Corrupted` only *after* a correct keyslot unwrap (right key, damaged
  data) — reachable only by a caller who already holds the secret, so it is
  not a deniability oracle.

* **`read_at(offset, buf)`** — for each touched data block, read its stripe span,
  decrypt this session's block, copy out the requested sub-range. Writes nothing.

* **`write_at(offset, data)`** — zero-fill any gap, then for each touched data
  block: load-modify (decrypt existing block if it holds live data, else start
  from zeros), patch, re-encrypt as genuine; re-randomize the other slots'
  blocks in the same span; write the span back. Finally write the length record
  (if the length grew) and `flush`. Growable containers grow by whole
  `growth_chunk`s when a write exceeds capacity; fixed containers return
  `OutOfBounds`.

* **`set_len(new_len)`** — grow (zero-fill) or shrink. Shrink **crypto-shreds**
  first — it zeroes the boundary block's tail and overwrites the fully-truncated
  blocks with fresh cover — and only then commits the shorter length. This
  ordering makes shrink retry-safe: the short length becomes visible only after
  the tail is provably gone, so a failed/interrupted shred (followed by a retry)
  can never leave a short length coexisting with recoverable tail data. The
  shredded data leaves the container, not merely its reference.

### 7.3 Management operations are not snapshot-deniable

`create_session`, `delete_session`, and `change_secret` modify a slot's keyslot
(and, for create/delete, its public key). Because the keyslot and public key are
otherwise immutable, an adversary comparing before/after snapshots sees that
*that slot* changed in the key regions — evidence that a management operation
occurred, and on which slot. bordercrypt does **not** claim to hide this; the API
is documented as "perform in private" and is separate from the deniable steady
state. (See §11 for why fully hiding it is impossible without either a shared
master key — which breaks per-session independence — or a trusted counter —
which §1.3 forbids.)

`delete_session` requires the session's secret (guards against fat-fingering; raw
store access can always corrupt a slot — §1.6) and replaces the slot with a fresh
keypair whose secret is discarded, crypto-erasing the old content.

### 7.4 Cover traffic and scrub

* **`cover_tick(store)`** — re-randomize one uniformly random stripe (`n`
  re-randomizations, one span read+write). Indistinguishable from a genuine
  one-block write. The application schedules these (on a timer, on app-open, per
  received message, …). §9.4 quantifies how the cover rate trades off against the
  multi-snapshot advantage.

* **`scrub(store)`** — re-randomize *every* stripe (a full data-region rewrite).
  After a scrub, every block differs from any earlier snapshot, so the
  changed-stripe diff between a pre-scrub and post-scrub snapshot carries **zero**
  information (§9.4). This is the efficient way to close the channel before a
  known observation (e.g. a border crossing): cost `T·n` re-randomizations, done
  once, versus the ~`3T` random cover ticks a Poisson process needs to
  approximate the same effect (§10).

### 7.5 Crash consistency (pure software, no journal file)

Durability is immediate: every mutating call issues all its writes and calls
`Storage::flush` before returning, so a crash after a successful call cannot lose
that call's data (given a durable `flush`, e.g. `fsync`).

Atomicity comes from ordering and replication, not a write-ahead log:

* **Data before length.** A write persists data stripes first, then the length
  record. A crash between them leaves the old length in force; the just-written
  bytes are simply not yet visible — no corruption. Shrink follows the same
  discipline in reverse: it crypto-shreds the truncated tail *before* committing
  the shorter length (§7.2), so a crash mid-shred leaves the old length in
  force (with a partially shredded tail that may read as `Corrupted` until
  the same `set_len` is re-applied) — a committed short length always
  implies a completed shred.
* **Ping-pong length record.** The `(seq, total_len)` record alternates between
  the two `META_STRIPES` metadata blocks. A torn write damages at most one of
  them; `open` picks the newest block that still AEAD-verifies. Tested in
  `torn_metadata_write_recovers_previous_state`.
* **Growth is crash-safe.** New capacity is cover-filled *before* the header's
  `T` is updated; a crash mid-growth leaves the smaller, intact container.

Note: this provides crash-consistency, not rollback protection (§1.6). A block
write itself is assumed to be all-or-nothing at the stripe-span granularity the
caller's `Storage` provides; a torn *data* block is detected as `Corrupted` on
read (AEAD), never mis-decrypted.

The reference implementation ships three `Storage` backends: `std::fs::File`
itself (the on-disk backend — its `flush` is `sync_data`, so the durability
contract holds through power loss), an in-memory store, and a generic adapter
over any `Read + Write + Seek` (whose `flush` only empties userspace buffers).
The library performs no internal locking: a container must have **one writer
at a time** across all sessions and threads (single-writer contract, as for a
raw block device); callers serialize access behind a single owner.

---

## 8. Side-channel and timing hygiene

* pq-rerand's samplers, NTT, and decryption are constant-time; keys are zeroized
  on drop (upstream). AES-SIV is a constant-time construction.
* bordercrypt zeroizes all derived keys, plaintext buffers, and unlock secrets
  it copies (`Zeroizing<…>` throughout).
* Unlock and block decryption expose one generic failure (`WrongSecret` /
  `Corrupted`) — no oracle distinguishing "wrong key" from "tampered".
* The I/O shape of a genuine write, a cover tick, and (per stripe) a read are
  identical stripe-span accesses, so the backing-store access pattern does not
  distinguish them or reveal the active slot.
* **Not covered:** total *number* of stripes touched by a large write is visible
  to A2 (it correlates with write size); the noise-flood cost makes writes take
  data-dependent wall-clock time in aggregate. These are traffic-analysis
  concerns (§1.6) that cover traffic and scrub mitigate but do not eliminate
  against A2.

---

## 9. Security analysis

### 9.1 Observables

From one snapshot the adversary sees the header, the `n` public keys, the `n`
keyslots, and the `T·n` data blocks. With coerced decoy secrets, it can decrypt
those decoy sessions fully. Across `k` snapshots it additionally sees, per
region, whether it changed — in particular the set of *changed stripes* in the
data region (after subtracting stripes explained by disclosed sessions).

### 9.2 Theorem 1 (single-snapshot deniability, unconditional)

*Claim.* For any two configurations that agree on `(n, T, disclosed sessions)`
but differ in the presence/content of undisclosed sessions, the distributions of
a single snapshot are computationally indistinguishable; the distinguishing
advantage is at most `n·T · ε_IND$ + (live blocks)·ε_AEAD`, negligible under
pq-rerand IND$ and AES-SIV IND$.

*Proof sketch.* The header, PK region, and keyslot region are identical in
distribution across the two worlds: `n`, `T`, salt, and `n` public keys are
present in both regardless of which slots are live, and each keyslot is either
uniform (dummy) or an AES-SIV ciphertext of key material (live) — both
IND$-uniform to an adversary lacking the unlock secret, hence identically
distributed. In the data region, every block is a pq-rerand ciphertext; by IND$
each is indistinguishable from uniform without the corresponding slot secret. A
standard hybrid over the `n·T` blocks replaces each undisclosed-slot block with
uniform, at cost `ε_IND$` per block; the inner AES-SIV frame of a live block is
itself IND$, absorbing another `ε_AEAD` per live block. After the hybrids the two
worlds are byte-for-byte identically distributed (uniform in all undisclosed
positions). ∎

The important corollary: a **border adversary that images the device once**
learns nothing about hidden sessions, *unconditionally in the tuning
parameters* — no cover traffic is needed for the single-snapshot case.

### 9.3 Confidentiality (G2) and integrity (G3)

G2 is the data-region part of Theorem 1: without a slot's secret its blocks are
IND$. G3 follows from AES-SIV: each genuine block is an AEAD ciphertext with AAD
binding its `(slot, block)` position and a per-block key derived from the session
root; forging or relocating a block that verifies requires an AEAD break. A
session reads back exactly what it wrote, or gets a generic `Corrupted`.

### 9.4 The multi-snapshot changed-stripe channel (G1-multi)

The only steady-state cross-snapshot signal is *which stripes changed*. Within a
changed stripe, all `n` blocks change (Theorem 1 applied per stripe ⇒ no
per-slot attribution). So the adversary's information reduces to the **set of
changed stripe indices**, minus those explained by disclosed sessions. Model the
interval between two snapshots:

* Cover traffic is a Poisson process; `cover_tick` picks a uniform stripe, so
  each of the `T` stripes is independently changed-by-cover with probability
  `p = 1 − e^{−λ/T}`, where `λ` is the mean number of cover ticks in the
  interval. (This independence is exact for a Poisson process split over uniform
  destinations.)
* A hidden session performing `W` append-style block-writes deterministically
  changes `min(T−META, W)` extra data stripes and `min(META, W)` metadata
  stripes.

By exchangeability the sufficient statistic is the pair *(# changed data
stripes, # changed metadata stripes)*, with laws
`H0: (Binom(T_d,p), Binom(META,p))` and
`H1: (h_d + Binom(T_d−h_d,p), h_m + Binom(META−h_m,p))`. The optimal
distinguishing advantage is the total-variation distance between these joint
laws, computed exactly in `experiments/simulate_deniability.py`. Representative
values (`T = 1024`, `META = 2`):

| λ (cover ticks / interval) | W = 1 | W = 10 | W = 100 |
|---:|---:|---:|---:|
| 10 | 0.981 | 1.000 | 1.000 |
| 100 | 0.823 | 0.991 | 1.000 |
| 1 000 | 0.235 | 0.611 | 0.875 |
| 10 000 | 0.0001 | 0.0007 | 0.006 |
| 100 000 | ~0 | ~0 | ~0 |

Cover ticks needed to push the advantage below 0.05 (T = 1024): λ ≈ 3 013
(W = 1), 3 863 (W = 10), 6 745 (W = 100) — i.e. **a few times `T`** cover ticks
between snapshots, growing only gently with hidden-write volume.

![Distinguishing advantage vs. cover rate](experiments/deniability_heatmap.png)

**Reading the result honestly.** For the border adversary (A1), snapshots are
weeks apart, during which an active app easily accumulates thousands of cover
ticks (or the user runs one `scrub`), driving the advantage to ≈0. For an
adversary that snapshots after *every* write with *no* intervening cover (A2 with
λ→0), the advantage is ≈1: bordercrypt does not defend the per-write timeline of
a continuously-observed device (§9.5). `scrub` is the deterministic escape hatch:
it changes all `T` stripes, so H0 and H1 become identical for that snapshot pair
(advantage exactly 0), at cost `T·n` re-randomizations.

### 9.5 What the continuous snapshotter (A2) gets, precisely

A2 with an inter-snapshot interval short enough that few cover ticks occur can,
per interval, see the changed-stripe set with little masking and thus detect
*that some undisclosed write happened* (not its content — that is still IND$).
It still cannot attribute a change within a stripe to a specific slot. Defenses:
raise the cover rate (approach the A1 regime), or gate writes behind a scrub.
We state plainly that structural per-write deniability against A2 without
per-write full refresh is impossible, and that v2's per-commit full refresh —
which did achieve it — is unsustainable on mobile for large sessions, which is
why v3 makes full refresh the optional `scrub`.

### 9.6 Re-randomization budget

Each cover tick or foreign write adds one re-randomization to every non-writer
block in the touched stripe. With `K_MAX_RERAND ≈ 1.4×10¹⁰` and, say, `T = 1024`
stripes, uniformly random cover would need ≈ `1.4×10¹³` cover ticks to exhaust
any single block's budget — decades of continuous cover at any realistic rate.
Genuine writes reset the touched block's budget (fresh encryption). The budget is
a non-constraint in practice; a deployment that somehow approached it can `scrub`
with fresh *encryptions* of decrypted content for the slots it holds (out of
scope for the core library).

### 9.7 What coerced decoy secrets reveal

With a decoy secret the adversary decrypts that session and sees its true length
and content — as intended (the decoy is meant to be revealed). It learns nothing
more: the decoy's blocks are interlaced with all others, and the stripes it
occupies are exactly those any session would occupy, so "which stripes are the
decoy's" tells the adversary nothing about the *other* slots. The number of
slots `n` is public regardless.

---

## 10. Performance

One shared harness (`bench/harness`) runs identical workloads on every
platform at `n = 4`, `T = 1024` (~15.5 MiB payload per session, 257 MiB
container), on both a RAM backend and a **durable** file backend (every
mutating call fsyncs). Desktop: Linux x86-64 (AMD Ryzen 7 260, performance
governor, `-C target-cpu=native`). Phones: physical devices via Firebase
Test Lab, stock portable arm64 build. Medians.

Per-primitive, desktop (`examples/microbench.rs`):

| primitive | time |
|---|---:|
| pq keygen | 0.82 ms |
| encrypt_block (flooded) | 0.86 ms |
| decrypt_block | 0.28 ms |
| re-randomize | 0.55 ms |
| cover_block | 0.89 ms |

Phones run the primitives 1.3–5× slower (encrypt: 1.14 ms iPhone 16 Pro,
1.52 ms Galaxy S24, 3.15 ms Pixel 8, 4.34 ms Galaxy A53).

End-to-end, durable file backend (`bench/results/`):

| operation | Desktop | iPhone 16 Pro | Galaxy S24 | iPhone SE 3 | Pixel 8 | Galaxy A53 |
|---|---:|---:|---:|---:|---:|---:|
| open session (ms) | 0.9 | 2.1 | 2.5 | 2.8 | 7.0 | 4.6 |
| read 1 block (ms) | 0.3 | 0.5 | 0.7 | 0.7 | 1.0 | 1.3 |
| overwrite 1 block (ms) | 3.4 | 6.9 | 4.7 | 6.5 | 7.7 | 10.4 |
| append 1 block, durable (ms) | 5.6 | 8.0 | 7.9 | 9.6 | 12.0 | 17.3 |
| 1 KiB message append (ms) | 6.0 | 8.9 | 8.6 | 10.3 | 12.5 | 18.4 |
| messenger rate (msg/s) | 161 | 116 | 103 | 93 | 77 | 53 |
| bulk write (MiB/s) | 5.7 | 6.3 | 3.8 | 4.6 | 2.9 | 2.0 |
| bulk read (MiB/s) | 49.1 | 29.2 | 20.5 | 21.7 | 13.7 | 10.9 |
| cover tick (ms) | 2.9 | 20.1 | 3.4 | 6.4 | 3.9 | 7.4 |
| scrub (ms/stripe) | 2.3 | 1.8 | 3.2 | 2.6 | 4.3 | 5.9 |

The RAM backend is 5–25 % faster than the durable file backend everywhere;
on iPhones the flash fsync (not crypto) dominates single-stripe operations
(the iPhone 16 Pro reaches 196 msg/s on the RAM backend, above desktop).

**Cost model.** A one-block write costs `1` encryption + `(n−1)` re-randomizations
for the data stripe, plus the same for the length-record stripe, plus one
decryption (load-modify). Reads are cheap (`k` decryptions). The dominant term is
the `(n−1)` re-randomizations per touched stripe — the **deniability tax** of
touching every slot. Hence:

* **Choose `n` for the platform.** `n = 4–5` keeps a message-send (1–2 stripes)
  under ~20 ms on current phones; `n = 8` roughly doubles it. `n` is the
  deniability-set size, so this is a direct security/latency trade.
* **Reads are ~an order of magnitude cheaper than writes**; a messenger's
  read-heavy workload is comfortable.
* The `(n−1)` re-randomizations in a stripe are independent and embarrassingly
  parallel; a threaded backend (native mobile/desktop) can cut write latency by
  ~`min(n−1, cores)`. The reference implementation keeps the hot path
  single-threaded for portability (wasm single-thread included); format already
  uses the pq-rerand rayon batch path.

**Space.** `64 B + n·96 KiB + (T)·n·64 KiB`. The `n×` multiplier on payload is
the unavoidable price of a size-uniform deniability set (every session stores
one real + `n−1` cover blocks per stripe). Disk is cheap; this is the intended
trade.

**RAM.** Peak working set is one I/O batch:
`MAX_IO_STRIPES · n · 64 KiB` (e.g. 4 MiB at `n = 8`) plus one cached copy of the
`n` public keys (`n · 64 KiB`) and the session secret key (32 KiB). Mobile-safe.

---

## 11. Design rationale and alternatives considered

* **Why not one keypair/blockstream file per session (v2)?** Per-file lengths
  and existence leak; a single interlaced container with fixed `T` is
  size-uniform for free and makes the symmetric stripe rewrite a single
  contiguous I/O.
* **Why not derive the pq keypair deterministically from the secret (no stored
  sk)?** The public key must be on disk in the clear so *other* sessions can
  re-randomize this slot's blocks without the secret. If the keypair were
  derived from the secret, the on-disk public key would be pinned to it, and
  create-later would have to change the public key anyway. Storing a wrapped `sk`
  is simpler and robust to pq-rerand sampling changes across versions.
* **Why not make `sk` public to avoid the keyslot?** Then re-randomization
  becomes *linkable* to a key holder (they can decrypt both snapshots' block `b`
  and see the same plaintext), and genuine content changes become visible per
  `(slot, block)` — catastrophic for G1. `sk` must be secret. (Analyzed in full
  during design; see the library's `crypto.rs` notes.)
* **Why is management not deniable?** Hiding *which* slot's keyslot changed would
  require re-writing all keyslots on every management op, but other live slots'
  key material cannot be re-wrapped without their secrets, and overwriting them
  would destroy them. Coarsening to "some management happened" still leaks across
  snapshots. Absent a shared master key (breaks independence) or trusted counter
  (§1.3), this is inherent; we confine and document it.
* **Why caller-supplied unlock secrets instead of passwords?** Minimality and
  genericity (§2.4): the password-KDF policy is deployment-specific and evolves;
  keeping it out of the format lets callers reuse existing keys and pick their own
  memory-hard parameters against the public salt.

---

## 12. Recommended configurations

| Deployment | `n_slots` | capacity | growable | cover policy |
|---|---|---|---|---|
| Mobile messenger (default) | 4–5 | size to expected data | yes, chunk 16–64 | periodic `cover_tick` on app-open + per-message; `scrub` before travel |
| High-deniability, latency-tolerant | 8 | generous fixed | no | steady `cover_tick`; mandatory `scrub` before any expected imaging |
| Desktop / server vault | 4–8 | fixed | no | on-demand `scrub` |

Steady-state read/write and cover traffic are deniable; **perform all session
create/delete/re-key in private**, and run a `scrub` before any anticipated
snapshot to reduce the multi-snapshot advantage to zero for that observation.

---

## 13. Correspondence to the implementation

Every mechanism here maps to `bordercrypt-lib/`:
`format`/`container_info` and the layout → `container.rs`, `layout.rs`; block
primitives and the key schedule → `crypto.rs`; the stripe-span read/write engine,
metadata ping-pong, and the `std::io` file adapter → `session.rs`; the generic
backing store → `storage.rs`; cover traffic and `scrub` → `container.rs`. The
security-relevant behaviours (size-uniformity, symmetric stripe rewrites,
read-immutability, torn-write recovery, crypto-shredding, scrub) are covered by
`tests/e2e.rs`; the multi-snapshot analysis is reproduced by
`experiments/simulate_deniability.py`.
