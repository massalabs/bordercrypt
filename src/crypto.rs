//! Cryptographic layer: primitive bindings, key schedule, and the block
//! encode/decode pipeline.
//!
//! All primitives are pinned here so the rest of the crate is primitive-agnostic:
//! * **pq-rerand** — post-quantum re-randomizable PKE (outer block layer).
//! * **AES-256-SIV** — misuse-resistant AEAD (authenticity + confidentiality of
//!   the payload; its ciphertexts are indistinguishable from random).
//! * **HKDF-SHA256** — key derivation.
//!
//! # Key schedule and domain separation
//!
//! The library never sees a password: callers provide a high-entropy *unlock
//! secret* per session (derive it externally, e.g. `Argon2id(password, salt)`
//! using the public per-container salt from
//! [`container_info`](crate::container_info)).
//!
//! ```text
//! unlock secret (caller)                       root key (random, in keyslot)
//!        │                                                  │
//!        ▼ HKDF(salt=container salt,                        ▼ HKDF(salt=container salt,
//!        │      info=[domain,"keyslot-wrap",slot])          │      info=[domain,"block-key",slot,block])
//!        ▼                                                  ▼
//!   keyslot wrap key (AES-SIV)                    per-block AEAD key (AES-SIV)
//! ```
//!
//! Every derivation and every AAD embeds, in order: the **caller-chosen base
//! domain separator**, a **crate-unique label**, and all position indices — all
//! fields length-prefixed ([`encode_parts`]), so no two contexts can collide
//! even for adversarial domain strings. No label is used twice in the crate.

use aes_siv::{
    aead::{Aead, KeyInit, Payload},
    Aes256SivAead,
};
use hkdf::Hkdf;
use rand::{RngCore, SeedableRng};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use pq_rerand::keygen::{PublicKey, SecretKey};
use pq_rerand::poly::NTT_CONTEXT;

use crate::error::{Error, Result};

/// pq-rerand message (plaintext-slot) size in bytes.
pub const PQ_MSG_SIZE: usize = pq_rerand::params::SLOT_BYTES; // 15_872
/// pq-rerand ciphertext-slot size in bytes == on-disk block size.
pub const PQ_CT_SIZE: usize = pq_rerand::serialize::SLOT_CT_BYTES; // 65_536
/// Serialized pq-rerand public-key size.
pub const PQ_PK_BYTES: usize = PublicKey::BYTES; // 65_536
/// Serialized pq-rerand secret-key size.
pub const PQ_SK_BYTES: usize = SecretKey::BYTES; // 32_768

/// AEAD key size (AES-256-SIV uses a 512-bit key: 256-bit MAC + 256-bit CTR).
pub const AEAD_KEY_SIZE: usize = 64;
/// AEAD nonce size.
pub const AEAD_NONCE_SIZE: usize = 16;
/// AEAD authentication-tag size.
pub const AEAD_TAG_SIZE: usize = 16;

/// On-disk block size (one pq-rerand ciphertext).
pub const BLOCK_SIZE: usize = PQ_CT_SIZE; // 65_536

/// Usable application-payload bytes per block after AEAD + nonce framing.
pub const PLAINTEXT_SIZE: usize = PQ_MSG_SIZE - AEAD_NONCE_SIZE - AEAD_TAG_SIZE; // 15_840

/// Root-key size (per-session random root for per-block key derivation).
pub const ROOT_KEY_SIZE: usize = 32;

// -------------------------------------------------------------------------
// Domain separation
// -------------------------------------------------------------------------

/// Injectively encode a sequence of byte fields: each field is prefixed with
/// its length as a big-endian `u64`. Two distinct sequences can never encode
/// to the same bytes, so contexts built from caller-controlled strings cannot
/// collide with each other or with crate-internal labels.
#[must_use]
pub fn encode_parts(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| 8 + p.len()).sum();
    let mut out = Vec::with_capacity(total);
    for p in parts {
        out.extend_from_slice(&(p.len() as u64).to_be_bytes());
        out.extend_from_slice(p);
    }
    out
}

/// HKDF-SHA256: extract with `salt`, expand `OUT` bytes with `info`.
fn hkdf<const OUT: usize>(ikm: &[u8], salt: &[u8], info: &[u8]) -> Zeroizing<[u8; OUT]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = Zeroizing::new([0u8; OUT]);
    hk.expand(info, out.as_mut())
        .expect("HKDF output length is valid");
    out
}

/// Derive the AES-SIV key that wraps slot `slot`'s keyslot from the caller's
/// unlock secret. Distinct per container (salt), per domain, and per slot.
pub fn keyslot_wrap_key(
    domain: &[u8],
    container_salt: &[u8],
    secret: &[u8],
    slot: u8,
) -> Zeroizing<[u8; AEAD_KEY_SIZE]> {
    let info = encode_parts(&[domain, b"bordercrypt.v1.keyslot-wrap", &[slot]]);
    hkdf::<AEAD_KEY_SIZE>(secret, container_salt, &info)
}

/// Derive the per-block AEAD key for `(slot, block)` from the session root key.
pub fn block_key(
    domain: &[u8],
    container_salt: &[u8],
    root_key: &[u8; ROOT_KEY_SIZE],
    slot: u8,
    block: u64,
) -> Zeroizing<[u8; AEAD_KEY_SIZE]> {
    let info = encode_parts(&[
        domain,
        b"bordercrypt.v1.block-key",
        &[slot],
        &block.to_be_bytes(),
    ]);
    hkdf::<AEAD_KEY_SIZE>(root_key, container_salt, &info)
}

/// AAD binding a keyslot ciphertext to its slot **and to the slot's stored
/// public key** (`pk_bytes`, as read from the container).
///
/// The public keys live in the clear so that anyone can re-randomize, which
/// means anyone with write access can replace them. A session that then
/// encrypted its own blocks under a substituted key would hand the
/// substituting party the ability to recognise its fresh writes. Hashing the
/// stored key into the keyslot AAD makes the unlock itself fail (as
/// [`Error::WrongSecret`], the one generic unlock
/// error) whenever the stored key is not the one the session was created
/// with, so no write ever happens under a substituted key.
#[must_use]
pub fn keyslot_aad(domain: &[u8], slot: u8, pk_bytes: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    let pk_hash = Sha256::digest(pk_bytes);
    encode_parts(&[domain, b"bordercrypt.v1.keyslot-aad", &[slot], &pk_hash])
}

/// AAD binding a block ciphertext to its `(slot, block)` position, preventing
/// replay of a block at another position under the same session keys.
#[must_use]
pub fn block_aad(domain: &[u8], slot: u8, block: u64) -> Vec<u8> {
    encode_parts(&[
        domain,
        b"bordercrypt.v1.block-aad",
        &[slot],
        &block.to_be_bytes(),
    ])
}

// -------------------------------------------------------------------------
// AEAD
// -------------------------------------------------------------------------

/// AES-256-SIV encrypt. Output length is `pt.len() + AEAD_TAG_SIZE`.
pub fn aead_encrypt(
    key: &[u8; AEAD_KEY_SIZE],
    nonce: &[u8; AEAD_NONCE_SIZE],
    pt: &[u8],
    aad: &[u8],
) -> Vec<u8> {
    let cipher = Aes256SivAead::new(key.into());
    cipher
        .encrypt(nonce.into(), Payload { msg: pt, aad })
        .expect("AES-SIV encryption is infallible")
}

/// AES-256-SIV decrypt. Returns `None` on any authentication failure — a
/// single generic outcome, so there is no decryption oracle.
pub fn aead_decrypt(
    key: &[u8; AEAD_KEY_SIZE],
    nonce: &[u8; AEAD_NONCE_SIZE],
    ct: &[u8],
    aad: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    let cipher = Aes256SivAead::new(key.into());
    cipher
        .decrypt(nonce.into(), Payload { msg: ct, aad })
        .ok()
        .map(Zeroizing::new)
}

// -------------------------------------------------------------------------
// pq-rerand bindings (byte-oriented)
// -------------------------------------------------------------------------

/// A fast userspace CSPRNG freshly seeded from the OS entropy source.
///
/// pq-rerand's Gaussian samplers draw one `u64` **per polynomial
/// coefficient** — tens of thousands of RNG calls per encryption or
/// re-randomization. Feeding them `OsRng` directly turns every draw into a
/// `getrandom` syscall and makes the RNG (not the lattice arithmetic) the
/// dominant cost, ~20× slower than the arithmetic itself. Instead, each
/// pq operation seeds a [`rand::rngs::StdRng`] (ChaCha-based, `CryptoRng`)
/// with 256 bits of fresh OS entropy and expands in userspace — the same
/// construction pq-rerand's own batch API and benchmarks use. One OS call
/// per operation, cryptographically equivalent output.
fn fast_rng() -> rand::rngs::StdRng {
    rand::rngs::StdRng::from_entropy()
}

// -------------------------------------------------------------------------
// Stack hygiene
// -------------------------------------------------------------------------
//
// pq-rerand passes keys and 16–32 KiB temporaries by value. Every such move
// leaves a copy in a stack frame that is dead by the time the call returns,
// and zeroize-on-drop only clears a value's final location. After a session
// is locked those dead frames would still hold the lattice secret key, the
// last encryption's randomness, or a decryption output (which, for a
// crafted ciphertext, can equal the negated secret key).
//
// Every lattice operation therefore runs through [`bleached`]: the
// operation executes in its own non-inlined frame, and once it has
// returned, a second non-inlined frame of at least the operation's stack
// depth is overwritten with zeros on top of the same region. Secret keys
// are moved to the heap *inside* the bleached frame and never moved again.
// This is best effort (Rust gives no control over compiler temporaries);
// `tests/stack_residue.rs` scans the stack to check that it holds.

/// Stack depth, in 8-byte words, overwritten after key generation,
/// encryption and re-randomization (pq-rerand needs up to ~950 KiB there
/// in unoptimized builds).
const BLEACH_DEEP: usize = (1 << 20) / 8;
/// Depth overwritten after key parsing and decryption (≤ ~250 KiB).
const BLEACH_SHALLOW: usize = (512 << 10) / 8;

#[inline(never)]
fn bleach_stack<const WORDS: usize>() {
    let mut buf = [0u64; WORDS];
    buf.zeroize(); // volatile writes: not elided
    std::hint::black_box(&buf);
}

#[inline(never)]
fn run_isolated<R>(f: impl FnOnce() -> R) -> R {
    f()
}

/// Run `f` in its own stack frame, then overwrite `WORDS` words of the
/// stack region it used. `R` must not itself carry secrets by value (return
/// them boxed or in a `Zeroizing` heap buffer).
fn bleached<const WORDS: usize, R>(f: impl FnOnce() -> R) -> R {
    let r = run_isolated(f);
    bleach_stack::<WORDS>();
    r
}

/// Generate a fresh pq-rerand keypair (fresh OS-seeded CSPRNG per call).
/// The secret key is returned on the heap and is zeroized on drop.
#[must_use]
pub fn pq_keygen() -> (PublicKey, Box<SecretKey>) {
    bleached::<BLEACH_DEEP, _>(|| {
        let mut rng = fast_rng();
        let (sk, pk) = pq_rerand::keygen::keygen(&mut rng, &NTT_CONTEXT);
        (pk, Box::new(sk))
    })
}

/// Encrypt an exact `PQ_MSG_SIZE` message into a `BLOCK_SIZE` ciphertext
/// (noise-flooded, so fresh encryptions and long re-randomization chains have
/// indistinguishable noise profiles).
#[must_use]
pub fn pq_encrypt(pk: &PublicKey, msg: &[u8; PQ_MSG_SIZE]) -> Vec<u8> {
    bleached::<BLEACH_DEEP, _>(|| {
        let mut rng = fast_rng();
        let mut coeffs = pq_rerand::encoding::encode(msg);
        let ct = pq_rerand::encrypt::encrypt_slot(
            &mut rng,
            &NTT_CONTEXT,
            pk,
            &coeffs,
            pq_rerand::params::SIGMA_FLOOD,
        );
        coeffs.zeroize();
        pq_rerand::serialize::serialize_slot(&ct)
    })
}

/// Decrypt a `BLOCK_SIZE` ciphertext to its `PQ_MSG_SIZE` message.
///
/// pq-rerand decryption is CPA and never fails on well-formed input; a
/// malformed block (limbs out of range) yields `None`. Authenticity is the
/// inner AEAD's job.
#[must_use]
pub fn pq_decrypt(sk: &SecretKey, block: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    // The raw output is key material for unauthenticated input (a crafted
    // ciphertext can make it equal the negated secret key): it lives only
    // in a zeroizing heap buffer and its stack copies are overwritten.
    bleached::<BLEACH_SHALLOW, _>(|| {
        let ct = pq_rerand::serialize::deserialize_slot(block)?;
        let mut coeffs = pq_rerand::decrypt::decrypt_slot(&NTT_CONTEXT, sk, &ct);
        let msg = Zeroizing::new(pq_rerand::encoding::decode(&coeffs));
        coeffs.zeroize();
        Some(msg)
    })
}

/// Public re-randomization; `None` if the input is not a well-formed ciphertext.
#[must_use]
pub fn pq_rerandomize(pk: &PublicKey, block: &[u8]) -> Option<Vec<u8>> {
    bleached::<BLEACH_DEEP, _>(|| {
        let ct = pq_rerand::serialize::deserialize_slot(block)?;
        let mut rng = fast_rng();
        let ct2 = pq_rerand::rerandomize::rerandomize_slot(&mut rng, &NTT_CONTEXT, pk, &ct);
        Some(pq_rerand::serialize::serialize_slot(&ct2))
    })
}

// -------------------------------------------------------------------------
// Block pipeline (AEAD-inside-pq framing)
// -------------------------------------------------------------------------

/// Build a genuine block: `pq.Enc(pk, nonce ‖ AEAD(key, nonce, plaintext, aad))`.
///
/// `plaintext` must be exactly `PLAINTEXT_SIZE` bytes.
pub fn encrypt_block(
    pk: &PublicKey,
    key: &[u8; AEAD_KEY_SIZE],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    debug_assert_eq!(plaintext.len(), PLAINTEXT_SIZE);
    let mut nonce = [0u8; AEAD_NONCE_SIZE];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let aead_ct = aead_encrypt(key, &nonce, plaintext, aad);
    debug_assert_eq!(aead_ct.len(), PLAINTEXT_SIZE + AEAD_TAG_SIZE);
    let mut msg = Zeroizing::new([0u8; PQ_MSG_SIZE]);
    msg[..AEAD_NONCE_SIZE].copy_from_slice(&nonce);
    msg[AEAD_NONCE_SIZE..].copy_from_slice(&aead_ct);
    pq_encrypt(pk, &msg)
}

/// Decrypt a genuine block back to its `PLAINTEXT_SIZE` payload, or `None` if
/// it is not a genuine block for these keys (cover, tampered, wrong keys) —
/// one generic outcome for all failure causes.
pub fn decrypt_block(
    sk: &SecretKey,
    key: &[u8; AEAD_KEY_SIZE],
    aad: &[u8],
    block: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    let msg = pq_decrypt(sk, block)?;
    if msg.len() != PQ_MSG_SIZE {
        return None;
    }
    let (nonce, aead_ct) = msg.split_at(AEAD_NONCE_SIZE);
    let nonce: &[u8; AEAD_NONCE_SIZE] = nonce.try_into().ok()?;
    aead_decrypt(key, nonce, aead_ct, aad)
}

/// A cover block: a valid pq ciphertext of a uniformly random message.
///
/// Indistinguishable (IND$, noise-flooded) from a genuine block and from a
/// re-randomized block, but never AEAD-verifies under any session key. (A
/// random message and an AEAD frame under a throwaway key are identically
/// distributed to any observer without the key, so the cheap variant is used.)
pub fn cover_block(pk: &PublicKey) -> Vec<u8> {
    let mut msg = Zeroizing::new([0u8; PQ_MSG_SIZE]);
    rand::rngs::OsRng.fill_bytes(msg.as_mut());
    pq_encrypt(pk, &msg)
}

/// Generate `count` cover blocks under one public key, parallelized across
/// cores. Used to fill freshly formatted / grown capacity quickly.
pub fn cover_blocks_batch(pk: &PublicKey, count: usize) -> Vec<Vec<u8>> {
    let mut msgs = Vec::with_capacity(count);
    for _ in 0..count {
        let mut raw = Zeroizing::new([0u8; PQ_MSG_SIZE]);
        rand::rngs::OsRng.fill_bytes(raw.as_mut());
        msgs.push(pq_rerand::encoding::encode(raw.as_ref()));
    }
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let cts = pq_rerand::batch::encrypt_batch(
        &NTT_CONTEXT,
        pk,
        &msgs,
        pq_rerand::params::SIGMA_FLOOD,
        &seed,
    );
    for m in &mut msgs {
        m.zeroize();
    }
    cts.iter()
        .map(pq_rerand::serialize::serialize_slot)
        .collect()
}

/// Re-randomize an existing block in place semantics; if it is not a
/// well-formed ciphertext (corrupt region), heal it with a fresh cover block.
/// The result is always a valid `BLOCK_SIZE` ciphertext under `pk`.
pub fn rerandomize_or_cover(pk: &PublicKey, block: &[u8]) -> Vec<u8> {
    match pq_rerandomize(pk, block) {
        Some(ct) => ct,
        None => cover_block(pk),
    }
}

// -------------------------------------------------------------------------
// Forensic self-assessment (feature `forensics`)
// -------------------------------------------------------------------------

/// Number of ring coefficients per block (`N = 4096`); the length of the
/// noise vector returned by [`decryption_noise`].
#[cfg(feature = "forensics")]
pub const NOISE_LEN: usize = pq_rerand::params::N;

/// Recover the pq-rerand **decryption noise** of a `BLOCK_SIZE` ciphertext
/// under `sk`: the center-lifted `q₂`-limb of `v = c₀ − c₁·s`, one signed
/// coefficient per ring position ([`NOISE_LEN`] entries). Because the
/// message lives only in the `t`-limb (`Δ·M ≡ 0 mod q₂`), this limb is pure
/// noise: flood packet + base packet + one packet per public
/// re-randomization since the block's last fresh encryption. It is defined
/// for *every* well-formed block under `sk`'s key (genuine, cover, or
/// re-randomized alike); `None` only if `block` is not a well-formed
/// ciphertext.
///
/// This is the quantity the paper's coerced-key-holder attack reads: the
/// flood packet is present in both snapshots of one block and cancels under
/// subtraction, so `‖ν(after) − ν(before)‖²` grows linearly with the number
/// of re-randomizations between the snapshots (see [`age_estimate`]).
#[cfg(feature = "forensics")]
#[must_use]
pub fn decryption_noise(sk: &SecretKey, block: &[u8]) -> Option<Vec<i64>> {
    use pq_rerand::ntt::{pointwise_mul, pointwise_sub};
    use pq_rerand::params::Q2;
    let ct = pq_rerand::serialize::deserialize_slot(block)?;
    // c₁·s in the q₂ limb: forward NTT of c₁, pointwise product with the
    // cached NTT of s, inverse NTT.
    let mut cs = ct.c1_q2;
    NTT_CONTEXT.tables_q2.forward(&mut cs);
    let mut cs = pointwise_mul(&cs, &sk.s_ntt_q2, Q2);
    NTT_CONTEXT.tables_q2.inverse(&mut cs);
    let v = pointwise_sub(&ct.c0_q2, &cs, Q2);
    let half = i64::from(Q2 / 2);
    let q2 = i64::from(Q2);
    Some(
        v.iter()
            .map(|&x| {
                let x = i64::from(x);
                if x > half {
                    x - q2
                } else {
                    x
                }
            })
            .collect(),
    )
}

/// Squared Euclidean norm of the **centered modular difference**
/// `(a − b) mod q₂` of two noise vectors (`f64`; exact for the magnitudes
/// involved).
///
/// The difference is reduced modulo `q₂` before squaring because a block's
/// recovered noise is only "small" when the block was encrypted under the
/// key `sk` belongs to. A session's unwritten blocks are format-time filler
/// encrypted under the slot's *previous* (pre-`create_session`) key, so
/// their `ν` is uniform modulo `q₂`; the sum of re-randomization packets
/// added between two snapshots is nevertheless exactly `(ν' − ν) mod q₂`
/// (re-randomization is additive in the `q₂` limb), which is small and is
/// what the age estimator needs.
#[cfg(feature = "forensics")]
#[must_use]
pub fn noise_sq_distance(a: &[i64], b: &[i64]) -> f64 {
    let q2 = i64::from(pq_rerand::params::Q2);
    let half = q2 / 2;
    a.iter()
        .zip(b)
        .map(|(&x, &y)| {
            let mut d = x - y; // ∈ (−q₂, q₂)
            if d > half {
                d -= q2;
            } else if d < -half {
                d += q2;
            }
            let d = d as f64;
            d * d
        })
        .sum()
}

/// Attacker-side calibration of the per-packet energy `E‖η‖²` of one public
/// re-randomization under `pk` (whose secret key is `sk`): re-randomize
/// `block` `samples` times and average the squared norm of each successive
/// noise increment. Needs only the public key plus the (held) secret key —
/// exactly what a coerced decoy-key holder has. `None` if `block` is not a
/// well-formed ciphertext or `samples == 0`.
#[cfg(feature = "forensics")]
#[must_use]
pub fn packet_energy(sk: &SecretKey, pk: &PublicKey, block: &[u8], samples: usize) -> Option<f64> {
    if samples == 0 {
        return None;
    }
    let mut cur = block.to_vec();
    let mut prev = decryption_noise(sk, &cur)?;
    let mut acc = 0.0;
    for _ in 0..samples {
        cur = pq_rerandomize(pk, &cur)?;
        let next = decryption_noise(sk, &cur)?;
        acc += noise_sq_distance(&next, &prev);
        prev = next;
    }
    Some(acc / samples as f64)
}

/// The paper's **re-randomization age estimator**: given two snapshots of
/// the same block (same fresh-encryption ancestor) and the calibrated
/// per-packet energy from [`packet_energy`], return
/// `‖ν(after) − ν(before)‖² / E‖η‖²`, whose expectation is the number of
/// public re-randomizations applied between the snapshots. Byte-identical
/// snapshots give exactly `0`. `None` if either block is malformed.
#[cfg(feature = "forensics")]
#[must_use]
pub fn age_estimate(
    sk: &SecretKey,
    before: &[u8],
    after: &[u8],
    packet_energy: f64,
) -> Option<f64> {
    if before == after {
        return Some(0.0);
    }
    let a = decryption_noise(sk, before)?;
    let b = decryption_noise(sk, after)?;
    Some(noise_sq_distance(&a, &b) / packet_energy)
}

/// Parse a `PQ_SK_BYTES` slice into a heap-held `SecretKey`
/// (`ZeroizeOnDrop` upstream; never moved after this call).
pub fn secret_key_from_bytes(bytes: &[u8]) -> Result<Box<SecretKey>> {
    bleached::<BLEACH_SHALLOW, _>(|| SecretKey::from_bytes(bytes).map(Box::new))
        .ok_or(Error::Corrupted)
}

/// Parse a `PQ_PK_BYTES` slice into a `PublicKey`.
pub fn public_key_from_bytes(bytes: &[u8]) -> Result<PublicKey> {
    PublicKey::from_bytes(bytes).ok_or(Error::BadContainer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_parts_is_injective_on_boundaries() {
        // Same concatenated bytes, different field split → different encodings.
        let a = encode_parts(&[b"ab", b"c"]);
        let b = encode_parts(&[b"a", b"bc"]);
        assert_ne!(a, b);
        let c = encode_parts(&[b"abc"]);
        assert_ne!(a, c);
        assert_ne!(b, c);
    }

    #[test]
    fn derived_keys_differ_per_context() {
        let secret = [7u8; 32];
        let salt = [1u8; 32];
        let k1 = keyslot_wrap_key(b"app", &salt, &secret, 0);
        let k2 = keyslot_wrap_key(b"app", &salt, &secret, 1);
        let k3 = keyslot_wrap_key(b"other", &salt, &secret, 0);
        let k4 = keyslot_wrap_key(b"app", &[2u8; 32], &secret, 0);
        assert_ne!(k1.as_ref(), k2.as_ref());
        assert_ne!(k1.as_ref(), k3.as_ref());
        assert_ne!(k1.as_ref(), k4.as_ref());

        let root = [9u8; ROOT_KEY_SIZE];
        let b1 = block_key(b"app", &salt, &root, 0, 0);
        let b2 = block_key(b"app", &salt, &root, 0, 1);
        let b3 = block_key(b"app", &salt, &root, 1, 0);
        assert_ne!(b1.as_ref(), b2.as_ref());
        assert_ne!(b1.as_ref(), b3.as_ref());
        // Wrap keys and block keys must live in disjoint contexts even with
        // identical inputs.
        let w = keyslot_wrap_key(b"app", &salt, &root, 0);
        assert_ne!(w.as_ref(), b1.as_ref());
    }

    #[test]
    fn aead_roundtrip_and_tamper() {
        let key = [3u8; AEAD_KEY_SIZE];
        let nonce = [5u8; AEAD_NONCE_SIZE];
        let ct = aead_encrypt(&key, &nonce, b"payload", b"aad");
        assert_eq!(ct.len(), 7 + AEAD_TAG_SIZE);
        let pt = aead_decrypt(&key, &nonce, &ct, b"aad").unwrap();
        assert_eq!(pt.as_slice(), b"payload");
        assert!(aead_decrypt(&key, &nonce, &ct, b"other-aad").is_none());
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert!(aead_decrypt(&key, &nonce, &bad, b"aad").is_none());
    }

    #[test]
    fn block_pipeline_roundtrip_cover_and_rerand() {
        let (pk, sk) = pq_keygen();
        let key = [8u8; AEAD_KEY_SIZE];
        let aad = block_aad(b"test", 0, 42);
        let pt = vec![0x5au8; PLAINTEXT_SIZE];

        let block = encrypt_block(&pk, &key, &aad, &pt);
        assert_eq!(block.len(), BLOCK_SIZE);
        let out = decrypt_block(&sk, &key, &aad, &block).unwrap();
        assert_eq!(out.as_slice(), pt.as_slice());

        // Re-randomization preserves the plaintext but changes every byte-range
        // observably (fresh randomness).
        let rr = pq_rerandomize(&pk, &block).unwrap();
        assert_ne!(rr, block);
        let out2 = decrypt_block(&sk, &key, &aad, &rr).unwrap();
        assert_eq!(out2.as_slice(), pt.as_slice());

        // Cover blocks never verify.
        let cover = cover_block(&pk);
        assert!(decrypt_block(&sk, &key, &aad, &cover).is_none());

        // Wrong position (AAD) never verifies.
        let aad2 = block_aad(b"test", 0, 43);
        assert!(decrypt_block(&sk, &key, &aad2, &block).is_none());
    }

    /// The flood packet cancels under snapshot subtraction and the squared
    /// noise increment counts re-randomizations (the paper's age channel).
    #[cfg(feature = "forensics")]
    #[test]
    fn decryption_noise_counts_rerandomizations() {
        let (pk, sk) = pq_keygen();
        let block = cover_block(&pk);
        let nu0 = decryption_noise(&sk, &block).unwrap();
        assert_eq!(nu0.len(), NOISE_LEN);
        // Flood-level magnitude: per-coordinate std ≈ 2.7e7, far below q₂/2.
        let rms = (nu0.iter().map(|&x| (x as f64).powi(2)).sum::<f64>() / NOISE_LEN as f64).sqrt();
        assert!(rms > 1.0e7 && rms < 1.0e8, "flood rms {rms}");

        // Calibrate the per-packet energy; it must match the analytic
        // τ² N = (σ² + 2Nσ⁴)·N to within a few percent.
        let energy = packet_energy(&sk, &pk, &block, 32).unwrap();
        let sigma2 = 3.2f64 * 3.2;
        let tau2 = sigma2 + 2.0 * NOISE_LEN as f64 * sigma2 * sigma2;
        let expect = tau2 * NOISE_LEN as f64;
        assert!(
            (energy / expect - 1.0).abs() < 0.05,
            "packet energy {energy} vs analytic {expect}"
        );

        // Unchanged block: age exactly 0. After r re-randomizations: ≈ r.
        assert_eq!(age_estimate(&sk, &block, &block, energy).unwrap(), 0.0);
        let mut cur = block.clone();
        for r in 1..=6u32 {
            cur = pq_rerandomize(&pk, &cur).unwrap();
            let est = age_estimate(&sk, &block, &cur, energy).unwrap();
            assert!(
                (est - f64::from(r)).abs() < 0.25 * f64::from(r) + 0.2,
                "age estimate {est} for r = {r}"
            );
        }
        // Malformed input is reported, not mis-decrypted.
        assert!(decryption_noise(&sk, &[0u8; 10]).is_none());
    }
}
