//! Cryptographic layer: primitive bindings, key schedule, and the block
//! encode/decode pipeline.
//!
//! All primitives are pinned here so the rest of the crate is primitive-agnostic:
//! * **pq-rerand**: post-quantum re-randomizable PKE (outer block layer).
//! * **AES-256-SIV**: misuse-resistant AEAD (authenticity + confidentiality of
//!   the payload; its ciphertexts are indistinguishable from random).
//! * **HKDF-SHA256**: key derivation.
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
//! domain separator**, a **crate-unique label**, and all position indices, all
//! fields length-prefixed ([`encode_parts`]), so no two contexts can collide
//! even for adversarial domain strings. No label is used twice in the crate.

use aes_siv::{
    aead::{Aead, KeyInit, Payload},
    Aes256SivAead,
};
use chacha20::ChaCha20Rng;
use hkdf::Hkdf;
use rand::{Rng, RngExt, SeedableRng, TryRng};
use sha2::Sha256;
use zeroize::Zeroizing;

use pq_rerand::{CiphertextSlot, Flooding, PublicKey, SecretKey};

use crate::error::{Error, Result};

/// pq-rerand message (plaintext-slot) size in bytes.
pub const PQ_MSG_SIZE: usize = pq_rerand::params::SLOT_BYTES; // 15_872
/// pq-rerand ciphertext-slot size in bytes == on-disk block size.
pub const PQ_CT_SIZE: usize = CiphertextSlot::BYTES; // 65_536
/// Serialized pq-rerand public-key size (1-byte format version + 4 limbs).
pub const PQ_PK_BYTES: usize = PublicKey::BYTES; // 65_537
/// Serialized pq-rerand secret-key size (1-byte format version + 2 limbs).
pub const PQ_SK_BYTES: usize = SecretKey::BYTES; // 32_769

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
// OS CSPRNG helpers
// -------------------------------------------------------------------------

/// Fill `dst` directly from the operating-system CSPRNG.
pub(crate) fn os_fill_bytes(dst: &mut [u8]) {
    rand::rngs::SysRng
        .try_fill_bytes(dst)
        .expect("OS CSPRNG unavailable");
}

/// Uniform `u64` in `range` from a freshly OS-seeded CSPRNG.
pub(crate) fn os_random_range(range: core::ops::Range<u64>) -> u64 {
    fast_rng().random_range(range)
}

/// A fast, zeroizing userspace CSPRNG freshly seeded with 256 bits of OS
/// entropy per operation.
///
/// pq-rerand's Gaussian samplers draw multiple `u64` words per polynomial
/// coefficient (tens of thousands of RNG calls per encryption or
/// re-randomization). Feeding `SysRng` directly turns every draw into a
/// `getrandom` syscall and makes the RNG (not the lattice arithmetic) the
/// dominant cost. Seeding a fresh `ChaCha20Rng` (zeroized on drop via the
/// `chacha20/zeroize` feature) uses one OS entropy call per operation with
/// cryptographically equivalent output and no surviving generator state.
fn fast_rng() -> ChaCha20Rng {
    let mut seed = Zeroizing::new([0u8; 32]);
    os_fill_bytes(seed.as_mut());
    ChaCha20Rng::from_seed(*seed)
}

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
/// [`Error::WrongSecret`], the one generic unlock error) whenever the stored
/// key is not the one the session was created with, so no write ever happens
/// under a substituted key.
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

/// AES-256-SIV decrypt. Returns `None` on any authentication failure (a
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
//
// pq-rerand v0.3.0 keeps all secret/public/ciphertext limbs on the heap,
// computes secrets in place, zeroizes transient heap buffers on drop, and
// wipes the stack frames used during sampling and encryption. bordercrypt
// additionally uses a zeroizing `ChaCha20Rng` and passes AEAD verification
// directly into `pq_rerand::decrypt_slot` so unauthenticated payloads never
// leave pq-rerand's zeroized buffer (`tests/stack_residue.rs` scans the
// thread stack for both lattice and symmetric key material after lock).

/// Generate a fresh pq-rerand keypair (fresh OS-seeded CSPRNG per call).
/// The secret key's limbs live in zeroized heap storage.
#[must_use]
pub fn pq_keygen() -> (PublicKey, Box<SecretKey>) {
    let mut rng = fast_rng();
    let (sk, pk) = pq_rerand::keygen(&mut rng);
    (pk, Box::new(sk))
}

/// Encrypt an exact `PQ_MSG_SIZE` message into a `BLOCK_SIZE` ciphertext
/// (noise-flooded with [`Flooding::Standard`], so fresh encryptions and long
/// re-randomization chains have indistinguishable noise profiles).
#[must_use]
pub fn pq_encrypt(pk: &PublicKey, msg: &[u8; PQ_MSG_SIZE]) -> Vec<u8> {
    let mut rng = fast_rng();
    let ct = pq_rerand::encrypt_slot(&mut rng, pk, msg, Flooding::Standard);
    ct.to_bytes()
}

/// Public re-randomization; `None` if the input is not a well-formed ciphertext.
#[must_use]
pub fn pq_rerandomize(pk: &PublicKey, block: &[u8]) -> Option<Vec<u8>> {
    let ct = CiphertextSlot::from_bytes(block)?;
    let mut rng = fast_rng();
    let ct2 = pq_rerand::rerandomize_slot(&mut rng, pk, &ct);
    Some(ct2.to_bytes())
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
    os_fill_bytes(&mut nonce);
    let aead_ct = aead_encrypt(key, &nonce, plaintext, aad);
    debug_assert_eq!(aead_ct.len(), PLAINTEXT_SIZE + AEAD_TAG_SIZE);
    let mut msg = Box::new(Zeroizing::new([0u8; PQ_MSG_SIZE]));
    msg[..AEAD_NONCE_SIZE].copy_from_slice(&nonce);
    msg[AEAD_NONCE_SIZE..].copy_from_slice(&aead_ct);
    pq_encrypt(pk, &msg)
}

/// Decrypt a genuine block back to its `PLAINTEXT_SIZE` payload, or `None` if
/// it is not a genuine block for these keys (cover, tampered, malformed, wrong
/// keys), yielding one generic outcome for all failure causes.
///
/// Uses `pq_rerand::decrypt_slot`'s single-call authenticated-decryption API:
/// the raw lattice payload only exists inside pq-rerand's zeroizing heap
/// buffer for the duration of the AES-SIV check, and decode failures run the
/// same check on an all-zero slot before returning `None`.
pub fn decrypt_block(
    sk: &SecretKey,
    key: &[u8; AEAD_KEY_SIZE],
    aad: &[u8],
    block: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    let ct = CiphertextSlot::from_bytes(block)?;
    pq_rerand::decrypt_slot(sk, &ct, |payload| {
        let (nonce, aead_ct) = payload.split_at(AEAD_NONCE_SIZE);
        let nonce: &[u8; AEAD_NONCE_SIZE] = nonce.try_into().ok()?;
        aead_decrypt(key, nonce, aead_ct, aad)
    })
}

/// A cover (filler) block: a valid pq ciphertext of a uniformly random message.
///
/// Indistinguishable (IND$, noise-flooded) from a genuine block and from a
/// re-randomized block, but never AEAD-verifies under any session key. (A
/// random message and an AEAD frame under a throwaway key are identically
/// distributed to any observer without the key, so the cheap variant is used.)
pub fn cover_block(pk: &PublicKey) -> Vec<u8> {
    let mut msg = Box::new(Zeroizing::new([0u8; PQ_MSG_SIZE]));
    os_fill_bytes(&mut msg[..]);
    pq_encrypt(pk, &msg)
}

/// Generate `count` cover blocks under one public key, parallelized across
/// cores. Used to fill freshly formatted / grown capacity quickly.
pub fn cover_blocks_batch(pk: &PublicKey, count: usize) -> Vec<Vec<u8>> {
    let mut rng = fast_rng();
    let mut payloads = vec![[0u8; PQ_MSG_SIZE]; count];
    for p in &mut payloads {
        rng.fill_bytes(p);
    }
    let cts = pq_rerand::encrypt_batch(&mut rng, pk, &payloads, Flooding::Standard);
    cts.iter().map(CiphertextSlot::to_bytes).collect()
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

/// Self-contained negacyclic NTT matching pq-rerand's public-key/key-cache
/// convention (bit-reversed Cooley-Tukey forward, Gentleman-Sande inverse) so
/// that forensic noise extraction and stack-residue tests do not depend on
/// private pq-rerand internals.
#[cfg(feature = "forensics")]
mod forensics_ntt {
    use pq_rerand::params::{N, Q2, T};
    use std::sync::LazyLock;

    const fn powmod(base: u32, mut exp: u64, m: u32) -> u32 {
        let mut result: u64 = 1;
        let mut b = base as u64 % m as u64;
        let modulus = m as u64;
        while exp > 0 {
            if exp & 1 == 1 {
                result = result * b % modulus;
            }
            b = b * b % modulus;
            exp >>= 1;
        }
        result as u32
    }

    const fn bit_reverse(mut x: usize, bits: usize) -> usize {
        let mut r = 0;
        let mut i = 0;
        while i < bits {
            r = (r << 1) | (x & 1);
            x >>= 1;
            i += 1;
        }
        r
    }

    const fn find_psi(p: u32) -> u32 {
        let two_n = 2 * N as u64;
        let exp = (p as u64 - 1) / two_n;
        let mut g = 2u32;
        while g < 200 {
            let w = powmod(g, exp, p);
            if w != 0 && w != 1 && powmod(w, N as u64, p) == p - 1 {
                return w;
            }
            g += 1;
        }
        panic!("no 2N-th root of unity found");
    }

    pub struct Tables {
        modulus: u32,
        n_inv: u32,
        psi_rev: Vec<u32>,
        psi_inv_rev: Vec<u32>,
    }

    impl Tables {
        fn new(p: u32) -> Self {
            let psi = find_psi(p);
            let psi_inv = powmod(psi, p as u64 - 2, p);
            let n_inv = powmod(N as u32, p as u64 - 2, p);
            let log_n = N.trailing_zeros() as usize;
            let mut psi_rev = vec![0u32; N];
            let mut psi_inv_rev = vec![0u32; N];
            for k in 0..N {
                let e = bit_reverse(k, log_n) as u64;
                psi_rev[k] = powmod(psi, e, p);
                psi_inv_rev[k] = powmod(psi_inv, e, p);
            }
            Self {
                modulus: p,
                n_inv,
                psi_rev,
                psi_inv_rev,
            }
        }

        pub fn forward(&self, a: &mut [u32]) {
            let p = self.modulus as u64;
            let mut t = N;
            let mut m = 1;
            while m < N {
                t >>= 1;
                for i in 0..m {
                    let j1 = 2 * i * t;
                    let s = self.psi_rev[m + i] as u64;
                    for j in j1..j1 + t {
                        let u = a[j] as u64;
                        let v = a[j + t] as u64 * s % p;
                        a[j] = ((u + v) % p) as u32;
                        a[j + t] = ((u + p - v) % p) as u32;
                    }
                }
                m <<= 1;
            }
        }

        pub fn inverse(&self, a: &mut [u32]) {
            let p = self.modulus as u64;
            let mut t = 1;
            let mut m = N;
            while m > 1 {
                let h = m >> 1;
                let mut j1 = 0;
                for i in 0..h {
                    let s = self.psi_inv_rev[h + i] as u64;
                    for j in j1..j1 + t {
                        let u = a[j] as u64;
                        let w = a[j + t] as u64;
                        a[j] = ((u + w) % p) as u32;
                        a[j + t] = ((u + p - w) % p * s % p) as u32;
                    }
                    j1 += 2 * t;
                }
                t <<= 1;
                m >>= 1;
            }
            let n_inv = self.n_inv as u64;
            for x in a.iter_mut() {
                *x = (*x as u64 * n_inv % p) as u32;
            }
        }
    }

    pub static TABLES_T: LazyLock<Tables> = LazyLock::new(|| Tables::new(T));
    pub static TABLES_Q2: LazyLock<Tables> = LazyLock::new(|| Tables::new(Q2));
}

/// Extract all four internal representations of a `SecretKey`
/// (`[s_t, s_q2, s_ntt_t, s_ntt_q2]`) for the stack-residue scan in
/// `tests/stack_residue.rs`.
#[cfg(feature = "forensics")]
#[must_use]
pub fn secret_key_forms(sk: &SecretKey) -> [Vec<u32>; 4] {
    let bytes = sk.to_bytes();
    let n = pq_rerand::params::N;
    let parse_limb = |slice: &[u8]| -> Vec<u32> {
        slice
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_le_bytes(*c))
            .collect()
    };
    let s_t = parse_limb(&bytes[1..1 + n * 4]);
    let s_q2 = parse_limb(&bytes[1 + n * 4..1 + 2 * n * 4]);
    let mut s_ntt_t = s_t.clone();
    let mut s_ntt_q2 = s_q2.clone();
    forensics_ntt::TABLES_T.forward(&mut s_ntt_t);
    forensics_ntt::TABLES_Q2.forward(&mut s_ntt_q2);
    [s_t, s_q2, s_ntt_t, s_ntt_q2]
}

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
    use pq_rerand::params::{N, Q2};
    // Validate ciphertext well-formedness first (length and coefficient ranges).
    let _ = CiphertextSlot::from_bytes(block)?;
    let sk_bytes = sk.to_bytes();
    let mut s_ntt_q2: Vec<u32> = sk_bytes[1 + N * 4..1 + 2 * N * 4]
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect();
    forensics_ntt::TABLES_Q2.forward(&mut s_ntt_q2);

    // Serialized CiphertextSlot layout: [c0_t, c0_q2, c1_t, c1_q2] (each N×4 LE bytes).
    let limb_bytes = N * 4;
    let c0_q2: Vec<u32> = block[limb_bytes..2 * limb_bytes]
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect();
    let mut cs: Vec<u32> = block[3 * limb_bytes..4 * limb_bytes]
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect();

    forensics_ntt::TABLES_Q2.forward(&mut cs);
    let q2_u64 = u64::from(Q2);
    for (x, &s) in cs.iter_mut().zip(s_ntt_q2.iter()) {
        *x = (u64::from(*x) * u64::from(s) % q2_u64) as u32;
    }
    forensics_ntt::TABLES_Q2.inverse(&mut cs);

    let half = i64::from(Q2 / 2);
    let q2 = i64::from(Q2);
    Some(
        c0_q2
            .iter()
            .zip(cs.iter())
            .map(|(&c0, &c1s)| {
                let v = (i64::from(c0) - i64::from(c1s)).rem_euclid(q2);
                if v > half {
                    v - q2
                } else {
                    v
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
/// noise increment. Needs only the public key plus the (held) secret key,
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
/// (`ZeroizeOnDrop` upstream; limbs live on the heap and are validated in
/// constant time).
pub fn secret_key_from_bytes(bytes: &[u8]) -> Result<Box<SecretKey>> {
    SecretKey::from_bytes(bytes)
        .map(Box::new)
        .ok_or(Error::Corrupted)
}

/// Parse a `PQ_PK_BYTES` slice into a `PublicKey` (rejects malformed or
/// degenerate keys).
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
        assert!(pk.verify_against(&sk));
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
