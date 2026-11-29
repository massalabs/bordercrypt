//! Matched symmetric baseline for the paper's cost comparison (Section 8,
//! "Why not symmetric encryption?").
//!
//! The baseline keeps everything about bordercrypt except the cipher: the
//! same container geometry (`n_slots` sessions, `T` stripes, two metadata
//! stripes, a one-block journal descriptor and an 8-stripe shadow area), the
//! same shadow-journal commit protocol (shadow + descriptor, flush, home
//! writes, flush, zero the shadow, flush, CLEAN descriptor, flush; a recovery
//! check of the shadow area before every write), and the same durable 1 KiB
//! messenger workload (an append commits the data stripe and the ping-pong
//! length record together). The one difference: every block is an
//! AES-256-SIV ciphertext under its own session's key, and a stripe rewrite
//! *re-encrypts* every block of the stripe, which needs every session's key,
//! instead of re-randomizing the other sessions' blocks with their public
//! keys.
//!
//! Two block sizes are measured, next to bordercrypt itself on the same file
//! system in the same run:
//!
//! * `same layout`: 64 KiB blocks, bordercrypt's layout and 4x expansion kept;
//! * `equal capacity`: 15,872-byte blocks, the AES-SIV ciphertext of one
//!   15,840-byte payload (1x expansion), the same payload per block.
//!
//! Usage: `cargo run --release --example symmetric_baseline -- <writable-dir> [messages]`
//! (the directory must be on a real file system, not tmpfs, for honest
//! `fsync` costs). Prints a table and one JSON line.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::Instant;

use rand::Rng;
use sha2::{Digest, Sha256};

use bordercrypt::crypto::{
    aead_decrypt, aead_encrypt, AEAD_KEY_SIZE, AEAD_NONCE_SIZE, AEAD_TAG_SIZE, BLOCK_SIZE,
    PLAINTEXT_SIZE,
};
use bordercrypt::layout::KEYSLOT_SIZE as BC_KEYSLOT_SIZE;
use bordercrypt::{create_session, format, FormatOptions, Volume};

const N_SLOTS: usize = 4;
const T: u64 = 1024; // stripes, two of them metadata
const META: u64 = 2;
const MAX_IO_STRIPES: u64 = 8;
const HEADER_SIZE: u64 = 64;
const KEYSLOT_SIZE: u64 = BC_KEYSLOT_SIZE as u64; // as in bordercrypt's layout
const DESC_SIZE: usize = 128;
const DOMAIN: &[u8] = b"bordercrypt.symmetric-baseline";
const MSG_BYTES: usize = 1024;

/// A fixed-layout container whose blocks are AES-256-SIV ciphertexts.
struct SymContainer {
    block: usize,
    payload: usize,
    keys: Vec<[u8; AEAD_KEY_SIZE]>, // one per slot: every write needs them all
    salt: [u8; 32],
    file: File,
    len: u64, // logical length of session 0
    meta_next: u64,
    seq: u64,
    bytes_written: u64,
}

impl SymContainer {
    fn journal_off(&self) -> u64 {
        let end = HEADER_SIZE + N_SLOTS as u64 * KEYSLOT_SIZE;
        end.div_ceil(self.block as u64) * self.block as u64
    }
    fn shadow_off(&self) -> u64 {
        self.journal_off() + self.block as u64
    }
    fn shadow_cap(&self) -> u64 {
        MAX_IO_STRIPES * N_SLOTS as u64 * self.block as u64
    }
    fn data_off(&self) -> u64 {
        self.shadow_off() + self.shadow_cap()
    }
    fn stripe_off(&self, b: u64) -> u64 {
        self.data_off() + b * N_SLOTS as u64 * self.block as u64
    }
    fn stripe_bytes(&self) -> usize {
        N_SLOTS * self.block
    }

    fn write_at(&mut self, off: u64, data: &[u8]) {
        self.file.seek(SeekFrom::Start(off)).unwrap();
        self.file.write_all(data).unwrap();
        self.bytes_written += data.len() as u64;
    }
    fn read_at(&mut self, off: u64, buf: &mut [u8]) {
        self.file.seek(SeekFrom::Start(off)).unwrap();
        self.file.read_exact(buf).unwrap();
    }
    fn flush(&mut self) {
        self.file.sync_data().unwrap();
    }

    fn aad(slot: usize, stripe: u64) -> Vec<u8> {
        let mut a = DOMAIN.to_vec();
        a.push(slot as u8);
        a.extend_from_slice(&stripe.to_be_bytes());
        a
    }

    /// nonce || AES-SIV(key, nonce, payload, aad): exactly `block` bytes.
    fn encrypt(&self, slot: usize, stripe: u64, pt: &[u8]) -> Vec<u8> {
        debug_assert_eq!(pt.len(), self.payload);
        let mut nonce = [0u8; AEAD_NONCE_SIZE];
        rand::rng().fill_bytes(&mut nonce);
        let mut out = Vec::with_capacity(self.block);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&aead_encrypt(
            &self.keys[slot],
            &nonce,
            pt,
            &Self::aad(slot, stripe),
        ));
        debug_assert_eq!(out.len(), self.block);
        out
    }

    fn decrypt(&self, slot: usize, stripe: u64, ct: &[u8]) -> Vec<u8> {
        let nonce: [u8; AEAD_NONCE_SIZE] = ct[..AEAD_NONCE_SIZE].try_into().unwrap();
        aead_decrypt(
            &self.keys[slot],
            &nonce,
            &ct[AEAD_NONCE_SIZE..],
            &Self::aad(slot, stripe),
        )
        .expect("baseline block authenticates")
        .to_vec()
    }

    /// Format: header, random keyslots, canonical journal, and a fresh
    /// encryption of zeros in every block of every slot (the filler).
    fn format(dir: &Path, block: usize) -> Self {
        let path = dir.join(format!("symmetric-baseline-{block}.bin"));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        let mut keys = Vec::new();
        for _ in 0..N_SLOTS {
            let mut k = [0u8; AEAD_KEY_SIZE];
            rand::rng().fill_bytes(&mut k);
            keys.push(k);
        }
        let mut salt = [0u8; 32];
        rand::rng().fill_bytes(&mut salt);
        let mut c = SymContainer {
            block,
            payload: block - AEAD_NONCE_SIZE - AEAD_TAG_SIZE,
            keys,
            salt,
            file,
            len: 0,
            meta_next: 0,
            seq: 0,
            bytes_written: 0,
        };
        let total = c.stripe_off(T);
        c.file.set_len(total).unwrap();
        let mut header = vec![0u8; HEADER_SIZE as usize];
        header[..8].copy_from_slice(b"symbase1");
        c.write_at(0, &header);
        let mut ks = vec![0u8; (N_SLOTS as u64 * KEYSLOT_SIZE) as usize];
        rand::rng().fill_bytes(&mut ks);
        c.write_at(HEADER_SIZE, &ks);
        let desc = c.clean_desc();
        c.write_at(c.journal_off(), &desc);
        // shadow area: already zero (set_len), as the canonical state requires
        let zeros = vec![0u8; c.payload];
        for b in 0..T {
            let mut stripe = Vec::with_capacity(c.stripe_bytes());
            for slot in 0..N_SLOTS {
                stripe.extend_from_slice(&c.encrypt(slot, b, &zeros));
            }
            let off = c.stripe_off(b);
            c.write_at(off, &stripe);
        }
        c.flush();
        c.bytes_written = 0;
        c
    }

    fn clean_desc(&self) -> Vec<u8> {
        let mut d = vec![0u8; DESC_SIZE];
        d[..8].copy_from_slice(b"sbjrnl01");
        d
    }

    /// The recovery check bordercrypt runs before every write: the
    /// descriptor must be CLEAN and the shadow area all zero.
    fn recover_check(&mut self) {
        let mut desc = vec![0u8; DESC_SIZE];
        self.read_at(self.journal_off(), &mut desc);
        assert_eq!(desc, self.clean_desc(), "journal not clean");
        let mut shadow = vec![0u8; self.shadow_cap() as usize];
        self.read_at(self.shadow_off(), &mut shadow);
        assert!(shadow.iter().all(|&x| x == 0), "shadow residue");
    }

    /// bordercrypt's `journal::commit`: shadow + descriptor, flush (commit
    /// point), home writes, flush, zero the used shadow, flush, CLEAN
    /// descriptor, flush.
    fn commit(&mut self, ranges: &[(u64, Vec<u8>)]) {
        let total: usize = ranges.iter().map(|(_, p)| p.len()).sum();
        let mut shadow = Vec::with_capacity(total);
        for (_, p) in ranges {
            shadow.extend_from_slice(p);
        }
        let mut h = Sha256::new();
        h.update(b"symmetric-baseline.journal");
        h.update(self.salt);
        for (off, p) in ranges {
            h.update(off.to_be_bytes());
            h.update((p.len() as u64).to_be_bytes());
        }
        for (_, p) in ranges {
            h.update(p);
        }
        let hash: [u8; 32] = h.finalize().into();
        let mut desc = vec![0u8; DESC_SIZE];
        desc[..8].copy_from_slice(b"sbjrnl01");
        desc[8] = ranges.len() as u8;
        for (i, (off, p)) in ranges.iter().enumerate() {
            desc[16 + i * 16..24 + i * 16].copy_from_slice(&off.to_be_bytes());
            desc[24 + i * 16..32 + i * 16].copy_from_slice(&(p.len() as u64).to_be_bytes());
        }
        desc[48..80].copy_from_slice(&hash);
        desc[80..88].copy_from_slice(&(total as u64).to_be_bytes());
        let shadow_off = self.shadow_off();
        let desc_off = self.journal_off();
        self.write_at(shadow_off, &shadow);
        self.write_at(desc_off, &desc);
        self.flush(); // commit point
        for (off, p) in ranges {
            self.write_at(*off, p);
        }
        self.flush();
        self.write_at(shadow_off, &vec![0u8; total]);
        self.flush();
        let clean = self.clean_desc();
        self.write_at(desc_off, &clean);
        self.flush();
    }

    /// Rewrite stripes `[b_first, b_last]`: every block of every slot is
    /// decrypted and re-encrypted under its own key with a fresh nonce
    /// (the symmetric "refresh"); session 0's blocks receive `patch`.
    fn build_span(&mut self, b_first: u64, b_last: u64, patch: Option<(u64, &[u8])>) -> Vec<u8> {
        let stripes = (b_last - b_first + 1) as usize;
        let mut span = vec![0u8; stripes * self.stripe_bytes()];
        let off = self.stripe_off(b_first);
        self.read_at(off, &mut span);
        for i in 0..stripes {
            let b = b_first + i as u64;
            for slot in 0..N_SLOTS {
                let r = (i * N_SLOTS + slot) * self.block..(i * N_SLOTS + slot + 1) * self.block;
                let mut pt = self.decrypt(slot, b, &span[r.clone()]);
                if slot == 0 {
                    if let Some((start, data)) = patch {
                        if b >= META {
                            let block_start = (b - META) * self.payload as u64;
                            let end = start + data.len() as u64;
                            let from = start.max(block_start);
                            let to = end.min(block_start + self.payload as u64);
                            if from < to {
                                let a = (from - block_start) as usize;
                                let z = (to - block_start) as usize;
                                pt[a..z].copy_from_slice(
                                    &data[(from - start) as usize..(to - start) as usize],
                                );
                            }
                        } else {
                            // metadata stripe: length record
                            pt[..8].copy_from_slice(&self.seq.to_be_bytes());
                            pt[8..16].copy_from_slice(&self.len.to_be_bytes());
                        }
                    }
                }
                let fresh = self.encrypt(slot, b, &pt);
                span[r].copy_from_slice(&fresh);
            }
        }
        span
    }

    /// A durable append of `msg` to session 0, packed into blocks: the data
    /// stripe(s) and the length record in one journaled commit.
    fn append(&mut self, msg: &[u8]) {
        self.recover_check();
        let start = self.len;
        let end = start + msg.len() as u64;
        let b_first = META + start / self.payload as u64;
        let b_last = META + (end - 1) / self.payload as u64;
        let data_span = self.build_span(b_first, b_last, Some((start, msg)));
        self.seq += 1;
        self.len = end;
        let mb = self.meta_next;
        let meta_span = self.build_span(mb, mb, Some((0, &[])));
        let ranges = vec![
            (self.stripe_off(b_first), data_span),
            (self.stripe_off(mb), meta_span),
        ];
        self.commit(&ranges);
        self.meta_next = 1 - mb;
    }
}

struct Stats {
    median_ms: f64,
    p95_ms: f64,
    mean_ms: f64,
}

fn stats(mut s: Vec<f64>) -> Stats {
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = s.len();
    let median = if n % 2 == 1 {
        s[n / 2]
    } else {
        (s[n / 2 - 1] + s[n / 2]) / 2.0
    };
    let p95 = s[((0.95 * n as f64).ceil() as usize).clamp(1, n) - 1];
    Stats {
        median_ms: median,
        p95_ms: p95,
        mean_ms: s.iter().sum::<f64>() / n as f64,
    }
}

fn run_symmetric(dir: &Path, block: usize, msgs: usize) -> (Stats, f64) {
    let mut c = SymContainer::format(dir, block);
    let msg = vec![0x42u8; MSG_BYTES];
    for _ in 0..5 {
        c.append(&msg); // warm-up
    }
    c.bytes_written = 0;
    let mut samples = Vec::with_capacity(msgs);
    for _ in 0..msgs {
        let t = Instant::now();
        c.append(&msg);
        samples.push(t.elapsed().as_secs_f64() * 1e3);
    }
    let per_msg_mib = c.bytes_written as f64 / msgs as f64 / (1024.0 * 1024.0);
    let _ = std::fs::remove_file(dir.join(format!("symmetric-baseline-{block}.bin")));
    (stats(samples), per_msg_mib)
}

fn run_bordercrypt(dir: &Path, msgs: usize) -> Stats {
    let path = dir.join("symmetric-baseline-bordercrypt.bc");
    let mut store = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .unwrap();
    format(
        &mut store,
        &FormatOptions::new(N_SLOTS as u8, T - META).growable(false),
    )
    .unwrap();
    create_session(&mut store, DOMAIN, 0, &[0x11; 32]).unwrap();
    create_session(&mut store, DOMAIN, 1, &[0x22; 32]).unwrap();
    let mut vol = Volume::open(&mut store, DOMAIN, 0, &[0x11; 32]).unwrap();
    let msg = vec![0x42u8; MSG_BYTES];
    for _ in 0..5 {
        let end = vol.len();
        vol.write_at(&mut store, end, &msg).unwrap();
    }
    let mut samples = Vec::with_capacity(msgs);
    for _ in 0..msgs {
        let end = vol.len();
        let t = Instant::now();
        vol.write_at(&mut store, end, &msg).unwrap();
        samples.push(t.elapsed().as_secs_f64() * 1e3);
    }
    drop(store);
    let _ = std::fs::remove_file(&path);
    stats(samples)
}

fn time_ms<F: FnMut()>(iters: u32, mut f: F) -> f64 {
    for _ in 0..3 {
        f();
    }
    let t = Instant::now();
    for _ in 0..iters {
        f();
    }
    t.elapsed().as_secs_f64() * 1e3 / f64::from(iters)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = args
        .get(1)
        .map(String::as_str)
        .unwrap_or_else(|| {
            eprintln!("usage: symmetric_baseline <writable-dir on a real file system> [messages]");
            std::process::exit(2);
        })
        .to_string();
    let msgs: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(200);
    let dir = Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();

    // Per-block primitive costs (one 64 KiB block; one equal-capacity block).
    let key = [7u8; AEAD_KEY_SIZE];
    let nonce = [3u8; AEAD_NONCE_SIZE];
    let big = vec![0x5au8; BLOCK_SIZE - AEAD_NONCE_SIZE - AEAD_TAG_SIZE];
    let small = vec![0x5au8; PLAINTEXT_SIZE];
    let ct_big = aead_encrypt(&key, &nonce, &big, b"aad");
    let ct_small = aead_encrypt(&key, &nonce, &small, b"aad");
    let enc_big = time_ms(200, || {
        let _ = aead_encrypt(&key, &nonce, &big, b"aad");
    });
    let dec_big = time_ms(200, || {
        let _ = aead_decrypt(&key, &nonce, &ct_big, b"aad").unwrap();
    });
    let enc_small = time_ms(200, || {
        let _ = aead_encrypt(&key, &nonce, &small, b"aad");
    });
    let dec_small = time_ms(200, || {
        let _ = aead_decrypt(&key, &nonce, &ct_small, b"aad").unwrap();
    });

    // The three containers, measured on the same file system in one run.
    let big_block = BLOCK_SIZE;
    let small_block = PLAINTEXT_SIZE + AEAD_NONCE_SIZE + AEAD_TAG_SIZE; // 15,872
    let bc = run_bordercrypt(dir, msgs);
    let (same, same_mib) = run_symmetric(dir, big_block, msgs);
    let (equal, equal_mib) = run_symmetric(dir, small_block, msgs);

    println!(
        "AES-256-SIV per block: 64 KiB enc {enc_big:.3} ms / dec {dec_big:.3} ms; \
         15,872 B enc {enc_small:.3} ms / dec {dec_small:.3} ms"
    );
    println!(
        "{:<34} {:>10} {:>9} {:>9} {:>12}",
        "durable 1 KiB append (n=4, T=1024)", "median ms", "p95 ms", "mean ms", "MiB/message"
    );
    println!(
        "{:<34} {:>10.2} {:>9.2} {:>9.2} {:>12.2}",
        "bordercrypt (pq-rerand, 64 KiB)", bc.median_ms, bc.p95_ms, bc.mean_ms, 1.5
    );
    println!(
        "{:<34} {:>10.2} {:>9.2} {:>9.2} {:>12.2}",
        "symmetric, same layout (64 KiB)", same.median_ms, same.p95_ms, same.mean_ms, same_mib
    );
    println!(
        "{:<34} {:>10.2} {:>9.2} {:>9.2} {:>12.2}",
        "symmetric, equal capacity (15.5 KiB)",
        equal.median_ms,
        equal.p95_ms,
        equal.mean_ms,
        equal_mib
    );
    println!(
        "{{\"messages\":{msgs},\"aes_siv_ms\":{{\"enc_64kib\":{enc_big:.4},\"dec_64kib\":{dec_big:.4},\
         \"enc_15872\":{enc_small:.4},\"dec_15872\":{dec_small:.4}}},\
         \"bordercrypt\":{{\"median_ms\":{:.3},\"p95_ms\":{:.3},\"mean_ms\":{:.3}}},\
         \"symmetric_same_layout\":{{\"block\":{big_block},\"median_ms\":{:.3},\"p95_ms\":{:.3},\"mean_ms\":{:.3},\"mib_per_msg\":{same_mib:.3}}},\
         \"symmetric_equal_capacity\":{{\"block\":{small_block},\"median_ms\":{:.3},\"p95_ms\":{:.3},\"mean_ms\":{:.3},\"mib_per_msg\":{equal_mib:.3}}}}}",
        bc.median_ms,
        bc.p95_ms,
        bc.mean_ms,
        same.median_ms,
        same.p95_ms,
        same.mean_ms,
        equal.median_ms,
        equal.p95_ms,
        equal.mean_ms
    );
}
