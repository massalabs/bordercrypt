//! Stack-residue scan (feature `forensics`): after a session's key has been
//! created or used and the session locked, the thread stack must not hold
//! the session's lattice secret key in any of its four forms (coefficient
//! and NTT domain, both CRT limbs).
//!
//! pq-rerand returns keys and large temporaries by value, which leaves
//! copies in dead stack frames that zeroize-on-drop never reaches.
//! bordercrypt keeps the key on the heap and overwrites the dead frames
//! after every lattice operation (`crypto::bleached`); this test is the
//! check that the overwrite actually covers them.
//!
//! The scan reads the dead region below the scanning frame, which Rust
//! gives no guarantees about; it is a best-effort measurement, run on a
//! dedicated thread whose stack is pre-touched so the region is mapped.
#![cfg(feature = "forensics")]

use std::collections::HashMap;

use bordercrypt::{create_session, format, FormatOptions, MemoryStorage, Volume, PLAINTEXT_SIZE};

const DOMAIN: &[u8] = b"test.bordercrypt.stack";
const S0: &[u8] = &[0x41; 32];
const S1: &[u8] = &[0x42; 32];

/// Depth of stack examined below the scenario's frame.
const SCAN_BYTES: usize = 3 << 20;
/// A match is `WINDOW` consecutive key words.
const WINDOW: usize = 8;

/// The four forms of a secret key, as heap-held words.
fn key_forms(store: &mut MemoryStorage, slot: u8, secret: &'static [u8]) -> Vec<Vec<u32>> {
    // Extracted on a throwaway thread so the extraction itself leaves
    // nothing on the scanned stack.
    let mut s = store.clone();
    std::thread::Builder::new()
        .stack_size(16 << 20)
        .spawn(move || {
            let vol = Volume::open(&mut s, DOMAIN, slot, secret).unwrap();
            let sk = vol.lattice_secret_key();
            vec![
                sk.s_t.to_vec(),
                sk.s_q2.to_vec(),
                sk.s_ntt_t.to_vec(),
                sk.s_ntt_q2.to_vec(),
            ]
        })
        .unwrap()
        .join()
        .unwrap()
}

/// Touch and clear the region the scan will read.
#[inline(never)]
fn wipe() {
    let mut buf = [0u64; (SCAN_BYTES + (1 << 20)) / 8];
    for w in buf.iter_mut() {
        // SAFETY: plain volatile store to a live local.
        unsafe { std::ptr::write_volatile(w, 0) };
    }
    std::hint::black_box(&buf);
}

/// Count, per key form, the distinct `WINDOW`-word windows of that form
/// found in the dead stack below this frame.
#[inline(never)]
fn scan(forms: &[Vec<u32>]) -> Vec<usize> {
    let mut index: HashMap<[u32; 2], Vec<(usize, usize)>> = HashMap::new();
    for (f, words) in forms.iter().enumerate() {
        for i in 0..words.len() - WINDOW {
            let w = &words[i..i + WINDOW];
            let mut distinct: Vec<u32> = w.iter().copied().filter(|&x| x != 0).collect();
            distinct.sort_unstable();
            distinct.dedup();
            if distinct.len() >= 3 {
                index.entry([w[0], w[1]]).or_default().push((f, i));
            }
        }
    }
    let marker = 0u32;
    let top = (&marker as *const u32 as usize) & !3;
    let base = top - SCAN_BYTES;
    let n = SCAN_BYTES / 4;
    // SAFETY: the region was mapped by `wipe` on this thread's stack; the
    // reads are of dead frames (unspecified contents, never dereferenced as
    // anything but plain words).
    let word = |k: usize| unsafe { std::ptr::read_volatile((base + 4 * k) as *const u32) };
    let mut seen: Vec<std::collections::HashSet<usize>> =
        forms.iter().map(|_| Default::default()).collect();
    for k in 0..n - WINDOW {
        if let Some(cands) = index.get(&[word(k), word(k + 1)]) {
            for &(f, i) in cands {
                if (0..WINDOW).all(|d| word(k + d) == forms[f][i + d]) {
                    seen[f].insert(i);
                }
            }
        }
    }
    seen.iter().map(std::collections::HashSet::len).collect()
}

fn on_big_stack<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> R {
    std::thread::Builder::new()
        .stack_size(32 << 20)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap()
}

fn fresh() -> MemoryStorage {
    let mut store = MemoryStorage::new();
    format(&mut store, &FormatOptions::new(2, 8)).unwrap();
    store
}

#[inline(never)]
fn scenario_create(store: &mut MemoryStorage) {
    create_session(store, DOMAIN, 1, S1).unwrap();
}

#[inline(never)]
fn scenario_use(store: &mut MemoryStorage) {
    let mut vol = Volume::open(store, DOMAIN, 1, S1).unwrap();
    let mut buf = vec![0u8; 4 * PLAINTEXT_SIZE];
    vol.read_at(store, 0, &mut buf).unwrap();
    vol.write_at(store, 0, &buf[..PLAINTEXT_SIZE]).unwrap();
}

/// Byte-granular search for exact byte strings (symmetric keys can sit at
/// any alignment) in the dead stack below this frame.
#[inline(never)]
fn scan_bytes(needles: &[Vec<u8>]) -> Vec<usize> {
    let marker = 0u8;
    let top = &marker as *const u8 as usize;
    let base = top - SCAN_BYTES;
    // SAFETY: as in `scan`.
    let byte = |k: usize| unsafe { std::ptr::read_volatile((base + k) as *const u8) };
    needles
        .iter()
        .map(|n| {
            (0..SCAN_BYTES - n.len())
                .filter(|&k| byte(k) == n[0] && (1..n.len()).all(|d| byte(k + d) == n[d]))
                .count()
        })
        .collect()
}

/// The session's symmetric secrets: root key, and the two halves of the
/// AES-SIV key of its first data block.
fn symmetric_secrets(store: &mut MemoryStorage, slot: u8, secret: &'static [u8]) -> Vec<Vec<u8>> {
    let mut s = store.clone();
    std::thread::Builder::new()
        .stack_size(16 << 20)
        .spawn(move || {
            let salt = bordercrypt::container_info(&mut s).unwrap().salt;
            let vol = Volume::open(&mut s, DOMAIN, slot, secret).unwrap();
            let root = *vol.root_key();
            let bk = bordercrypt::crypto::block_key(DOMAIN, &salt, &root, slot, 2);
            vec![root.to_vec(), bk[..32].to_vec(), bk[32..].to_vec()]
        })
        .unwrap()
        .join()
        .unwrap()
}

#[inline(never)]
fn scenario_open_only(store: &mut MemoryStorage) {
    let vol = Volume::open(store, DOMAIN, 1, S1).unwrap();
    std::hint::black_box(vol.len());
}

#[inline(never)]
fn leave_needle(needle: &[u8; 32]) {
    let mut local = [0u8; 4096];
    local[1000..1032].copy_from_slice(needle);
    std::hint::black_box(&local);
}

/// Positive control: the byte scanner does find a value left in a dead
/// frame, so a zero count elsewhere is meaningful.
#[test]
fn scanner_finds_a_planted_value() {
    let found = on_big_stack(|| {
        let needle: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(37) ^ 0x5a).collect();
        wipe();
        leave_needle(needle.as_slice().try_into().unwrap());
        scan_bytes(&[needle])
    });
    assert!(found[0] >= 1, "planted value not found: scanner is blind");
}

#[test]
fn no_symmetric_key_residue_after_unlock_and_lock() {
    let found = on_big_stack(|| {
        let mut store = fresh();
        create_session(&mut store, DOMAIN, 1, S1).unwrap();
        let needles = symmetric_secrets(&mut store, 1, S1);
        wipe();
        scenario_open_only(&mut store);
        scan_bytes(&needles[..1])
    });
    assert_eq!(found, vec![0], "copies of the root key on the stack");
}

#[test]
fn no_symmetric_key_residue_after_unlock_use_and_lock() {
    let found = on_big_stack(|| {
        let mut store = fresh();
        create_session(&mut store, DOMAIN, 1, S1).unwrap();
        {
            let mut vol = Volume::open(&mut store, DOMAIN, 1, S1).unwrap();
            vol.write_at(&mut store, 0, &vec![7u8; 4 * PLAINTEXT_SIZE])
                .unwrap();
        }
        let needles = symmetric_secrets(&mut store, 1, S1);
        wipe();
        scenario_use(&mut store);
        scan_bytes(&needles)
    });
    assert_eq!(
        found,
        vec![0; 3],
        "copies on the stack of (root key, block key halves)"
    );
}

#[test]
fn no_key_residue_after_session_creation() {
    let found = on_big_stack(|| {
        let mut store = fresh();
        wipe();
        scenario_create(&mut store);
        let forms = key_forms(&mut store, 1, S1);
        scan(&forms)
    });
    assert_eq!(
        found,
        vec![0; 4],
        "key windows left on the stack (s_t, s_q2, ntt_t, ntt_q2)"
    );
}

#[test]
fn no_key_residue_after_unlock_use_and_lock() {
    let found = on_big_stack(|| {
        let mut store = fresh();
        create_session(&mut store, DOMAIN, 0, S0).unwrap();
        create_session(&mut store, DOMAIN, 1, S1).unwrap();
        {
            let mut vol = Volume::open(&mut store, DOMAIN, 1, S1).unwrap();
            vol.write_at(&mut store, 0, &vec![7u8; 4 * PLAINTEXT_SIZE])
                .unwrap();
        }
        let forms = key_forms(&mut store, 1, S1);
        wipe();
        scenario_use(&mut store);
        scan(&forms)
    });
    assert_eq!(
        found,
        vec![0; 4],
        "key windows left on the stack (s_t, s_q2, ntt_t, ntt_q2)"
    );
}
