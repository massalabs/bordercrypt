//! Quick per-primitive timing (release): `cargo run --release --example microbench`.

use std::time::Instant;

use bordercrypt::crypto::{
    aead_encrypt, block_aad, cover_block, decrypt_block, encrypt_block, pq_keygen, pq_rerandomize,
    AEAD_KEY_SIZE, AEAD_NONCE_SIZE, BLOCK_SIZE, PLAINTEXT_SIZE,
};

fn time<F: FnMut()>(label: &str, iters: u32, mut f: F) {
    // warmup
    for _ in 0..3 {
        f();
    }
    let t = Instant::now();
    for _ in 0..iters {
        f();
    }
    let per = t.elapsed().as_secs_f64() * 1e3 / f64::from(iters);
    println!("{label:<28} {per:>8.3} ms/op  ({iters} iters)");
}

fn main() {
    let (pk, sk) = pq_keygen();
    let key = [7u8; AEAD_KEY_SIZE];
    let aad = block_aad(b"bench", 0, 0);
    let pt = vec![0x5au8; PLAINTEXT_SIZE];
    let block = encrypt_block(&pk, &key, &aad, &pt);

    time("pq_keygen", 50, || {
        let _ = pq_keygen();
    });
    time("encrypt_block", 200, || {
        let _ = encrypt_block(&pk, &key, &aad, &pt);
    });
    time("decrypt_block", 200, || {
        let _ = decrypt_block(&sk, &key, &aad, &block).unwrap();
    });
    time("pq_rerandomize", 200, || {
        let _ = pq_rerandomize(&pk, &block).unwrap();
    });
    time("cover_block", 200, || {
        let _ = cover_block(&pk);
    });
    // The symmetric alternative's per-block refresh (paper, Section 8): a
    // fresh AES-256-SIV encryption of a whole 64 KiB block under its own key.
    let nonce = [3u8; AEAD_NONCE_SIZE];
    let whole = vec![0x5au8; BLOCK_SIZE];
    time("aes_siv_reencrypt_64KiB", 200, || {
        let _ = aead_encrypt(&key, &nonce, &whole, &aad);
    });
}
