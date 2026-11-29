//! Contracts of the `forensics` feature on a real container image: the
//! coerced-key-holder age estimator reads re-randomization counts from two
//! images (Section 6.3 of the paper), a plain `scrub` shifts every count by
//! one, and a keyed `reset_scrub` erases the age history of the sessions
//! it holds (Proposition 6.8) while only re-randomizing the sessions it
//! does not hold.
#![cfg(feature = "forensics")]

use bordercrypt::crypto::{
    age_estimate, packet_energy, public_key_from_bytes, BLOCK_SIZE, PLAINTEXT_SIZE, PQ_PK_BYTES,
};
use bordercrypt::layout::Header;
use bordercrypt::{
    cover_tick, create_session, format, reset_scrub, scrub, FormatOptions, MemoryStorage, Volume,
};

const DOMAIN: &[u8] = b"test.bordercrypt.forensics";
const S0: &[u8] = &[0x41; 32];
const S1: &[u8] = &[0x42; 32];

fn block<'a>(img: &'a [u8], header: &Header, slot: u8, stripe: u64) -> &'a [u8] {
    let o = header.block_offset(slot, stripe) as usize;
    &img[o..o + BLOCK_SIZE]
}

fn stripe_changed(a: &[u8], b: &[u8], header: &Header, stripe: u64) -> bool {
    let o = header.stripe_offset(stripe) as usize;
    let n = usize::from(header.n_slots) * BLOCK_SIZE;
    a[o..o + n] != b[o..o + n]
}

#[test]
fn key_holder_reads_ages_scrub_shifts_them_and_keyed_reset_erases_them() {
    let mut store = MemoryStorage::new();
    format(&mut store, &FormatOptions::new(4, 14)).unwrap();
    let header = Header::read_from(&mut store).unwrap();
    create_session(&mut store, DOMAIN, 0, S0).unwrap();
    create_session(&mut store, DOMAIN, 1, S1).unwrap();
    {
        // Two genuine blocks; the remaining data stripes of slot 0 are
        // format-time filler under the slot's pre-activation key.
        let mut vol = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
        vol.write_at(&mut store, 0, &vec![0x5au8; 2 * PLAINTEXT_SIZE])
            .unwrap();
        // Slot 1: one genuine block; its key will not be given to the pass.
        let mut vol = Volume::open(&mut store, DOMAIN, 1, S1).unwrap();
        vol.write_at(&mut store, 0, &vec![0xa5u8; PLAINTEXT_SIZE])
            .unwrap();
    }
    let s1 = store.as_bytes().to_vec();

    // Interval: three full scrubs (every stripe re-randomized 3 times) and
    // one cover tick (one data + one metadata stripe once more).
    for _ in 0..3 {
        scrub(&mut store).unwrap();
    }
    let before_tick = store.as_bytes().to_vec();
    cover_tick(&mut store).unwrap();
    let s2 = store.as_bytes().to_vec();
    let ticked: Vec<u64> = (0..header.n_stripes)
        .filter(|&s| stripe_changed(&before_tick, &s2, &header, s))
        .collect();
    assert_eq!(ticked.len(), 2);

    // The attacker: slot 0's secret (disclosed) and its public key (image).
    let sk = Volume::open(&mut store, DOMAIN, 0, S0)
        .unwrap()
        .lattice_secret_key()
        .clone();
    let pk_off = header.pk_offset(0) as usize;
    let pk0 = public_key_from_bytes(&s2[pk_off..pk_off + PQ_PK_BYTES]).unwrap();
    let energy = packet_energy(&sk, &pk0, block(&s1, &header, 0, 2), 32).unwrap();

    // Every stripe — metadata, genuine data and stale-key filler alike —
    // reads its true age: 3, or 4 for the two stripes the tick touched.
    for s in 0..header.n_stripes {
        let est = age_estimate(
            &sk,
            block(&s1, &header, 0, s),
            block(&s2, &header, 0, s),
            energy,
        )
        .unwrap();
        let truth = if ticked.contains(&s) { 4.0 } else { 3.0 };
        assert!(
            (est - truth).abs() < 0.5,
            "stripe {s}: age estimate {est} vs true {truth}"
        );
    }

    // Keyed reset with slot 0's secret only (Proposition 6.8's contract).
    // Held slot 0: every block, genuine or filler, is a fresh encryption
    // with a new flood packet, so the age estimate collapses to flood-level
    // garbage (two independent flood packets, ≈ 2κ_f ≈ 1.7e9) on every
    // stripe, and the data survives. Unheld slot 1: its blocks are only
    // re-randomized (its holder reads age exactly 1 on every stripe) and
    // its data survives too.
    let sk1 = Volume::open(&mut store, DOMAIN, 1, S1)
        .unwrap()
        .lattice_secret_key()
        .clone();
    let pk1_off = header.pk_offset(1) as usize;
    let pk1 = public_key_from_bytes(&s2[pk1_off..pk1_off + PQ_PK_BYTES]).unwrap();
    let energy1 = packet_energy(&sk1, &pk1, block(&s2, &header, 1, 2), 32).unwrap();
    reset_scrub(&mut store, DOMAIN, &[(0, S0)]).unwrap();
    let s3 = store.as_bytes().to_vec();
    for s in 0..header.n_stripes {
        assert!(stripe_changed(&s2, &s3, &header, s));
        let est = age_estimate(
            &sk,
            block(&s2, &header, 0, s),
            block(&s3, &header, 0, s),
            energy,
        )
        .unwrap();
        assert!(
            est > 1.0e8,
            "held slot 0, stripe {s}: age estimate {est} after keyed reset"
        );
        let est1 = age_estimate(
            &sk1,
            block(&s2, &header, 1, s),
            block(&s3, &header, 1, s),
            energy1,
        )
        .unwrap();
        assert!(
            (est1 - 1.0).abs() < 0.5,
            "unheld slot 1, stripe {s}: age estimate {est1} after keyed reset, expected 1"
        );
    }
    let mut vol = Volume::open(&mut store, DOMAIN, 0, S0).unwrap();
    let mut out = vec![0u8; 2 * PLAINTEXT_SIZE];
    vol.read_at(&mut store, 0, &mut out).unwrap();
    assert!(out.iter().all(|&b| b == 0x5a));
    let mut vol1 = Volume::open(&mut store, DOMAIN, 1, S1).unwrap();
    let mut out1 = vec![0u8; PLAINTEXT_SIZE];
    vol1.read_at(&mut store, 0, &mut out1).unwrap();
    assert!(out1.iter().all(|&b| b == 0xa5));
}
