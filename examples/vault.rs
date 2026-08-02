//! End-to-end example: a file-backed bordercrypt container with one decoy and
//! one hidden session, exercised through the ordinary file interface, then
//! closed and reopened from disk.
//!
//! Run with:
//!
//! ```sh
//! cargo run --release --example vault
//! ```
//!
//! In a real application the unlock secrets would be derived from passwords
//! with a memory-hard KDF (e.g. Argon2id over the public container salt from
//! `container_info`); here we use fixed high-entropy byte arrays for clarity.

use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};

use bordercrypt::{
    container_info, cover_tick, create_session, format, scrub, FormatOptions, Volume,
};

// One application-wide base domain separator. Every key and AAD in the
// container is bound to this string, so pick a stable, app-unique constant.
const DOMAIN: &[u8] = b"com.example.vault-demo";

// Caller-derived unlock secrets (>= 32 bytes of entropy in practice).
const DECOY_SECRET: &[u8; 32] = b"decoy-secret-0000000000000000000";
const HIDDEN_SECRET: &[u8; 32] = b"hidden-secret-000000000000000000";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::temp_dir().join("bordercrypt-vault-demo.bc");
    let _ = std::fs::remove_file(&path);

    // -- One-time setup, performed in private (management operations are not
    //    snapshot-deniable). 4 slots x 64 data blocks ~= 1 MiB payload each. --
    {
        let mut store = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)?;

        format(&mut store, &FormatOptions::new(4, 64).growable(true))?;

        let info = container_info(&mut store)?;
        println!(
            "formatted: {} slots, {} KiB/session capacity, {} KiB on disk",
            info.n_slots,
            info.capacity_bytes / 1024,
            info.container_bytes / 1024,
        );

        // Slot 0 is the session we are willing to reveal; slot 2 is hidden.
        create_session(&mut store, DOMAIN, 0, DECOY_SECRET)?;
        create_session(&mut store, DOMAIN, 2, HIDDEN_SECRET)?;
        println!("created decoy (slot 0) and hidden (slot 2) sessions");
    }

    // -- Daily use: open a session by (index, secret) and treat it as a file. --
    {
        let mut store = OpenOptions::new().read(true).write(true).open(&path)?;

        // Write into the decoy so it looks lived-in.
        let mut decoy = Volume::open(&mut store, DOMAIN, 0, DECOY_SECRET)?;
        decoy
            .as_file(&mut store)
            .write_all(b"grocery list, vacation photos, ...")?;

        // Write the secret we actually care about into the hidden session.
        let mut hidden = Volume::open(&mut store, DOMAIN, 2, HIDDEN_SECRET)?;
        {
            let mut f = hidden.as_file(&mut store);
            f.write_all(b"the real notes")?;
            f.seek(SeekFrom::Start(4))?;
            let mut word = [0u8; 4];
            f.read_exact(&mut word)?;
            assert_eq!(&word, b"real");
        }

        // Cover traffic: schedule freely to blur the multi-snapshot signal.
        for _ in 0..8 {
            cover_tick(&mut store)?;
        }
        println!("wrote both sessions and issued cover traffic");
    }

    // -- Before an anticipated snapshot (e.g. a border crossing), scrub once
    //    to reduce the multi-snapshot advantage to zero for that observation.
    //    Note: run scrubs routinely (e.g. weekly) rather than only before
    //    travel — the all-stripes-changed diff is itself recognizable as a
    //    deliberate pass. --
    {
        let mut store = OpenOptions::new().read(true).write(true).open(&path)?;
        scrub(&mut store)?;
        println!("scrubbed: every stripe re-randomized");
    }

    // -- Reopen from disk and confirm the hidden data survived durably. --
    {
        let mut store = OpenOptions::new().read(true).write(true).open(&path)?;
        let mut hidden = Volume::open(&mut store, DOMAIN, 2, HIDDEN_SECRET)?;
        let mut buf = vec![0u8; hidden.len() as usize];
        hidden.read_at(&mut store, 0, &mut buf)?;
        println!(
            "reopened hidden session: {:?}",
            String::from_utf8_lossy(&buf)
        );
        assert_eq!(&buf, b"the real notes");

        // A wrong secret is indistinguishable from an unused slot.
        assert!(Volume::open(&mut store, DOMAIN, 1, HIDDEN_SECRET).is_err());
        assert!(Volume::open(&mut store, DOMAIN, 2, DECOY_SECRET).is_err());
    }

    std::fs::remove_file(&path)?;
    println!("ok");
    Ok(())
}
