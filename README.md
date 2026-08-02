# bordercrypt

**Plausibly deniable, post-quantum, multi-session encrypted storage over a
single generic backing store.**

One container holds several independent, secret-protected *sessions* — each an
ordinary read/write/seek file — so that an adversary who images your storage
(even repeatedly, and even after coercing you into revealing some sessions)
cannot tell whether *other*, hidden sessions exist. A single snapshot reveals
nothing about hidden sessions unconditionally; across any number of snapshots
the adversary learns at most a coarse "which stripes changed" activity map —
never which session changed them, nor any content — and that residual signal is
driven to zero by cover traffic or an on-demand `scrub`. Deniability and
confidentiality reduce to the post-quantum re-randomizable encryption scheme
[pq-rerand](https://github.com/massalabs/pq-rerand).

> **Status: research-grade, not yet externally audited.** The design and
> implementation are complete and tested, but do **not** rely on it to protect
> real people until both bordercrypt and pq-rerand have been independently
> audited.

## Repository layout

| Path | Contents |
|---|---|
| [`bordercrypt-lib/`](bordercrypt-lib/) | The Rust crate: library, tests, benchmarks, and a runnable `vault` example. See its [README](bordercrypt-lib/README.md). |
| [`bordercrypt.md`](bordercrypt.md) | The full protocol specification: threat model, layout, key schedule, operations, security analysis, and honest limits. |
| [`paper/`](paper/) | The academic paper ([`bordercrypt.tex`](paper/bordercrypt.tex), [`bordercrypt.pdf`](paper/bordercrypt.pdf)). |
| [`experiments/`](experiments/) | Exact (non-Monte-Carlo) computation of the multi-snapshot distinguishing advantage, reproducing the paper's table and figure. |

## Quick start

```rust
use bordercrypt::{format, create_session, FormatOptions, MemoryStorage, Volume};
use std::io::Write;

const DOMAIN: &[u8] = b"com.example.myapp.vault";
let decoy_secret  = [0x11u8; 32];
let hidden_secret = [0x22u8; 32];

let mut store = MemoryStorage::new();
format(&mut store, &FormatOptions::new(4, 1024).growable(true)).unwrap();
create_session(&mut store, DOMAIN, 0, &decoy_secret).unwrap();   // reveal under coercion
create_session(&mut store, DOMAIN, 2, &hidden_secret).unwrap();  // deny its existence

let mut vol = Volume::open(&mut store, DOMAIN, 2, &hidden_secret).unwrap();
vol.as_file(&mut store).write_all(b"the real notes").unwrap();
bordercrypt::cover_tick(&mut store).unwrap();
```

```sh
cd bordercrypt-lib
cargo test
cargo run --release --example vault      # end-to-end file-backed demo
```

## License

Dual-licensed under [Apache License 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
