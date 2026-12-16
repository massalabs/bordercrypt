//! Cross-platform benchmark harness for bordercrypt.
//!
//! The same measurements run on desktop (`cargo run --release`), Android
//! (via JNI from the game-loop test app) and iOS (via the C ABI from the
//! game-loop test app). Results are returned as a JSON string.
//!
//! Geometry used everywhere (matching the paper's running example):
//! `n_slots = 4`, `capacity = 1024` data blocks per session
//! (~15.5 MiB of payload per session, ~257 MiB container).
//!
//! Two storage backends are exercised under identical workloads:
//! * `memory`: [`bordercrypt::MemoryStorage`] (pure RAM);
//! * `file`: `std::fs::File` (durable: every mutating call fsyncs).
//!
//! Workloads:
//! * cryptographic primitives (pq keygen / encrypt / decrypt / re-randomize);
//! * single-operation latencies (open, read, overwrite, append, cover,
//!   scrub, reset_scrub);
//! * "messenger": 200 × 1 KiB appends (WhatsApp-like session log);
//! * "disk": 8 MiB sequential bulk write + read (VeraCrypt-like volume).

use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::time::Instant;

use bordercrypt::crypto::{
    block_aad, cover_block, decrypt_block, encrypt_block, pq_keygen, pq_rerandomize, AEAD_KEY_SIZE,
};
use bordercrypt::{
    cover_tick, create_session, format, recover_container, reset_scrub, reset_scrub_from, scrub,
    Backend, Error, FlatStorage, FormatOptions, KvStorage, KvStore, MemoryStorage, Result, Storage,
    Volume, PLAINTEXT_SIZE,
};

#[cfg(not(target_os = "android"))]
mod sqlite_kv;

const DOMAIN: &[u8] = b"org.bordercrypt.devbench";
const N_SLOTS: u8 = 4;
const CAPACITY_BLOCKS: u64 = 1024;
const SECRET_A: [u8; 32] = [0x11; 32];
const SECRET_B: [u8; 32] = [0x22; 32];
const MESSENGER_MSGS: usize = 200;
const MESSENGER_MSG_BYTES: usize = 1024;
const BULK_BYTES: usize = 8 * 1024 * 1024;
const CHUNK_BYTES: usize = 64 * 1024;
const CHUNKED_TOTAL_BYTES: usize = 2 * 1024 * 1024;

/// Runs the full benchmark suite on a dedicated big-stack thread and returns
/// a JSON report. `file_dir` is the writable directory used for the
/// file-backed benchmarks; if `None`, the file backend is skipped.
pub fn run(file_dir: Option<&str>) -> String {
    run_with(file_dir, false)
}

/// Like [`run`], with optional desktop-only extras (n-slots scaling sweep and
/// capacity-growth event cost).
pub fn run_with(file_dir: Option<&str>, extras: bool) -> String {
    run_with_kv(file_dir, extras, None)
}

/// Internal driver accepting an optional platform-supplied native KV factory
/// (used on Android to pass `android.database.sqlite.SQLiteDatabase` over JNI;
/// on Linux, macOS, and iOS the system `libsqlite3` WAL backend is created
/// automatically when `file_dir` is `Some`).
type KvFactory = Box<dyn FnOnce(&Path) -> (String, Box<dyn KvStore>) + Send>;

fn run_with_kv(file_dir: Option<&str>, extras: bool, kv_override: Option<KvFactory>) -> String {
    let dir = file_dir.map(PathBuf::from);
    let handle = std::thread::Builder::new()
        .name("devbench".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(move || run_inner(dir.as_deref(), extras, kv_override))
        .expect("spawn bench thread");
    match handle.join() {
        Ok(json) => json,
        Err(e) => {
            let msg = e
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_else(|| "benchmark panicked".into());
            format!("{{\"error\":{}}}", json_str(&msg))
        }
    }
}

struct Stats {
    iters: usize,
    mean_ms: f64,
    median_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    min_ms: f64,
    max_ms: f64,
}

fn time_op<F: FnMut()>(iters: usize, warmup: usize, mut f: F) -> Stats {
    for _ in 0..warmup {
        f();
    }
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t = Instant::now();
        f();
        samples.push(t.elapsed().as_secs_f64() * 1e3);
    }
    stats_from(samples)
}

fn stats_from(mut samples: Vec<f64>) -> Stats {
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = samples.len();
    let median = if n % 2 == 1 {
        samples[n / 2]
    } else {
        (samples[n / 2 - 1] + samples[n / 2]) / 2.0
    };
    // Nearest-rank percentile (exact for n ≥ 100, upper bound below that).
    let pct = |q: f64| samples[((q * n as f64).ceil() as usize).clamp(1, n) - 1];
    Stats {
        iters: n,
        mean_ms: samples.iter().sum::<f64>() / n as f64,
        median_ms: median,
        p95_ms: pct(0.95),
        p99_ms: pct(0.99),
        min_ms: samples[0],
        max_ms: samples[n - 1],
    }
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn stats_json(s: &Stats) -> String {
    format!(
        "{{\"iters\":{},\"mean_ms\":{:.4},\"median_ms\":{:.4},\"p95_ms\":{:.4},\"p99_ms\":{:.4},\"min_ms\":{:.4},\"max_ms\":{:.4}}}",
        s.iters, s.mean_ms, s.median_ms, s.p95_ms, s.p99_ms, s.min_ms, s.max_ms
    )
}

fn bench_primitives() -> String {
    let (pk, sk) = pq_keygen();
    let key = [7u8; AEAD_KEY_SIZE];
    let aad = block_aad(DOMAIN, 0, 0);
    let pt = vec![0x5au8; PLAINTEXT_SIZE];
    let block = encrypt_block(&pk, &key, &aad, &pt);

    let keygen = time_op(10, 2, || {
        let _ = pq_keygen();
    });
    let enc = time_op(50, 3, || {
        let _ = encrypt_block(&pk, &key, &aad, &pt);
    });
    let dec = time_op(50, 3, || {
        let _ = decrypt_block(&sk, &key, &aad, &block).unwrap();
    });
    let rerand = time_op(50, 3, || {
        let _ = pq_rerandomize(&pk, &block).unwrap();
    });
    let cover = time_op(50, 3, || {
        let _ = cover_block(&pk);
    });

    format!(
        "{{\"pq_keygen\":{},\"encrypt_block\":{},\"decrypt_block\":{},\"rerandomize\":{},\"cover_block\":{}}}",
        stats_json(&keygen),
        stats_json(&enc),
        stats_json(&dec),
        stats_json(&rerand),
        stats_json(&cover)
    )
}

fn bench_backend<B: Backend>(store: &mut B, journaled: bool) -> String {
    let mut parts: Vec<String> = Vec::new();

    // Format: n_slots * (capacity + META_STRIPES) fresh pq encryptions.
    let t = Instant::now();
    format(
        store,
        &FormatOptions::new(N_SLOTS, CAPACITY_BLOCKS)
            .growable(false)
            .journaled(journaled),
    )
    .unwrap();
    let format_s = t.elapsed().as_secs_f64();
    parts.push(format!("\"format_s\":{format_s:.3}"));

    create_session(store, DOMAIN, 0, &SECRET_A).unwrap();
    create_session(store, DOMAIN, 1, &SECRET_B).unwrap();

    // Session open (journal recovery check + key unwrap + length-record scan).
    let open = time_op(10, 2, || {
        let _ = Volume::open(store, DOMAIN, 0, &SECRET_A).unwrap();
    });
    parts.push(format!("\"open_session\":{}", stats_json(&open)));

    // Seed slot 0 with a few blocks so reads/overwrites hit existing data.
    let mut vol = Volume::open(store, DOMAIN, 0, &SECRET_A).unwrap();
    let seed = vec![0xa5u8; 4 * PLAINTEXT_SIZE];
    vol.write_at(store, 0, &seed).unwrap();

    let mut buf = vec![0u8; PLAINTEXT_SIZE];
    let read = time_op(30, 3, || {
        vol.read_at(store, 0, &mut buf).unwrap();
    });
    parts.push(format!("\"read_block\":{}", stats_json(&read)));

    let blockful = vec![0x3cu8; PLAINTEXT_SIZE];
    let overwrite = time_op(30, 3, || {
        vol.write_at(store, 0, &blockful).unwrap();
    });
    parts.push(format!("\"overwrite_block\":{}", stats_json(&overwrite)));

    // Append one full block at the end (one journaled commit covering the
    // data stripe and the length record).
    let append = time_op(30, 3, || {
        let end = vol.len();
        vol.write_at(store, end, &blockful).unwrap();
    });
    parts.push(format!("\"append_block\":{}", stats_json(&append)));

    // Messenger workload: many small durable appends (chat-message sized).
    let msg = vec![0x42u8; MESSENGER_MSG_BYTES];
    let mut samples = Vec::with_capacity(MESSENGER_MSGS);
    for _ in 0..MESSENGER_MSGS {
        let end = vol.len();
        let t = Instant::now();
        vol.write_at(store, end, &msg).unwrap();
        samples.push(t.elapsed().as_secs_f64() * 1e3);
    }
    let msg_stats = stats_from(samples);
    let msgs_per_s = 1e3 / msg_stats.mean_ms;
    parts.push(format!(
        "\"messenger_append_1kib\":{},\"messenger_msgs_per_s\":{:.1}",
        stats_json(&msg_stats),
        msgs_per_s
    ));

    // Read the whole messenger session back (history load).
    let total = vol.len();
    let mut all = vec![0u8; total as usize];
    let t = Instant::now();
    vol.read_at(store, 0, &mut all).unwrap();
    let hist_s = t.elapsed().as_secs_f64();
    parts.push(format!(
        "\"messenger_read_all_s\":{:.4},\"messenger_read_all_bytes\":{}",
        hist_s, total
    ));

    // Disk-encryption workload on slot 1: bulk sequential write then read.
    let mut vol2 = Volume::open(store, DOMAIN, 1, &SECRET_B).unwrap();
    let bulk = vec![0x77u8; BULK_BYTES];
    let t = Instant::now();
    vol2.write_at(store, 0, &bulk).unwrap();
    let w_s = t.elapsed().as_secs_f64();
    let mut back = vec![0u8; BULK_BYTES];
    let t = Instant::now();
    vol2.read_at(store, 0, &mut back).unwrap();
    let r_s = t.elapsed().as_secs_f64();
    let mib = BULK_BYTES as f64 / (1024.0 * 1024.0);
    parts.push(format!(
        "\"bulk_write_mib_s\":{:.2},\"bulk_read_mib_s\":{:.2},\"bulk_bytes\":{}",
        mib / w_s,
        mib / r_s,
        BULK_BYTES
    ));

    // Chunked durable write: 64 KiB per call, each call flushed (worst case).
    let chunk = vec![0x99u8; CHUNK_BYTES];
    let n_chunks = CHUNKED_TOTAL_BYTES / CHUNK_BYTES;
    let t = Instant::now();
    for i in 0..n_chunks {
        vol2.write_at(store, (i * CHUNK_BYTES) as u64, &chunk)
            .unwrap();
    }
    let c_s = t.elapsed().as_secs_f64();
    parts.push(format!(
        "\"chunked_write_64kib_mib_s\":{:.2}",
        CHUNKED_TOTAL_BYTES as f64 / (1024.0 * 1024.0) / c_s
    ));

    // Cover traffic tick (one random stripe re-randomized).
    let cover = time_op(10, 2, || {
        cover_tick(store).unwrap();
    });
    parts.push(format!("\"cover_tick\":{}", stats_json(&cover)));

    // Full scrub: every stripe re-randomized once.
    let t = Instant::now();
    scrub(store).unwrap();
    let scrub_s = t.elapsed().as_secs_f64();
    let stripes = CAPACITY_BLOCKS + bordercrypt::META_STRIPES;
    parts.push(format!(
        "\"scrub_s\":{:.3},\"scrub_ms_per_stripe\":{:.3}",
        scrub_s,
        scrub_s * 1e3 / stripes as f64
    ));

    // Keyed reset scrub: fresh re-encryption of both held sessions plus
    // re-randomization of the rest (closes the disclosed-key count channel).
    let t = Instant::now();
    reset_scrub(store, DOMAIN, &[(0, &SECRET_A), (1, &SECRET_B)]).unwrap();
    let reset_scrub_s = t.elapsed().as_secs_f64();
    parts.push(format!(
        "\"reset_scrub_s\":{:.3},\"reset_scrub_ms_per_stripe\":{:.3}",
        reset_scrub_s,
        reset_scrub_s * 1e3 / stripes as f64
    ));

    format!("{{{}}}", parts.join(","))
}

/// n-slots scaling sweep (memory backend): per-op medians at n = 2, 4, 8.
fn bench_scaling() -> String {
    let mut entries = Vec::new();
    for n in [2u8, 4, 8] {
        let mut store = MemoryStorage::new();
        let t = Instant::now();
        format(&mut store, &FormatOptions::new(n, 256).growable(false)).unwrap();
        let format_s = t.elapsed().as_secs_f64();
        create_session(&mut store, DOMAIN, 0, &SECRET_A).unwrap();
        let mut vol = Volume::open(&mut store, DOMAIN, 0, &SECRET_A).unwrap();
        let blockful = vec![0x3cu8; PLAINTEXT_SIZE];
        vol.write_at(&mut store, 0, &blockful).unwrap();
        let overwrite = time_op(20, 2, || {
            vol.write_at(&mut store, 0, &blockful).unwrap();
        });
        let append = time_op(20, 2, || {
            let end = vol.len();
            vol.write_at(&mut store, end, &blockful).unwrap();
        });
        let cover = time_op(10, 2, || {
            cover_tick(&mut store).unwrap();
        });
        entries.push(format!(
            "{{\"n_slots\":{},\"format_s\":{:.3},\"overwrite_block\":{},\"append_block\":{},\"cover_tick\":{}}}",
            n,
            format_s,
            stats_json(&overwrite),
            stats_json(&append),
            stats_json(&cover)
        ));
    }
    format!("[{}]", entries.join(","))
}

/// One capacity-growth event: the append that trips growth on a growable
/// container (cover-fills `growth_chunk` fresh stripes, then the write).
fn bench_growth<B: Backend>(store: &mut B, journaled: bool) -> f64 {
    const GROWTH_CHUNK: u16 = 64;
    format(
        store,
        &FormatOptions::new(N_SLOTS, 16)
            .growable(true)
            .growth_chunk(GROWTH_CHUNK)
            .journaled(journaled),
    )
    .unwrap();
    create_session(store, DOMAIN, 0, &SECRET_A).unwrap();
    let mut vol = Volume::open(store, DOMAIN, 0, &SECRET_A).unwrap();
    let fill = vec![0x5au8; 16 * PLAINTEXT_SIZE];
    vol.write_at(store, 0, &fill).unwrap();
    // This append exceeds capacity and triggers one growth event.
    let t = Instant::now();
    vol.write_at(store, vol.len(), &vec![0x66u8; PLAINTEXT_SIZE])
        .unwrap();
    t.elapsed().as_secs_f64() * 1e3
}

fn bench_file(dir: &Path, name: &str, journaled: bool) -> String {
    let path = dir.join(name);
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .unwrap_or_else(|e| panic!("open {}: {e}", path.display()));
    let out = bench_backend(&mut f, journaled);
    drop(f);
    let _ = std::fs::remove_file(&path);
    out
}

fn bench_growth_file(dir: &Path, name: &str, journaled: bool) -> f64 {
    let path = dir.join(name);
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .unwrap_or_else(|e| panic!("open {}: {e}", path.display()));
    let ms = bench_growth(&mut f, journaled);
    drop(f);
    let _ = std::fs::remove_file(&path);
    ms
}

/// Thin wrapper so `Box<dyn KvStore>` satisfies `KvStore` inside `KvStorage`.
struct BoxedKv(Box<dyn KvStore>);
impl KvStore for BoxedKv {
    fn atomic_batch_read(&mut self, keys: &[&[u8]]) -> Result<Vec<Option<Vec<u8>>>> {
        self.0.atomic_batch_read(keys)
    }
    fn atomic_batch_write(&mut self, entries: &[(&[u8], &[u8])]) -> Result<()> {
        self.0.atomic_batch_write(entries)
    }
}

fn run_inner(file_dir: Option<&Path>, extras: bool, kv_override: Option<KvFactory>) -> String {
    let started = Instant::now();

    let primitives = bench_primitives();

    let mut mem = MemoryStorage::new();
    let mem_json = bench_backend(&mut mem, true);
    drop(mem);

    let (file_json, file_unjournaled_json) = match file_dir {
        Some(dir) => (
            bench_file(dir, "devbench.bordercrypt", true),
            bench_file(dir, "devbench-unjournaled.bordercrypt", false),
        ),
        None => ("null".to_string(), "null".to_string()),
    };

    let (kv_engine, kv_json) = match file_dir {
        Some(dir) => {
            if let Some(make_kv) = kv_override {
                let (engine, kv) = make_kv(dir);
                let mut store = KvStorage::new(BoxedKv(kv), b"devbench/");
                let out = bench_backend(&mut store, false);
                drop(store);
                (Some(engine), out)
            } else {
                #[cfg(not(target_os = "android"))]
                {
                    let path = dir.join("devbench-kv.sqlite3");
                    let kv = sqlite_kv::SqliteKvStore::open_fresh(&path)
                        .unwrap_or_else(|e| panic!("open sqlite {}: {e}", path.display()));
                    let mut store = KvStorage::new(kv, b"devbench/");
                    let out = bench_backend(&mut store, false);
                    drop(store);
                    (Some("os-sqlite3-wal16k-full".to_string()), out)
                }
                #[cfg(target_os = "android")]
                {
                    (None, "null".to_string())
                }
            }
        }
        None => (None, "null".to_string()),
    };

    let extras_json = if extras {
        let scaling = bench_scaling();
        let mut mem = MemoryStorage::new();
        let growth_mem_ms = bench_growth(&mut mem, true);
        let (growth_file_ms, growth_file_unjournaled_ms, growth_kv_ms) = match file_dir {
            Some(dir) => {
                let gf = format!(
                    "{:.1}",
                    bench_growth_file(dir, "devbench-growth.bordercrypt", true)
                );
                let gfu = format!(
                    "{:.1}",
                    bench_growth_file(dir, "devbench-growth-unjournaled.bordercrypt", false)
                );
                #[cfg(not(target_os = "android"))]
                let gkv = {
                    let path = dir.join("devbench-growth-kv.sqlite3");
                    let kv = sqlite_kv::SqliteKvStore::open_fresh(&path)
                        .unwrap_or_else(|e| panic!("open sqlite {}: {e}", path.display()));
                    let mut store = KvStorage::new(kv, b"devbench-growth/");
                    let ms = bench_growth(&mut store, false);
                    drop(store);
                    format!("{ms:.1}")
                };
                #[cfg(target_os = "android")]
                let gkv = "null".to_string();
                (gf, gfu, gkv)
            }
            None => ("null".to_string(), "null".to_string(), "null".to_string()),
        };
        format!(
            "{{\"scaling\":{scaling},\"growth_event_64_stripes\":{{\"memory_ms\":{growth_mem_ms:.1},\"file_ms\":{growth_file_ms},\"file_unjournaled_ms\":{growth_file_unjournaled_ms},\"kv_ms\":{growth_kv_ms}}}}}"
        )
    } else {
        "null".to_string()
    };

    let kv_engine_json = kv_engine
        .as_deref()
        .map(json_str)
        .unwrap_or_else(|| "null".to_string());

    format!(
        "{{\"schema\":\"bordercrypt-devbench-v4\",\"os\":{},\"arch\":{},\"kv_engine\":{},\"params\":{{\"n_slots\":{},\"capacity_blocks\":{},\"block_size\":{},\"plaintext_size\":{}}},\"total_s\":{:.1},\"primitives\":{},\"backends\":{{\"memory\":{},\"file\":{},\"file_unjournaled\":{},\"kv\":{}}},\"extras\":{}}}",
        json_str(std::env::consts::OS),
        json_str(std::env::consts::ARCH),
        kv_engine_json,
        N_SLOTS,
        CAPACITY_BLOCKS,
        bordercrypt::BLOCK_SIZE,
        PLAINTEXT_SIZE,
        started.elapsed().as_secs_f64(),
        primitives,
        mem_json,
        file_json,
        file_unjournaled_json,
        kv_json,
        extras_json
    )
}

// ---------------------------------------------------------------------------
// A compressed deployment day (paper, Section 8, "A day on a phone")
// ---------------------------------------------------------------------------

/// Storage wrapper that counts bytes written and flushes, and can inject a
/// write failure once a byte budget is exhausted (the way a power loss cuts
/// a pass; the journal then has to recover).
struct Counting<S> {
    inner: S,
    bytes: u64,
    flushes: u64,
    fail_after: Option<u64>,
}

impl<S: Storage> Storage for Counting<S> {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.inner.read_at(offset, buf)
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        if let Some(limit) = self.fail_after {
            if self.bytes + data.len() as u64 > limit {
                return Err(Error::Storage("injected power loss".into()));
            }
        }
        self.bytes += data.len() as u64;
        self.inner.write_at(offset, data)
    }
    fn len(&mut self) -> Result<u64> {
        self.inner.len()
    }
    fn set_len(&mut self, len: u64) -> Result<()> {
        self.inner.set_len(len)
    }
    fn flush(&mut self) -> Result<()> {
        self.flushes += 1;
        self.inner.flush()
    }
}

/// Process CPU time in seconds (user + system), or NaN where unavailable.
fn cpu_seconds() -> f64 {
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    ))]
    {
        #[repr(C)]
        struct Timespec {
            tv_sec: i64,
            tv_nsec: i64,
        }
        extern "C" {
            fn clock_gettime(clk: i32, ts: *mut Timespec) -> i32;
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        const CLOCK_PROCESS_CPUTIME_ID: i32 = 2;
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        const CLOCK_PROCESS_CPUTIME_ID: i32 = 12;
        let mut ts = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: clock_gettime writes one Timespec through a valid pointer.
        let rc = unsafe { clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
        if rc == 0 {
            return ts.tv_sec as f64 + ts.tv_nsec as f64 * 1e-9;
        }
    }
    f64::NAN
}

/// splitmix64: a fixed-seed generator, so the day's schedule is reproducible.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// Runs one compressed deployment day of the paper's Section 6.4 on the
/// file backend in `file_dir` and returns a JSON report: `ticks` tick
/// times, `messages` of which are taken by 1 KiB hidden appends written at
/// their tick time (budgeted, tick-aligned cover); then the evening keyed
/// pass with the two decoys' secrets (the hidden session's secret absent);
/// then a pass cut by an injected power loss at a random point, journal
/// recovery, and the resumed pass from the last committed stripe; finally a
/// check that every session reads back its data. Wall time, process CPU
/// time, bytes written, and flush counts are reported per phase.
pub fn run_day(file_dir: &str, ticks: u64, messages: u64) -> String {
    let dir = PathBuf::from(file_dir);
    let handle = std::thread::Builder::new()
        .name("devbench-day".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(move || day_inner(&dir, ticks, messages))
        .expect("spawn day thread");
    match handle.join() {
        Ok(json) => json,
        Err(e) => {
            let msg = e
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_else(|| "day run panicked".into());
            format!("{{\"error\":{}}}", json_str(&msg))
        }
    }
}

const SECRET_H: [u8; 32] = [0x33; 32];

fn day_inner(dir: &Path, ticks: u64, messages: u64) -> String {
    struct Phase {
        wall_s: f64,
        cpu_s: f64,
        bytes: u64,
        flushes: u64,
    }
    fn phase<S: Storage>(
        store: &mut FlatStorage<Counting<S>>,
        f: impl FnOnce(&mut FlatStorage<Counting<S>>),
    ) -> Phase {
        let (b0, f0, c0, t0) = (
            store.get_ref().bytes,
            store.get_ref().flushes,
            cpu_seconds(),
            Instant::now(),
        );
        f(store);
        Phase {
            wall_s: t0.elapsed().as_secs_f64(),
            cpu_s: cpu_seconds() - c0,
            bytes: store.get_ref().bytes - b0,
            flushes: store.get_ref().flushes - f0,
        }
    }
    fn phase_json(p: &Phase) -> String {
        format!(
            "{{\"wall_s\":{:.3},\"cpu_s\":{:.3},\"bytes\":{},\"flushes\":{}}}",
            p.wall_s, p.cpu_s, p.bytes, p.flushes
        )
    }

    let path = dir.join("devbench-day.bordercrypt");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .unwrap_or_else(|e| panic!("open {}: {e}", path.display()));
    let mut store = FlatStorage::new(Counting {
        inner: file,
        bytes: 0,
        flushes: 0,
        fail_after: None,
    });
    let mut rng = Rng(0x0b0b_dec0_de00_0001);

    // Container with two decoys (slots 0, 1) and the hidden session (slot 2).
    let setup = phase(&mut store, |s| {
        format(s, &FormatOptions::new(N_SLOTS, CAPACITY_BLOCKS)).unwrap();
        create_session(s, DOMAIN, 0, &SECRET_A).unwrap();
        create_session(s, DOMAIN, 1, &SECRET_B).unwrap();
        create_session(s, DOMAIN, 2, &SECRET_H).unwrap();
        let fill = vec![0x42u8; 4 * PLAINTEXT_SIZE];
        Volume::open(s, DOMAIN, 0, &SECRET_A)
            .unwrap()
            .write_at(s, 0, &fill)
            .unwrap();
        Volume::open(s, DOMAIN, 1, &SECRET_B)
            .unwrap()
            .write_at(s, 0, &fill)
            .unwrap();
    });

    // The day: `ticks` tick times; `messages` of them carry a hidden 1 KiB
    // append instead of a cover tick (the hidden session is opened for the
    // write and closed again, its secret held only meanwhile).
    let mut slots: Vec<u64> = Vec::new();
    while (slots.len() as u64) < messages.min(ticks) {
        let s = rng.below(ticks);
        if !slots.contains(&s) {
            slots.push(s);
        }
    }
    let mut sent: Vec<Vec<u8>> = Vec::new();
    let mut tick_ms = Vec::new();
    let mut msg_ms = Vec::new();
    let day = phase(&mut store, |s| {
        for t in 0..ticks {
            let t0 = Instant::now();
            if slots.contains(&t) {
                let mut msg = vec![0u8; MESSENGER_MSG_BYTES];
                for (i, b) in msg.iter_mut().enumerate() {
                    *b = (t as usize * 31 + i) as u8;
                }
                let mut vol = Volume::open(s, DOMAIN, 2, &SECRET_H).unwrap();
                let end = vol.len();
                vol.write_at(s, end, &msg).unwrap();
                sent.push(msg);
                msg_ms.push(t0.elapsed().as_secs_f64() * 1e3);
            } else {
                cover_tick(s).unwrap();
                tick_ms.push(t0.elapsed().as_secs_f64() * 1e3);
            }
        }
    });
    let tick_stats = stats_from(tick_ms);
    let msg_stats = if msg_ms.is_empty() {
        None
    } else {
        Some(stats_from(msg_ms))
    };

    // The evening keyed pass: the decoys' secrets, the hidden one absent.
    let pass = phase(&mut store, |s| {
        reset_scrub(s, DOMAIN, &[(0, &SECRET_A), (1, &SECRET_B)]).unwrap();
    });

    // A pass cut by a power loss between 20% and 80% of its writes, then
    // recovery (at the next open) and the resumed pass from the last
    // committed stripe.
    let cut_pct = 20 + rng.below(61);
    store.get_mut().fail_after = Some(store.get_ref().bytes + pass.bytes * cut_pct / 100);
    let mut last_committed = 0u64;
    let mut cut_err = None;
    let interrupted = phase(&mut store, |s| {
        let r = reset_scrub_from(s, DOMAIN, &[(0, &SECRET_A), (1, &SECRET_B)], 0, |p| {
            last_committed = p
        });
        cut_err = r.err();
    });
    store.get_mut().fail_after = None;
    let cut_as_expected = matches!(cut_err, Some(Error::Storage(_)));
    let recovery = phase(&mut store, |s| recover_container(s).unwrap());
    let resumed = phase(&mut store, |s| {
        reset_scrub_from(
            s,
            DOMAIN,
            &[(0, &SECRET_A), (1, &SECRET_B)],
            last_committed,
            |_| {},
        )
        .unwrap();
    });

    // Everything reads back: the hidden log (never held by any pass) and
    // the two decoys.
    let mut vol = Volume::open(&mut store, DOMAIN, 2, &SECRET_H).unwrap();
    let mut got = vec![0u8; vol.len() as usize];
    vol.read_at(&mut store, 0, &mut got).unwrap();
    let hidden_ok = got == sent.concat();
    let decoys_ok = [(0u8, &SECRET_A), (1u8, &SECRET_B)]
        .iter()
        .all(|(slot, secret)| {
            let mut v = Volume::open(&mut store, DOMAIN, *slot, *secret).unwrap();
            let mut out = vec![0u8; v.len() as usize];
            v.read_at(&mut store, 0, &mut out).unwrap();
            out.len() == 4 * PLAINTEXT_SIZE && out.iter().all(|&b| b == 0x42)
        });
    drop(store);
    let _ = std::fs::remove_file(&path);

    format!(
        "{{\"schema\":\"bordercrypt-devbench-day-v1\",\"params\":{{\"n_slots\":{},\"capacity_blocks\":{},\"ticks\":{},\"messages\":{},\"msg_bytes\":{}}},\
\"setup\":{},\"day\":{},\"tick\":{},\"message\":{},\"pass\":{},\
\"interrupted_pass\":{{\"cut_at_fraction\":{:.3},\"last_committed_stripe\":{},\"cut_as_expected\":{},\"before_cut\":{},\"recovery\":{},\"resumed\":{}}},\
\"hidden_intact\":{},\"decoys_intact\":{}}}",
        N_SLOTS,
        CAPACITY_BLOCKS,
        ticks,
        messages,
        MESSENGER_MSG_BYTES,
        phase_json(&setup),
        phase_json(&day),
        stats_json(&tick_stats),
        msg_stats.as_ref().map(stats_json).unwrap_or_else(|| "null".into()),
        phase_json(&pass),
        cut_pct as f64 / 100.0,
        last_committed,
        cut_as_expected,
        phase_json(&interrupted),
        phase_json(&recovery),
        phase_json(&resumed),
        hidden_ok,
        decoys_ok
    )
}

/// C ABI entry point (used by the iOS benchmark app).
///
/// `dir` is a NUL-terminated UTF-8 path to a writable directory, or NULL to
/// skip the file backend. The returned string must be released with
/// [`devbench_free`].
///
/// # Safety
///
/// `dir` must be NULL or a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn devbench_run(
    dir: *const std::os::raw::c_char,
) -> *mut std::os::raw::c_char {
    let dir_owned = if dir.is_null() {
        None
    } else {
        // SAFETY: caller passes a valid NUL-terminated string (see contract).
        Some(
            unsafe { std::ffi::CStr::from_ptr(dir) }
                .to_string_lossy()
                .into_owned(),
        )
    };
    let out = run(dir_owned.as_deref());
    std::ffi::CString::new(out)
        .unwrap_or_else(|_| std::ffi::CString::new("{\"error\":\"nul in output\"}").unwrap())
        .into_raw()
}

/// C ABI entry point for the compressed deployment day ([`run_day`] with
/// the paper's 890 tick times and three messages); same contract as
/// [`devbench_run`], release the result with [`devbench_free`].
///
/// # Safety
///
/// `dir` must be a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn devbench_day(
    dir: *const std::os::raw::c_char,
) -> *mut std::os::raw::c_char {
    // SAFETY: caller passes a valid NUL-terminated string (see contract).
    let dir_owned = unsafe { std::ffi::CStr::from_ptr(dir) }
        .to_string_lossy()
        .into_owned();
    let out = run_day(&dir_owned, 890, 3);
    std::ffi::CString::new(out)
        .unwrap_or_else(|_| std::ffi::CString::new("{\"error\":\"nul in output\"}").unwrap())
        .into_raw()
}

/// Releases a string returned by [`devbench_run`] or [`devbench_day`].
///
/// # Safety
///
/// `ptr` must be NULL or a pointer previously returned by [`devbench_run`],
/// released at most once.
#[no_mangle]
pub unsafe extern "C" fn devbench_free(ptr: *mut std::os::raw::c_char) {
    if !ptr.is_null() {
        // SAFETY: ptr came from CString::into_raw in devbench_run (see contract).
        drop(unsafe { std::ffi::CString::from_raw(ptr) });
    }
}

#[cfg(target_os = "android")]
mod android {
    use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JObjectArray, JString, JValue};
    use jni::sys::jstring;
    use jni::{JNIEnv, JavaVM};

    use bordercrypt::{Error, KvStore, Result};

    struct JniKvStore {
        vm: JavaVM,
        obj: GlobalRef,
    }

    impl JniKvStore {
        fn env(&self) -> Result<JNIEnv<'_>> {
            self.vm
                .get_env()
                .map_err(|e| Error::Storage(format!("jni get_env: {e}")))
        }
    }

    impl KvStore for JniKvStore {
        fn atomic_batch_read(&mut self, keys: &[&[u8]]) -> Result<Vec<Option<Vec<u8>>>> {
            if keys.is_empty() {
                return Ok(Vec::new());
            }
            let mut env = self.env()?;
            let capacity = (keys.len() as i32 * 2 + 16).max(32);
            env.with_local_frame(
                capacity,
                |env| -> jni::errors::Result<Vec<Option<Vec<u8>>>> {
                    let byte_arr_cls = env.find_class("[B")?;
                    let len = keys.len() as i32;
                    let jkeys = env.new_object_array(len, &byte_arr_cls, JObject::null())?;
                    for (i, &k) in keys.iter().enumerate() {
                        let jk = env.byte_array_from_slice(k)?;
                        env.set_object_array_element(&jkeys, i as i32, jk)?;
                    }
                    let res_obj = env
                        .call_method(
                            self.obj.as_obj(),
                            "batchRead",
                            "([[B)[[B",
                            &[JValue::Object(&jkeys)],
                        )?
                        .l()?;
                    let arr = JObjectArray::from(res_obj);
                    let mut out = Vec::with_capacity(keys.len());
                    for i in 0..len {
                        let elem = env.get_object_array_element(&arr, i)?;
                        if elem.is_null() {
                            out.push(None);
                        } else {
                            let ba = JByteArray::from(elem);
                            out.push(Some(env.convert_byte_array(ba)?));
                        }
                    }
                    Ok(out)
                },
            )
            .map_err(|e| Error::Storage(format!("jni kv.batchRead: {e}")))
        }

        fn atomic_batch_write(&mut self, entries: &[(&[u8], &[u8])]) -> Result<()> {
            if entries.is_empty() {
                return Ok(());
            }
            let mut env = self.env()?;
            let capacity = (entries.len() as i32 * 2 + 16).max(32);
            env.with_local_frame(capacity, |env| -> jni::errors::Result<()> {
                let byte_arr_cls = env.find_class("[B")?;
                let len = entries.len() as i32;
                let jkeys = env.new_object_array(len, &byte_arr_cls, JObject::null())?;
                let jvals = env.new_object_array(len, &byte_arr_cls, JObject::null())?;
                for (i, &(k, v)) in entries.iter().enumerate() {
                    let jk = env.byte_array_from_slice(k)?;
                    let jv = env.byte_array_from_slice(v)?;
                    env.set_object_array_element(&jkeys, i as i32, jk)?;
                    env.set_object_array_element(&jvals, i as i32, jv)?;
                }
                env.call_method(
                    self.obj.as_obj(),
                    "batchWrite",
                    "([[B[[B)V",
                    &[JValue::Object(&jkeys), JValue::Object(&jvals)],
                )?;
                Ok(())
            })
            .map_err(|e| Error::Storage(format!("jni kv.batchWrite: {e}")))
        }
    }

    impl Drop for JniKvStore {
        fn drop(&mut self) {
            if let Ok(mut env) = self.env() {
                let _ = env.call_method(self.obj.as_obj(), "close", "()V", &[]);
            }
        }
    }

    /// JNI entry point for the Android game-loop benchmark app.
    #[no_mangle]
    pub extern "system" fn Java_org_bordercrypt_bench_MainActivity_runBench(
        mut env: JNIEnv,
        _class: JClass,
        dir: JString,
    ) -> jstring {
        let dir: String = env.get_string(&dir).map(Into::into).unwrap_or_default();
        let out = crate::run(if dir.is_empty() { None } else { Some(&dir) });
        env.new_string(out).expect("jni new_string").into_raw()
    }

    /// JNI entry point with native Android `SQLiteDatabase` KV store bridge.
    #[no_mangle]
    pub extern "system" fn Java_org_bordercrypt_bench_MainActivity_runBenchWithKv(
        mut env: JNIEnv,
        _class: JClass,
        dir: JString,
        kv_obj: JObject,
    ) -> jstring {
        let dir: String = env.get_string(&dir).map(Into::into).unwrap_or_default();
        let kv_factory = if kv_obj.is_null() {
            None
        } else {
            let vm = env.get_java_vm().expect("get_java_vm");
            let gref = env.new_global_ref(kv_obj).expect("new_global_ref");
            Some(Box::new(move |_dir: &std::path::Path| {
                // Attach the spawned benchmark thread ONCE for its entire
                // lifetime so Android SQLiteDatabase's ThreadLocal<SQLiteSession>
                // stays bound to one stable Java Thread across transactions.
                vm.attach_current_thread_permanently()
                    .expect("jni attach_current_thread_permanently");
                let kv: Box<dyn KvStore> = Box::new(JniKvStore { vm, obj: gref });
                ("android-sqlite-wal16k-full".to_string(), kv)
            }) as crate::KvFactory)
        };
        let out = crate::run_with_kv(
            if dir.is_empty() { None } else { Some(&dir) },
            false,
            kv_factory,
        );
        env.new_string(out).expect("jni new_string").into_raw()
    }
}
