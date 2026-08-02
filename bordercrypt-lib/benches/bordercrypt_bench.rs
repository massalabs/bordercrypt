//! Criterion benchmarks: core operation costs on an in-memory store.

use bordercrypt::{
    cover_tick, create_session, format, FormatOptions, MemoryStorage, Volume, PLAINTEXT_SIZE,
};
use criterion::{criterion_group, criterion_main, BatchSize, Criterion};

const DOMAIN: &[u8] = b"bench.bordercrypt";
const SECRET: &[u8] = &[0x42; 32];

fn setup(n_slots: u8, capacity_blocks: u64) -> (MemoryStorage, Volume) {
    let mut store = MemoryStorage::new();
    format(
        &mut store,
        &FormatOptions::new(n_slots, capacity_blocks).growable(true),
    )
    .unwrap();
    create_session(&mut store, DOMAIN, 0, SECRET).unwrap();
    let vol = Volume::open(&mut store, DOMAIN, 0, SECRET).unwrap();
    (store, vol)
}

fn bench_ops(c: &mut Criterion) {
    let (mut store, mut vol) = setup(4, 64);
    // Pre-fill some data so reads/overwrites have substance.
    let payload = vec![0xabu8; 4 * PLAINTEXT_SIZE];
    vol.write_at(&mut store, 0, &payload).unwrap();

    c.bench_function("write_1_block_n4", |b| {
        let data = vec![0x55u8; PLAINTEXT_SIZE];
        b.iter(|| vol.write_at(&mut store, 0, &data).unwrap());
    });

    c.bench_function("read_1_block_n4", |b| {
        let mut buf = vec![0u8; PLAINTEXT_SIZE];
        b.iter(|| vol.read_at(&mut store, 0, &mut buf).unwrap());
    });

    c.bench_function("cover_tick_n4", |b| {
        b.iter(|| cover_tick(&mut store).unwrap());
    });

    c.bench_function("open_session_n4", |b| {
        b.iter_batched(
            || store.clone(),
            |mut s| Volume::open(&mut s, DOMAIN, 0, SECRET).unwrap(),
            BatchSize::SmallInput,
        );
    });
}

criterion_group!(benches, bench_ops);
criterion_main!(benches);
