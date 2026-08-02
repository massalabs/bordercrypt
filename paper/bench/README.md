# bordercrypt cross-platform benchmarks

One harness ([`harness/`](harness)) runs identical workloads on desktop,
Android, and iOS, and emits a JSON report. It backs the performance tables in
the paper (`../`) and the library README (`../../README.md`).

## What it measures

Geometry: `n_slots = 4`, `capacity = 1024` blocks (~15.5 MiB payload per
session, 257 MiB container). Backends: `MemoryStorage` (pure RAM) and
`std::fs::File` (durable: every mutating call fsyncs).

- **Primitives**: pq keygen / encrypt / decrypt / re-randomize / cover per
  64 KiB block.
- **Single operations**: session open, block read, block overwrite, durable
  block append (incl. crash-atomic length record), cover tick, full scrub,
  container format.
- **Messenger workload**: 200 durable 1 KiB appends (WhatsApp-like session
  log) + full history read-back.
- **Disk-encryption workload**: 8 MiB sequential bulk write + read
  (VeraCrypt-like vault), plus a 64 KiB-chunked durable write variant.

All timed operations report mean/median/p95/p99. On desktop the harness
additionally measures `n_slots` scaling (2/4/8) and a growth event
(`extras` in the JSON, schema `v2`).

Raw results land in [`results/`](results) (`desktop-native.json`,
`android/*.json`, `ios/*.json`; `*-nonjournaled.json` are the same runs
with the shadow journal disabled, used to isolate its cost).

**Measurement provenance:** `desktop-native.json` uses the final commit
path (post-commit cleanup with its own flush barrier — four flushes per
single-batch commit, amortized to two per batch for multi-batch
operations). `ios/*.json` and `android/virtual-mediumphone.json` were
measured with the cleanup phase but a single cleanup flush and no batch
amortization (desktop delta from the barrier split was ≤ 9% on mutating
ops; bulk/scrub improve with amortization). The three physical-Android
files (`pixel8`, `galaxy-s24`, `galaxy-a53`) predate the cleanup phase
entirely. All device files are pending re-measurement under the final
protocol (Test Lab daily quota): re-run the commands below and copy the
result JSONs over them.

## Desktop

```sh
cd harness
RUSTFLAGS="-C target-cpu=native" cargo run --release -- <writable-dir>
```

Use a directory on a real filesystem (not tmpfs) for honest fsync costs. Pin
the CPU governor to `performance` for stable numbers.

## Android (Firebase Test Lab game-loop)

Requirements: Android SDK (build-tools 34, platform android-34, NDK 27),
JDK 17+, Rust target `aarch64-linux-android`, `gcloud` authenticated against
a Firebase project with Test Lab enabled.

```sh
cd android
./build.sh                     # -> build/devbench.apk (no Gradle needed)
gcloud firebase test android run \
  --type game-loop --app build/devbench.apk --scenario-numbers 1 \
  --device model=shiba,version=35 \
  --timeout 25m
# results: <gcs-results-dir>/<device>/game_loop_results/results_scenario_1.json
```

The app is a single Activity that calls the Rust harness over JNI, writes the
JSON report to the Test Lab results descriptor, and also chunks it into
logcat as a fallback.

## iOS (Firebase Test Lab game-loop)

The .ipa must be built on macOS (Xcode toolchain). No Xcode project and no
Apple developer certificate needed: the app is one Swift file compiled with
`swiftc`, linked against the Rust static lib, bundled by hand, and
**ad-hoc signed with development-style entitlements**
(`application-identifier`, `get-task-allow`), which Firebase Test Lab
accepts and re-signs.

```sh
cd ios
./build.sh                     # -> build/devbench.ipa
gcloud beta firebase test ios run \
  --type game-loop --app build/devbench.ipa --scenario-numbers 1 \
  --device model=iphone16pro,version=18.3 \
  --timeout 25m
# results: <gcs-results-dir>/<device>/CustomResults/results.json
```

Notes from getting this working (so you don't rediscover them):

- Test Lab validation requires Xcode-style `DT*` keys in Info.plist
  (`DTPlatformName`, `DTSDKName`, ...) — `build.sh` injects them.
- A bare ad-hoc signature without entitlements installs fine locally but
  fails on Test Lab with "Infrastructure failure"; adding the
  development-style entitlements fixes it.
- Free (Spark) plan quota: 5 physical-device tests/day — budget your runs.

## Cost hygiene

Test Lab devices are released automatically after each matrix; nothing keeps
running. The only persistent artifacts are the result objects in the
auto-created `gs://test-lab-*` bucket (default 90-day retention). After
copying what you need into `results/`, delete them to stay well inside the
free tier:

```sh
gsutil -m rm -r 'gs://test-lab-<your-bucket-id>/*'
```
