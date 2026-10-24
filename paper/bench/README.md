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

**Measurement provenance:** every result file was measured on the final
commit path (canonical all-zero shadow verified on recovery; four flushes
per single-batch commit; append-shaped `cover_tick`; `reset_scrub` row
included). The mobile artifacts were built from that source (APK locally,
IPA in CI) and the five-phone matrix run once per device via Firebase Test
Lab. `*-nonjournaled.json` are the same runs with the journal disabled,
used to isolate its cost.

**Flood sampler.** `desktop-native.json`, `desktop-symmetric-baseline.json`
and the three Android files (`android/pixel8.json`, `galaxy-s24.json`,
`galaxy-a53.json`) were re-measured after bordercrypt switched the flood
packet to pq-rerand's exact discrete-Gaussian sampler
(`FloodSampler::KARNEY`, paper Appendix C.4), which adds 0.74 ms to every
fresh encryption on the desktop (encrypt 0.85 → 1.59 ms; durable append
8.7 → 10.0 ms; `reset_scrub` 3.9 → 5.4 ms/stripe) and 1–2 ms on the
phones. The unchanged primitives (keygen, decrypt, re-randomize)
reproduce the previous runs within device noise. The two iOS files and all
`*-nonjournaled.json` runs predate the switch (constant-time approximate
flood sampler) and understate the rows that contain a fresh encryption
(overwrite, append, message append, messenger rate, bulk write,
`reset_scrub`) by one or two flood samples per operation. The iPhones
could not be re-run: since October 2026 Firebase Test Lab's iOS pipeline
rejects the game-loop `.ipa` at asset processing ("Infrastructure error",
Tool Results `assetIssue`, every attempt, on every device pool: iPhone 16
Pro 18.3, iPhone SE 3 18.4 and 26.3, iPhone 14 Pro 16.6), including the
byte-identical August `.ipa` that passed on both iPhones (Test Lab is
deprecated, shutting down September 2027; its successor, Developer Device
Platform, runs iOS XCTest only, not game loops). The rebuilt `.ipa` is the
`devbench-ipa` artifact of the last `ios-bench` run; resubmit it when the
service accepts uploads again.
Desktop CPU configuration for all desktop runs: `cpupower frequency-set -g
performance`, turbo boost off (3.8 GHz), `-C target-cpu=native`.

## Desktop

```sh
cd harness
RUSTFLAGS="-C target-cpu=native" cargo run --release -- <writable-dir>
```

## Symmetric baseline (paper, Table 5)

The matched symmetric baseline of Section 8 ("Why not symmetric
encryption?") is the crate example `examples/symmetric_baseline.rs`: the
same geometry (`n_slots = 4`, `T = 1024`), the same shadow-journal commit
protocol (shadow + descriptor, flush, home writes, flush, zero the shadow,
flush, CLEAN descriptor, flush; recovery check before every write), and the
same durable 1 KiB messenger workload, but every block is an AES-256-SIV
ciphertext under its own session's key and a stripe rewrite re-encrypts
every block of the stripe (which needs every session's key). It measures
bordercrypt and two block sizes of the baseline (64 KiB, the same layout;
15,872 B, equal capacity) on the same file system in one run:

```sh
cd ../..
cargo run --release --example symmetric_baseline -- <writable-dir> [messages]
```

`results/desktop-symmetric-baseline.json` is one such run (200 messages):
medians of 11.0 ms (bordercrypt, exact flood sampler), 5.0 ms (same
layout), 2.6 ms (equal capacity, 0.38 MiB per message). The baseline was
not run on the phones.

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
- GitHub's macOS runners export `SDKROOT` (the macOS SDK), which the Swift
  driver's link step honours over `-sdk`; `build.sh` pins `SDKROOT` to the
  iOS SDK and fails unless `vtool` reports `platform IOS` with the iOS SDK.
- The repo carries no CI. To build the `.ipa`, restore the one-job
  workflow (`git checkout f6ffe2a -- .github/workflows/ios-bench.yml`),
  push, `gh workflow run ios-bench.yml --ref <branch>`,
  `gh run download -n devbench-ipa`, and remove the workflow again.
- The project is on the Blaze (pay-as-you-go) plan: physical devices are
  billed per device-minute (a full run is one to two minutes per phone),
  infrastructure errors are not billed, and there is no daily test quota.
  Virtual devices are a cheap way to validate an APK before spending
  device time.
- Diagnose a "Test failed to run" through the APIs, not the summary table:
  `GET testing.googleapis.com/v1/projects/<p>/testMatrices/<matrix>`
  (per-device `testDetails`) and the Tool Results `steps` of the execution
  (`testIssues`; `assetIssue` means the `.ipa` was rejected before any
  device was touched).

## Cost hygiene

Test Lab devices are released automatically after each matrix; nothing keeps
running. The only persistent artifacts are the result objects in the
auto-created `gs://test-lab-*` bucket (default 90-day retention). After
copying what you need into `results/`, delete them so nothing keeps
accruing storage charges:

```sh
gsutil -m rm -r 'gs://test-lab-<your-bucket-id>/*'
```
