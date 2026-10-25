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

**A compressed deployment day** (`--day`; paper Section 8, "A day on a
phone", and Table 7): one program runs the deployment's schedule of
Section 6.4 on the file backend: 890 tick times, three of them taken by
1 KiB hidden appends written *at their tick time* (tick-aligned, budgeted
cover; the hidden session is opened for the write only), the evening keyed
pass with the two decoys' secrets (the hidden session's secret absent), a
pass cut by an injected write failure at a random point between 20% and
80% of its writes, journal recovery at the next open, the pass resumed
from the last committed stripe, and a read-back of every session. It
reports wall and process-CPU seconds, bytes written and flushes per phase
(schema `bordercrypt-devbench-day-v1`). The results are in
[`results/day/`](results/day): desktop (`cargo run --release --
<dir> --day`), the three Android phones (Device Run executable with
`--executable-args=<dir>,--day`, result file `devbench-day.json`), and the
two iPhones (the XCTest's second test, `testDeploymentDay`, result file
`day.json`). A day's background work is 1.30 GiB of cover plus a 0.50 GiB
pass on every device; the pass writes each stripe twice (shadow copy and
home; the cleanup is amortized over the pass), not three times as a
single-stripe operation does. Energy is not measured; the CPU seconds are
the proxy the paper reports.

Raw results land in [`results/`](results) (`desktop-native.json`,
`android/*.json`, `ios/*.json`; `*-nonjournaled.json` are older runs with
the shadow journal disabled, used to isolate its cost;
`android/*-devicerun-exe.json` are the Device Run executable's validation
run, see "Android" below).

**Measurement provenance:** every result file was measured on the final
commit path (canonical all-zero shadow verified on recovery; four flushes
per single-batch commit; append-shaped `cover_tick`; `reset_scrub` row
included) with the exact flood sampler (`FloodSampler::KARNEY`, paper
Appendix C.4). The Android phones ran the game-loop APK on Firebase Test
Lab, the iPhones the XCTest package on Google Cloud's Developer Device
Platform (Test Lab's successor; see "iOS" below); same physical models and
OS versions as the earlier runs (Pixel 8 / Android 15, Galaxy S24 SC-51E
and Galaxy A53 SC-53C / Android 16, iPhone 16 Pro / iOS 18.3.2, iPhone
SE 3 / iOS 18.4). Switching the flood sampler added 0.74 ms to every fresh
encryption on the desktop (encrypt 0.85 → 1.59 ms; durable append 8.7 →
10.0 ms; `reset_scrub` 3.9 → 5.4 ms/stripe) and 0.5–2 ms on the phones;
the unchanged primitives (keygen, decrypt, re-randomize) reproduce the
earlier runs within device noise. The `*-nonjournaled.json` files are
older runs with the journal disabled and the previous flood sampler, kept
only to isolate the journal's cost against their journaled counterparts
of the same date. Desktop CPU configuration for all desktop runs:
`cpupower frequency-set -g performance`, turbo boost off (3.8 GHz),
`-C target-cpu=native`.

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

## Android

Two ways to run the harness on Google's physical Android phones. The
paper's Android columns come from the first (the suite inside an app, the
deployment's situation); the second is Firebase Test Lab's successor and
needs no app at all.

### Firebase Test Lab game loop (the paper's numbers)

Requirements: Android SDK (build-tools 34, platform android-34, NDK 27),
JDK 17+, Rust target `aarch64-linux-android`, `gcloud` authenticated against
a Firebase project with Test Lab enabled.

```sh
cd android
./build.sh                     # -> build/devbench.apk (no Gradle needed)
gcloud firebase test android run \
  --type game-loop --app build/devbench.apk --scenario-numbers 1 \
  --device model=shiba,version=35 --device model=SC-51E,version=36 \
  --device model=SC-53C,version=36 --timeout 25m
# results: <gcs-results-dir>/<device>/game_loop_results/results_scenario_1.json
```

The app is a single Activity that calls the Rust harness over JNI, writes the
JSON report to the Test Lab results descriptor, and also chunks it into
logcat as a fallback. Validate a new APK on a virtual device first
(`--device model=MediumPhone.arm,version=34`), it is cheap.

### Developer Device Platform executable (Test Lab's successor)

`gcloud beta device-run sessions submit android-executable` pushes a plain
executable to the device and runs it as the shell user, so the harness's
own binary (`harness/src/main.rs`, cross-compiled) is the whole benchmark:
on Android it reads the device identity from the system properties, skips
the desktop extras, and writes the same `{"device":…,"bench":…}` document
as the app to `<dir>/devbench-results.json` (and to stdout), which
`--paths-to-pull` brings back.

```sh
cd harness
NDK=$ANDROID_HOME/ndk/27.2.12479018
CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang \
  cargo build --release --target aarch64-linux-android --bin devbench
gcloud services enable devicerun.googleapis.com     # once per project
gcloud beta device-run sessions submit android-executable \
  --device=shiba-35 --device=sc-51e-36 --device=sc-53c-36 \
  --executable=target/aarch64-linux-android/release/devbench \
  --executable-args=/data/local/tmp --executable-timeout=20m \
  --paths-to-pull=/data/local/tmp/devbench-results.json
# results: gs://<project>-devicerun/automation/sessions/<session>/job-00N/execution-*/artifacts/data/local/tmp/devbench-results.json
```

Device IDs are `<model>-<os-version>` from `gcloud beta device-run devices
list`. One validation session on the same three phones is in
`results/android/*-devicerun-exe.json`: the fsync-bound rows agree with the
in-app runs within the usual device noise, while the CPU-bound primitives
run 15-45% faster as a shell process than inside the app (encrypt 2.6 vs
4.6 ms on the Pixel 8, 2.3 vs 2.9 ms on the Galaxy S24, 3.9 vs 4.5 ms on
the Galaxy A53), presumably scheduling: an app's worker thread and a shell
process are not placed on the cores the same way. The paper reports the
in-app numbers. The executable's stdout did not appear in the bucket
(`output.log`) in our session; the pulled file is the reliable channel.

## iOS (Developer Device Platform, XCTest)

Firebase Test Lab is deprecated (shut down September 30, 2027) and, since
October 2026, rejects every game-loop `.ipa` at asset processing. Its
successor, Google Cloud's **Developer Device Platform** (`gcloud alpha
device-run`, API `devicerun.googleapis.com`), runs iOS **XCTest** packages
on the same physical iPhones, so the iPhone numbers now come from an XCTest
build of the same app: `project.yml` (an XcodeGen spec) describes the app
plus one unit-test target; `Tests/DevbenchTests.swift` runs the suite
(`testRunBenchmarkSuite`, `results.json`) and the compressed deployment
day (`testDeploymentDay`, `day.json`) inside the host app, writing both
to the app's Documents, which `--paths-to-pull` brings back. No Xcode project is checked in and
no Apple developer account is needed: `xcodebuild build-for-testing` runs
unsigned, then every bundle is ad-hoc signed (the app with development-style
entitlements), which the service's re-signing accepts.

The package must be built on macOS. The repo carries no CI, so install the
one-job workflow (`ios/ios-bench.workflow.yml`) for the build and remove it
again afterwards:

```sh
mkdir -p .github/workflows && cp paper/bench/ios/ios-bench.workflow.yml .github/workflows/ios-bench.yml
git add .github && git commit -m "Temporarily restore ios-bench workflow" && git push
gh workflow run ios-bench.yml --ref <branch> && gh run watch
gh run download -n devbench-xctest -D /tmp/xct      # -> /tmp/xct/devbench-xctest.zip
gcloud services enable devicerun.googleapis.com   # once per project
gcloud alpha device-run sessions submit xctest \
  --device=iphone16pro-18-3 --device=iphonese3-18-4 \
  --test=/tmp/xct/devbench-xctest.zip --xcode-version=16.4 \
  --xctest-timeout=15m --paths-to-pull=org.bordercrypt.devbench:/Documents
# results: gs://<project>-devicerun/automation/sessions/<session>/job-00N/execution-000/artifacts/results.json
gcloud beta device-run sessions describe <session> --full   # per-job result, crash logs (.ips), junit.xml
```

`gcloud beta device-run devices list` gives the device IDs
(`<model>-<os-version>`), `software-versions list` the Xcode versions;
`--xcode-version` must match the Xcode that built the package (GitHub's
`macos-15` image: Xcode 16.4, SDK 18.5).

Notes from getting this working (so you don't rediscover them):

- Device Run returns real artifacts for a failed launch (`system.log`,
  `junit.xml`, and the device's `.ips` crash report), where Test Lab only
  said "Infrastructure error". Read the `.ips` `termination` field first.
- The harness crate emits `libdevbench.dylib` next to the static archive;
  linking with `-ldevbench` picks the dylib and the app dies at launch with
  "Library not loaded". `project.yml` links the archive by path and
  `build-xctest.sh` fails if either binary references the dylib.
- GitHub's macOS runners export `SDKROOT` (the macOS SDK), which the Swift
  driver's link step honours over `-sdk`; `build.sh` pins `SDKROOT` to the
  iOS SDK and both scripts fail unless `vtool` reports `platform IOS`.
- The app skips its game-loop auto-run when XCTest is loaded into the
  process (`AppDelegate.hostedByXCTest`), so the suite runs exactly once,
  driven by the test.
- A 257 MiB in-RAM container shows up as a jetsam memory-pressure event on
  the iPhone 16 Pro (`JetsamEvent-*.ips` in the artifacts); the process is
  not killed and the run completes.
- The iPhones' fsync-bound rows vary up to 2x between runs on the farm
  (iPhone 16 Pro 1 KiB message append: 29 ms in the run of
  `results/ios/iphone16pro.json`, 58 ms in the run that produced
  `results/day/`); the CPU-bound primitives repeat within a few percent.
  The paper's Table 4 uses the first run; the day table reports its own
  run's tick latency next to the CPU time.
- The project is on the Blaze (pay-as-you-go) plan; physical devices are
  billed per device-minute (a full run is one to two minutes per phone) and
  there is no daily quota.

### Legacy: Firebase Test Lab game loop

`build.sh` still produces the game-loop `.ipa` (one Swift file compiled with
`swiftc`, bundled by hand, ad-hoc signed with development-style
entitlements; Test Lab validation also needs Xcode-style `DT*` keys in
Info.plist, which the script injects). It was the path of every iPhone
measurement before October 2026:

```sh
gcloud beta firebase test ios run \
  --type game-loop --app build/devbench.ipa --scenario-numbers 1 \
  --device model=iphone16pro,version=18.3 --timeout 25m
# results: <gcs-results-dir>/<device>/CustomResults/results.json
```

Diagnose a "Test failed to run" through the APIs, not the summary table:
`GET testing.googleapis.com/v1/projects/<p>/testMatrices/<matrix>`
(per-device `testDetails`) and the Tool Results `steps` of the execution
(`testIssues`; `assetIssue` means the `.ipa` was rejected before any device
was touched).

## Cost hygiene

Devices are released automatically after each matrix or session; nothing
keeps running. The only persistent artifacts are the objects in the
auto-created buckets: `gs://test-lab-*` (Test Lab results, default 90-day
retention) and `gs://<project>-devicerun` (Device Run inputs and session
outputs). After copying what you need into `results/`, delete them so
nothing keeps accruing storage charges:

```sh
gsutil -m rm -r 'gs://test-lab-<your-bucket-id>/*' 'gs://<project>-devicerun/automation/*'
```
