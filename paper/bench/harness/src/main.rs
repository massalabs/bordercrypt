//! Command-line entry point: `cargo run --release [-- <writable-dir>] [--day]`.
//!
//! On a desktop it runs the full suite (memory + file backends, plus the
//! desktop extras) and prints the JSON report to stdout. The file backend
//! uses `<writable-dir>` (default: the system temp directory). With `--day`
//! it runs the compressed deployment day of the paper's Section 8 instead
//! (890 tick times with three hidden 1 KiB messages, the keyed pass, a pass
//! cut by an injected power loss, recovery, and the resumed pass).
//!
//! The same binary, cross-compiled for `aarch64-linux-android`, is the
//! Android benchmark for Google Cloud's Developer Device Platform
//! (`gcloud beta device-run sessions submit android-executable`): there it
//! skips the extras, reads the device identity from the system properties,
//! and emits the same `{"device":…,"bench":…}` document as the game-loop
//! app (to stdout and to `<writable-dir>/devbench-results.json`, or
//! `devbench-day.json` with `--day`, which `--paths-to-pull` retrieves), so
//! the result files are interchangeable.

const DAY_TICKS: u64 = 890;
const DAY_MESSAGES: u64 = 3;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let day = args.iter().any(|a| a == "--day");
    let dir = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .cloned()
        .unwrap_or_else(|| std::env::temp_dir().to_string_lossy().into_owned());
    eprintln!("devbench: file backend dir = {dir}");
    let (json, file) = if day {
        (
            devbench::run_day(&dir, DAY_TICKS, DAY_MESSAGES),
            "devbench-day.json",
        )
    } else {
        // Desktop runs include the extras (n-slots scaling sweep, growth cost).
        (
            devbench::run_with(Some(&dir), !cfg!(target_os = "android")),
            "devbench-results.json",
        )
    };
    if cfg!(target_os = "android") {
        let doc = format!(
            "{{\"device\":{},\"bench\":{}}}",
            android_device_json(),
            json
        );
        let out = std::path::Path::new(&dir).join(file);
        if let Err(e) = std::fs::write(&out, &doc) {
            eprintln!("devbench: cannot write {}: {e}", out.display());
        }
        println!("{doc}");
    } else {
        println!("{json}");
    }
}

/// Device identity in the shape the Android game-loop app reports
/// (`manufacturer`, `model`, `hardware`, `soc`, `android`), read with
/// `getprop`.
fn android_device_json() -> String {
    fn prop(name: &str) -> String {
        std::process::Command::new("getprop")
            .arg(name)
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default()
    }
    fn esc(s: &str) -> String {
        s.replace('\\', "\\\\").replace('"', "\\\"")
    }
    let soc = {
        let m = prop("ro.soc.manufacturer");
        let model = prop("ro.soc.model");
        if m.is_empty() || model.is_empty() {
            prop("ro.hardware")
        } else {
            format!("{m} {model}")
        }
    };
    format!(
        "{{\"manufacturer\":\"{}\",\"model\":\"{}\",\"hardware\":\"{}\",\"soc\":\"{}\",\"android\":\"{}\"}}",
        esc(&prop("ro.product.manufacturer")),
        esc(&prop("ro.product.model")),
        esc(&prop("ro.hardware")),
        esc(&soc),
        esc(&prop("ro.build.version.release")),
    )
}
