//! Desktop entry point: `cargo run --release [-- <writable-dir>]`.
//!
//! Runs the full suite (memory + file backends) and prints the JSON report
//! to stdout. The file backend uses `<writable-dir>` (default: the system
//! temp directory).

fn main() {
    let dir = std::env::args()
        .nth(1)
        .unwrap_or_else(|| std::env::temp_dir().to_string_lossy().into_owned());
    eprintln!("devbench: file backend dir = {dir}");
    // Desktop runs include the extras (n-slots scaling sweep, growth cost).
    let json = devbench::run_with(Some(&dir), true);
    println!("{json}");
}
