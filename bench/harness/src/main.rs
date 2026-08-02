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
    let json = devbench::run(Some(&dir));
    println!("{json}");
}
