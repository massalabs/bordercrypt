fn main() {
    // Linux, macOS, and iOS link system libsqlite3; Android statically bundles
    // sqlite3 via libsqlite3-sys so all platforms run the exact same C SQLite
    // WAL path without JNI overhead.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("android") {
        println!("cargo:rustc-link-lib=sqlite3");
    }
}
