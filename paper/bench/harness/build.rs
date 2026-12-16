fn main() {
    // Linux, macOS, and iOS ship system libsqlite3; Android uses
    // android.database.sqlite.SQLiteDatabase through JNI.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("android") {
        println!("cargo:rustc-link-lib=sqlite3");
    }
}
