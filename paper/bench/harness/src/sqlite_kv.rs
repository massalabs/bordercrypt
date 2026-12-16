//! Native OS SQLite3 WAL-mode `KvStore` backend (Linux, macOS, iOS).
//!
//! Links directly against the system `libsqlite3` without third-party crates.
//! Configured with `PRAGMA journal_mode = WAL` and `PRAGMA synchronous = FULL`
//! so every committed batch is WAL-durable on return. Uncommitted `put` calls
//! (used during `format` and `grow`) share one explicit transaction committed
//! on `flush`, and `put_batch` commits all entries atomically in a single
//! `BEGIN IMMEDIATE ... COMMIT` transaction.

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::path::{Path, PathBuf};
use std::ptr;

use bordercrypt::{Error, KvStore, Result};

#[repr(C)]
struct Sqlite3 {
    _private: [u8; 0],
}

#[repr(C)]
struct Sqlite3Stmt {
    _private: [u8; 0],
}

const SQLITE_OK: c_int = 0;
const SQLITE_ROW: c_int = 100;
const SQLITE_DONE: c_int = 101;
const SQLITE_OPEN_READWRITE: c_int = 0x0000_0002;
const SQLITE_OPEN_CREATE: c_int = 0x0000_0004;

type Destructor = Option<unsafe extern "C" fn(*mut c_void)>;

extern "C" {
    fn sqlite3_open_v2(
        filename: *const c_char,
        pp_db: *mut *mut Sqlite3,
        flags: c_int,
        z_vfs: *const c_char,
    ) -> c_int;
    fn sqlite3_close(db: *mut Sqlite3) -> c_int;
    fn sqlite3_exec(
        db: *mut Sqlite3,
        sql: *const c_char,
        callback: Option<unsafe extern "C" fn()>,
        arg: *mut c_void,
        errmsg: *mut *mut c_char,
    ) -> c_int;
    fn sqlite3_free(ptr: *mut c_void);
    fn sqlite3_errmsg(db: *mut Sqlite3) -> *const c_char;
    fn sqlite3_prepare_v2(
        db: *mut Sqlite3,
        z_sql: *const c_char,
        n_byte: c_int,
        pp_stmt: *mut *mut Sqlite3Stmt,
        pz_tail: *mut *const c_char,
    ) -> c_int;
    fn sqlite3_finalize(stmt: *mut Sqlite3Stmt) -> c_int;
    fn sqlite3_reset(stmt: *mut Sqlite3Stmt) -> c_int;
    fn sqlite3_clear_bindings(stmt: *mut Sqlite3Stmt) -> c_int;
    fn sqlite3_bind_blob(
        stmt: *mut Sqlite3Stmt,
        index: c_int,
        data: *const c_void,
        n: c_int,
        destructor: Destructor,
    ) -> c_int;
    fn sqlite3_step(stmt: *mut Sqlite3Stmt) -> c_int;
    fn sqlite3_column_blob(stmt: *mut Sqlite3Stmt, col: c_int) -> *const c_void;
    fn sqlite3_column_bytes(stmt: *mut Sqlite3Stmt, col: c_int) -> c_int;
}

pub struct SqliteKvStore {
    db: *mut Sqlite3,
    stmt_get: *mut Sqlite3Stmt,
    stmt_put: *mut Sqlite3Stmt,
    in_tx: bool,
    path: PathBuf,
}

impl SqliteKvStore {
    pub fn open_fresh(path: &Path) -> Result<Self> {
        remove_db_files(path);
        let c_path = CString::new(path.to_string_lossy().as_bytes())
            .map_err(|_| Error::Storage("sqlite path contains NUL".into()))?;
        let mut db: *mut Sqlite3 = ptr::null_mut();
        let rc = unsafe {
            sqlite3_open_v2(
                c_path.as_ptr(),
                &mut db,
                SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                ptr::null(),
            )
        };
        if rc != SQLITE_OK {
            let msg = last_err(db, rc);
            if !db.is_null() {
                unsafe { sqlite3_close(db) };
            }
            return Err(Error::Storage(format!("sqlite3_open_v2: {msg}")));
        }

        let mut store = Self {
            db,
            stmt_get: ptr::null_mut(),
            stmt_put: ptr::null_mut(),
            in_tx: false,
            path: path.to_path_buf(),
        };

        store.exec(
            "PRAGMA journal_mode = WAL;\
             PRAGMA synchronous = FULL;\
             CREATE TABLE IF NOT EXISTS kv (k BLOB PRIMARY KEY, v BLOB NOT NULL);",
        )?;
        store.stmt_get = store.prepare("SELECT v FROM kv WHERE k = ?1")?;
        store.stmt_put = store.prepare("INSERT OR REPLACE INTO kv (k, v) VALUES (?1, ?2)")?;
        Ok(store)
    }

    fn exec(&mut self, sql: &str) -> Result<()> {
        let c_sql = CString::new(sql).expect("valid SQL");
        let mut errmsg: *mut c_char = ptr::null_mut();
        let rc =
            unsafe { sqlite3_exec(self.db, c_sql.as_ptr(), None, ptr::null_mut(), &mut errmsg) };
        if rc != SQLITE_OK {
            let msg = if !errmsg.is_null() {
                let s = unsafe { CStr::from_ptr(errmsg) }
                    .to_string_lossy()
                    .into_owned();
                unsafe { sqlite3_free(errmsg.cast()) };
                s
            } else {
                last_err(self.db, rc)
            };
            return Err(Error::Storage(format!("sqlite3_exec({sql}): {msg}")));
        }
        Ok(())
    }

    fn prepare(&mut self, sql: &str) -> Result<*mut Sqlite3Stmt> {
        let c_sql = CString::new(sql).expect("valid SQL");
        let mut stmt: *mut Sqlite3Stmt = ptr::null_mut();
        let rc = unsafe {
            sqlite3_prepare_v2(
                self.db,
                c_sql.as_ptr(),
                sql.len() as c_int,
                &mut stmt,
                ptr::null_mut(),
            )
        };
        if rc != SQLITE_OK {
            return Err(Error::Storage(format!(
                "sqlite3_prepare_v2: {}",
                last_err(self.db, rc)
            )));
        }
        Ok(stmt)
    }

    fn exec_put_stmt(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        // SQLITE_STATIC (None) is safe: step + reset + clear_bindings complete
        // before `key` and `value` leave scope.
        let rc1 = unsafe {
            sqlite3_bind_blob(
                self.stmt_put,
                1,
                key.as_ptr().cast(),
                key.len() as c_int,
                None,
            )
        };
        let rc2 = if rc1 == SQLITE_OK {
            unsafe {
                sqlite3_bind_blob(
                    self.stmt_put,
                    2,
                    value.as_ptr().cast(),
                    value.len() as c_int,
                    None,
                )
            }
        } else {
            rc1
        };
        let step_rc = if rc2 == SQLITE_OK {
            unsafe { sqlite3_step(self.stmt_put) }
        } else {
            rc2
        };
        unsafe {
            sqlite3_reset(self.stmt_put);
            sqlite3_clear_bindings(self.stmt_put);
        }
        if step_rc != SQLITE_DONE {
            return Err(Error::Storage(format!(
                "sqlite3 put failed: {}",
                last_err(self.db, step_rc)
            )));
        }
        Ok(())
    }
}

impl KvStore for SqliteKvStore {
    fn get(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let rc = unsafe {
            sqlite3_bind_blob(
                self.stmt_get,
                1,
                key.as_ptr().cast(),
                key.len() as c_int,
                None,
            )
        };
        if rc != SQLITE_OK {
            unsafe {
                sqlite3_reset(self.stmt_get);
                sqlite3_clear_bindings(self.stmt_get);
            }
            return Err(Error::Storage(format!(
                "sqlite3 bind_blob: {}",
                last_err(self.db, rc)
            )));
        }
        let step_rc = unsafe { sqlite3_step(self.stmt_get) };
        let res = match step_rc {
            SQLITE_ROW => {
                let len = unsafe { sqlite3_column_bytes(self.stmt_get, 0) } as usize;
                let data = if len == 0 {
                    Vec::new()
                } else {
                    let ptr = unsafe { sqlite3_column_blob(self.stmt_get, 0) };
                    unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len) }.to_vec()
                };
                Ok(Some(data))
            }
            SQLITE_DONE => Ok(None),
            other => Err(Error::Storage(format!(
                "sqlite3 get failed: {}",
                last_err(self.db, other)
            ))),
        };
        unsafe {
            sqlite3_reset(self.stmt_get);
            sqlite3_clear_bindings(self.stmt_get);
        }
        res
    }

    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        if !self.in_tx {
            self.exec("BEGIN IMMEDIATE")?;
            self.in_tx = true;
        }
        self.exec_put_stmt(key, value)
    }

    fn flush(&mut self) -> Result<()> {
        if self.in_tx {
            self.in_tx = false;
            self.exec("COMMIT")?;
        }
        Ok(())
    }

    fn put_batch(&mut self, entries: &[(&[u8], &[u8])]) -> Result<()> {
        self.flush()?;
        self.exec("BEGIN IMMEDIATE")?;
        for &(k, v) in entries {
            if let Err(e) = self.exec_put_stmt(k, v) {
                let _ = self.exec("ROLLBACK");
                return Err(e);
            }
        }
        self.exec("COMMIT")
    }
}

impl Drop for SqliteKvStore {
    fn drop(&mut self) {
        let _ = self.flush();
        unsafe {
            if !self.stmt_get.is_null() {
                sqlite3_finalize(self.stmt_get);
            }
            if !self.stmt_put.is_null() {
                sqlite3_finalize(self.stmt_put);
            }
            if !self.db.is_null() {
                sqlite3_close(self.db);
            }
        }
        remove_db_files(&self.path);
    }
}

fn last_err(db: *mut Sqlite3, rc: c_int) -> String {
    if db.is_null() {
        return format!("code {rc}");
    }
    let ptr = unsafe { sqlite3_errmsg(db) };
    if ptr.is_null() {
        format!("code {rc}")
    } else {
        unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned()
    }
}

pub fn remove_db_files(path: &Path) {
    let base = path.to_string_lossy();
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(format!("{base}-wal"));
    let _ = std::fs::remove_file(format!("{base}-shm"));
    let _ = std::fs::remove_file(format!("{base}-journal"));
}

#[cfg(test)]
mod tests {
    use super::*;
    use bordercrypt::{
        container_info, cover_tick, create_session, format, scrub, FormatOptions, KvStorage,
        Volume, PLAINTEXT_SIZE,
    };

    #[test]
    fn sqlite_wal_kv_roundtrip() {
        let path = std::env::temp_dir().join(format!(
            "devbench-sqlite-test-{}.sqlite3",
            std::process::id()
        ));
        let kv = SqliteKvStore::open_fresh(&path).unwrap();
        let mut store = KvStorage::new(kv, b"test/");
        format(
            &mut store,
            &FormatOptions::new(3, 4).growable(true).growth_chunk(2),
        )
        .unwrap();
        assert!(!container_info(&mut store).unwrap().journaled);
        create_session(&mut store, b"dom", 0, &[0x11; 32]).unwrap();
        let mut vol = Volume::open(&mut store, b"dom", 0, &[0x11; 32]).unwrap();
        let data = vec![0x5au8; 5 * PLAINTEXT_SIZE];
        vol.write_at(&mut store, 0, &data).unwrap();
        cover_tick(&mut store).unwrap();
        scrub(&mut store).unwrap();
        let mut out = vec![0u8; data.len()];
        vol.read_at(&mut store, 0, &mut out).unwrap();
        assert_eq!(out, data);
    }
}
