package org.bordercrypt.bench;

import android.app.Activity;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteStatement;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.util.Log;
import android.view.WindowManager;
import android.widget.TextView;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;

/**
 * Minimal Firebase Test Lab game-loop app: runs the bordercrypt devbench
 * suite (native Rust, arm64) and writes the JSON report to the results file
 * provided by Test Lab (and to logcat as a backup).
 */
public class MainActivity extends Activity {
    static {
        System.loadLibrary("devbench");
    }

    private static native String runBenchWithKv(String dir, SqliteKv kv);

    private static final String TAG = "devbench";

    /**
     * Native Android OS SQLiteDatabase KV bridge (WAL mode, synchronous=FULL)
     * passed over JNI to the Rust devbench harness.
     */
    public static final class SqliteKv {
        private static final char[] HEX = "0123456789ABCDEF".toCharArray();
        private final File dbFile;
        private final SQLiteDatabase db;
        private final SQLiteStatement upsert;
        private boolean inTx = false;

        public SqliteKv(String path) {
            this.dbFile = new File(path);
            deleteFiles();
            this.db = SQLiteDatabase.openOrCreateDatabase(dbFile, null);
            this.db.enableWriteAheadLogging();
            this.db.execSQL("PRAGMA synchronous = FULL");
            String mode = "";
            int sync = -1;
            try (Cursor c = this.db.rawQuery("PRAGMA journal_mode", null)) {
                if (c.moveToFirst()) mode = c.getString(0);
            }
            try (Cursor c = this.db.rawQuery("PRAGMA synchronous", null)) {
                if (c.moveToFirst()) sync = c.getInt(0);
            }
            Log.i(TAG, "SQLiteKv opened: journal_mode=" + mode + " synchronous=" + sync);
            this.db.execSQL("CREATE TABLE IF NOT EXISTS kv (k BLOB PRIMARY KEY, v BLOB NOT NULL)");
            this.upsert = this.db.compileStatement(
                    "INSERT OR REPLACE INTO kv (k, v) VALUES (?, ?)");
        }

        public byte[] get(byte[] key) {
            String sql = "SELECT v FROM kv WHERE k = X'" + toHex(key) + "'";
            try (Cursor c = db.rawQuery(sql, null)) {
                return c.moveToFirst() ? c.getBlob(0) : null;
            }
        }

        public void put(byte[] key, byte[] val) {
            if (!inTx) {
                db.beginTransactionNonExclusive();
                inTx = true;
            }
            upsert.clearBindings();
            upsert.bindBlob(1, key);
            upsert.bindBlob(2, val);
            upsert.execute();
        }

        public void flush() {
            if (inTx) {
                db.setTransactionSuccessful();
                db.endTransaction();
                inTx = false;
            }
        }

        public void putBatch(byte[][] keys, byte[][] vals) {
            flush();
            db.beginTransactionNonExclusive();
            try {
                for (int i = 0; i < keys.length; i++) {
                    upsert.clearBindings();
                    upsert.bindBlob(1, keys[i]);
                    upsert.bindBlob(2, vals[i]);
                    upsert.execute();
                }
                db.setTransactionSuccessful();
            } finally {
                db.endTransaction();
            }
        }

        public void close() {
            try {
                flush();
            } catch (Exception ignored) {
            }
            try {
                upsert.close();
            } catch (Exception ignored) {
            }
            try {
                db.close();
            } catch (Exception ignored) {
            }
            deleteFiles();
        }

        private void deleteFiles() {
            dbFile.delete();
            new File(dbFile.getPath() + "-wal").delete();
            new File(dbFile.getPath() + "-shm").delete();
            new File(dbFile.getPath() + "-journal").delete();
        }

        private static String toHex(byte[] b) {
            char[] out = new char[b.length * 2];
            for (int i = 0; i < b.length; i++) {
                int v = b[i] & 0xFF;
                out[i * 2] = HEX[v >>> 4];
                out[i * 2 + 1] = HEX[v & 0x0F];
            }
            return new String(out);
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        TextView tv = new TextView(this);
        tv.setText("bordercrypt devbench running\u2026");
        setContentView(tv);

        final Uri resultsUri = getIntent().getData();
        new Thread(() -> {
            SqliteKv kv = null;
            String bench;
            try {
                String dir = getFilesDir().getAbsolutePath();
                kv = new SqliteKv(new File(getFilesDir(), "devbench-kv.sqlite3").getAbsolutePath());
                bench = runBenchWithKv(dir, kv);
            } catch (Throwable t) {
                Log.e(TAG, "benchmark thread failed", t);
                bench = "{\"error\":" + q(t.toString()) + "}";
            } finally {
                if (kv != null) {
                    kv.close();
                }
            }
            String out = "{\"device\":{"
                    + "\"manufacturer\":" + q(Build.MANUFACTURER)
                    + ",\"model\":" + q(Build.MODEL)
                    + ",\"hardware\":" + q(Build.HARDWARE)
                    + ",\"soc\":" + q(socModel())
                    + ",\"android\":" + q(Build.VERSION.RELEASE)
                    + "},\"bench\":" + bench + "}";
            logChunked(out);
            writeResults(resultsUri, out);
            finish();
        }, "devbench-driver").start();
    }

    private static String socModel() {
        if (Build.VERSION.SDK_INT >= 31) {
            return Build.SOC_MANUFACTURER + " " + Build.SOC_MODEL;
        }
        return "unknown";
    }

    private static String q(String s) {
        return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
    }

    /** logcat truncates long lines; emit the report in numbered chunks. */
    private static void logChunked(String s) {
        final int chunk = 3000;
        int n = (s.length() + chunk - 1) / chunk;
        for (int i = 0; i < n; i++) {
            String part = s.substring(i * chunk, Math.min(s.length(), (i + 1) * chunk));
            Log.i(TAG, "RESULT[" + (i + 1) + "/" + n + "] " + part);
        }
    }

    private void writeResults(Uri uri, String json) {
        if (uri == null) {
            Log.i(TAG, "no results uri (manual launch); skipping file write");
            return;
        }
        try (ParcelFileDescriptor pfd = getContentResolver().openFileDescriptor(uri, "w");
             FileOutputStream fos = new FileOutputStream(pfd.getFileDescriptor())) {
            fos.write(json.getBytes(StandardCharsets.UTF_8));
            fos.flush();
        } catch (Exception e) {
            Log.e(TAG, "failed to write results file", e);
        }
    }
}
