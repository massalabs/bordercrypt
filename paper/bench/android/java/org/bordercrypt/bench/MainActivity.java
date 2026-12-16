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
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;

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
     * Native Android OS SQLiteDatabase KV bridge (16 KiB pages, WAL mode,
     * synchronous=FULL, WITHOUT ROWID clustered primary key) passed over JNI
     * to the Rust devbench harness via batchRead / batchWrite.
     */
    public static final class SqliteKv {
        private static final char[] HEX = "0123456789ABCDEF".toCharArray();
        // Keep each Cursor well below Android's 2 MiB CursorWindow limit
        // (16 x 64 KiB = 1 MiB per query chunk).
        private static final int READ_CHUNK = 16;

        private final File dbFile;
        private final SQLiteDatabase db;
        private final SQLiteStatement upsert;

        public SqliteKv(String path) {
            this.dbFile = new File(path);
            deleteFiles();
            this.db = SQLiteDatabase.openOrCreateDatabase(dbFile, null);
            // Set 16 KiB page size and VACUUM while empty so the setting takes
            // effect even after Android's automatic android_metadata creation.
            this.db.execSQL("PRAGMA page_size = 16384");
            this.db.execSQL("VACUUM");
            this.db.enableWriteAheadLogging();
            this.db.execSQL("PRAGMA synchronous = FULL");
            int pageSize = -1;
            String mode = "";
            int sync = -1;
            try (Cursor c = this.db.rawQuery("PRAGMA page_size", null)) {
                if (c.moveToFirst()) pageSize = c.getInt(0);
            }
            try (Cursor c = this.db.rawQuery("PRAGMA journal_mode", null)) {
                if (c.moveToFirst()) mode = c.getString(0);
            }
            try (Cursor c = this.db.rawQuery("PRAGMA synchronous", null)) {
                if (c.moveToFirst()) sync = c.getInt(0);
            }
            Log.i(TAG, "SQLiteKv opened: page_size=" + pageSize
                    + " journal_mode=" + mode + " synchronous=" + sync);
            this.db.execSQL(
                    "CREATE TABLE IF NOT EXISTS kv (k BLOB PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID");
            this.upsert = this.db.compileStatement(
                    "INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v");
        }

        public byte[][] batchRead(byte[][] keys) {
            int n = keys.length;
            byte[][] out = new byte[n][];
            if (n == 0) {
                return out;
            }
            if (n == 1) {
                String sql = "SELECT v FROM kv WHERE k = X'" + toHex(keys[0]) + "'";
                try (Cursor c = db.rawQuery(sql, null)) {
                    if (c.moveToFirst()) {
                        out[0] = c.getBlob(0);
                    }
                }
                return out;
            }

            HashMap<ByteBuffer, Integer> indexByKey = new HashMap<>(n * 2);
            for (int i = 0; i < n; i++) {
                indexByKey.put(ByteBuffer.wrap(keys[i]), i);
            }

            boolean multiChunk = n > READ_CHUNK;
            if (multiChunk) {
                // Hold one consistent WAL snapshot across chunks.
                db.beginTransactionNonExclusive();
            }
            try {
                for (int start = 0; start < n; start += READ_CHUNK) {
                    int end = Math.min(n, start + READ_CHUNK);
                    StringBuilder sb = new StringBuilder(32 + (end - start) * 44);
                    sb.append("SELECT k, v FROM kv WHERE k IN (");
                    for (int i = start; i < end; i++) {
                        if (i > start) sb.append(',');
                        sb.append("X'");
                        appendHex(sb, keys[i]);
                        sb.append('\'');
                    }
                    sb.append(')');
                    try (Cursor c = db.rawQuery(sb.toString(), null)) {
                        while (c.moveToNext()) {
                            Integer idx = indexByKey.get(ByteBuffer.wrap(c.getBlob(0)));
                            if (idx != null) {
                                out[idx] = c.getBlob(1);
                            }
                        }
                    }
                }
            } finally {
                if (multiChunk) {
                    db.endTransaction();
                }
            }
            return out;
        }

        public void batchWrite(byte[][] keys, byte[][] vals) {
            if (keys.length == 0) {
                return;
            }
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
            StringBuilder sb = new StringBuilder(b.length * 2);
            appendHex(sb, b);
            return sb.toString();
        }

        private static void appendHex(StringBuilder sb, byte[] b) {
            for (byte value : b) {
                int v = value & 0xFF;
                sb.append(HEX[v >>> 4]);
                sb.append(HEX[v & 0x0F]);
            }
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
