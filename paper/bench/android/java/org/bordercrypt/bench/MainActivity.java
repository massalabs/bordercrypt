package org.bordercrypt.bench;

import android.app.Activity;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.util.Log;
import android.view.WindowManager;
import android.widget.TextView;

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

    private static native String runBench(String dir);

    private static final String TAG = "devbench";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        TextView tv = new TextView(this);
        tv.setText("bordercrypt devbench running\u2026");
        setContentView(tv);

        final Uri resultsUri = getIntent().getData();
        new Thread(() -> {
            String bench;
            try {
                bench = runBench(getFilesDir().getAbsolutePath());
            } catch (Throwable t) {
                Log.e(TAG, "benchmark thread failed", t);
                bench = "{\"error\":" + q(t.toString()) + "}";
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
