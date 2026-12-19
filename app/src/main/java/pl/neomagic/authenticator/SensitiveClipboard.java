/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.PersistableBundle;
import android.os.SystemClock;
import java.util.UUID;

/** Main-thread clipboard cleanup. The timer retains only a random marker, never the secret. */
final class SensitiveClipboard {
    private static final String MARKER = "pl.neomagic.authenticator.clip";
    private static final long LIFETIME_MS = 60_000L;
    private static final Handler handler = new Handler(Looper.getMainLooper());
    private static String marker;
    private static long deadline;

    private SensitiveClipboard() { }

    static ClipData sensitiveClip(String label, String value, String id) {
        ClipData clip = ClipData.newPlainText(label, value);
        PersistableBundle extras = new PersistableBundle();
        extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
        extras.putString(MARKER, id);
        clip.getDescription().setExtras(extras);
        return clip;
    }

    static void copy(Context context, String label, String value) {
        Context app = context.getApplicationContext();
        String id = UUID.randomUUID().toString();
        app.getSystemService(ClipboardManager.class).setPrimaryClip(sensitiveClip(label, value, id));
        marker = id;
        deadline = SystemClock.elapsedRealtime() + LIFETIME_MS;
        handler.removeCallbacksAndMessages(null);
        handler.postDelayed(() -> clearIfExpired(app), LIFETIME_MS);
    }

    static boolean matches(ClipDescription description, String id) {
        PersistableBundle extras = description.getExtras();
        return extras != null && id.equals(extras.getString(MARKER));
    }

    static void clearIfExpired(Context context) {
        if (marker == null || SystemClock.elapsedRealtime() < deadline) return;
        try {
            ClipboardManager manager = context.getSystemService(ClipboardManager.class);
            ClipDescription description = manager.getPrimaryClipDescription();
            // Android can deny clipboard access in the background. Retry on window focus.
            if (description == null) return;
            if (matches(description, marker)) {
                if (Build.VERSION.SDK_INT >= 28) manager.clearPrimaryClip();
                else manager.setPrimaryClip(ClipData.newPlainText("", ""));
            }
            marker = null;
        } catch (SecurityException ignored) {
            // Access can be revoked between checking the marker and clearing the clip.
        }
    }
}
