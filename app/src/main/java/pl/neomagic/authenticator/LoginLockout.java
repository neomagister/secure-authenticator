/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.SystemClock;
import android.provider.Settings;

final class LoginLockout {
    static final long DURATION = 5 * 60 * 1000L;
    interface Clock { long now(); int boot(); }
    private final SharedPreferences prefs;
    private final Clock clock;

    LoginLockout(Context context) {
        this(context.getSharedPreferences("login_lockout", Context.MODE_PRIVATE), new Clock() {
            public long now() { return SystemClock.elapsedRealtime(); }
            public int boot() { return Settings.Global.getInt(context.getContentResolver(), Settings.Global.BOOT_COUNT, -1); }
        });
    }
    LoginLockout(SharedPreferences prefs, Clock clock) { this.prefs = prefs; this.clock = clock; }
    private void save(SharedPreferences.Editor editor) {
        if (!editor.commit()) throw new IllegalStateException("Cannot save login lockout");
    }
    long remaining() {
        long until = prefs.getLong("until", 0);
        if (until == 0) return 0;
        long now = clock.now();
        int oldBoot = prefs.getInt("boot", -1), boot = clock.boot();
        if ((oldBoot >= 0 && boot >= 0 && oldBoot != boot) || now < prefs.getLong("started", 0)) {
            start();
            return DURATION;
        }
        if (now >= until) {
            save(prefs.edit().remove("until").remove("started").remove("boot").remove("failures"));
            return 0;
        }
        return until - now;
    }
    void passwordFailure() {
        if (remaining() > 0) return;
        int failures = prefs.getInt("failures", 0) + 1;
        if (failures >= 3) start();
        else save(prefs.edit().putInt("failures", failures));
    }
    void biometricLockout(boolean permanent) {
        SharedPreferences.Editor editor = prefs.edit().putBoolean("biometric_blocked", true);
        if (permanent) editor.putBoolean("biometric_permanent", true);
        save(editor);
    }
    private void start() {
        long now = clock.now();
        save(prefs.edit().putLong("started", now).putLong("until", now + DURATION)
            .putInt("boot", clock.boot()).remove("failures"));
    }
    boolean biometricBlocked() { return prefs.getBoolean("biometric_blocked", false) || biometricPermanent(); }
    boolean biometricPermanent() { return prefs.getBoolean("biometric_permanent", false); }
    void success(boolean login) {
        SharedPreferences.Editor editor = prefs.edit().remove("failures");
        if (login) editor.remove("biometric_blocked").remove("biometric_permanent");
        save(editor);
    }
}
