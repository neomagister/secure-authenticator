/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import android.content.Context;
import android.content.SharedPreferences;
import androidx.test.platform.app.InstrumentationRegistry;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import static org.junit.Assert.*;

public class LoginLockoutTest {
    private final TestClock clock = new TestClock();
    private SharedPreferences prefs;

    private static class TestClock implements LoginLockout.Clock {
        long time = 600_000;
        int boot = 1;
        public long now() { return time; }
        public int boot() { return boot; }
    }

    @Before public void setUp() {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        prefs = context.getSharedPreferences("test_lockout", Context.MODE_PRIVATE);
        cleanUp();
    }
    @After public void cleanUp() { assertTrue(prefs.edit().clear().commit()); }

    @Test public void failuresSurviveRelaunchAndLockoutRestartsOnReboot() {
        LoginLockout login = new LoginLockout(prefs, clock);
        login.passwordFailure();
        login.passwordFailure();
        assertEquals(0, login.remaining());
        LoginLockout reopened = new LoginLockout(prefs, clock);
        reopened.passwordFailure();
        assertEquals(LoginLockout.DURATION, login.remaining());
        clock.time += 1000;
        assertEquals(LoginLockout.DURATION - 1000, login.remaining());
        clock.boot++;
        assertEquals(LoginLockout.DURATION, login.remaining());
        clock.time += LoginLockout.DURATION;
        assertEquals(0, login.remaining());
        login.passwordFailure();
        assertEquals(0, login.remaining());
    }

    @Test public void biometricBlockPersistsUntilSuccessfulLogin() {
        LoginLockout login = new LoginLockout(prefs, clock);
        login.biometricLockout(true);
        login.success(false);
        LoginLockout reopened = new LoginLockout(prefs, clock);
        assertTrue(reopened.biometricBlocked());
        assertTrue(reopened.biometricPermanent());
        reopened.success(true);
        assertFalse(login.biometricBlocked());
    }
}
