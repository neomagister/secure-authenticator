/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import android.content.Context;
import android.content.SharedPreferences;
import androidx.test.platform.app.InstrumentationRegistry;
import org.json.JSONArray;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import java.lang.reflect.Proxy;
import java.security.KeyStore;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import static org.junit.Assert.*;

public class VaultTest {
    private static final String TEST_ALIAS = "test_authenticator_vault";
    private SharedPreferences prefs;
    private Vault vault;

    @Before public void setUp() throws Exception {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        prefs = context.getSharedPreferences("test_vault", Context.MODE_PRIVATE);
        cleanUp();
        vault = new Vault(prefs, TEST_ALIAS);
    }

    @After public void cleanUp() throws Exception {
        if (vault != null) vault.lock();
        assertTrue(prefs.edit().clear().commit());
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        store.deleteEntry(TEST_ALIAS + "_vault_v1");
    }

    @Test public void unreadableDataCannotBeReplacedByAnEmptyVault() {
        assertTrue(prefs.edit().putString("data", "unreadable").commit());
        assertThrows(Exception.class, vault::load);
        assertFalse(vault.isUnlocked());
        assertThrows(IllegalStateException.class, () -> vault.save(new JSONArray()));
        assertThrows(IllegalStateException.class,
                () -> vault.setPassword("123456".toCharArray(), new JSONArray(), "pin"));
        assertEquals("unreadable", prefs.getString("data", ""));
        assertFalse(vault.hasPassword());
    }

    @Test public void expiredScreenCannotOverwriteMoreRecentAccounts() throws Exception {
        Vault oldScreen = new Vault(prefs, TEST_ALIAS);
        JSONArray oldAccounts = oldScreen.load();
        JSONArray current = vault.load().put("new entry");
        vault.save(current);
        assertFalse(oldScreen.isUnlocked());
        assertThrows(IllegalStateException.class, () -> oldScreen.save(oldAccounts));
        assertEquals(current.toString(), vault.load().toString());
    }

    @Test public void credentialChangeRequiresSuccessfulUnlockAndPreservesData() throws Exception {
        JSONArray accounts = vault.load().put("entry");
        char[] pin = "012345".toCharArray();
        vault.setPassword(pin, accounts, "pin");
        vault.lock();
        assertThrows(IllegalStateException.class, () -> vault.setPassword(pin, new JSONArray(), "pin"));
        assertThrows(Vault.InvalidPasswordException.class, () -> vault.unlock("112233".toCharArray()));
        assertFalse(vault.isUnlocked());
        assertEquals(accounts.toString(), vault.unlock(pin).toString());
        vault.verifyPassword(pin);
        vault.disablePassword(accounts);
        assertTrue(vault.isUnlocked());
        assertFalse(vault.hasPassword());
        assertEquals(accounts.toString(), new Vault(prefs, TEST_ALIAS).load().toString());
    }

    @Test public void linkedKeysUnlockOnlyUntilTheCredentialChanges() throws Exception {
        JSONArray accounts = vault.load().put("entry");
        vault.setPassword("012345".toCharArray(), accounts, "pin");
        byte[] credential = {1, 2, 3};
        byte[] prfResponse = new byte[32], hmacResponse = new byte[20];
        vault.registerYubiKey(credential, vault.fidoSalt(), prfResponse, "test FIDO2");
        vault.registerHmacKey(vault.newHmacChallenge(), hmacResponse, 2, "test HMAC");
        vault.lock();
        assertThrows(IllegalStateException.class, () -> vault.removeYubiKey(0));
        assertThrows(IllegalStateException.class, () -> vault.removeHmacKey(0));
        assertEquals(accounts.toString(), vault.unlockYubiKey(credential, prfResponse).toString());
        vault.lock();
        assertEquals(accounts.toString(), vault.unlockHmacKey(0, hmacResponse).toString());
        vault.setPassword("678901".toCharArray(), accounts, "pin");
        assertFalse(vault.hasHmacKey());
        assertFalse(vault.hasYubiKey());
        vault.lock();
        assertThrows(Vault.InvalidPasswordException.class, () -> vault.unlock("012345".toCharArray()));
        assertEquals(accounts.toString(), vault.unlock("678901".toCharArray()).toString());
    }

    @Test public void missingDeviceKeyDoesNotCreateAReplacementOnSave() throws Exception {
        JSONArray accounts = vault.load().put("entry");
        vault.save(accounts);
        String stored = prefs.getString("data", null);
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        store.deleteEntry(TEST_ALIAS + "_vault_v1");
        assertThrows(IllegalStateException.class, () -> vault.save(new JSONArray()));
        assertEquals(stored, prefs.getString("data", null));
        assertFalse(store.containsAlias(TEST_ALIAS + "_vault_v1"));
    }

    @Test public void failedWriteCannotLeaveAccessProtectionDisabledInMemory() throws Exception {
        JSONArray accounts = vault.load().put("entry");
        char[] pin = "012345".toCharArray();
        vault.setPassword(pin, accounts, "pin");
        vault.registerHmacKey(vault.newHmacChallenge(), new byte[20], 2, "test HMAC");
        Map<String, ?> before = prefs.getAll();
        Vault failing = new Vault(failNextCommit(prefs), TEST_ALIAS);
        failing.unlock(pin);
        assertThrows(IllegalStateException.class, () -> failing.disablePassword(accounts));
        assertEquals(before, prefs.getAll());
        assertTrue(failing.hasPassword());
        assertTrue(failing.hasHmacKey());
        failing.lock();
        assertEquals(accounts.toString(), failing.unlock(pin).toString());
    }

    // Simulate a disk error after the framework has applied changes to its memory cache.
    private static SharedPreferences failNextCommit(SharedPreferences prefs) {
        AtomicBoolean fail = new AtomicBoolean(true);
        ClassLoader loader = VaultTest.class.getClassLoader();
        return (SharedPreferences) Proxy.newProxyInstance(loader, new Class<?>[]{SharedPreferences.class},
            (proxy, method, args) -> {
                if (!method.getName().equals("edit") || !fail.getAndSet(false)) return method.invoke(prefs, args);
                SharedPreferences.Editor real = prefs.edit();
                return Proxy.newProxyInstance(loader, new Class<?>[]{SharedPreferences.Editor.class},
                    (editor, operation, values) -> {
                        Object result = operation.invoke(real, values);
                        if (operation.getName().equals("commit")) return false;
                        return result == real ? editor : result;
                    });
            });
    }
}
