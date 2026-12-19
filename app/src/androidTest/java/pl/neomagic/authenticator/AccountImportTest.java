/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import org.json.JSONObject;
import org.junit.Test;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import static org.junit.Assert.*;

public class AccountImportTest {
    private static final String LEGACY = "{\"name\":\"Żółć\",\"secret\":\"MZXW6YTBOI\"}";
    private static final String HOTP = "{\"name\":\"A\",\"issuer\":\"B\",\"secret\":\"MZXW6YTBOI\","
        + "\"algorithm\":\"SHA256\",\"digits\":8,\"period\":30,\"type\":\"hotp\",\"counter\":9223372036854775807}";

    @Test public void acceptsBackupDefaultsButRequiresFullNfcSchema() throws Exception {
        byte[] backup = array(LEGACY);
        JSONObject account = AccountImport.read(backup, false).getJSONObject(0);
        assertEquals("Żółć", account.getString("name"));
        assertEquals("", account.getString("issuer"));
        assertEquals("totp", account.getString("type"));
        assertEquals("SHA1", account.getString("algorithm"));
        assertEquals(6, account.getInt("digits"));
        assertEquals(30, account.getInt("period"));
        assertThrows(IOException.class, () -> AccountImport.read(backup, true));
    }

    @Test public void preservesExactHotpCounterWithoutRounding() throws Exception {
        JSONObject account = AccountImport.read(array(HOTP), true).getJSONObject(0);
        assertEquals(Long.MAX_VALUE, account.getLong("counter"));
        for (String invalid : new String[]{"-1", "9223372036854775808", "1.2", "3e3", "\"4\""}) {
            reject(array(HOTP.replace(Long.toString(Long.MAX_VALUE), invalid)));
        }
        reject(array(HOTP.replace("hotp", "totp")));
        reject(array(HOTP.replace(",\"counter\":" + Long.MAX_VALUE, "")));
    }

    @Test public void rejectsWrongTypesInvalidNumbersAndAmbiguousFields() {
        for (String invalid : new String[]{"\"digits\":\"6\"", "\"digits\":4294967302", "\"period\":1.5",
                "\"period\":null", "\"period\":86401", "\"issuer\":true", "\"secret\":\"MY\"",
                "\"secret\":[[]]", "\"extra\":1", "\"issuer\":{\"name\":\"x\"}"}) {
            reject(array(LEGACY.substring(0, LEGACY.length() - 1) + "," + invalid + "}"));
        }
    }

    @Test public void rejectsNonArraysTrailingDataAndInvalidUtf8() {
        reject("[]".getBytes(StandardCharsets.UTF_8));
        reject(LEGACY.getBytes(StandardCharsets.UTF_8));
        reject(("[" + LEGACY + "]{}").getBytes(StandardCharsets.UTF_8));
        byte[] badUtf8 = array(LEGACY);
        badUtf8[10] = (byte) 0xff;
        reject(badUtf8);
    }

    @Test public void rejectsWholeImportIfARecordIsInvalid() {
        reject(array(LEGACY + "," + LEGACY.replace("MZXW6YTBOI", "not-a-key!")));
        reject(array(LEGACY + "," + LEGACY.replace("Żółć", "")));
        reject(array(HOTP.replace("SHA256", "unknown")));
    }

    @Test public void checksAccountLimitBeforeReturningAnyEntries() throws Exception {
        String maximum = String.join(",", Collections.nCopies(AccountImport.MAX_ACCOUNTS, LEGACY));
        assertEquals(AccountImport.MAX_ACCOUNTS, AccountImport.read(array(maximum), false).length());
        reject(array(maximum + "," + LEGACY));
    }

    @Test public void keepsLegacyBackupLabelsLongerThanNfcLimit() throws Exception {
        String label = String.join("", Collections.nCopies(AccountImport.MAX_LABEL + 1, "x"));
        byte[] data = array(HOTP.replace("\"A\"", "\"" + label + "\""));
        assertEquals(label, AccountImport.read(data, false).getJSONObject(0).getString("name"));
        assertThrows(IOException.class, () -> AccountImport.read(data, true));
    }

    private static byte[] array(String entries) {
        return ("[" + entries + "]").getBytes(StandardCharsets.UTF_8);
    }

    private static void reject(byte[] data) {
        assertThrows(IOException.class, () -> AccountImport.read(data, false));
    }
}
