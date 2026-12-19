/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import org.json.JSONObject;
import org.junit.Test;
import static org.junit.Assert.*;

public class AccountInputTest {
    private static final String TOTP = "otpauth://totp/Example%3Auser%40example.org?secret=MZXW6YTBOI&issuer=Example";

    @Test public void acceptsStandardQrAndHotpCounter() throws Exception {
        JSONObject account = AccountInput.fromUri(TOTP);
        assertEquals("Example", account.getString("issuer"));
        assertEquals("user@example.org", account.getString("name"));
        assertEquals(6, account.getInt("digits"));
        assertEquals("SHA1", account.getString("algorithm"));
        assertEquals(30, account.getInt("period"));
        JSONObject hotp = AccountInput.fromUri(TOTP.replace("totp", "hotp") + "&counter=10");
        assertEquals(10, hotp.getLong("counter"));
    }

    @Test public void rejectsDuplicateParametersAndAmbiguousAuthority() {
        for (String invalid : new String[]{TOTP + "&secret=MY", TOTP + "&%73ecret=MY", TOTP + "&ISSUER=Other",
                TOTP.replace("totp", "other@totp"), TOTP.replace("totp", "totp:443"),
                TOTP + "#other", TOTP.replace("user", "%0Auser"), TOTP.replace("user", "%E2%80%AEuser")}) {
            assertThrows(LocalizedException.class, () -> AccountInput.fromUri(invalid));
        }
    }
}
