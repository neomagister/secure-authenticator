/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import org.junit.Test;
import java.nio.charset.StandardCharsets;
import static org.junit.Assert.*;

public class OtpTest {
    private static final String KEY = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    @Test public void decodesPaddedUnpaddedAndGroupedBase32() {
        byte[] expected = "foobar".getBytes(StandardCharsets.US_ASCII);
        assertArrayEquals(expected, Otp.decodeBase32("MZXW6YTBOI======"));
        assertArrayEquals(expected, Otp.decodeBase32("mzxw-6ytb oi"));
    }

    @Test public void rejectsUnicodeCaseFoldingAndMalformedBase32() {
        for (String invalid : new String[]{"MZXW6YTBOı", "ßAAAAAA", "MZ", "M", "M=Y", "MY=", "M1", " -= "}) {
            assertThrows(LocalizedException.class, () -> Otp.decodeBase32(invalid));
        }
    }

    @Test public void matchesRfc4226AndRfc6238Examples() throws Exception {
        assertEquals("755224", Otp.generate(KEY, "SHA1", 6, 0));
        assertEquals("287082", Otp.generate(KEY, "SHA1", 6, 1));
        assertEquals("94287082", Otp.generate(KEY, "SHA1", 8, 1));
        assertEquals("46119246", Otp.generate(KEY + "GEZDGNBVGY3TQOJQGEZA====", "SHA256", 8, 1));
        assertEquals("90693936", Otp.generate(KEY + KEY + KEY + "GEZDGNA=", "SHA512", 8, 1));
    }
}
