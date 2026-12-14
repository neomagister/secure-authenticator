/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import org.junit.Test;
import static org.junit.Assert.*;

public class CredentialPolicyTest {
    @Test public void pinMustContainSixToFourteenDigits() {
        assertFalse(CredentialPolicy.validPin("12345".toCharArray()));
        assertTrue(CredentialPolicy.validPin("001234".toCharArray()));
        assertTrue(CredentialPolicy.validPin("12345678901234".toCharArray()));
        assertFalse(CredentialPolicy.validPin("123456789012345".toCharArray()));
        assertFalse(CredentialPolicy.validPin("12345a".toCharArray()));
    }
    @Test public void patternRequiresFourDifferentPoints() {
        assertFalse(CredentialPolicy.validPattern("123".toCharArray()));
        assertTrue(CredentialPolicy.validPattern("1258".toCharArray()));
        assertTrue(CredentialPolicy.validPattern("123456789".toCharArray()));
        assertFalse(CredentialPolicy.validPattern("1251".toCharArray()));
        assertFalse(CredentialPolicy.validPattern("1230".toCharArray()));
    }
}
