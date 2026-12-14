/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

final class CredentialPolicy {
    private CredentialPolicy() { }
    static boolean validPin(char[] pin) {
        if (pin.length < 6 || pin.length > 14) return false;
        for (char digit : pin) if (digit < '0' || digit > '9') return false;
        return true;
    }
    static boolean validPattern(char[] pattern) {
        if (pattern.length < 4 || pattern.length > 9) return false;
        int selected = 0;
        for (char point : pattern) {
            if (point < '1' || point > '9') return false;
            int bit = 1 << (point - '1'); if ((selected & bit) != 0) return false; selected |= bit;
        }
        return true;
    }
}
