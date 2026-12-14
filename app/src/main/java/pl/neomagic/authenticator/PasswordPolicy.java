/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

/** Password requirements apply when setting or changing a password, never when unlocking. */
final class PasswordPolicy {
    private PasswordPolicy() { }

    static int requirements(CharSequence password) {
        int count = 0;
        boolean lower = false, upper = false, digit = false, special = false;
        for (int i = 0; i < password.length();) {
            int character = Character.codePointAt(password, i);
            i += Character.charCount(character);
            count++;
            if (Character.isLowerCase(character)) lower = true;
            else if (Character.isUpperCase(character)) upper = true;
            else if (Character.isDigit(character)) digit = true;
            else if (!Character.isLetter(character) && !Character.isWhitespace(character) && !Character.isSpaceChar(character) && !Character.isISOControl(character)) special = true;
        }
        return (count >= 8 ? 1 : 0) | (lower ? 2 : 0) | (upper ? 4 : 0) | (digit ? 8 : 0) | (special ? 16 : 0);
    }

    static int length(CharSequence password) { return Character.codePointCount(password, 0, password.length()); }
    static boolean valid(CharSequence password) { return requirements(password) == 31; }
}
