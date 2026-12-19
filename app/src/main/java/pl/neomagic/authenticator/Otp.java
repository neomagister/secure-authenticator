/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Locale;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

final class Otp {
    private Otp() {}

    private static int base32Length(String input) {
        int length = 0, padding = 0;
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (c == ' ' || c == '-') continue;
            if (c == '=') { padding++; continue; }
            if (padding != 0) throw new LocalizedException(R.string.msg_nieprawidlowy_klucz_base32);
            length++;
        }
        int remainder = length % 8;
        if (length == 0 || remainder == 1 || remainder == 3 || remainder == 6)
            throw new LocalizedException(R.string.msg_nieprawidlowa_dlugosc_klucza_base32);
        if (padding != 0 && (remainder == 0 || padding != 8 - remainder))
            throw new LocalizedException(R.string.msg_nieprawidlowy_klucz_base32);
        return length;
    }

    private static int base32Value(char c) {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a';
        if (c >= '2' && c <= '7') return c - '2' + 26;
        throw new LocalizedException(R.string.msg_klucz_musi_byc_zapisany_w_formacie_base32);
    }

    static byte[] decodeBase32(String input) {
        byte[] out = new byte[(int) (base32Length(input) * 5L / 8)];
        int buffer = 0, bits = 0, index = 0;
        try {
            for (int i = 0; i < input.length(); i++) {
                char c = input.charAt(i);
                if (c == '=') break;
                if (c == ' ' || c == '-') continue;
                buffer = (buffer << 5) | base32Value(c);
                bits += 5;
                if (bits >= 8) { bits -= 8; out[index++] = (byte) (buffer >> bits); }
            }
            if ((buffer & ((1 << bits) - 1)) != 0)
                throw new LocalizedException(R.string.msg_nieprawidlowe_zakonczenie_klucza_base32);
            return out;
        } catch (LocalizedException e) {
            Arrays.fill(out, (byte) 0);
            throw e;
        }
    }

    private static byte[] decodeKey(String secret, String algorithm, int digits) {
        if (digits < 6 || digits > 8) throw new LocalizedException(R.string.msg_obslugiwane_sa_kody_6_7_i_8);
        if (!"SHA1".equals(algorithm) && !"SHA256".equals(algorithm) && !"SHA512".equals(algorithm))
            throw new LocalizedException(R.string.msg_nieobslugiwany_algorytm);
        return decodeBase32(secret);
    }

    static void validate(String secret, String algorithm, int digits) {
        Arrays.fill(decodeKey(secret, algorithm, digits), (byte) 0);
    }

    static String generate(String secret, String algorithm, int digits, long counter) throws Exception {
        if (counter < 0) throw new LocalizedException(R.string.msg_nieprawidlowy_licznik_hotp);
        byte[] key = decodeKey(secret, algorithm, digits);
        Mac mac;
        try {
            mac = Mac.getInstance("Hmac" + algorithm);
            mac.init(new SecretKeySpec(key, "Hmac" + algorithm));
        } finally { Arrays.fill(key, (byte) 0); }
        byte[] hash = mac.doFinal(ByteBuffer.allocate(8).putLong(counter).array());
        int offset = hash[hash.length - 1] & 15;
        int binary = ((hash[offset] & 127) << 24) | ((hash[offset + 1] & 255) << 16) | ((hash[offset + 2] & 255) << 8) | (hash[offset + 3] & 255);
        Arrays.fill(hash, (byte) 0);
        int modulus = digits == 6 ? 1000000 : digits == 7 ? 10000000 : 100000000;
        return String.format(Locale.ROOT, "%0" + digits + "d", binary % modulus);
    }
}
