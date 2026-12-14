/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import java.nio.ByteBuffer;
import java.util.Locale;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

final class Otp {
    private Otp() {}
    static byte[] decodeBase32(String input) {
        String s = input.replace(" ", "").replace("-", "").toUpperCase(Locale.ROOT);
        int padding = s.indexOf('=');
        if (padding >= 0) {
            for (int i = padding; i < s.length(); i++) if (s.charAt(i) != '=') throw new LocalizedException(R.string.msg_nieprawidlowy_klucz_base32);
            int remainder = padding % 8;
            int expected = remainder == 2 ? 6 : remainder == 4 ? 4 : remainder == 5 ? 3 : remainder == 7 ? 1 : 0;
            if (expected == 0 || s.length() - padding != expected) throw new LocalizedException(R.string.msg_nieprawidlowy_klucz_base32);
            s = s.substring(0, padding);
        }
        int remainder = s.length() % 8;
        if (s.isEmpty() || remainder == 1 || remainder == 3 || remainder == 6) throw new LocalizedException(R.string.msg_nieprawidlowa_dlugosc_klucza_base32);
        byte[] out = new byte[s.length() * 5 / 8];
        int buffer = 0, bits = 0, index = 0;
        for (int i = 0; i < s.length(); i++) {
            int value = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(s.charAt(i));
            if (value < 0) throw new LocalizedException(R.string.msg_klucz_musi_byc_zapisany_w_formacie_base32);
            buffer = (buffer << 5) | value; bits += 5;
            if (bits >= 8) { bits -= 8; out[index++] = (byte) (buffer >> bits); }
        }
        if (bits > 0 && (buffer & ((1 << bits) - 1)) != 0) throw new LocalizedException(R.string.msg_nieprawidlowe_zakonczenie_klucza_base32);
        return out;
    }
    static String generate(String secret, String algorithm, int digits, long counter) throws Exception {
        if (digits != 6 && digits != 7 && digits != 8) throw new LocalizedException(R.string.msg_obslugiwane_sa_kody_6_7_i_8);
        if (!algorithm.equals("SHA1") && !algorithm.equals("SHA256") && !algorithm.equals("SHA512")) throw new LocalizedException(R.string.msg_nieobslugiwany_algorytm);
        Mac mac = Mac.getInstance("Hmac" + algorithm);
        mac.init(new SecretKeySpec(decodeBase32(secret), "Hmac" + algorithm));
        byte[] hash = mac.doFinal(ByteBuffer.allocate(8).putLong(counter).array());
        int offset = hash[hash.length - 1] & 15;
        int binary = ((hash[offset] & 127) << 24) | ((hash[offset + 1] & 255) << 16) | ((hash[offset + 2] & 255) << 8) | (hash[offset + 3] & 255);
        int modulus = digits == 6 ? 1000000 : digits == 7 ? 10000000 : 100000000;
        return String.format(Locale.ROOT, "%0" + digits + "d", binary % modulus);
    }
}
