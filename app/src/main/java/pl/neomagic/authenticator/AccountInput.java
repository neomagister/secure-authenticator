/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import android.net.Uri;
import java.util.HashSet;
import java.util.Locale;
import org.json.JSONObject;

final class AccountInput {
    private AccountInput() { }

    // The setup QR can be displayed again. Keep its interpretation unambiguous across readers.
    private static void checkParameters(Uri uri) {
        String query = uri.getEncodedQuery();
        if (query == null) throw new LocalizedException(R.string.msg_brak_klucza);
        HashSet<String> seen = new HashSet<>();
        for (String part : query.split("&")) {
            int separator = part.indexOf('=');
            String key = separator < 0 ? part : part.substring(0, separator);
            String normalized = Uri.decode(key).toLowerCase(Locale.ROOT);
            if (!seen.add(normalized)) throw new LocalizedException(R.string.msg_nieprawidlowy_kod_otpauth);
            if (!normalized.equals(key) && NfcTransferProtocol.knownField(normalized))
                throw new LocalizedException(R.string.msg_nieprawidlowy_kod_otpauth);
        }
    }

    static boolean validLabel(String text) {
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (Character.isISOControl(c) || (c >= 0x2028 && c <= 0x202E) || (c >= 0x2066 && c <= 0x2069))
                return false;
        }
        return true;
    }

    static JSONObject fromUri(String value) throws Exception {
        if (value == null) throw new LocalizedException(R.string.msg_brak_danych);
        Uri uri = Uri.parse(value);
        if (!"otpauth".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null
                || !uri.getHost().equals(uri.getEncodedAuthority()) || uri.getFragment() != null)
            throw new LocalizedException(R.string.msg_nieprawidlowy_kod_otpauth);
        checkParameters(uri);
        String type = uri.getHost().toLowerCase(Locale.ROOT);
        if (!"totp".equals(type) && !"hotp".equals(type)) throw new LocalizedException(R.string.msg_obslugiwane_sa_totp_i_hotp);
        String path = uri.getPath();
        if (path != null && !validLabel(path)) throw new LocalizedException(R.string.account_input_invalid);
        String label = path == null || path.length() < 2 ? "" : path.substring(1).trim();
        String issuer = uri.getQueryParameter("issuer");
        issuer = issuer == null ? "" : issuer.trim();
        String name = label;
        int colon = label.indexOf(':');
        if (colon >= 0) {
            if (issuer.isEmpty()) issuer = label.substring(0, colon).trim();
            name = label.substring(colon + 1).trim();
        } else if (issuer.isEmpty()) {
            issuer = label; name = "";
        }
        String secret = uri.getQueryParameter("secret"); if (secret == null) throw new LocalizedException(R.string.msg_brak_klucza);
        String alg = uri.getQueryParameter("algorithm"); if (alg == null) alg = "SHA1"; alg = alg.toUpperCase(Locale.ROOT);
        String digitsValue = uri.getQueryParameter("digits"), periodValue = uri.getQueryParameter("period");
        int digits = digitsValue == null ? 6 : Integer.parseInt(digitsValue), period = periodValue == null ? 30 : Integer.parseInt(periodValue);
        long counter = 0;
        if ("hotp".equals(type)) {
            String counterValue = uri.getQueryParameter("counter");
            if (counterValue == null || !counterValue.matches("[0-9]+")) throw new LocalizedException(R.string.msg_kod_hotp_wymaga_licznika);
            try { counter = Long.parseLong(counterValue); } catch (NumberFormatException e) { throw new LocalizedException(R.string.msg_nieprawidlowy_licznik_hotp); }
        }
        return account(name, issuer, secret, alg, digits, period, type, counter);
    }
    static JSONObject account(String name, String issuer, String secret, String alg, int digits, int period, String type, long counter) throws Exception {
        name = name.trim(); issuer = issuer.trim(); secret = secret.trim();
        if (name.length() > AccountImport.MAX_LABEL || issuer.length() > AccountImport.MAX_LABEL
                || secret.length() > AccountImport.MAX_SECRET || !validLabel(name) || !validLabel(issuer))
            throw new LocalizedException(R.string.account_input_invalid);
        if (issuer.isEmpty()) throw new LocalizedException(R.string.service_required);
        if (secret.isEmpty()) throw new LocalizedException(R.string.setup_key_required);
        if (period < 1 || period > 86400) throw new LocalizedException(R.string.msg_nieprawidlowy_okres);
        if (!"totp".equals(type) && !"hotp".equals(type)) throw new LocalizedException(R.string.msg_nieprawidlowy_typ_kodu);
        if (counter < 0) throw new LocalizedException(R.string.msg_nieprawidlowy_licznik_hotp);
        Otp.validate(secret, alg, digits);
        JSONObject account = new JSONObject().put("name", name).put("issuer", issuer).put("secret", secret)
            .put("algorithm", alg).put("digits", digits).put("period", period).put("type", type);
        if ("hotp".equals(type)) account.put("counter", counter);
        return account;
    }
}
