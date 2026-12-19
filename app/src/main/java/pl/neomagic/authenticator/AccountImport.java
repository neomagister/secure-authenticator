/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import android.util.JsonReader;
import android.util.JsonToken;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** Read the flat account schema without recursively materializing untrusted JSON. */
final class AccountImport {
    static final int MAX_ACCOUNTS = 1000, MAX_LABEL = 256, MAX_SECRET = 4096;
    private static final String[] REQUIRED = {"name", "issuer", "secret", "type", "algorithm", "digits", "period"};

    private AccountImport() {}

    static JSONArray read(byte[] data, boolean nfc) throws IOException {
        if (data.length > EncryptedBackup.MAX_PLAINTEXT) throw new IOException("Account data too large");
        JSONArray accounts = new JSONArray();
        try (JsonReader reader = new JsonReader(new InputStreamReader(
                new ByteArrayInputStream(data), StandardCharsets.UTF_8.newDecoder()))) {
            reader.beginArray();
            while (reader.hasNext()) {
                if (accounts.length() == MAX_ACCOUNTS) throw new IOException("Too many accounts");
                accounts.put(readAccount(reader, nfc));
            }
            reader.endArray();
            if (accounts.length() == 0 || reader.peek() != JsonToken.END_DOCUMENT)
                throw new IOException("Invalid account list");
            return accounts;
        } catch (IllegalStateException | IllegalArgumentException | JSONException e) {
            throw new IOException("Invalid account data");
        }
    }

    private static JSONObject readAccount(JsonReader reader, boolean nfc) throws IOException, JSONException {
        JSONObject account = new JSONObject();
        reader.beginObject();
        while (reader.hasNext()) {
            String name = reader.nextName();
            if (!NfcTransferProtocol.knownField(name) || account.has(name))
                throw new IOException("Unexpected or duplicate field");
            if ("counter".equals(name) || "digits".equals(name) || "period".equals(name)) {
                account.put(name, readNumber(reader, name));
            } else {
                if (reader.peek() != JsonToken.STRING) throw new IOException("Expected text");
                String value = reader.nextString();
                if (nfc && value.length() > ("secret".equals(name) ? MAX_SECRET : MAX_LABEL))
                    throw new IOException("NFC field too long");
                account.put(name, value);
            }
        }
        reader.endObject();
        if (!nfc) applyBackupDefaults(account);
        for (String field : REQUIRED) {
            if (!account.has(field)) throw new IOException("Incomplete account");
        }
        String type = account.getString("type");
        if (!"totp".equals(type) && !"hotp".equals(type)) throw new IOException("Unknown OTP type");
        if ("hotp".equals(type) != account.has("counter")) throw new IOException("Invalid counter field");
        String issuer = account.getString("issuer").trim();
        String name = account.getString("name").trim();
        String secret = account.getString("secret").trim();
        if (issuer.isEmpty() && (nfc || name.isEmpty())) throw new IOException("Missing account label");
        if (!AccountInput.validLabel(name) || !AccountInput.validLabel(issuer))
            throw new IOException("Invalid account label");
        Otp.validate(secret, account.getString("algorithm"), account.getInt("digits"));
        return account.put("name", name).put("issuer", issuer).put("secret", secret);
    }

    private static long readNumber(JsonReader reader, String name) throws IOException {
        if (reader.peek() != JsonToken.NUMBER) throw new IOException("Expected number");
        // JsonReader.nextLong() can fall back to a rounded double for out-of-range values.
        long value = Long.parseLong(reader.nextString());
        if (value < 0 || ("digits".equals(name) && (value < 6 || value > 8))
                || ("period".equals(name) && (value < 1 || value > 86400)))
            throw new IOException("Account parameter out of range");
        return value;
    }

    private static void applyBackupDefaults(JSONObject account) throws JSONException {
        if (!account.has("name")) account.put("name", "");
        if (!account.has("issuer")) account.put("issuer", "");
        if (account.optString("type").isEmpty()) account.put("type", "totp");
        if (!account.has("algorithm")) account.put("algorithm", "SHA1");
        if (!account.has("digits")) account.put("digits", 6);
        if (!account.has("period")) account.put("period", 30);
    }
}
