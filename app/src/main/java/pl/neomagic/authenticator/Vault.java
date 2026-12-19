/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import org.json.JSONArray;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

final class Vault {
    static final class InvalidPasswordException extends Exception { }
    private final String alias, biometricAlias;
    private final SharedPreferences prefs;
    private byte[] passwordKey;
    private boolean loaded;
    private String loadedData;

    Vault(Context context) {
        this(context.getSharedPreferences("vault", Context.MODE_PRIVATE), "authenticator");
    }
    Vault(SharedPreferences prefs, String namespace) {
        this.prefs = prefs;
        alias = namespace + "_vault_v1";
        biometricAlias = namespace + "_biometric_v1";
    }
    private SecretKey key(boolean create) throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore"); store.load(null);
        if (!store.containsAlias(alias)) {
            if (!create) throw new IllegalStateException("Brak klucza szyfrującego");
            KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            generator.init(new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());
            generator.generateKey();
        }
        return (SecretKey) store.getKey(alias, null);
    }
    private static byte[] encrypt(SecretKey key, byte[] plaintext) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding"); cipher.init(Cipher.ENCRYPT_MODE, key);
        byte[] iv = cipher.getIV(), encrypted = cipher.doFinal(plaintext), blob = new byte[iv.length + encrypted.length];
        System.arraycopy(iv, 0, blob, 0, iv.length); System.arraycopy(encrypted, 0, blob, iv.length, encrypted.length); return blob;
    }
    private static byte[] decrypt(SecretKey key, byte[] blob) throws Exception {
        if (blob.length < 29) throw new IllegalStateException("Uszkodzone dane");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, Arrays.copyOfRange(blob, 0, 12)));
        return cipher.doFinal(blob, 12, blob.length - 12);
    }
    private static String encode(byte[] bytes) { return Base64.encodeToString(bytes, Base64.NO_WRAP); }
    private static byte[] decode(String value) { return Base64.decode(value, Base64.NO_WRAP); }
    private static byte[] derive(char[] password, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password, salt, 210000, 256);
        try { return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded(); }
        finally { spec.clearPassword(); }
    }
    boolean hasPassword() { return prefs.contains("salt"); }
    String credentialType() { return prefs.getString("credential_type", "password"); }
    boolean isUnlocked() {
        return loaded && hasPassword() == (passwordKey != null)
            && java.util.Objects.equals(loadedData, prefs.getString("data", null));
    }
    private void requireUnlocked() {
        if (!isUnlocked()) throw new IllegalStateException("Vault locked or changed");
    }
    void lock() {
        loaded = false;
        loadedData = null;
        if (passwordKey != null) Arrays.fill(passwordKey, (byte) 0);
        passwordKey = null;
    }
    JSONArray load() throws Exception {
        loaded = false;
        String stored = prefs.getString("data", null);
        JSONArray result;
        if (stored == null) {
            if (hasPassword()) throw new IllegalStateException("Brak danych sejfu");
            result = new JSONArray();
        } else {
            if (hasPassword() && passwordKey == null) throw new IllegalStateException("Sejf jest zablokowany");
            byte[] data = decrypt(key(false), decode(stored));
            try {
                if (hasPassword()) {
                    try { data = decrypt(new SecretKeySpec(passwordKey, "AES"), data); }
                    catch (javax.crypto.BadPaddingException e) { throw new InvalidPasswordException(); }
                }
                result = new JSONArray(new String(data, StandardCharsets.UTF_8));
            } finally { Arrays.fill(data, (byte) 0); }
        }
        loadedData = stored;
        loaded = true;
        return result;
    }

    private String encryptAccounts(JSONArray accounts, byte[] credentialKey) throws Exception {
        SecretKey deviceKey = key(loadedData == null);
        byte[] plain = accounts.toString().getBytes(StandardCharsets.UTF_8);
        try {
            byte[] data = credentialKey == null ? plain : encrypt(new SecretKeySpec(credentialKey, "AES"), plain);
            return encode(encrypt(deviceKey, data));
        } finally { Arrays.fill(plain, (byte) 0); }
    }

    private void commitAccounts(SharedPreferences.Editor editor, String data) {
        commit(editor.putString("data", data));
        loadedData = data;
    }
    private void commit(SharedPreferences.Editor editor) {
        requireUnlocked();
        Map<String, ?> before = prefs.getAll();
        if (editor.commit()) return;

        // Android updates the in-process preferences before it knows whether the disk write succeeded.
        // Roll back our string entries and the legacy integer slot before allowing another operation.
        SharedPreferences.Editor restore = prefs.edit();
        for (String key : prefs.getAll().keySet()) if (!before.containsKey(key)) restore.remove(key);
        for (Map.Entry<String, ?> entry : before.entrySet()) {
            Object value = entry.getValue();
            if (value instanceof String) restore.putString(entry.getKey(), (String) value);
            if (value instanceof Integer) restore.putInt(entry.getKey(), (int) value);
        }
        if (!restore.commit()) throw new IllegalStateException("Vault storage unavailable");
        throw new IllegalStateException("Vault change was not saved");
    }
    void save(JSONArray accounts) throws Exception {
        requireUnlocked();
        commitAccounts(prefs.edit(), encryptAccounts(accounts, passwordKey));
    }

    private SharedPreferences.Editor removeLinkedKeys() {
        return prefs.edit().remove("biometric").remove("yubi_challenge").remove("yubi_wrap")
            .remove("yubi_slot").remove("fido_salt").remove("fido_keys").remove("hmac_keys");
    }
    void setPassword(char[] password, JSONArray accounts, String type) throws Exception {
        requireUnlocked();
        if (!"password".equals(type) && !"pin".equals(type) && !"pattern".equals(type)) throw new IllegalArgumentException("Unknown credential type");
        byte[] salt = new byte[16]; new SecureRandom().nextBytes(salt);
        byte[] candidate = derive(password, salt);
        try {
            String data = encryptAccounts(accounts, candidate);
            commitAccounts(removeLinkedKeys().putString("salt", encode(salt)).putString("credential_type", type), data);
            if (passwordKey != null) Arrays.fill(passwordKey, (byte) 0);
            passwordKey = candidate;
            candidate = null;
            try { deleteBiometricKey(); } catch (Exception ignored) { }
        } finally { if (candidate != null) Arrays.fill(candidate, (byte) 0); }
    }
    void disablePassword(JSONArray accounts) throws Exception {
        requireUnlocked();
        if (passwordKey == null) throw new IllegalStateException("Sejf jest zablokowany");
        String data = encryptAccounts(accounts, null);
        commitAccounts(removeLinkedKeys().remove("salt").remove("credential_type"), data);
        Arrays.fill(passwordKey, (byte) 0);
        passwordKey = null;
        try { deleteBiometricKey(); } catch (Exception ignored) { }
    }
    void verifyPassword(char[] password) throws Exception {
        requireUnlocked();
        byte[] candidate = derive(password, decode(prefs.getString("salt", "")));
        try {
            if (!java.security.MessageDigest.isEqual(passwordKey, candidate)) throw new InvalidPasswordException();
        } finally { Arrays.fill(candidate, (byte) 0); }
    }
    JSONArray unlock(char[] password) throws Exception {
        byte[] candidate = derive(password, decode(prefs.getString("salt", "")));
        try { return unlockWithKey(candidate); } finally { Arrays.fill(candidate, (byte) 0); }
    }
    private JSONArray unlockWithKey(byte[] candidate) throws Exception {
        if (!hasPassword()) throw new IllegalStateException("No credential configured");
        lock(); passwordKey = candidate.clone();
        try { return load(); } catch (Exception e) { lock(); throw e; }
    }
    JSONArray fidoKeys() throws Exception { return new JSONArray(prefs.getString("fido_keys", "[]")); }
    java.util.List<byte[]> fidoCredentialIds() throws Exception {
        JSONArray keys = fidoKeys(); java.util.List<byte[]> ids = new java.util.ArrayList<>();
        for (int i = 0; i < keys.length(); i++) ids.add(decode(keys.getJSONObject(i).getString("id")));
        return ids;
    }
    boolean hasYubiKey() { try { return fidoKeys().length() > 0; } catch (Exception e) { return false; } }
    byte[] fidoSalt() { String value = prefs.getString("fido_salt", null); if (value != null) return decode(value); byte[] salt = new byte[32]; new SecureRandom().nextBytes(salt); return salt; }
    private static SecretKey fidoWrappingKey(byte[] salt, byte[] response) throws Exception {
        if (salt.length != 32 || response.length != 32) throw new IllegalArgumentException("Brak poprawnej odpowiedzi FIDO2 PRF");
        java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
        digest.update("Authenticator FIDO2 PRF wrap v1".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        digest.update(salt); return new SecretKeySpec(digest.digest(response), "AES");
    }
    void registerYubiKey(byte[] credential, byte[] salt, byte[] response, String name) throws Exception {
        requireUnlocked();
        if (passwordKey == null || credential.length == 0) throw new IllegalStateException("Sejf jest zablokowany lub brak poświadczenia");
        JSONArray keys = fidoKeys();
        if (keys.length() > 0 && !java.security.MessageDigest.isEqual(fidoSalt(), salt)) throw new IllegalArgumentException("Nieprawidłowa konfiguracja PRF");
        for (int i = 0; i < keys.length(); i++) if (keys.getJSONObject(i).getString("id").equals(encode(credential))) throw new IllegalArgumentException("Klucz już dodany");
        byte[] wrapped = encrypt(fidoWrappingKey(salt, response), passwordKey);
        org.json.JSONObject entry = new org.json.JSONObject(); entry.put("id", encode(credential)); entry.put("wrap", encode(wrapped)); entry.put("name", name);
        keys.put(entry);
        commit(prefs.edit().putString("fido_keys", keys.toString()).putString("fido_salt", encode(salt))
            .remove("yubi_challenge").remove("yubi_wrap").remove("yubi_slot"));
    }
    JSONArray unlockYubiKey(byte[] credential, byte[] response) throws Exception {
        JSONArray keys = fidoKeys();
        for (int i = 0; i < keys.length(); i++) {
            org.json.JSONObject entry = keys.getJSONObject(i);
            if (java.security.MessageDigest.isEqual(decode(entry.getString("id")), credential)) {
                byte[] candidate = decrypt(fidoWrappingKey(fidoSalt(), response), decode(entry.getString("wrap")));
                try { return unlockWithKey(candidate); } finally { Arrays.fill(candidate, (byte) 0); }
            }
        }
        throw new IllegalArgumentException("Nieznany klucz");
    }
    void removeYubiKey(int index) throws Exception {
        requireUnlocked();
        JSONArray keys = fidoKeys(); if (index < 0 || index >= keys.length()) throw new IllegalArgumentException("Nieznany klucz");
        keys.remove(index); SharedPreferences.Editor editor = prefs.edit().putString("fido_keys", keys.toString());
        if (keys.length() == 0) editor.remove("fido_salt");
        commit(editor);
    }
    JSONArray hmacKeys() throws Exception { return new JSONArray(prefs.getString("hmac_keys", "[]")); }
    boolean hasHmacKey() { try { return hmacKeys().length() > 0; } catch (Exception e) { return false; } }
    byte[] newHmacChallenge() { byte[] c = new byte[32]; new SecureRandom().nextBytes(c); return c; }
    byte[] hmacChallenge(int index) throws Exception { return decode(hmacKeys().getJSONObject(index).getString("challenge")); }
    int hmacSlot(int index) throws Exception { return hmacKeys().getJSONObject(index).getInt("slot"); }
    private static SecretKey hmacWrappingKey(byte[] challenge, byte[] response) throws Exception {
        if (challenge.length != 32 || response.length != 20) throw new IllegalArgumentException("Nieprawidłowa odpowiedź HMAC");
        java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
        digest.update("Authenticator YubiKey HMAC wrap v1".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        digest.update(challenge); return new SecretKeySpec(digest.digest(response), "AES");
    }
    void registerHmacKey(byte[] challenge, byte[] response, int slot, String name) throws Exception {
        requireUnlocked();
        if (passwordKey == null || (slot != 1 && slot != 2)) throw new IllegalStateException("Sejf jest zablokowany lub nieprawidłowy slot");
        JSONArray keys = hmacKeys(); org.json.JSONObject entry = new org.json.JSONObject();
        entry.put("challenge", encode(challenge)); entry.put("slot", slot); entry.put("name", name);
        entry.put("wrap", encode(encrypt(hmacWrappingKey(challenge, response), passwordKey))); keys.put(entry);
        commit(prefs.edit().putString("hmac_keys", keys.toString()));
    }
    JSONArray unlockHmacKey(int index, byte[] response) throws Exception {
        org.json.JSONObject entry = hmacKeys().getJSONObject(index); byte[] challenge = decode(entry.getString("challenge"));
        byte[] candidate = decrypt(hmacWrappingKey(challenge, response), decode(entry.getString("wrap")));
        try { return unlockWithKey(candidate); } finally { Arrays.fill(candidate, (byte) 0); }
    }
    void removeHmacKey(int index) throws Exception {
        requireUnlocked();
        JSONArray keys = hmacKeys(); if (index < 0 || index >= keys.length()) throw new IllegalArgumentException("Nieznany klucz");
        keys.remove(index);
        commit(prefs.edit().putString("hmac_keys", keys.toString()));
    }
    boolean hasBiometric() { return prefs.contains("biometric"); }
    Cipher biometricEncryptCipher() throws Exception {
        requireUnlocked();
        if (passwordKey == null) throw new IllegalStateException("Sejf jest zablokowany");
        deleteBiometricKey();
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(biometricAlias, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUserAuthenticationRequired(true).setInvalidatedByBiometricEnrollment(true).build());
        generator.generateKey();
        KeyStore store = KeyStore.getInstance("AndroidKeyStore"); store.load(null);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding"); cipher.init(Cipher.ENCRYPT_MODE, (SecretKey) store.getKey(biometricAlias, null)); return cipher;
    }
    void saveBiometric(Cipher cipher) throws Exception {
        requireUnlocked();
        if (passwordKey == null) throw new IllegalStateException("Sejf jest zablokowany");
        byte[] iv = cipher.getIV(), enc = cipher.doFinal(passwordKey), blob = new byte[iv.length + enc.length];
        System.arraycopy(iv, 0, blob, 0, iv.length); System.arraycopy(enc, 0, blob, iv.length, enc.length);
        commit(prefs.edit().putString("biometric", encode(blob)));
    }
    Cipher biometricDecryptCipher() throws Exception {
        byte[] blob = decode(prefs.getString("biometric", ""));
        if (blob.length < 29) throw new IllegalStateException("Brak danych biometrycznych");
        KeyStore store = KeyStore.getInstance("AndroidKeyStore"); store.load(null);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, (SecretKey) store.getKey(biometricAlias, null), new GCMParameterSpec(128, Arrays.copyOfRange(blob, 0, 12))); return cipher;
    }
    JSONArray unlockBiometric(Cipher cipher) throws Exception {
        byte[] blob = decode(prefs.getString("biometric", "")); byte[] candidate = cipher.doFinal(blob, 12, blob.length - 12);
        try { return unlockWithKey(candidate); } finally { Arrays.fill(candidate, (byte) 0); }
    }
    void verifyBiometric(Cipher cipher) throws Exception {
        requireUnlocked();
        if (passwordKey == null) throw new IllegalStateException("Sejf jest zablokowany");
        byte[] blob = decode(prefs.getString("biometric", ""));
        byte[] candidate = cipher.doFinal(blob, 12, blob.length - 12);
        try {
            if (!java.security.MessageDigest.isEqual(passwordKey, candidate)) throw new IllegalStateException("Nieprawidłowy klucz biometryczny");
        } finally { Arrays.fill(candidate, (byte) 0); }
    }
    void disableBiometric() throws Exception {
        requireUnlocked();
        commit(prefs.edit().remove("biometric"));
        deleteBiometricKey();
    }
    private void deleteBiometricKey() throws Exception { KeyStore store = KeyStore.getInstance("AndroidKeyStore"); store.load(null); if (store.containsAlias(biometricAlias)) store.deleteEntry(biometricAlias); }
}
