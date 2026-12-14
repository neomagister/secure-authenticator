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
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

final class Vault {
    static final class InvalidPasswordException extends Exception { }
    private static final String ALIAS = "authenticator_vault_v1";
    private static final String BIO_ALIAS = "authenticator_biometric_v1";
    private final SharedPreferences prefs;
    private byte[] passwordKey;
    Vault(Context context) { prefs = context.getSharedPreferences("vault", Context.MODE_PRIVATE); }
    private SecretKey key(boolean create) throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore"); store.load(null);
        if (!store.containsAlias(ALIAS)) {
            if (!create) throw new IllegalStateException("Brak klucza szyfrującego");
            KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            generator.init(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());
            generator.generateKey();
        }
        return (SecretKey) store.getKey(ALIAS, null);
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
    boolean isUnlocked() { return !hasPassword() || passwordKey != null; }
    void lock() { if (passwordKey != null) Arrays.fill(passwordKey, (byte) 0); passwordKey = null; }
    JSONArray load() throws Exception {
        String stored = prefs.getString("data", null);
        if (stored == null) { if (hasPassword()) throw new IllegalStateException("Brak danych sejfu"); return new JSONArray(); }
        byte[] data = decrypt(key(false), decode(stored));
        if (hasPassword()) {
            if (passwordKey == null) throw new IllegalStateException("Sejf jest zablokowany");
            try { data = decrypt(new SecretKeySpec(passwordKey, "AES"), data); }
            catch (javax.crypto.BadPaddingException e) { throw new InvalidPasswordException(); }
        }
        return new JSONArray(new String(data, java.nio.charset.StandardCharsets.UTF_8));
    }
    void save(JSONArray accounts) throws Exception {
        byte[] data = accounts.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);
        if (hasPassword()) {
            if (passwordKey == null) throw new IllegalStateException("Sejf jest zablokowany");
            data = encrypt(new SecretKeySpec(passwordKey, "AES"), data);
        }
        if (!prefs.edit().putString("data", encode(encrypt(key(true), data))).commit()) throw new IllegalStateException("Nie udało się zapisać danych");
    }
    void setPassword(char[] password, JSONArray accounts, String type) throws Exception {
        if (!"password".equals(type) && !"pin".equals(type) && !"pattern".equals(type)) throw new IllegalArgumentException("Unknown credential type");
        byte[] salt = new byte[16]; new SecureRandom().nextBytes(salt);
        byte[] candidate = derive(password, salt);
        try {
            byte[] inner = encrypt(new SecretKeySpec(candidate, "AES"), accounts.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            String data = encode(encrypt(key(true), inner));
            if (!prefs.edit().putString("data", data).putString("salt", encode(salt)).putString("credential_type", type).remove("biometric").remove("yubi_challenge").remove("yubi_wrap").remove("yubi_slot").remove("fido_salt").remove("fido_keys").remove("hmac_keys").commit()) throw new IllegalStateException("Nie udało się zapisać danych");
            lock(); passwordKey = candidate; candidate = null;
            try { deleteBiometricKey(); } catch (Exception ignored) { }
        } finally { if (candidate != null) Arrays.fill(candidate, (byte) 0); }
    }
    void disablePassword(JSONArray accounts) throws Exception {
        if (passwordKey == null) throw new IllegalStateException("Sejf jest zablokowany");
        String data = encode(encrypt(key(true), accounts.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        if (!prefs.edit().putString("data", data).remove("salt").remove("credential_type").remove("biometric").remove("yubi_challenge").remove("yubi_wrap").remove("yubi_slot").remove("fido_salt").remove("fido_keys").remove("hmac_keys").commit()) throw new IllegalStateException("Nie udało się zapisać danych");
        lock(); try { deleteBiometricKey(); } catch (Exception ignored) { }
    }
    void verifyPassword(char[] password) throws Exception {
        byte[] candidate = derive(password, decode(prefs.getString("salt", "")));
        try {
            byte[] outer = decrypt(key(false), decode(prefs.getString("data", "")));
            try { decrypt(new SecretKeySpec(candidate, "AES"), outer); }
            catch (javax.crypto.BadPaddingException e) { throw new InvalidPasswordException(); }
        } finally { Arrays.fill(candidate, (byte) 0); }
    }
    JSONArray unlock(char[] password) throws Exception {
        byte[] candidate = derive(password, decode(prefs.getString("salt", "")));
        try { return unlockWithKey(candidate); } finally { Arrays.fill(candidate, (byte) 0); }
    }
    JSONArray unlockWithKey(byte[] candidate) throws Exception {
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
        if (passwordKey == null || credential.length == 0) throw new IllegalStateException("Sejf jest zablokowany lub brak poświadczenia");
        JSONArray keys = fidoKeys();
        if (keys.length() > 0 && !java.security.MessageDigest.isEqual(fidoSalt(), salt)) throw new IllegalArgumentException("Nieprawidłowa konfiguracja PRF");
        for (int i = 0; i < keys.length(); i++) if (keys.getJSONObject(i).getString("id").equals(encode(credential))) throw new IllegalArgumentException("Klucz już dodany");
        byte[] wrapped = encrypt(fidoWrappingKey(salt, response), passwordKey);
        org.json.JSONObject entry = new org.json.JSONObject(); entry.put("id", encode(credential)); entry.put("wrap", encode(wrapped)); entry.put("name", name);
        keys.put(entry);
        if (!prefs.edit().putString("fido_keys", keys.toString()).putString("fido_salt", encode(salt))
            .remove("yubi_challenge").remove("yubi_wrap").remove("yubi_slot").commit()) throw new IllegalStateException("Nie udało się zapisać klucza");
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
        JSONArray keys = fidoKeys(); if (index < 0 || index >= keys.length()) throw new IllegalArgumentException("Nieznany klucz");
        keys.remove(index); SharedPreferences.Editor editor = prefs.edit().putString("fido_keys", keys.toString());
        if (keys.length() == 0) editor.remove("fido_salt");
        if (!editor.commit()) throw new IllegalStateException("Nie udało się zapisać ustawienia");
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
        if (passwordKey == null || (slot != 1 && slot != 2)) throw new IllegalStateException("Sejf jest zablokowany lub nieprawidłowy slot");
        JSONArray keys = hmacKeys(); org.json.JSONObject entry = new org.json.JSONObject();
        entry.put("challenge", encode(challenge)); entry.put("slot", slot); entry.put("name", name);
        entry.put("wrap", encode(encrypt(hmacWrappingKey(challenge, response), passwordKey))); keys.put(entry);
        if (!prefs.edit().putString("hmac_keys", keys.toString()).commit()) throw new IllegalStateException("Nie udało się zapisać klucza");
    }
    JSONArray unlockHmacKey(int index, byte[] response) throws Exception {
        org.json.JSONObject entry = hmacKeys().getJSONObject(index); byte[] challenge = decode(entry.getString("challenge"));
        byte[] candidate = decrypt(hmacWrappingKey(challenge, response), decode(entry.getString("wrap")));
        try { return unlockWithKey(candidate); } finally { Arrays.fill(candidate, (byte) 0); }
    }
    void removeHmacKey(int index) throws Exception {
        JSONArray keys = hmacKeys(); if (index < 0 || index >= keys.length()) throw new IllegalArgumentException("Nieznany klucz");
        keys.remove(index); if (!prefs.edit().putString("hmac_keys", keys.toString()).commit()) throw new IllegalStateException("Nie udało się zapisać ustawienia");
    }
    boolean hasBiometric() { return prefs.contains("biometric"); }
    Cipher biometricEncryptCipher() throws Exception {
        if (passwordKey == null) throw new IllegalStateException("Sejf jest zablokowany");
        deleteBiometricKey();
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(BIO_ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUserAuthenticationRequired(true).setInvalidatedByBiometricEnrollment(true).build());
        generator.generateKey();
        KeyStore store = KeyStore.getInstance("AndroidKeyStore"); store.load(null);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding"); cipher.init(Cipher.ENCRYPT_MODE, (SecretKey) store.getKey(BIO_ALIAS, null)); return cipher;
    }
    void saveBiometric(Cipher cipher) throws Exception {
        if (passwordKey == null) throw new IllegalStateException("Sejf jest zablokowany");
        byte[] iv = cipher.getIV(), enc = cipher.doFinal(passwordKey), blob = new byte[iv.length + enc.length];
        System.arraycopy(iv, 0, blob, 0, iv.length); System.arraycopy(enc, 0, blob, iv.length, enc.length);
        if (!prefs.edit().putString("biometric", encode(blob)).commit()) throw new IllegalStateException("Nie udało się zapisać ustawienia");
    }
    Cipher biometricDecryptCipher() throws Exception {
        byte[] blob = decode(prefs.getString("biometric", ""));
        if (blob.length < 29) throw new IllegalStateException("Brak danych biometrycznych");
        KeyStore store = KeyStore.getInstance("AndroidKeyStore"); store.load(null);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, (SecretKey) store.getKey(BIO_ALIAS, null), new GCMParameterSpec(128, Arrays.copyOfRange(blob, 0, 12))); return cipher;
    }
    JSONArray unlockBiometric(Cipher cipher) throws Exception {
        byte[] blob = decode(prefs.getString("biometric", "")); byte[] candidate = cipher.doFinal(blob, 12, blob.length - 12);
        try { return unlockWithKey(candidate); } finally { Arrays.fill(candidate, (byte) 0); }
    }
    void verifyBiometric(Cipher cipher) throws Exception {
        if (passwordKey == null) throw new IllegalStateException("Sejf jest zablokowany");
        byte[] blob = decode(prefs.getString("biometric", ""));
        byte[] candidate = cipher.doFinal(blob, 12, blob.length - 12);
        try {
            if (!java.security.MessageDigest.isEqual(passwordKey, candidate)) throw new IllegalStateException("Nieprawidłowy klucz biometryczny");
        } finally { Arrays.fill(candidate, (byte) 0); }
    }
    void disableBiometric() throws Exception {
        if (!prefs.edit().remove("biometric").commit()) throw new IllegalStateException("Nie udało się zapisać ustawienia");
        deleteBiometricKey();
    }
    private void deleteBiometricKey() throws Exception { KeyStore store = KeyStore.getInstance("AndroidKeyStore"); store.load(null); if (store.containsAlias(BIO_ALIAS)) store.deleteEntry(BIO_ALIAS); }
}
