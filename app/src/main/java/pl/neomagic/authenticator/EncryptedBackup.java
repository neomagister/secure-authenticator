/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/** Versioned, portable account backup. The entire header is authenticated as AES-GCM AAD. */
final class EncryptedBackup {
    private static final byte[] MAGIC = {'S','A','U','T','H','B','K','1'};
    private static final int ITERATIONS = 600_000, SALT_BYTES = 16, NONCE_BYTES = 12, HEADER_BYTES = 8 + 4 + SALT_BYTES + NONCE_BYTES;
    static final int MAX_PLAINTEXT = 1024 * 1024;
    static final int MAX_FILE_BYTES = HEADER_BYTES + MAX_PLAINTEXT + 16;
    private EncryptedBackup() { }
    private static byte[] derive(char[] password, byte[] salt) throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(password, salt, ITERATIONS, 256);
        try { return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded(); }
        finally { spec.clearPassword(); }
    }
    static byte[] encrypt(byte[] plain, char[] password) throws GeneralSecurityException {
        if (plain.length > MAX_PLAINTEXT) throw new IllegalArgumentException("Backup is too large");
        SecureRandom random = new SecureRandom(); byte[] salt = new byte[SALT_BYTES], nonce = new byte[NONCE_BYTES]; random.nextBytes(salt); random.nextBytes(nonce);
        byte[] header = ByteBuffer.allocate(HEADER_BYTES).order(ByteOrder.BIG_ENDIAN).put(MAGIC).putInt(ITERATIONS).put(salt).put(nonce).array();
        byte[] key = derive(password, salt);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding"); cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce)); cipher.updateAAD(header);
            byte[] encrypted = cipher.doFinal(plain), result = Arrays.copyOf(header, header.length + encrypted.length); System.arraycopy(encrypted,0,result,header.length,encrypted.length); return result;
        } finally { Arrays.fill(key, (byte) 0); }
    }
    static byte[] decrypt(byte[] file, char[] password) throws GeneralSecurityException {
        if (file.length < HEADER_BYTES + 16 || file.length > MAX_FILE_BYTES) throw new GeneralSecurityException("Invalid backup length");
        byte[] header = Arrays.copyOf(file, HEADER_BYTES); ByteBuffer buffer = ByteBuffer.wrap(header).order(ByteOrder.BIG_ENDIAN);
        byte[] magic = new byte[MAGIC.length]; buffer.get(magic);
        if (!Arrays.equals(MAGIC, magic) || buffer.getInt() != ITERATIONS) throw new GeneralSecurityException("Unsupported backup format");
        byte[] salt = new byte[SALT_BYTES], nonce = new byte[NONCE_BYTES]; buffer.get(salt); buffer.get(nonce);
        byte[] key = derive(password, salt);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding"); cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce)); cipher.updateAAD(header);
            return cipher.doFinal(file, HEADER_BYTES, file.length - HEADER_BYTES);
        } finally { Arrays.fill(key, (byte) 0); }
    }
}
