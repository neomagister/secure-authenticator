/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Locale;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Ephemeral ECDH; the displayed authentication string binds both keys to this protocol. */
final class NfcTransferCrypto {
    private static final byte[] CONTEXT = "SecureAuthenticator NFC transfer v1".getBytes(StandardCharsets.US_ASCII);
    private final KeyPair pair;
    private byte[] key;
    private String code;
    NfcTransferCrypto() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1")); pair = generator.generateKeyPair();
    }
    byte[] publicKey() { return pair.getPublic().getEncoded(); }
    void establish(byte[] sender, byte[] receiver, boolean isSender) throws Exception {
        byte[] own = publicKey();
        if (!MessageDigest.isEqual(own, isSender ? sender : receiver)) throw new IllegalArgumentException("Incorrect local key");
        byte[] peer = isSender ? receiver : sender;
        KeyAgreement agreement = KeyAgreement.getInstance("ECDH"); agreement.init(pair.getPrivate());
        agreement.doPhase(KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(peer)), true);
        byte[] secret = agreement.generateSecret();
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update(CONTEXT); digest.update(sender); digest.update(receiver); byte[] transcript = digest.digest();
        Mac mac = Mac.getInstance("HmacSHA256"); mac.init(new SecretKeySpec(transcript, "HmacSHA256"));
        byte[] prk = mac.doFinal(secret); Arrays.fill(secret, (byte) 0);
        mac.init(new SecretKeySpec(prk, "HmacSHA256")); mac.update(CONTEXT); mac.update((byte) 1); key = mac.doFinal(); Arrays.fill(prk, (byte) 0);
        mac.init(new SecretKeySpec(key, "HmacSHA256")); byte[] sas = mac.doFinal("verification".getBytes(StandardCharsets.US_ASCII));
        long value = ByteBuffer.wrap(sas).getLong() & Long.MAX_VALUE; code = String.format(Locale.ROOT, "%08d", value % 100000000L);
        Arrays.fill(sas, (byte) 0);
    }
    String code() { if (code == null) throw new IllegalStateException(); return code; }
    byte[] encrypt(byte[] data) throws Exception {
        byte[] nonce = new byte[12]; new SecureRandom().nextBytes(nonce);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding"); cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce)); cipher.updateAAD(CONTEXT);
        byte[] encrypted = cipher.doFinal(data), out = Arrays.copyOf(nonce, nonce.length + encrypted.length); System.arraycopy(encrypted, 0, out, nonce.length, encrypted.length); return out;
    }
    byte[] decrypt(byte[] data) throws Exception {
        if (data.length < 28) throw new IllegalArgumentException();
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding"); cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, Arrays.copyOf(data, 12))); cipher.updateAAD(CONTEXT); return cipher.doFinal(data, 12, data.length - 12);
    }
    void clear() { if (key != null) Arrays.fill(key, (byte) 0); key = null; code = null; }
}
