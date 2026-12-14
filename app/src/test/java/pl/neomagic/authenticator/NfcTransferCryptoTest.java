/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import org.junit.Test;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import static org.junit.Assert.*;

public class NfcTransferCryptoTest {
    @Test public void bothDevicesAgreeAndAuthenticatedEncryptionRejectsTampering() throws Exception {
        NfcTransferCrypto sender = new NfcTransferCrypto(), receiver = new NfcTransferCrypto();
        byte[] senderKey = sender.publicKey(), receiverKey = receiver.publicKey();
        sender.establish(senderKey, receiverKey, true);
        receiver.establish(senderKey, receiverKey, false);
        assertEquals(sender.code(), receiver.code());
        assertTrue(sender.code().matches("[0-9]{8}"));
        byte[] message = "account configuration".getBytes(StandardCharsets.UTF_8);
        byte[] encrypted = sender.encrypt(message);
        assertArrayEquals(message, receiver.decrypt(encrypted));
        encrypted[encrypted.length - 1] ^= 1;
        try { receiver.decrypt(encrypted); fail("Modified ciphertext was accepted"); }
        catch (javax.crypto.AEADBadTagException expected) { }
        sender.clear(); receiver.clear();
    }
    @Test public void sessionsUseDifferentKeysAndRejectIncorrectLocalIdentity() throws Exception {
        NfcTransferCrypto first = new NfcTransferCrypto(), second = new NfcTransferCrypto(), other = new NfcTransferCrypto();
        byte[] firstKey = first.publicKey(), secondKey = second.publicKey();
        first.establish(firstKey, secondKey, true); second.establish(firstKey, secondKey, false);
        byte[] encrypted = first.encrypt(new byte[]{1,2,3});
        other.establish(firstKey, other.publicKey(), false);
        try { other.decrypt(encrypted); fail("Another session decrypted the data"); }
        catch (javax.crypto.AEADBadTagException expected) { }
        try { other.establish(firstKey, secondKey, false); fail("Wrong local key was accepted"); }
        catch (IllegalArgumentException expected) { }
        assertFalse(Arrays.equals(firstKey, secondKey));
        first.clear(); second.clear(); other.clear();
    }
}
