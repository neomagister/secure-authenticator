/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import org.junit.Test;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import static org.junit.Assert.*;

public class EncryptedBackupTest {
    @Test public void roundTripAndRandomness() throws Exception {
        byte[] data = "[{\"issuer\":\"Example\"}]".getBytes(StandardCharsets.UTF_8); char[] password = "Valid123!".toCharArray();
        byte[] first = EncryptedBackup.encrypt(data, password), second = EncryptedBackup.encrypt(data, password);
        assertFalse(Arrays.equals(first,second)); assertArrayEquals(data,EncryptedBackup.decrypt(first,password));
        assertFalse(new String(first,StandardCharsets.ISO_8859_1).contains("Example"));
    }
    @Test public void wrongPasswordOrModifiedHeaderAndCiphertextFail() throws Exception {
        byte[] encrypted=EncryptedBackup.encrypt("data".getBytes(StandardCharsets.UTF_8),"Correct123!".toCharArray());
        assertRejected(encrypted,"Wrong123!".toCharArray());
        byte[] changed=encrypted.clone(); changed[12]^=1; assertRejected(changed,"Correct123!".toCharArray());
        changed=encrypted.clone(); changed[changed.length-1]^=1; assertRejected(changed,"Correct123!".toCharArray());
        assertRejected(Arrays.copyOf(encrypted,20),"Correct123!".toCharArray());
        changed=encrypted.clone(); changed[11]^=1; assertRejected(changed,"Correct123!".toCharArray());
    }
    private static void assertRejected(byte[] data,char[] password) throws Exception {
        try { EncryptedBackup.decrypt(data,password); fail("Invalid backup was accepted"); } catch(GeneralSecurityException expected) { }
    }
}
