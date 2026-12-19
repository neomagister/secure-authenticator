/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import java.util.Arrays;

/** NFC wire protocol and account schema versions are independent of the app version. */
final class NfcTransferProtocol {
    static final int PROTOCOL_VERSION = 1, ACCOUNT_FORMAT_VERSION = 1;
    static final int INS_NEGOTIATE = 0x01;
    private NfcTransferProtocol() { }
    static byte[] versions() { return new byte[]{(byte) PROTOCOL_VERSION, (byte) ACCOUNT_FORMAT_VERSION}; }
    static boolean supports(byte[] versions) { return Arrays.equals(versions(), versions); }
    // Both peers must fit a public key into one short APDU. KeyFactory validates the encoding.
    static boolean validKeyLength(byte[] key) { return key.length > 0 && key.length <= 255; }
    static final class Negotiation {
        private boolean accepted;
        boolean accept(byte[] peer) {
            if (accepted || !supports(peer)) return false;
            accepted = true; return true;
        }
        boolean complete() { return accepted; }
    }
    static boolean knownField(String name) {
        switch (name) {
            case "name": case "issuer": case "secret": case "type": case "algorithm": case "digits": case "period": case "counter": return true;
            default: return false;
        }
    }
}
