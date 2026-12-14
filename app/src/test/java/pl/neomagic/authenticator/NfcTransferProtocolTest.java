/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import org.junit.Test;
import static org.junit.Assert.*;

public class NfcTransferProtocolTest {
    @Test public void onlyMatchingProtocolAndFormatAreAccepted() {
        assertTrue(NfcTransferProtocol.supports(NfcTransferProtocol.versions()));
        assertFalse(NfcTransferProtocol.supports(new byte[]{1, 2}));
        assertFalse(NfcTransferProtocol.supports(new byte[]{2, 1}));
        assertFalse(NfcTransferProtocol.supports(new byte[]{1}));
        assertFalse(NfcTransferProtocol.supports(new byte[]{1, 1, 0}));
        assertFalse(NfcTransferProtocol.supports(null));
    }
    @Test public void dataExchangeRequiresSuccessfulNegotiation() {
        NfcTransferProtocol.Negotiation session = new NfcTransferProtocol.Negotiation();
        assertFalse(session.complete());
        assertFalse(session.accept(new byte[]{1, 2}));
        assertFalse(session.complete());
        assertTrue(session.accept(new byte[]{1, 1}));
        assertTrue(session.complete());
        assertFalse(session.accept(new byte[]{1, 1}));
    }
    @Test public void rejectsUnknownAccountFields() {
        for (String field : new String[]{"name", "issuer", "secret", "type", "algorithm", "digits", "period", "counter"})
            assertTrue(NfcTransferProtocol.knownField(field));
        assertFalse(NfcTransferProtocol.knownField("future_security_parameter"));
        assertFalse(NfcTransferProtocol.knownField(""));
    }
}
