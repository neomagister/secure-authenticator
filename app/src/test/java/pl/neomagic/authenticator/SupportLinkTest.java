/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import org.junit.Test;
import static org.junit.Assert.*;

public class SupportLinkTest {
    @Test public void acceptsSecurePaymentLinksIncludingCustomDomains() {
        assertEquals("https://buy.stripe.com/example", SupportLink.validUrl(" https://buy.stripe.com/example "));
        assertEquals("https://payments.example.com/coffee", SupportLink.validUrl("https://payments.example.com/coffee"));
    }
    @Test public void rejectsMissingOrUnsafeLinks() {
        assertNull(SupportLink.validUrl(null)); assertNull(SupportLink.validUrl(""));
        assertNull(SupportLink.validUrl("http://buy.stripe.com/example"));
        assertNull(SupportLink.validUrl("intent://buy.stripe.com/example"));
        assertNull(SupportLink.validUrl("https://user:password@buy.stripe.com/example"));
        assertNull(SupportLink.validUrl("https://buy.stripe.com:8080/example"));
        assertNull(SupportLink.validUrl("https://example.com/has space"));
    }
}
