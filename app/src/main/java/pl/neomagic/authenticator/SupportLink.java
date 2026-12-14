/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import java.net.URI;
import java.net.URISyntaxException;

/** Only configured HTTPS web addresses may be opened as payment links. */
final class SupportLink {
    private SupportLink() { }
    static String validUrl(String configured) {
        if (configured == null || configured.trim().isEmpty()) return null;
        String value = configured.trim();
        try {
            URI uri = new URI(value);
            if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null || uri.getUserInfo() != null
                    || (uri.getPort() != -1 && uri.getPort() != 443)) return null;
            return uri.toASCIIString();
        } catch (URISyntaxException e) { return null; }
    }
}
