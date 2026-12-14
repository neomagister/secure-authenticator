/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

/** Validation error whose message is resolved by the active UI locale. */
final class LocalizedException extends IllegalArgumentException {
    final int messageId;
    LocalizedException(int messageId) { this.messageId = messageId; }
}
