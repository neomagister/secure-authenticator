/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import android.content.ClipData;
import android.content.ClipDescription;
import android.net.Uri;
import org.junit.Test;
import static org.junit.Assert.*;

public class PlatformInputTest {
    @Test public void acceptsOnlyDocumentsFromContentProviders() {
        assertTrue(BackupFlow.isDocument(Uri.parse("content://documents.provider/document/123")));
        assertFalse(BackupFlow.isDocument(null));
        assertFalse(BackupFlow.isDocument(Uri.parse("content:///missing")));
        assertFalse(BackupFlow.isDocument(Uri.parse("file:///data/example")));
        assertFalse(BackupFlow.isDocument(Uri.parse("https://example.com/backup")));
    }

    @Test public void clipboardCleanupIdentifiesOnlyTheOriginalSensitiveCopy() {
        ClipDescription first = SensitiveClipboard.sensitiveClip("code", "example", "first").getDescription();
        assertTrue(first.getExtras().getBoolean(ClipDescription.EXTRA_IS_SENSITIVE));
        assertTrue(SensitiveClipboard.matches(first, "first"));
        assertFalse(SensitiveClipboard.matches(first, "second"));
        assertFalse(SensitiveClipboard.matches(ClipData.newPlainText("code", "example").getDescription(), "first"));
    }
}
