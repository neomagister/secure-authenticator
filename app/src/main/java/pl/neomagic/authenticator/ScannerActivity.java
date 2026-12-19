/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import android.os.Bundle;
import com.journeyapps.barcodescanner.CaptureActivity;

public final class ScannerActivity extends CaptureActivity {
    @Override protected void attachBaseContext(android.content.Context base) { super.attachBaseContext(AppLanguage.wrap(base)); }
    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        AppDialog.secureWindow(getWindow());
        android.view.View close = findViewById(R.id.scanner_close);
        if (close != null) close.setOnClickListener(v -> finish());
    }
}
