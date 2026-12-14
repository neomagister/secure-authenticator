/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.nfc.NfcAdapter;
import android.provider.Settings;
import android.view.View;
import android.widget.Button;
import android.widget.Toast;
import androidx.core.content.ContextCompat;

/** Presents NFC availability without preventing use of a USB security key. */
final class NfcAvailability {
    private final Activity activity;
    private final Runnable onChange;
    private boolean registered;
    private final BroadcastReceiver receiver = new BroadcastReceiver() {
        @Override public void onReceive(Context context, Intent intent) { onChange.run(); }
    };

    NfcAvailability(Activity activity, Runnable onChange) {
        this.activity = activity;
        this.onChange = onChange;
    }

    void start() {
        if (registered) return;
        ContextCompat.registerReceiver(activity, receiver, new IntentFilter(NfcAdapter.ACTION_ADAPTER_STATE_CHANGED), ContextCompat.RECEIVER_EXPORTED);
        registered = true;
    }

    void stop() {
        if (!registered) return;
        activity.unregisterReceiver(receiver);
        registered = false;
    }

    boolean isEnabled() {
        NfcAdapter adapter = NfcAdapter.getDefaultAdapter(activity);
        return adapter != null && adapter.isEnabled();
    }

    void update(AlertDialog dialog, String message) {
        if (dialog == null) return;
        NfcAdapter adapter = NfcAdapter.getDefaultAdapter(activity);
        boolean usb = activity.getPackageManager().hasSystemFeature(PackageManager.FEATURE_USB_HOST);
        boolean disabled = adapter != null && !adapter.isEnabled();
        String notice = "";
        if (adapter == null) {
            notice = usb ? activity.getString(R.string.msg_telefon_nie_obsluguje_nfc_uzyj_klucza_przez) : activity.getString(R.string.msg_telefon_nie_obsluguje_nfc_ani_usb_host);
        } else if (disabled) {
            notice = activity.getString(R.string.msg_nfc_jest_wylaczone) + (usb ? activity.getString(R.string.msg_mozesz_uzyc_klucza_przez_usb_lub_wlaczyc) : activity.getString(R.string.msg_wlacz_nfc_w_ustawieniach_aby_uzyc_klucza))
                + activity.getString(R.string.msg_jesli_operacja_zostanie_przerwana_rozpocznij_ja_ponownie);
        }
        dialog.setMessage(notice.isEmpty() ? message : message + "\n\n" + notice);
        Button settings = dialog.getButton(AlertDialog.BUTTON_NEUTRAL);
        settings.setVisibility(disabled ? View.VISIBLE : View.GONE);
        settings.setOnClickListener(v -> {
            try { activity.startActivity(new Intent(Settings.ACTION_NFC_SETTINGS)); }
            catch (ActivityNotFoundException e) { Toast.makeText(activity, activity.getString(R.string.msg_otworz_ustawienia_telefonu_i_wlacz_nfc), Toast.LENGTH_LONG).show(); }
        });
    }
}
