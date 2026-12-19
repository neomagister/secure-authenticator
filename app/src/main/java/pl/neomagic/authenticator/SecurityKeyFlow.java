/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.pm.PackageManager;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import com.yubico.yubikit.android.YubiKitManager;
import com.yubico.yubikit.android.transport.nfc.NfcConfiguration;
import com.yubico.yubikit.android.transport.nfc.NfcNotAvailable;
import com.yubico.yubikit.android.transport.usb.UsbConfiguration;
import com.yubico.yubikit.core.YubiKeyDevice;
import com.yubico.yubikit.core.application.CommandState;

/** Serializes key discovery, cancellation and result delivery on the UI thread. */
abstract class SecurityKeyFlow {
    final Activity activity;
    final Handler main = new Handler(Looper.getMainLooper());
    AlertDialog dialog;
    private final YubiKitManager manager;
    private final NfcAvailability nfc;
    private final int waitingMessage;
    private boolean foreground;
    private Session session;
    private Object nfcRegistration;
    private YubiKeyDevice pendingUsb;

    SecurityKeyFlow(Activity activity, int waitingMessage) {
        this.activity = activity;
        this.waitingMessage = waitingMessage;
        manager = new YubiKitManager(activity);
        nfc = new NfcAvailability(activity, this::updateNfc);
    }

    abstract void onDevice(YubiKeyDevice device, CommandState command);
    abstract void clearRequest();

    final void showDialog(AlertDialog prompt) {
        dialog = prompt;
        prompt.setOnDismissListener(d -> { if (d == dialog) stop(); });
        prompt.show();
    }

    final boolean isVisible() {
        return foreground && dialog != null && dialog.isShowing() && !activity.isFinishing() && !activity.isDestroyed();
    }

    final void discover() {
        if (!isVisible() || session != null) return;
        Session current = new Session();
        session = current;
        nfc.start();
        if (activity.getPackageManager().hasSystemFeature(PackageManager.FEATURE_USB_HOST)) {
            manager.startUsbDiscovery(new UsbConfiguration(), device -> main.post(() -> {
                if (current != session) return;
                // The system USB permission prompt can briefly pause the activity.
                if (foreground) accept(device);
                else pendingUsb = device;
            }));
        }
        updateNfc();
    }

    final void resume() {
        foreground = true;
        updateNfc();
        if (pendingUsb != null) {
            YubiKeyDevice device = pendingUsb;
            pendingUsb = null;
            accept(device);
        }
    }

    final void pause() {
        foreground = false;
        stopNfc();
        if (session != null && session.busy()) stop();
    }

    private void updateNfc() {
        if (session == null || !isVisible()) return;
        nfc.update(dialog, activity.getString(waitingMessage));
        if (!nfc.isEnabled()) { stopNfc(); return; }
        if (nfcRegistration != null) return;
        Object registration = new Object();
        try {
            manager.startNfcDiscovery(new NfcConfiguration().skipNdefCheck(true).timeout(25000), activity,
                device -> main.post(() -> { if (registration == nfcRegistration) accept(device); }));
            nfcRegistration = registration;
        } catch (NfcNotAvailable ignored) { }
    }

    private void stopNfc() {
        if (nfcRegistration == null) return;
        nfcRegistration = null;
        manager.stopNfcDiscovery(activity);
    }

    private void accept(YubiKeyDevice device) {
        if (session == null || !isVisible()) return;
        CommandState command = session.begin();
        if (command != null) onDevice(device, command);
    }

    final boolean finish(CommandState result) {
        return isVisible() && session != null && session.finish(result);
    }

    final void endDiscovery() {
        if (session != null) session.cancel();
        session = null;
        pendingUsb = null;
        clearRequest();
        stopNfc();
        nfc.stop();
        manager.stopUsbDiscovery();
    }

    final void stop() {
        endDiscovery();
        AlertDialog old = dialog;
        dialog = null;
        if (old != null && old.isShowing()) old.dismiss();
    }

    final void showError(int message) {
        dialog.setMessage(activity.getString(message));
        dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setVisibility(View.GONE);
    }

    static final class Session {
        private CommandState command;

        boolean busy() { return command != null; }

        CommandState begin() {
            if (busy()) return null;
            command = new CommandState();
            return command;
        }

        boolean finish(CommandState result) {
            if (!busy() || command != result) return false;
            command = null;
            return true;
        }

        void cancel() {
            if (busy()) command.cancel();
            command = null;
        }
    }
}
