/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import android.app.Activity;
import android.app.AlertDialog;
import android.os.Handler;
import android.os.Looper;
import com.yubico.yubikit.android.YubiKitManager;
import com.yubico.yubikit.android.transport.nfc.NfcConfiguration;
import com.yubico.yubikit.android.transport.nfc.NfcNotAvailable;
import com.yubico.yubikit.android.transport.usb.UsbConfiguration;
import com.yubico.yubikit.core.YubiKeyDevice;
import com.yubico.yubikit.yubiotp.Slot;
import com.yubico.yubikit.yubiotp.YubiOtpSession;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;

/** Reads an existing HMAC-SHA1 challenge-response configuration without changing the key. */
final class HmacKeyFlow {
    interface Completion { void onResponse(byte[] challenge, byte[] response, int slot) throws Exception; }
    private final Activity activity;
    private final YubiKitManager manager;
    private final NfcAvailability nfc;
    private String waiting() { return activity.getString(R.string.msg_podlacz_klucz_przez_usb_lub_przyloz_go_2); }
    private final Handler main = new Handler(Looper.getMainLooper());
    private final AtomicBoolean busy = new AtomicBoolean();
    private AlertDialog dialog;
    private volatile boolean active;
    private boolean nfcStarted;
    private boolean foreground;
    private volatile byte[] challenge;
    private volatile int generation;
    private int knownSlot;
    private Completion completion;
    HmacKeyFlow(Activity activity) { this.activity = activity; manager = new YubiKitManager(activity); nfc = new NfcAvailability(activity, this::nfcChanged); }
    void start(byte[] input, int knownSlot, boolean setup, Completion completion) {
        stop(); this.challenge = input.clone(); this.knownSlot = knownSlot; this.completion = completion; active = true; ++generation;
        dialog = new AppDialog.Builder(activity).setTitle(setup ? activity.getString(R.string.msg_dodaj_klucz_hmac) : activity.getString(R.string.msg_odblokuj_kluczem_hmac))
            .setMessage(waiting())
            .setNeutralButton(activity.getString(R.string.msg_ustawienia_nfc), null)
            .setNegativeButton(activity.getString(R.string.msg_anuluj), (d, w) -> {}).create();
        dialog.setOnDismissListener(d -> stop()); dialog.show(); nfc.start();
        if (activity.getPackageManager().hasSystemFeature(android.content.pm.PackageManager.FEATURE_USB_HOST)) manager.startUsbDiscovery(new UsbConfiguration(), this::onDevice);
        resume();
    }
    void resume() {
        foreground = true;
        if (!active) return;
        nfc.update(dialog, waiting());
        if (nfcStarted) return;
        try { manager.startNfcDiscovery(new NfcConfiguration().skipNdefCheck(true).timeout(25000), activity, this::onDevice); nfcStarted = true; }
        catch (NfcNotAvailable ignored) { }
    }
    private void nfcChanged() {
        if (!active) return;
        if (nfcStarted && !nfc.isEnabled()) { manager.stopNfcDiscovery(activity); nfcStarted = false; }
        if (foreground) resume(); else nfc.update(dialog, waiting());
    }
    void pause() { foreground = false; if (nfcStarted) { manager.stopNfcDiscovery(activity); nfcStarted = false; } }
    void stop() {
        active = false; ++generation; pause(); nfc.stop(); manager.stopUsbDiscovery(); busy.set(false);
        if (challenge != null) Arrays.fill(challenge, (byte) 0); challenge = null; completion = null;
        AlertDialog old = dialog; dialog = null; if (old != null && old.isShowing()) old.dismiss();
    }
    private void onDevice(YubiKeyDevice device) {
        if (!active || !busy.compareAndSet(false, true)) return;
        final int request = generation; byte[] current = challenge;
        if (current == null || !active) { busy.set(false); return; }
        byte[] sent = current.clone(); int requestedSlot = knownSlot;
        YubiOtpSession.create(device, result -> {
            byte[] response = null;
            try (YubiOtpSession session = result.getValue()) {
                int slot = requestedSlot;
                if (slot == 0) {
                    try { response = session.calculateHmacSha1(Slot.TWO, sent, null); slot = 2; }
                    catch (Exception first) { response = session.calculateHmacSha1(Slot.ONE, sent, null); slot = 1; }
                } else response = session.calculateHmacSha1(slot == 1 ? Slot.ONE : Slot.TWO, sent, null);
                byte[] value = response; response = null; int selected = slot;
                main.post(() -> complete(request, sent, value, selected));
            } catch (Exception e) {
                Arrays.fill(sent, (byte) 0);
                main.post(() -> {
                    if (request == generation) busy.set(false);
                    if (active && request == generation && dialog != null) dialog.setMessage(activity.getString(R.string.msg_nie_udalo_sie_odczytac_odpowiedzi_sprawdz_obsluge));
                });
            } finally { if (response != null) Arrays.fill(response, (byte) 0); }
        });
    }
    private void complete(int request, byte[] sent, byte[] response, int slot) {
        try { if (active && request == generation && completion != null) { completion.onResponse(sent, response, slot); stop(); } }
        catch (Exception e) { if (dialog != null) dialog.setMessage(activity.getString(R.string.msg_nie_udalo_sie_uzyc_tego_klucza_upewnij)); }
        finally { Arrays.fill(sent, (byte) 0); Arrays.fill(response, (byte) 0); if (request == generation) busy.set(false); }
    }
}
