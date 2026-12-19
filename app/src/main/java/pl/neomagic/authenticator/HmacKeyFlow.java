/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import android.app.Activity;
import android.app.AlertDialog;
import com.yubico.yubikit.core.YubiKeyDevice;
import com.yubico.yubikit.core.application.CommandState;
import com.yubico.yubikit.yubiotp.Slot;
import com.yubico.yubikit.yubiotp.YubiOtpSession;
import java.util.Arrays;

/** Reads an existing HMAC-SHA1 challenge-response configuration without changing the key. */
final class HmacKeyFlow extends SecurityKeyFlow {
    interface Completion { void onResponse(byte[] challenge, byte[] response, int slot) throws Exception; }
    private byte[] challenge;
    private int knownSlot;
    private Completion completion;

    HmacKeyFlow(Activity activity) {
        super(activity, R.string.msg_podlacz_klucz_przez_usb_lub_przyloz_go_2);
    }

    void start(byte[] input, int knownSlot, boolean setup, Completion completion) {
        stop();
        if (setup ? knownSlot != 0 : (knownSlot != 1 && knownSlot != 2)) throw new IllegalArgumentException("Invalid slot");
        this.challenge = input.clone();
        this.knownSlot = knownSlot;
        this.completion = completion;
        AlertDialog prompt = new AppDialog.Builder(activity).setTitle(setup ? activity.getString(R.string.msg_dodaj_klucz_hmac) : activity.getString(R.string.msg_odblokuj_kluczem_hmac))
            .setNeutralButton(activity.getString(R.string.msg_ustawienia_nfc), null)
            .setNegativeButton(activity.getString(R.string.msg_anuluj), (d, w) -> {}).create();
        showDialog(prompt);
        discover();
    }

    @Override void clearRequest() {
        if (challenge != null) Arrays.fill(challenge, (byte) 0);
        challenge = null;
        completion = null;
    }

    @Override void onDevice(YubiKeyDevice device, CommandState command) {
        byte[] sent = challenge.clone();
        int requestedSlot = knownSlot;
        try {
            YubiOtpSession.create(device, result -> {
                byte[] response = null;
                int slot = requestedSlot == 0 ? 2 : requestedSlot;
                try (YubiOtpSession session = result.getValue()) {
                    if (command.waitForCancel(0)) return;
                    try {
                        response = session.calculateHmacSha1(slot == 1 ? Slot.ONE : Slot.TWO, sent, command);
                    } catch (Exception first) {
                        if (requestedSlot != 0 || command.waitForCancel(0)) throw first;
                        slot = 1;
                        response = session.calculateHmacSha1(Slot.ONE, sent, command);
                    }
                } catch (Exception e) {
                    if (response != null) Arrays.fill(response, (byte) 0);
                    Arrays.fill(sent, (byte) 0);
                    main.post(() -> readFailed(command));
                    return;
                } finally {
                    if (response == null) Arrays.fill(sent, (byte) 0);
                }
                byte[] value = response;
                int selected = slot;
                main.post(() -> complete(command, sent, value, selected));
            });
        } catch (RuntimeException e) {
            Arrays.fill(sent, (byte) 0);
            readFailed(command);
        }
    }

    private void readFailed(CommandState command) {
        if (finish(command)) dialog.setMessage(activity.getString(R.string.msg_nie_udalo_sie_odczytac_odpowiedzi_sprawdz_obsluge));
    }

    private void complete(CommandState command, byte[] sent, byte[] response, int slot) {
        try {
            if (!finish(command)) return;
            completion.onResponse(sent, response, slot);
            stop();
        } catch (Exception e) {
            if (dialog != null) dialog.setMessage(activity.getString(R.string.msg_nie_udalo_sie_uzyc_tego_klucza_upewnij));
        } finally {
            Arrays.fill(sent, (byte) 0);
            Arrays.fill(response, (byte) 0);
        }
    }
}
