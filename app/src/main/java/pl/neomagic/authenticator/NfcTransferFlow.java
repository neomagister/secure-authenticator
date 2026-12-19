/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ComponentName;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.nfc.NfcAdapter;
import android.nfc.Tag;
import android.nfc.cardemulation.CardEmulation;
import android.nfc.tech.IsoDep;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.provider.Settings;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;

/** One explicitly started foreground transfer; no transfer state survives closing the dialog. */
final class NfcTransferFlow {
    interface Host {
        boolean canReceive();
        boolean importAccounts(byte[] data);
        void transferFinished(boolean sender);
    }
    private final Activity activity;
    private final Host host;
    private final NfcAvailability nfcAvailability;
    private final Handler main = new Handler(Looper.getMainLooper());
    private static final long APPROVAL_TIMEOUT_MS = 120_000L;
    private NfcAdapter adapter;
    private NfcTransferService.Receiver receiver;
    private AlertDialog dialog;
    private volatile boolean active, approved;
    private boolean sending;
    private volatile int generation;
    private volatile IsoDep connection;
    private byte[] outgoing;
    NfcTransferFlow(Activity activity, Host host) { this.activity=activity; this.host=host; nfcAvailability=new NfcAvailability(activity, () -> { if (active && !nfcAvailabilityEnabled()) fail(generation,R.string.nfc_transfer_nfc_off); }); }
    private boolean nfcAvailabilityEnabled() { return adapter != null && adapter.isEnabled(); }

    void start(boolean sender, String data) {
        stop();
        adapter=NfcAdapter.getDefaultAdapter(activity);
        if (adapter==null) { message(R.string.nfc_transfer_unavailable); return; }
        if (!adapter.isEnabled()) {
            new AppDialog.Builder(activity).setTitle(activity.getString(R.string.nfc_transfer_title)).setMessage(activity.getString(R.string.nfc_transfer_nfc_off))
                .setNegativeButton(activity.getString(R.string.msg_anuluj),null)
                .setPositiveButton(activity.getString(R.string.msg_ustawienia_nfc),(d,w)->{ try { activity.startActivity(new Intent(Settings.ACTION_NFC_SETTINGS)); } catch (android.content.ActivityNotFoundException e) { message(R.string.nfc_transfer_nfc_off); } }).show(); return;
        }
        if (!sender && !activity.getPackageManager().hasSystemFeature(PackageManager.FEATURE_NFC_HOST_CARD_EMULATION)) { message(R.string.nfc_transfer_no_hce); return; }
        if (!sender && !host.canReceive()) { message(R.string.nfc_transfer_password_required); return; }
        if (sender) {
            outgoing=data.getBytes(StandardCharsets.UTF_8);
            if (outgoing.length+28>NfcTransferService.MAX_PAYLOAD) { Arrays.fill(outgoing,(byte)0); outgoing=null; message(R.string.nfc_transfer_too_large); return; }
            try { AccountImport.read(outgoing, true); }
            catch (java.io.IOException e) {
                Arrays.fill(outgoing, (byte) 0);
                outgoing = null;
                message(R.string.nfc_transfer_invalid_data);
                return;
            }
        }
        int request = ++generation;
        sending=sender; active=true; approved=false;
        dialog=new AppDialog.Builder(activity).setTitle(activity.getString(sender ? R.string.nfc_transfer_send : R.string.nfc_transfer_receive))
            .setMessage(activity.getString(sender ? R.string.nfc_transfer_wait_sender : R.string.nfc_transfer_wait_receiver))
            .setPositiveButton(activity.getString(R.string.nfc_transfer_match),null)
            .setNegativeButton(activity.getString(R.string.msg_anuluj), (d, w) -> { if (isCurrent(request)) stop(); }).create();
        dialog.setOnDismissListener(d -> { if (isCurrent(request)) stop(); });
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setEnabled(false);
        dialog.show();
        try {
            nfcAvailability.start();
            if (sender) {
                // A new peer always requires a new dialog and a fresh approval.
                AtomicBoolean claimed = new AtomicBoolean();
                adapter.enableReaderMode(activity, tag -> {
                    if (isCurrent(request) && claimed.compareAndSet(false, true)) onTag(tag, request);
                }, NfcAdapter.FLAG_READER_NFC_A | NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK, null);
            } else {
                receiver = createReceiver(request);
                NfcTransferService.begin(receiver);
                if (!CardEmulation.getInstance(adapter).setPreferredService(activity,new ComponentName(activity,NfcTransferService.class))) throw new IllegalStateException();
            }
        } catch (Exception e) { stop(); message(R.string.nfc_transfer_start_failed); }
    }

    private boolean isCurrent(int request) { return active && generation == request; }
    private NfcTransferService.Receiver createReceiver(int request) {
        return new NfcTransferService.Receiver() {
            private long deadline = Long.MAX_VALUE;
            @Override public boolean active() {
                return isCurrent(request) && dialog.isShowing() && SystemClock.elapsedRealtime() < deadline && host.canReceive();
            }
            @Override public void onCode(String code) {
                deadline = SystemClock.elapsedRealtime() + APPROVAL_TIMEOUT_MS;
                main.postDelayed(this::onDisconnected, APPROVAL_TIMEOUT_MS);
                showCode(code, request);
            }
            @Override public boolean approved() { return active() && NfcTransferFlow.this.approved; }
            @Override public boolean onPayload(byte[] data) {
                if (!approved()) { onDisconnected(); return false; }
                if (!host.importAccounts(data)) { fail(request, R.string.nfc_transfer_invalid_data); return false; }
                main.post(() -> finish(request, false));
                return true;
            }
            @Override public void onDisconnected() { fail(request, R.string.nfc_transfer_disconnected); }
            @Override public void onIncompatible() { fail(request, R.string.nfc_transfer_incompatible); }
        };
    }

    private void showCode(String code, int request) {
        main.post(() -> {
            if (!isCurrent(request) || !dialog.isShowing()) return;
            dialog.setMessage(activity.getString(R.string.nfc_transfer_compare, code));
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
                if (!isCurrent(request) || !dialog.isShowing()) return;
                approved = true;
                v.setEnabled(false);
                dialog.setMessage(activity.getString(R.string.nfc_transfer_approved));
            });
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setEnabled(true);
        });
    }
    private void onTag(Tag tag, int request) {
        new Thread(() -> {
            NfcTransferCrypto crypto = null;
            IsoDep iso = null;
            byte[] encrypted = null;
            try {
                iso = IsoDep.get(tag);
                if (iso == null) throw new IllegalStateException();
                synchronized (this) {
                    if (!isCurrent(request)) return;
                    connection = iso;
                }
                iso.connect();
                iso.setTimeout(5000);
                exchange(request, iso, 0x00, 0xA4, NfcTransferService.AID);
                try {
                    byte[] versions = exchange(request, iso, 0x80, NfcTransferProtocol.INS_NEGOTIATE, NfcTransferProtocol.versions());
                    if (!NfcTransferProtocol.supports(versions)) throw new IncompatibleTransferException();
                } catch (ApduStatusException e) { throw new IncompatibleTransferException(); }
                crypto = new NfcTransferCrypto();
                byte[] sender = crypto.publicKey();
                byte[] peer = exchange(request, iso, 0x80, 0x10, sender);
                if (!NfcTransferProtocol.validKeyLength(peer)) throw new IllegalStateException();
                crypto.establish(sender, peer, true);
                showCode(crypto.code(), request);
                waitForApproval(request, iso);
                encrypted = encryptOutgoing(request, crypto);
                exchange(request, iso, 0x80, 0x20, ByteBuffer.allocate(4).putInt(encrypted.length).array());
                for (int i = 0; i < encrypted.length; i += 200) {
                    exchange(request, iso, 0x80, 0x21, Arrays.copyOfRange(encrypted, i, Math.min(i + 200, encrypted.length)));
                }
                exchange(request, iso, 0x80, 0x22, new byte[0]);
                main.post(() -> finish(request, true));
            } catch (IncompatibleTransferException e) { fail(request, R.string.nfc_transfer_incompatible); }
            catch (Exception e) { fail(request, R.string.nfc_transfer_disconnected); }
            finally {
                if (crypto != null) crypto.clear();
                if (encrypted != null) Arrays.fill(encrypted, (byte) 0);
                try { if (iso != null) iso.close(); } catch (Exception ignored) { }
                synchronized (this) { if (connection == iso) connection = null; }
            }
        }, "nfc-transfer").start();
    }

    private void waitForApproval(int request, IsoDep iso) throws Exception {
        long deadline = SystemClock.elapsedRealtime() + APPROVAL_TIMEOUT_MS;
        while (SystemClock.elapsedRealtime() < deadline) {
            byte[] ready = exchange(request, iso, 0x80, 0x11, new byte[0]);
            if (ready.length != 1 || (ready[0] != 0 && ready[0] != 1)) throw new IllegalStateException();
            if (approved && ready[0] == 1 && SystemClock.elapsedRealtime() < deadline) return;
            Thread.sleep(250);
        }
        throw new IllegalStateException();
    }

    private byte[] encryptOutgoing(int request, NfcTransferCrypto crypto) throws Exception {
        byte[] plain;
        synchronized (this) {
            if (!isCurrent(request) || !approved || outgoing == null) throw new IllegalStateException();
            plain = outgoing;
            outgoing = null;
        }
        try { return crypto.encrypt(plain); }
        finally { Arrays.fill(plain, (byte) 0); }
    }

    private static final class IncompatibleTransferException extends Exception { }
    private static final class ApduStatusException extends Exception { }
    private byte[] exchange(int request, IsoDep iso, int cla, int ins, byte[] data) throws Exception {
        if (!isCurrent(request)) throw new IllegalStateException();
        if(data.length>255) throw new IllegalArgumentException();
        byte[] cmd=new byte[5+data.length]; cmd[0]=(byte)cla; cmd[1]=(byte)ins; if(ins==0xA4) cmd[2]=4; cmd[4]=(byte)data.length; System.arraycopy(data,0,cmd,5,data.length);
        byte[] result=iso.transceive(cmd); if(result.length<2) throw new IllegalStateException();
        if(result[result.length-2]!=(byte)0x90 || result[result.length-1]!=0) throw new ApduStatusException();
        return Arrays.copyOf(result,result.length-2);
    }
    private void finish(int request,boolean sender) { if (!isCurrent(request)) return; stop(); host.transferFinished(sender); }
    private void fail(int request,int resource) { main.post(()->{ if (!isCurrent(request)) return; stop(); message(resource); }); }
    private void message(int resource) { if(!activity.isFinishing()) new AppDialog.Builder(activity).setTitle(activity.getString(R.string.nfc_transfer_title)).setMessage(activity.getString(resource)).setPositiveButton("OK",null).show(); }
    synchronized void stop() {
        boolean wasActive = active;
        active = false;
        approved = false;
        ++generation;
        main.removeCallbacksAndMessages(null);
        if (receiver != null) NfcTransferService.end(receiver);
        receiver = null;
        if (outgoing != null) Arrays.fill(outgoing, (byte) 0);
        outgoing = null;
        IsoDep current = connection;
        connection = null;
        if (current != null) try { current.close(); } catch (Exception ignored) { }
        nfcAvailability.stop();
        if (wasActive && adapter != null) {
            try {
                if (sending) adapter.disableReaderMode(activity);
                else CardEmulation.getInstance(adapter).unsetPreferredService(activity);
            } catch (RuntimeException ignored) { }
        }
        AlertDialog old = dialog;
        dialog = null;
        if (old != null && old.isShowing()) old.dismiss();
    }
}
