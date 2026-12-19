/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import android.nfc.cardemulation.HostApduService;
import android.os.Bundle;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.util.Arrays;

/** Card emulation is inert unless a foreground receive session is explicitly active. */
public final class NfcTransferService extends HostApduService {
    static final byte[] AID = {(byte)0xF0,0x53,0x41,0x55,0x54,0x48,0x4E,0x46,0x43,0x01};
    static final int MAX_PAYLOAD = 65536;
    interface Receiver {
        boolean active();
        void onCode(String code);
        boolean approved();
        boolean onPayload(byte[] plaintext);
        void onDisconnected();
        void onIncompatible();
    }
    // Activity callbacks and HostApduService commands are serialized on the main thread.
    private static Receiver receiver;
    private static NfcTransferCrypto crypto;
    private static ByteArrayOutputStream incoming;
    private static int expected;
    private static boolean selected, established;
    private static NfcTransferProtocol.Negotiation negotiation;

    static void begin(Receiver target) throws Exception {
        disconnect();
        crypto = new NfcTransferCrypto();
        negotiation = new NfcTransferProtocol.Negotiation();
        receiver = target;
    }
    static void end(Receiver target) {
        if (receiver == target) clear();
    }
    private static Receiver clear() {
        Receiver previous = receiver;
        receiver = null;
        if (crypto != null) crypto.clear();
        crypto = null;
        incoming = null;
        expected = 0;
        selected = established = false;
        negotiation = null;
        return previous;
    }
    static void disconnect() {
        Receiver previous = clear();
        if (previous != null) previous.onDisconnected();
    }
    private static byte[] result(byte[] data, int sw) {
        byte[] out = Arrays.copyOf(data, data.length + 2);
        out[out.length-2] = (byte)(sw >> 8);
        out[out.length-1] = (byte)sw;
        return out;
    }
    private static byte[] status(int sw) { return result(new byte[0], sw); }
    private static byte[] reject(int sw) {
        disconnect();
        return status(sw);
    }
    private static byte[] incompatible() {
        clear().onIncompatible();
        return status(0x6A81);
    }

    @Override public byte[] processCommandApdu(byte[] apdu, Bundle extras) {
        return handle(apdu);
    }
    static byte[] handle(byte[] apdu) {
        if (receiver == null) return status(0x6985);
        try {
            if (!receiver.active()) return reject(0x6985);
            if (apdu == null || apdu.length < 5 || apdu.length != 5 + (apdu[4] & 255)) return reject(0x6700);
            int cla = apdu[0] & 255, ins = apdu[1] & 255;
            byte[] data = Arrays.copyOfRange(apdu, 5, apdu.length);
            if (cla == 0 && ins == 0xA4) {
                if (apdu[2] != 4 || apdu[3] != 0 || !Arrays.equals(data, AID) || selected) return reject(0x6A82);
                selected = true;
                return status(0x9000);
            }
            if (cla != 0x80) return reject(0x6E00);
            if (apdu[2] != 0 || apdu[3] != 0) return reject(0x6A86);
            if (!selected) return reject(0x6985);
            if (ins == NfcTransferProtocol.INS_NEGOTIATE) {
                if (!negotiation.accept(data)) return incompatible();
                return result(NfcTransferProtocol.versions(), 0x9000);
            }
            if (!negotiation.complete()) return incompatible();
            if (ins == 0x10) {
                if (established || !NfcTransferProtocol.validKeyLength(data)) return reject(0x6985);
                byte[] own = crypto.publicKey();
                crypto.establish(data, own, false);
                established = true;
                receiver.onCode(crypto.code());
                return result(own, 0x9000);
            }
            if (!established) return reject(0x6985);
            if (ins == 0x11) {
                if (incoming != null || data.length != 0) return reject(0x6700);
                return result(new byte[]{(byte)(receiver.approved() ? 1 : 0)}, 0x9000);
            }
            if (!receiver.approved()) return reject(0x6985);
            return receive(ins, data);
        } catch (Exception e) { return reject(0x6F00); }
    }

    private static byte[] receive(int ins, byte[] data) throws Exception {
        if (ins == 0x20) {
            if (data.length != 4 || incoming != null) return reject(0x6700);
            expected = ByteBuffer.wrap(data).getInt();
            if (expected < 28 || expected > MAX_PAYLOAD) return reject(0x6700);
            incoming = new ByteArrayOutputStream(expected);
            return status(0x9000);
        }
        if (ins == 0x21) {
            if (incoming == null || data.length == 0 || incoming.size() + data.length > expected) return reject(0x6700);
            incoming.write(data);
            return status(0x9000);
        }
        if (ins != 0x22) return reject(0x6D00);
        if (incoming == null || incoming.size() != expected || data.length != 0) return reject(0x6700);
        byte[] plain = crypto.decrypt(incoming.toByteArray());
        // Consume this approval before importing. Dismissing the dialog is asynchronous.
        Receiver target = clear();
        try { return status(target.onPayload(plain) ? 0x9000 : 0x6F00); }
        catch (RuntimeException e) { target.onDisconnected(); return status(0x6F00); }
        finally { Arrays.fill(plain, (byte) 0); }
    }
    @Override public void onDeactivated(int reason) { disconnect(); }
}
