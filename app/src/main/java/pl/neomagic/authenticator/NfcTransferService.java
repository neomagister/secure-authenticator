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
    private static Receiver receiver;
    private static NfcTransferCrypto crypto;
    private static ByteArrayOutputStream incoming;
    private static int expected;
    private static boolean selected, established;
    private static NfcTransferProtocol.Negotiation negotiation;
    static void begin(Receiver target) throws Exception { clear(); receiver = target; crypto = new NfcTransferCrypto(); negotiation = new NfcTransferProtocol.Negotiation(); }
    static void clear() { receiver = null; if (crypto != null) crypto.clear(); crypto = null; incoming = null; expected = 0; selected = false; negotiation = null; established = false; }
    private static byte[] result(byte[] data, int sw) { byte[] out = Arrays.copyOf(data, data.length + 2); out[out.length-2]=(byte)(sw>>8); out[out.length-1]=(byte)sw; return out; }
    private static byte[] status(int sw) { return result(new byte[0], sw); }
    @Override public byte[] processCommandApdu(byte[] apdu, Bundle extras) {
        if (receiver == null || !receiver.active() || crypto == null) return status(0x6985);
        try {
            if (apdu.length < 5) return status(0x6700);
            int cla=apdu[0]&255, ins=apdu[1]&255, length=apdu[4]&255;
            if (apdu.length != 5 + length) return status(0x6700);
            byte[] data=Arrays.copyOfRange(apdu,5,apdu.length);
            if (cla==0 && ins==0xA4) { if (!Arrays.equals(data,AID) || selected) return status(0x6A82); selected=true; return status(0x9000); }
            if (cla!=0x80) return status(0x6E00);
            if (!selected) return status(0x6985);
            if (ins==NfcTransferProtocol.INS_NEGOTIATE) {
                if (established || !negotiation.accept(data)) {
                    receiver.onIncompatible(); return status(0x6A81);
                }
                return result(NfcTransferProtocol.versions(),0x9000);
            }
            if (!negotiation.complete()) { receiver.onIncompatible(); return status(0x6A81); }
            if (ins==0x10) {
                if (established || incoming != null || data.length < 80 || data.length > 120) return status(0x6985);
                byte[] own=crypto.publicKey(); crypto.establish(data,own,false); established=true; receiver.onCode(crypto.code()); return result(own,0x9000);
            }
            if (!established) return status(0x6985);
            if (ins==0x11) return result(new byte[]{(byte)(receiver.approved()?1:0)},0x9000);
            if (!receiver.approved()) return status(0x6985);
            if (ins==0x20) {
                if (data.length!=4 || incoming!=null) return status(0x6700);
                expected=ByteBuffer.wrap(data).getInt(); if(expected<28 || expected>MAX_PAYLOAD) return status(0x6700);
                incoming=new ByteArrayOutputStream(expected); return status(0x9000);
            }
            if (ins==0x21) {
                if(incoming==null || data.length==0 || incoming.size()+data.length>expected) return status(0x6700);
                incoming.write(data); return status(0x9000);
            }
            if (ins==0x22) {
                if(incoming==null || incoming.size()!=expected || data.length!=0) return status(0x6700);
                byte[] plain=crypto.decrypt(incoming.toByteArray()); incoming=null;
                try { return status(receiver.onPayload(plain)?0x9000:0x6F00); } finally { Arrays.fill(plain,(byte)0); }
            }
            return status(0x6D00);
        } catch (Exception e) { return status(0x6F00); }
    }
    @Override public void onDeactivated(int reason) { if (receiver != null) receiver.onDisconnected(); }
}
