/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import java.nio.ByteBuffer;
import java.util.Arrays;

import static org.junit.Assert.*;

public class NfcTransferServiceTest implements NfcTransferService.Receiver {
    private static final byte[] PAYLOAD = {1, 2, 3};
    private final NfcTransferCrypto sender = new NfcTransferCrypto();
    private boolean active = true;
    private boolean approved;
    private boolean importResult = true;
    private boolean disconnected;
    private boolean incompatible;
    private String code;
    private byte[] imported;

    public NfcTransferServiceTest() throws Exception { }
    @Before public void select() throws Exception {
        NfcTransferService.begin(this);
        expectSuccess(0xA4, NfcTransferService.AID);
    }
    @After public void close() {
        sender.clear();
        NfcTransferService.end(this);
    }
    @Override public boolean active() { return active; }
    @Override public boolean approved() { return approved; }
    @Override public void onCode(String value) { code = value; }
    @Override public boolean onPayload(byte[] plaintext) {
        assertArrayEquals(PAYLOAD, plaintext);
        imported = plaintext;
        return importResult;
    }
    @Override public void onDisconnected() { disconnected = true; }
    @Override public void onIncompatible() { incompatible = true; }

    @Test public void approvalCoversExactlyOneImportEvenBeforeUiDismissal() throws Exception {
        prepareImport();
        expectSuccess(0x22);
        assertArrayEquals(new byte[PAYLOAD.length], imported);
        expectFailure(0x11);
        assertFalse(disconnected);
    }

    @Test public void rejectedImportAlsoEndsTheSession() throws Exception {
        prepareImport();
        importResult = false;
        expectFailure(0x22);
        assertArrayEquals(new byte[PAYLOAD.length], imported);
        expectFailure(0x11);
    }

    @Test public void linkLossInvalidatesApprovalImmediately() throws Exception {
        prepareImport();
        NfcTransferService.disconnect();
        assertTrue(disconnected);
        expectFailure(0x22);
        assertNull(imported);
    }

    @Test public void lossOfForegroundOrVaultAccessInvalidatesApproval() throws Exception {
        prepareImport();
        active = false;
        expectFailure(0x22);
        active = true;
        expectFailure(0x22);
        assertNull(imported);
    }

    @Test public void incompatibleVersionStopsNegotiation() {
        expectFailure(NfcTransferProtocol.INS_NEGOTIATE, (byte) 0, (byte) 0);
        assertTrue(incompatible);
        expectFailure(NfcTransferProtocol.INS_NEGOTIATE, NfcTransferProtocol.versions());
        assertNull(code);
    }

    @Test public void payloadRequiresLocalApproval() throws Exception {
        pair();
        assertArrayEquals(new byte[]{0}, expectSuccess(0x11));
        expectFailure(0x20, length(30));
        assertNull(imported);
    }

    @Test public void rejectsOversizedOrMalformedFrames() throws Exception {
        pair();
        approved = true;
        expectFailure(0x20, length(NfcTransferService.MAX_PAYLOAD + 1));
        assertTrue(disconnected);
        assertNull(imported);
    }

    private void pair() throws Exception {
        expectSuccess(NfcTransferProtocol.INS_NEGOTIATE, NfcTransferProtocol.versions());
        byte[] key = sender.publicKey();
        byte[] peer = expectSuccess(0x10, key);
        sender.establish(key, peer, true);
        assertEquals(sender.code(), code);
    }

    private void prepareImport() throws Exception {
        pair();
        approved = true;
        assertArrayEquals(new byte[]{1}, expectSuccess(0x11));
        byte[] bytes = sender.encrypt(PAYLOAD);
        expectSuccess(0x20, length(bytes.length));
        expectSuccess(0x21, bytes);
    }

    private static byte[] length(int size) { return ByteBuffer.allocate(4).putInt(size).array(); }
    private static byte[] command(int instruction, byte[] data) {
        boolean select = instruction == 0xA4;
        byte[] frame = ByteBuffer.allocate(5 + data.length)
            .put((byte) (select ? 0 : 0x80)).put((byte) instruction)
            .put((byte) (select ? 4 : 0)).put((byte) 0).put((byte) data.length).put(data).array();
        return NfcTransferService.handle(frame);
    }

    private static byte[] expectSuccess(int instruction, byte... data) {
        byte[] response = command(instruction, data);
        assertEquals(0x9000, status(response));
        return Arrays.copyOf(response, response.length - 2);
    }
    private static void expectFailure(int instruction, byte... data) {
        assertNotEquals(0x9000, status(command(instruction, data)));
    }
    private static int status(byte[] response) {
        return ByteBuffer.wrap(response, response.length - 2, 2).getShort() & 0xFFFF;
    }
}
