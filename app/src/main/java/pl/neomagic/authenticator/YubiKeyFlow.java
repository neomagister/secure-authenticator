/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import android.app.Activity;
import android.app.AlertDialog;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.widget.EditText;
import android.widget.LinearLayout;
import com.yubico.yubikit.android.YubiKitManager;
import com.yubico.yubikit.android.transport.nfc.NfcConfiguration;
import com.yubico.yubikit.android.transport.nfc.NfcNotAvailable;
import com.yubico.yubikit.android.transport.usb.UsbConfiguration;
import com.yubico.yubikit.core.YubiKeyDevice;
import com.yubico.yubikit.fido.client.WebAuthnClient;
import com.yubico.yubikit.fido.client.clientdata.ClientDataProvider;
import com.yubico.yubikit.fido.client.extensions.HmacSecretExtension;
import com.yubico.yubikit.fido.webauthn.*;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

/** Local FIDO2 credential with user verification and a credential-bound PRF secret. */
final class YubiKeyFlow {
    interface Completion { void onResponse(byte[] credential, byte[] salt, byte[] response) throws Exception; }
    private static final String RP_ID = "localhost";
    private final Activity activity;
    private final YubiKitManager manager;
    private final NfcAvailability nfc;
    private String waiting() { return activity.getString(R.string.msg_podlacz_klucz_przez_usb_lub_przyloz_go); }
    private final Handler main = new Handler(Looper.getMainLooper());
    private final AtomicBoolean busy = new AtomicBoolean();
    private AlertDialog dialog;
    private volatile boolean active;
    private boolean nfcStarted;
    private boolean foreground;
    private volatile int generation;
    private byte[] salt;
    private char[] pin;
    private List<byte[]> credentials;
    private boolean setup;
    private Completion completion;

    YubiKeyFlow(Activity activity) { this.activity = activity; manager = new YubiKitManager(activity); nfc = new NfcAvailability(activity, this::nfcChanged); }
    void start(boolean setup, byte[] salt, List<byte[]> credentials, Completion completion) {
        stop(); this.setup = setup; this.salt = salt.clone(); this.credentials = credentials; this.completion = completion;
        EditText input = new EditText(activity); input.setHint(activity.getString(R.string.msg_pin_fido2_klucza)); input.setSingleLine(true);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        LinearLayout fields = new LinearLayout(activity); fields.setOrientation(LinearLayout.VERTICAL);
        int p = (int) (24 * activity.getResources().getDisplayMetrics().density + .5f); fields.setPadding(0, 0, 0, 0); fields.addView(input);
        dialog = new AppDialog.Builder(activity).setTitle(setup ? activity.getString(R.string.msg_dodaj_klucz_fido2) : activity.getString(R.string.msg_odblokuj_kluczem_fido2))
            .setMessage(activity.getString(R.string.msg_wpisz_pin_fido2_skonfigurowany_na_kluczu_bledny))
            .setView(fields).setNeutralButton(activity.getString(R.string.msg_ustawienia_nfc), null).setNegativeButton(activity.getString(R.string.msg_anuluj), (d,w) -> {}).setPositiveButton(activity.getString(R.string.msg_kontynuuj), null).create();
        dialog.setOnDismissListener(d -> stop()); dialog.setOnShowListener(d -> {
            dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setVisibility(android.view.View.GONE);
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            if (input.length() == 0) { AppDialog.fieldError(input, activity.getString(R.string.msg_podaj_pin_fido2_klucza)); return; }
            pin = input.getText().toString().toCharArray(); input.setText("");
            AppDialog.hideKeyboard(input); input.clearFocus();
            active = true; ++generation; input.setVisibility(android.view.View.GONE);
            dialog.setMessage(waiting()); nfc.start();
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setVisibility(android.view.View.GONE);
            if (activity.getPackageManager().hasSystemFeature(android.content.pm.PackageManager.FEATURE_USB_HOST)) manager.startUsbDiscovery(new UsbConfiguration(), this::onDevice);
            resume();
        }); }); dialog.show();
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
        if (salt != null) Arrays.fill(salt, (byte) 0); salt = null;
        if (pin != null) Arrays.fill(pin, '\0'); pin = null;
        credentials = null; completion = null;
        AlertDialog old = dialog; dialog = null; if (old != null && old.isShowing()) old.dismiss();
    }
    private void onDevice(YubiKeyDevice device) {
        if (!active || !busy.compareAndSet(false, true)) return;
        final int request = generation; byte[] source = salt; char[] secret = pin;
        if (source == null || secret == null || !active) { busy.set(false); return; }
        byte[] currentSalt = source.clone(); char[] currentPin = secret.clone();
        boolean enrolling = setup; List<byte[]> initialIds = new ArrayList<>(credentials);
        new Thread(() -> {
            byte[] response = null; List<byte[]> ids = new ArrayList<>(initialIds);
            try (WebAuthnClient client = WebAuthnClient.create(device, Collections.singletonList(new HmacSecretExtension()))) {
                byte[] id;
                if (enrolling) {
                    byte[] challenge = randomBytes(32), user = randomBytes(32);
                    PublicKeyCredentialCreationOptions options = new PublicKeyCredentialCreationOptions(
                        new PublicKeyCredentialRpEntity("Authenticator", RP_ID), new PublicKeyCredentialUserEntity("local", user, "Authenticator"),
                        challenge, Collections.singletonList(new PublicKeyCredentialParameters("public-key", -7)), 60000L, null,
                        new AuthenticatorSelectionCriteria(null, "discouraged", "required"), "none",
                        Extensions.fromMap(Collections.singletonMap("prf", Collections.emptyMap())));
                    PublicKeyCredential created = client.makeCredential(clientData("webauthn.create", challenge), options, RP_ID, currentPin, null, null);
                    Map<String,Object> extensions = created.getClientExtensionResults().toMap(SerializationType.CBOR);
                    Object prf = extensions.get("prf");
                    if (!(prf instanceof Map) || !Boolean.TRUE.equals(((Map<?,?>) prf).get("enabled"))) throw new IllegalStateException("Klucz nie obsługuje FIDO2 PRF");
                    id = created.getRawId(); ids = Collections.singletonList(id);
                } else { id = null; }
                List<PublicKeyCredentialDescriptor> allowed = new ArrayList<>();
                for (byte[] candidate : ids) allowed.add(new PublicKeyCredentialDescriptor("public-key", candidate));
                if (allowed.isEmpty()) throw new IllegalStateException("Brak poświadczeń FIDO2");
                String encodedSalt = android.util.Base64.encodeToString(currentSalt, android.util.Base64.URL_SAFE | android.util.Base64.NO_PADDING | android.util.Base64.NO_WRAP);
                Map<String,?> ext = Collections.singletonMap("prf", Collections.singletonMap("eval", Collections.singletonMap("first", encodedSalt)));
                byte[] assertionChallenge = randomBytes(32);
                PublicKeyCredentialRequestOptions get = new PublicKeyCredentialRequestOptions(assertionChallenge, 60000L, RP_ID, allowed, "required", Extensions.fromMap(ext));
                PublicKeyCredential assertion = client.getAssertion(clientData("webauthn.get", assertionChallenge), get, RP_ID, currentPin, null);
                if (enrolling && !java.security.MessageDigest.isEqual(id, assertion.getRawId())) throw new IllegalStateException("Nieoczekiwane poświadczenie");
                Map<String,Object> result = assertion.getClientExtensionResults().toMap(SerializationType.CBOR);
                Object prf = result.get("prf"), results = prf instanceof Map ? ((Map<?,?>) prf).get("results") : null;
                Object first = results instanceof Map ? ((Map<?,?>) results).get("first") : null;
                if (!(first instanceof byte[]) || ((byte[]) first).length != 32) throw new IllegalStateException("Klucz nie zwrócił FIDO2 PRF");
                response = ((byte[]) first).clone(); byte[] value = response; response = null; byte[] credential = assertion.getRawId();
                main.post(() -> complete(request, credential, currentSalt, value));
            } catch (Exception | com.yubico.yubikit.fido.client.MultipleAssertionsAvailable e) {
                Arrays.fill(currentSalt, (byte) 0);
                main.post(() -> {
                    if (request != generation || !active) return;
                    busy.set(false); active = false;
                    if (pin != null) { Arrays.fill(pin, '\0'); pin = null; }
                    if (dialog != null) { dialog.setMessage(activity.getString(R.string.msg_operacja_fido2_nie_powiodla_sie_sprawdz_pin)); manager.stopUsbDiscovery(); pause(); nfc.stop(); dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setVisibility(android.view.View.GONE); }
                });
            } finally { Arrays.fill(currentPin, '\0'); if (response != null) Arrays.fill(response, (byte) 0); }
        }, "authenticator-fido").start();
    }
    private void complete(int request, byte[] credential, byte[] usedSalt, byte[] response) {
        try { if (active && request == generation && completion != null) { completion.onResponse(credential, usedSalt, response); stop(); } }
        catch (Exception e) { if (dialog != null) dialog.setMessage(activity.getString(R.string.msg_nie_udalo_sie_uzyc_tego_klucza_uzyj)); }
        finally { Arrays.fill(usedSalt, (byte) 0); Arrays.fill(response, (byte) 0); if (request == generation) busy.set(false); }
    }
    private static ClientDataProvider clientData(String type, byte[] challenge) throws Exception {
        String encoded = android.util.Base64.encodeToString(challenge, android.util.Base64.URL_SAFE | android.util.Base64.NO_PADDING | android.util.Base64.NO_WRAP);
        org.json.JSONObject data = new org.json.JSONObject(); data.put("type", type); data.put("challenge", encoded); data.put("origin", "https://localhost"); data.put("crossOrigin", false);
        return ClientDataProvider.fromClientDataJson(data.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }
    private static byte[] randomBytes(int size) { byte[] value = new byte[size]; new SecureRandom().nextBytes(value); return value; }
}
