/*
 * Copyright 2027 Robert Adrianowski - neomagic
 * SPDX-License-Identifier: Apache-2.0
 */
package pl.neomagic.authenticator;

import android.app.Activity;
import android.app.AlertDialog;
import android.text.InputType;
import android.widget.EditText;
import android.widget.LinearLayout;
import com.yubico.yubikit.core.application.CommandState;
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

/** Local FIDO2 credential with user verification and a credential-bound PRF secret. */
final class YubiKeyFlow extends SecurityKeyFlow {
    interface Completion { void onResponse(byte[] credential, byte[] salt, byte[] response) throws Exception; }
    private static final String RP_ID = "localhost";
    private byte[] salt;
    private char[] pin;
    private List<byte[]> credentials;
    private boolean setup;
    private Completion completion;

    YubiKeyFlow(Activity activity) {
        super(activity, R.string.msg_podlacz_klucz_przez_usb_lub_przyloz_go);
    }

    void start(boolean setup, byte[] salt, List<byte[]> credentials, Completion completion) {
        stop(); this.setup = setup; this.salt = salt.clone(); this.credentials = credentials; this.completion = completion;
        EditText input = new EditText(activity); input.setHint(activity.getString(R.string.msg_pin_fido2_klucza)); input.setSingleLine(true);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        LinearLayout fields = new LinearLayout(activity); fields.setOrientation(LinearLayout.VERTICAL);
        fields.addView(input);
        AlertDialog prompt = new AppDialog.Builder(activity).setTitle(setup ? activity.getString(R.string.msg_dodaj_klucz_fido2) : activity.getString(R.string.msg_odblokuj_kluczem_fido2))
            .setMessage(activity.getString(R.string.msg_wpisz_pin_fido2_skonfigurowany_na_kluczu_bledny))
            .setView(fields).setNeutralButton(activity.getString(R.string.msg_ustawienia_nfc), null).setNegativeButton(activity.getString(R.string.msg_anuluj), (d,w) -> {}).setPositiveButton(activity.getString(R.string.msg_kontynuuj), null).create();
        prompt.getButton(AlertDialog.BUTTON_NEUTRAL).setVisibility(android.view.View.GONE);
        prompt.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            if (prompt != dialog || !isVisible()) return;
            if (input.length() == 0) { AppDialog.fieldError(input, activity.getString(R.string.msg_podaj_pin_fido2_klucza)); return; }
            pin = CredentialInput.read(input);
            input.getText().clear();
            AppDialog.hideKeyboard(input); input.clearFocus();
            input.setVisibility(android.view.View.GONE);
            v.setVisibility(android.view.View.GONE);
            discover();
        });
        showDialog(prompt);
    }

    @Override void clearRequest() {
        if (salt != null) Arrays.fill(salt, (byte) 0);
        if (pin != null) Arrays.fill(pin, '\0');
        salt = null;
        pin = null;
        credentials = null;
        completion = null;
    }

    @Override void onDevice(YubiKeyDevice device, CommandState command) {
        byte[] currentSalt = salt.clone();
        char[] currentPin = pin;
        pin = null;
        boolean enrolling = setup;
        List<byte[]> initialIds = new ArrayList<>(credentials);
        new Thread(() -> {
            byte[] response = null;
            try {
                byte[] credential;
                try (WebAuthnClient client = WebAuthnClient.create(device, Collections.singletonList(new HmacSecretExtension()))) {
                    PublicKeyCredential assertion = requestAssertion(client, enrolling, initialIds, currentSalt, currentPin, command);
                    credential = assertion.getRawId();
                    response = extractResponse(assertion);
                }
                byte[] value = response;
                main.post(() -> complete(command, credential, currentSalt, value));
                response = null;
            } catch (Exception | com.yubico.yubikit.fido.client.MultipleAssertionsAvailable e) {
                Arrays.fill(currentSalt, (byte) 0);
                main.post(() -> {
                    if (!finish(command)) return;
                    endDiscovery();
                    showError(R.string.msg_operacja_fido2_nie_powiodla_sie_sprawdz_pin);
                });
            } finally {
                Arrays.fill(currentPin, '\0');
                if (response != null) Arrays.fill(response, (byte) 0);
            }
        }, "authenticator-fido").start();
    }

    private static PublicKeyCredential requestAssertion(WebAuthnClient client, boolean enrolling, List<byte[]> ids,
            byte[] currentSalt, char[] currentPin, CommandState command)
            throws Exception, com.yubico.yubikit.fido.client.MultipleAssertionsAvailable {
        byte[] id;
        if (enrolling) {
            byte[] challenge = randomBytes(32), user = randomBytes(32);
            PublicKeyCredentialCreationOptions options = new PublicKeyCredentialCreationOptions(
                new PublicKeyCredentialRpEntity("Authenticator", RP_ID), new PublicKeyCredentialUserEntity("local", user, "Authenticator"),
                challenge, Collections.singletonList(new PublicKeyCredentialParameters("public-key", -7)), 60000L, null,
                new AuthenticatorSelectionCriteria(null, "discouraged", "required"), "none",
                Extensions.fromMap(Collections.singletonMap("prf", Collections.emptyMap())));
            if (command.waitForCancel(0)) throw new java.util.concurrent.CancellationException();
            PublicKeyCredential created = client.makeCredential(clientData("webauthn.create", challenge), options, RP_ID, currentPin, null, command);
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
        if (command.waitForCancel(0)) throw new java.util.concurrent.CancellationException();
        PublicKeyCredential assertion = client.getAssertion(clientData("webauthn.get", assertionChallenge), get, RP_ID, currentPin, command);
        if (enrolling && !java.security.MessageDigest.isEqual(id, assertion.getRawId())) throw new IllegalStateException("Nieoczekiwane poświadczenie");

        return assertion;
    }

    private static byte[] extractResponse(PublicKeyCredential assertion) throws Exception {
        Map<String,Object> result = assertion.getClientExtensionResults().toMap(SerializationType.CBOR);
        Object prf = result.get("prf"), results = prf instanceof Map ? ((Map<?,?>) prf).get("results") : null;
        Object first = results instanceof Map ? ((Map<?,?>) results).get("first") : null;
        if (!(first instanceof byte[]) || ((byte[]) first).length != 32) throw new IllegalStateException("Klucz nie zwrócił FIDO2 PRF");
        return (byte[]) first;
    }

    private void complete(CommandState command, byte[] credential, byte[] usedSalt, byte[] response) {
        try {
            if (!finish(command)) return;
            completion.onResponse(credential, usedSalt, response);
            stop();
        } catch (Exception e) {
            endDiscovery();
            if (dialog != null) showError(R.string.msg_nie_udalo_sie_uzyc_tego_klucza_uzyj);
        } finally {
            Arrays.fill(usedSalt, (byte) 0);
            Arrays.fill(response, (byte) 0);
        }
    }

    private static ClientDataProvider clientData(String type, byte[] challenge) throws Exception {
        String encoded = android.util.Base64.encodeToString(challenge, android.util.Base64.URL_SAFE | android.util.Base64.NO_PADDING | android.util.Base64.NO_WRAP);
        org.json.JSONObject data = new org.json.JSONObject(); data.put("type", type); data.put("challenge", encoded); data.put("origin", "https://localhost"); data.put("crossOrigin", false);
        return ClientDataProvider.fromClientDataJson(data.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }
    private static byte[] randomBytes(int size) { byte[] value = new byte[size]; new SecureRandom().nextBytes(value); return value; }
}
