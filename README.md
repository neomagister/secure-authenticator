# Secure Authenticator

Release version: **1.0.0**.

Secure Authenticator is a native Android app for generating two-factor authentication codes. It works offline, offers dark themes and does not require Google Play services, so it is also intended for systems such as LineageOS.

The app includes a Help section in its menu, available even without access protection. It selects Polish when the system language is Polish and English otherwise; you can also choose a language manually. Under **Appearance**, choose the default appearance or the red tactical HUD theme. Your choice is stored locally and does not affect account data.

## Features

- Add accounts by scanning a QR code or manually entering a Base32 key. A service name and valid key are required; the account name or email address is optional. After adding a QR account, the app displays the QR code and Base32 key for safe storage and offers to copy the key or full setup data.
- Generate and copy codes, reorder accounts using the drag handle, and confirm before deleting an account. If access protection is enabled, deletion requires the configured password, PIN, pattern or fingerprint.
- Support for `otpauth://totp` URIs, SHA-1, SHA-256 and SHA-512, six-, seven- or eight-digit codes, and periods specified in QR codes. Manual setup also supports TOTP and HOTP, and TOTP periods of 1–86400 seconds. The defaults are SHA-1, six digits and 30 seconds. Settings must match the service. HOTP requires an initial counter; copying a code does not advance it. After using a code, select **Next HOTP code** and confirm to stay in sync with the service.
- Local AES-GCM encryption using a key held in Android Keystore.
- Optional password, PIN (6–14 digits) or pattern (at least four points), biometric unlock on compatible Android 9 or later devices, and YubiKey unlock over USB or NFC.
- User-initiated NFC transfer of all accounts between two phones. Receiving requires an app password, PIN or pattern and code confirmation on both devices.
- Export and import encrypted account backups using a separate backup password.

## Optional support

The **Support development** menu offers **Buy me a coffee** and **Buy me a beer**. Support is optional and does not unlock features. Selecting an option opens a Stripe payment page in an external browser; the app does not process payment details or confirm a payment.

The public coffee and beer URLs are configured as `support_coffee_url` and `support_beer_url` in `app/src/main/res/values/support_links.xml`. To change them, enter new public HTTPS URLs and rebuild the app. Custom domains configured in Stripe are supported. In XML, write `&` in a URL as `&amp;`. Do not include secret Stripe API keys in the project or app. If a link is empty or invalid, the app reports that the option is unavailable.

## Requirements and building

- JDK 17 or newer.
- Android SDK Platform 37.2.
- Android 8.0 (API 26) or newer on the device; the project targets API 37.

Open the project in Android Studio or run from the project directory:

```sh
./gradlew assembleDebug
```

The debug APK is created at `app/build/outputs/apk/debug/app-debug.apk`. To run Android Lint:

```sh
./gradlew lintDebug
```

Run the JVM tests with `./gradlew testDebugUnitTest`. Run `./gradlew connectedDebugAndroidTest` on a dedicated Android emulator to exercise Android Keystore, storage, lockout, clipboard metadata and import validation. The tests use separate vault preferences and key aliases.

For a signed release, `./build-release.sh` uses the private signing stores and password files in the local, Git-ignored `signing/` directory. It creates APK and AAB files under the Git-ignored `dist/` directory. The private keys are not included in the repository; other developers must use their own signing credentials.

## Privacy and limitations

The app does not request internet access. Camera access is used to scan QR codes. The scanner uses the open-source ZXing and ZXing Android Embedded libraries; the `com.google.zxing` package name does not mean the app depends on Google Play services.

Android 12 and newer can hide non-system overlays over the app. Older Android versions filter touches through obscuring windows. When you copy a code, setup key or full QR setup data, Android places it on the system clipboard. The app marks the copy as sensitive and tries to clear it after one minute if it is still the current copy. Android may restrict clipboard access in the background. The app retries when it regains focus if the process is still running. Avoid copying setup keys to untrusted devices or clipboard managers. A setup key can be used to generate future codes.

Set one access method under **Access protection**: a password, PIN or pattern. A PIN contains 6–14 digits; a pattern connects at least four distinct points. PINs and patterns may be easier to guess than a strong password. New passwords require at least eight characters, including a lowercase letter, an uppercase letter, a digit and a special character. The strength indicator is only a guide and does not guarantee password strength.

Once access protection is configured, account data is additionally encrypted with a key derived from the chosen credential using PBKDF2-HMAC-SHA256. The app locks after inactivity, including in the background: five minutes by default, configurable to 1, 5, 10 or 15 minutes. Biometrics can be enabled after setting any access method. When enabled, biometric confirmation is required to open security settings and disable biometrics, but is not repeated for every setting. The security settings close when the activity stops. Without biometrics, sensitive changes including the auto-lock timeout require the chosen credential. Changing the access method disables configured biometrics and removes security-key links. Changing the phone's biometric enrollment may invalidate the biometric key and prevent access to security settings; the chosen credential can still unlock the app.

When Android reports too many failed fingerprint scans, the app blocks biometric login until a successful login with the chosen credential or a security key. After three incorrect password, PIN or pattern attempts, all login methods are blocked for five minutes; three further attempts become available afterwards. Lockouts persist across app restarts, and a device restart starts the timed lockout again. Android controls the number of fingerprint attempts and may additionally require the phone's PIN, password or pattern.

Secrets are stored locally and transmitted encrypted during an explicitly approved NFC transfer. Android system backup of stored data is disabled because the Android Keystore key is device-specific. **Before adding accounts, save the recovery codes provided by each service**: uninstalling the app, clearing its data or losing the device may prevent access to your accounts.

The app does not support automatic synchronization or Google Authenticator's transfer import. It supports otpauth URIs, NFC transfer and its own encrypted backup format. TOTP requires the device clock to be correct.

## Encrypted account backups

Choose export or import under **☰ → Encrypted account backup**. For export, select a file and set a separate backup password with at least eight characters, a lowercase and uppercase letter, a digit and a special character. For import, select the file and enter the same password. The backup password is independent of the app password, PIN or pattern and is not stored by the app. Without it, the backup cannot be read.

The `.sauth` file contains all accounts in an encrypted format using a random salt and nonce, PBKDF2-HMAC-SHA256 (600,000 iterations) and AES-256-GCM. Import validates integrity and data before saving, retains existing accounts and skips duplicates based on service, name, type and key. Backups exclude the app credential, biometric data and security-key configuration. The maximum unencrypted account list is 1 MiB. Backups and imports support up to 1,000 accounts. New QR and manual entries accept up to 256 characters per label and 4,096 per setup key. If the vault locks during file selection, start the operation again. A cancelled or failed write may leave an incomplete file.

HOTP counters in imported copies do not synchronize across devices. Keep the backup and its password safe, and retain your services' recovery codes.

## NFC account transfer

1. Install versions of the app supporting compatible transfer protocols and account formats on both phones, and enable NFC. Versions without the compatibility check must be updated; incompatible transfers are stopped before accounts are sent. The receiving phone must support NFC host card emulation (HCE), have an app password, PIN or pattern set, and have the app unlocked.
2. On the receiving phone choose **☰ → NFC account transfer → Receive accounts**. On the source phone choose **☰ → NFC account transfer → Send all accounts** and confirm your identity if prompted.
3. Bring the backs of the phones together and keep them together. Compare the eight-digit codes on both screens. Only if they match, tap **Codes match** on both phones. If they differ or the connection is interrupted, cancel and start again.
4. Wait for completion. The transfer copies accounts and does not remove them from the source phone. Accounts with the same service, name, type and key are skipped on repeated import, including when their HOTP counters differ. If matching accounts have conflicting algorithm, digit or period settings, the import is rejected.

The connection uses ephemeral ECDH P-256 keys, a comparison code binding both keys and AES-GCM encryption. Compare the codes before approving to avoid connecting to the wrong device. Receiving is active only while the transfer screen is open and stops when cancelled, when the app goes to the background or when the vault locks. Each approval covers one transfer. Compare and confirm within two minutes. The maximum encrypted payload is 64 KiB.

HOTP counters do not synchronize between phones after transfer. Alternating between copies can put them out of sync with the service. Keep separate recovery codes; transfer does not replace them.

The protocol and storage were tested on one device with both sides simulated; a physical NFC transfer between two phones still needs testing.

## FIDO2 and backup security keys

The app supports FIDO2 keys with the WebAuthn PRF (`hmac-secret`) extension, such as a compatible YubiKey. The key must support a PIN and user verification; the phone needs USB host/OTG or NFC. This is a local vault-unlock mechanism without a server or Google services; it does not replace general website sign-in.

1. Set an app password, PIN or pattern under **☰ → Access protection**. Keep it as a recovery method.
2. Set a FIDO2 PIN on the key using the manufacturer's tool if it does not already have one. The key PIN is separate from the app credential. Do not change the key configuration without understanding the consequences.
3. Choose **Add security key**, leave **FIDO2** selected, enter the key PIN and connect it by USB or tap it over NFC. Confirm operations on the key. Creating and checking a credential may require two touches; hold an NFC key against the phone until completion.
4. Repeat with a physically different backup key: the app does not detect whether the same device was added twice. Each entry has its own credential and can unlock the vault separately. Test unlocking with each key.

If NFC is disabled or unavailable, the app displays a message. When it is disabled, you can open the phone settings or use USB. If opening settings interrupts the operation, start adding or unlocking with the key again.

The app creates a FIDO2 credential and uses the PRF response to protect the vault key. It does not configure or overwrite OTP slots. Added keys can be removed from the menu after credential confirmation. Changing or disabling access protection removes the key links from the app, so keys must be added again; other credentials on the physical keys are not removed.

### Alternative: HMAC-SHA1 challenge-response

Instead of the default FIDO2 option, you can choose **HMAC-SHA1 challenge-response** when adding a key. This requires a YubiKey supporting YubiOTP with OTP slot 1 or 2 already configured in that mode. The app checks the slots and reads the response; it does not program or overwrite the key. Separate FIDO2 and HMAC keys can be added; choose the appropriate method when unlocking. Your app credential remains a recovery method.

The user configures the YubiKey. First check its slots with [YubiKey Manager CLI](https://docs.yubico.com/software/yubikey/tools/ykman/OTP_Commands.html):

```sh
ykman info
ykman otp info
```

If a slot is already configured for HMAC-SHA1 challenge-response, it can be used without changes. If it has another function, **do not overwrite it before determining what it is used for**: writing a new configuration replaces the old one. To configure a free slot 2 with touch required, for example:

```sh
ykman otp chalresp --generate --touch 2
```

If slot 1 is free instead, replace the final `2` with `1`. The tool may display the generated secret in the terminal; do not share it. Changing a slot after adding the key prevents that key from unlocking the app; use your credential and add it again. Changing or disabling the selected access method removes both types of links from the app without changing the physical keys.

FIDO2 and HMAC over USB and NFC still need testing with compatible physical keys.

## License and distribution materials

**Copyright © 2027 Robert Adrianowski - neomagic.**

The app's code is licensed under Apache-2.0: [LICENSE](LICENSE). Dependency licenses are also available in the app under **About**. Local distribution materials are stored in the Git-ignored `store/` directory.
