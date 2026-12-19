# Secure Authenticator security review

19 December 2026 · Android app · Baseline `4f15477`

## Findings and changes

| Priority | Finding | Correction and evidence |
| --- | --- | --- |
| High | An unreadable vault without an app credential was treated as unlocked. Setting up protection could save an empty account list over existing data. An older activity could also write a stale copy. | `Vault` requires a successful read of the current data before any write. The UI blocks data operations after a read error and reuses the main activity on relaunch. Three Android regression tests failed before these checks and passed afterwards. |
| High | Android could retain changed access settings in memory after a failed storage write. This matters when turning protection off. | `Vault` restores the previous preferences on failure and reports the error. A simulated failed write verified that the original PIN, accounts and key link are retained. A missing device key also stops writes to an existing vault. |
| Medium | An approved NFC receive session could remain available until a delayed UI callback ran. Late callbacks could also affect another transfer or security-key prompt. | Approval covers one import attempt. A disconnect, invalid sequence, expiry or cancellation ends the session. USB and NFC key responses must match the active foreground request. JVM tests cover stale results, cancellation and repeated completion. |
| Medium | Security settings could retain a prior approval while the app was in the background. The inactivity timeout could be changed without confirming the credential when biometrics were off. | The settings close when the activity stops. Sensitive operations check the session, and changing the timeout requires authorization. The emulator confirmed the PIN prompt and the one-minute background lock. |
| Medium | The backup reader coerced some invalid values to defaults. QR data could specify a parameter more than once. The file picker result did not require a content provider. | The bounded account reader validates UTF-8, field types, integer ranges and duplicates before saving. Setup input rejects ambiguous parameters, control characters and non-ASCII Base32 lookalikes. Only an outstanding system picker request can return a document with a content URI. |
| Medium | Copied OTP codes lacked the sensitive flag. Copied setup secrets had no app-managed expiry. | Codes, keys and setup data use a sensitive clipboard entry. After one minute the app checks a per-copy marker before attempting removal. Tests cover the metadata and replacement check. The app also hides non-system overlays on Android 12 and newer. |

## Build and verification

- The [Gradle 9.9.4 patch](https://docs.gradle.org/9.9.4/release-notes.html) replaces 9.9.3. The distribution checksum is pinned and the wrapper JAR matched the [published checksums](https://gradle.org/release-checksums/). The project uses Groovy build scripts. A build tool advisory alone does not establish exposure in the installed app.
- [YubiKit 3.4.0](https://github.com/Yubico/yubikit-android/blob/3.4.0/NEWS) includes USB cancellation and malformed-response handling improvements. The license inventory matches all 33 resolved release dependencies, including metadata modules. A query of [OSV](https://osv.dev/) by Maven coordinate and version returned no known matches for those dependencies on the review date.
- The release APK has no internet permission. The merged manifest disables backup, excludes shared preferences from device transfers and requires the system NFC binding permission on the HCE service. The scanner is private. No signing stores or password files were found in the tracked paths or local Git history checked.
- All 24 JVM tests and 19 Android instrumentation tests passed. An isolated API 37 emulator was used for PIN setup, manual account entry, restart, timeout changes, automatic lock, encrypted export and reimport with duplicate detection. Debug and unsigned release builds completed. Android Lint reported zero errors, 38 debug warnings and 39 release warnings.
- The local signing stores were left untouched. No signed release was published.

## Compatibility and remaining checks

The vault aliases, encrypted file format and NFC protocol version are unchanged. Backups and imports support at most 1,000 accounts and 1 MiB of unencrypted backup data. Larger legacy lists cannot be transferred via this backup flow. New QR and manual entries allow 256 characters per label and 4,096 for the key. Retain the original backup and service recovery codes when migrating.

[Android clipboard access](https://developer.android.com/reference/android/content/ClipboardManager#getPrimaryClipDescription()) can be unavailable in the background. Cleanup retries on focus while the process survives. Clipboard history and copies made by other apps remain outside the app’s control.

Before distribution, test a real transfer on two NFC phones, physical FIDO2 and HMAC keys over USB and NFC, biometric enrollment changes, and an older supported Android version. The tests used simulated key responses and a simulated NFC exchange. Hardware behavior, a compromised operating system and third-party keyboards were outside the verified scope.
