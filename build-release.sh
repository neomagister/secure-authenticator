#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$root"
sdk="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}"
if [[ -z "$sdk" || ! -d "$sdk/build-tools" ]]; then
  printf '%s\n' 'Ustaw ANDROID_SDK_ROOT lub ANDROID_HOME.' >&2; exit 1
fi
build_tools="$(find "$sdk/build-tools" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | sort -V | tail -1)"
zipalign="$sdk/build-tools/$build_tools/zipalign"
apksigner="$sdk/build-tools/$build_tools/apksigner"
for file in signing/app-signing.p12 signing/app-signing.password signing/play-upload.p12 signing/play-upload.password; do
  if [[ ! -f "$file" ]]; then printf 'Brak pliku podpisu: %s\n' "$file" >&2; exit 1; fi
done
./gradlew assembleRelease bundleRelease testDebugUnitTest
mkdir -p store/google-play store/f-droid/release store/release
version="$(sed -n "s/^[[:space:]]*versionName[[:space:]]*'\([^']*\)'.*/\1/p" app/build.gradle | head -n 1)"
if [[ ! "$version" =~ ^[A-Za-z0-9._-]+$ ]]; then printf '%s\n' 'Nie można odczytać versionName.' >&2; exit 1; fi
aligned="$(mktemp "${TMPDIR:-/tmp}/secure-authenticator-aligned.XXXXXXXX.apk")"
trap 'python3 -c "import os,sys; os.path.exists(sys.argv[1]) and os.unlink(sys.argv[1])" "$aligned"' EXIT
"$zipalign" -f 4 app/build/outputs/apk/release/app-release-unsigned.apk "$aligned"
"$apksigner" sign --ks signing/app-signing.p12 --ks-key-alias app-signing \
  --ks-pass file:signing/app-signing.password \
  --v1-signing-enabled true --v2-signing-enabled true --v3-signing-enabled true \
  --out store/f-droid/release/Secure-Authenticator-${version}.apk "$aligned"
jarsigner -keystore signing/play-upload.p12 -storetype PKCS12 \
  -storepass:file signing/play-upload.password -keypass:file signing/play-upload.password \
  -sigalg SHA256withRSA -digestalg SHA-256 -signedjar store/google-play/Secure-Authenticator-${version}.aab \
  app/build/outputs/bundle/release/app-release.aab play-upload >/dev/null
"$apksigner" verify --verbose --min-sdk-version 23 --print-certs store/f-droid/release/Secure-Authenticator-${version}.apk > store/release/apk-verification.txt
jarsigner -verify -certs store/google-play/Secure-Authenticator-${version}.aab > store/release/aab-verification.txt
sha256sum store/f-droid/release/Secure-Authenticator-${version}.apk store/google-play/Secure-Authenticator-${version}.aab > store/release/SHA256SUMS
printf '%s\n' 'Podpisane pakiety są w store/google-play oraz store/f-droid/release.'
