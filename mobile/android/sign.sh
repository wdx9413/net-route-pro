#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
umask 077
key="${VIASWITCH_SIGN_DIR:-$HOME/.via-switch-pro/signing/android}"
bt="${ANDROID_TOOLS:-$ANDROID_HOME/build-tools/35.0.0}"
if [[ ! -e "$key" ]]; then
  mkdir -p "$key"
  openssl rand -hex 32 >"$key/password"
  keytool -genkeypair -alias viaswitch -dname 'CN=ViaSwitch Pro' -keyalg RSA -keysize 3072 -validity 10950 -keystore "$key/release.p12" -storetype PKCS12 -storepass:file "$key/password"
fi
file=build/ViaSwitchPro-arm64.apk
"$bt/apksigner" sign --ks "$key/release.p12" --ks-pass "file:$key/password" --out "$file" "${1:-build/ViaSwitchPro-unsigned.apk}"
"$bt/apksigner" verify --verbose --print-certs "$file"
(cd build && shasum -a 256 ViaSwitchPro-arm64.apk > ViaSwitchPro-arm64.apk.sha256)
