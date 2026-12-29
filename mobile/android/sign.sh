#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
umask 077
key="${NR_SIGN_DIR:-$HOME/.net-route-pro/signing/android}"
bt="${ANDROID_TOOLS:-$ANDROID_HOME/build-tools/35.0.0}"
if [[ ! -e "$key" ]]; then
  mkdir -p "$key"
  openssl rand -hex 32 >"$key/password"
  keytool -genkeypair -alias netroute -dname 'CN=Net Route Pro' -keyalg RSA -keysize 3072 -validity 10950 -keystore "$key/release.p12" -storetype PKCS12 -storepass:file "$key/password"
fi
file=build/NetRoute-arm64.apk
"$bt/apksigner" sign --ks "$key/release.p12" --ks-pass "file:$key/password" --out "$file" "${1:-build/NetRoute-unsigned.apk}"
"$bt/apksigner" verify --verbose --print-certs "$file"
(cd build && shasum -a 256 NetRoute-arm64.apk > NetRoute-arm64.apk.sha256)
