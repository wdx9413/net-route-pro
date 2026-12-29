#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
umask 077
repo_key="$(cd ../.. && pwd -P)/private/signing/android"
key="${VIASWITCH_SIGN_DIR:-}"
if [[ -z "$key" ]]; then
  if [[ -e "$repo_key" || -L "$repo_key" ]]; then
    key="$repo_key"
  else
    key="$HOME/.via-switch-pro/signing/android"
  fi
fi
if [[ "$key" != /* ]]; then
  echo 'VIASWITCH_SIGN_DIR 必须是绝对路径' >&2
  exit 1
fi
for name in release.p12 password; do
  if [[ ! -f "$key/$name" || ! -s "$key/$name" || ! -r "$key/$name" ]]; then
    echo "Android 签名目录缺少可读取的 ${name}，请检查签名备份或 VIASWITCH_SIGN_DIR" >&2
    exit 1
  fi
done
if [[ "${1:-}" == --print-sign-dir ]]; then
  printf '%s\n' "$key"
  exit 0
fi
bt="${ANDROID_TOOLS:-$ANDROID_HOME/build-tools/35.0.0}"
file=build/ViaSwitchPro-arm64.apk
"$bt/apksigner" sign --ks "$key/release.p12" --ks-pass "file:$key/password" --out "$file" "${1:-build/ViaSwitchPro-unsigned.apk}"
"$bt/apksigner" verify --verbose --print-certs "$file"
(cd build && shasum -a 256 ViaSwitchPro-arm64.apk > ViaSwitchPro-arm64.apk.sha256)
