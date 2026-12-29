#!/bin/bash
# Unsigned ARM64 APK. Signing keys never enter this build.
set -euo pipefail
cd "$(dirname "$0")"
BT="${ANDROID_TOOLS:-$ANDROID_HOME/build-tools/35.0.0}"
JAR="${ANDROID_JAR:-$ANDROID_HOME/platforms/android-35/android.jar}"
OUT="$PWD/build"
mkdir -p "$OUT"
D=$(mktemp -d "$OUT/work.XXXXXX")
trap 'rm -rf "$D"' EXIT
mkdir -p "$D"/{classes,lib/arm64-v8a,assets}
(cd ../core
 GOOS=android GOARCH=arm64 CGO_ENABLED=0 go build -mod=readonly -tags with_gvisor,cmfa -trimpath -ldflags="-s -w" -o "$D/lib/arm64-v8a/libroute.so" ./android
 GOOS=android GOARCH=arm64 CGO_ENABLED=0 python3 ../android/notices.py > "$D/assets/THIRD-PARTY.txt"
 cp "$(go list -m -f '{{.Dir}}' github.com/metacubex/mihomo)/LICENSE" "$D/assets/Mihomo-LICENSE"
)
"$BT/aapt2" compile --dir res -o "$D/res.zip"
"$BT/aapt2" link -I "$JAR" --manifest AndroidManifest.xml -o "$D/base.apk" --java "$D" "$D/res.zip"
javac -encoding UTF-8 -source 8 -target 8 -bootclasspath "$JAR:$BT/core-lambda-stubs.jar" -d "$D/classes" src/*.java "$D/io/viaswitch/pro/R.java"
"$BT/d8" --min-api 28 --lib "$JAR" --output "$D" "$D"/classes/io/viaswitch/pro/*.class
(cd "$D" && zip -q base.apk classes.dex lib/arm64-v8a/libroute.so assets/*)
"$BT/zipalign" -f -P 16 4 "$D/base.apk" "$OUT/ViaSwitchPro-unsigned.apk"
"$BT/aapt2" dump badging "$OUT/ViaSwitchPro-unsigned.apk" | sed -n '1,10p'
