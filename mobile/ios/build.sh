#!/bin/bash
# Build unsigned iOS bundles using the Xcode SDK. No upload or device changes.
set -euo pipefail
cd "$(dirname "$0")"
sdk=${1:-iphonesimulator}
arch=${ARCH:-$(uname -m)}
target="$arch-apple-ios16.0"
goarch=arm64
if [[ "$arch" == x86_64 ]]; then goarch=amd64; fi
if [[ "$sdk" == iphonesimulator ]]; then target+="-simulator"; fi
root=$(xcrun --sdk "$sdk" --show-sdk-path)
out="$PWD/build/$sdk"
app="$out/ViaSwitchPro.app"
ext="$app/PlugIns/Tunnel.appex"
mkdir -p "$ext"
export CC="$(xcrun --sdk "$sdk" --find clang)"
export CGO_CFLAGS="-isysroot $root -target $target"
export CGO_LDFLAGS="$CGO_CFLAGS"
(cd ../core && CGO_ENABLED=1 GOARCH="$goarch" GOOS=ios go build -mod=readonly -tags with_gvisor -trimpath -buildmode=c-archive -ldflags="-s -w" -o "$out/route.a" ./apple)
build(){
 if [[ "$sdk" == iphonesimulator ]]; then
   # CoreSimulator reads entitlements from the Mach-O section on ad hoc builds.
   set -- "$@" -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __entitlements -Xlinker "$PWD/route.entitlements"
 fi
 xcrun --sdk "$sdk" swiftc -O -sdk "$root" -target "$target" -parse-as-library -import-objc-header "$out/route.h" Route.swift "$out/route.a" -framework Security -framework CoreFoundation -framework SystemConfiguration -lresolv "$@"
}
build Main.swift -o "$app/ViaSwitchPro"
build Tunnel.swift -application-extension -Xlinker -e -Xlinker _NSExtensionMain -o "$ext/Tunnel"
python3 bundles.py "$app"
if [[ "$sdk" == iphonesimulator ]]; then
 codesign --force -s - --entitlements route.entitlements "$ext"
 codesign --force -s - --entitlements route.entitlements "$app"
fi
