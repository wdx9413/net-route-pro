#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
D="$PWD/build/check"
mkdir -p "$D"
(cd ../core && go build -tags with_gvisor -buildmode=c-archive -o "$D/route.a" ./apple)
swiftc -typecheck -application-extension -import-objc-header "$D/route.h" Route.swift Tunnel.swift
for entry in Main Check; do
 swiftc -parse-as-library -import-objc-header "$D/route.h" Route.swift "$entry.swift" "$D/route.a" -framework Security -framework CoreFoundation -framework SystemConfiguration -lresolv -o "$D/$entry"
done
"$D/Check"
