#!/bin/bash
# Only run on a disposable macOS Actions runner. No VPN or external subscription.
set -euo pipefail
cd "$(dirname "$0")"
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
device=$(xcrun simctl list devices available -j | python3 -c '
import json, sys
devices = json.load(sys.stdin)["devices"]
print(next(d["udid"] for runtime in sorted(devices, reverse=True)
           if ".iOS-" in runtime for d in devices[runtime]
           if d["name"].startswith("iPhone") and d["state"] == "Shutdown"))')
trap 'xcrun simctl shutdown "$device" || true' EXIT
xcrun simctl bootstatus "$device" -b
xcrun simctl install "$device" build/iphonesimulator/ViaSwitchPro.app
app=io.viaswitch.pro
pid=$(xcrun simctl launch "$device" "$app" | awk '{print $NF}')
[[ "$pid" =~ ^[0-9]+$ ]]
# Opening the app must create its private route directory via the App Group.
group=$(xcrun simctl get_app_container "$device" "$app" group.io.viaswitch.pro) || {
  xcrun simctl get_app_container "$device" "$app" groups
  exit 1
}
for i in {1..30}; do
  if [[ -d "$group/Route" ]]; then break; fi
  sleep 1
done
test -d "$group/Route"
kill -0 "$pid"
echo "iPhone application launched and opened the shared container."
