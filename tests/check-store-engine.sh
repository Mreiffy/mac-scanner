#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
app="$work/Fernwatch.app"
mkdir -p "$app/Contents/MacOS"
cp store/Info.plist "$app/Contents/Info.plist"
/usr/libexec/PlistBuddy -c 'Set :CFBundleIdentifier io.github.mreiffy.fernwatch.tests' "$app/Contents/Info.plist"
export MACOSX_DEPLOYMENT_TARGET=14.8
xcrun clang -Wall -Werror -c store/ClamSocket.c -o "$work/transport.o"
xcrun swiftc -swift-version 5 -D ENGINE_TEST -import-objc-header store/ClamSocket.h "$work/transport.o" store/Engine.swift store/AIWatch.swift store/Inspection.swift store/Quarantine.swift store/Plans.swift LocalReview.swift DownloadSnapshot.swift tests/StoreEngine.swift -o "$app/Contents/MacOS/Fernwatch"
store/embed-engine.sh "$app" -
codesign --force --sign - --options runtime --entitlements store/Fernwatch.entitlements "$app"
codesign --verify --deep --strict "$app"
"$app/Contents/MacOS/Fernwatch" "$@"
