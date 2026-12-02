#!/bin/bash
set -eu
cd "$(dirname "$0")/.."
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
app="$tmp/Mac File Scanner.app"
ditto "build/Mac File Scanner.app" "$app"
# A deterministic worker makes the real native launch, pipe and cancellation
# test independent of network access. It never enumerates the runner's disk.
cp tests/window_worker.py "$app/Contents/Resources/window_worker.py"
cp main.swift "$tmp/main.swift"
xcrun swiftc -swift-version 5 -D SCANNER_UI_TEST "$tmp/main.swift" CareController.swift tests/WebKitSmoke.swift -framework Cocoa -framework WebKit -o "$app/Contents/MacOS/MacFileScanner"
codesign --force --sign - "$app"
export HOME="$tmp/home"
export CFFIXED_USER_HOME="$HOME"
/usr/bin/python3 tests/window_worker.py --prepare
"$app/Contents/MacOS/MacFileScanner"
