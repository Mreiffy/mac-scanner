#!/bin/bash
set -eu
cd "$(dirname "$0")/.."
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
app="$tmp/Mac File Scanner.app"
ditto "build/Mac File Scanner.app" "$app"
cp main.swift "$tmp/main.swift"
xcrun swiftc -swift-version 5 -D SCANNER_UI_TEST "$tmp/main.swift" CareController.swift tests/WebKitSmoke.swift -framework Cocoa -framework WebKit -o "$app/Contents/MacOS/MacFileScanner"
codesign --force --sign - "$app"
"$app/Contents/MacOS/MacFileScanner"
