#!/bin/bash
set -eu
cd "$(dirname "$0")"
app="${SCANNER_BUILD_DIR:-build}/Mac Scanner.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources/ui"
cp ui/index.html ui/style.css ui/app.js ui/care.js ui/refresh.svg ui/folder.webp "$app/Contents/Resources/ui/"
cp ui/Folder.icns "$app/Contents/Resources/"
cp scanner.py care.py "$app/Contents/Resources/"
mkdir -p "$app/Contents/Library/LaunchAgents"
cp packaging/*.plist "$app/Contents/Library/LaunchAgents/"
cp Info.plist "$app/Contents/Info.plist"
export MACOSX_DEPLOYMENT_TARGET=13.0
xcrun swiftc -swift-version 5 -O CareHelper.swift -framework Cocoa -o "$app/Contents/MacOS/CareHelper"
codesign --force --sign - "$app/Contents/MacOS/CareHelper"
xcrun swiftc -swift-version 5 -O main.swift CareController.swift ScanAccess.swift -framework Cocoa -framework WebKit -o "$app/Contents/MacOS/MacScanner"
codesign --force --sign - "$app"
codesign --verify --strict "$app"
echo "Built $app"
