#!/bin/bash
set -eu
cd "$(dirname "$0")"
app="build/Mac File Scanner.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources/ui"
cp ui/index.html ui/style.css ui/app.js ui/refresh.svg ui/folder.webp "$app/Contents/Resources/ui/"
cp ui/Folder.icns "$app/Contents/Resources/"
cp scanner.py "$app/Contents/Resources/"
cp Info.plist "$app/Contents/Info.plist"
export MACOSX_DEPLOYMENT_TARGET=13.0
xcrun swiftc -swift-version 5 -O App.swift -framework Cocoa -framework WebKit -o "$app/Contents/MacOS/MacFileScanner"
codesign --force --sign - "$app"
codesign --verify --strict "$app"
echo "Built $app"
