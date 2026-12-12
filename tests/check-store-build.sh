#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
xcodebuild -project Fernwatch.xcodeproj -scheme Fernwatch -configuration Release \
    -destination 'generic/platform=macOS' -derivedDataPath "$PWD/build/Store" \
    CODE_SIGN_STYLE=Manual CODE_SIGN_IDENTITY=- DEVELOPMENT_TEAM= \
    CODE_SIGN_INJECT_BASE_ENTITLEMENTS=NO CODE_SIGNING_REQUIRED=YES build
app="build/Store/Build/Products/Release/Fernwatch.app"
codesign --verify --strict --deep "$app"
test -f "$app/Contents/Resources/Privacy.md"
test -f "$app/Contents/Resources/PrivacyInfo.xcprivacy"
test -f "$app/Contents/Resources/skill-rules.json"
test ! -e "$app/Contents/Library/LaunchAgents"
test ! -e "$app/Contents/Resources/runtime"
test -z "$(find "$app" -name '*.storekit' -o -name '*.a' -o -name '*.py')"
for path in "$app" "$app/Contents/Helpers/clamd" "$app/Contents/Helpers/freshclam"; do
    codesign -d --entitlements - --xml "$path" 2>/dev/null | /usr/bin/python3 -c '
import plistlib,sys
e=plistlib.loads(sys.stdin.buffer.read())
allowed={"com.apple.security.app-sandbox", "com.apple.security.inherit"} if sys.argv[1] != "app" else {
    "com.apple.security.app-sandbox","com.apple.security.network.client","com.apple.security.files.user-selected.read-write"}
assert {k for k,v in e.items() if v} == allowed, e
' "$(if [[ "$path" == "$app" ]]; then echo app; else echo tool; fi)"
done
echo "Verified sandbox, helpers and Store-only resources."
