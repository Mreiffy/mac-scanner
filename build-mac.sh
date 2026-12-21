#!/bin/bash
set -eu
cd "$(dirname "$0")"
app="${SCANNER_BUILD_DIR:-build}/Mac Scanner.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources/ui"
cp ui/index.html ui/style.css ui/app.js ui/protection.js ui/care.js ui/refresh.svg ui/folder.webp "$app/Contents/Resources/ui/"
cp ui/Folder.icns "$app/Contents/Resources/"
cp docs/privacy.md "$app/Contents/Resources/Privacy.md"
cp scanner.py care.py skill_preflight.py ai_indicators.py ai_policy.py ai_changes.py ai_activity.py security_review.py system_review.py packaging/mac-scanner-preflight "$app/Contents/Resources/"
mkdir -p "$app/Contents/Resources/definitions" "$app/Contents/Resources/skills/mac-scanner-preflight"
cp definitions/skill-rules.json "$app/Contents/Resources/definitions/"
cp skills/mac-scanner-preflight/SKILL.md "$app/Contents/Resources/skills/mac-scanner-preflight/"
mkdir -p "$app/Contents/Library/LaunchAgents"
cp packaging/*.plist "$app/Contents/Library/LaunchAgents/"
cp Info.plist "$app/Contents/Info.plist"
export MACOSX_DEPLOYMENT_TARGET=13.0
xcrun swiftc -swift-version 5 -O CareHelper.swift -framework Cocoa -o "$app/Contents/MacOS/CareHelper"
codesign --force --sign - "$app/Contents/MacOS/CareHelper"
xcrun swiftc -swift-version 5 -O VerifyIndicators.swift -o "$app/Contents/MacOS/VerifyIndicators"
codesign --force --sign - "$app/Contents/MacOS/VerifyIndicators"
installer_dir=$(mktemp -d)
trap 'rm -rf "$installer_dir"' EXIT
cp packaging/install-local.swift "$installer_dir/main.swift"
xcrun swiftc -swift-version 5 -O -D SCANNER_UPDATER "$installer_dir/main.swift" UpdateRelease.swift packaging/VerifiedInstaller.swift -framework Cocoa -o "$app/Contents/MacOS/VerifiedInstaller"
codesign --force --sign - "$app/Contents/MacOS/VerifiedInstaller"
xcrun swiftc -swift-version 5 -O main.swift CareController.swift ProtectionMenu.swift AppUpdates.swift UpdateRelease.swift ScanAccess.swift ScanHistory.swift DownloadSnapshot.swift LocalReview.swift -framework Cocoa -framework WebKit -o "$app/Contents/MacOS/MacScanner"
codesign --force --sign - "$app"
codesign --verify --strict "$app"
echo "Built $app"
