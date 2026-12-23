#!/bin/bash
set -eu
cd "$(dirname "$0")/.."
# A disposable home with no symlink ancestors. Foundation rewrites /private/var
# to /var, while Python retains HOME verbatim when validating download paths.
tmp="$(mktemp -d "$PWD/build/window.XXXXXXXX")"
trap 'rm -rf "$tmp"' EXIT
app="$tmp/Mac Scanner.app"
ditto "build/Mac Scanner.app" "$app"
/usr/bin/python3 -I -B tests/check_assistant_hook.py "$app"
# No native bridge or system settings in the setup and permission tests.
xcrun swift tests/check-overview.swift "$app/Contents/Resources/ui" tests/overview.js
# A deterministic worker makes the real native launch, pipe and cancellation
# test independent of network access. It never enumerates the runner's disk.
cp tests/window_worker.py "$app/Contents/Resources/window_worker.py"
mv "$app/Contents/Resources/care.py" "$app/Contents/Resources/fixture_care_core.py"
cp tests/window_care.py "$app/Contents/Resources/care.py"
cp main.swift "$tmp/main.swift"
xcrun swiftc -swift-version 5 -D SCANNER_UI_TEST "$tmp/main.swift" CareController.swift ReviewSnapshot.swift ProtectionMenu.swift ProtectionAlerts.swift AppUpdates.swift UpdateRelease.swift ScanAccess.swift ScanHistory.swift DownloadSnapshot.swift LocalReview.swift tests/WebKitSmoke.swift -framework Cocoa -framework WebKit -o "$app/Contents/MacOS/MacScanner"
codesign --force --sign - "$app"
export HOME="$tmp/home"
export CFFIXED_USER_HOME="$HOME"
/usr/bin/python3 tests/window_worker.py --prepare
"$app/Contents/MacOS/MacScanner"
test -f "$HOME/automatic-definition-refresh"
test -f "$HOME/manual-definition-refresh"
test -f "$HOME/download-confirmed"
test -f "$HOME/refresh-stopped"
echo "Quit stopped a background AI rule refresh without a confirmation dialog."
