#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
xcodebuild -project Fernwatch.xcodeproj -scheme Fernwatch -configuration Debug \
    -destination "platform=macOS,arch=$(uname -m)" -derivedDataPath "$PWD/build/Store" \
    ARCHS="$(uname -m)" ONLY_ACTIVE_ARCH=YES CODE_SIGN_STYLE=Manual CODE_SIGN_IDENTITY=- DEVELOPMENT_TEAM= test
