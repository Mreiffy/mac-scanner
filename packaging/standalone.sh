#!/bin/bash
# Assemble the app and exercise it if this Mac can run it.
# SCANNER_ARCH=x86_64 or arm64 builds for the other kind of Mac.
set -euo pipefail
cd "$(dirname "$0")/.."
mode=${1:---local}
case "$mode" in
  --local) identity=- ;;
  --release)
    : "${DEVELOPER_ID_APPLICATION:?Set the Developer ID Application signing identity}"
    : "${NOTARY_PROFILE:?Set the notarytool keychain profile}"
    identity=$DEVELOPER_ID_APPLICATION
    [[ $identity == "Developer ID Application: "* ]] || { echo "A Developer ID Application identity is required." >&2; exit 1; }
    ;;
  *) echo "Usage: packaging/standalone.sh [--local|--release]" >&2; exit 2 ;;
esac
export SCANNER_ARCH=${SCANNER_ARCH:-$(uname -m)}
arch=$SCANNER_ARCH
case "$arch" in
  arm64) pyarch=aarch64; pyhash=268742d897c489ab565f7d6d00079ddf27cf5960abae4901dfb9abe51a774474 ;;
  x86_64) pyarch=x86_64; pyhash=da5273ffab2c8ea9dcade58c3f9fbf9df8cc43c7838b7d1e65b0a00b8c2e4e06 ;;
  *) echo "Unsupported architecture $arch" >&2; exit 1 ;;
esac
version=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' Info.plist)
mkdir -p build
work=$(mktemp -d "$PWD/build/package.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
cache=${SCANNER_DOWNLOAD_CACHE:-"$PWD/build/downloads"}
mkdir -p "$cache"
download() {
    local name=$1 url=$2 sha=$3
    if ! (cd "$cache" && echo "$sha  $name" | shasum -a 256 --check --status) 2>/dev/null; then
        curl --fail --location --silent --show-error --retry 3 --proto '=https' --proto-redir '=https' "$url" -o "$work/download"
        (cd "$work" && echo "$sha  download" | shasum -a 256 --check --status)
        mv "$work/download" "$cache/$name"
    fi
}
source packaging/clamav-package.sh
clamav_package "$cache" "$work"
download "python-$arch.tar.gz" "https://github.com/astral-sh/python-build-standalone/releases/download/20261201/cpython-3.13.18%2B20261201-$pyarch-apple-darwin-install_only_stripped.tar.gz" "$pyhash"
SCANNER_BUILD_DIR="$work" ./build-mac.sh
app="$work/Mac Scanner.app"
runtime="$app/Contents/Resources/runtime"
mkdir -p "$runtime/clamav/bin"
# The vendor engine declares macOS 14.8 as its minimum OS. Source builds retain their existing target.
/usr/libexec/PlistBuddy -c 'Set :LSMinimumSystemVersion 14.8' "$app/Contents/Info.plist"
cp "$program/bin/freshclam" "$program/sbin/clamd" "$runtime/clamav/bin/"
cp -R "$program/etc/certs" "$runtime/clamav/"
mkdir "$runtime/clamav/lib"
cp -RP "$libs"/lib/*.dylib "$runtime/clamav/lib/"
cp "$work/pkg/Resources/License.txt" "$runtime/clamav/LICENSE.txt"
cp packaging/Runtime-sources.txt "$runtime/"
tar -xzf "$cache/python-$arch.tar.gz" -C "$runtime" python/bin/python3.13 python/lib/libpython3.13.dylib python/lib/python3.13
ln -s python3.13 "$runtime/python/bin/python3"
rm -rf "$runtime/python/lib/python3.13/site-packages" "$runtime/python/lib/python3.13/ensurepip"
find "$runtime/clamav" -type f \( -name '*.dylib' -o -name clamd -o -name freshclam \) -print0 |
    while IFS= read -r -d '' binary; do
        if otool -l "$binary" | grep 'path /usr/local/clamav/lib ' >/dev/null; then
            install_name_tool -rpath /usr/local/clamav/lib '@loader_path/../lib' "$binary"
        fi
    done
sign=(--force --sign "$identity")
if [[ $mode == --release ]]; then sign+=(--options runtime --timestamp); fi
find "$runtime" -type f \( -name '*.dylib' -o -name '*.so' -o -name clamd -o -name freshclam -o -name python3.13 \) -print0 |
    while IFS= read -r -d '' binary; do codesign "${sign[@]}" "$binary"; done
codesign "${sign[@]}" "$app/Contents/MacOS/CareHelper"
codesign "${sign[@]}" "$app/Contents/MacOS/VerifyIndicators"
codesign "${sign[@]}" "$app/Contents/MacOS/SkillCheck"
codesign "${sign[@]}" "$app/Contents/MacOS/VerifiedInstaller"
codesign "${sign[@]}" "$app"
codesign --verify --deep --strict --all-architectures "$app"
codesign --verify --strict --all-architectures -R='identifier "io.github.mreiffy.mac-file-scanner"' "$app"
[[ $(lipo -archs "$app/Contents/MacOS/MacScanner") == "$arch" ]]
runs=true
if [[ $arch != $(uname -m) ]] && ! "$runtime/python/bin/python3" -I -c '' 2>/dev/null; then
    runs=false
    echo "NOT TESTED: this Mac can't run the $arch app. Test it on that kind of Mac before publishing."
fi
if $runs; then
    "$runtime/clamav/bin/clamd" --config-file=/dev/null --version
    "$runtime/clamav/bin/freshclam" --config-file=/dev/null --version
    mkdir "$work/test-home"
    env HOME="$work/test-home" "$runtime/python/bin/python3" -I -B "$app/Contents/Resources/scanner.py" health
    echo '{"op":"overview"}' | env HOME="$work/test-home" "$runtime/python/bin/python3" -I -B "$app/Contents/Resources/care.py" | grep '"ok": true'
fi
if [[ $mode == --release ]]; then
    if $runs; then
        "$runtime/python/bin/python3" -I -B tests/qualification.py "$app"
        "$runtime/python/bin/python3" -B tests/live_scan.py "$app"
    fi
    codesign --verify --deep --strict --all-architectures "$app"
    ditto -c -k --keepParent "$app" "$work/notary.zip"
    xcrun notarytool submit "$work/notary.zip" --keychain-profile "$NOTARY_PROFILE" --wait
    xcrun stapler staple "$app"
    xcrun stapler validate "$app"
    spctl --assess --type execute "$app"
    mkdir "$work/image"
    mv "$app" "$work/image/"
    ln -s /Applications "$work/image/Applications"
    image="$work/Mac-Scanner-$version-$arch.dmg"
    hdiutil create -quiet -srcfolder "$work/image" -volname 'Mac Scanner' -format UDZO "$image"
    codesign "${sign[@]}" "$image"
    xcrun notarytool submit "$image" --keychain-profile "$NOTARY_PROFILE" --wait
    xcrun stapler staple "$image"
    xcrun stapler validate "$image"
    codesign --verify --strict "$image"
    spctl --assess --type open --context context:primary-signature "$image"
    mv "$image" build/
    echo "Signed image ready for $arch. Verify the pair with packaging/prepare_downloads.py before publication."
else
    dest=${SCANNER_LOCAL_OUTPUT:-"build/local-$arch"}
    mkdir -p "$dest"
    [[ ! -e "$dest/Mac Scanner.app" ]] || { echo "Move the existing $dest/Mac Scanner.app before rebuilding." >&2; exit 1; }
    mv "$app" "$dest/"
    echo "Built $dest/Mac Scanner.app"
fi
