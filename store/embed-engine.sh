#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
app="$1"
identity="${2:--}"
: "${app:?Specify a built app}"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
source packaging/clamav-package.sh
clamav_package "${SCANNER_DOWNLOAD_CACHE:-$PWD/build/downloads}" "$work"
contents="$app/Contents"
helpers="$contents/Helpers"
lib="$contents/Frameworks"
res="$contents/Resources"
mkdir -p "$helpers" "$lib" "$res"
cp "$program/bin/freshclam" "$program/sbin/clamd" "$helpers/"
cp -RP "$libs"/lib/*.dylib "$lib/"
cp -R "$program/etc/certs" "$res/"
cp "$work/pkg/Resources/License.txt" "$res/ClamAV-License.txt"
cp store/Engine-sources.txt definitions/skill-rules.json ui/Folder.icns ui/folder.webp "$res/"
cp store/PrivacyInfo.xcprivacy "$res/"
cp docs/privacy.md "$res/Privacy.md"
sign=(--force --sign "$identity")
# Ad hoc signatures have no Apple team ID for library validation.
if [[ "$identity" != "-" ]]; then sign+=(--options runtime); fi
find "$lib" "$helpers" -type f \( -name '*.dylib' -o -name clamd -o -name freshclam \) -print0 |
while IFS= read -r -d '' binary; do
    if [[ "$binary" == "$helpers/"* ]]; then
        base='@loader_path/../Frameworks'
        extra=(--entitlements store/Helper.entitlements)
    else
        base='@loader_path'
        extra=()
    fi
    if otool -l "$binary" | grep 'path /usr/local/clamav/lib ' >/dev/null; then
        install_name_tool -rpath /usr/local/clamav/lib "$base" "$binary"
    fi
    codesign "${sign[@]}" ${extra[@]+"${extra[@]}"} "$binary"
done
