#!/bin/bash
set -eu
input=""
if [[ $# == 1 ]]; then
    input="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
elif [[ $# != 0 ]]; then
    echo "Usage: Install.command [tested-app-bundle]" >&2
    exit 2
fi
cd "$(dirname "$0")"
if [[ "$(uname -s)" != Darwin ]]; then
    echo "Build this Mac application on macOS." >&2
    exit 1
fi
if ! xcode-select -p >/dev/null 2>&1; then
    echo "Install Apple's Command Line Tools (xcode-select --install), then run this installer again." >&2
    exit 1
fi
target="$HOME/Applications/Mac Scanner.app"
install_build() {
    /usr/bin/xcrun swift packaging/install-local.swift "$1" "$target"
}
if [[ -n "$input" ]]; then
    install_build "$input"
    exit
fi
if [[ -d "$target/Contents/Resources/runtime" ]]; then
    staging="$(mktemp -d)"
    trap 'rm -rf "$staging"' EXIT
    SCANNER_LOCAL_OUTPUT="$staging" packaging/standalone.sh --local
    install_build "$staging/Mac Scanner.app"
    exit
fi
brew_bin="$(command -v brew || true)"
if [[ -z "$brew_bin" ]]; then
    for candidate in /opt/homebrew/bin/brew /usr/local/bin/brew; do
        if [[ -x "$candidate" ]]; then brew_bin="$candidate"; break; fi
    done
fi
if [[ -z "$brew_bin" ]]; then
    echo "Install Homebrew from https://brew.sh and run this installer again." >&2
    exit 1
fi
if ! "$brew_bin" list --versions clamav >/dev/null; then "$brew_bin" install clamav; fi
./build-mac.sh
install_build "build/Mac Scanner.app"
