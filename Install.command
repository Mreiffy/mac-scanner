#!/bin/bash
set -eu
cd "$(dirname "$0")"
if [[ "$(uname -s)" != Darwin ]]; then
    echo "Build this Mac application on macOS." >&2
    exit 1
fi
if ! xcode-select -p >/dev/null 2>&1; then
    echo "Install Apple's Command Line Tools (xcode-select --install), then run this installer again." >&2
    exit 1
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
target="$HOME/Applications/Mac File Scanner.app"
mkdir -p "$HOME/Applications"
if [[ -e "$target" ]]; then
    echo "An app already exists at $target. Quit it and move it aside before installing this build." >&2
    exit 1
fi
ditto "build/Mac File Scanner.app" "$target"
open "$target"
