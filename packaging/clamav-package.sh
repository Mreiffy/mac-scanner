#!/bin/bash
# Called by both package builders. Never expand an unchecked vendor package.
clamav_package() {
    local cache_dir=$1 scratch_dir=$2
    local url=https://github.com/Cisco-Talos/clamav/releases/download/clamav-1.5.5/clamav-1.5.5.macos.universal.pkg
    local checksum=b69eecbfc4eba394d7ee44b07abe9d0215801c14819465876b6e5c739205fb51
    mkdir -p "$cache_dir"
    if ! (cd "$cache_dir" && echo "$checksum  clamav.pkg" | shasum -a 256 --check --status) 2>/dev/null; then
        curl --fail --location --silent --show-error --retry 3 --proto '=https' --proto-redir '=https' "$url" -o "$scratch_dir/clamav.pkg"
        (cd "$scratch_dir" && echo "$checksum  clamav.pkg" | shasum -a 256 --check --status)
        mv "$scratch_dir/clamav.pkg" "$cache_dir/clamav.pkg"
    fi
    /usr/sbin/pkgutil --expand-full "$cache_dir/clamav.pkg" "$scratch_dir/pkg"
    program="$scratch_dir/pkg/clamav-1.5.5.macos.universal-programs.pkg/Payload/usr/local/clamav"
    libs="$scratch_dir/pkg/clamav-1.5.5.macos.universal-libraries.pkg/Payload/usr/local/clamav"
}
