#!/bin/bash
set -euo pipefail
umask 022

die() {
    printf 'build.sh: %s\n' "$*" >&2
    exit 1
}

[[ $# -eq 1 && $1 == /* ]] || die "Usage: build.sh /absolute/new-output-directory"
out=$1
[[ ! -e "$out" && ! -L "$out" ]] || die "Output path already exists"

[[ $(/usr/bin/uname -s) == Darwin && $(/usr/bin/uname -m) == arm64 ]] ||
    die "Native Apple silicon macOS required"
version=$(/usr/bin/sw_vers -productVersion)
[[ ${version%%.*} -ge 26 ]] || die "macOS 26 or newer required"

root=$(cd -P -- "$(/usr/bin/dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
cd -- "$root/awl"
[[ -f Cargo.toml && -f "$root/Mac/Easy.swift" ]] || die "Missing project sources"

swift_inputs=(
    Mac/Brief.swift Mac/Coin.swift Mac/Easy.swift Mac/Estimate.swift
    Mac/Invitation.swift Mac/Measurements.swift Mac/Nearby.swift
)
swift_sources=()
for relative in "${swift_inputs[@]}"; do
    swift_sources+=("$root/$relative")
done

# Reported origin only. An archive can retain its revision after source edits.
source_revision() (
    export LC_ALL=C
    local revision top changes file="$root/Mac/REVISION"
    if [[ -e "$root/.git" || -L "$root/.git" ]]; then
        [[ ! -L "$root/.git" ]] || return 1
        unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES
        top=$(/usr/bin/git -C "$root" rev-parse --show-toplevel) || return 1
        [[ "$top" == "$root" ]] || return 1
        revision=$(/usr/bin/git -C "$root" rev-parse --verify 'HEAD^{commit}') || return 1
        /usr/bin/git -C "$root" ls-files --error-unmatch -- "${swift_inputs[@]}" >/dev/null || return 1
        changes=$(/usr/bin/git --no-optional-locks -C "$root" status --porcelain=v1 --untracked-files=all --ignore-submodules=none) || return 1
        [[ -z "$changes" ]] || return 1
    else
        [[ -f "$file" && ! -L "$file" ]] || return 1
        revision=$(/bin/cat "$file") || return 1
        [[ "$revision" =~ ^[0-9a-fA-F]{40}$ ]] || return 1
        # Compare raw bytes too, since command substitution strips trailing newlines.
        printf '%s\n' "$revision" | /usr/bin/cmp -s - "$file" ||
            printf '%s' "$revision" | /usr/bin/cmp -s - "$file" || return 1
    fi
    [[ "$revision" =~ ^[0-9a-fA-F]{40}$ ]] || return 1
    printf '%s\n' "$revision"
)

# SHA-256 of sorted records: relative path, NUL, decimal byte count, NUL, raw bytes.
swift_fingerprint() (
    export LC_ALL=C
    local relative file bytes digest
    digest=$(
        {
            for relative in "${swift_inputs[@]}"; do
                file="$root/$relative"
                [[ -f "$file" ]] || exit 1
                bytes=$(/usr/bin/wc -c < "$file") || exit 1
                printf '%s\0%d\0' "$relative" "$bytes" || exit 1
                /bin/cat "$file" || exit 1
            done
        } | /usr/bin/shasum -a 256
    ) || return 1
    digest=${digest%% *}
    [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || return 1
    printf '%s\n' "$digest"
)

revision=$(source_revision 2>/dev/null) || revision=unknown
swift_sha256=$(swift_fingerprint) || die "Cannot fingerprint Swift inputs"

if [[ -z ${OPENSSL_DIR:-} ]]; then
    OPENSSL_DIR=$(brew --prefix openssl@3)
fi
[[ "$OPENSSL_DIR" == /* ]] || die "OPENSSL_DIR must be absolute"
for lib in libssl.a libcrypto.a; do
    [[ -f "$OPENSSL_DIR/lib/$lib" ]] || die "Missing static library $lib"
done
export OPENSSL_DIR OPENSSL_STATIC=1 OPENSSL_NO_VENDOR=1
export AARCH64_APPLE_DARWIN_OPENSSL_DIR="$OPENSSL_DIR"
export AARCH64_APPLE_DARWIN_OPENSSL_STATIC=1
export AARCH64_APPLE_DARWIN_OPENSSL_NO_VENDOR=1
export MACOSX_DEPLOYMENT_TARGET=26.0

if [[ -z ${CARGO_TARGET_DIR:-} ]]; then
    manifest=$(cargo locate-project --workspace --message-format plain)
    CARGO_TARGET_DIR="${manifest%/*}/target"
fi
[[ "$CARGO_TARGET_DIR" == /* ]] || die "CARGO_TARGET_DIR must be absolute"
export CARGO_TARGET_DIR

/usr/bin/xcrun --find swiftc >/dev/null
/bin/mkdir -m 755 "$out"
app="$out/EasyLedger.app"
bin="$app/Contents/MacOS"
zip="$out/EasyLedger.zip"
/bin/mkdir -p "$bin"

target=aarch64-apple-darwin
# Preserve caller-supplied Rust flags, including explicitly empty settings.
if [[ -z ${CARGO_ENCODED_RUSTFLAGS+x} && -z ${RUSTFLAGS+x} &&
      -z ${CARGO_BUILD_RUSTFLAGS+x} && -z ${CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS+x} ]]; then
    cargo_home=${CARGO_HOME:-"${HOME:?}/.cargo"}
    [[ "$cargo_home" == /* ]] || cargo_home="$PWD/$cargo_home"
    configured_flags=false
    config_dir=$PWD
    while :; do
        for config in "$config_dir/.cargo/config" "$config_dir/.cargo/config.toml"; do
            if [[ -f "$config" ]]; then
                if /usr/bin/grep -Eq 'rustflags|^[[:space:]]*include[[:space:]]*=' "$config"; then
                    configured_flags=true
                else
                    [[ $? -eq 1 ]] || die "Cannot inspect Cargo configuration"
                fi
            fi
        done
        [[ "$config_dir" != / ]] || break
        config_dir=${config_dir%/*}
        [[ -n "$config_dir" ]] || config_dir=/
    done
    for config in "$cargo_home/config" "$cargo_home/config.toml"; do
        if [[ -f "$config" ]]; then
            if /usr/bin/grep -Eq 'rustflags|^[[:space:]]*include[[:space:]]*=' "$config"; then
                configured_flags=true
            else
                [[ $? -eq 1 ]] || die "Cannot inspect Cargo configuration"
            fi
        fi
    done
    if [[ "$configured_flags" == false ]]; then
        separator=$'\x1f'
        CARGO_ENCODED_RUSTFLAGS=
        add_remap() {
            local path=$1 replacement=$2 physical
            [[ -n "$path" && "$path" != *"$separator"* ]] || die "Invalid remap path"
            CARGO_ENCODED_RUSTFLAGS+="${CARGO_ENCODED_RUSTFLAGS:+$separator}--remap-path-prefix=$path=$replacement"
            if [[ -d "$path" ]]; then
                physical=$(cd -P -- "$path" && pwd -P) || die "Cannot resolve remap path"
                [[ "$physical" != *"$separator"* ]] || die "Invalid physical remap path"
                if [[ "$physical" != "$path" ]]; then
                    CARGO_ENCODED_RUSTFLAGS+="${separator}--remap-path-prefix=$physical=$replacement"
                fi
            fi
        }
        add_remap "${HOME:?}" /home
        add_remap "$root" /src
        add_remap "$CARGO_TARGET_DIR" /target
        add_remap "$cargo_home" /cargo
        export CARGO_ENCODED_RUSTFLAGS
    fi
fi
cargo build --package awl --bin awl-easy --release --locked --target "$target"
/usr/bin/install -m 755 "$CARGO_TARGET_DIR/$target/release/awl-easy" "$bin/awl-easy"
# Strip local toolchain paths from debug entries on the installed copy only, before signing.
/usr/bin/xcrun strip -S "$bin/awl-easy"

/usr/bin/xcrun swiftc -parse-as-library -swift-version 5 -O \
    -target arm64-apple-macosx26.0 \
    "${swift_sources[@]}" -o "$bin/EasyLedger"

post_sha256=$(swift_fingerprint) || die "Cannot recheck Swift inputs"
[[ "$post_sha256" == "$swift_sha256" ]] || die "Swift inputs changed during build"
post_revision=$(source_revision 2>/dev/null) || post_revision=unknown
[[ "$post_revision" == "$revision" ]] || revision=unknown

/bin/cat > "$app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key><string>en</string>
    <key>CFBundleExecutable</key><string>EasyLedger</string>
    <key>CFBundleIdentifier</key><string>org.aiworkledger.EasyLedger</string>
    <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
    <key>CFBundleName</key><string>EasyLedger</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>0.5.0</string>
    <key>CFBundleVersion</key><string>5</string>
    <key>LSMinimumSystemVersion</key><string>26.0</string>
    <key>NSBonjourServices</key><array><string>_awleasy._tcp</string></array>
    <key>NSLocalNetworkUsageDescription</key><string>승인한 주변 Mac과 암호화된 작업을 주고받습니다.</string>
    <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST
/usr/bin/plutil -insert AWLRevision -string "$revision" "$app/Contents/Info.plist"
/usr/bin/plutil -insert AWLSwiftSHA256 -string "$swift_sha256" "$app/Contents/Info.plist"
/usr/bin/plutil -lint "$app/Contents/Info.plist"

for executable in "$bin/awl-easy" "$bin/EasyLedger"; do
    /usr/bin/lipo "$executable" -verify_arch arm64
    /usr/bin/otool -L "$executable" | /usr/bin/awk '
        NR == 1 { next }
        /^[[:space:]]+\/usr\/lib\// { next }
        /^[[:space:]]+\/System\/Library\/Frameworks\// { next }
        { print "Unexpected dependency: " $0 > "/dev/stderr"; bad = 1 }
        END { if (NR < 2 || bad) exit 1 }
    ' || die "Dependency check failed for $executable"
done

/usr/bin/codesign --force --sign - --timestamp=none "$bin/awl-easy"
/usr/bin/codesign --force --sign - --timestamp=none "$app"
/usr/bin/codesign --verify --strict --verbose=2 "$bin/awl-easy"
/usr/bin/codesign --verify --deep --strict --verbose=2 "$app"

/usr/bin/ditto -c -k --keepParent "$app" "$zip"
/usr/bin/shasum -a 256 "$zip"
