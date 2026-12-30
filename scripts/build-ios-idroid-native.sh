#!/usr/bin/env bash
set -euo pipefail
# Linux-side compilation of native archives against the same iPhoneOS SDK
# mounted by iDroid; xcodebuild itself is run inside the guest.
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
sdk="${1:?Pass iDroid iPhoneOS SDK host path}"
test -d "$sdk/usr/lib"
test "$(uname -m)" = aarch64
shim="$(mktemp -d)"
trap 'rm -rf "$shim"' EXIT
export AGY_IOS_SDK="$sdk"
cat > "$shim/clang" <<'SH'
#!/bin/bash
set -e
# The guest VDSO is ELF; keep its explicit Linux target.
for arg in "$@"; do
    if [[ "$arg" == aarch64-linux-gnu ]]; then exec /usr/bin/clang "$@"; fi
done
exec /usr/bin/clang --target=arm64-apple-ios16.0 -fuse-ld=lld "$@"
SH
cat > "$shim/xcode-select" <<'SH'
#!/bin/bash
test "$1" = -p
printf '%s\n' "$AGY_IOS_SDK"
SH
cat > "$shim/xcrun" <<'SH'
#!/bin/bash
set -e
if [[ "$1" == --sdk ]]; then
    test "$2" = iphoneos
    shift 2
fi
case "$1" in
    --show-sdk-path) printf '%s\n' "$AGY_IOS_SDK" ;;
    clang) shift; exec clang "$@" ;;
    libtool)
        shift
        test "$1" = -static && test "$2" = -o
        shift 2
        out="$1"; shift
        exec llvm-ar rcs "$out" "$@"
        ;;
    *) echo "Unsupported xcrun request: $*" >&2; exit 1 ;;
esac
SH
ln -s "$(command -v llvm-ar)" "$shim/ar"
ln -s "$(command -v llvm-strip)" "$shim/strip"
chmod +x "$shim/clang" "$shim/xcode-select" "$shim/xcrun"
export PATH="$shim:$PATH"
export SDKROOT="$sdk"
bash deps/build_ish.sh release
for f in libish.a libish_emu.a libfakefs.a libagy_zip.a libagy_terminal.a libish_aot.a; do
    test -s "deps/libs/$f"
    llvm-ar t "deps/libs/$f" | sed -n '1p'
done
