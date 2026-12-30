#!/usr/bin/env bash
set -euo pipefail
# Linux-side compilation of native archives against the same iPhoneOS SDK
# mounted by iDroid; xcodebuild itself is run inside the guest.
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
sdk="${1:?Pass iDroid iPhoneOS SDK host path}"
test -d "$sdk/usr/lib"
test "$(uname -m)" = aarch64
# Xcode 27 SDK stubs have arm64e.x1 entries. LLVM 18's TAPI
# parser rejects them even for arm64 targets. Use the official release
# with that architecture supported, without modifying the SDK.
shim="$(mktemp -d)"
trap 'rm -rf "$shim"' EXIT
llvm="$shim/llvm"
mkdir -p "$llvm"
archive="$shim/LLVM-23.1.8-Linux-ARM64.tar.zst"
curl -fLsS --retry 3 https://github.com/llvm/llvm-project/releases/download/llvmorg-23.1.8/LLVM-23.1.8-Linux-ARM64.tar.zst -o "$archive"
echo "788ba56506544d98bb5a29e59ac1c80055d879faeb5b1c6c74c199a39ad68f38  $archive" | sha256sum -c -
# Extract the compiler, linker, tools, resource headers and shared
# libraries only; the remaining libraries/docs are not needed.
zstd -dc --long=30 "$archive" | tar -tf - | awk '/^[^/]+\/(bin\/(clang[^/]*|lld[^/]*|ld[^/]*|llvm-(ar|ranlib|strip|nm|objdump|readobj|objcopy))|lib(64)?\/clang\/.*|lib(64)?\/[^/]*\.so(\.[^/]*)?)$/' > "$shim/llvm-members"
test -s "$shim/llvm-members"
zstd -dc --long=30 "$archive" | tar --no-recursion -xf - -C "$llvm" --strip-components=1 -T "$shim/llvm-members"
rm "$archive"
export AGY_LLVM_BIN="$llvm/bin"
export LD_LIBRARY_PATH="$llvm/lib:$llvm/lib64${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
test -x "$AGY_LLVM_BIN/clang"
test -x "$AGY_LLVM_BIN/ld64.lld"
"$AGY_LLVM_BIN/clang" --version
"$AGY_LLVM_BIN/ld64.lld" --version
# Prove that this compiler/linker can read the real SDK's SQLite and
# libSystem stubs before running Meson's cross-platform checks.
printf '#include <sqlite3.h>\nint main(void) { return sqlite3_libversion_number() == 0; }\n' > "$shim/sqlite-probe.c"
"$AGY_LLVM_BIN/clang" --target=arm64-apple-ios16.0 -isysroot "$sdk" -fuse-ld=lld "$shim/sqlite-probe.c" -lsqlite3 -o "$shim/sqlite-probe"
test -s "$shim/sqlite-probe"
"$AGY_LLVM_BIN/llvm-readobj" --file-headers "$shim/sqlite-probe"
export AGY_IOS_SDK="$sdk"
cat > "$shim/clang" <<'SH'
#!/bin/bash
set -e
# The guest VDSO is ELF; keep its explicit Linux target.
for arg in "$@"; do
    if [[ "$arg" == aarch64-linux-gnu ]]; then exec "$AGY_LLVM_BIN/clang" "$@"; fi
done
for arg in "$@"; do
    case "$arg" in
        -c|-E|-S|-M|-MM|-fsyntax-only) exec "$AGY_LLVM_BIN/clang" --target=arm64-apple-ios16.0 "$@" ;;
    esac
done
exec "$AGY_LLVM_BIN/clang" --target=arm64-apple-ios16.0 -fuse-ld=lld "$@"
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
        exec "$AGY_LLVM_BIN/llvm-ar" rcs "$out" "$@"
        ;;
    *) echo "Unsupported xcrun request: $*" >&2; exit 1 ;;
esac
SH
ln -s "$AGY_LLVM_BIN/llvm-ar" "$shim/ar"
ln -s "$AGY_LLVM_BIN/llvm-strip" "$shim/strip"
chmod +x "$shim/clang" "$shim/xcode-select" "$shim/xcrun"
export PATH="$shim:$AGY_LLVM_BIN:$PATH"
export SDKROOT="$sdk"
bash deps/build_ish.sh release
for f in libish.a libish_emu.a libfakefs.a libagy_zip.a libagy_terminal.a libish_aot.a; do
    test -s "deps/libs/$f"
    llvm-ar t "deps/libs/$f" | sed -n '1p'
done
