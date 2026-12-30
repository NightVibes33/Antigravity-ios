#!/usr/bin/env bash
set -euo pipefail
# Build a minimal real glibc layer from Ubuntu's signed ARM64 package index.
# Never replace the Alpine musl loader or its libraries.
test "$(uname -m)" = aarch64
root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/deps/resources"
mkdir -p "$out"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
version="$(apt-cache policy libc6 | awk '/Candidate:/{print $2;exit}')"
test -n "$version" && test "$version" != '(none)'
apt-cache show "libc6=$version" > package-index.txt
expected="$(awk '/^SHA256:/{print $2;exit}' package-index.txt)"
[[ "$expected" =~ ^[0-9a-f]{64}$ ]]
apt-get download "libc6=$version"
deb="$(find . -maxdepth 1 -name 'libc6_*.deb' -print -quit)"
test -f "$deb"
echo "$expected  $deb" | sha256sum -c -
test "$(dpkg-deb -f "$deb" Architecture)" = arm64
dpkg-deb -x "$deb" extracted
lib=extracted/usr/lib/aarch64-linux-gnu
if [ ! -d "$lib" ]; then lib=extracted/lib/aarch64-linux-gnu; fi
test -d "$lib"
mkdir -p stage/lib/aarch64-linux-gnu
for f in "$lib"/*.so*; do
    [ -f "$f" ] || continue
    cp -L "$f" "stage/lib/aarch64-linux-gnu/$(basename "$f")"
done
for f in ld-linux-aarch64.so.1 libc.so.6 libm.so.6 libpthread.so.0 libresolv.so.2 libdl.so.2 librt.so.1; do
    test -s "stage/lib/aarch64-linux-gnu/$f"
done
ln -s aarch64-linux-gnu/ld-linux-aarch64.so.1 stage/lib/ld-linux-aarch64.so.1
tar --numeric-owner --owner=0 --group=0 -czf "$out/agy-glibc-runtime.tar.gz" -C stage lib
cp extracted/usr/share/doc/libc6/copyright "$out/agy-glibc-copyright.txt"
{ dpkg-deb -f "$deb" Package Version Architecture Source; printf 'SHA256: %s\n' "$expected"; printf 'Source: https://launchpad.net/ubuntu/+source/glibc/%s\n' "$version"; } > "$out/agy-glibc-package.txt"
echo "Packaged verified Ubuntu arm64 glibc $version"
