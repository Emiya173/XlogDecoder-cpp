#!/bin/sh
set -eu

# Run inside the target Alpine container, with the checkout mounted at /src.
arch=$(apk --print-arch)
if [ "$arch" != "$ALPINE_ARCH" ]; then
    echo "Expected $ALPINE_ARCH, found $arch" >&2
    exit 1
fi
apk add --no-cache build-base curl git 7zip xmake zlib-dev zlib-static zstd-dev zstd-static python3

work=$(mktemp -d)
cd "$work"
cp -R /src/xmake.lua /src/src /src/micro-ecc .
export XMAKE_ROOT=y
# The distro provides zlib/zstd and xmake.lua defines the pinned stdexec
# package. Skip cloning the global package index under QEMU.
xmake f -y -m release --system_deps=y --policies=network.mode:private --ldflags=-static
xmake -j2
xmake install -o "$work/stage" xlog
binary="$work/stage/bin/xlog"
readelf -lW "$binary" > program-headers
readelf -dW "$binary" > dynamic-section
if grep -q INTERP program-headers || grep -q NEEDED dynamic-section; then
    echo "Expected a statically linked release binary" >&2
    exit 1
fi
python3 /src/tests/test_cli.py "$binary"

mkdir package
cp "$binary" /src/README.md /src/LICENSE package/
cp /src/micro-ecc/LICENSE.txt package/LICENSE.micro-ecc
cp /src/licenses/stdexec.txt package/LICENSE.stdexec
tar -czf "/dist/xlog-linux-$TARGET_ARCH-musl.tar.gz" -C package .
