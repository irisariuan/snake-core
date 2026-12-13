#!/bin/sh
# Builds what the OpenVPN 3 library needs, for Android, into
# build/android (static libraries per ABI, headers once):
#
#   OpenSSL 3.5 (Apache-2.0), LZ4's lib/ (BSD 2-Clause),
#   asio (Boost Software License 1.0, headers only),
#   {fmt} (MIT, headers only).
#
# The versions are the ones Homebrew ships, which the Mac helper is
# built and tested with. Each source is checked against a pinned
# SHA-256 or git commit. Needs ANDROID_NDK_HOME, perl, make, git, curl.
#
#   sh scripts/build-android-deps.sh
set -eu
cd "$(dirname "$0")/.."
: "${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to the Android NDK folder}"
API=31
OPENSSL=3.5.10
OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
LZ4_TAG=v1.11.1 LZ4_COMMIT=aa4647fad575d01a874aaaadcdbe8e6a40e072f5
ASIO_TAG=asio-1-38-2 ASIO_COMMIT=8806a6803cde7054c3049d3666d3ec36786568c5
FMT_TAG=12.2.1 FMT_COMMIT=208219daff58f2a7438f6931cc2ddc358acf33ef
# Change STAMP's content whenever this script changes what it builds.
STAMP="openssl-$OPENSSL lz4-$LZ4_COMMIT asio-$ASIO_COMMIT fmt-$FMT_COMMIT api-$API"

OUT=$PWD/build/android
if [ -f "$OUT/stamp" ] && [ "$(cat "$OUT/stamp")" = "$STAMP" ]; then
	echo "build/android is up to date"
	exit 0
fi
rm -rf "$OUT"
mkdir -p "$OUT/include" "$OUT/src"
host=$(uname -s | tr '[:upper:]' '[:lower:]')-x86_64
BIN=$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$host/bin
[ -x "$BIN/clang" ] || { echo "no NDK compiler at $BIN" >&2; exit 1; }
jobs=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)

# checkout <url> <tag> <commit> <folder>: a tag's tree, refused when the
# tag no longer names the pinned commit.
checkout() {
	git clone -q --depth 1 --branch "$2" "$1" "$4"
	got=$(git -C "$4" rev-parse HEAD)
	[ "$got" = "$3" ] || { echo "$1 $2 is $got, expected $3" >&2; exit 1; }
}

cd "$OUT/src"
checkout https://github.com/chriskohlhoff/asio "$ASIO_TAG" "$ASIO_COMMIT" asio
cp -R "$(dirname "$(find asio -name asio.hpp | head -1)")"/. "$OUT/include/"
checkout https://github.com/fmtlib/fmt "$FMT_TAG" "$FMT_COMMIT" fmt
cp -R fmt/include/fmt "$OUT/include/"
checkout https://github.com/lz4/lz4 "$LZ4_TAG" "$LZ4_COMMIT" lz4
cp lz4/lib/lz4.h "$OUT/include/"
curl -fsSL -o openssl.tar.gz "https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL/openssl-$OPENSSL.tar.gz"
echo "$OPENSSL_SHA256  openssl.tar.gz" | sha256sum -c -

# ABI, compiler prefix, OpenSSL target
for t in "arm64-v8a aarch64-linux-android android-arm64" \
	"armeabi-v7a armv7a-linux-androideabi android-arm" \
	"x86_64 x86_64-linux-android android-x86_64"; do
	set -- $t
	abi=$1 triple=$2 target=$3
	mkdir -p "$OUT/$abi/lib"
	echo "== $abi: lz4"
	"$BIN/$triple$API-clang" -O2 -fPIC -c lz4/lib/lz4.c -o "$OUT/$abi/lz4.o"
	"$BIN/llvm-ar" rcs "$OUT/$abi/lib/liblz4.a" "$OUT/$abi/lz4.o"
	rm "$OUT/$abi/lz4.o"
	echo "== $abi: openssl"
	rm -rf "openssl-$OPENSSL"
	tar xzf openssl.tar.gz
	(
		cd "openssl-$OPENSSL"
		export ANDROID_NDK_ROOT=$ANDROID_NDK_HOME PATH="$BIN:$PATH"
		./Configure "$target" -D__ANDROID_API__=$API no-shared no-tests no-apps no-docs no-engine no-module \
			--prefix="$OUT/$abi" --libdir=lib >/dev/null
		make -j"$jobs" build_libs >/dev/null
		make install_dev >/dev/null
	)
	# The headers are the same for every ABI except one generated file
	# (configuration.h): keep them per ABI.
done
rm -rf "$OUT/src"
echo "$STAMP" > "$OUT/stamp"
ls -l "$OUT"/*/lib/*.a
