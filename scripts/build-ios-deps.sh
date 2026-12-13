#!/bin/sh
# Builds what the OpenVPN 3 library needs on the iPhone, as static
# libraries: OpenSSL and LZ4, once for real devices and once for the
# Simulator (both arm64), and collects the headers of asio and fmt
# (header only, from Homebrew: brew install asio fmt).
#
#   sh scripts/build-ios-deps.sh
#
# Result: build/ios-deps/{ios,iossimulator}/{include,lib}. A finished
# target is not built again (delete the folder to force it). Needs a
# Mac with Xcode. OpenSSL takes a few minutes per target.
#
# Licences: OpenSSL Apache-2.0, LZ4 library BSD 2-Clause, asio Boost
# Software License 1.0, fmt MIT, OpenVPN 3 MPL-2.0 (or AGPL-3.0).
set -eu
cd "$(dirname "$0")/.."
OPENSSL=3.6.5
OPENSSL_SHA=a2157c2830efdec3788939b00c9b0638306d3f0bbb76dc4832ee503bb397df98
LZ4=1.11.1
LZ4_SHA=683fed08a844ad012196381e40badf80c0bbe4962959761416d41c9e67d77ec7
MIN=26.0
root=$PWD/build/ios-deps
src=$root/src
mkdir -p "$src"
P=$(brew --prefix)
for f in "$P/opt/asio/include/asio.hpp" "$P/opt/fmt/include/fmt/format.h"; do
	if [ ! -e "$f" ]; then
		echo "missing $f: run  brew install asio fmt" >&2
		exit 1
	fi
done
fetch() { # url file sha256
	if [ ! -f "$src/$2" ]; then
		curl -fsSL -o "$src/$2.part" "$1"
		mv "$src/$2.part" "$src/$2"
	fi
	got=$(shasum -a 256 "$src/$2" | cut -d' ' -f1)
	if [ "$got" != "$3" ]; then
		echo "$2: checksum $got, expected $3" >&2
		rm -f "$src/$2"
		exit 1
	fi
}
fetch "https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL/openssl-$OPENSSL.tar.gz" "openssl-$OPENSSL.tar.gz" "$OPENSSL_SHA"
fetch "https://github.com/lz4/lz4/releases/download/v$LZ4/lz4-$LZ4.tar.gz" "lz4-$LZ4.tar.gz" "$LZ4_SHA"
stamp="openssl $OPENSSL lz4 $LZ4 min $MIN"
build() { # folder, OpenSSL target, SDK, minimum version flag
	dst=$root/$1
	if [ "$(cat "$dst/.done" 2>/dev/null)" = "$stamp" ]; then
		echo "$1: already built"
		return
	fi
	rm -rf "$dst" "$src/work-$1"
	mkdir -p "$dst/include" "$dst/lib" "$src/work-$1"
	echo "$1: OpenSSL $OPENSSL"
	tar xzf "$src/openssl-$OPENSSL.tar.gz" -C "$src/work-$1"
	(
		cd "$src/work-$1/openssl-$OPENSSL"
		./Configure "$2" no-shared no-tests no-engine "$4" --prefix="$dst" > configure.log
		if ! make -j"$(sysctl -n hw.ncpu)" build_libs > make.log 2>&1; then
			tail -40 make.log >&2
			exit 1
		fi
		make install_dev > install.log 2>&1
	)
	echo "$1: LZ4 $LZ4"
	tar xzf "$src/lz4-$LZ4.tar.gz" -C "$src/work-$1"
	(
		cd "$src/work-$1/lz4-$LZ4/lib"
		xcrun -sdk "$3" cc -arch arm64 "$4" -O2 -c lz4.c -o lz4.o
		xcrun -sdk "$3" ar rcs "$dst/lib/liblz4.a" lz4.o
		cp lz4.h "$dst/include/"
	)
	cp -R "$P/opt/asio/include/." "$dst/include/"
	cp -R "$P/opt/fmt/include/fmt" "$dst/include/"
	rm -rf "$src/work-$1"
	for f in lib/libssl.a lib/libcrypto.a lib/liblz4.a include/openssl/ssl.h include/asio.hpp include/fmt/format.h; do
		test -e "$dst/$f"
	done
	echo "$stamp" > "$dst/.done"
}
build ios ios64-xcrun iphoneos "-mios-version-min=$MIN"
build iossimulator iossimulator-arm64-xcrun iphonesimulator "-mios-simulator-version-min=$MIN"
echo "$root"
