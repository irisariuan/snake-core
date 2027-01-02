#!/bin/sh
# Builds the core for the iPhone app: Mobile.xcframework (package
# mobile, for iPhone, iPad and the Simulator), with gomobile.
#
#   sh scripts/build-ios-core.sh [output folder]
#
# Put the result in snake-app/ios/Kit/Frameworks/ (the app's
# ios/scripts/build-core.sh does both steps). Needs a Mac with Xcode
# and Go. The ios job here builds the app with it from snake-app's branch of
# the same name, else from its main: the only job that compiles ios/App.
#
# OpenVPN is inside (the OpenVPN 3 library with OpenSSL and LZ4 linked
# in statically; scripts/build-ios-deps.sh builds those first, which
# needs  brew install asio fmt  and a few minutes the first time). The
# Simulator part is then for Macs with Apple chips only. With
# SNAKE_NO_OPENVPN=1 the core is built without OpenVPN, which is quick
# and needs nothing but Go and Xcode.
set -eu
cd "$(dirname "$0")/.."
out=${1:-build}
mkdir -p "$out"
out=$(cd "$out" && pwd)
# gomobile and gobind in the version go.mod names (mobile/tools.go).
bin=$(mktemp -d)
GOBIN="$bin" go install golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind
PATH="$bin:$PATH"
export PATH
version=$(git describe --tags --always --dirty 2>/dev/null || echo dev)
ldflags="-s -w -X github.com/irisariuan/snake-core/daemon.Version=$version"
rm -rf "$out/Mobile.xcframework"
if [ "${SNAKE_NO_OPENVPN:-}" = 1 ]; then
	gomobile bind -target ios,iossimulator -iosversion 26.0 -ldflags "$ldflags" \
		-o "$out/Mobile.xcframework" ./mobile
else
	if [ ! -f third_party/openvpn3/client/ovpncli.cpp ]; then
		git submodule update --init third_party/openvpn3
	fi
	sh scripts/build-ios-deps.sh
	# gomobile sets the compiler flags of each target itself, so the
	# libraries are found through the package's own flags, which name
	# build/ios-deps/current: one target per run, then both results
	# are put into one framework.
	parts=$(mktemp -d)
	frameworks=
	for target in ios iossimulator; do
		rm -f build/ios-deps/current
		ln -s "$target" build/ios-deps/current
		# The package's objects are cached by flags, not by what the
		# link points at.
		go clean -cache
		gomobile bind -target "$target/arm64" -iosversion 26.0 -tags openvpn3,ovpnstatic \
			-ldflags "$ldflags" -o "$parts/$target/Mobile.xcframework" ./mobile
		f=$(find "$parts/$target/Mobile.xcframework" -maxdepth 2 -name Mobile.framework | head -1)
		test -n "$f"
		# gomobile's framework is a static library: what the OpenVPN
		# library needs is put inside it, and its module map names the
		# system parts, so the app links without settings of its own.
		lib=build/ios-deps/$target/lib
		xcrun libtool -static -o "$f/Mobile.all" "$f/Mobile" "$lib/libssl.a" "$lib/libcrypto.a" "$lib/liblz4.a" 2> "$parts/libtool.log" \
			|| { cat "$parts/libtool.log" >&2; exit 1; }
		mv "$f/Mobile.all" "$f/Mobile"
		map=$f/Modules/module.modulemap
		test -f "$map"
		sed -i '' '$d' "$map"
		cat >> "$map" <<'MAP'
    link "c++"
    link framework "CoreFoundation"
    link framework "Foundation"
    link framework "Security"
    link framework "SystemConfiguration"
    link framework "UIKit"
}
MAP
		cat "$map"
		frameworks="$frameworks -framework $f"
	done
	rm -f build/ios-deps/current
	# shellcheck disable=SC2086
	xcodebuild -create-xcframework $frameworks -output "$out/Mobile.xcframework"
	rm -rf "$parts"
fi
rm -rf "$bin"
echo "$out/Mobile.xcframework"
