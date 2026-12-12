#!/bin/sh
# Builds the core for the iPhone app: Mobile.xcframework (package
# mobile, for iPhone, iPad and the Simulator), with gomobile.
#
#   sh scripts/build-ios-core.sh [output folder]
#
# Put the result in snake-app/ios/Kit/Frameworks/ (the app's
# ios/scripts/build-core.sh does both steps). Needs a Mac with Xcode
# and Go.
#
# OpenVPN is not inside yet: the OpenVPN 3 library and OpenSSL have to
# be built for iOS first. An OpenVPN tunnel reports that on the iPhone.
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
rm -rf "$out/Mobile.xcframework"
gomobile bind -target ios,iossimulator -iosversion 26.0 \
	-ldflags "-s -w -X github.com/irisariuan/snake-core/daemon.Version=$version" \
	-o "$out/Mobile.xcframework" ./mobile
rm -rf "$bin"
echo "$out/Mobile.xcframework"
