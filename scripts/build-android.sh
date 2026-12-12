#!/bin/sh
# Builds the core as an Android library (package mobile, bound for
# Kotlin by gomobile): snakecore.aar, which the Android app in snake-app
# expects at android/app/libs/snakecore.aar.
#
#   sh scripts/build-android.sh [out.aar]
#
# Needs Go, a JDK, the Android SDK (ANDROID_HOME) with a platform, and
# the Android NDK (ANDROID_NDK_HOME). OpenVPN is inside: its library's
# dependencies are built first (scripts/build-android-deps.sh, a few
# minutes the first time; needs perl and make). SNAKE_OPENVPN=0 builds
# without OpenVPN (WireGuard only), with nothing else to build.
set -eu
cd "$(dirname "$0")/.."
OUT=${1:-$PWD/snakecore.aar}
: "${ANDROID_HOME:?set ANDROID_HOME to the Android SDK folder}"
: "${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to the Android NDK folder}"
# gomobile and gobind at the version go.mod names (mobile/tools.go).
BIN=$(mktemp -d)
GOBIN=$BIN go install golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind
PATH=$BIN:$PATH
TAGS=
if [ "${SNAKE_OPENVPN:-1}" != 0 ]; then
	if [ ! -f third_party/openvpn3/client/ovpncli.cpp ]; then
		git submodule update --init third_party/openvpn3
	fi
	sh scripts/build-android-deps.sh
	TAGS="openvpn3 ovpnstatic"
fi
VERSION=$(git describe --tags --always --dirty 2>/dev/null || echo dev)
# minSdk of the app is 31 (Android 12). Phones with 16 KB memory pages
# (Android 15 and later) only load libraries aligned to 16 KB.
gomobile bind \
	-target=android/arm64,android/arm,android/amd64 \
	-androidapi 31 \
	-javapkg com.ariuan.snake.core \
	-tags "$TAGS" \
	-trimpath \
	-ldflags "-s -w -X github.com/irisariuan/snake-core/daemon.Version=$VERSION -extldflags=-Wl,-z,max-page-size=16384" \
	-o "$OUT" ./mobile
rm -rf "$BIN"
ls -l "$OUT"
