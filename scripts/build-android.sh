#!/bin/sh
# Builds the core as an Android library (package mobile, bound for
# Kotlin by gomobile): snakecore.aar, which the Android app in snake-app
# expects at android/app/libs/snakecore.aar.
#
#   sh scripts/build-android.sh [out.aar]
#
# Needs Go, a JDK, the Android SDK (ANDROID_HOME) with a platform, and
# the Android NDK (ANDROID_NDK_HOME). WireGuard only: the OpenVPN
# library is not built for Android yet.
set -eu
cd "$(dirname "$0")/.."
OUT=${1:-$PWD/snakecore.aar}
: "${ANDROID_HOME:?set ANDROID_HOME to the Android SDK folder}"
: "${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to the Android NDK folder}"
# gomobile and gobind at the version go.mod names (mobile/tools.go).
BIN=$(mktemp -d)
GOBIN=$BIN go install golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind
PATH=$BIN:$PATH
VERSION=$(git describe --tags --always --dirty 2>/dev/null || echo dev)
# minSdk of the app is 31 (Android 12). Phones with 16 KB memory pages
# (Android 15 and later) only load libraries aligned to 16 KB.
gomobile bind \
	-target=android/arm64,android/arm,android/amd64 \
	-androidapi 31 \
	-javapkg com.ariuan.snake.core \
	-trimpath \
	-ldflags "-s -w -X github.com/irisariuan/snake-core/daemon.Version=$VERSION -extldflags=-Wl,-z,max-page-size=16384" \
	-o "$OUT" ./mobile
rm -rf "$BIN"
ls -l "$OUT"
