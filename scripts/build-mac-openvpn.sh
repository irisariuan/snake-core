#!/bin/sh
# Builds the openvpn program (OpenVPN 2, GPLv2) for the Mac helper's
# OpenVPN server, to go next to the helper:
#
#   sh scripts/build-mac-openvpn.sh [output file]     (default ./openvpn)
#
# From OpenVPN's own repository at a pinned release. OpenSSL is linked in
# as a static library, so the program needs nothing from Homebrew to run.
# Build tools from Homebrew, only needed to build:
#
#   brew install autoconf automake libtool pkg-config openssl@3
#
# The server uses no compression and no plug-ins: they are left out.
# OPENSSL_INC and OPENSSL_LIB name another OpenSSL (a folder with
# libssl.a and libcrypto.a), e.g. to try this script on Linux.
set -eu
cd "$(dirname "$0")/.."
out=${1:-openvpn}
case "$out" in /*) ;; *) out="$(pwd)/$out" ;; esac
tag=v2.7.10
commit=fa51f369c51806271a75be813169e368dc13885d
if [ -z "${OPENSSL_LIB:-}" ]; then
	P=$(brew --prefix)
	OPENSSL_INC="$P/opt/openssl@3/include"
	OPENSSL_LIB="$P/opt/openssl@3/lib"
fi
for f in "$OPENSSL_LIB/libssl.a" "$OPENSSL_LIB/libcrypto.a" "$OPENSSL_INC/openssl/ssl.h"; do
	[ -e "$f" ] || { echo "missing $f: run  brew install openssl@3" >&2; exit 1; }
done
for t in autoreconf libtoolize pkg-config make; do
	command -v "$t" >/dev/null 2>&1 || command -v "g$t" >/dev/null 2>&1 || {
		echo "missing $t: run  brew install autoconf automake libtool pkg-config" >&2; exit 1; }
done
# The Mac app's oldest macOS.
export MACOSX_DEPLOYMENT_TARGET=26.0
# A new source tree each time: nothing left by an earlier build (or by
# anyone else in /tmp) goes into the program.
work=$(mktemp -d "${TMPDIR:-/tmp}/snake-openvpn.XXXXXX")
trap 'rm -rf "$work"' EXIT
src="$work/openvpn"
git clone --quiet --depth 1 --branch "$tag" https://github.com/OpenVPN/openvpn.git "$src"
[ "$(git -C "$src" rev-parse HEAD)" = "$commit" ] || { echo "$src is not openvpn $tag" >&2; exit 1; }
cd "$src"
autoreconf -fi >/dev/null
# The tools openvpn runs as root are the system's own (configure would
# take the first on the build machine's PATH), and no dns-updown script
# from the install prefix runs by default.
extra="--disable-dns-updown-by-default"
case "$(uname)" in
Linux) extra="$extra --disable-dco" ;;
Darwin) extra="$extra IFCONFIG=/sbin/ifconfig ROUTE=/sbin/route" ;;
esac
./configure --quiet --disable-lzo --disable-lz4 --disable-plugins --disable-debug $extra \
	OPENSSL_CFLAGS="-I$OPENSSL_INC" \
	OPENSSL_LIBS="$OPENSSL_LIB/libssl.a $OPENSSL_LIB/libcrypto.a" >/dev/null
make -j"$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)" >/dev/null
cp src/openvpn/openvpn "$out"
chmod 755 "$out"
if [ "$(uname)" = Darwin ] && otool -L "$out" | grep -q "${P:-/nonexistent}"; then
	echo "openvpn still needs a Homebrew library:" >&2
	otool -L "$out" >&2
	exit 1
fi
"$out" --version | head -1
echo "$out"
