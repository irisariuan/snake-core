#!/bin/sh
# Builds the Mac helper with OpenVPN inside, for the app to carry:
#
#   sh scripts/build-mac-helper.sh [output file]     (default ./snaked)
#
# It also builds the command line tool "snake" and the openvpn program
# (scripts/build-mac-openvpn.sh; its build tools: brew install autoconf
# automake libtool pkg-config) in the same folder.
#
# The OpenVPN 3 library's dependencies come from Homebrew and are only
# needed to build:
#
#   brew install asio fmt lz4 openssl@3
#
# OpenSSL and LZ4 are linked in as static libraries, fmt and asio are
# header only, so the helper that comes out needs nothing from Homebrew
# and keeps working when Homebrew changes or is removed.
set -eu
cd "$(dirname "$0")/.."
out=${1:-snaked}
if [ ! -f third_party/openvpn3/client/ovpncli.cpp ]; then
	git submodule update --init third_party/openvpn3
fi
P=$(brew --prefix)
for f in "$P/opt/openssl@3/lib/libssl.a" "$P/opt/openssl@3/lib/libcrypto.a" "$P/opt/lz4/lib/liblz4.a" \
	"$P/opt/asio/include/asio.hpp" "$P/opt/fmt/include/fmt/format.h"; do
	if [ ! -e "$f" ]; then
		echo "missing $f: run  brew install asio fmt lz4 openssl@3" >&2
		exit 1
	fi
done
export CGO_ENABLED=1
export CGO_CXXFLAGS="-I$P/opt/openssl@3/include -I$P/opt/lz4/include -I$P/opt/asio/include -I$P/opt/fmt/include"
export CGO_LDFLAGS="$P/opt/openssl@3/lib/libssl.a $P/opt/openssl@3/lib/libcrypto.a $P/opt/lz4/lib/liblz4.a"
# The version the apps show. Set here, because Go leaves the commit out
# without a word in some setups (GOFLAGS=-buildvcs=false).
if ! version=${SNAKE_VERSION:-$(git describe --tags --always --dirty)}; then
	echo "git cannot tell the version: set SNAKE_VERSION=..." >&2
	exit 1
fi
ldflags="-X github.com/irisariuan/snake-core/internal/buildversion.Stamp=$version"
go build -tags "openvpn3 ovpnstatic" -ldflags "$ldflags" -o "$out" ./cmd/snaked
if otool -L "$out" | grep -q "$P"; then
	echo "the helper still needs a Homebrew library:" >&2
	otool -L "$out" >&2
	exit 1
fi
# The command line tool is plain Go and goes next to the helper.
go build -ldflags "$ldflags" -o "$(dirname "$out")/snake" ./cmd/snake
# The openvpn program for the helper's OpenVPN server, also next to it
# (the app carries it; snaked install copies it beside the helper).
# SKIP_OPENVPN=1 leaves it out.
if [ -z "${SKIP_OPENVPN:-}" ]; then
	sh scripts/build-mac-openvpn.sh "$(dirname "$out")/openvpn"
fi
echo "$out"
echo "version $version" >&2
echo "$(dirname "$out")/snake"
