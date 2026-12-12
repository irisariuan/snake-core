#!/bin/sh
# Builds the Mac helper with OpenVPN inside, for the app to carry:
#
#   sh scripts/build-mac-helper.sh [output file]     (default ./snaked)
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
go build -tags "openvpn3 ovpnstatic" -o "$out" ./cmd/snaked
if otool -L "$out" | grep -q "$P"; then
	echo "the helper still needs a Homebrew library:" >&2
	otool -L "$out" >&2
	exit 1
fi
echo "$out"
