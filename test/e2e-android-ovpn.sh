#!/bin/sh
# End-to-end test of the OpenVPN client as it is built for Android, on a
# running emulator (or a phone on adb): the core's OpenVPN code (the
# OpenVPN 3 library, OpenSSL and LZ4 built for Android) connects from
# inside Android to an OpenVPN server on this computer and sends data
# through the tunnel.
#
#   emulator: e2etool ovpn-echo  --UDP 10.0.2.2:1194-->  openvpn server here
#                                 (certificates, tls-crypt, user + password)
#             echo through the tunnel to 10.77.0.1:7000 (an echo server here)
#
# Needs: adb with one device, sudo, the openvpn and openssl programs,
# ANDROID_NDK_HOME, and scripts/build-android-deps.sh done before.
# It does not test the app or VpnService: only the tunnel code.
#
#   sh test/e2e-android-ovpn.sh [address of this computer as the device sees it]
set -eu
cd "$(dirname "$0")/.."
HOSTADDR=${1:-10.0.2.2} # the emulator's name for the computer it runs on
: "${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to the Android NDK folder}"
# The work folder holds the test's private keys. mktemp makes it 0700
# (only this user), the server reads it as root, and cleanup() removes it
# and the copy on the device however the script ends.
W=$(mktemp -d)
D=/data/local/tmp/snake-ovpn
SERVER= ECHO= PUSHED=
cleanup() {
	if [ -n "$SERVER" ]; then
		# Stop only this test's server, never other openvpn processes on the
		# computer: openvpn writes its own process ID to server.pid (before it
		# opens the tunnel) and only that ID is killed. All of it runs as root,
		# because root owns server.pid, and with /proc mounted hidepid this
		# user cannot see root's processes (sudo, $SERVER, included).
		# 1. Wait (up to 5 s) for the file if the script ends just after
		#    starting openvpn, unless sudo has already exited (Z: not yet
		#    collected by this shell).
		# 2. Kill the ID only if it still belongs to openvpn (not reused).
		# 3. Wait (up to 5 s) for it to exit, so port 1194 and snkovt1 are
		#    free for a rerun.
		sudo sh -c '
			pid=
			for i in $(seq 50); do
				pid=$(cat "$1/server.pid" 2>/dev/null) && [ -n "$pid" ] && break
				ps -o stat= -p "$2" | grep -qv Z || exit 0
				sleep 0.1
			done
			case "$pid" in "" | *[!0-9]*) exit 0 ;; esac
			[ "$(ps -o comm= -p "$pid")" = openvpn ] || exit 0
			kill "$pid"
			for i in $(seq 50); do [ "$(ps -o comm= -p "$pid")" = openvpn ] || break; sleep 0.1; done
		' sh "$W" "$SERVER" 2>/dev/null || true
	fi
	if [ -n "$ECHO" ]; then kill "$ECHO" 2>/dev/null || true; fi
	if [ -n "$PUSHED" ]; then adb shell rm -rf $D 2>/dev/null || true; fi
	cd /
	rm -rf "$W"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
abi=$(adb shell getprop ro.product.cpu.abi | tr -d '\r')
case "$abi" in
x86_64) goarch=amd64 triple=x86_64-linux-android ;;
arm64-v8a) goarch=arm64 triple=aarch64-linux-android ;;
*) echo "no build for the device's ABI $abi" >&2; exit 1 ;;
esac
NDKBIN=$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$(uname -s | tr '[:upper:]' '[:lower:]')-x86_64/bin
echo "== building the test tool for Android $abi"
CC="$NDKBIN/${triple}31-clang" CXX="$NDKBIN/${triple}31-clang++" GOOS=android GOARCH=$goarch CGO_ENABLED=1 \
	go build -tags "openvpn3 ovpnstatic" -o "$W/e2etool-android" ./internal/e2etool
go build -o "$W/e2etool" ./internal/e2etool

cd "$W"
# The certificates start a day in the past. They are made here seconds
# before the device checks them, and the device's clock can be behind
# this computer's (an emulator's clock is set at boot): a certificate
# that starts "now" was then "not yet valid at depth 1" on the device
# (CI, 2026-12-17). `openssl req -x509` and `openssl x509 -req` of
# OpenSSL 3.0 (Ubuntu 24.04) can only start a certificate now, so all
# three are issued with `openssl ca`, which takes -startdate.
echo "== clocks: this computer $(date -u +%s), device $(adb shell date -u +%s | tr -d '\r') (seconds since 1970)"
start=$(date -u -d '1 day ago' +%y%m%d%H%M%SZ)
end=$(date -u -d '2 days' +%y%m%d%H%M%SZ)
cat > ca.cnf <<'C'
[ca]
default_ca = test
[test]
database = index.txt
new_certs_dir = .
serial = serial
default_md = sha256
policy = any
unique_subject = no
[any]
commonName = supplied
C
: > index.txt
echo 01 > serial
issue() { # name, extensions, then -selfsign or -cert ca.crt
	n=$1 ext=$2
	shift 2
	openssl ca -batch -notext -config ca.cnf -keyfile ca.key -startdate "$start" -enddate "$end" \
		-extfile "$ext" -in "$n.csr" -out "$n.crt" "$@" > ca.log 2>&1 || { cat ca.log >&2; exit 1; }
}
key() { openssl ecparam -name prime256v1 -genkey -noout -out "$1" 2>/dev/null; }
key ca.key
openssl req -new -key ca.key -subj "/CN=test ca" -out ca.csr
printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n' > ca.ext
issue ca ca.ext -selfsign
printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' > server.ext
printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n' > client.ext
for n in server client; do
	key $n.key
	openssl req -new -key $n.key -subj "/CN=$n" -out $n.csr
	issue $n $n.ext -cert ca.crt
done
openssl verify -CAfile ca.crt server.crt client.crt
openvpn --genkey tls-crypt tc.key
cat > verify.sh <<'V'
#!/bin/sh
[ "$(sed -n 1p "$1")" = alice ] && [ "$(sed -n 2p "$1")" = secret ]
V
chmod 755 verify.sh
cat > server.conf <<S
dev snkovt1
dev-type tun
proto udp
port 1194
server 10.77.0.0 255.255.255.0
topology subnet
ca $W/ca.crt
cert $W/server.crt
key $W/server.key
dh none
tls-crypt $W/tc.key
script-security 2
auth-user-pass-verify $W/verify.sh via-file
verify-client-cert require
keepalive 2 10
verb 3
S
sudo openvpn --config server.conf --writepid "$W/server.pid" > ovpn-server.log 2>&1 &
SERVER=$! # sudo's process ID
for i in $(seq 100); do ip addr show snkovt1 2>/dev/null | grep -q 10.77.0.1 && break; sleep 0.1; done
ip addr show snkovt1 | grep -q 10.77.0.1 || { echo "the OpenVPN server did not start"; cat ovpn-server.log; exit 1; }
./e2etool echo 10.77.0.1:7000 > echo.log 2>&1 &
ECHO=$!
for i in $(seq 50); do grep -q ready echo.log 2>/dev/null && break; sleep 0.1; done

{
	printf 'client\ndev tun\nproto udp\nremote %s 1194\nnobind\nremote-cert-tls server\nauth-user-pass\nverb 3\n' "$HOSTADDR"
	echo "<ca>"; cat ca.crt; echo "</ca>"
	echo "<cert>"; cat client.crt; echo "</cert>"
	echo "<key>"; cat client.key; echo "</key>"
	echo "<tls-crypt>"; cat tc.key; echo "</tls-crypt>"
} > client.ovpn

PUSHED=1
adb shell "rm -rf $D && mkdir -p -m 700 $D"
adb push e2etool-android $D/e2etool >/dev/null
adb push client.ovpn $D/client.ovpn >/dev/null
adb shell chmod 755 $D/e2etool

fail=0
check() { # name, got, want
	if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got '$2', want '$3'"; fail=1; fi
}
echo "== Android $(adb shell getprop ro.build.version.release | tr -d '\r'), $abi"
adb shell "$D/e2etool ovpn-echo $D/client.ovpn alice secret 10.77.0.1:7000" > right.log 2>&1 || true
cat right.log
check "the tunnel connects from Android" "$(grep -c '^connected' right.log)" 1
check "200 kB echoed through the tunnel" "$(grep -c '^echo ok 200000 bytes' right.log)" 1
adb shell "$D/e2etool ovpn-echo $D/client.ovpn alice wrong 10.77.0.1:7000" > wrong.log 2>&1 || true
tail -5 wrong.log
check "a wrong password does not connect" "$(grep -c '^connected' wrong.log)" 0
if [ $fail != 0 ]; then
	echo "---- server log"
	tail -40 ovpn-server.log
fi
exit $fail
