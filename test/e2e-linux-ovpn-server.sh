#!/bin/sh
# End-to-end test of the helper's OpenVPN server on Linux, with a real
# openvpn client on the other side of a network, and of who may reach
# that client: this computer, not the devices of its servers. Needs root, iproute2,
# /dev/net/tun and the openvpn program. Run: sh test/e2e-linux-ovpn-server.sh
#
#   client namespace (snaked with its OpenVPN and WireGuard servers)  10.0.0.2
#        | veth
#   dev namespace 10.0.0.1: an OpenVPN client with a service of its own,
#        and a WireGuard client
#   tv namespace 192.168.7.2: a device with this computer as its gateway
set -eu
cd "$(dirname "$0")/.."
if [ "${1:-}" != "inside" ]; then
	BIN=$(mktemp -d)
	go build -o "$BIN/snaked" ./cmd/snaked
	go build -o "$BIN/snake" ./cmd/snake
	go build -o "$BIN/e2etool" ./internal/e2etool
	exec unshare -n -m sh "$0" inside "$BIN"
fi
BIN=$2
T="$BIN/e2etool"
mount -t tmpfs tmpfs /run
mkdir -p /run/netns
ip link set lo up
ip netns add dev
ip link add c0 type veth peer name d0
ip link set d0 netns dev
ip addr add 10.0.0.2/24 dev c0
ip addr add 10.0.0.3/24 dev c0
ip link set c0 up
ip route add default via 10.0.0.1
ip netns exec dev ip link set lo up
ip netns exec dev ip addr add 10.0.0.1/24 dev d0
ip netns exec dev ip link set d0 up
DEV="ip netns exec dev"

fail=0
check() { # name, got, want
	if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got '$2', want '$3'"; fail=1; fi
}
echo '{"version":1,"mode":"isolated","tunnels":[],"policies":[],"rule_lists":[]}' > "$BIN/client.json"
"$BIN/snaked" -config "$BIN/client.json" -socket "$BIN/snake.sock" > "$BIN/snaked.log" 2>&1 &
SNK=$!
api() { curl -s --unix-socket "$BIN/snake.sock" "$@"; }
for i in $(seq 100); do api http://snake/v1/status | grep -q '"version"' && break; sleep 0.1; done
api -X PUT -d '{"on":false,"openvpn":{"on":true},"wireguard":{"on":true}}' http://snake/v1/server > "$BIN/server.json"
SNAKE="$BIN/snake -socket $BIN/snake.sock"
$SNAKE server openvpn add Laptop -host 10.0.0.2 -o "$BIN/laptop.ovpn" > /dev/null
# The second address: the answers must come from there too.
$SNAKE server openvpn add Second -host 10.0.0.3 -o "$BIN/second.ovpn" > /dev/null
$SNAKE server wireguard add Tab -host 10.0.0.2 -o "$BIN/tab.conf" > /dev/null
for i in $(seq 100); do ip addr show snakeovpn 2>/dev/null | grep -q 'inet ' && break; sleep 0.1; done
# Only its interface: the routes it is pushed are not this test's.
$DEV openvpn --config "$BIN/laptop.ovpn" --dev-type tun --dev laptop0 --route-nopull --pull-filter ignore ifconfig-ipv6 > "$BIN/openvpn.log" 2>&1 &
OVPN=$!
for i in $(seq 200); do $DEV ip addr show laptop0 2>/dev/null | grep -q 'inet ' && break; sleep 0.1; done
A=$($DEV ip -4 -o addr show laptop0 | sed 's/.*inet \([0-9.]*\).*/\1/')
$DEV "$T" hello "$A:8080" &
HELLO=$!
$DEV "$T" hello 10.0.0.1:8080 &
HELLO2=$!
$DEV openvpn --config "$BIN/second.ovpn" --dev-type tun --dev second0 --route-nopull --pull-filter ignore ifconfig-ipv6 > "$BIN/second.log" 2>&1 &
OVPN2=$!
for i in $(seq 100); do $DEV ip addr show second0 2>/dev/null | grep -q 'inet ' && break; sleep 0.1; done
check "a client connects to the computer's second address" "$($DEV ip -4 -o addr show second0 2>/dev/null | wc -l)" "1"
kill $OVPN2
sleep 0.3
check "this computer reaches the OpenVPN client" "$($T get "$A:8080")" "hello"
WG=$($DEV "$T" wg "$BIN/tab.conf" "$A:8080" 10.0.0.1:8080)
check "a WireGuard client does not" "$(echo "$WG" | sed -n 1p | cut -d' ' -f1)" "ERROR"
check "a WireGuard client reaches what it may" "$(echo "$WG" | sed -n 2p)" "hello"
ip netns add tv
ip link add g0 type veth peer name t0
ip link set t0 netns tv
ip addr add 192.168.7.1/24 dev g0
ip link set g0 up
ip netns exec tv ip addr add 192.168.7.2/24 dev t0
ip netns exec tv ip link set t0 up
ip netns exec tv ip route add default via 192.168.7.1
api -X PUT -d '{"on":false,"openvpn":{"on":true},"wireguard":{"on":true},"gateway":{"on":true,"interface":"g0"}}' http://snake/v1/server > /dev/null
check "a gateway device reaches what it may" "$(ip netns exec tv "$T" get 10.0.0.1:8080)" "hello"
check "but not the OpenVPN client" "$(ip netns exec tv "$T" get "$A:8080" | cut -d' ' -f1)" "ERROR"
# openvpn starts again when a client is removed: a device that keeps
# trying does not slip through meanwhile.
$SNAKE server openvpn add Old -host 10.0.0.2 -o "$BIN/old.ovpn" > /dev/null
WAS=$(ip netns exec tv "$T" get 10.0.0.1:8080)
( for i in $(seq 150); do timeout 3 ip netns exec tv "$T" get "$A:8080" & sleep 0.05; done; wait ) > "$BIN/tries" 2>/dev/null &
TRIES=$!
sleep 0.5
$SNAKE server remove Old > /dev/null
wait $TRIES
check "nor while openvpn starts again" "$WAS $(grep -c hello "$BIN/tries")" "hello 0"
for i in $(seq 200); do [ "$($T get "$A:8080" 2>/dev/null)" = hello ] && break; sleep 0.1; done
check "this computer reaches it again" "$($T get "$A:8080")" "hello"
kill $OVPN $HELLO $HELLO2 $SNK 2>/dev/null || true
wait $SNK 2>/dev/null || true
if [ $fail -ne 0 ]; then cat "$BIN/server.json" "$BIN/snaked.log" "$BIN/openvpn.log"; fi
exit $fail
