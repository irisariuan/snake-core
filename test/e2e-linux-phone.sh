#!/bin/sh
# End-to-end test of the core as a phone app runs it (package mobile):
# the app makes the virtual interface and gives the core only its file
# descriptor, protects sockets one by one, names the app behind each
# connection and tells the real network's resolvers. Apps are given the
# resolver address inside the interface (198.18.0.2).
# Needs root, iproute2 and /dev/net/tun. Run: sh test/e2e-linux-phone.sh
#
#   client namespace (the stand-in app, the test programs)  10.0.0.2
#        | veth
#   server namespace: TCP, DNS and a WireGuard server on 10.0.0.1,
#                     10.9.0.1 inside the tunnel
set -eu
cd "$(dirname "$0")/.."
BIN=$(mktemp -d)
go build -o "$BIN/e2etool" ./internal/e2etool
if [ "${1:-}" != "inside" ]; then
	exec unshare -n -m sh "$0" inside "$BIN"
fi
BIN=$2
T="$BIN/e2etool"
mount -t tmpfs tmpfs /run 2>/dev/null || true
mkdir -p /run/netns
ip link set lo up
ip netns add srv
ip link add c0 type veth peer name s0
ip link set s0 netns srv
ip addr add 10.0.0.2/24 dev c0
ip link set c0 up
ip route add default via 10.0.0.1
ip netns exec srv ip link set lo up
ip netns exec srv ip addr add 10.0.0.1/24 dev s0
ip netns exec srv ip link set s0 up

KEYS=$($T keys)
SPRIV=$(echo "$KEYS" | sed -n 1p | cut -d' ' -f1); SPUB=$(echo "$KEYS" | sed -n 1p | cut -d' ' -f2)
CPRIV=$(echo "$KEYS" | sed -n 2p | cut -d' ' -f1); CPUB=$(echo "$KEYS" | sed -n 2p | cut -d' ' -f2)
ip netns exec srv "$T" serve 10.0.0.1 "$SPRIV" "$CPUB" > "$BIN/server.log" 2>&1 &
SRV=$!
for i in $(seq 50); do grep -q ready "$BIN/server.log" && break; sleep 0.1; done
# A snakey server too: the core must protect the library's sockets one
# by one, as on a phone.
: > "$BIN/pins"
ip netns exec srv "$T" snakey "$BIN/pins" 10.0.0.1 > "$BIN/snakey.log" 2>&1 &
SNKY=$!
for i in $(seq 50); do grep -q ready "$BIN/snakey.log" && break; sleep 0.1; done

mkdir "$BIN/data"
cat > "$BIN/data/client.json" <<EOT
{"version":1,"mode":"isolated",
 "tunnels":[{"id":"home","name":"Home","type":"wireguard","enabled":true,
   "conf":"[Interface]\nPrivateKey = $CPRIV\nAddress = 10.9.0.2/32\nDNS = 10.9.0.1\n[Peer]\nPublicKey = $SPUB\nAllowedIPs = 0.0.0.0/0\nEndpoint = wg.test:51820\n"}],
 "policies":[
  {"id":1,"name":"by address","enabled":true,"tunnels":["home"],"cidrs":["10.9.0.0/24"]},
  {"id":2,"name":"by name","enabled":true,"tunnels":["home"],"domains":["tunnel.test"]},
  {"id":3,"name":"blocked","enabled":true,"action":"block","domains":["blocked.test"]}],
 "rule_lists":[]}
EOT

fail=0
check() { # name, got, want
	if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got '$2', want '$3'"; fail=1; fi
}
DNS=198.18.0.2

check "before: direct" "$($T get 10.0.0.1:8080)" "direct 10.0.0.2"

"$T" phone "$BIN/data" "$BIN/snake.sock" 10.0.0.1 "10.0.0.1" com.test.browser > "$BIN/phone.log" 2>&1 &
APP=$!
for i in $(seq 80); do [ -S "$BIN/snake.sock" ] && break; sleep 0.1; done
api() { curl -s --unix-socket "$BIN/snake.sock" "$@"; }
# Routing starts at once and the tunnels connect in the background:
# wait until none is still starting.
for i in $(seq 300); do S=$(api http://snake/v1/status); echo "$S" | grep -q '"version"' && ! echo "$S" | grep -q '"error":"starting"' && break; sleep 0.1; done

check "direct, through the core" "$($T get 10.0.0.1:8080)" "direct 10.0.0.2"
check "policy address, through the tunnel" "$($T get 10.9.0.1:80 | cut -d: -f1)" "tunnel 10.9.0.2"
check "lookup at the resolver inside the interface" "$($T lookup $DNS direct.test)" "10.0.0.1"
check "lookup of a policy name" "$($T lookup $DNS tunnel.test)" "10.9.0.1"
check "that lookup went through the tunnel" "$(grep -c 'dns-via-tunnel tunnel.test' "$BIN/server.log")" "1"
check "blocked name still resolves" "$($T lookup $DNS blocked.test)" "10.0.0.1"
check "blocked destination is refused" "$($T get 10.0.0.1:8080 | grep -c 'connection refused')" "1"
$T lookup $DNS direct.test >/dev/null
check "same address under an allowed name" "$($T get 10.0.0.1:8080)" "direct 10.0.0.2"
check "nothing else lives at the resolver's address" "$($T get $DNS:853 | grep -c 'ERROR')" "1"

STATUS=$(api http://snake/v1/status)
check "status: routing" "$(echo "$STATUS" | grep -c '"running":true,')" "1"
check "status: tunnel running (its server was looked up by name)" "$(echo "$STATUS" | grep -c '"type":"wireguard","running":true')" "1"
check "status: handshake seen" "$(echo "$STATUS" | grep -c 'last_handshake')" "1"
check "records name the app the host told" "$(api http://snake/v1/records | grep -c '"id":"com.test.browser"')" "1"

# A snakey tunnel, the way the app adds one.
check "the core says it runs snakey tunnels" "$(api http://snake/v1/status | grep -c '"snakey":true')" "1"
PIN=$($T snakey-add "$BIN/snake.sock" "$(sed -n 's/^invite //p' "$BIN/snakey.log")")
check "snakey: a device key was made" "$(echo "$PIN" | grep -c ERROR)" "0"
echo "$PIN" > "$BIN/pins"
SK=""
for i in $(seq 45); do
	SK=$($T get 10.99.0.1:80 || true)
	[ "$SK" = "snakey 10.99.0.2" ] && break
	sleep 1
done
check "snakey: connects and carries the policy" "$SK" "snakey 10.99.0.2"
check "snakey's own packets stay outside the capture" "$(api http://snake/v1/records | grep -o '"dst":"10.0.0.1:[0-9]*"' | grep -vc ':8080"\|:53"\|:51820"' || true)" "0"

# An app rule, saved while routing.
api http://snake/v1/config | sed 's/"policies":\[/"policies":[{"id":99,"name":"app","enabled":true,"action":"block","apps":["id:com.test.browser"]},/' > "$BIN/new.json"
check "configuration saved while routing" "$(api -X PUT --data-binary "@$BIN/new.json" http://snake/v1/config | grep -c '"running":true,')" "1"
check "the app's connections are refused" "$($T get 10.0.0.1:8080 | grep -c 'connection refused')" "1"

# The switch off: no interface, the API still answers from the file.
check "switched off" "$(api -X POST http://snake/stop)" "stopped"
check "off: direct, no core" "$($T get 10.0.0.1:8080)" "direct 10.0.0.2"
check "off: rules removed" "$(ip rule | grep -c 29550)" "0"
check "off: status says so" "$(api http://snake/v1/status | grep -c '"running":false,')" "1"
check "off: the configuration is there" "$(api http://snake/v1/config | grep -c '"name":"app"')" "1"
sed 's/{"id":99,[^}]*},//' "$BIN/new.json" > "$BIN/old.json"
check "off: configuration saved" "$(api -X PUT --data-binary "@$BIN/old.json" http://snake/v1/config | grep -c '"running":false,')" "1"
check "off: bad configuration refused" "$(api -X PUT -d '{"mode":"nonsense"}' http://snake/v1/config | grep -c error)" "1"
check "switched on again" "$(api -X POST http://snake/start)" "started"
check "on again: the app rule is gone" "$($T get 10.0.0.1:8080)" "direct 10.0.0.2"
check "on again: through the tunnel" "$($T get 10.9.0.1:80 | cut -d: -f1)" "tunnel 10.9.0.2"

kill $APP; wait $APP 2>/dev/null || true
check "after the app ends: direct again" "$($T get 10.0.0.1:8080)" "direct 10.0.0.2"
kill $SRV $SNKY 2>/dev/null || true
if [ $fail -ne 0 ]; then echo "--- app log"; cat "$BIN/phone.log"; echo "--- server log"; cat "$BIN/server.log"; fi
exit $fail
