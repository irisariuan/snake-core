#!/bin/sh
# End-to-end test of connected mode on Linux: the helper finds its home
# router, checks its key, and hands connections to it, first with a DSCP
# value on the packets, then (the router "cannot see" the value) by
# registering them. Needs root, iproute2, iptables and /dev/net/tun.
# Run: sh test/e2e-linux-home.sh
#
#   client namespace (snaked, the test programs)  10.0.0.2
#        | veth
#   server namespace 10.0.0.1: a stand-in for the router's snake API on
#                    port 8444, a TCP server on 8080
set -eu
cd "$(dirname "$0")/.."
BIN=$(mktemp -d)
go build -o "$BIN/snaked" ./cmd/snaked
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
# Count the packets that arrive at the server with the policy's value.
ip netns exec srv iptables -t mangle -A PREROUTING -p tcp --dport 8080 -m dscp --dscp 27
tagged() { ip netns exec srv iptables -t mangle -L PREROUTING -v -n -x | awk '/dpt:8080/ {print $1}'; }

KEYS=$($T keys)
ip netns exec srv "$T" serve 10.0.0.1 "$(echo "$KEYS" | sed -n 1p | cut -d' ' -f1)" "$(echo "$KEYS" | sed -n 2p | cut -d' ' -f2)" > "$BIN/server.log" 2>&1 &
SRV=$!
router() { # [hide]
	ip netns exec srv "$T" router 10.0.0.1:8444 "$@" > "$BIN/router.log" 2>&1 &
	RTR=$!
	for i in $(seq 50); do grep -q ready "$BIN/router.log" 2>/dev/null && break; sleep 0.1; done
	KEY=$(sed -n 's/^key //p' "$BIN/router.log")
}
router
for i in $(seq 50); do grep -q ready "$BIN/server.log" 2>/dev/null && break; sleep 0.1; done

config() { # mode, router key
	cat <<C
{"version":1,"mode":"$1","router":{"key":"$2"},
 "tunnels":[],
 "policies":[{"id":1,"name":"through the router","enabled":true,"kill_switch":true,"router_policy":"Tokyo apps","cidrs":["10.0.0.1/32"]}],
 "rule_lists":[]}
C
}
config connected "" > "$BIN/client.json"

fail=0
check() { # name, got, want
	if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got '$2', want '$3'"; fail=1; fi
}
"$BIN/snaked" -config "$BIN/client.json" -socket "$BIN/snake.sock" > "$BIN/snaked.log" 2>&1 &
SNK=$!
for i in $(seq 50); do [ -S "$BIN/snake.sock" ] && break; sleep 0.1; done
api() { curl -s --unix-socket "$BIN/snake.sock" "$@"; }
# Routing starts at once and the tunnels connect in the background:
# wait until none is still starting.
for i in $(seq 300); do S=$(api http://snake/v1/status); echo "$S" | grep -q '"version"' && ! echo "$S" | grep -q '"error":"starting"' && break; sleep 0.1; done
state() { api -X POST http://snake/v1/home/check | sed 's/.*"home":{"state":"\([a-z]*\)".*/\1/'; }
marking() { api http://snake/v1/status | sed -n 's/.*"marking":"\([a-z]*\)".*/\1/p'; }

check "router found, not trusted yet" "$(state)" "found"
check "its key is shown" "$(api http://snake/v1/status | grep -c "\"key\":\"$KEY\"")" "1"
check "not home: kill switch blocks (no tunnel of the device)" "$($T get 10.0.0.1:8080 | grep -c direct)" "0"
check "no tagged packet yet" "$(tagged)" "0"

config connected "$KEY" > "$BIN/home.json"
check "router's key saved" "$(api -X PUT --data-binary @"$BIN/home.json" http://snake/v1/config | grep -c error)" "0"
check "at home" "$(state)" "home"
check "tags arrive at the router" "$(marking)" "tag"
check "connection goes out through the router" "$($T get 10.0.0.1:8080)" "direct 10.0.0.2"
check "its packets carry the policy's value" "$([ "$(tagged)" -gt 0 ] && echo yes)" "yes"
check "recorded as handed to the router" "$(api http://snake/v1/records | grep -c '"via":"router:Tokyo apps"')" "1"
check "nothing was registered" "$(grep -c '^flow' "$BIN/router.log")" "0"
# Saving the settings does not turn the device away from home: the very
# next connection is handed to the router, with no look in between.
check "settings saved again" "$(api -X PUT --data-binary @"$BIN/home.json" http://snake/v1/config | grep -c error)" "0"
check "connection right after the save" "$($T get 10.0.0.1:8080)" "direct 10.0.0.2"
check "it was handed to the router too" "$(api http://snake/v1/records | grep -o '"via":"router:Tokyo apps"' | wc -l | tr -d ' ')" "2"

# The same router key, but the value is not seen: register instead.
kill $RTR; wait $RTR 2>/dev/null || true
before=$(tagged)
router hide
config connected "$KEY" > "$BIN/home2.json"
check "another router here: not home" "$(state)" "found"
check "not home: blocked again" "$($T get 10.0.0.1:8080 | grep -c direct)" "0"
check "new router's key saved" "$(api -X PUT --data-binary @"$BIN/home2.json" http://snake/v1/config | grep -c error)" "0"
check "at home again" "$(state)" "home"
check "tags do not arrive: connections are registered" "$(marking)" "register"
check "connection goes out" "$($T get 10.0.0.1:8080)" "direct 10.0.0.2"
sleep 0.3
check "it was registered with the router" "$(grep -c '^flow policy=4 tcp from=10.0.0.2 port=[1-9][0-9]* dst=10.0.0.1' "$BIN/router.log")" "1"
check "and not tagged" "$(tagged)" "$before"

# The router goes away: the device is away, its own rules apply.
kill $RTR; wait $RTR 2>/dev/null || true
# One look without an answer is not enough to count as away (a busy
# router, a moment without Wi-Fi); three in a row are.
check "router gone, first look: still home" "$(state)" "home"
state >/dev/null
check "router gone, third look: away" "$(state)" "away"
check "away: kill switch blocks" "$($T get 10.0.0.1:8080 | grep -c direct)" "0"

kill $SNK; wait $SNK 2>/dev/null || true
kill $SRV 2>/dev/null || true
if [ $fail -ne 0 ]; then echo "--- snaked log"; cat "$BIN/snaked.log"; echo "--- router log"; cat "$BIN/router.log"; echo "--- status"; api http://snake/v1/status; fi
exit $fail
