#!/bin/sh
# End-to-end test of the helper on Linux, in private network namespaces.
# Needs root, iproute2 and /dev/net/tun. Run: sh test/e2e-linux.sh
#
#   client namespace (snaked, the test programs)  10.0.0.2
#        | veth
#   server namespace: TCP, DNS and a WireGuard server on 10.0.0.1,
#                     10.9.0.1 inside the tunnel
set -eu
cd "$(dirname "$0")/.."
BIN=$(mktemp -d)
go build -o "$BIN/snaked" ./cmd/snaked
go build -o "$BIN/snake" ./cmd/snake
go build -o "$BIN/e2etool" ./internal/e2etool
if [ "${1:-}" != "inside" ]; then
	exec unshare -n -m sh "$0" inside "$BIN"
fi
BIN=$2
T="$BIN/e2etool"
# /etc/resolv.conf is often a link into /run (systemd-resolved on the
# CI runners): find the real file before /run is replaced.
RC=$(readlink -f /etc/resolv.conf)
mount -t tmpfs tmpfs /run 2>/dev/null || true
# The system resolver is the test DNS server, which knows the WireGuard
# server's name: the helper must look it up before it reads its
# interface (bind mount, private to this mount namespace).
echo "nameserver 10.0.0.1" > "$BIN/resolv.conf"
mkdir -p "$(dirname "$RC")"
[ -e "$RC" ] || touch "$RC"
mount --bind "$BIN/resolv.conf" "$RC"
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
# A snakey server on the other side too, reached only outside the
# capture: its packets must carry the helper's mark.
: > "$BIN/pins"
ip netns exec srv "$T" snakey "$BIN/pins" 10.0.0.1 > "$BIN/snakey.log" 2>&1 &
SNKY=$!
for i in $(seq 50); do grep -q ready "$BIN/snakey.log" && break; sleep 0.1; done

cat > "$BIN/client.json" <<EOF
{"version":1,"mode":"isolated",
 "tunnels":[{"id":"home","name":"Home","type":"wireguard","enabled":true,
   "conf":"[Interface]\nPrivateKey = $CPRIV\nAddress = 10.9.0.2/32\nDNS = 10.9.0.1\n[Peer]\nPublicKey = $SPUB\nAllowedIPs = 0.0.0.0/0\nEndpoint = wg.test:51820\n"}],
 "policies":[
  {"id":4,"name":"tv may not reach the web server","enabled":true,"action":"block","apps":["device:TV"],"cidrs":["10.0.0.1/32"]},
  {"id":1,"name":"by address","enabled":true,"tunnels":["home"],"cidrs":["10.9.0.0/24"]},
  {"id":2,"name":"by name","enabled":true,"tunnels":["home"],"domains":["tunnel.test"]},
  {"id":3,"name":"blocked","enabled":true,"action":"block","domains":["blocked.test"]}],
 "rule_lists":[]}
EOF

fail=0
check() { # name, got, want
	if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got '$2', want '$3'"; fail=1; fi
}

check "before: direct" "$($T get 10.0.0.1:8080)" "direct 10.0.0.2"

"$BIN/snaked" -config "$BIN/client.json" -socket "$BIN/snake.sock" > "$BIN/snaked.log" 2>&1 &
SNK=$!
for i in $(seq 50); do [ -S "$BIN/snake.sock" ] && break; sleep 0.1; done
api() { curl -s --unix-socket "$BIN/snake.sock" "$@"; }
# Routing starts at once and the tunnels connect in the background:
# wait until none is still starting.
for i in $(seq 300); do S=$(api http://snake/v1/status); echo "$S" | grep -q '"version"' && ! echo "$S" | grep -q '"error":"starting"' && break; sleep 0.1; done

check "direct, through the helper" "$($T get 10.0.0.1:8080)" "direct 10.0.0.2"
check "policy address, through the tunnel" "$($T get 10.9.0.1:80 | cut -d: -f1)" "tunnel 10.9.0.2"
check "lookup of a policy name" "$($T lookup 10.0.0.1 tunnel.test)" "10.9.0.1"
check "that lookup went through the tunnel" "$(grep -c 'dns-via-tunnel tunnel.test' "$BIN/server.log")" "1"
check "lookup of another name" "$($T lookup 10.0.0.1 direct.test)" "10.0.0.1"
check "blocked name still resolves" "$($T lookup 10.0.0.1 blocked.test)" "10.0.0.1"
# blocked.test and direct.test share 10.0.0.1: the last lookup names the address.
check "blocked destination is refused" "$($T get 10.0.0.1:8080 | grep -c 'connection refused')" "1"
$T lookup 10.0.0.1 direct.test >/dev/null
check "same address under an allowed name" "$($T get 10.0.0.1:8080)" "direct 10.0.0.2"

STATUS=$(api http://snake/v1/status)
check "status: tunnel running" "$(echo "$STATUS" | grep -c '"type":"wireguard","running":true')" "1"
check "status: handshake seen" "$(echo "$STATUS" | grep -c 'last_handshake')" "1"
check "rule test over the API" "$(api -X POST -d '{"name":"www.tunnel.test"}' http://snake/v1/test | grep -c '"policy_name":"by name"')" "1"
check "direct connections went through the helper" "$(echo "$STATUS" | grep -c '"Direct":0,')" "0"
check "records kept" "$(api http://snake/v1/records | grep -c '"via":"home"')" "1"
# A snakey tunnel, the way the app adds one (the library's sockets are
# marked through its Control hook).
check "helper says it runs snakey tunnels" "$(api http://snake/v1/status | grep -c '"snakey":true')" "1"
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
# Its packets to the server never come back through the capture (the
# server's other ports are the test web, DNS and WireGuard servers).
check "snakey's own packets stay outside the capture" "$(api http://snake/v1/records | grep -o '"dst":"10.0.0.1:[0-9]*"' | grep -vc ':8080"\|:53"\|:51820"' || true)" "0"
check "wireguard still works next to it" "$($T get 10.9.0.1:80 | cut -d: -f1)" "tunnel 10.9.0.2"
# All traffic: the private network at the other end of the tunnel (10.9.0.1)
# too, the one this computer is on (10.0.0.1) directly. The policy's own
# rules are not used.
api http://snake/v1/config > "$BIN/before.json"
python3 - "$BIN/before.json" > "$BIN/all.json" <<'EOF'
import json, sys
c = json.load(open(sys.argv[1]))
c = c.get("config", c)
c["policies"] = [{"id": 9, "name": "all", "enabled": True, "tunnels": ["home"], "all_traffic": True, "kill_switch": True,
                  "domains": ["!tunnel.test", "drop:cidr:10.9.0.0/24"]}]
print(json.dumps(c))
EOF
check "all traffic: saved" "$(api -o /dev/null -w '%{http_code}' -X PUT --data-binary @"$BIN/all.json" http://snake/v1/config)" "200"
check "all traffic: the network here, directly" "$($T get 10.0.0.1:8080)" "direct 10.0.0.2"
check "all traffic: the network behind the tunnel" "$($T get 10.9.0.1:80 | cut -d: -f1)" "tunnel 10.9.0.2"
check "all traffic: put back" "$(api -o /dev/null -w '%{http_code}' -X PUT --data-binary @"$BIN/before.json" http://snake/v1/config)" "200"
# Gateway mode: a device without the app (namespace tv) has this
# namespace as its gateway and the helper's DNS address as its DNS.
ip netns add tv
ip link add l0 type veth peer name t0
ip link set t0 netns tv
ip addr add 192.168.7.1/24 dev l0
# A second address in the same network (one set of rules all the same).
ip addr add 192.168.7.4/24 dev l0
ip link set l0 up
ip netns exec tv ip link set lo up
ip netns exec tv ip addr add 192.168.7.2/24 dev t0
ip netns exec tv ip addr add 192.168.7.3/24 dev t0
ip netns exec tv ip link set t0 up
ip netns exec tv ip route add default via 192.168.7.1 src 192.168.7.2
TV="ip netns exec tv $T"
# Linux takes a packet to any of its addresses on any interface: the
# capture's own are guarded. A program of this computer listens on every
# address; gets says which of them a datagram from the device reaches it
# on.
"$T" udp-log 8090 > "$BIN/udp.log" &
UDPLOG=$!
OURS=198.18.0.1:8090
NONE=no
BOTH=yes
if ip addr add fd00:7::1/64 dev l0 nodad 2>/dev/null; then # the kernel has IPv6
	ip netns exec tv ip addr add fd00:7::2/64 dev t0 nodad
	ip netns exec tv ip route add fd53:6e61:6b65::/64 via fd00:7::1
	OURS="$OURS [fd53:6e61:6b65::1]:8090"
	NONE=nono
	BOTH=yesyes
fi
SAID=0
gets() { # address:port...
	SAID=$((SAID+1))
	for a in "$@"; do $TV udp-say "$a" "$$ $SAID $a" >/dev/null 2>&1 || true; done
	sleep 0.3
	for a in "$@"; do grep -qxF "$$ $SAID $a" "$BIN/udp.log" && printf yes || printf no; done
	echo
}
guards() { # rules of nftables, iptables and ip6tables
	echo "$(nft list table inet snake_guard 2>/dev/null | grep -c drop) $(iptables -w -t raw -S PREROUTING | grep -c snake_guard) $(ip6tables -w -t raw -S PREROUTING 2>/dev/null | grep -c snake_guard)"
}
# A desktop forwards nothing (a CI runner with Docker may start new
# namespaces with forwarding on).
echo 0 > /proc/sys/net/ipv4/conf/l0/forwarding
echo 0 > /proc/sys/net/ipv4/conf/c0/forwarding
# Strict reverse path filtering (RHEL's default) on the devices' side.
echo 1 > /proc/sys/net/ipv4/conf/l0/rp_filter
echo 0 > /proc/sys/net/ipv4/conf/l0/rp_filter
check "guard: rules" "$(guards)" "2 0 0"
gets 192.168.7.1:8090 > "$BIN/gets"; check "guard: a device's packet to this computer arrives" "$(cat "$BIN/gets")" "yes"
gets $OURS > "$BIN/gets"; check "guard: to the capture's own address it does not" "$(cat "$BIN/gets")" "$NONE"
nft flush ruleset
gets $OURS > "$BIN/gets"; check "guard: it did without the guard" "$(cat "$BIN/gets")" "$BOTH"
for i in $(seq 70); do [ "$(guards)" = "2 0 0" ] && break; sleep 0.1; done
check "guard: put back after a flush" "$(guards)" "2 0 0"
nft flush table inet snake_guard
echo 1 > /proc/sys/net/ipv4/conf/l0/rp_filter
# With forwarding on for reasons of its own (Docker sets ip_forward),
# this computer routes for others too: what another computer sends
# through it is not this computer's, and no policy or tunnel is for it.
echo 1 > /proc/sys/net/ipv4/conf/l0/forwarding
echo 0 > /proc/sys/net/ipv4/conf/l0/rp_filter
$TV udp-say 10.9.0.1:4001 hi
$T udp-say 10.9.0.1:4002 hi
sleep 0.5
api http://snake/v1/records > "$BIN/records"
check "forwarding: another computer's packets do not use the tunnel" "$(grep -c '"dst":"10.9.0.1:4001"' "$BIN/records")" "0"
check "forwarding: this computer's do" "$(grep -c '"dst":"10.9.0.1:4002"' "$BIN/records")" "1"
echo 0 > /proc/sys/net/ipv4/conf/l0/forwarding
echo 1 > /proc/sys/net/ipv4/conf/l0/rp_filter
check "gateway: off, the device gets nowhere" "$($TV get 10.0.0.1:8080 2>&1 | grep -c '^direct')" "0"
api -X PUT -d '{"on":false,"gateway":{"on":true,"interface":"l0","devices":[{"name":"TV","address":"192.168.7.2"}]}}' http://snake/v1/server > "$BIN/gw.json"
check "gateway: switched on" "$(grep -c '"error"' "$BIN/gw.json")" "0"
GW=$(api http://snake/v1/server)
check "gateway: running on l0" "$(echo "$GW" | grep -c '"running":true,"interface":"l0","address":"192.168.7.1","dns":"198.18.0.2"')" "1"
check "gateway: in the status" "$(api http://snake/v1/status | grep -c '"gateway":{"on":true,"running":true')" "1"
check "gateway: forwarding on l0 only" "$(cat /proc/sys/net/ipv4/conf/l0/forwarding /proc/sys/net/ipv4/conf/c0/forwarding | tr -d '\n')" "10"
check "gateway: the guard is put back" "$(guards)" "2 0 0"
gets 192.168.7.1:8090 $OURS > "$BIN/gets"; check "gateway: a device's packets do not reach the capture's own address" "$(cat "$BIN/gets")" "yes$NONE"
check "gateway: tunnel policy for the device" "$($TV get 10.9.0.1:80 | cut -d: -f1)" "tunnel 10.9.0.2"
check "gateway: lookup through the helper's DNS" "$($TV lookup 198.18.0.2 tunnel.test)" "10.9.0.1"
check "gateway: device:TV policy blocks it" "$($TV get 10.0.0.1:8080 2>&1 | grep -c '^direct')" "0"
check "gateway: another device is not TV" "$(ip netns exec tv sh -c "ip route replace default via 192.168.7.1 src 192.168.7.3 && $T get 10.0.0.1:8080")" "direct 10.0.0.2"
check "gateway: records name the devices" "$(api http://snake/v1/records | grep -o '"device":"[^"]*"' | sort -u | tr -d '\n')" '"device":"192.168.7.3""device":"TV"'
check "gateway: this computer is not blocked" "$($T get 10.0.0.1:8080)" "direct 10.0.0.2"
api -X PUT -d '{"on":false,"gateway":{"on":false}}' http://snake/v1/server > /dev/null
check "gateway: off again, forwarding off" "$(cat /proc/sys/net/ipv4/conf/l0/forwarding)" "0"
check "gateway: off again, strict filtering back" "$(cat /proc/sys/net/ipv4/conf/l0/rp_filter)" "1"
check "gateway: off again, rules gone" "$(ip rule | grep -c 'iif snake0\|iif l0')" "0"
check "gateway: off again, firewall rules gone" "$(iptables -w -S FORWARD | grep -c snake-gateway)" "0"
check "gateway: off again, the device gets nowhere" "$($TV get 10.0.0.1:8080 2>&1 | grep -c '^direct')" "0"
api -X PUT -d '{"on":false,"gateway":{"on":true,"interface":"l0"}}' http://snake/v1/server > /dev/null

# The same setup from the command line, and a snakey server beside it.
SNAKE="$BIN/snake -socket $BIN/snake.sock"
check "snake server: gateway off" "$($SNAKE server off gateway | grep -c '^gateway: off')" "1"
check "snake server: settings" "$($SNAKE server set host=10.0.0.2 mamba=17443 cobra=17443 port=14443 | grep -c '^Snakey server: off')" "1"
check "snake server: running" "$($SNAKE server on | grep -c '^Snakey server: running\|protocols: Mamba 17443/UDP, Cobra 17443/TCP, Viper 14443/UDP')" "2"
check "snake server: invite" "$($SNAKE server invite | grep -c '^snakey')" "1"
$SNAKE server add 192.168.7.2 -name TV > /dev/null
check "snake server: names a gateway device" "$($SNAKE server | grep -c '^TV *gateway *192.168.7.2')" "1"
$SNAKE server remove tv > /dev/null
check "snake server: removes it" "$($SNAKE server | grep -c '^TV')" "0"
PIDS=""
for i in 1 2 3 4 5 6; do $SNAKE server add 192.168.7.$((i+20)) -name D$i > /dev/null & PIDS="$PIDS $!"; done
wait $PIDS
check "snake server: six at once" "$($SNAKE server | grep -c "^D[1-6]")" "6"
$SNAKE server pair < /dev/null > "$BIN/pair.log" 2>&1 &
PAIR=$!
for i in $(seq 100); do grep -q ':7445' "$BIN/pair.log" && break; sleep 0.1; done
check "snake server: waits for a device" "$(api http://snake/v1/server/pair | grep -c '"state":"waiting"')" "1"
kill -TERM $PAIR; wait $PAIR 2>/dev/null || true
check "snake server: stopped, waits no more" "$(api http://snake/v1/server/pair | grep -c '"state":"canceled"')" "1"
# The WireGuard server, with a client in the other namespace: what the
# server sends back must stay outside the capture (the mark).
api -X PUT -d '{"on":false,"wireguard":{"on":true}}' http://snake/v1/server > "$BIN/wg.json"
check "wireguard server: running" "$(grep -c '"running":true,"address":"10.97.0.1/24","port":51820' "$BIN/wg.json")" "1"
check "wireguard server: its key stays here" "$(grep -c private_key "$BIN/wg.json")" "0"
$SNAKE server wireguard add Tab -host 10.0.0.2 -o "$BIN/tab.conf" > /dev/null
WG=$(ip netns exec srv $T wg "$BIN/tab.conf" 10.9.0.1:80 10.0.0.1:8080 198.18.0.1:53 10.0.0.2:22)
check "wireguard server: tunnel policy for the client" "$(echo "$WG" | sed -n 1p | cut -d: -f1)" "tunnel 10.9.0.2"
check "wireguard server: direct" "$(echo "$WG" | sed -n 2p)" "direct 10.0.0.2"
check "wireguard server: not this computer" "$(echo "$WG" | sed -n '3,4p' | grep -c ERROR)" "2"
check "wireguard server: names the client" "$(api http://snake/v1/records | grep -c '"device":"Tab"')" "1"
check "wireguard server: connected" "$(api http://snake/v1/server | grep -c '"connected":\[{"name":"Tab","from":"10.0.0.1:')" "1"
check "wireguard server: client removed" "$($SNAKE server remove tab; $SNAKE server | grep -c '^Tab')" "removed Tab
0"
check "wireguard server: a removed client is refused" "$(ip netns exec srv $T wg "$BIN/tab.conf" 10.0.0.1:8080 | grep -c ERROR)" "1"
api -X PUT -d '{"on":false,"gateway":{"on":false,"interface":"l0"},"wireguard":{"on":false}}' http://snake/v1/server > /dev/null
check "wireguard server: off" "$(ss -lnu | grep -c ':51820')" "0"
check "snake server: off" "$($SNAKE server off | grep -c '^Snakey server: off')" "1"
check "snake server: gateway on again" "$($SNAKE server on gateway | grep -c '^gateway: running')" "1"

# The helper dies with gateway mode on: the kernel must not forward the
# devices' packets past the policies, and the next start cleans up.
check "gateway: on for the crash" "$($TV get 10.0.0.1:8080)" "direct 10.0.0.2"
kill -9 $SNK; wait $SNK 2>/dev/null || true
check "crash: the device gets nowhere" "$($TV get 10.0.0.1:8080 2>&1 | grep -c '^direct')" "0"
check "crash: the guard stays" "$(guards)" "2 0 0"
# The next one finds no nft: iptables guards.
mkdir "$BIN/no-nft"
printf '#!/bin/sh\nexit 127\n' > "$BIN/no-nft/nft"
chmod +x "$BIN/no-nft/nft"
nft delete table inet snake_guard
PATH="$BIN/no-nft:$PATH" "$BIN/snaked" -config "$BIN/client.json" -socket "$BIN/snake.sock" > "$BIN/snaked2.log" 2>&1 &
SNK=$!
for i in $(seq 300); do S=$(api http://snake/v1/status 2>/dev/null || true); echo "$S" | grep -q '"gateway":{"on":true,"running":true' && break; sleep 0.1; done
check "restart: gateway mode back" "$(api http://snake/v1/status | grep -c '"gateway":{"on":true,"running":true')" "1"
check "restart: one set of rules" "$(ip rule | grep -c 'iif l0 prohibit')" "1"
check "restart: one set of firewall rules" "$(iptables -w -S FORWARD | grep -c snake-gateway)" "2"
check "restart: guarded by iptables" "$(guards)" "0 1 $([ $NONE = nono ] && echo 1 || echo 0)"
gets 192.168.7.1:8090 $OURS > "$BIN/gets"; check "restart: a device's packets do not reach the capture's own address" "$(cat "$BIN/gets")" "yes$NONE"
"$T" udp-say 198.18.0.1:8090 self; sleep 0.3
check "restart: this computer's own do" "$(grep -cx self "$BIN/udp.log")" "1"
check "restart: the device works" "$($TV get 10.0.0.1:8080)" "direct 10.0.0.2"

check "bad configuration refused" "$(api -X PUT -d '{"mode":"nonsense"}' http://snake/v1/config | grep -c error)" "1"

kill $SNK; wait $SNK 2>/dev/null || true
check "after stop: rules removed" "$(ip rule | grep -c 29550)" "0"
check "after stop: gateway rules removed" "$(ip rule | grep -c 'iif snake0\|iif l0')" "0"
check "after stop: forwarding off" "$(cat /proc/sys/net/ipv4/conf/l0/forwarding)" "0"
check "after stop: strict filtering back" "$(cat /proc/sys/net/ipv4/conf/l0/rp_filter)" "1"
check "after stop: no state left" "$(ls /run/snake-gateway.json 2>/dev/null | wc -l)" "0"
check "after stop: guard gone" "$(guards)" "0 0 0"
check "after stop: direct again" "$($T get 10.0.0.1:8080)" "direct 10.0.0.2"
kill $SRV $SNKY $UDPLOG 2>/dev/null || true
if [ $fail -ne 0 ]; then echo "--- snaked log"; cat "$BIN/snaked.log"; echo "--- server log"; cat "$BIN/server.log"; fi
exit $fail
