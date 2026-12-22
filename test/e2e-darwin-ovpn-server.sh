#!/bin/sh
# End-to-end test of the helper's OpenVPN server on macOS: the answer to
# a client outside the local networks leaves by the interface its packet
# came by, not through the capture. Needs root, a working internet
# connection and the openvpn program the app carries. Run:
#   sudo sh test/e2e-darwin-ovpn-server.sh <openvpn>
#
# It routes the whole machine through the helper for some seconds. A
# watchdog stops the helper whatever happens; its routes go with it.
set -u
cd "$(dirname "$0")/.."
# The helper runs only an openvpn that root alone can change.
BIN=/Library/PrivilegedHelperTools/snake-e2e
rm -rf "$BIN"; mkdir -p "$BIN"; chmod 755 "$BIN"
go build -o "$BIN/snaked" ./cmd/snaked || exit 1
go build -o "$BIN/snake" ./cmd/snake || exit 1
cp "$1" "$BIN/snaked.openvpn"; chown root:wheel "$BIN/snaked.openvpn"; chmod 755 "$BIN/snaked.openvpn"

fail=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got '$2', want '$3'"; fail=1; fi; }

echo '{"version":1,"mode":"isolated","tunnels":[],"policies":[],"rule_lists":[]}' > "$BIN/client.json"
"$BIN/snaked" -config "$BIN/client.json" -socket "$BIN/snake.sock" > "$BIN/snaked.log" 2>&1 &
SNK=$!
( sleep 120; kill $SNK 2>/dev/null; sleep 2; kill -9 $SNK 2>/dev/null
  for r in 0.0.0.0/1 128.0.0.0/1; do route -q -n delete -inet $r >/dev/null 2>&1; done
  for r in ::/1 8000::/1; do route -q -n delete -inet6 $r >/dev/null 2>&1; done ) &
DOG=$!
api() { curl -s -m 5 --unix-socket "$BIN/snake.sock" "$@"; }
for i in $(seq 100); do api http://snake/v1/status | grep -q '"version"' && break; sleep 0.1; done
api -X PUT -d '{"on":false,"openvpn":{"on":true}}' http://snake/v1/server > /dev/null
"$BIN/snake" -socket "$BIN/snake.sock" server openvpn add Away -host 127.0.0.1 -o "$BIN/away.ovpn"
for i in $(seq 200); do S=$(api http://snake/v1/server); echo "$S" | grep -q '"openvpn":{"on":true,"running":true' && break; sleep 0.1; done
check "the server runs" "$(echo "$S" | grep -c '"openvpn":{"on":true,"running":true')" "1"

# A client's first packet, taken from the real program.
sed 's/^remote .*/remote 127.0.0.1 11940/' "$BIN/away.ovpn" > "$BIN/first.ovpn"
python3 -c 'import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("127.0.0.1",11940)); s.settimeout(15)
open(sys.argv[1],"wb").write(s.recv(2048))' "$BIN/first" &
SINK=$!
"$BIN/snaked.openvpn" --config "$BIN/first.ovpn" --dev null --ifconfig-noexec --route-noexec > "$BIN/first.log" 2>&1 &
CLIENT=$!
wait $SINK; kill $CLIENT
check "a client's first packet" "$([ -s "$BIN/first" ] && echo yes)" "yes"

# It comes from 203.0.113.9 (documentation, RFC 5737) by a pair of
# joined interfaces with a router of its own.
ifconfig feth7710 create; ifconfig feth7711 create
ifconfig feth7710 peer feth7711
ifconfig feth7710 inet 192.168.78.1/24 up; ifconfig feth7711 up
sleep 1
arp -n -s 192.168.78.2 02:00:00:00:00:99 ifscope feth7710
route -n add -ifscope feth7710 -inet default 192.168.78.2
MAC=$(ifconfig feth7710 | awk '$1=="ether"{print $2}')
tcpdump -n -i feth7711 -c 1 'udp src port 1194 and dst host 203.0.113.9' > "$BIN/answer" 2> "$BIN/tcpdump.log" &
DUMP=$!
sleep 1
# To the interface's second address: the answer must come from there.
ifconfig feth7710 inet 192.168.78.7/32 alias
for i in 1 2 3; do python3 test/bpf-udp.py feth7711 "$MAC" 203.0.113.9 192.168.78.7 40000 1194 "$BIN/first"; sleep 1; done
kill $DUMP 2>/dev/null
wait $DUMP 2>/dev/null
cat "$BIN/answer"
check "the answer goes back the way the question came, from the address it went to" "$(grep -c '192.168.78.7.1194 > 203.0.113.9.40000' "$BIN/answer")" "1"
# To another interface's address: the answer goes by that one.
ifconfig feth7712 create; ifconfig feth7713 create
ifconfig feth7712 peer feth7713
ifconfig feth7712 inet 192.168.79.1/24 up; ifconfig feth7713 up
sleep 1
arp -n -s 192.168.79.2 02:00:00:00:00:98 ifscope feth7712
route -n add -ifscope feth7712 -inet default 192.168.79.2
tcpdump -n -i feth7713 -c 1 'udp src port 1194 and dst host 203.0.113.9' > "$BIN/answer" 2>> "$BIN/tcpdump.log" &
DUMP=$!
sleep 1
for i in 1 2 3; do python3 test/bpf-udp.py feth7711 "$MAC" 203.0.113.9 192.168.79.1 40001 1194 "$BIN/first"; sleep 1; done
kill $DUMP 2>/dev/null
wait $DUMP 2>/dev/null
cat "$BIN/answer"
check "asked at another interface's address, by that interface" "$(grep -c '192.168.79.1.1194 > 203.0.113.9.40001' "$BIN/answer")" "1"
check "and not into the capture" "$(api http://snake/v1/records > "$BIN/records" && [ -s "$BIN/records" ] && grep -c '203\.0\.113\.9' "$BIN/records")" "0"
check "the relay ends with the server" "$(api -X PUT -d '{"on":false,"openvpn":{"on":false}}' http://snake/v1/server > /dev/null; sleep 1; netstat -an -p udp | grep -c '\.1194 ')" "0"
for i in feth7710 feth7711 feth7712 feth7713; do ifconfig $i destroy; done
kill $SNK; wait $SNK 2>/dev/null
kill $DOG 2>/dev/null
if [ $fail -ne 0 ]; then cat "$BIN/snaked.log" "$BIN/first.log" "$BIN/tcpdump.log"; netstat -nr -f inet; fi
rm -rf "$BIN"
exit $fail
