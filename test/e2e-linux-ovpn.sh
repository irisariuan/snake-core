#!/bin/sh
# End-to-end test of an OpenVPN tunnel through the helper on Linux.
# Needs root, iproute2, /dev/net/tun, the openvpn and openssl programs
# and the OpenVPN 3 library's dependencies. Run: sh test/e2e-linux-ovpn.sh
#
#   client namespace (snaked, the test programs)  10.0.0.2
#        | veth
#   server namespace: an OpenVPN server on 10.0.0.1 (certificates,
#                     tls-crypt, user and password), 10.77.0.1 inside
set -eu
cd "$(dirname "$0")/.."
BIN=$(mktemp -d)
go build -tags openvpn3 -o "$BIN/snaked" ./cmd/snaked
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

# Certificates: one authority, a server and a client.
cd "$BIN"
key() { openssl ecparam -name prime256v1 -genkey -noout -out "$1" 2>/dev/null; }
key ca.key
openssl req -x509 -new -key ca.key -subj "/CN=test ca" -days 2 -out ca.crt
printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' > server.ext
printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n' > client.ext
for n in server client; do
	key $n.key
	openssl req -new -key $n.key -subj "/CN=$n" -out $n.csr
	openssl x509 -req -in $n.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile $n.ext -out $n.crt 2>/dev/null
done
openvpn --genkey tls-crypt tc.key
cat > verify.sh <<'V'
#!/bin/sh
[ "$(sed -n 1p "$1")" = alice ] && [ "$(sed -n 2p "$1")" = secret ]
V
chmod 755 verify.sh
cat > server.conf <<S
dev snkovt0
dev-type tun
proto udp
local 10.0.0.1
port 1194
server 10.77.0.0 255.255.255.0
topology subnet
ca $BIN/ca.crt
cert $BIN/server.crt
key $BIN/server.key
dh none
tls-crypt $BIN/tc.key
script-security 2
auth-user-pass-verify $BIN/verify.sh via-file
verify-client-cert require
keepalive 2 10
verb 3
S
ip netns exec srv openvpn --config server.conf > ovpn-server.log 2>&1 &
OVS=$!
for i in $(seq 100); do ip netns exec srv ip addr show snkovt0 2>/dev/null | grep -q 10.77.0.1 && break; sleep 0.1; done
KEYS=$($T keys)
ip netns exec srv "$T" serve 10.77.0.1 "$(echo "$KEYS" | sed -n 1p | cut -d' ' -f1)" "$(echo "$KEYS" | sed -n 2p | cut -d' ' -f2)" > server.log 2>&1 &
SRV=$!
for i in $(seq 50); do grep -q ready server.log 2>/dev/null && break; sleep 0.1; done

# The profile as one line of JSON text.
profile=$(
	{
		printf 'client\ndev tun\nproto udp\nremote 10.0.0.1 1194\nnobind\nremote-cert-tls server\nauth-user-pass\nverb 3\n'
		echo "<ca>"; cat ca.crt; echo "</ca>"
		echo "<cert>"; cat client.crt; echo "</cert>"
		echo "<key>"; cat client.key; echo "</key>"
		echo "<tls-crypt>"; cat tc.key; echo "</tls-crypt>"
	} | awk '{gsub(/\\/,"\\\\"); gsub(/"/,"\\\""); printf "%s\\n", $0}'
)
config() { # password
	cat <<C
{"version":1,"mode":"isolated",
 "tunnels":[{"id":"work","name":"Work","type":"openvpn","enabled":true,"username":"alice","password":"$1","conf":"$profile"}],
 "policies":[{"id":1,"name":"by address","enabled":true,"kill_switch":true,"tunnels":["work"],"cidrs":["10.77.0.0/24"]}],
 "rule_lists":[]}
C
}
config wrong > client.json

fail=0
check() { # name, got, want
	if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got '$2', want '$3'"; fail=1; fi
}

"$BIN/snaked" -config client.json -socket snake.sock > snaked.log 2>&1 &
SNK=$!
for i in $(seq 400); do [ -S snake.sock ] && break; sleep 0.1; done
api() { curl -s --unix-socket "$BIN/snake.sock" "$@"; }
# Routing starts at once and the tunnels connect in the background:
# wait until none is still starting.
for i in $(seq 300); do S=$(api http://snake/v1/status); echo "$S" | grep -q '"version"' && ! echo "$S" | grep -q '"error":"starting"' && break; sleep 0.1; done

STATUS=$(api http://snake/v1/status)
check "helper says it has OpenVPN" "$(echo "$STATUS" | grep -c '"openvpn":true')" "1"
check "wrong password: tunnel not running" "$(echo "$STATUS" | grep -c '"type":"openvpn","running":true')" "0"
check "wrong password: the reason is reported" "$(echo "$STATUS" | grep -ci 'auth')" "1"
check "wrong password: kill switch refuses" "$($T get 10.77.0.1:8080 | grep -c 'direct')" "0"

config secret > good.json
check "right password accepted" "$(api -X PUT --data-binary @good.json http://snake/v1/config | grep -c error)" "0"
check "policy address, through the tunnel" "$($T get 10.77.0.1:8080)" "direct 10.77.0.2"
check "other address, not through the tunnel" "$($T get 10.0.0.1:1 2>&1 | grep -c 'refused')" "1"
STATUS=$(api http://snake/v1/status)
check "status: tunnel running" "$(echo "$STATUS" | grep -c '"type":"openvpn","running":true')" "1"
check "records kept" "$(api http://snake/v1/records | grep -c '"via":"work"')" "1"

kill $SNK; wait $SNK 2>/dev/null || true
check "after stop: rules removed" "$(ip rule | grep -c 29550)" "0"
kill $SRV $OVS 2>/dev/null || true
if [ $fail -ne 0 ]; then echo "--- snaked log"; cat snaked.log; echo "--- openvpn server log"; tail -40 ovpn-server.log; echo "--- status"; echo "$STATUS"; fi
exit $fail
