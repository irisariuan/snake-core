#!/bin/sh
# Runs an OpenVPN server on this Mac (127.0.0.1, UDP 11940) for the
# iPhone app's self test in the Simulator, and writes the profile of a
# client for it, base64 on one line, to the file given:
#
#   sudo sh test/ios-ovpn-server.sh <profile file>
#
# The server wants the user alice with the password secret. It keeps
# running; its log is /tmp/ios-ovpn/server.log. Needs root (the server
# makes a utun interface) and the openvpn and openssl programs.
set -eu
out=$1
W=/tmp/ios-ovpn
rm -rf "$W"
mkdir -p "$W"
cd "$W"
key() { openssl ecparam -name prime256v1 -genkey -noout -out "$1"; }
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
dev utun
dev-type tun
proto udp
local 127.0.0.1
port 11940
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
nohup openvpn --config server.conf > server.log 2>&1 &
i=0
until grep -q "Initialization Sequence Completed" server.log 2>/dev/null; do
	i=$((i + 1))
	if [ $i -gt 100 ]; then
		cat server.log >&2
		exit 1
	fi
	sleep 0.1
done
{
	printf 'client\ndev tun\nproto udp\nremote 127.0.0.1 11940\nnobind\nremote-cert-tls server\nauth-user-pass\nverb 3\n'
	echo "<ca>"; cat ca.crt; echo "</ca>"
	echo "<cert>"; cat client.crt; echo "</cert>"
	echo "<key>"; cat client.key; echo "</key>"
	echo "<tls-crypt>"; cat tc.key; echo "</tls-crypt>"
} | base64 | tr -d '\n' > "$out"
chmod 644 "$out" server.log
echo "OpenVPN server running, profile in $out"
