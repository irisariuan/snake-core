#!/bin/sh
# End-to-end test of the helper on macOS. Needs root and a working
# internet connection. Run: sudo sh test/e2e-darwin.sh
#
# It routes the whole machine through the helper for under a minute. A
# watchdog stops the helper and removes its routes whatever happens, so
# a failure cannot leave the machine without network.
set -u
cd "$(dirname "$0")/.."
BIN=$(mktemp -d)
go build -o "$BIN/snaked" ./cmd/snaked || exit 1
go build -o "$BIN/e2etool" ./internal/e2etool || exit 1
go build -o "$BIN/snake" ./cmd/snake || exit 1
cp "$BIN/e2etool" "$BIN/blockedtool"
cp "$BIN/e2etool" "$BIN/parenttool"
cp "$BIN/e2etool" "$BIN/depthtool"
cp "$BIN/e2etool" "$BIN/Regex-Tool-7"
T="$BIN/e2etool"

echo "--- system"
sw_vers
netstat -nr -f inet | head -12
cat /etc/resolv.conf
RESOLVER=$(awk '$1=="nameserver"{print $2; exit}' /etc/resolv.conf)
echo "resolver: $RESOLVER"

KEYS=$($T keys)
SPRIV=$(echo "$KEYS" | sed -n 1p | cut -d' ' -f1); SPUB=$(echo "$KEYS" | sed -n 1p | cut -d' ' -f2)
CPRIV=$(echo "$KEYS" | sed -n 2p | cut -d' ' -f1); CPUB=$(echo "$KEYS" | sed -n 2p | cut -d' ' -f2)
# The WireGuard server runs on this machine; only 10.9.0.1, inside the
# tunnel, is reached through it.
"$T" serve 127.0.0.1 "$SPRIV" "$CPUB" > "$BIN/server.log" 2>&1 &
SRV=$!
for i in $(seq 50); do grep -q ready "$BIN/server.log" && break; sleep 0.1; done
# A snakey server on this machine too; it lets in the devices whose
# pins are in the file.
: > "$BIN/pins"
"$T" snakey "$BIN/pins" > "$BIN/snakey.log" 2>&1 &
SNKY=$!
for i in $(seq 50); do grep -q ready "$BIN/snakey.log" && break; sleep 0.1; done

# A shell that waits, then connects: a pid: rule names it before it acts.
mkfifo "$BIN/go"
( read x < "$BIN/go"; "$T" connect "$(cat "$BIN/gh")" > "$BIN/pid.out" 2>&1 ) &
WAITER=$!

cat > "$BIN/client.json" <<EOF
{"version":1,"mode":"isolated",
 "tunnels":[{"id":"home","name":"Home","type":"wireguard","enabled":true,
   "conf":"[Interface]\nPrivateKey = $CPRIV\nAddress = 10.9.0.2/32\n[Peer]\nPublicKey = $SPUB\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:51820\n"}],
 "policies":[
  {"id":1,"name":"blocked app","enabled":true,"action":"block","apps":["name:blockedtool"]},
  {"id":4,"name":"blocked with children","enabled":true,"action":"block","apps":["children:name:parenttool"]},
  {"id":14,"name":"blocked one step down","enabled":true,"action":"block","apps":["children[depth=1]:name:depthtool"]},
  {"id":5,"name":"blocked Safari","enabled":true,"action":"block","apps":["/Applications/Safari.app"]},
  {"id":6,"name":"blocked by a name pattern","enabled":true,"action":"block","apps":["name:/^regex-tool-\\\\d$/"]},
  {"id":7,"name":"blocked by process id","enabled":true,"action":"block","apps":["children:pid:$WAITER"]},
  {"id":2,"name":"by address","enabled":true,"tunnels":["home"],"cidrs":["10.9.0.0/24"]},
  {"id":3,"name":"blocked name","enabled":true,"action":"block","domains":["example.org"]}],
 "rule_lists":[]}
EOF

fail=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got '$2', want '$3'"; fail=1; fi; }

GH=$($T lookup "$RESOLVER" github.com)
echo "github.com is $GH (before)"
echo "$GH:443" > "$BIN/gh"
check "before: internet reachable" "$($T connect "$GH:443")" "connected"
# Gateway mode's pf rule lives in an anchor under com.apple: the system's
# own /etc/pf.conf must evaluate it. Proof with a test rule there that
# refuses (block return) a connection that would otherwise time out.
echo "--- /etc/pf.conf"; cat /etc/pf.conf
PFT=$(pfctl -E 2>&1 | sed -n 's/^Token : //p')
echo 'block return out quick proto tcp from any to 192.0.2.77 port 9' | pfctl -a com.apple/snake.test -f - 2>&1
check "pf: an anchor under com.apple is evaluated" "$($T connect 192.0.2.77:9 2>&1 | grep -c 'refused')" "1"
pfctl -a com.apple/snake.test -F all >/dev/null 2>&1
[ -n "$PFT" ] && pfctl -X "$PFT" >/dev/null 2>&1
FWD0=$(sysctl -n net.inet.ip.forwarding); RED0=$(sysctl -n net.inet.ip.redirect)

"$BIN/snaked" -config "$BIN/client.json" -socket "$BIN/snake.sock" > "$BIN/snaked.log" 2>&1 &
SNK=$!
# Watchdog: whatever happens below, give the network back.
( sleep 170; kill $SNK 2>/dev/null; sleep 2; kill -9 $SNK 2>/dev/null
  echo "remove State:/Network/Service/com.ariuan.snake.helper/DNS" | scutil
  for r in 0.0.0.0/1 128.0.0.0/1; do route -q -n delete -inet $r >/dev/null 2>&1; done
  for r in ::/1 8000::/1; do route -q -n delete -inet6 $r >/dev/null 2>&1; done ) &
DOG=$!
for i in $(seq 50); do [ -S "$BIN/snake.sock" ] && break; sleep 0.1; done
api() { curl -s -m 5 --unix-socket "$BIN/snake.sock" "$@"; }
# Routing starts at once and the tunnels connect in the background:
# wait until none is still starting.
for i in $(seq 300); do S=$(api http://snake/v1/status); echo "$S" | grep -q '"version"' && ! echo "$S" | grep -q '"error":"starting"' && break; sleep 0.1; done

if [ -S "$BIN/snake.sock" ]; then
	check "helper started" "yes" "yes"
	# Start times, measured by the helper itself.
	grep -E 'ready in|routing started|ready after' "$BIN/snaked.log"
	STATUS=$(api http://snake/v1/status)
	IF=$(echo "$STATUS" | sed -n 's/.*"interface":"\([^"]*\)".*/\1/p')
	echo "interface: $IF"
	ROUTES=$(netstat -nr -f inet)
	check "half routes point at the utun" "$(echo "$ROUTES" | awk -v i="$IF" '($1=="0/1"||$1=="128.0/1") && $NF==i' | wc -l | tr -d ' ')" "2"

	check "lookup through the helper" "$([ -n "$($T lookup "$RESOLVER" github.com | grep -v ERROR)" ] && echo yes)" "yes"
	check "direct connection through the helper" "$($T connect "$GH:443")" "connected"
	# The socket of Apple's network extension, asked as the extension
	# does: only what the routes lead into the utun is taken.
	ask() { (printf '{"v":1,"pid":%s,"dst":"%s"}\n' "$1" "$2"; sleep 1) | nc -U /var/run/snake-flows.sock | head -1; }
	check "extension: a connection is taken" "$(ask $$ "$GH:443")" '{"do":"take"}'
	check "extension: this computer's own is not" "$(ask $$ 127.0.0.1:443)" '{"do":"pass"}'
	check "extension: another route is not" "$(route -q -n add -inet 192.0.2.88 127.0.0.1 >/dev/null 2>&1; ask $$ 192.0.2.88:443; route -q -n delete -inet 192.0.2.88 >/dev/null 2>&1)" '{"do":"pass"}'
	check "extension: the helper's own is not" "$(ask $SNK "$GH:443")" '{"do":"pass"}'
	check "extension: only root may ask" "$(stat -f '%Lp %u' /var/run/snake-flows.sock)" "600 0"
	# The router's link-layer entry going away (it expires, or the link
	# drops and comes back) must not cut the helper off. On the runner
	# the router is the resolver, whose address is routed into the utun.
	GWAY=$(echo "$ROUTES" | awk '$1=="default" && $2 !~ /link/ {print $2; exit}')
	REALIF=$(echo "$ROUTES" | awk '$1=="default" && $2 !~ /link/ {print $4; exit}')
	echo "router: $GWAY on $REALIF"
	if [ "$GWAY" = "$RESOLVER" ]; then
		check "the resolver on this network has a link route" "$(echo "$ROUTES" | awk -v r="$RESOLVER/32" -v i="$REALIF" '$1==r && $3 ~ /C/ && $3 ~ /I/ && $4==i' | wc -l | tr -d ' ')" "1"
		arp -d "$RESOLVER" ifscope "$REALIF" 2>&1 || arp -d "$RESOLVER" 2>&1
		check "direct connection after the router's link-layer entry went" "$($T connect "$GH:443")" "connected"
		check "lookup after it" "$([ -n "$($T lookup "$RESOLVER" github.com | grep -v ERROR)" ] && echo yes)" "yes"
		check "the entry is back" "$(arp -n "$RESOLVER" | grep -c ' at [0-9a-f]')" "1"
		# A connection to the router itself comes through the capture
		# (its address is the resolver's): no policy takes it.
		"$BIN/blockedtool" connect "$RESOLVER:9" >/dev/null 2>&1 &
		LOCAL=0
		for i in $(seq 20); do
			sleep 1
			LOCAL=$(api http://snake/v1/records | sed 's/},{"time"/}\
{"time"/g' | grep "\"dst\":\"$RESOLVER:9\"" | grep -c '"via":"direct"')
			[ "$LOCAL" -gt 0 ] && break
		done
		check "connection to the router is left alone" "$([ "$LOCAL" -gt 0 ] && echo yes)" "yes"
		api http://snake/v1/records | sed 's/},{"time"/}\
{"time"/g' | grep "$RESOLVER:9" | cut -c1-400 | head -3
	else
		echo "skip: the router is not the resolver here"
	fi
	check "policy address through the tunnel" "$($T get 10.9.0.1:80 | cut -d: -f1)" "tunnel 10.9.0.2"
	check "blocked app is refused" "$("$BIN/blockedtool" connect "$GH:443" | grep -c ERROR)" "1"
	# A program started by a program a children: rule names follows the
	# rule, also through a shell in between; started by anything else,
	# the same program is free.
	check "child of a named program is refused" "$("$BIN/parenttool" spawn "$T" connect "$GH:443" | grep -c ERROR)" "1"
	check "grandchild is refused too" "$("$BIN/parenttool" spawn /bin/sh -c "'$T' connect $GH:443; true" | grep -c ERROR)" "1"
	check "depth=1: child is refused" "$("$BIN/depthtool" spawn "$T" connect "$GH:443" | grep -c ERROR)" "1"
	check "depth=1: grandchild is not" "$("$BIN/depthtool" spawn /bin/sh -c "'$T' connect $GH:443; true")" "connected"
	check "the same program alone is not" "$($T connect "$GH:443")" "connected"
	# Name rules in the format of snake's lists, and process ids.
	check "name rule as a regular expression" "$("$BIN/Regex-Tool-7" connect "$GH:443" | grep -c ERROR)" "1"
	echo go > "$BIN/go"; wait $WAITER
	check "program started by a process named by pid is refused" "$(grep -c ERROR "$BIN/pid.out")" "1"
	EX=$($T lookup "$RESOLVER" example.org)
	check "blocked name still resolves" "$([ -n "$EX" ] && echo yes)" "yes"
	check "blocked name is refused" "$($T connect "$EX:80" | grep -c 'ERROR')" "1"

	# Safari itself opens no web connection: macOS runs WebKit's
	# network service for it, outside Safari.app and not as Safari's
	# child. A rule that names Safari the way Finder shows it must
	# cover that service.
	ls -ld /Applications/Safari.app 2>&1
	sudo -u "#${SUDO_UID:-0}" open -a Safari "http://$GH/" 2>&1
	SAF=0
	for i in $(seq 25); do
		sleep 1
		SAF=$(api http://snake/v1/records | sed 's/},{"time"/}\
{"time"/g' | grep '/Applications/Safari.app/Contents/MacOS/Safari' | grep -c '"via":"block"')
		[ "$SAF" -gt 0 ] && break
	done
	check "Safari's network service follows Safari's rule" "$([ "$SAF" -gt 0 ] && echo yes)" "yes"
	api http://snake/v1/records | sed 's/},{"time"/}\
{"time"/g' | grep -i 'safari\|webkit' | cut -c1-700 | head -8
	sudo -u "#${SUDO_UID:-0}" osascript -e 'quit app "Safari"' >/dev/null 2>&1

	# A snakey tunnel, the way the app adds one: the helper makes the
	# device's key from the server's invite; the server refuses the
	# device until its owner allows the pin, and the tunnel then
	# connects by itself.
	check "helper says it runs snakey tunnels" "$(api http://snake/v1/status | grep -c '"snakey":true')" "1"
	PIN=$($T snakey-add "$BIN/snake.sock" "$(sed -n 's/^invite //p' "$BIN/snakey.log")")
	echo "device pin: $PIN"
	check "snakey: a device key was made" "$(echo "$PIN" | grep -c ERROR)" "0"
	api http://snake/v1/status | sed 's/.*"tunnels":\(\[[^]]*\]\).*/\1/'
	check "snakey: refused before the owner allows the device" "$(api http://snake/v1/status | grep -o '"id":"snk"[^}]*' | grep -c '"error":"')" "1"
	check "snakey: kill switch holds meanwhile" "$($T get 10.99.0.1:80 | grep -c ERROR)" "1"
	check "other tunnels still work after the save" "$($T get 10.9.0.1:80 | cut -d: -f1)" "tunnel 10.9.0.2"
	echo "$PIN" > "$BIN/pins"
	SK=""
	for i in $(seq 45); do
		SK=$($T get 10.99.0.1:80)
		[ "$SK" = "snakey 10.99.0.2" ] && break
		sleep 1
	done
	check "snakey: connects once allowed and carries the policy" "$SK" "snakey 10.99.0.2"
	check "snakey: status shows it connected" "$(api http://snake/v1/status | grep -o '"id":"snk"[^}]*' | grep -c '"error":"')" "0"

	RECORDS=$(api http://snake/v1/records)
	STATUS=$(api http://snake/v1/status)
	echo "$STATUS"
	check "lookups were seen by the helper" "$(echo "$STATUS" | grep -c '"DNS":0}')" "0"
	check "the helper knew the program" "$(echo "$RECORDS" | grep -c "$BIN/e2etool")" "1"
	check "the helper knew the name" "$(echo "$RECORDS" | grep -c '"name":"github.com"')" "1"
	check "tunnel handshake seen" "$(echo "$STATUS" | grep -o '"id":"home"[^}]*' | grep -c 'last_handshake')" "1"
	# Lookups by the system resolver (Safari, curl and most programs ask
	# it): it must ask the helper's resolver address inside the capture,
	# or those lookups leave on the network itself, unseen.
	echo "--- scutil --dns while running"; scutil --dns | head -40
	check "system resolver: the helper's address is listed" "$([ "$(scutil --dns | grep -c 'nameserver\[0\] : 198.18.0.2')" -gt 0 ] && echo yes)" "yes"
	SYS=$(dscacheutil -q host -a name www.wikipedia.org 2>&1)
	check "system resolver: a lookup is answered" "$([ "$(echo "$SYS" | grep -c 'ip_address\|ipv6_address')" -gt 0 ] && echo yes || echo "$SYS")" "yes"
	check "system resolver: the helper saw the lookup" "$([ "$(api http://snake/v1/records | grep -c '"name":"www.wikipedia.org"')" -gt 0 ] && echo yes)" "yes"
	check "system resolver: a program using it connects" "$(curl -s -m 10 -o /dev/null -w '%{http_code}' https://www.wikipedia.org/ | grep -c '^[23]')" "1"
	echo "--- records"; echo "$RECORDS" | sed 's/},{"time"/}\
{"time"/g' | cut -c1-600
	echo "--- scoped route to $GH"; route -n get -ifscope "$(netstat -nr -f inet | awk '$1=="default" && $NF!~/^utun/ {print $NF; exit}')" "$GH" 2>&1
	echo "--- routes while running"; netstat -nr -f inet | head -30
	# The command line tool, against the same helper.
	S="$BIN/snake -socket $BIN/snake.sock"
	check "cli: status says it routes" "$($S status | grep -c '^helper .*: routing through utun')" "1"
	check "cli: lists the policies" "$($S policies | grep -c 'blocked app')" "1"
	check "cli: activity shows the program" "$([ "$($S activity -n 200 | grep -c e2etool)" -gt 0 ] && echo yes)" "yes"
	check "cli: activity has a pid column" "$($S activity -n 5 | head -1 | grep -c 'PID')" "1"
	check "cli: test names the policy" "$($S test -dst 10.9.0.1 | grep -c 'policy by address')" "1"
	check "cli: disable and enable a policy" "$($S disable 'blocked app' >/dev/null && "$BIN/blockedtool" connect "$GH:443"; $S enable 1 >/dev/null)" "connected"
	check "cli: enabled again blocks" "$("$BIN/blockedtool" connect "$GH:443" | grep -c ERROR)" "1"
	# Quitting the app stops routing; the helper stays, so opening the
	# app again needs no password.
	check "stop: answers stopped" "$(api -X POST http://snake/v1/stop | grep -c '"stopped":true')" "1"
	check "stop: half routes gone" "$(netstat -nr -f inet | awk '$1=="0/1"||$1=="128.0/1"' | wc -l | tr -d ' ')" "0"
	check "stop: the helper's resolver address is gone" "$(scutil --dns | grep -c '198.18.0.2')" "0"
	check "stop: system lookups work without the helper" "$([ "$(dscacheutil -q host -a name www.apple.com | grep -c 'ip_address\|ipv6_address')" -gt 0 ] && echo yes)" "yes"
	check "stop: internet reachable without the helper" "$($T connect "$GH:443")" "connected"
	check "stop: blocked app is free" "$("$BIN/blockedtool" connect "$GH:443")" "connected"
	check "stop: settings still readable" "$(api http://snake/v1/config | grep -c '"tunnels"')" "1"
	check "stop: remembered on disk" "$([ -f "$BIN/stopped" ] && echo yes)" "yes"
	check "start: answers running" "$(api -X POST http://snake/v1/start | grep -c '"stopped":true')" "0"
	IF=$(api http://snake/v1/status | sed -n 's/.*"interface":"\([^"]*\)".*/\1/p')
	check "start: half routes back" "$(netstat -nr -f inet | awk -v i="$IF" '($1=="0/1"||$1=="128.0/1") && $NF==i' | wc -l | tr -d ' ')" "2"
	check "start: the helper's resolver address is back" "$([ "$(scutil --dns | grep -c '198.18.0.2')" -gt 0 ] && echo yes)" "yes"
	check "start: blocked app refused again" "$("$BIN/blockedtool" connect "$GH:443" | grep -c ERROR)" "1"
	check "start: tunnel works again" "$($T get 10.9.0.1:80 | cut -d: -f1)" "tunnel 10.9.0.2"
else
	check "helper started" "no" "yes"
fi

# The helper waits for scutil to tell of other resolvers.
check "a change of the resolvers is told" "$(go test -count=1 -v -run 'TestScutilTellsOfDNS' ./platform 2>&1 | tee /dev/stderr | grep -c '^--- PASS')" "1"

# Gateway mode on the real interface (no device to forward for here:
# the system's side is checked).
REAL=$(route -n get default | awk '/interface:/{print $2}')
api -X PUT -d "{\"on\":false,\"gateway\":{\"on\":true,\"interface\":\"$REAL\"}}" http://snake/v1/server > "$BIN/gw.json"
cat "$BIN/gw.json"; echo
check "gateway: switched on" "$(grep -c '"error"' "$BIN/gw.json")" "0"
check "gateway: running" "$(api http://snake/v1/server | grep -c "\"running\":true,\"interface\":\"$REAL\"")" "1"
check "gateway: home network recorded" "$(api http://snake/v1/server | grep -c '"home":{"network":')" "1"
check "gateway: forwarding on, redirects off" "$(sysctl -n net.inet.ip.forwarding)$(sysctl -n net.inet.ip.redirect)" "10"
pfctl -a com.apple/000.snake.gateway -s rules 2>/dev/null
# One interface: five rules name its devices (pfRules: the two source
# blocks, the out block, the capture pass and the in block).
check "gateway: pf rules loaded" "$(pfctl -a com.apple/000.snake.gateway -s rules 2>/dev/null | grep -c 'snake-gw-devs')" "5"
check "gateway: the capture's address is guarded" "$(pfctl -a com.apple/000.snake.gateway -s rules 2>/dev/null | grep -c '198.18.0.1')" "2"
echo "--- pfctl -s References"; pfctl -s References 2>&1 | head -12
tok() { sed -n 's/.*"ref":{"token":"\([0-9]*\)".*/\1/p' /var/run/snake-gateway.json; }
TOK1=$(tok)
check "gateway: our pf reference is recorded" "$([ -n "$TOK1" ] && echo yes)" "yes"
sleep 6
check "gateway: our pf reference is kept, not taken again" "$(tok)" "$TOK1"
check "gateway: pf lists our reference" "$(pfctl -s References 2>/dev/null | grep -c "$TOK1")" "1"
# Our reference released behind our back: the next look takes another.
# It is told by the pid too: a token is made from an address in the
# kernel's memory (xnu pf_ioctl.c, generate_token), so a new one can have
# the same value.
ref() { sed -n 's/.*"ref":\({"token":"[0-9]*"[^}]*}\).*/\1/p' /var/run/snake-gateway.json; }
REF1=$(ref)
pfctl -X "$TOK1" >/dev/null 2>&1
for i in $(seq 30); do sleep 0.5; [ -n "$(ref)" ] && [ "$(ref)" != "$REF1" ] && break; done
echo "reference before: $REF1, after: $(ref)"
check "gateway: a new pf reference after ours was released" "$([ -n "$(ref)" ] && [ "$(ref)" != "$REF1" ] && echo yes)" "yes"
check "gateway: pf on with the rules after that" "$(pfctl -s info 2>/dev/null | grep -c 'Status: Enabled')$(pfctl -a com.apple/000.snake.gateway -s rules 2>/dev/null | grep -c 'snake-gw-devs')" "15"
check "gateway: tunnel still works for this computer" "$($T get 10.9.0.1:80 | cut -d: -f1)" "tunnel 10.9.0.2"
check "gateway: lookups still work for this computer" "$([ "$(dscacheutil -q host -a name www.github.com | grep -c 'ip_address')" -gt 0 ] && echo yes)" "yes"
# Another program switches pf off: the next look puts it back.
pfctl -d >/dev/null 2>&1
sleep 7
check "gateway: pf back on after pfctl -d" "$(pfctl -s info 2>/dev/null | grep -c 'Status: Enabled')" "1"
check "gateway: rules back after pfctl -d" "$(pfctl -a com.apple/000.snake.gateway -s rules 2>/dev/null | grep -c 'snake-gw-devs')" "5"
check "gateway: this computer still reaches the internet" "$($T connect "$GH:443")" "connected"
api -X PUT -d '{"on":false,"gateway":{"on":false}}' http://snake/v1/server > /dev/null
check "gateway: off, settings back" "$(sysctl -n net.inet.ip.forwarding)$(sysctl -n net.inet.ip.redirect)" "$FWD0$RED0"
check "gateway: off, pf rule gone" "$(pfctl -a com.apple/000.snake.gateway -s rules 2>/dev/null | grep -c block)" "0"
# A device on a pair of joined interfaces (feth): what it sends with a
# source that is not its network's is dropped, unless it is for this
# computer.
ifconfig feth7700 create; ifconfig feth7701 create
ifconfig feth7700 peer feth7701
ifconfig feth7700 inet 192.168.77.1/24 up; ifconfig feth7701 up
sleep 1
FMAC=$(ifconfig feth7700 | awk '$1=="ether"{print $2}')
api -X PUT -d '{"on":false,"gateway":{"on":true,"interface":"feth7700"}}' http://snake/v1/server > "$BIN/feth.json"
check "source: gateway mode on feth" "$(grep -c '"running":true,"interface":"feth7700"' "$BIN/feth.json")" "1"
RULE='from ! <snake-gw-devs0>'
stopped() { # source, destination [, ports]: packets the rule RULE dropped of one sent
	count() { pfctl -a com.apple/000.snake.gateway -v -s rules 2>/dev/null | grep -A1 "$RULE" | sed -n 's/.*Packets: \([0-9]*\).*/\1/p'; }
	WAS=$(count)
	python3 test/bpf-udp.py feth7701 "$FMAC" "$@" || echo failed
	sleep 0.5
	echo $(($(count) - WAS))
}
check "source: a device's own passes" "$(stopped 192.168.77.2 203.0.113.9)" "0"
check "source: an address from elsewhere is dropped" "$(stopped 203.0.113.50 203.0.113.9)" "1"
check "source: this computer's address is dropped" "$(stopped 192.168.77.1 203.0.113.9)" "1"
check "source: from elsewhere to this computer passes" "$(stopped 203.0.113.50 192.168.77.1)" "0"
check "source: multicast passes" "$(stopped 169.254.3.4 224.0.0.251)" "0"
pfctl -a com.apple/000.snake.gateway -v -s rules 2>/dev/null
# Gateway mode on the real interface: the pair is another network now.
api -X PUT -d "{\"on\":false,\"gateway\":{\"on\":true,\"interface\":\"$REAL\"}}" http://snake/v1/server > /dev/null
N=$(pfctl -a com.apple/000.snake.gateway -s rules 2>/dev/null | sed -n 's/^block .*on feth7700 .*from <snake-gw-other\([0-9]*\)>.*/\1/p')
RULE="block .*from <snake-gw-other$N>"
check "other network: known" "$(pfctl -a com.apple/000.snake.gateway -t "snake-gw-other$N" -T show 2>/dev/null | grep -c '192.168.77.0/24')" "1"
check "other network: through this computer is dropped" "$(stopped 192.168.77.2 203.0.113.9)" "1"
check "other network: to this computer passes" "$(stopped 192.168.77.2 192.168.77.1)" "0"
check "other network: a DHCP server's answer passes" "$(stopped 192.168.77.2 192.168.77.50 67 68)" "0"
check "other network: a broadcast passes" "$(stopped 192.168.77.2 192.168.77.255)" "0"
check "other network: multicast passes" "$(stopped 192.168.77.2 224.0.0.251)" "0"
ifconfig feth7700 inet 192.168.78.1/24
sleep 6
check "other network: a new address is known at the next look" "$(pfctl -a com.apple/000.snake.gateway -t "snake-gw-other$N" -T show 2>/dev/null | grep -c '192.168.78.0/24')$(stopped 192.168.78.2 192.168.78.1)$(stopped 192.168.78.2 203.0.113.9)" "101"
api -X PUT -d '{"on":false,"gateway":{"on":false}}' http://snake/v1/server > /dev/null
ifconfig feth7700 destroy; ifconfig feth7701 destroy
api -X PUT -d "{\"on\":false,\"gateway\":{\"on\":true,\"interface\":\"$REAL\"}}" http://snake/v1/server > /dev/null

# The helper dies with gateway mode on: the rule and settings stay
# (devices cut off); the next start (the installed helper below)
# undoes them.
kill -9 $SNK 2>/dev/null; wait $SNK 2>/dev/null
check "crash: pf rule stays" "$(pfctl -a com.apple/000.snake.gateway -s rules 2>/dev/null | grep -c 'snake-gw-devs')" "5"
check "crash: state left for the next start" "$(ls /var/run/snake-gateway.json 2>/dev/null | wc -l | tr -d ' ')" "1"
"$BIN/snaked" -config "$BIN/client.json" -socket "$BIN/snake.sock" > "$BIN/snaked3.log" 2>&1 &
SNK=$!
for i in $(seq 100); do api http://snake/v1/status 2>/dev/null | grep -q '"version"' && break; sleep 0.1; done
check "restart: gateway mode cleaned up and on again" "$(pfctl -a com.apple/000.snake.gateway -s rules 2>/dev/null | grep -c 'snake-gw-devs')" "5"
kill $SNK 2>/dev/null; wait $SNK 2>/dev/null
kill $DOG 2>/dev/null
check "after stop: gateway settings back" "$(sysctl -n net.inet.ip.forwarding)$(sysctl -n net.inet.ip.redirect)" "$FWD0$RED0"
check "after stop: gateway pf rule gone" "$(pfctl -a com.apple/000.snake.gateway -s rules 2>/dev/null | grep -c block)" "0"
check "after stop: no gateway state left" "$(ls /var/run/snake-gateway.json 2>/dev/null | wc -l | tr -d ' ')" "0"
check "after stop: link routes gone" "$(netstat -nr -f inet | awk '$1 ~ /\/32$/ && $3 ~ /C/ && $3 ~ /I/ && $3 ~ /S/' | wc -l | tr -d ' ')" "0"
check "after stop: half routes gone" "$(netstat -nr -f inet | awk '$1=="0/1"||$1=="128.0/1"' | wc -l | tr -d ' ')" "0"
check "after stop: the helper's resolver address is gone" "$(scutil --dns | grep -c '198.18.0.2')" "0"
check "after stop: internet reachable" "$($T connect "$GH:443")" "connected"
kill $SRV $SNKY $WAITER 2>/dev/null
echo "--- snaked log"; cat "$BIN/snaked.log"

# The helper installs itself as a launch daemon, as the app's Helper
# page does it, and removes itself again.
echo "--- install as a system service"
U=${SUDO_UID:-501}
( sleep 130; launchctl bootout system/com.ariuan.snake.helper 2>/dev/null
  echo "remove State:/Network/Service/com.ariuan.snake.helper/DNS" | scutil
  rm -f /Library/LaunchDaemons/com.ariuan.snake.helper.plist
  for r in 0.0.0.0/1 128.0.0.0/1; do route -q -n delete -inet $r >/dev/null 2>&1; done ) &
DOG=$!
check "install" "$("$BIN/snaked" install -socket-owner "$U" 2>&1)" "installed and running"
plutil -lint /Library/LaunchDaemons/com.ariuan.snake.helper.plist
launchctl print system/com.ariuan.snake.helper | grep -E "state|pid|program|path" | head -8
check "service is running" "$(launchctl print system/com.ariuan.snake.helper | grep -c 'state = running')" "1"
check "socket belongs to the user" "$(stat -f %u /var/run/snake.sock 2>&1)" "$U"
check "the user can ask the helper" "$(sudo -u "#$U" curl -s -m 5 --unix-socket /var/run/snake.sock http://snake/v1/status | grep -c '"mode":"isolated"')" "1"
check "another user cannot" "$(sudo -u nobody curl -s -m 5 --unix-socket /var/run/snake.sock http://snake/v1/status | grep -c mode)" "0"
# The app tells an outdated helper by this value: the installed helper
# must report the hash of the program file it was installed from.
check "installed helper reports its build" "$(curl -s -m 5 --unix-socket /var/run/snake.sock http://snake/v1/status | sed -n 's/.*"build":"\([0-9a-f]*\)".*/\1/p')" "$(shasum -a 256 "$BIN/snaked" | cut -d' ' -f1)"
check "installed: internet reachable" "$($T connect "$GH:443")" "connected"
check "installed: restarts when it stops" "$(P1=$(pgrep -f PrivilegedHelperTools/com.ariuan.snake.helper); kill "$P1"; sleep 12; P2=$(pgrep -f PrivilegedHelperTools/com.ariuan.snake.helper); [ -n "$P2" ] && [ "$P1" != "$P2" ] && [ -S /var/run/snake.sock ] && echo yes)" "yes"
# A helper that is killed cannot clean up: the next one must, before
# anything else, or every lookup would go to an address nobody answers.
check "installed: killed and restarted, system lookups work" "$(pkill -9 -f PrivilegedHelperTools/com.ariuan.snake.helper; sleep 14; [ "$(dscacheutil -q host -a name www.github.com | grep -c 'ip_address\|ipv6_address')" -gt 0 ] && echo yes)" "yes"
# The app's Restart: the helper ends cleanly and launchd starts it again
# (it has run for more than launchd's 10 s throttle by now).
# A function, not a case inside $(...): macOS's bash 3.2 cannot parse that.
asked_restart() {
	P1=$(pgrep -f PrivilegedHelperTools/com.ariuan.snake.helper)
	A=$(sudo -u "#$U" curl -s -m 5 --unix-socket /var/run/snake.sock -X POST http://snake/v1/restart)
	sleep 8
	P2=$(pgrep -f PrivilegedHelperTools/com.ariuan.snake.helper)
	echo "$A" | grep -q restarting && [ -n "$P2" ] && [ "$P1" != "$P2" ] && [ -S /var/run/snake.sock ] && echo yes
}
check "installed: restarts when the app asks" "$(asked_restart)" "yes"
check "installed: routing again after the restart" "$(curl -s -m 5 --unix-socket /var/run/snake.sock http://snake/v1/status | grep -c '"stopped":true')" "0"
curl -s -m 5 --unix-socket /var/run/snake.sock -X POST http://snake/v1/stop >/dev/null
check "installed: stays stopped when restarted" "$(P1=$(pgrep -f PrivilegedHelperTools/com.ariuan.snake.helper); kill "$P1"; sleep 12; curl -s -m 5 --unix-socket /var/run/snake.sock http://snake/v1/status | grep -c '"stopped":true')" "1"
check "installed: stopped means no resolver address" "$(scutil --dns | grep -c '198.18.0.2')" "0"
check "installed: stopped means no half routes" "$(netstat -nr -f inet | awk '$1=="0/1"||$1=="128.0/1"' | wc -l | tr -d ' ')" "0"
check "installed: starts again" "$(curl -s -m 5 --unix-socket /var/run/snake.sock -X POST http://snake/v1/start | grep -c '"stopped":true')" "0"
check "reinstall over a running one" "$("$BIN/snaked" install -socket-owner "$U" 2>&1)" "installed and running"
check "uninstall" "$("$BIN/snaked" uninstall 2>&1)" "removed"
kill $DOG 2>/dev/null
launchctl print system/com.ariuan.snake.helper 2>&1 | head -12
check "removed: no service" "$(launchctl print system/com.ariuan.snake.helper >/dev/null 2>&1 && echo still there || echo gone)" "gone"
check "removed: no files" "$(ls /Library/LaunchDaemons/com.ariuan.snake.helper.plist /Library/PrivilegedHelperTools/com.ariuan.snake.helper /var/run/snake.sock 2>/dev/null | wc -l | tr -d ' ')" "0"
check "removed: no resolver address" "$(scutil --dns | grep -c '198.18.0.2')" "0"
check "removed: half routes gone" "$(netstat -nr -f inet | awk '$1=="0/1"||$1=="128.0/1"' | wc -l | tr -d ' ')" "0"
check "removed: internet reachable" "$($T connect "$GH:443")" "connected"
echo "--- service log"; tail -20 /var/log/snake.log 2>/dev/null
[ $fail -ne 0 ] && { echo "--- server log"; cat "$BIN/server.log"; echo "--- snakey server log"; cat "$BIN/snakey.log"; }
exit $fail
