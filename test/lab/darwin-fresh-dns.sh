#!/bin/sh
# LAB (temporary), run 2: where a Mac's name lookups go while the helper
# captures; what browsers do after a fresh lookup when connections are
# slow to open (300 ms each way added), and what the helper records.
set -u
cd "$(dirname "$0")/../.."
BIN=$(mktemp -d)
chmod 755 "$BIN"
go build -o "$BIN/snaked" ./cmd/snaked || exit 1
go build -o "$BIN/e2etool" ./internal/e2etool || exit 1
T="$BIN/e2etool"
PY=/usr/bin/python3
U=${SUDO_UID:-501}
IF=$(netstat -nr -f inet | awk '$1=="default" && $NF!~/^utun/ {print $NF; exit}')
RESOLVER=$(awk '$1=="nameserver"{print $2; exit}' /etc/resolv.conf)
echo "real interface $IF, resolver $RESOLVER"
flush() { dscacheutil -flushcache; killall -HUP mDNSResponder 2>/dev/null; sleep 0.5; }
records() {
api http://snake/v1/records | $PY -c '
import json,sys
for r in json.load(sys.stdin):
    a = r.get("app",{}); n = (a.get("path") or a.get("name") or "?").split("/")[-1][:22]
    print("%s %-4s %-6s %-22s %-36s %-26s via=%-8s %5sms %s%s %s" % (r["time"][11:23], r["network"], "lookup" if r.get("lookup") else "conn", n, r["dst"], r.get("name","")[:26], r["via"], r.get("took_ms",""), "ABANDONED " if r.get("abandoned") else "", r.get("error",""), ",".join(r.get("answers",[]))[:60]))
'
}
cat > "$BIN/client.json" <<C
{"version":1,"mode":"isolated","tunnels":[],
 "policies":[{"id":1,"name":"wikipedia by name","enabled":true,"action":"direct","domains":["wikipedia.org"]}],
 "rule_lists":[]}
C
"$BIN/snaked" -config "$BIN/client.json" -socket "$BIN/snake.sock" > "$BIN/snaked.log" 2>&1 &
SNK=$!
( sleep 400; kill $SNK 2>/dev/null; sleep 2; kill -9 $SNK 2>/dev/null
  pfctl -d 2>/dev/null; dnctl -q flush 2>/dev/null
  for r in 0.0.0.0/1 128.0.0.0/1; do route -q -n delete -inet $r >/dev/null 2>&1; done
  for r in ::/1 8000::/1; do route -q -n delete -inet6 $r >/dev/null 2>&1; done ) &
DOG=$!
for i in $(seq 50); do [ -S "$BIN/snake.sock" ] && break; sleep 0.1; done
api() { curl -s -m 5 --unix-socket "$BIN/snake.sock" "$@"; }
for i in $(seq 100); do api http://snake/v1/status | grep -q '"version"' && break; sleep 0.1; done
UT=$(api http://snake/v1/status | sed -n 's/.*"interface":"\([^"]*\)".*/\1/p')
echo "helper on $UT"
echo "--- routes to the resolver"; netstat -nr -f inet | grep -E "^$RESOLVER|^default|^0/1|^128"
route -n get "$RESOLVER" | grep -E 'interface|flags'
route -n get -ifscope "$IF" "$RESOLVER" | grep -E 'interface|flags'

echo "=== 1. where do lookups go"
tcpdump -i "$IF" -n -l 'port 53' > "$BIN/real53.txt" 2>/dev/null &
TD1=$!
tcpdump -i "$UT" -n -l 'port 53' > "$BIN/utun53.txt" 2>/dev/null &
TD2=$!
sleep 2
flush
echo "system resolver (what apps use): $($PY -c 'import socket; print(socket.gethostbyname("www.wikipedia.org"))')"
curl -m 15 -o /dev/null -s -w "curl www.wikipedia.org: ip=%{remote_ip} code=%{http_code}\n" https://www.wikipedia.org/
echo "own socket to the resolver (not bound to an interface): $($T lookup "$RESOLVER" en.wikipedia.org)"
sleep 2; kill $TD1 $TD2 2>/dev/null; sleep 0.5
echo "queries on $IF (real): total $(grep -c ' A? \| AAAA? \| HTTPS? ' "$BIN/real53.txt")"; grep -o '[A-Z]*? [a-z.]*' "$BIN/real53.txt" | sort | uniq -c | head
echo "queries on $UT (capture): total $(grep -c ' A? \| AAAA? \| HTTPS? ' "$BIN/utun53.txt")"; grep -o '[A-Z]*? [a-z.]*' "$BIN/utun53.txt" | sort | uniq -c | head
echo "--- who sent the queries on $IF"; grep '?' "$BIN/real53.txt" | awk '{print $3}' | cut -d. -f1-4 | sort | uniq -c
echo "--- helper stats"; api http://snake/v1/status | $PY -c 'import json,sys; s=json.load(sys.stdin); print(s.get("stats"))'
echo "--- records so far"; records

echo "=== 2. browsers, connections slow to open (+300 ms each way)"
dnctl pipe 1 config delay 300 2>&1
echo "dummynet out quick on $IF proto tcp from any to any port 443 pipe 1
dummynet in quick on $IF proto tcp from any port 443 to any pipe 1" | pfctl -f - 2>&1 | grep -v -i 'alt\|flushing\|use of' 
pfctl -E 2>&1 | grep -v -i 'alt\|token'
curl -m 20 -o /dev/null -s -w "curl with delay: connect=%{time_connect} total=%{time_total}\n" https://www.google.com/
CH="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
MARK=$(date -u +%H:%M:%S)
for site in https://www.google.com/ https://www.wikipedia.org/ https://www.cloudflare.com/ https://www.youtube.com/; do
	flush
	S=$($PY -c 'import time; print(time.time())')
	sudo -u "#$U" "$CH" --headless=new --disable-gpu --no-first-run --user-data-dir="$BIN/chrome-$$" --dump-dom "$site" 2>"$BIN/chrome.err" | wc -c | awk -v s="$site" '{printf "chrome %s: %s bytes of page", s, $1}'
	$PY -c "import time,sys; print(' in %.1f s' % (time.time()-float(sys.argv[1])))" "$S"
done
flush
sudo -u "#$U" open -a Safari "https://www.wikipedia.org/" 2>&1
sleep 12
sudo -u "#$U" open -a Safari "https://www.apple.com/" 2>&1
sleep 12
sudo -u "#$U" osascript -e 'quit app "Safari"' >/dev/null 2>&1
pfctl -d 2>&1 | grep -v -i 'alt\|token'; dnctl -q flush
echo "--- records since $MARK"; records | awk -v m="$MARK" '$1 >= m'
echo "--- summary"; records | awk -v m="$MARK" '$1 >= m' | $PY -c '
import sys,collections
c=collections.Counter()
for l in sys.stdin:
    k = "lookup" if " lookup " in l else ("abandoned" if "ABANDONED" in l else "conn")
    c[k]+=1
print(dict(c))'
echo "--- stats"; api http://snake/v1/status | $PY -c 'import json,sys; s=json.load(sys.stdin); print(s.get("stats"))'
kill $SNK 2>/dev/null; wait $SNK 2>/dev/null; kill $DOG 2>/dev/null
echo "--- snaked log"; tail -15 "$BIN/snaked.log"; echo "--- chrome err"; tail -5 "$BIN/chrome.err"
