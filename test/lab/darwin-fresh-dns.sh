#!/bin/sh
# LAB (temporary): what a Mac's programs do right after a fresh name
# lookup while the helper captures, and what the helper records.
set -u
cd "$(dirname "$0")/../.."
BIN=$(mktemp -d)
go build -o "$BIN/snaked" ./cmd/snaked || exit 1
echo "=== system"; sw_vers
echo "--- inet6 addresses"; ifconfig | grep -E '^[a-z0-9]+:|inet6' | grep -B1 inet6 | grep -v '^--'
echo "--- inet6 routes"; netstat -nr -f inet6 | head -15
echo "--- qos"; ifconfig en0 | grep -i -E 'qos|options|flags' ; sysctl net.qos 2>/dev/null | head -20
HOSTS="www.google.com www.cloudflare.com www.wikipedia.org www.apple.com github.com"
PY=/usr/bin/python3
cat > "$BIN/gai.py" <<'P'
import socket, sys, time
h = sys.argv[1]
t = time.time()
try:
    r = socket.getaddrinfo(h, 443, type=socket.SOCK_STREAM)
    print("  getaddrinfo %s: %s (%.0f ms)" % (h, [x[4][0] for x in r], (time.time()-t)*1000))
except Exception as e:
    print("  getaddrinfo %s: ERROR %s" % (h, e))
t = time.time()
try:
    c = socket.create_connection((h, 443), timeout=20)
    print("  python connect %s -> %s in %.0f ms" % (h, c.getpeername()[0], (time.time()-t)*1000)); c.close()
except Exception as e:
    print("  python connect %s: ERROR %s after %.0f ms" % (h, e, (time.time()-t)*1000))
P
flush() { dscacheutil -flushcache; killall -HUP mDNSResponder 2>/dev/null; sleep 0.5; }
round() { # label
	for h in $HOSTS; do
		echo "[$1] $h"
		flush
		curl -m 25 -o /dev/null -s -w "  curl fresh: ip=%{remote_ip} dns=%{time_namelookup} connect=%{time_connect} tls=%{time_appconnect} total=%{time_total} code=%{http_code}\n" "https://$h/" || echo "  curl fresh: FAILED $?"
		curl -m 25 -o /dev/null -s -w "  curl again: ip=%{remote_ip} dns=%{time_namelookup} connect=%{time_connect} tls=%{time_appconnect} total=%{time_total} code=%{http_code}\n" "https://$h/" || echo "  curl again: FAILED $?"
		flush
		$PY "$BIN/gai.py" "$h"
		flush
		S=$(date +%s.%N 2>/dev/null || date +%s)
		/usr/bin/nscurl -o /dev/null "https://$h/" >/dev/null 2>"$BIN/ns.err"; RC=$?
		$PY -c "import time,sys; print('  nscurl (Apple networking) rc=%s' % sys.argv[1])" $RC
	done
}
speed() { # label
	for i in 1 2; do
		curl -m 60 -o /dev/null -s -w "[$1] download 50 MB: %{speed_download} B/s total=%{time_total} ip=%{remote_ip}\n" "https://speed.cloudflare.com/__down?bytes=50000000" || echo "[$1] download FAILED $?"
	done
}
echo "=== without the helper"
round off
speed off

cat > "$BIN/client.json" <<C
{"version":1,"mode":"isolated","tunnels":[],
 "policies":[{"id":1,"name":"curl direct","enabled":true,"action":"direct","apps":["name:curl"]}],
 "rule_lists":[]}
C
"$BIN/snaked" -config "$BIN/client.json" -socket "$BIN/snake.sock" > "$BIN/snaked.log" 2>&1 &
SNK=$!
( sleep 240; kill $SNK 2>/dev/null; sleep 2; kill -9 $SNK 2>/dev/null
  for r in 0.0.0.0/1 128.0.0.0/1; do route -q -n delete -inet $r >/dev/null 2>&1; done
  for r in ::/1 8000::/1; do route -q -n delete -inet6 $r >/dev/null 2>&1; done ) &
DOG=$!
for i in $(seq 50); do [ -S "$BIN/snake.sock" ] && break; sleep 0.1; done
api() { curl -s -m 5 --unix-socket "$BIN/snake.sock" "$@"; }
for i in $(seq 100); do api http://snake/v1/status | grep -q '"version"' && break; sleep 0.1; done
echo "=== with the helper"
echo "--- inet6 addresses"; ifconfig | grep -E '^[a-z0-9]+:|inet6' | grep -B1 inet6 | grep -v '^--'
echo "--- inet6 routes"; netstat -nr -f inet6 | head -15
echo "--- dns config"; scutil --dns | head -30
round on
speed on
echo "--- records (connections and lookups)"
api http://snake/v1/records | $PY -c '
import json,sys
for r in json.load(sys.stdin):
    print("%s %-4s %-6s %-40s %-28s via=%-8s %5sms %s%s %s" % (r["time"][11:23], r["network"], "lookup" if r.get("lookup") else "conn", r["dst"], r.get("name",""), r["via"], r.get("took_ms",""), "ABANDONED " if r.get("abandoned") else "", r.get("error",""), ",".join(r.get("answers",[]))[:80]))
'
echo "--- stats"; api http://snake/v1/status | $PY -c 'import json,sys; s=json.load(sys.stdin); print(s.get("stats"))'

echo "=== DSCP on the wire (IP_TOS on a bound socket, like the helper sets it)"
IF=$(netstat -nr -f inet | awk '$1=="default" && $NF!~/^utun/ {print $NF; exit}')
tcpdump -i "$IF" -n -v -c 12 'tcp port 80 and host 1.1.1.1' > "$BIN/dump.txt" 2>/dev/null &
TD=$!
sleep 2
$PY - "$IF" <<'P'
import socket, sys
idx = socket.if_nametoindex(sys.argv[1])
for dscp in (27, 5):
    c = socket.socket(); c.settimeout(5)
    c.setsockopt(socket.IPPROTO_IP, 25, idx)  # IP_BOUND_IF
    c.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, dscp << 2)
    try:
        c.connect(("1.1.1.1", 80)); c.sendall(b"HEAD / HTTP/1.0\r\n\r\n"); c.recv(100)
        print("sent with DSCP", dscp)
    except Exception as e:
        print("ERROR", e)
    c.close()
P
sleep 2; kill $TD 2>/dev/null
grep -o 'tos 0x[0-9a-f]*' "$BIN/dump.txt" | sort | uniq -c
head -12 "$BIN/dump.txt" | cut -c1-200

kill $SNK 2>/dev/null; wait $SNK 2>/dev/null; kill $DOG 2>/dev/null
echo "--- snaked log"; tail -30 "$BIN/snaked.log"
