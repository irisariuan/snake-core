#!/bin/sh
# Throughput of the helper's data path on Linux: a program's TCP
# connection captured by the helper and sent directly, through a
# WireGuard tunnel, or through a snakey tunnel (each protocol), next to
# the same link with no helper and with a plain wireguard-go client.
# Linux, root. Needs iproute2, ping, iperf3, python3, wireguard-tools
# (wg) and Go, and a checkout of snakey-protocol (its snakey program is
# the server, its bench/linkemu the link):
#
#   SNAKEY=../snakey-protocol sh test/bench-linux.sh [repetitions] > results.csv
#
# Everything runs in user space on one machine, so on an unlimited link
# the numbers compare CPU cost, not the protocols' use of a real link.
#
#   client namespace: iperf3 -> snaked (capture) -> tunnel -> 172.31.0.2
#        | bench/linkemu (rate, delay, loss)
#   server namespace 172.31.0.1: wireguard-go (10.98.0.1), snakey
#        server (10.99.0.1), iperf3 servers
set -eu

REPS=${1:-3}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SNAKEY=$(cd "${SNAKEY:-$ROOT/../snakey-protocol}" && pwd)
WORK=$(mktemp -d)
# The namespaces are this run's own: their names carry its process id,
# and only the ones it made are cleaned up.
S=cbench-srv-$$
C=cbench-cli-$$
MADE=""
PIDS=""
# wireguard-go keeps a control socket per interface name in
# /var/run/wireguard, which all namespaces share: the names are this
# run's own too.
WGS=wgs$$
WGC=wgc$$
IPERF_T=${IPERF_T:-8}
STREAMS=${STREAMS:-1}
# CASES picks what to measure. "helper_*" go through the helper.
CASES=${CASES:-"none wireguard_go helper_direct helper_wireguard helper_mamba helper_cobra helper_quic helper_ws"}

log() { echo "$*" >&2; }
stop_all() {
	for p in $PIDS; do kill "$p" 2>/dev/null || true; done
	for p in $PIDS; do wait "$p" 2>/dev/null || true; done
	PIDS=""
}
# drop_ns removes the namespaces this run made, with what still runs in
# them (an iperf3 server whose test never came).
drop_ns() {
	for N in $MADE; do
		ip netns pids "$N" 2>/dev/null | xargs -r kill 2>/dev/null || true
		ip netns del "$N" 2>/dev/null || true
	done
	MADE=""
}
cleanup() {
	stop_all
	[ -z "${EMU:-}" ] || kill "$EMU" 2>/dev/null || true
	[ -z "${KEEP_LOG:-}" ] || cat "$WORK"/*.log > "$KEEP_LOG" 2>/dev/null || true
	drop_ns
	rm -rf "$WORK"
}
trap cleanup EXIT
# A killed run cleans up too (dash runs the EXIT trap only on exit).
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# SNAKED, if set, is a helper built earlier (to compare two builds).
if [ -n "${SNAKED:-}" ]; then cp "$SNAKED" "$WORK/snaked"; else (cd "$ROOT" && go build -o "$WORK/snaked" ./cmd/snaked); fi
(cd "$SNAKEY" && go build -o "$WORK/snakey" ./cmd/snakey && go build -o "$WORK/linkemu" ./bench/linkemu && go build -o "$WORK/wireguard-go" golang.zx2c4.com/wireguard)
cd "$WORK"

# ---- keys
SPIN=$(./snakey keygen -name server | sed -n 's/^pin: //p')
CPIN=$(./snakey keygen -name phone | sed -n 's/^pin: //p')
KNOCK=$(./snakey knockkey)
./snakey mambakey > server.mamba
./snakey mambakey > phone.mamba
SMPRIV=$(sed -n 's/^private: *//p' server.mamba)
SMPUB=$(sed -n 's/^public: *//p' server.mamba)
CMPRIV=$(sed -n 's/^private: *//p' phone.mamba)
CMPUB=$(sed -n 's/^public: *//p' phone.mamba)
wg genkey > wgs.key; wg pubkey < wgs.key > wgs.pub
wg genkey > wgc.key; wg pubkey < wgc.key > wgc.pub

cat > server.json <<EOF
{
  "identity": {"cert": "server.crt", "key": "server.key"},
  "knock_key": "$KNOCK",
  "quic_listen": "172.31.0.1:443",
  "mamba_listen": "172.31.0.1:7443",
  "mamba_key": "$SMPRIV",
  "cobra_listen": "172.31.0.1:7443",
  "ws_listen": "172.31.0.1:8443",
  "ws_path": "/bench",
  "ws_tls": true,
  "addresses": ["10.99.0.1/24"],
  "devices": [{"name": "phone", "pin": "$CPIN", "mamba_key": "$CMPUB", "addresses": ["10.99.0.2"]}]
}
EOF

# The helper's configuration for one case: $1 = tunnel type
# (direct | wireguard | mamba | cobra | quic | ws).
helper_config() {
	python3 - "$1" "$CPIN" "$SPIN" "$KNOCK" "$SMPUB" "$CMPRIV" "$CMPUB" "$(cat wgc.key)" "$(cat wgs.pub)" > client.json <<'EOF'
import json, sys
kind, cpin, spin, knock, smpub, cmpriv, cmpub, wgc, wgs = sys.argv[1:]
cfg = {"version": 1, "mode": "isolated", "tunnels": [], "policies": [], "rule_lists": []}
if kind == "wireguard":
    cfg["tunnels"].append({"id": "t", "name": "T", "type": "wireguard", "enabled": True,
        "conf": "[Interface]\nPrivateKey = %s\nAddress = 10.98.0.2/32\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 172.31.0.1:51820\n" % (wgc, wgs)})
    cfg["policies"].append({"id": 1, "name": "bench", "enabled": True, "tunnels": ["t"], "cidrs": ["10.98.0.0/24"]})
elif kind != "direct":
    conf = {"name": "phone", "pin": cpin, "cert": open("phone.crt").read(), "key": open("phone.key").read(),
        "server_pin": spin, "transports": [kind],
        "quic": {"addr": "172.31.0.1:443", "knock_key": knock},
        "ws": {"url": "wss://172.31.0.1:8443/bench", "pin_outer": True},
        "mamba": {"addr": "172.31.0.1:7443", "server_key": smpub, "key": cmpriv, "pub": cmpub},
        "cobra": {"addr": "172.31.0.1:7443"}}
    cfg["tunnels"].append({"id": "t", "name": "T", "type": "snakey", "enabled": True, "conf": json.dumps(conf)})
    cfg["policies"].append({"id": 1, "name": "bench", "enabled": True, "tunnels": ["t"], "cidrs": ["10.99.0.0/24"]})
json.dump(cfg, sys.stdout)
EOF
}

bg() {
	"$@" > /dev/null 2>> "$WORK/bg.log" &
	PIDS="$PIDS $!"
}
wait_for() {
	n=0
	until "$@" > /dev/null 2>&1; do
		n=$((n + 1)); [ $n -gt 500 ] && return 1
		sleep 0.02
	done
}
listening() { ip netns exec $S ss -lnH "$@" | grep -q .; }

server_wireguard() {
	ip netns exec $S env WG_PROCESS_FOREGROUND=1 ./wireguard-go $WGS 2>> bg.log &
	PIDS="$PIDS $!"
	wait_for ip -n $S link show $WGS
	ip netns exec $S wg set $WGS private-key wgs.key listen-port 51820 peer "$(cat wgc.pub)" allowed-ips 10.98.0.2/32
	ip -n $S addr add 10.98.0.1/24 dev $WGS
	ip -n $S link set $WGS up
}
server_snakey() {
	bg ip netns exec $S ./snakey server -config server.json
	wait_for listening -u sport = :443
	wait_for listening -t sport = :8443
	wait_for listening -u sport = :7443
	wait_for listening -t sport = :7443
}
start_helper() { # $1 = tunnel type
	helper_config "$1"
	ip netns exec $C ./snaked -config client.json -socket "$WORK/snake.sock" > snaked.log 2>&1 &
	PIDS="$PIDS $!"
	wait_for test -S "$WORK/snake.sock"
}

case_none() { TARGET=172.31.0.1; }
case_wireguard_go() {
	server_wireguard
	ip netns exec $C env WG_PROCESS_FOREGROUND=1 ./wireguard-go $WGC 2>> bg.log &
	PIDS="$PIDS $!"
	wait_for ip -n $C link show $WGC
	ip netns exec $C wg set $WGC private-key wgc.key peer "$(cat wgs.pub)" endpoint 172.31.0.1:51820 allowed-ips 10.98.0.0/24
	ip -n $C addr add 10.98.0.2/24 dev $WGC
	ip -n $C link set $WGC up
	TARGET=10.98.0.1
}
case_helper_direct() { start_helper direct; TARGET=172.31.0.1; }
case_helper_wireguard() { server_wireguard; start_helper wireguard; TARGET=10.98.0.1; }
case_helper_mamba() { server_snakey; start_helper mamba; TARGET=10.99.0.1; }
case_helper_cobra() { server_snakey; start_helper cobra; TARGET=10.99.0.1; }
case_helper_quic() { server_snakey; start_helper quic; TARGET=10.99.0.1; }
case_helper_ws() { server_snakey; start_helper ws; TARGET=10.99.0.1; }

# ---- conditions: name rate(Mbit/s, 0 = none) one-way-delay loss
CONDITIONS="
clean 0 0ms 0
far 50 30ms 0.01
lossy 20 50ms 0.03
"

echo "condition,case,rep,connect_ms,down_mbps,up_mbps"
while read -r COND RATE DELAY LOSS; do
	[ -n "$COND" ] || continue
	case " ${ONLY:-clean} " in *" $COND "*) ;; *) continue ;; esac
	for CASE in $CASES; do
		for REP in $(seq "$REPS"); do
			ip netns add $S; MADE="$S"
			ip netns add $C; MADE="$S $C"
			for N in $S $C; do
				ip -n $N link set lo up
				ip netns exec $N sysctl -q -w net.core.rmem_max=7500000 net.core.wmem_max=7500000 2>/dev/null || true
			done
			: > emu.out
			./linkemu -ns-a $S -ns-b $C -rate "$RATE" -delay "$DELAY" -loss "$LOSS" > emu.out 2>> bg.log &
			EMU=$!
			i=0
			until grep -q ready emu.out 2>/dev/null; do
				i=$((i + 1))
				if [ $i -gt 200 ] || ! kill -0 $EMU 2>/dev/null; then log "FAIL: the link did not come up"; tail -5 bg.log >&2; exit 1; fi
				sleep 0.05
			done

			ip netns exec $S iperf3 -s -D -1 -p 5201 > /dev/null 2>&1 || true
			ip netns exec $S iperf3 -s -D -1 -p 5202 > /dev/null 2>&1 || true
			wait_for listening -t sport = :5202
			T0=$(date +%s%N)
			case_$CASE
			# Up when a TCP connection to the far side opens (the
			# helper refuses connections while its tunnel connects).
			i=0
			until ip netns exec $C python3 -c "import socket,sys; socket.create_connection(('$TARGET', 5203), 2)" 2>/dev/null; do
				[ $i -eq 0 ] && { ip netns exec $S python3 -c "
import socket
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('0.0.0.0',5203)); s.listen(8)
while True:
    c,_=s.accept(); c.close()" & PIDS="$PIDS $!"; }
				i=$((i + 1))
				if [ $i -gt 600 ]; then log "FAIL: $CASE under $COND did not come up"; tail -20 bg.log snaked.log >&2; exit 1; fi
				sleep 0.05
			done
			CONNECT=$(( ($(date +%s%N) - T0) / 1000000 ))
			DOWN=$(ip netns exec $C iperf3 -c $TARGET -p 5201 -R -t $IPERF_T -P "$STREAMS" -J 2>/dev/null |
				python3 -c 'import json,sys; print(round(json.load(sys.stdin)["end"]["sum_received"]["bits_per_second"]/1e6,1))' || echo 0)
			UP=$(ip netns exec $C iperf3 -c $TARGET -p 5202 -t $IPERF_T -P "$STREAMS" -J 2>/dev/null |
				python3 -c 'import json,sys; print(round(json.load(sys.stdin)["end"]["sum_received"]["bits_per_second"]/1e6,1))' || echo 0)
			echo "$COND,$CASE,$REP,$CONNECT,$DOWN,$UP"
			log "$COND $CASE #$REP: up in ${CONNECT} ms, down $DOWN, up $UP Mbit/s"

			stop_all
			kill $EMU 2>/dev/null || true
			wait $EMU 2>/dev/null || true
			EMU=""
			drop_ns
			rm -f "$WORK/snake.sock"
		done
	done
done <<EOF
$CONDITIONS
EOF
