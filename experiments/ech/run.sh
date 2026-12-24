#!/bin/bash
# run.sh BROWSER DNS WAY: one browser against the mock sites, as root, in a
# network of its own with nothing outside it. Results: $OUT/BROWSER-DNS-WAY
# BROWSER: chrome, edge, firefox. DNS: system, auto, secure. WAY: see main.go.
B=$1 D=$2 W=$3 HERE=$(cd "$(dirname "$0")" && pwd)
R=${OUT:-$HERE/results}/$B-$D-$W; rm -rf "$R"; mkdir -p "$R"; export B D W R HERE
exec unshare -nm bash -c '
ip link set lo up; ip addr add 203.0.113.1/24 dev lo
ip link add d0 type dummy && ip link set d0 up && ip addr add 198.51.100.2/24 dev d0 && ip route add default via 198.51.100.1
echo "nameserver 203.0.113.53" > $R/resolv; mount --bind $R/resolv /etc/resolv.conf
$HERE/echlab -way $W -dir $R 2>$R/lab.err & L=$!
for i in $(seq 100); do [ -e $R/ready ] && break; sleep .1; done
env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy HOME=$R/home timeout 90 python3 $HERE/drive.py $B $D $R >$R/out.json 2>$R/drive.err
kill $L'
