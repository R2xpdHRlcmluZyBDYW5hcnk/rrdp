#!/bin/bash
# Exercise the installed daemon and its actual curl/sha256sum download path.
set -euo pipefail
source tests/route-lab.sh
ip -n ns2 addr add 203.0.113.2/32 dev lo
ip -n ns2 addr add 2001:db8:3::2/128 dev lo nodad
sed -i -e 's!^geoip_file = .*!geoip_file = "/run/geoip.dat"!' -e 's/^update = false/update = true/' \
    -e 's!^url = .*!url = "https://127.0.0.1:8443/geoip.dat"!' -e 's!^checksum_url = .*!checksum_url = "https://127.0.0.1:8443/hash"!' \
    -e 's/^interval_seconds = .*/interval_seconds = 3/;s/^retry_seconds = .*/retry_seconds = 2/;s/^prefixes = .*/prefixes = 256/' /run/test.toml
cat >>/run/test.toml <<'EOF'
[[routing.rules]]
geoip="geoip:lab"
output="block"
EOF
sysctl -qw net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0
export NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 CURL_CA_BUNDLE=/run/cert.pem
openssl req -x509 -newkey rsa:2048 -keyout /run/key.pem -out /run/cert.pem -days 1 -nodes \
    -subj /CN=127.0.0.1 -addext subjectAltName=IP:127.0.0.1 2>/dev/null
echo 1 >/run/mode
python3 tests/geoip.py source >/run/server.log 2>&1 &
source_pid=$!
ip netns exec ns2 python3 tests/geoip.py echo >/run/echo.log 2>&1 &
echo_pid=$!
trap 'kill "$source_pid" "$echo_pid" "${pid:-0a}" 2>/dev/null || :; tail -4 /run/echo.log; tail -4 /run/server.log; grep -E "GeoIP|Error|READY" /run/log | tail -20' EXIT
for i in {1..100};do [[ -f /run/echo-ready && -f /run/source-ready ]] && break; sleep .04;done
test -f /run/echo-ready && test -f /run/source-ready
# A file mount makes rename fail even for root, after BPF staging succeeded.
mount --bind /run/geoip.dat /run/geoip.dat
"$bin" run /run/test.toml >/run/log 2>&1 &
pid=$!
for i in {1..150};do grep -q READY /run/log && break; sleep .04;done
grep READY /run/log
ip netns exec ns1 python3 -u tests/geoip.py check &
client=$!
for i in {1..300};do test -e /run/checked-rename && break; sleep .05;done
test -e /run/checked-rename
umount /run/geoip.dat
wait "$client"
kill -0 "$pid"
kill "$pid"
wait "$pid" || :
cp /run/geoip.dat /run/accepted
echo combined >/run/mode
if "$bin" fetch /run/test.toml >/run/fetch.log 2>&1;then exit 1;fi
grep 'prefix limit exceeded' /run/fetch.log
cmp /run/accepted /run/geoip.dat
"$bin" plan /run/test.toml
echo 'retained cache after failed manual fetch PASS'
