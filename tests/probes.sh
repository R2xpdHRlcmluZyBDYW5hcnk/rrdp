#!/bin/bash
set -euo pipefail
source tests/route-lab.sh
: "${RELAY6:?set RELAY6 to the IPv6 relay executable}"
# Exercise the packaged default error level, including old configurations.
sed -i -e '/^log_level =/d' -e '/^\[routing.relay_io\]/,$s/^enabled = false/enabled = true/' \
    -e 's/^probe_timeout_ms = .*/probe_timeout_ms = 700/' /run/test.toml
cat >>/run/test.toml <<'EOF'
[[routing.rules]]
protocol="udp"
output="direct"
EOF
for i in 1 2;do
    ip -6 addr replace fe80::$i:1/64 dev eth$i nodad
    ip -n ns$i -6 addr replace fe80::$i:2/64 dev p$i nodad
done
cat >/run/relay.json <<'EOF'
{"global":{},"interfaces":{"lan":{"ifname":"eth1","master":false},"wan":{"ifname":"eth2","master":true}}}
EOF
python3 tests/probes.py "$bin"
