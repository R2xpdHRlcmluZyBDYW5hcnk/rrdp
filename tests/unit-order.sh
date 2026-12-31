#!/bin/bash
# Stop, restart and activation must be independent in both package families.
set -euo pipefail
cd "$(dirname "$0")/.."
units=(rrdp.service examples/relay-io.conf)
for name in ipv4-relay ipv6-relay; do
    units+=("components/$name/$name.service")
done
awk '
    /^[[:space:]]*[#;]/ {next}
    /^[[:space:]]*PartOf[[:space:]]*=/ ||
    (/^[[:space:]]*(BindsTo|Requires|Requisite|Wants|Upholds|Conflicts|PropagatesStopTo|StopPropagatedFrom|PropagatesReloadTo|ReloadPropagatedFrom|WantedBy|RequiredBy)[[:space:]]*=/ &&
     /(router-route|rrdp|ipv[46]-relay)\.service/) {
        print FILENAME ":" FNR ": unexpected dependency: " $0 > "/dev/stderr"
        bad=1
    }
    END {exit bad}
' "${units[@]}"
grep -qx 'After=rrdp.service' examples/relay-io.conf
