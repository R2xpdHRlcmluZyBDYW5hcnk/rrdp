#!/bin/bash
# Source from dpdk-lab.sh only. No host network, D-Bus or saved profiles.
set -euo pipefail
[[ ${RR_LAB_ENTERED:-} == 1 && ${CHECK_BOOT:-0} == 1 ]]
[[ $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]]
[[ $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" ]]
[[ $(stat -f -c %T /run) == tmpfs && -e /run/ports.toml ]]
[[ $(stat -c %d /run) != "$(stat -c %d /proc/1/root/run)" ]]
mkdir -p /run/no-profiles
if [[ -d /etc/NetworkManager ]];then mount --bind /run/no-profiles /etc/NetworkManager;fi
mkdir -p /run/dbus /run/NetworkManager/system-connections
mount -t tmpfs tmpfs /var/lib
mkdir -p /var/lib/NetworkManager
cat >/run/dbus.conf <<'EOF'
<busconfig>
<type>system</type>
<listen>unix:path=/run/dbus/system_bus_socket</listen>
<policy context="default"><allow user="root"/><allow own="*"/><allow send_destination="*"/><allow receive_sender="*"/></policy>
</busconfig>
EOF
dbus-daemon --config-file=/run/dbus.conf --nofork >/run/dbus.log 2>&1 &
sleep .15
cat > /run/NetworkManager.conf <<'EOF'
[main]
plugins=keyfile
dns=none
rc-manager=unmanaged
no-auto-default=*
[connectivity]
enabled=false
[keyfile]
unmanaged-devices=*;except:interface-name:eth1;except:interface-name:eth2
[device-router-ports]
match-device=interface-name:eth1;interface-name:eth2
managed=1
keep-configuration=no
EOF
umask 077
for i in 1 2;do
 if [ "$i" = 1 ];then
  proto=(ipv4.method manual ipv4.addresses 10.1.0.1/24 ipv4.route-metric 100 ipv6.method manual ipv6.addresses 2001:db8:1::1/64 ipv6.route-metric 100)
 else
  proto=(ipv4.method auto ipv4.dhcp-client-id 01:02:00:00:00:02:01 ipv4.route-metric 100 ipv4.may-fail no ipv6.method auto ipv6.route-metric 101)
 fi
 nmcli --offline con add type tun mode tap ifname eth$i con-name rrdp-eth$i tun.pi yes tun.multi-queue yes tun.vnet-hdr no match.driver tun connection.autoconnect yes connection.autoconnect-retries 0 ipv6.addr-gen-mode eui64 "${proto[@]}" >/run/NetworkManager/system-connections/$i.nmconnection
done
dhcp_flags=()
if [[ ${CHECK_BROADCAST:-0} == 1 ]]; then dhcp_flags+=(--dhcp-broadcast);fi
ip netns exec ns2 dnsmasq -k --user=root --port=0 --interface=p2 --bind-interfaces "${dhcp_flags[@]}" --dhcp-range=10.2.0.5,10.2.0.20,255.255.255.0,5m --dhcp-option=3,10.2.0.2 --dhcp-leasefile=/run/dhcp.lease --log-dhcp --log-facility=- --enable-ra --dhcp-range=::,constructor:p2,ra-only,64,1h >/run/dnsmasq.log 2>&1 &
sleep .25
mkdir -p /run/udev/data
for n in eth1 eth2;do echo "I:100001" > /run/udev/data/n$(cat /sys/class/net/$n/ifindex);done
NetworkManager --no-daemon --config=/run/NetworkManager.conf --debug >/run/nm.log 2>&1 &
sleep 1
for j in {1..28};do
 if ip -4 route show default dev eth2|grep -q 'proto dhcp' && ip -6 route show default dev eth2 |grep -q 'proto ra';then break;fi
 sleep .5
done
test -e /sys/fs/bpf/rrdp-65746832-in
test "$(nmcli -g GENERAL.CONNECTION dev show eth1)" = rrdp-eth1
test "$(nmcli -g GENERAL.CONNECTION dev show eth2)" = rrdp-eth2
ip -4 route show default dev eth2|grep -q 'proto dhcp'
ip -6 route show default dev eth2|grep -q 'proto ra'
ip netns exec ns1 ping -W2 -c1 10.1.0.1
ip netns exec ns1 ping -W2 -c1 10.2.0.2
ip netns exec ns1 ping -6 -W2 -c1 2001:db8:2::2
echo 'NetworkManager TAP boot and DHCP/RA PASS'
kill -TERM "$rpid"
wait "$rpid"
sleep 5
test ! -e /sys/class/net/eth1
test ! -e /sys/class/net/eth2
echo 'No phantom TAPs PASS'
"$bin" serve /run/test.toml >/run/again 2>&1 &
rpid=$!
for i in {1..90};do test -e /sys/class/net/eth2 && break;sleep .1;done
for n in eth1 eth2;do echo "I:100001" > /run/udev/data/n$(cat /sys/class/net/$n/ifindex);done
# No udev daemon runs in the lab. Re-read the synthetic udev records.
for j in {1..45};do grep -q 'READY DPDK' /run/again && break;sleep .1;done
kill -0 "$rpid"
grep -q 'READY DPDK' /run/again
echo 'Restart and isolated port reuse PASS'
kill -TERM "$rpid"; wait "$rpid"
exit 0
