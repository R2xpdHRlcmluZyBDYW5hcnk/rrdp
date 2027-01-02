"""Run inside the private router namespace of dpdk-lab.sh (Python 3.12+)."""
import ctypes
from itertools import count
import os
from pathlib import Path
import socket
import subprocess
import sys

binary, pid, mode = sys.argv[1:]
config = Path("/run/test.toml")
base = config.read_text()
ports = Path("/run/ports.toml")
original = Path("/proc/self/ns/net")
udp_ports = count(12000)
assert original.readlink() != Path("/proc/1/ns/net").readlink()


def endpoint(ns, ip, port=0):
    with original.open("rb") as home:
        if ns:
            with open(f"/run/netns/ns{ns}", "rb") as target:
                os.setns(target, os.CLONE_NEWNET)
        try:
            sock = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET)
            sock.settimeout(2)
            sock.bind((ip, port))
            if port:
                sock.listen()
            return sock
        finally:
            os.setns(home.fileno(), os.CLONE_NEWNET)


def connect(server, blocked=False):
    client = endpoint(1, "2001:db8:1::2" if server.family == socket.AF_INET6 else "10.1.0.2")
    if blocked:
        client.settimeout(0.5)
        with client:
            try:
                client.connect(server.getsockname())
            except TimeoutError:
                return
            raise AssertionError("new connection should be blocked")
    client.connect(server.getsockname())
    peer = server.accept()[0]
    peer.settimeout(2)
    return client, peer


def exchange(pair):
    a, b = pair
    a.sendall(b"X")
    assert b.recv(1) == b"X"
    b.sendall(b"Y")
    assert a.recv(1) == b"Y"


def identity():
    return (Path(f"/proc/{pid}/stat").read_text().split()[21],
            *(socket.if_nametoindex(f"eth{i}") for i in (1, 2)))


def reload(text, expect="OK "):
    config.write_text(text)
    proc = subprocess.run([binary, "reload"], capture_output=True, text=True, timeout=10)
    assert (proc.returncode == 0) == (expect == "OK "), proc
    assert expect in proc.stdout + proc.stderr, proc
    assert identity() == before
    exchange(management)
    exchange(transit)


def policy(*rows):
    return base + "".join("\n[[routing.rules]]\n" + row.replace(",", "\n") + "\n" for row in rows)


def local_socket(name):
    assert ctypes.CDLL(None).prctl(15, name, 0, 0, 0) == 0
    return socket.socket(socket.AF_INET, socket.SOCK_DGRAM)


def send(sock, delivered, mark=0, dscp=0):
    # Each destination port makes a fresh flow, even on the same socket.
    with original.open("rb") as home, open("/run/netns/ns2", "rb") as target:
        os.setns(target, os.CLONE_NEWNET)
        try:
            receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            receiver.bind(("10.2.0.2", next(udp_ports)))
        finally:
            os.setns(home.fileno(), os.CLONE_NEWNET)
    with receiver:
        receiver.settimeout(1 if delivered else 0.3)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, dscp << 2)
        sock.sendto(b"local", receiver.getsockname())
        try:
            assert receiver.recv(32) == b"local" and delivered
        except TimeoutError:
            assert not delivered


before = identity()
host = endpoint(0, "10.1.0.1", 2222)
remote = endpoint(2, "10.2.0.2", 9431)
management = connect(host)
transit = connect(remote)
exchange(management)
exchange(transit)
blocked = base + '\n[[routing.rules]]\nprotocol="tcp"\ndestination="*:9431"\noutput="block"\n'
reload(blocked)
connect(remote, blocked=True)
reload(base + "\n[invalid", "retained")
reload(base.replace('action="allow"', 'output="allow"', 1), "action")
reload(base.replace('\noutput="direct"', '\naction="direct"', 1), "output")
reload(base.replace('managed_interfaces = [', 'managed_interfaces = ["unused0",'), "managed_interfaces")
connect(remote, blocked=True)
reload(base.replace("sessions = 65536", "sessions = 65535"), "routing.conntrack")
reload(base.replace("early=true", "early=false", 1), "early")
reload(base + '\n[[routing.rules]]\ngeoip="geoip:missing"\noutput="direct"\n', "GeoIP")
# Refuse the first socket hook after staging. Only mask the lab's private mount.
assert Path("/proc/self/ns/mnt").readlink() != Path("/proc/1/ns/mnt").readlink()
alpha = 'local=true,process="rr-alpha",output="block"'
beta = 'local=true,process="rr-beta",output="block"'
subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/sys/fs/cgroup"], check=True)
try:
    reload(policy(alpha), "attach socket hook")
finally:
    subprocess.run(["umount", "/sys/fs/cgroup"], check=True)
if mode == "dpdk":
    old = ports.read_text()
    ports.write_text(old.replace("wire1", "other"))
    reload(base, "ports.toml")
    ports.write_text(old)
connect(remote, blocked=True)
reload(base)
exchange(connect(remote))
first = 'local=true,mark=4096,output="direct"'
second = 'local=true,mark=524288,output="direct"'
tos = 'local=true,dscp=5,output="direct"'
root = 'local=true,uid=0,output="block"'
reload(policy(first, second, tos, alpha))
with local_socket(b"rr-alpha") as sock:
    send(sock, True, mark=4097)
    send(sock, True, mark=524288)
    send(sock, True, dscp=5)
    send(sock, False)
    reload(policy(second, first, tos, alpha))
    send(sock, True, mark=4096)
    send(sock, False)
    reload(policy(second, first, tos, beta, alpha))
    send(sock, False)
    reload(policy(alpha, first, second))
    send(sock, False, mark=4096)
    reload(policy(beta))
    send(sock, True)
    with local_socket(b"rr-beta") as fresh:
        send(fresh, False)
        absent = 'local=true,service="rr-absent.service",output="block"'
        reload(policy(absent, first, root))
        send(fresh, False)
        send(fresh, True, mark=4096)
reload(base)
print(f"{mode}: local mark, DSCP, UID, socket creation and process reload OK")
remote6 = endpoint(2, "2001:db8:2::2", 9431)
src = 'mac="02:00:00:00:01:02"'
dst = 'destination_mac="02:00:00:00:01:01"'
deny = f'{src},{dst},protocol="tcp",destination="*:9431",output="block"'
reload(policy(deny))
connect(remote, blocked=True)
connect(remote6, blocked=True)
reload(policy('mac="02:00:00:00:01",output="direct"'), "invalid source MAC")
connect(remote, blocked=True)
for miss in [deny.replace("01:02", "01:03"), deny.replace("01:01", "01:04")]:
    reload(policy(miss))
    exchange(connect(remote))
    exchange(connect(remote6))
reload(policy(f'{src},output="direct"', deny))
exchange(connect(remote))
reload(policy(f'{dst},destination="*:9431",output="block"'))
connect(remote6, blocked=True)
reload(policy(f'{src},destination="*:9432",output="gaming"', 'destination="*:9432",output="block"'))
subprocess.run([sys.executable, "tests/dpdk-policy.py", "mac"], check=True)
reload(base)
print(f"{mode}: Ethernet source, destination, IPv4/IPv6 and TUN steering OK")
acl = base.replace('{interface="eth1",action="allow"}',
                   '{interface="eth1",protocol="tcp",destination="*:9431",action="drop"},\n'
                   '    {interface="eth1",action="allow"}')
assert acl != base
reload(acl)
connect(remote, blocked=True)
reload(acl.replace('protocol="tcp",destination="*:9431"', src + ',protocol="tcp",destination="*:9431"'))
connect(remote, blocked=True)
reload(acl.replace('protocol="tcp",destination="*:9431"', dst.replace("01:01", "01:04") + ',protocol="tcp",destination="*:9431"'))
exchange(connect(remote))
reload(base)
exchange(connect(remote))
print(f"{mode}: live TCP management and transit, new policy, rollback and unchanged ifindices OK")
