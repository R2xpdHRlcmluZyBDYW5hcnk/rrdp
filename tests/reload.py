"""Run inside the private router namespace of dpdk-lab.sh (Python 3.12+)."""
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
assert original.readlink() != Path("/proc/1/ns/net").readlink()


def endpoint(ns, ip, port=0):
    with original.open("rb") as home:
        if ns:
            with open(f"/run/netns/ns{ns}", "rb") as target:
                os.setns(target, os.CLONE_NEWNET)
        try:
            sock = socket.socket()
            sock.settimeout(2)
            sock.bind((ip, port))
            if port:
                sock.listen()
            return sock
        finally:
            os.setns(home.fileno(), os.CLONE_NEWNET)


def connect(server, blocked=False):
    client = endpoint(1, "10.1.0.2")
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
reload(base.replace("sessions = 65536", "sessions = 65535"), "restart")
reload(base.replace("early=true", "early=false", 1), "early")
reload(base + '\n[[routing.rules]]\ngeoip="geoip:missing"\noutput="direct"\n', "GeoIP")
# This fails during staging, after some inactive filters have been written.
reload(base + '\n[[routing.rules]]\nlocal=true\nprocess="newname"\noutput="direct"\n', "process")
if mode == "dpdk":
    old = ports.read_text()
    ports.write_text(old.replace("wire1", "other"))
    reload(base, "ports.toml")
    ports.write_text(old)
connect(remote, blocked=True)
reload(base)
exchange(connect(remote))
acl = base.replace('{interface="eth1",output="allow"}',
                   '{interface="eth1",protocol="tcp",destination="*:9431",output="drop"},\n'
                   '    {interface="eth1",output="allow"}')
assert acl != base
reload(acl)
connect(remote, blocked=True)
reload(base)
exchange(connect(remote))
print(f"{mode}: live TCP management and transit, new policy, rollback and unchanged ifindices OK")
