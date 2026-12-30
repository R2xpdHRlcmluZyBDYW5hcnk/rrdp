"""Real handshake/transfer checks for both families inside tests/route.sh."""
import socket
import struct
import sys
import time
from pathlib import Path


def frame_size(sock, family):
    info = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 8)
    ts = 12 if info[5] & 1 else 0
    return sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG) + ts + (60 if family == 6 else 40)


def serve():
    with socket.socket(socket.AF_INET6) as listener:
        listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("::", 8291))
        listener.listen()
        Path("/run/mtu.ready").touch()
        while True:
            client, peer = listener.accept()
            with client:
                client.settimeout(2)
                family = 4 if peer[0].startswith("::ffff:") else 6
                try:
                    data = client.recv(5000, socket.MSG_WAITALL)
                    if data:
                        client.sendall(struct.pack("!I", frame_size(client, family)) + data)
                except OSError:
                    pass


def transfer(number, sizes, limited=False, loss=False):
    for family, addr in [(4, "203.0.113." + number), (6, "2001:db8:3::" + number)]:
        expected = sizes[0] if len(sizes)==1 else sizes[0 if family == 4 else 1]
        advertised = sizes[2 if family == 4 else 3] if len(sizes)==4 else expected
        with socket.socket(socket.AF_INET if family == 4 else socket.AF_INET6) as sock:
            sock.settimeout(2)
            if limited:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, 1100)
            sock.connect((addr, 8291))
            current = frame_size(sock, family)
            print("IP", family, addr, "local", current, "expected", expected, flush=True)
            if limited:
                assert current <= 1100 + (60 if family == 6 else 40)
            else:
                assert current == expected
            if loss:
                sock.sendall(b"x" * sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG))
                time.sleep(.92)
                assert sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 8)[2] >= 2
                continue
            sock.sendall(b"m" * 5000)
            data = sock.recv(5004, socket.MSG_WAITALL)
            assert data[4:] == b"m" * 5000, len(data)
            peer = struct.unpack("!I", data[:4])[0]
            if limited:
                assert peer <= 1100 + (60 if family == 6 else 40), peer
            else:
                assert peer == advertised, (addr, peer, advertised)


if sys.argv[1] == "serve":
    serve()
elif sys.argv[1] == "ptb":
    dest = sys.argv[2]
    for af, addr, level, opt in [(socket.AF_INET, "203.0.113."+dest, 0, 10),
                                  (socket.AF_INET6, "2001:db8:3::"+dest, 41, 23)]:
        with socket.socket(af, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(level, opt, 2)  # IP[V6]_MTU_DISCOVER, IP_PMTUDISC_DO
            sock.connect((addr, 8292))
            sock.send(b"p" * 1320)
else:
    transfer(sys.argv[1], [int(n) for n in sys.argv[2].split(",")], "limited" in sys.argv, "loss" in sys.argv)
