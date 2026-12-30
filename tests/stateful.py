"""One-way UDP must not live as long as a sustained, two-way UDP session."""
import socket
import sys
import time

server = sys.argv[1] == "server"
for family, addr in [(socket.AF_INET,"203.0.113.1"),(socket.AF_INET6,"2001:db8:3::1")]:
    def sock():
        sk=socket.socket(family,socket.SOCK_DGRAM)
        sk.settimeout(4)
        return sk
    port=5888
    if server:
        s=sock()
        s.bind((addr,port))
        open("/run/state"+addr,"w").close()
        # Independent five-tuples may arrive on different CPUs in either order.
        peers=dict(s.recvfrom(100) for _ in range(2))
        assert set(peers)=={b"short", b"long"},peers
        short,long=peers[b"short"],peers[b"long"]
        assert short!=long
        s.sendto(b"long",long)
        other=sock()
        other.sendto(b"wrong port",long)
        time.sleep(1.2)
        s.sendto(b"keep",long)
        time.sleep(2.25)
        s.sendto(b"expired",short)
        s.sendto(b"alive",long)
    else:
        import os
        for _ in range(500):
            if os.path.exists("/run/state"+addr): break
            time.sleep(.01)
        short=sock()
        long=sock()
        short.sendto(b"short",(addr,port))
        long.sendto(b"long",(addr,port))
        for expected in (b"long",b"keep",b"alive"):
            assert long.recv(100)==expected
        short.settimeout(.3)
        try:
            short.recv(100)
            raise AssertionError("expired reply accepted")
        except TimeoutError: pass
        print("UDP reverse tuple and aging PASS",addr,flush=True)
