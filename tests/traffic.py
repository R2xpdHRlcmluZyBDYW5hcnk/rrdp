"""Exercise both directions through real kernel hooks, including a userspace TUN."""
import fcntl, os, socket as s, struct, sys, time

role = sys.argv[1]
if role == "second":
    import select
    fd = os.open("/dev/net/tun", os.O_RDWR)
    fcntl.ioctl(fd, 0x400454ca, struct.pack("16sH", b"other0", 0x1001))
    end=time.monotonic()+3
    while time.monotonic()<end and select.select([fd],[],[],3)[0]:
        p=os.read(fd,65536)
        if p[0]>>4==4 and p[1]>>2==5 and p[9]==1:
            print("second TUN PASS")
            sys.exit(0)
    raise AssertionError("wrong secondary route")

if role == "tun":
    fd = os.open("/dev/net/tun", os.O_RDWR)
    fcntl.ioctl(fd, 0x400454ca, struct.pack("16sH", b"alt0", 0x1001))
    open("/run/tun.ready", "w").close()
    seen = set()
    while True:
        p = os.read(fd, 65536)
        v = p[0] >> 4
        proto = p[9 if v == 4 else 6]
        if v == 6 and proto == 58 and p[40] != 128:
            continue
        if proto in (1,58,47,253,17):
            seen.add((v,proto))
            with open("/run/seen", "w") as f:
                print(sorted(seen),file=f)
        # Emulate a remote UDP service by swapping IP addresses and ports.
        if proto == 17:
            a,b,n = (12,16,20) if v==4 else (8,24,40)
            assert p[n+2:n+4] == struct.pack("!H",9090)
            os.write(fd,p[:a]+p[b:n]+p[a:b]+p[n+2:n+4]+p[n:n+2]+p[n+4:])

def receive(sock,typ):
    data = b""
    while len(data)<256:
        buf = sock.recv(256-len(data))
        assert buf
        data += buf
        if typ==s.SOCK_DGRAM:
            break
    return data

for fam, addr, translated in [(s.AF_INET,"203.0.113.1","10.2.0.1"),(s.AF_INET6,"2001:db8:3::1","2001:db8:2::1")]:
    def dscp(sock):
        if fam == s.AF_INET:
            sock.setsockopt(s.IPPROTO_IP,s.IP_TOS,16)
        else:
            sock.setsockopt(s.IPPROTO_IPV6,s.IPV6_TCLASS,16)
    for typ, port in [(s.SOCK_DGRAM,7070),(s.SOCK_DGRAM,7075),(s.SOCK_STREAM,7073),(s.SOCK_DGRAM,9090)]:
        sock=s.socket(fam,typ)
        sock.settimeout(4)
        if role=="server":
            if port==9090:
                continue
            sock.bind((addr,port))
            if typ==s.SOCK_DGRAM: open("/run/listen"+addr+str(port),"w").close()
            if typ==s.SOCK_STREAM:
                sock.listen(1)
                open("/run/listen"+addr+str(port),"w").close()
                sock,peer=sock.accept()
            for i in range(32):
                if typ==s.SOCK_DGRAM:
                    data,peer=sock.recvfrom(1024)
                    sock.sendto(data,peer)
                else:
                    data=receive(sock,typ)
                    sock.sendall(data)
                assert peer[0]==translated,peer
        else:
            if typ==s.SOCK_DGRAM:
                if port == 9090:
                    sock.bind(("0.0.0.0" if fam==s.AF_INET else "::",31001))
                    sock.setsockopt(s.IPPROTO_IP if fam==s.AF_INET else s.IPPROTO_IPV6,
                                    s.IP_TOS if fam==s.AF_INET else s.IPV6_TCLASS,8)
                elif port==7070:
                    dscp(sock)
            if port!=9090:

                for _ in range(300):
                    if os.path.exists("/run/listen"+addr+str(port)): break
                    time.sleep(.01)
            sock.connect((addr,port))
            for i in range(32):
                data=bytes([i])*256
                sock.sendall(data)
                assert receive(sock,typ)==data
            print("echo",addr,port,"PASS",flush=True)
        sock.close()
    if role=="client":
        for proto in [47,253]:
            with s.socket(fam,s.SOCK_RAW,proto) as sock:
                dscp(sock)
                sock.sendto(bytes(48),(addr,0))
        with s.socket(fam,s.SOCK_DGRAM) as sock:
            for i in range(3):
                sock.sendto(b"test",(addr,7072))
