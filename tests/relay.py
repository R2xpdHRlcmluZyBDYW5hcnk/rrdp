"""Check DHCPv4 forwarding, DHCPv6 relay/reply and IPv6 RA delivery."""
import socket as s
import os
import struct
import sys
import time

server = sys.argv[1] == 'server'
interface = 'p2' if server else 'p1'
index = s.if_nametoindex(interface)
def bound(family, port):
    sock=s.socket(family,s.SOCK_DGRAM)
    sock.setsockopt(s.SOL_SOCKET,s.SO_BINDTODEVICE,interface.encode()+b'\0')
    sock.bind(('',port))
    sock.settimeout(4)
    return sock

v4=bound(s.AF_INET,67 if server else 68)
v6=bound(s.AF_INET6,547 if server else 546)
v6.setsockopt(s.IPPROTO_IPV6,s.IPV6_MULTICAST_IF,index)
icmp=s.socket(s.AF_INET6,s.SOCK_RAW,s.IPPROTO_ICMPV6)
icmp.setsockopt(s.SOL_SOCKET,s.SO_BINDTODEVICE,interface.encode()+b'\0')
icmp.setsockopt(s.IPPROTO_IPV6,s.IPV6_MULTICAST_IF,index)
icmp.setsockopt(s.IPPROTO_IPV6,s.IPV6_MULTICAST_HOPS,255)
icmp.settimeout(4)
if os.getenv('CHECK_RS_RETRY') == '1':
    if server:
        # The first three router solicitations (at 0, 4 and 8 s) go unanswered.
        time.sleep(15)
        icmp.setsockopt(s.IPPROTO_IPV6, s.IPV6_JOIN_GROUP,
                        s.inet_pton(s.AF_INET6, 'ff02::2')+struct.pack('I', index))
        deadline = time.monotonic()+35
        while True:
            icmp.settimeout(max(0, deadline-time.monotonic()))
            packet, peer = icmp.recvfrom(4096)
            if packet[:2] == b'\x85\0' and peer[0] == 'fe80::2:1':
                break
        print('Router solicitation after initial burst PASS', flush=True)
    else:
        icmp.settimeout(55)
    v4.settimeout(55)
    v6.settimeout(55)
xid=b'\x12\x34\x56'
if server:
    v6.setsockopt(s.IPPROTO_IPV6,s.IPV6_JOIN_GROUP,s.inet_pton(s.AF_INET6,'ff05::1:3')+struct.pack('I',index))
    msg,peer=v4.recvfrom(4096)
    assert msg[24:28]==s.inet_aton('10.2.0.1') and msg[4:8]==b'Test'
    msg=bytearray(msg)
    msg[0]=2
    msg[16:20]=s.inet_aton('10.2.0.99')
    msg[242]=2
    v4.sendto(msg,('10.2.0.1',67))
    packet,src=v6.recvfrom(4096)
    assert packet[0]==12 and packet[-3:]==xid
    v6.sendto(b'\x0d'+packet[1:46]+b'\x07'+xid,('2001:db8:2::1',547))
    icmp.sendto(struct.pack('!BBHBBHII',134,0,0,64,0,333,0,0),('ff02::1',0,0,index))
else:
    msg=bytearray(240)
    msg[:3]=bytes([1,1,6])
    msg[4:8]=b'Test'
    msg[10]=128
    msg[28:34]=bytes.fromhex('020000000042')
    msg[236:]=bytes.fromhex('63825363350101ff')
    v4.setsockopt(s.SOL_SOCKET,s.SO_BROADCAST,1)
    v4.sendto(msg,('255.255.255.255',67))
    offer,_=v4.recvfrom(4096)
    assert offer[0]==2 and offer[4:8]==b'Test'
    print('DHCPv4 roundtrip PASS',flush=True)
    v6.sendto(b'\x01'+xid,('ff02::1:2',547,0,index))
    response,_=v6.recvfrom(4096)
    assert response==b'\x07'+xid
    print('DHCPv6 roundtrip PASS',flush=True)
    while True:
        packet=icmp.recv(4096)
        if packet[0]==134 and packet[6:8]==struct.pack('!H',333):break
    print('RA PASS')
