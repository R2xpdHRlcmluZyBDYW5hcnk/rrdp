"""Exercise one directional UDP flow across several weight updates."""
import socket
import struct
import time
from pathlib import Path

def mac(dev):
    text = Path('/sys/class/net', dev, 'address').read_text().strip()
    return bytes.fromhex(text.replace(':', ''))

source = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
source.bind(('rf-b', 0))
dest = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
dest.bind(('192.0.2.2', 5678))
dest.settimeout(2)
eth = mac('rf-a') + mac('rf-b') + b'\x08\x00'
hdr = bytes.fromhex('450000200000000040110000c0000201c0000202')
checksum = sum(struct.unpack('!10H', hdr))
while checksum > 65535:
    checksum = (checksum & 65535) + (checksum >> 16)
hdr = hdr[:10] + struct.pack('!H', 65535-checksum) + hdr[12:]
for base in range(0, 1024, 32):
    for n in range(base, base+32):
        source.send(eth + hdr + struct.pack('!HHHHI', 1234, 5678, 12, 0, n))
    for n in range(base, base+32):
        data = dest.recv(16)
        if data != struct.pack('!I', n):
            raise RuntimeError('UDP sequence mismatch')
    time.sleep(.015)
print('1024 UDP datagrams received in order')
