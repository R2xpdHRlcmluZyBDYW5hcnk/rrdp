"""A dynamically created L3 interface, with a route outside table main."""
import fcntl
import os
import select
import socket
import struct
import time

fd = os.open("/dev/net/tun", os.O_RDWR)
fcntl.ioctl(fd, 0x400454ca, struct.pack("16sH", b"mesh0", 0x1001))
open("/run/mesh.ready", "w").close()
expected = {socket.inet_aton(x) for x in ("10.1.0.2","10.3.0.2","10.5.0.1")}
end = time.monotonic()+12
while expected and time.monotonic() < end:
    if not select.select([fd], [], [], .5)[0]:
        continue
    packet = os.read(fd, 65536)
    if packet[0] >> 4 != 4 or packet[9] != 17:
        continue
    assert packet[16:20] == socket.inet_aton("198.51.100.45")
    assert packet[28:] == b"mesh echo"
    expected.discard(packet[12:16])
    os.write(fd, packet[:12]+packet[16:20]+packet[12:16]+packet[22:24]+packet[20:22]+packet[24:])
assert not expected, expected
print("hotplug TUN and host routing PASS")
