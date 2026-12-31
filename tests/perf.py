"""Local UDP echo latency, iperf3 results and isolated BPF_PROG_TEST_RUN timings."""
import ctypes as c
import json
import os
from pathlib import Path
import re
import socket
from statistics import median
import struct
import sys
import time


def udp(server):
    endpoint = ('203.0.113.1', 9231)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        if server:
            sock.bind(endpoint)
            while True:
                data, addr = sock.recvfrom(512)
                sock.sendto(data, addr)
        sock.connect(endpoint)
        sock.settimeout(1)
        samples = []
        for seq in range(1100):
            data = seq.to_bytes(64, 'big')
            start = time.monotonic_ns()
            sock.send(data)
            response = sock.recv(128)
            elapsed = time.monotonic_ns() - start
            assert response == data
            if seq >= 100:
                samples.append(elapsed / 1000)
        samples.sort()
        print(json.dumps([samples[499], samples[989]]))


class Run(c.Structure):
    # libbpf bpf_test_run_opts, through the repeat and duration fields.
    _fields_ = [('sz', c.c_size_t), ('data', c.c_void_p), ('out', c.c_void_p),
                ('length', c.c_uint), ('outsize', c.c_uint), ('ctx', c.c_void_p),
                ('ctxout', c.c_void_p), ('ctxlen', c.c_uint), ('ctxoutlen', c.c_uint),
                ('retval', c.c_uint), ('repeat', c.c_int), ('duration', c.c_uint)]


def duration(pid, xdp):
    index = socket.if_nametoindex('eth1')
    for entry in Path('/proc', pid, 'fdinfo').glob('*'):
        try:
            info = dict(line.split(':', 1) for line in entry.read_text().splitlines() if ':' in line)
        except FileNotFoundError:
            continue
        if info.get('link_type', '').strip() != ('xdp' if xdp else 'tcx'):
            continue
        if int(info['ifindex']) == index and (xdp or 'ingress' in info['attach_type']):
            break
    else:
        raise RuntimeError('expected program not attached')
    lib = c.CDLL('libbpf.so.1', use_errno=True)
    fd = lib.bpf_prog_get_fd_by_id(int(info['prog_id']))
    assert fd >= 0
    # A repeated test run can reuse an skb. Leave TTL headroom for all 64 calls.
    ip = struct.pack('!BBHHHBBH4s4s', 69, 0, 92, 1, 0, 255, 17, 0,
                     socket.inet_aton('10.1.0.2'), socket.inet_aton('203.0.113.1'))
    checksum = sum(struct.unpack('!10H', ip))
    while checksum >> 16:
        checksum = (checksum & 65535) + (checksum >> 16)
    ip = ip[:10] + struct.pack('!H', checksum ^ 65535) + ip[12:]
    packet = (bytes.fromhex('0200000000010200000000020800') + ip
              + struct.pack('!HHHH', 36001, 9231, 72, 0) + bytes(64))
    data = c.create_string_buffer(packet)
    # __sk_buff through ifindex. For XDP use the synthetic device provided by the kernel.
    ctx = (c.c_uint * 11)()
    ctx[10] = index
    opt = Run(sz=c.sizeof(Run), data=c.addressof(data), length=len(packet), repeat=64)
    if not xdp:
        opt.ctx = c.addressof(ctx)
        opt.ctxlen = c.sizeof(ctx)
    times = []
    try:
        for i in range(221):
            rc = lib.bpf_prog_test_run_opts(fd, c.byref(opt))
            assert rc == 0 and opt.retval == (4 if xdp else 7), (rc, c.get_errno(), opt.retval)
            if i >= 20:
                times.append(opt.duration)
    finally:
        os.close(fd)
    return median(times)


def check_counters(log, mode):
    counts = re.findall(r'TCX tx=(\d+) nat=(\d+) deny=(\d+) invalid=(\d+) miss=(\d+) mtu=(\d+) error=(\d+)', log)
    tx, nat, deny, invalid, miss, mtu, error = map(int, counts[-1])
    assert tx > 2000 and not (nat or deny or invalid or miss or mtu or error), counts[-1]
    if mode == 'generic':
        assert int(re.findall(r'kept: (\d+)', log)[-1]) >= 2000
        assert int(re.findall(r'redirect_failed: (\d+)', log)[-1]) == 0


def streams(n, label, mode, base):
    check_counters(Path('/run/active.log').read_text(), mode)
    peers = {tuple(line.split()[-2:]) for line in Path('/run/established').read_text().splitlines()}
    sizes = []
    gbps = 0
    retries = 0
    for i in range(10):
        result = json.loads(Path(f'/run/client{i}').read_text())
        assert 'error' not in result, result.get('error')
        target = f'203.0.113.1:{int(base) + i}'
        connections = result['start']['connected']
        assert len(connections) == len(result['end']['streams']) == 100
        for sock in connections:
            source = f"{sock['local_host']}:{sock['local_port']}"
            assert (source, target) in peers, (source, target, len(peers))
        sizes.extend(s['receiver']['bytes'] for s in result['end']['streams'])
        gbps += result['end']['sum_received']['bits_per_second'] / 1e9
        retries += result['end']['sum_sent']['retransmits']
    assert len(peers) == 1010 and len(sizes) == 1000 and min(sizes) > 0, (len(peers), min(sizes))
    print(n, label, mode, gbps, retries, len(sizes), len(peers), min(sizes), median(sizes),
          sep=',', flush=True)


def report(pid, n, label, mode):
    result = json.loads(Path('/run/client').read_text())['end']
    lat = json.loads(Path('/run/latency').read_text())
    check_counters(Path('/run/rr.log').read_text(), mode)
    print(n, label, mode, result['sum_received']['bits_per_second'] / 1e9,
          result['sum_sent']['retransmits'], *lat, duration(pid, False),
          duration(pid, True) if mode == 'generic' else '', sep=',', flush=True)


if sys.argv[1] == 'measure':
    report(*sys.argv[2:])
elif sys.argv[1] == 'streams':
    streams(*sys.argv[2:])
else:
    udp(sys.argv[1] == 'echo')
