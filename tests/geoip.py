"""Local HTTPS GeoIP fixtures and flow checks for geoip.sh."""
import hashlib
import http.server
from ipaddress import ip_address
from pathlib import Path
import os
import socket
import socketserver
import ssl
import sys
import threading
import time

CACHE = Path("/run/geoip.dat")
MODE = Path("/run/mode")
LOG = Path("/run/log")
FAMILIES = [(socket.AF_INET, "203.0.113."), (socket.AF_INET6, "2001:db8:3::")]


def varint(n):
    if n < 128:
        return bytes([n])
    return bytes([128 | n % 128]) + varint(n // 128)


def field(key, value):
    return bytes([key]) + varint(len(value)) + value


def fixture(mode):
    if mode == "corrupt":
        return b"\x0a\x7f\x00"
    if mode in ("combined", "large"):
        count = 256 if mode == "combined" else 360
        ips = [ip_address("198.18.0.1") + i for i in range(count)]
    else:
        end = mode if mode in ("1", "2") else "2"
        ips = [ip_address(prefix + end) for _, prefix in FAMILIES]
    group = b"OTHER" if mode == "missing" else b"LAB"
    entries = [field(18, field(10, a.packed) + b"\x10" + varint(a.max_prefixlen)) for a in ips]
    return field(10, field(10, group) + b"".join(entries))


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        mode = MODE.read_text().strip()
        if mode == "unavailable":
            self.send_error(503)
            return
        data = fixture(mode)
        if self.path == "/hash":
            data = b"0" * 64 if mode == "bad" else hashlib.sha256(data).hexdigest().encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def supply():
    CACHE.write_bytes(fixture("2"))
    server = http.server.HTTPServer(("127.0.0.1", 8443), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("/run/cert.pem", "/run/key.pem")
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    Path("/run/source-ready").touch()
    server.serve_forever()


class TCP(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(128):
            self.request.sendall(data)


class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


def echo():
    for typ, handler in [(socketserver.ThreadingTCPServer, TCP), (socketserver.UDPServer, UDP)]:
        for family, prefix in FAMILIES:
            for suffix in ("1", "2"):
                class Server(typ):
                    address_family = family
                server = Server((prefix + suffix, 9181), handler)
                threading.Thread(target=server.serve_forever, daemon=True).start()
    Path("/run/echo-ready").touch()
    threading.Event().wait()


def dial(family, kind, address, timeout):
    sock = socket.socket(family, kind)
    sock.settimeout(timeout)
    try:
        sock.connect((address, 9181))
        return sock
    except OSError:
        sock.close()
        raise


def fresh(n, expected):
    for family, prefix in FAMILIES:
        try:
            with dial(family, socket.SOCK_STREAM, prefix + n, .25) as sock:
                sock.sendall(b"new")
                ok = sock.recv(3) == b"new"
        except TimeoutError:
            ok = False
        assert ok == expected, (n, family, expected, ok)


def check():
    flows = [dial(af, kind, prefix + "1", 1) for af, prefix in FAMILIES
             for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM)]
    count = 0

    def pump():
        nonlocal count
        data = str(count).encode()
        for sock in flows:
            sock.sendall(data)
            assert sock.recv(128) == data
        count += len(flows)

    def wait(message, start):
        until = time.monotonic() + 10
        while message not in LOG.read_text()[start:]:
            pump()
            time.sleep(.025)
            assert time.monotonic() < until, message
        pump()

    pump()
    fresh("1", True)
    fresh("2", False)
    wait("GeoIP retained: install GeoIP cache", 0)
    assert CACHE.read_bytes() == fixture("2")
    fresh("1", True)
    fresh("2", False)
    print("failed disk publish after BPF staging PASS")
    Path("/run/checked-rename").touch()
    wait("GeoIP updated", 0)
    fresh("1", False)
    fresh("2", True)
    accepted = CACHE.stat().st_ino
    for mode, reason in [
        ("unavailable", "503"),
        ("bad", "SHA256 mismatch"),
        ("missing", "unavailable GeoIP categories"),
        ("corrupt", "truncated protobuf"),
        ("large", "GeoIP prefix limit exceeded"),
        ("combined", "prefix limit exceeded (routing="),
    ]:
        start = len(LOG.read_text())
        MODE.write_text(mode)
        wait("GeoIP retained", start)
        assert reason in LOG.read_text()[start:], mode
        assert CACHE.stat().st_ino == accepted and CACHE.read_bytes() == fixture("1")
        fresh("1", False)
        fresh("2", True)
        print("GeoIP rejected", mode, "PASS")

    # Replacing a file with a different inode but an identical timestamp
    # must be noticed even outside the built-in downloader.
    for mode in ("corrupt", "combined", "delete"):
        start = len(LOG.read_text())
        if mode == "delete":
            CACHE.unlink()
        else:
            temp = CACHE.with_suffix(".replacement")
            last = CACHE.stat()
            data = fixture(mode)
            if mode == "corrupt":
                data = data.ljust(last.st_size, b"\x00")
            temp.write_bytes(data)
            os.utime(temp, ns=(last.st_atime_ns, last.st_mtime_ns))
            temp.replace(CACHE)
        wait("GeoIP retained", start)
        assert CACHE.read_bytes() == fixture("1")
        fresh("1", False)
        fresh("2", True)
        print("GeoIP external replacement", mode, "PASS")

    start = len(LOG.read_text())
    MODE.write_text("2")
    wait("GeoIP updated", start)
    assert CACHE.read_bytes() == fixture("2")
    fresh("1", True)
    fresh("2", False)
    pump()
    print("IPv4/IPv6 existing TCP/UDP echoes", count, "and recovery PASS")


{"source": supply, "echo": echo, "check": check}[sys.argv[1]]()
