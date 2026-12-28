import os
import concurrent.futures
import http.client
import ipaddress
import socket
import secrets
import sys
import time

SOCKS = (os.getenv("SOCKS_HOST", "client"), int(os.getenv("SOCKS_PORT", "1080")))


def request(host):
    with socket.create_connection(SOCKS, timeout=3) as sock:
        sock.sendall(bytes([5, 1, 0]))
        if sock.recv(2, socket.MSG_WAITALL) != bytes([5, 0]):
            raise RuntimeError("SOCKS handshake failed")
        sock.sendall(bytes([5, 1, 0, 3, len(host)]) + host.encode() + (8080).to_bytes(2))
        reply = sock.recv(4, socket.MSG_WAITALL)
        if len(reply) != 4 or reply[1]:
            raise OSError("SOCKS connect failed")
        sock.recv({1: 6, 4: 18}[reply[3]], socket.MSG_WAITALL)
        sock.sendall(f"GET / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
        response = http.client.HTTPResponse(sock)
        response.begin()
        return response.read().decode()


def udp_request(host):
    with socket.create_connection(SOCKS, timeout=3) as ctrl, socket.socket(
        socket.AF_INET, socket.SOCK_DGRAM
    ) as udp:
        ctrl.sendall(bytes([5, 1, 0]))
        if ctrl.recv(2, socket.MSG_WAITALL) != bytes([5, 0]):
            raise RuntimeError("SOCKS handshake failed")
        ctrl.sendall(bytes([5, 3, 0, 1]) + bytes(6))
        reply = ctrl.recv(10, socket.MSG_WAITALL)
        if reply[:4] != bytes([5, 0, 0, 1]):
            raise RuntimeError(f"UDP ASSOCIATE failed {reply!r}")
        udp.settimeout(3)
        udp.connect((SOCKS[0], int.from_bytes(reply[-2:], "big")))
        try:
            addr = bytes([1]) + ipaddress.IPv4Address(host).packed
        except ValueError:
            addr = bytes([3, len(host)]) + host.encode()
        header = bytes(3) + addr + (8080).to_bytes(2, "big")
        for size in (32, 1150):
            nonce = secrets.token_bytes(size)
            udp.send(header + nonce)
            data = udp.recv(4096)
            if data[:3] != bytes(3) or not data.endswith(b":" + nonce):
                raise RuntimeError("invalid UDP echo")
            offset = {1: 10, 3: 7 + data[4], 4: 22}[data[3]]
            peer = data[offset:-size-1].decode()
            if size == 32:
                first = peer
            elif first != peer:
                raise RuntimeError("UDP exit changed")
        return peer


if sys.argv[1:] == ["parallel"]:
    domains = ["ai.test"] * 3 + ["web.test"] * 7
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
        routes = list(pool.map(request, domains))
    if routes != ["isp"] * 3 + ["nl"] * 7:
        sys.exit(f"unexpected concurrent routes: {routes}")
    print("10 concurrent requests: 3 ISP, 7 NL")
    sys.exit(0)


for case in sys.argv[1:]:
    domain, expected = case.split("=")
    deadline = time.monotonic() + 25
    while True:
        try:
            actual = udp_request(domain[4:]) if domain.startswith("udp:") else request(domain)
        except (OSError, http.client.HTTPException):
            if expected == "blocked":
                actual = "blocked"
            elif time.monotonic() < deadline:
                time.sleep(1)
                continue
            else:
                raise
        if actual != expected:
            sys.exit(f"{domain}: expected {expected}, got {actual}")
        print(domain, actual, flush=True)
        break
