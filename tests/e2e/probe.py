import http.client
import socket
import sys
import time


def request(host):
    with socket.create_connection(("client", 1080), timeout=3) as sock:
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


for case in sys.argv[1:]:
    domain, expected = case.split("=")
    deadline = time.monotonic() + 25
    while True:
        try:
            actual = request(domain)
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
