from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socket
import threading


def exit_name(peer):
    for name in ("nl", "isp"):
        try:
            if peer == socket.gethostbyname(name):
                return name.encode()
        except socket.gaierror:
            continue
    return b"unknown"


def echo():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("", 8080))
        while True:
            data, peer = sock.recvfrom(4096)
            sock.sendto(exit_name(peer[0]) + b":" + data, peer)


threading.Thread(target=echo, daemon=True).start()


class TestServer(ThreadingHTTPServer):
    request_queue_size = 32


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        peer = self.client_address[0]
        self.send_response(200)
        self.end_headers()
        self.wfile.write(exit_name(peer))


TestServer(("", 8080), Handler).serve_forever()
