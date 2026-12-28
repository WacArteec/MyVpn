from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socket


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        peer = self.client_address[0]
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"nl" if peer == socket.gethostbyname("nl") else
                         b"isp" if peer == socket.gethostbyname("isp") else b"unknown")


ThreadingHTTPServer(("", 8080), Handler).serve_forever()
