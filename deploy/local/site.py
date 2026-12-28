"""Isolated TLS 1.3 destination for the Reality handshake."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ssl

tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain("/tls.pem")
tls.set_alpn_protocols(["h2", "http/1.1"])
server = ThreadingHTTPServer(("", 443), BaseHTTPRequestHandler)
server.socket = tls.wrap_socket(server.socket, server_side=True)
server.serve_forever()
