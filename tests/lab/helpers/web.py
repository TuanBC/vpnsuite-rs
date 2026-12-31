#!/usr/bin/env python3
"""Lab "website": replies with the client's source IP as seen by this server.

Run inside ovl-inet. Writes its pid to --pidfile once bound, and logs to stdout.
"""
import argparse
import http.server
import os
import socketserver
import socket


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", required=True)
    ap.add_argument("--port", type=int, default=80)
    ap.add_argument("--pidfile", required=True)
    args = ap.parse_args()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = (self.client_address[0] + "\n").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *a):
            print("%s %s" % (self.client_address[0], fmt % a), flush=True)

    class Server(http.server.ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True
        address_family = socket.AF_INET6 if ":" in args.bind else socket.AF_INET

        def server_bind(self):
            # Skip HTTPServer.server_bind(): it calls getfqdn() (slow DNS lookup).
            socketserver.TCPServer.server_bind(self)
            self.server_name = args.bind
            self.server_port = args.port

    srv = Server((args.bind, args.port), Handler)
    with open(args.pidfile, "w") as f:
        f.write(str(os.getpid()))
    print("listening on %s:%d" % (args.bind, args.port), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
