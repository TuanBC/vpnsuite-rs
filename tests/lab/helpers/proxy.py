#!/usr/bin/env python3
"""A small HTTP proxy for the lab: CONNECT only.

Usage: proxy.py ADDRESS PORT [USER:PASSWORD]. With the last, it asks for them
(Basic). Prints one line per tunnel it opens.
"""
import base64
import socket
import sys
import threading


def pipe(source, sink):
    try:
        while data := source.recv(65536):
            sink.sendall(data)
    except OSError:
        pass
    finally:
        for end in (source, sink):
            try:
                end.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def serve(client):
    with client:
        head = b""
        while b"\r\n\r\n" not in head:
            data = client.recv(4096)
            if not data or len(head) > 8192:
                return
            head += data
        head, rest = head.split(b"\r\n\r\n", 1)
        words = head.split(b"\r\n")[0].decode("ascii", "replace").split()
        if len(words) < 3 or words[0] != "CONNECT":
            client.sendall(b"HTTP/1.0 405 Method Not Allowed\r\n\r\n")
            return
        if len(sys.argv) > 3:
            wanted = b"Basic " + base64.b64encode(sys.argv[3].encode())
            headers = (line.partition(b":") for line in head.split(b"\r\n")[1:])
            if not any(k.lower() == b"proxy-authorization" and v.strip() == wanted for k, _, v in headers):
                client.sendall(b'HTTP/1.0 407 Proxy Authentication Required\r\n'
                               b'Proxy-Authenticate: Basic realm="lab"\r\n\r\n')
                return
        host, _, port = words[1].rpartition(":")
        with socket.create_connection((host.strip("[]"), int(port)), timeout=10) as server:
            server.settimeout(None)
            print("CONNECT", words[1], flush=True)
            client.sendall(b"HTTP/1.0 200 Connection established\r\n\r\n")
            server.sendall(rest)
            back = threading.Thread(target=pipe, args=(server, client))
            back.start()
            pipe(client, server)
            back.join()


def main():
    listener = socket.create_server((sys.argv[1], int(sys.argv[2])))
    while True:
        client, _ = listener.accept()
        threading.Thread(target=serve, args=(client,), daemon=True).start()


if __name__ == "__main__":
    main()
