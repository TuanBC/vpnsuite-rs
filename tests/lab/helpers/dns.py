#!/usr/bin/env python3
"""Minimal DNS responder (UDP) for the lab.

Answers "whoami.test" A with the address it is bound to, so a test can tell
which resolver answered. Names listed in --records, a file of "name IPv4" lines
that is read for every query, get that address. Other names get NXDOMAIN; AAAA
gets NOERROR/no data.
Run inside ovl-inet. Writes its pid to --pidfile once bound.
"""
import argparse
import os
import socket
import struct


def parse_question(data):
    labels = []
    i = 12
    while True:
        n = data[i]
        if n == 0:
            i += 1
            break
        if n > 63:
            raise ValueError("compressed question name not supported")
        labels.append(data[i + 1:i + 1 + n].decode("ascii", "replace").lower())
        i += 1 + n
    qtype, qclass = struct.unpack("!HH", data[i:i + 4])
    return ".".join(labels), qtype, data[12:i + 4]


def listed(records):
    try:
        with open(records) as f:
            return dict(line.split() for line in f if line.strip())
    except (OSError, ValueError):
        return {}


def build_reply(data, answer_ip, records):
    txid, qflags, qdcount = struct.unpack("!HHH", data[:6])
    if qdcount != 1:
        return None
    name, qtype, question = parse_question(data)
    rd = qflags & 0x0100
    known = listed(records)
    if name == "whoami.test" or name in known:
        rcode = 0
        if qtype == 1:
            ancount = 1
            address = known.get(name, answer_ip)
            answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 0, 4) + socket.inet_aton(address)
        else:
            ancount = 0
            answer = b""
    else:
        rcode = 3
        ancount = 0
        answer = b""
    flags = 0x8400 | 0x0080 | rd | rcode  # QR, AA, RA, RD copied, rcode
    header = struct.pack("!HHHHHH", txid, flags, 1, ancount, 0, 0)
    return header + question + answer, name, qtype


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", required=True)
    ap.add_argument("--port", type=int, default=53)
    ap.add_argument("--pidfile", required=True)
    ap.add_argument("--records", default="")
    args = ap.parse_args()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((args.bind, args.port))
    with open(args.pidfile, "w") as f:
        f.write(str(os.getpid()))
    print("listening on %s:%d answer=%s" % (args.bind, args.port, args.bind), flush=True)
    while True:
        data, peer = sock.recvfrom(512)
        try:
            res = build_reply(data, args.bind, args.records)
        except (ValueError, IndexError, struct.error) as e:
            print("%s malformed query: %s" % (peer[0], e), flush=True)
            continue
        if res is None:
            continue
        reply, name, qtype = res
        print("%s query %s type=%d" % (peer[0], name, qtype), flush=True)
        sock.sendto(reply, peer)


if __name__ == "__main__":
    main()
