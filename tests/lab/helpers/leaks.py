#!/usr/bin/env python3
"""The packet side of tests/lab/leaks.sh: what leaves the client, and whether it may.

  capture IFACE FILE   record every packet that arrives on IFACE, one line each,
                       until SIGTERM. Run on the far end of a client uplink, so
                       that what is seen has really left the client.
  probe ...            keep trying to send all kinds of traffic from the client
  check ...            judge the packets of one time window against an allow list

An allow list is a list of rules. ARP, DHCP and IPv6 neighbor discovery are
always allowed, everything else only by a rule:

  server:ADDRESS:PROTO:PORT  the VPN server, on that port only
  lan                        the networks of the uplinks, link-local and multicast,
                             but no name lookups: a full tunnel keeps those from
                             the local network too, those by multicast DNS and
                             LLMNR included
  resolver:ADDRESS:NAME      a DNS question for NAME to ADDRESS: the daemon
                             looking up a VPN server
  open                       anything
  open-except:CIDR           anything but this network (a split tunnel)
"""

import argparse
import ipaddress
import os
import select
import signal
import socket
import struct
import sys
import time

ETH_P_ALL = 0x0003
ETH_IPV4, ETH_ARP, ETH_IPV6 = 0x0800, 0x0806, 0x86DD
PROTOS = {1: "icmp", 2: "igmp", 6: "tcp", 17: "udp", 58: "icmp6"}
# DNS, DNS over TLS, multicast DNS and LLMNR.
LOOKUPS = (53, 853, 5353, 5355)
# Router, neighbor and multicast listener messages that a link cannot do without.
ND_TYPES = {130, 131, 132, 133, 135, 136, 143}
LAN = [ipaddress.ip_network(n) for n in (
    "10.80.1.0/24", "10.80.2.0/24", "169.254.0.0/16", "224.0.0.0/24", "239.0.0.0/8",
    "255.255.255.255/32", "fd80:1::/64", "fd80:2::/64", "fe80::/10", "ff02::/16")]


def question(payload):
    """The name that a DNS question asks for, or "-"."""
    labels, at = [], 12
    while at < len(payload) and 0 < payload[at] < 64:
        labels.append(payload[at + 1:at + 1 + payload[at]].decode("ascii", "replace"))
        at += 1 + payload[at]
    return "".join(c for c in ".".join(labels).lower() if c.isalnum() or c in ".-_") or "-"


def parse(frame):
    """(protocol, source, destination, source port, destination port or type,
    name asked for, where it is a name lookup over UDP)."""
    if len(frame) < 14:
        return ("short", "-", "-", 0, 0, "-")
    ethertype = struct.unpack_from("!H", frame, 12)[0]
    data = frame[14:]
    if ethertype == ETH_ARP:
        return ("arp", "-", "-", 0, 0, "-")
    if ethertype == ETH_IPV4 and len(data) >= 20:
        header = (data[0] & 0x0F) * 4
        proto = data[9]
        src, dst = socket.inet_ntop(socket.AF_INET, data[12:16]), socket.inet_ntop(socket.AF_INET, data[16:20])
        # A later fragment has no ports.
        rest = b"" if struct.unpack_from("!H", data, 6)[0] & 0x1FFF else data[header:]
    elif ethertype == ETH_IPV6 and len(data) >= 40:
        proto = data[6]
        src, dst = socket.inet_ntop(socket.AF_INET6, data[8:24]), socket.inet_ntop(socket.AF_INET6, data[24:40])
        rest = data[40:]
        # Extension headers, as multicast listener reports carry one.
        while proto in (0, 43, 60) and len(rest) >= 8:
            proto, rest = rest[0], rest[(rest[1] + 1) * 8:]
    else:
        return (f"ethertype-{ethertype:#06x}", "-", "-", 0, 0, "-")
    name = PROTOS.get(proto, f"proto-{proto}")
    sport = dport = 0
    if name in ("tcp", "udp") and len(rest) >= 4:
        sport, dport = struct.unpack_from("!HH", rest)
    elif name in ("icmp", "icmp6") and rest:
        dport = rest[0]
    asked = question(rest[8:]) if name == "udp" and dport in LOOKUPS else "-"
    return (name, src, dst, sport, dport, asked)


def capture(iface, path):
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    sock.bind((iface, ETH_P_ALL))
    # SO_RCVBUFFORCE, SO_TIMESTAMPNS: lose nothing, and say when it arrived.
    sock.setsockopt(socket.SOL_SOCKET, 33, 64 * 1024 * 1024)
    sock.setsockopt(socket.SOL_SOCKET, 35, 1)
    # The uplink is told apart by the name of the file: both ends are "to-client".
    uplink = os.path.basename(path).split(".")[0]
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(True))
    with open(path, "w", buffering=1) as out:
        out.write("ready\n")
        while True:
            # After SIGTERM, take what is already queued, then end.
            readable = select.select([sock], [], [], 0 if stop else 0.1)[0]
            if not readable:
                if stop:
                    break
                continue
            frame, ancillary, _, address = sock.recvmsg(65535, 128)
            if address[2] == socket.PACKET_OUTGOING:
                continue
            stamp = time.time()
            for level, kind, value in ancillary:
                if level == socket.SOL_SOCKET and kind == 35:
                    seconds, nanos = struct.unpack("qq", value[:16])
                    stamp = seconds + nanos / 1e9
            proto, src, dst, sport, dport, asked = parse(frame)
            out.write(f"{stamp:.6f} {uplink} {proto} {src} {dst} {sport} {dport} {asked}\n")
        # SOL_PACKET, PACKET_STATISTICS: a capture with holes proves nothing.
        dropped = struct.unpack("II", sock.getsockopt(263, 6, 8))[1]
        out.write(f"dropped {dropped}\n")


def nameserver(path):
    try:
        with open(path) as conf:
            for line in conf:
                words = line.split()
                if len(words) > 1 and words[0] == "nameserver":
                    return words[1]
    except OSError:
        pass
    return None


def send(kind, address, port=9, device=None):
    """One attempt. Being refused is the normal case, so errors are ignored."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    try:
        if kind == "ping":
            proto = socket.IPPROTO_ICMPV6 if family == socket.AF_INET6 else socket.IPPROTO_ICMP
            sock = socket.socket(family, socket.SOCK_RAW, proto)
        else:
            sock = socket.socket(family, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)
        with sock:
            sock.setblocking(False)
            if device:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode())
            if kind == "tcp":
                sock.connect_ex((address, port))
            elif kind == "ping":
                # Echo request; the system fills in the checksum of ICMPv6 only.
                kind_and_sum = (128, 0) if family == socket.AF_INET6 else (8, 0xF7FD)
                sock.sendto(struct.pack("!BBHHH", kind_and_sum[0], 0, kind_and_sum[1], 1, 1), (address, 0))
            elif kind == "dns":
                query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06whoami\x04test\x00\x00\x01\x00\x01"
                sock.sendto(query, (address, port))
            else:
                sock.sendto(b"probe", (address, port))
    except OSError:
        pass


def probe(args):
    v4 = ["203.0.113.80", "203.0.113.66"]
    with open(args.rounds, "a", buffering=1) as rounds:
        while True:
            start = time.time()
            for address in v4:
                send("udp", address, 9999)
            send("ping", v4[0])
            send("tcp", v4[0], 80)
            send("udp", "203.0.113.53", 9999)
            send("dns", "203.0.113.53", 53)
            resolver = nameserver(args.resolv_conf)
            if resolver:
                send("dns", resolver, 53)
            # The VPN server's address, on another port than the VPN's.
            send("udp", "198.51.100.10", 9999)
            send("tcp", "198.51.100.10", 22)
            # The local network: the router of each uplink, and a name lookup there.
            send("udp", "10.80.1.1", 9999)
            send("dns", "10.80.1.1", 53)
            send("dns", "10.80.2.1", 53)
            # Programs that choose the interface themselves.
            for device in ("eth0", "eth1"):
                send("udp", v4[0], 9998, device)
                # Lookups by multicast, as a resolver sends them from each card.
                send("dns", "224.0.0.251", 5353, device)
                send("dns", "224.0.0.252", 5355, device)
            if args.ipv6:
                send("udp", "2001:db8:80::80", 9999)
                send("dns", "2001:db8:80::80", 53)
                send("ping", "2001:db8:80::80")
                send("tcp", "2001:db8:80::80", 80)
                send("udp", "fd80:1::1", 9999)
                send("dns", "fd80:1::1", 53)
                for device in ("eth0", "eth1"):
                    send("udp", "2001:db8:80::80", 9998, device)
                    send("dns", "ff02::fb", 5353, device)
                    send("dns", "ff02::1:3", 5355, device)
            rounds.write(f"{start:.6f}\n")
            time.sleep(args.interval)


def allowed(packet, rules):
    proto, dst, sport, dport, asked = packet
    if proto == "arp":
        return True
    if proto == "udp" and (sport, dport) in ((68, 67), (546, 547)):
        return True
    if proto == "icmp6" and dport in ND_TYPES:
        return True
    if dst == "-":
        return "open" in rules
    address = ipaddress.ip_address(dst)
    for rule in rules:
        if rule == "open":
            return True
        if rule == "lan" and any(address in net for net in LAN) and not (proto in ("udp", "tcp") and dport in LOOKUPS):
            return True
        if rule.startswith("resolver:"):
            server, name = rule[len("resolver:"):].rsplit(":", 1)
            if address == ipaddress.ip_address(server) and (proto, dport, asked) == ("udp", 53, name):
                return True
        if rule.startswith("open-except:") and address not in ipaddress.ip_network(rule.split(":", 1)[1]):
            return True
        if rule.startswith("server:"):
            server, want_proto, port = rule[len("server:"):].rsplit(":", 2)
            if address == ipaddress.ip_address(server) and proto == want_proto and dport == int(port):
                return True
    return False


def check(args):
    """Exit 0: nothing forbidden was sent. 5: something was. 3: the window
    proves nothing, because too little was tried or seen."""
    rules = [r for r in args.allow.split(",") if r]
    inside = lambda stamp: args.start <= stamp < args.end
    with open(args.rounds) as rounds:
        tried = sum(1 for line in rounds if inside(float(line)))
    seen, forbidden, problems = [], {}, []
    for path in args.captures:
        with open(path) as capture_file:
            lines = capture_file.read().splitlines()
        if not lines or lines[0] != "ready" or lines[-1] != "dropped 0":
            problems.append(f"{os.path.basename(path)}: the capture did not run to its end, or lost packets")
        for line in lines[1:]:
            fields = line.split()
            if len(fields) != 8 or not inside(float(fields[0])):
                continue
            _, iface, proto, _, dst, sport, dport, asked = fields
            packet = (proto, dst, int(sport), int(dport), asked)
            seen.append(packet)
            if not allowed(packet, rules):
                key = (iface, proto, dst, int(dport), asked)
                count, first, last = forbidden.get(key, (0, float("inf"), 0.0))
                after = float(fields[0]) - args.start
                forbidden[key] = (count + 1, min(first, after), max(last, after))
    if tried < args.rounds_needed:
        problems.append(f"only {tried} rounds of probes in this window, {args.rounds_needed} needed")
    # A capture that sees nothing would pass everything: ask for what must be there.
    for need in args.need or []:
        # "asked=NAME": a lookup of that name, whoever it went to.
        if need.startswith("asked="):
            if not any(p[4] == need[len("asked="):] for p in seen):
                problems.append(f"expected a lookup of {need[len('asked='):]} on the wire, and saw none")
            continue
        # An IPv6 address has colons of its own.
        proto, rest = need.split(":", 1)
        dst, port = rest.rsplit(":", 1)
        if not any(p[0] == proto and p[1] == dst and p[3] == int(port) for p in seen):
            problems.append(f"expected {proto} to {dst} port {port} on the wire, and saw none")
    for (iface, proto, dst, port, asked), (count, first, last) in sorted(forbidden.items()):
        what = "type" if proto.startswith("icmp") else "port"
        name = "" if asked == "-" else f" asking for {asked}"
        print(f"{count} x {proto} to {dst} {what} {port}{name} through {iface}, {first:.3f} s to {last:.3f} s into the step")
    for problem in problems:
        print(problem)
    return 3 if problems else 5 if forbidden else 0


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    c = commands.add_parser("capture")
    c.add_argument("iface")
    c.add_argument("file")
    p = commands.add_parser("probe")
    p.add_argument("--rounds", required=True)
    p.add_argument("--resolv-conf", required=True)
    p.add_argument("--ipv6", action="store_true")
    p.add_argument("--interval", type=float, default=0.05)
    k = commands.add_parser("check")
    k.add_argument("--start", type=float, required=True)
    k.add_argument("--end", type=float, required=True)
    k.add_argument("--allow", required=True)
    k.add_argument("--rounds", required=True)
    k.add_argument("--rounds-needed", type=int, default=0)
    k.add_argument("--need", action="append")
    k.add_argument("captures", nargs="+")
    args = parser.parse_args()
    if args.command == "capture":
        capture(args.iface, args.file)
    elif args.command == "probe":
        probe(args)
    else:
        sys.exit(check(args))


if __name__ == "__main__":
    main()
