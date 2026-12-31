"""Talks to ovpn3-engine.exe as the daemon does. Started by run.sh.

usage: drive.py PROFILE COMMAND...      COMMAND runs the engine
"""
import json
import queue
import socket
import struct
import subprocess
import sys
import threading
import time

profile, command = sys.argv[1], sys.argv[2:]
failed = 0


def check(name, ok, detail=""):
    global failed
    ok = bool(ok)
    failed += not ok
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + ("" if ok else f"   {detail}"), flush=True)


class Engine:
    def __init__(self):
        self.tun = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.tun.bind(("127.0.0.1", 0))
        self.tun.settimeout(20)
        port = str(self.tun.getsockname()[1])
        self.process = subprocess.Popen(
            ["env", f"FAKE_WINTUN_PORT={port}", *command], stdin=subprocess.PIPE, stdout=subprocess.PIPE
        )
        self.seen, self.messages = [], queue.Queue()
        threading.Thread(target=self.read, daemon=True).start()

    def read(self):
        for line in self.process.stdout:
            self.messages.put(json.loads(line) if line.startswith(b"{") else {"t": "text", "line": line})
        self.messages.put(None)

    def write(self, data):
        self.process.stdin.write(data)
        self.process.stdin.flush()

    def send(self, **message):
        self.write(json.dumps(message).encode() + b"\n")

    def until(self, wanted, seconds=30, tun_ok=True):
        """The next message for which `wanted` is true. Answers questions."""
        end = time.time() + seconds
        while True:
            try:
                message = self.messages.get(timeout=max(0.01, end - time.time()))
            except queue.Empty:
                return None
            if message is None:
                return None
            self.seen.append(message)
            if message["t"] in ("protect", "tun"):
                self.send(cmd="ack", id=message["id"], ok=tun_ok or message["t"] != "tun")
            if wanted(message):
                return message

    def start(self, password="test"):
        config = open(profile).read()
        self.send(cmd="start", config=config, username="test", password=password, key_passphrase="",
                  allow_legacy_ciphers=False)

    def finish(self):
        """How many seconds the engine takes to end."""
        begin = time.time()
        try:
            self.process.wait(10)
        except subprocess.TimeoutExpired:
            self.process.kill()
        return time.time() - begin


def kind(name):
    return lambda m: m["t"] == name


def checksum(data):
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    return ~(total + (total >> 16)) & 0xFFFF


def ping(engine, source, target, count=20):
    """Echo requests through the tunnel; returns how many came back."""
    _, adapter = engine.hello
    back = 0
    for n in range(count):
        body = struct.pack("!HH", 0x4242, n) + bytes(1000)
        icmp = struct.pack("!BBH", 8, 0, checksum(b"\x08\x00\x00\x00" + body)) + body
        header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp), n, 0, 64, 1, 0,
                             socket.inet_aton(source), socket.inet_aton(target))
        header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
        engine.tun.sendto(header + icmp, adapter)
    try:
        while back < count:
            packet = engine.tun.recv(65535)
            back += packet[9] == 1 and packet[20] == 0 and packet[12:16] == socket.inet_aton(target)
    except socket.timeout:
        pass
    return back


def last_words(data):
    e = Engine()
    e.write(data)
    e.process.stdin.close()
    message = e.until(kind("exit"))
    e.finish()
    return message


for name, data in [
    ("nothing", b""),
    ("binary data", bytes(range(256)) * 50 + b"\n"),
    ("another command", b'{"cmd":"stop"}\n'),
    ("values of the wrong type", b'{"cmd":["start"],"config":{}}\n'),
    ("a start without a profile", b'{"cmd":"start"}\n'),
    ("a profile of the wrong type", b'{"cmd":"start","config":{"a":1}}\n'),
    ("deep nesting", b"[" * 100000 + b"\n"),
]:
    m = last_words(data)
    check(f"{name} as input ends with an error message", bool(m and m["error"]), m)

e = Engine()
try:
    e.hello = e.tun.recvfrom(100)
except OSError:
    sys.exit(f"the engine did not start: {e.messages.queue}")
e.tun.settimeout(5)
e.start()
e.write(b'nonsense\n{"cmd":"ack","id":"x"}\n{"cmd":7}\n[]\n')
protect = e.until(kind("protect"))
check("asks before contacting the server", bool(protect and protect["ip"] == "198.51.100.10"), protect)
tun = e.until(kind("tun"))
check("hands over the configuration", bool(tun and tun["config"]["reroute_gw"]["ipv4"]), e.seen[-3:])
address = tun["config"]["tunnel_addresses"][0]["address"] if tun else ""
check("  under the adapter's name", bool(tun and tun["dev"] == "vpnsuite0"), tun)
connected = e.until(kind("connected"))
check("connects", bool(connected), e.seen[-3:])
if connected:
    back = ping(e, address, "10.8.0.1")
    check("packets go through the tunnel and back", back == 20, f"{back} of 20")
    mark = len(e.seen)
    e.send(cmd="reconnect")
    connected = e.until(kind("connected"))
    again = [m["t"] for m in e.seen[mark:]]
    check("reconnects", bool(connected), e.seen[-3:])
    check("  and asks again before contacting the server", "protect" in again, again)
    new = [m for m in e.seen[mark:] if m["t"] == "tun"]
    address = new[-1]["config"]["tunnel_addresses"][0]["address"] if new else address
    back = ping(e, address, "10.8.0.1")
    check("  packets go through again", back == 20, f"{back} of 20")
    check("  statistics arrive", bool(e.until(lambda m: m["t"] == "stats" and m["rx"] > 40000)))
e.send(cmd="stop")
check("stops without an error", (e.until(kind("exit")) or {}).get("error") is False)
check("  quickly", e.finish() < 3)

e = Engine()
e.start("wrong")
m = e.until(lambda m: m["t"] == "event" and m["fatal"])
check("a wrong password is reported", bool(m and m["name"] == "AUTH_FAILED"), e.seen[-3:])
e.process.stdin.close()
e.finish()

e = Engine()
e.start()
m = e.until(kind("exit"), tun_ok=False)
fatal = [x["name"] for x in e.seen if x["t"] == "event" and x["fatal"]]
check("if the daemon refuses the tunnel, the session ends", m and fatal == ["TUN_IFACE_CREATE"], fatal)
check("  without ever being connected", not any(x["t"] == "connected" for x in e.seen))
e.finish()

e = Engine()
e.start()
e.until(kind("connected"))
e.process.stdin.close()
check("the end of the input ends the session", e.finish() < 3)

sys.exit(failed != 0)
