"""Writes sample.pcap: a made-up capture with a lookup, a web page, a scan and a few other things.

The addresses are from the ranges kept for examples, so the file contains nobody's real traffic.
"""
import ipaddress
import struct

from pcapnotes import ACK, FIN, RST, SYN

ME, DNS, WEB, SCANNER = "192.168.1.10", "192.168.1.1", "203.0.113.5", "192.168.1.66"
PSH = 8


def checksum(b):
    b += b"\0" * (len(b) % 2)
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


class Capture:
    def __init__(self, start=1766600000.0):
        self.now, self.out = start, [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]

    def frame(self, kind, body, wait=0.001):
        self.now += wait
        data = (bytes.fromhex("020000000002020000000001") + struct.pack("!H", kind) + body).ljust(60, b"\0")
        micro = round(self.now * 1e6)
        self.out.append(struct.pack("<IIII", micro // 10**6, micro % 10**6, len(data), len(data)) + data)

    def ip(self, src, dst, proto, body, wait):
        a, b = ipaddress.ip_address(src).packed, ipaddress.ip_address(dst).packed
        pseudo = a + b + struct.pack("!BBH", 0, proto, len(body))
        at = 16 if proto == 6 else 6
        body = body[:at] + struct.pack("!H", checksum(pseudo + body)) + body[at + 2:]
        head = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(body), 0, 0x4000, 64, proto, 0) + a + b
        self.frame(0x0800, head[:10] + struct.pack("!H", checksum(head)) + head[12:] + body, wait)

    def udp(self, src, sport, dst, dport, body, wait=0.001):
        self.ip(src, dst, 17, struct.pack("!HHHH", sport, dport, 8 + len(body), 0) + body, wait)

    def tcp(self, src, sport, dst, dport, flags, seq=0, ack=0, body=b"", wait=0.001):
        self.ip(src, dst, 6, struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 64240, 0, 0) + body, wait)

    def lookup(self, name, address, qid, wait=0.014, code=0):
        q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
        self.udp(ME, 50000 + qid, DNS, 53, struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q, 0.2)
        if wait is None:
            return
        rr = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + ipaddress.ip_address(address).packed if address else b""
        self.udp(DNS, 53, ME, 50000 + qid, struct.pack("!HHHHHH", qid, 0x8180 | code, 1, 1 if address else 0, 0, 0) + q + rr, wait)

    def arp(self, ip, mac):
        self.frame(0x0806, struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + bytes.fromhex(mac.replace(":", ""))
                   + ipaddress.ip_address(ip).packed + bytes(6) + ipaddress.ip_address(ME).packed)

    def page(self, sport, dport, ask, answer):
        """A whole connection: handshake, one question, one answer, goodbye."""
        a, b = 1000, 5000
        self.tcp(ME, sport, WEB, dport, SYN, a, wait=0.01)
        self.tcp(WEB, dport, ME, sport, SYN | ACK, b, a + 1, wait=0.048)
        self.tcp(ME, sport, WEB, dport, ACK, a + 1, b + 1)
        self.tcp(ME, sport, WEB, dport, PSH | ACK, a + 1, b + 1, ask)
        a, b = a + 1 + len(ask), b + 1
        for i in range(0, len(answer), 1400):
            part = answer[i:i + 1400]
            self.tcp(WEB, dport, ME, sport, PSH | ACK, b, a, part, 0.02)
            b += len(part)
        self.tcp(ME, sport, WEB, dport, FIN | ACK, a, b)
        self.tcp(WEB, dport, ME, sport, FIN | ACK, b, a + 1, wait=0.048)
        self.tcp(ME, sport, WEB, dport, ACK, a + 1, b + 1)


def build():
    c = Capture()
    c.arp(DNS, "02:00:00:00:00:01")
    c.lookup("example.com", WEB, 1)
    c.page(40001, 443, b"\x16\x03\x01" + bytes(514), bytes(9000))
    c.page(40002, 80, b"GET /login HTTP/1.1\r\nHost: example.com\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n" + b"x" * 1500)
    c.lookup("exmaple.test", None, 2, code=3)
    c.lookup("slow.example.net", None, 3, wait=None)
    c.tcp(ME, 40003, "198.51.100.9", 22, SYN, wait=0.3)
    c.tcp(ME, 40003, "198.51.100.9", 22, SYN, wait=1.0)
    for port in list(range(20, 60)) + [80, 443, 3306, 8080]:
        c.tcp(SCANNER, 51000, ME, port, SYN, wait=0.002)
        if port in (22, 80):
            c.tcp(ME, port, SCANNER, 51000, SYN | ACK, 9, 1)
            c.tcp(SCANNER, 51000, ME, port, RST, 1)
        else:
            c.tcp(ME, port, SCANNER, 51000, RST | ACK, 0, 1)
    c.arp(DNS, "02:00:00:00:00:66")
    return b"".join(c.out)


if __name__ == "__main__":
    with open("sample.pcap", "wb") as f:
        f.write(build())
