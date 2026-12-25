"""Reads a .pcap file and writes down what happened in it.

    python pcapnotes.py capture.pcap

No libraries: the file format and the packet headers are taken apart here with struct.
"""
import argparse
import ipaddress
import struct
import sys
from collections import Counter, defaultdict

FIN, SYN, RST, ACK = 1, 2, 4, 16
SERVICES = {20: "ftp", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 67: "dhcp", 68: "dhcp", 80: "http",
            110: "pop3", 123: "ntp", 143: "imap", 443: "https", 445: "smb", 853: "dns over tls", 1900: "ssdp",
            3306: "mysql", 3389: "rdp", 5353: "mdns", 5432: "postgres", 8080: "http"}
PLAIN = {21: "FTP", 23: "Telnet", 80: "HTTP", 110: "POP3", 143: "IMAP", 8080: "HTTP"}
SCAN_PORTS = 15     # this many different ports tried on one machine counts as a scan


# ---------- the file ----------

def packets(f):
    """Yield (time in seconds, bytes, original length) for every packet."""
    head = f.read(24)
    kinds = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
             b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}
    if head[:4] == b"\x0a\x0d\x0d\x0a":
        raise ValueError("this is a pcapng file. In Wireshark use File > Save As and pick 'pcap'")
    if len(head) < 24 or head[:4] not in kinds:
        raise ValueError("this is not a pcap file")
    order, per_second = kinds[head[:4]]
    link = struct.unpack(order + "I", head[20:])[0] & 0xFFFF
    if link not in (1, 101, 113):
        raise ValueError(f"link type {link} is not supported, only Ethernet, raw IP and Linux 'any'")
    while True:
        rec = f.read(16)
        if len(rec) < 16:
            return
        sec, frac, size, full = struct.unpack(order + "IIII", rec)
        data = f.read(size)
        if len(data) < size:
            return                       # the capture was stopped in the middle of a packet
        yield sec + frac / per_second, link, data, full


# ---------- the headers ----------

def strip_link(link, data):
    """Return (ethertype, the rest)."""
    if link == 101:
        return (0x0800 if data[0] >> 4 == 4 else 0x86DD), data
    at = 14 if link == 113 else 12
    kind = struct.unpack_from("!H", data, at)[0]
    at += 2
    while kind in (0x8100, 0x88A8):      # VLAN tags, 4 bytes each
        kind = struct.unpack_from("!H", data, at + 2)[0]
        at += 4
    return kind, data[at:]


def read_ip(kind, d):
    """Return (source, destination, protocol, payload), or None when it is not the first piece of a packet."""
    if kind == 0x0800:
        size, total, frag = (d[0] & 15) * 4, *struct.unpack_from("!H2xH", d, 2)
        if frag & 0x1FFF:
            return None
        # Small Ethernet frames are filled up to 60 bytes, so trust the length in the header and not the frame.
        return ipaddress.ip_address(d[12:16]), ipaddress.ip_address(d[16:20]), d[9], d[size:total or None]
    length, proto, at = struct.unpack_from("!H", d, 4)[0], d[6], 40
    while proto in (0, 43, 60):          # IPv6 extension headers
        proto, at = d[at], at + (d[at + 1] + 1) * 8
    if proto == 44:
        return None
    return ipaddress.ip_address(d[8:24]), ipaddress.ip_address(d[24:40]), proto, d[at:40 + length]


def dns_name(d, at, depth=0):
    parts = []
    while d[at]:
        if d[at] >= 0xC0:
            if depth > 10:
                raise ValueError("DNS name points at itself")
            rest = dns_name(d, struct.unpack_from("!H", d, at)[0] & 0x3FFF, depth + 1)[0]
            return ".".join(parts + [rest]), at + 2
        parts.append(d[at + 1:at + 1 + d[at]].decode("ascii", "replace"))
        at += 1 + d[at]
    return ".".join(parts), at + 1


def read_dns(d):
    """Return (id, is an answer, error code, name, addresses)."""
    qid, flags, questions, answers = struct.unpack_from("!HHHH", d)
    if questions != 1:
        raise ValueError("not a normal DNS message")
    name, at = dns_name(d, 12)
    at, found = at + 4, []
    for _ in range(answers):
        _, at = dns_name(d, at)
        rtype, size = struct.unpack_from("!H6xH", d, at)
        at += 10
        if (rtype, size) in ((1, 4), (28, 16)):
            found.append(str(ipaddress.ip_address(d[at:at + size])))
        at += size
    return qid, bool(flags & 0x8000), flags & 15, name.lower(), found


# ---------- what happened ----------

class Connection:
    """One TCP connection, seen from the side that opened it."""

    def __init__(self, client, server, start):
        self.client, self.server, self.start = client, server, start
        self.reply = self.open = self.end = None
        self.sent = self.got = 0

    def story(self):
        if self.reply is None:
            return "refused" if self.end == "reset" else "no answer"
        took = f"answered in {(self.reply - self.start) * 1000:.0f} ms"
        if self.open is None:
            return took + ", never finished opening"
        return took + {None: ", still open", "reset": ", cut off with a reset", "closed": ", closed normally"}[self.end]


class Notes:
    def __init__(self):
        self.count = self.bytes = self.broken = 0
        self.first = self.last = None
        self.protocols, self.talk = Counter(), Counter()
        self.tcp, self.done, self.lookups, self.waiting = {}, [], [], {}
        self.tried = defaultdict(set)
        self.arp = defaultdict(set)

    def add(self, when, link, data, full):
        self.count += 1
        self.bytes += full
        self.first = when if self.first is None else min(self.first, when)
        self.last = when if self.last is None else max(self.last, when)
        try:
            kind, rest = strip_link(link, data)
            if kind == 0x0806:
                self.protocols["ARP"] += 1
                if struct.unpack_from("!H", rest, 6)[0] == 2:
                    self.arp[str(ipaddress.ip_address(rest[14:18]))].add(rest[8:14].hex(":"))
            elif kind in (0x0800, 0x86DD):
                ip = read_ip(kind, rest)
                if ip:
                    self.ip(when, *ip, full)
            else:
                self.protocols["other"] += 1
        except (struct.error, IndexError, ValueError):
            self.broken += 1

    def ip(self, when, src, dst, proto, body, full):
        self.talk[tuple(sorted((str(src), str(dst))))] += full
        self.protocols[{1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}.get(proto, "other")] += 1
        if proto == 6:
            sport, dport, offset, flags = struct.unpack_from("!HH8xBB", body)
            self.segment(when, (str(src), sport), (str(dst), dport), flags, len(body) - (offset >> 4) * 4)
        elif proto == 17:
            sport, dport = struct.unpack_from("!HH", body)
            if 53 in (sport, dport):
                self.dns(when, (str(src), sport), (str(dst), dport), body[8:])

    def segment(self, when, src, dst, flags, size):
        c = self.tcp.get((src, dst)) or self.tcp.get((dst, src))
        if flags & SYN and not flags & ACK:
            if c is None or c.end or c.client != src:
                c = self.tcp[src, dst] = Connection(src, dst, when)
                self.tcp.pop((dst, src), None)
                self.done.append(c)
                self.tried[src[0], dst[0]].add(dst[1])
            return                                   # the same SYN again means the first one was lost
        if c is None:
            return                                   # opened before the capture started
        if flags & SYN and c.reply is None:
            c.reply = when
        if src == c.client:
            c.sent += size
            if c.reply is not None and c.open is None and flags & ACK and not flags & RST:
                c.open = when
        else:
            c.got += size
        if flags & RST:
            c.end = c.end or "reset"
        elif flags & FIN:
            c.end = c.end or "closed"

    def dns(self, when, src, dst, body):
        qid, answer, code, name, found = read_dns(body)
        if not answer:
            self.waiting.setdefault((src, dst, qid, name), when)
            return
        asked = self.waiting.pop((dst, src, qid, name), None)
        self.lookups.append((name, code, found, None if asked is None else when - asked))

    # ---------- writing it down ----------

    def worth_a_look(self):
        out = []
        for (src, dst), ports in self.tried.items():
            if len(ports) >= SCAN_PORTS:
                was_open = sorted(c.server[1] for c in self.done if c.client[0] == src and c.server[0] == dst and c.reply)
                out.append(f"{src} tried {len(ports)} ports on {dst}, which looks like a port scan. "
                           f"Open: {', '.join(map(str, was_open)) or 'none'}")
        for port, server in sorted({(c.server[1], c.server[0]) for c in self.done if c.sent and c.server[1] in PLAIN}):
            out.append(f"{PLAIN[port]} to {server} is not encrypted, so anyone on the way can read it")
        for ip, macs in self.arp.items():
            if len(macs) > 1:
                out.append(f"{ip} was claimed by {len(macs)} network cards ({', '.join(sorted(macs))}). Could be ARP spoofing")
        for (_, _, _, name) in self.waiting:
            out.append(f"nobody answered the DNS question for {name}")
        return out

    def write(self, limit=10):
        if not self.count:
            return "The file has no packets in it."
        scans = {pair for pair, ports in self.tried.items() if len(ports) >= SCAN_PORTS}
        kinds = ", ".join(f"{n} {k}" for k, n in self.protocols.most_common())
        out = [f"{self.count} packets, {size(self.bytes)}, {self.last - self.first:.1f} seconds", kinds, "", "Who talked the most"]
        out += [f"  {a}  <->  {b}   {size(n)}" for (a, b), n in self.talk.most_common(limit)]
        if self.lookups:
            out += ["", "Names looked up"]
            for name, code, found, took in self.lookups[:limit]:
                what = ", ".join(found) or {0: "no address", 2: "the server failed", 3: "does not exist"}.get(code, f"error {code}")
                out.append(f"  {name}: {what}" + (f"   ({took * 1000:.0f} ms)" if took is not None else ""))
            out += more(self.lookups, limit)
        shown = [c for c in self.done if (c.client[0], c.server[0]) not in scans]
        if shown:
            out += ["", "Connections"]
            for c in shown[:limit]:
                service = SERVICES.get(c.server[1])
                port = f"{c.server[1]} ({service})" if service else str(c.server[1])
                out.append(f"  {c.client[0]} -> {c.server[0]} port {port}: {c.story()}; sent {size(c.sent)}, got {size(c.got)}")
            out += more(shown, limit)
        look = self.worth_a_look()
        if look:
            out += ["", "Worth a look"] + ["  " + line for line in look]
        if self.broken:
            out += ["", f"{self.broken} packets could not be read"]
        return "\n".join(out)


def more(items, limit):
    return [f"  and {len(items) - limit} more"] if len(items) > limit else []


def size(n):
    return f"{n} B" if n < 1000 else f"{n / 1000:.1f} kB" if n < 1e6 else f"{n / 1e6:.1f} MB"


def main():
    p = argparse.ArgumentParser(description="Reads a .pcap file and writes down what happened in it.")
    p.add_argument("file")
    p.add_argument("-n", type=int, default=10, help="how many lines to show in each part (default 10)")
    args = p.parse_args()
    notes = Notes()
    try:
        with open(args.file, "rb") as f:
            for packet in packets(f):
                notes.add(*packet)
    except (OSError, ValueError) as e:
        sys.exit(f"{args.file}: {e}")
    print(notes.write(args.n))


if __name__ == "__main__":
    main()
