import io
import struct
import unittest

import make_sample as ms
from make_sample import ACK, DNS, FIN, ME, RST, SCANNER, SYN, WEB, Capture
from pcapnotes import Notes, packets


def read(raw):
    notes = Notes()
    for packet in packets(io.BytesIO(raw)):
        notes.add(*packet)
    return notes


def notes_of(capture):
    return read(b"".join(capture.out))


class SampleTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.notes = read(ms.build())
        cls.text = cls.notes.write()

    def test_counts(self):
        # The same numbers tshark gives for sample.pcap.
        self.assertEqual((self.notes.count, self.notes.bytes), (122, 18410))
        self.assertEqual(dict(self.notes.protocols), {"TCP": 115, "UDP": 5, "ARP": 2})
        self.assertEqual(self.notes.broken, 0)

    def test_page(self):
        c = self.notes.done[0]
        self.assertEqual((c.client, c.server), ((ME, 40001), (WEB, 443)))
        self.assertEqual((c.sent, c.got, c.end), (517, 9000, "closed"))
        self.assertAlmostEqual(c.reply - c.start, 0.048, places=4)

    def test_lookups(self):
        names = [(name, code, found) for name, code, found, _ in self.notes.lookups]
        self.assertEqual(names, [("example.com", 0, [WEB]), ("exmaple.test", 3, [])])

    def test_worth_a_look(self):
        self.assertIn("tried 44 ports on 192.168.1.10, which looks like a port scan. Open: 22, 80", self.text)
        self.assertIn("HTTP to 203.0.113.5 is not encrypted", self.text)
        self.assertIn("192.168.1.1 was claimed by 2 network cards", self.text)
        self.assertIn("nobody answered the DNS question for slow.example.net", self.text)

    def test_scan_is_left_out_of_connections(self):
        connections = self.text.split("Connections")[1].split("Worth a look")[0]
        self.assertNotIn(SCANNER, connections)

    def test_https_is_not_reported(self):
        self.assertNotIn("HTTPS to", self.text)


class ConnectionTest(unittest.TestCase):
    def story(self, *segments):
        c = Capture()
        for src, sport, dst, dport, flags, body in segments:
            c.tcp(src, sport, dst, dport, flags, body=body, wait=0.01)
        return [x.story() for x in notes_of(c).done]

    def test_refused(self):
        self.assertEqual(self.story((ME, 1, WEB, 81, SYN, b""), (WEB, 81, ME, 1, RST | ACK, b"")), ["refused"])

    def test_sent_twice_is_one_connection(self):
        self.assertEqual(self.story((ME, 1, WEB, 81, SYN, b""), (ME, 1, WEB, 81, SYN, b"")), ["no answer"])

    def test_half_open(self):
        self.assertEqual(self.story((ME, 1, WEB, 80, SYN, b""), (WEB, 80, ME, 1, SYN | ACK, b"")),
                         ["answered in 10 ms, never finished opening"])

    def test_still_open_and_reset(self):
        start = [(ME, 1, WEB, 80, SYN, b""), (WEB, 80, ME, 1, SYN | ACK, b""), (ME, 1, WEB, 80, ACK, b"")]
        self.assertEqual(self.story(*start), ["answered in 10 ms, still open"])
        self.assertEqual(self.story(*start, (WEB, 80, ME, 1, RST, b"")), ["answered in 10 ms, cut off with a reset"])

    def test_same_port_used_again(self):
        once = [(ME, 1, WEB, 80, SYN, b""), (WEB, 80, ME, 1, SYN | ACK, b""), (ME, 1, WEB, 80, ACK, b""),
                (ME, 1, WEB, 80, FIN | ACK, b"")]
        self.assertEqual(len(self.story(*once, *once)), 2)

    def test_started_before_the_capture(self):
        self.assertEqual(self.story((ME, 1, WEB, 80, ACK, b"hello")), [])

    def test_padding_is_not_data(self):
        # An empty segment is 54 bytes, and Ethernet fills it up to 60.
        c = Capture()
        c.tcp(ME, 1, WEB, 80, SYN)
        c.tcp(WEB, 80, ME, 1, SYN | ACK)
        c.tcp(ME, 1, WEB, 80, ACK)
        self.assertEqual(notes_of(c).done[0].sent, 0)


class FileTest(unittest.TestCase):
    def test_big_endian_and_nanoseconds(self):
        frame = Capture()
        frame.arp(DNS, "02:00:00:00:00:01")
        body = frame.out[1][16:]
        raw = struct.pack(">IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1)
        raw += struct.pack(">IIII", 10, 500_000_000, len(body), len(body)) + body
        when, link, data, _ = next(packets(io.BytesIO(raw)))
        self.assertEqual((when, link, data), (10.5, 1, body))

    def test_vlan_tag(self):
        c = Capture()
        c.udp(ME, 5, WEB, 9, b"hi")
        data = c.out[1][16:]
        notes = Notes()
        notes.add(0, 1, data[:12] + b"\x81\x00\x00\x05" + data[12:], 64)
        self.assertEqual(notes.protocols["UDP"], 1)

    def test_ipv6(self):
        head = struct.pack("!IHBB", 6 << 28, 8, 17, 64) + b"\x20\x01\x0d\xb8" + bytes(11) + b"\x01" + b"\x20\x01\x0d\xb8" + bytes(11) + b"\x02"
        notes = Notes()
        notes.add(0, 101, head + struct.pack("!HHHH", 5, 9, 8, 0), 48)
        self.assertEqual(list(notes.talk), [("2001:db8::1", "2001:db8::2")])

    def test_pcapng_and_nonsense(self):
        with self.assertRaisesRegex(ValueError, "pcapng"):
            next(packets(io.BytesIO(b"\x0a\x0d\x0d\x0a" + bytes(40))))
        with self.assertRaisesRegex(ValueError, "not a pcap"):
            next(packets(io.BytesIO(b"hello")))

    def test_cut_short_anywhere(self):
        # A capture can stop in the middle. Nothing may crash, wherever the cut is.
        raw = ms.build()
        for end in range(24, 4000, 7):
            read(raw[:end]).write()

    def test_damaged_packets(self):
        good = [data for _, _, data, _ in packets(io.BytesIO(ms.build()))]
        for data in good[:12]:
            notes = Notes()
            for i in range(len(data)):
                notes.add(0, 1, data[:i], i)
                notes.add(0, 1, data[:i] + b"\xff" + data[i + 1:], len(data))
            notes.write()

    def test_empty(self):
        self.assertEqual(Notes().write(), "The file has no packets in it.")


if __name__ == "__main__":
    unittest.main()
