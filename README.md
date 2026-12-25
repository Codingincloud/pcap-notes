# pcap-notes

Reads a network capture (`.pcap`) and writes down what happened in it, in plain sentences.

Wireshark shows every packet. This is for the first look, when you only want to know who talked to whom,
which names were looked up, and whether anything in there is odd.

```
$ python pcapnotes.py sample.pcap
122 packets, 18.4 kB, 2.5 seconds
115 TCP, 5 UDP, 2 ARP

Who talked the most
  192.168.1.10  <->  203.0.113.5   12.4 kB
  192.168.1.10  <->  192.168.1.66   5.4 kB
  192.168.1.1  <->  192.168.1.10   378 B
  192.168.1.10  <->  198.51.100.9   120 B

Names looked up
  example.com: 203.0.113.5   (14 ms)
  exmaple.test: does not exist   (14 ms)

Connections
  192.168.1.10 -> 203.0.113.5 port 443 (https): answered in 48 ms, closed normally; sent 517 B, got 9.0 kB
  192.168.1.10 -> 203.0.113.5 port 80 (http): answered in 48 ms, closed normally; sent 42 B, got 1.5 kB
  192.168.1.10 -> 198.51.100.9 port 22 (ssh): no answer; sent 0 B, got 0 B

Worth a look
  192.168.1.66 tried 44 ports on 192.168.1.10, which looks like a port scan. Open: 22, 80
  HTTP to 203.0.113.5 is not encrypted, so anyone on the way can read it
  192.168.1.1 was claimed by 2 network cards (02:00:00:00:00:01, 02:00:00:00:00:66). Could be ARP spoofing
  nobody answered the DNS question for slow.example.net
```

`sample.pcap` is made up. `make_sample.py` writes it, using addresses reserved for examples.

## Run it

You need Python 3.10 or newer and nothing else.

```bash
python pcapnotes.py yourfile.pcap
python pcapnotes.py -n 30 yourfile.pcap     # longer lists
```

Wireshark saves in the newer pcapng format unless told otherwise. Use File > Save As and pick "pcap".

## What it looks for

| It says | When |
|---|---|
| port scan | one machine tried 15 or more ports on another |
| not encrypted | data was sent over FTP, Telnet, HTTP, POP3 or IMAP |
| could be ARP spoofing | two network cards claimed the same address |
| nobody answered | a DNS question got no reply |

These are hints. Two cards on one address can also be a router that was swapped, and a slow scan
spread over a hundred machines won't be noticed at all.

## How it works

The file format, Ethernet, IPv4, IPv6, TCP, UDP, ARP and DNS headers are all taken apart in
`pcapnotes.py` with `struct`. TCP connections are followed from the first SYN, which is how it knows if a
connection was refused, never answered, or closed normally.

One thing that is easy to get wrong: Ethernet fills small packets up to 60 bytes, so counting to the end
of the frame makes an empty packet look like it carried 6 bytes of data. The length in the IP header is the right one.

## Tests

```bash
python -m unittest
```

The packet and byte counts for the sample were compared with `tshark` and match. The tests also cut and damage
the packets on purpose, to be sure a broken file doesn't crash it.

## What it can't do

It doesn't read pcapng or Wi-Fi captures in monitor mode. It doesn't put split IP packets back together, and
"sent" counts data twice if a packet had to be sent again.
