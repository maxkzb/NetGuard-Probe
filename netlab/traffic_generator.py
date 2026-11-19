"""Generate reproducible Ethernet/IPv4 PCAP fixtures without root or Scapy."""
import argparse
import ipaddress
import struct
from pathlib import Path


def checksum(data):
    if len(data) % 2:
        data += b'\0'
    total = sum(struct.unpack('!' + 'H' * (len(data) // 2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def tcp_packet(src, dst, sport, dport, flags, payload=b'', seq=1, ack=0):
    source = ipaddress.IPv4Address(src).packed
    destination = ipaddress.IPv4Address(dst).packed
    tcp = struct.pack('!HHIIBBHHH', sport, dport, seq, ack, 0x50, flags, 64240, 0, 0)
    pseudo = source + destination + struct.pack('!BBH', 0, 6, len(tcp) + len(payload))
    tcp = tcp[:16] + struct.pack('!H', checksum(pseudo + tcp + payload)) + tcp[18:]
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 40 + len(payload), 1, 0x4000, 64, 6, 0,
                     source, destination)
    ip = ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:]
    ethernet = bytes.fromhex('0200000000020200000000010800')
    return ethernet + ip + tcp + payload


def packets():
    victim = '192.168.10.10'
    client = '192.168.10.25'
    # Complete handshake and TLS-shaped encrypted application records.
    yield tcp_packet(client, victim, 51000, 443, 2)
    yield tcp_packet(victim, client, 443, 51000, 0x12, seq=100, ack=2)
    yield tcp_packet(client, victim, 51000, 443, 0x10, seq=2, ack=101)
    for i in range(20):
        yield tcp_packet(client, victim, 51000, 443, 0x18,
                         b'\x17\x03\x03\x00\x20' + bytes([i]) * 32, seq=2 + 37 * i, ack=101)
    for i in range(250):
        yield tcp_packet('203.0.113.66', victim, 20000 + i, 443, 2, seq=i + 1)
    for port in range(20, 85):
        yield tcp_packet('198.51.100.99', victim, 40000, port, 2)


def write_pcap(path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with path.open('wb') as output:
        output.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for count, packet in enumerate(packets(), 1):
            timestamp_us = 1700000000000000 + (count - 1) * 10000
            seconds, fraction = divmod(timestamp_us, 1000000)
            output.write(struct.pack('<IIII', seconds, fraction, len(packet), len(packet)))
            output.write(packet)
    return count


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-pcap', default=str(Path(__file__).with_name('sample_attack.pcap')))
    args = parser.parse_args()
    print(f'Wrote {write_pcap(args.out_pcap)} packets to {args.out_pcap}')
