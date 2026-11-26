"""Deterministic, non-transmitting simulation of a small municipal-office network."""
import io
import json
import socket
import struct
from datetime import datetime, timezone

from .intelligence import build_snapshot

BASE = datetime(2026, 10, 20, 9, 0, tzinfo=timezone.utc).timestamp()
DEVICE_NAMES = {'10.24.1.23': 'Operations workstation', '10.24.1.41': 'Reception kiosk',
                '10.24.1.18': 'Finance workstation', '10.24.1.52': 'Unclassified scanner',
                '10.24.1.12': 'IT workstation', '10.24.1.16': 'Records workstation',
                '10.24.1.10': 'Internal resolver', '10.24.1.80': 'Application server'}


def checksum(data):
    data += b'\0' if len(data) % 2 else b''
    total = sum(struct.unpack('!' + 'H' * (len(data) // 2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def ip_frame(src, dst, protocol, transport):
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(transport), 1, 0x4000,
                     64, protocol, 0, socket.inet_aton(src), socket.inet_aton(dst))
    ip = ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:]
    return bytes.fromhex('0200000000020200000000010800') + ip + transport


def tcp(src, dst, sport, dport, flags, seq=1, ack=0, payload=b''):
    header = struct.pack('!HHIIBBHHH', sport, dport, seq, ack, 0x50, flags, 64240, 0, 0)
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack('!BBH', 0, 6, 20 + len(payload))
    header = header[:16] + struct.pack('!H', checksum(pseudo + header + payload)) + header[18:]
    return ip_frame(src, dst, 6, header + payload)


def dns_packet(host, domain, response=False, answer=None, rcode=0, transaction=1, ttl=120):
    resolver = '10.24.1.10'
    qname = b''.join(bytes([len(label)]) + label.encode() for label in domain.split('.')) + b'\0'
    message = struct.pack('!6H', transaction, (0x8180 if response else 0x0100) | rcode,
                          1, int(bool(answer)), 0, 0) + qname + struct.pack('!HH', 1, 1)
    if answer:
        message += b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, ttl, 4) + socket.inet_aton(answer)
    src, dst, sport, dport = (resolver, host, 53, 53000 + transaction) if response else (host, resolver, 53000 + transaction, 53)
    udp = struct.pack('!HHHH', sport, dport, len(message) + 8, 0) + message
    return ip_frame(src, dst, 17, udp)


def demo_capture():
    frames = []
    def add(seconds, packet):
        frames.append((BASE + seconds, packet))
    def lookup(start, host, domain, address, transaction, rcode=0):
        add(start, dns_packet(host, domain, transaction=transaction))
        add(start + .025, dns_packet(host, domain, True, address, rcode, transaction))
    def connect(start, host, target, sport, port=443):
        add(start, tcp(host, target, sport, port, 2, 100))
        add(start + .02, tcp(target, host, port, sport, 0x12, 900, 101))
        add(start + .04, tcp(host, target, sport, port, 0x10, 101, 901))
        add(start + .09, tcp(host, target, sport, port, 0x18, 101, 901,
                             b'\x17\x03\x03\x00\x20' + bytes(range(32))))
    # Routine traffic supplies deliberate negative examples.
    for i in range(42):
        host = '10.24.1.12' if i % 2 else '10.24.1.16'
        lookup(i * 17, host, 'documents.office.example.test', '192.0.2.80', i + 10)
        connect(i * 17 + .3, host, '192.0.2.80', 40000 + i)
    lookup(148, '10.24.1.23', 'login.account-review.test', '203.0.113.40', 100)
    connect(149, '10.24.1.23', '203.0.113.40', 51234)
    lookup(272, '10.24.1.41', 'parcel-tracking.test', '192.0.2.254', 101)
    connect(273, '10.24.1.41', '192.0.2.254', 51235)
    lookup(438, '10.24.1.18', 'verify-access.test', None, 102, rcode=3)
    for port in range(20, 45):
        add(602 + (port - 20) * .3, tcp('10.24.1.52', '10.24.1.80', 55000, port, 2, port))
    frames.sort(key=lambda pair: pair[0])
    output = io.BytesIO()
    output.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for when, packet in frames:
        seconds, micros = divmod(round(when * 1e6), 1000000)
        output.write(struct.pack('<4I', seconds, micros, len(packet), len(packet)))
        output.write(packet)
    return output.getvalue()


def seed_demo(store):
    document = dict(source='Local demonstration indicators · simulated .test domains',
                    fetched_at='2026-10-20T08:00:00Z',
                    domains=['account-review.test', 'parcel-tracking.test', 'verify-access.test'],
                    sinkhole_ips=['192.0.2.254'])
    snapshot = build_snapshot(json.dumps(document))
    store.save_snapshot(snapshot)
    return store.import_run(demo_capture(), 'pcap', 'Municipal office · investigation lab', snapshot['id'], demo=True)
