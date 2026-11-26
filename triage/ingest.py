"""Bounded classic-PCAP, Zeek JSON, and NetGuard JSONL ingestion."""
import ipaddress
import math
import socket
import struct
from collections import Counter

from .intelligence import timestamp
from .validation import json_document, object_fields

MAX_EVENTS = 50000
MAX_BYTES = 20 * 1024 * 1024


def dns_name(data, offset):
    labels, visited, end, wire_length = [], set(), None, 0
    for _ in range(128):
        if offset >= len(data) or offset in visited:
            raise ValueError('Truncated or cyclic DNS name')
        visited.add(offset)
        length = data[offset]
        if length & 0xc0 == 0xc0:
            if offset + 1 >= len(data):
                raise ValueError('Truncated DNS compression pointer')
            target = ((length & 0x3f) << 8) | data[offset + 1]
            if target >= offset:
                raise ValueError('DNS compression pointer must reference an earlier name')
            if end is None:
                end = offset + 2
            offset = target
            continue
        if length & 0xc0 or length > 63 or offset + 1 + length > len(data):
            raise ValueError('Invalid DNS label')
        offset += 1
        if length == 0:
            if wire_length > 254:
                raise ValueError('DNS name exceeds wire-length limit')
            name = '.'.join(labels).lower() or '.'
            return name, end if end is not None else offset
        # DNS labels may contain service underscores or arbitrary octets. Escape
        # non-hostname characters so a literal dot cannot create extra labels.
        label = ''.join(chr(byte) if (65 <= byte <= 90 or 97 <= byte <= 122 or
                                     48 <= byte <= 57 or byte in (45, 95))
                        else f'\\{byte:03d}' for byte in data[offset:offset + length])
        labels.append(label)
        wire_length += length + 1
        offset += length
    raise ValueError('DNS name exceeds traversal limit')


def decode_dns(data):
    if len(data) < 12:
        raise ValueError('Truncated DNS header')
    transaction, flags, questions, answers, _, _ = struct.unpack_from('!6H', data)
    if not 1 <= questions <= 16 or answers > 128:
        raise ValueError('Unsupported DNS question or answer count')
    offset, domain, qtype, qclass = 12, '', 0, 0
    for index in range(questions):
        name, offset = dns_name(data, offset)
        if offset + 4 > len(data):
            raise ValueError('Truncated DNS question')
        kind, cls = struct.unpack_from('!HH', data, offset)
        offset += 4
        if index == 0:
            domain, qtype, qclass = name, kind, cls
    records = []
    for _ in range(answers):
        owner, offset = dns_name(data, offset)
        if offset + 10 > len(data):
            raise ValueError('Truncated DNS answer')
        kind, cls, ttl, length = struct.unpack_from('!HHIH', data, offset)
        offset += 10
        end = offset + length
        if end > len(data):
            raise ValueError('Truncated DNS answer data')
        if cls == 1 and ((kind == 1 and length == 4) or (kind == 28 and length == 16)):
            value = str(ipaddress.ip_address(data[offset:end]))
            records.append(dict(name=owner, type=kind, value=value, ttl=ttl))
        elif cls == 1 and kind == 5:
            value, consumed = dns_name(data, offset)
            if consumed != end:
                raise ValueError('CNAME does not match its record boundary')
            records.append(dict(name=owner, type=kind, value=value, ttl=ttl))
        offset = end
    return dict(transaction=transaction, response=bool(flags & 0x8000), rcode=flags & 15,
                truncated=bool(flags & 0x200), opcode=(flags >> 11) & 15,
                domain=domain, qtype=qtype, qclass=qclass, answers=records)


def decode_frame(frame, ts, number, record_offset):
    if len(frame) < 14:
        raise ValueError('Truncated Ethernet header')
    offset, ether_type, vlan = 14, struct.unpack_from('!H', frame, 12)[0], []
    while ether_type in (0x8100, 0x88a8):
        if len(vlan) >= 2 or offset + 4 > len(frame):
            raise ValueError('Invalid VLAN header')
        tci, ether_type = struct.unpack_from('!HH', frame, offset)
        vlan.append(tci & 4095)
        offset += 4
    if ether_type != 0x0800:
        return None
    if offset + 20 > len(frame):
        raise ValueError('Truncated IPv4 header')
    ihl = (frame[offset] & 15) * 4
    total, fragment = struct.unpack_from('!H2xH', frame, offset + 2)
    if frame[offset] >> 4 != 4 or ihl < 20 or total < ihl or offset + total > len(frame):
        raise ValueError('Invalid IPv4 lengths')
    if fragment & 0x3fff:
        return None
    protocol, ttl = frame[offset + 9], frame[offset + 8]
    src = socket.inet_ntoa(frame[offset + 12:offset + 16])
    dst = socket.inet_ntoa(frame[offset + 16:offset + 20])
    l4 = frame[offset + ihl:offset + total]
    event = dict(timestamp=timestamp(ts), kind='packet', src_ip=src, dst_ip=dst,
                 src_port=0, dst_port=0, protocol={6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(protocol, str(protocol)),
                 domain='', bytes=offset + total, packets=1, packet_number=number,
                 record_offset=record_offset, caplen=len(frame), ttl=ttl, vlan=vlan,
                 raw_hex=frame[:256].hex(), summary=f'{src} to {dst}')
    if protocol == 6:
        if len(l4) < 20 or not 20 <= (l4[12] >> 4) * 4 <= len(l4):
            raise ValueError('Invalid TCP header')
        sport, dport, seq, ack = struct.unpack_from('!HHII', l4)
        flags = l4[13]
        labels = [label for mask, label in [(2, 'SYN'), (16, 'ACK'), (4, 'RST'), (1, 'FIN'), (8, 'PSH')] if flags & mask]
        event.update(src_port=sport, dst_port=dport, tcp_flags=flags, seq=seq, ack_number=ack,
                     summary=f'TCP {sport} → {dport} [{", ".join(labels) or "NONE"}]')
    elif protocol == 17:
        if len(l4) < 8:
            raise ValueError('Truncated UDP header')
        sport, dport, length = struct.unpack_from('!HHH', l4)
        if length != len(l4) or length < 8:
            raise ValueError('Invalid UDP length')
        event.update(src_port=sport, dst_port=dport, summary=f'UDP {sport} → {dport}')
        if sport == 53 or dport == 53:
            dns = decode_dns(l4[8:])
            event.update(kind='dns', domain=dns['domain'], dns=dns,
                         actor_ip=dst if dns['response'] else src,
                         summary=('DNS answer: ' if dns['response'] else 'DNS query: ') + dns['domain'])
    elif protocol == 1:
        if len(l4) < 8:
            raise ValueError('Truncated ICMP header')
        event['summary'] = f'ICMP type {l4[0]}, code {l4[1]}'
    else:
        return None
    return event


def parse_pcap(content):
    if len(content) < 24:
        raise ValueError('PCAP header is truncated')
    signatures = {b'\xd4\xc3\xb2\xa1': ('<', 1e6), b'\xa1\xb2\xc3\xd4': ('>', 1e6),
                  b'\x4d\x3c\xb2\xa1': ('<', 1e9), b'\xa1\xb2\x3c\x4d': ('>', 1e9)}
    if content[:4] not in signatures:
        raise ValueError('Expected classic Ethernet PCAP; convert PCAPNG to PCAP in Wireshark first')
    order, scale = signatures[content[:4]]
    major, minor, _, _, snaplen, link = struct.unpack_from(order + 'HHIIII', content, 4)
    if (major, minor) != (2, 4) or link != 1 or not 0 < snaplen <= MAX_BYTES:
        raise ValueError('Expected PCAP 2.4, Ethernet link type, and a bounded snaplen')
    events, skipped, warnings = [], 0, Counter()
    offset, number = 24, 0
    while offset < len(content):
        record_offset = offset
        if offset + 16 > len(content):
            raise ValueError('Truncated PCAP record header')
        seconds, fraction, captured, original = struct.unpack_from(order + 'IIII', content, offset)
        offset += 16
        if captured > snaplen or captured > original or offset + captured > len(content) or fraction >= scale:
            raise ValueError('Invalid or truncated PCAP record')
        number += 1
        if number > MAX_EVENTS:
            raise ValueError('Capture exceeds 50000 packets; split it into smaller files')
        try:
            event = decode_frame(content[offset:offset + captured], seconds + fraction / scale, number, record_offset)
            if event is not None:
                event['id'] = f'p{number:06d}'
                events.append(event)
            else:
                skipped += 1
                warnings['Unsupported protocol or fragmented IPv4'] += 1
        except (ValueError, UnicodeError, struct.error, OverflowError, OSError) as error:
            skipped += 1
            warnings[str(error)] += 1
        offset += captured
    return events, dict(packet_count=number, skipped=skipped, warnings=dict(warnings), byte_order=order)


def _number(value, name, maximum=2**53 - 1):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not 0 <= value <= maximum:
        raise ValueError('Invalid numeric field: ' + name)
    return value


def _integer(value, name, maximum=2**53 - 1):
    _number(value, name, maximum)
    if type(value) is not int:
        raise ValueError('Expected an integer: ' + name)
    return value


def parse_logs(content, kind):
    text = content.decode('utf-8-sig')
    events, warnings = [], Counter()
    if kind == 'zeek':
        documents = [json_document(line) for line in text.splitlines() if line.strip()]
        if len(documents) > MAX_EVENTS:
            raise ValueError('Import exceeds 50000 events')
        for line, item in enumerate(documents, 1):
            object_fields(item, ('ts', 'id.orig_h', 'id.resp_h'))
            src, dst = str(ipaddress.ip_address(item['id.orig_h'])), str(ipaddress.ip_address(item['id.resp_h']))
            event = dict(id=f'z{line:06d}', timestamp=timestamp(item['ts']), kind='connection',
                         src_ip=src, dst_ip=dst, src_port=_integer(item.get('id.orig_p', 0), 'port', 65535),
                         dst_port=_integer(item.get('id.resp_p', 0), 'port', 65535),
                         protocol=str(item.get('proto', 'tcp')).upper(), domain='',
                         bytes=_integer(item.get('orig_ip_bytes', item.get('orig_bytes', 0)), 'bytes') +
                               _integer(item.get('resp_ip_bytes', item.get('resp_bytes', 0)), 'bytes'),
                         packets=_integer(item.get('orig_pkts', 0), 'packets') + _integer(item.get('resp_pkts', 0), 'packets'),
                         uid=str(item.get('uid', ''))[:100], conn_state=str(item.get('conn_state', ''))[:10],
                         duration=_number(item.get('duration', 0), 'duration', 8640000), original=item)
            if 'query' in item:
                raw_name = item['query']
                if not isinstance(raw_name, str) or not raw_name or len(raw_name) > 1000:
                    raise ValueError('Invalid Zeek DNS query name')
                domain = raw_name[:-1].lower() if raw_name.endswith('.') and raw_name != '.' else raw_name.lower()
                answers = item.get('answers', [])
                ttls = item.get('TTLs', [])
                if not isinstance(answers, list) or len(answers) > 128 or not isinstance(ttls, list):
                    raise ValueError('Invalid Zeek DNS answers')
                records = []
                qtype = _integer(item.get('qtype', 1), 'qtype', 65535)
                qclass = _integer(item.get('qclass', 1), 'qclass', 65535)
                # Zeek flattens DNS answers. Conservatively apply the shortest
                # reported lifetime so a CNAME cannot extend an address TTL.
                lifetimes = [_integer(ttl, 'TTL', 2**32 - 1) for ttl in ttls]
                lifetime_bound = min(lifetimes) if lifetimes and len(ttls) == len(answers) else 0
                for index, answer in enumerate(answers):
                    if not isinstance(answer, str):
                        raise ValueError('Zeek DNS answers must be strings')
                    if qtype not in (1, 5, 28):
                        continue
                    try:
                        ip = ipaddress.ip_address(answer)
                    except ValueError:
                        continue
                    ttl = min(lifetimes[index], lifetime_bound) if index < len(lifetimes) else 0
                    records.append(dict(name=domain, type=1 if ip.version == 4 else 28, value=str(ip), ttl=ttl))
                rcode = _integer(item.get('rcode', 0), 'rcode', 15)
                if type(item.get('TC', False)) is not bool:
                    raise ValueError('Zeek TC must be a JSON boolean')
                event.update(kind='dns', actor_ip=src, domain=domain,
                    dns=dict(domain=domain, transaction=item.get('trans_id', line), response=True,
                             rcode=rcode, qtype=qtype, qclass=qclass,
                             truncated=item.get('TC', False), answers=records),
                    summary='Zeek DNS: ' + domain)
            else:
                event['summary'] = f'Zeek {event["protocol"]} connection · {event["conn_state"] or "unknown state"}'
            events.append(event)
    elif kind == 'netguard':
        windows = [json_document(line) for line in text.splitlines() if line.strip()]
        for window_index, window in enumerate(windows):
            object_fields(window, ('window_seconds', 'flows'))
            seconds = _number(window['window_seconds'], 'window_seconds', 86400)
            if not seconds:
                raise ValueError('Window duration must be positive')
            # The original flow format has durations, not wall-clock event timestamps.
            observed = timestamp(window.get('timestamp', '1970-01-01T00:00:00Z'))
            if not isinstance(window['flows'], list):
                raise ValueError('Flow windows require a flows array')
            for flow in window['flows']:
                object_fields(flow, ('src_ip','dst_ip','src_port','dst_port','protocol','bytes','packets'))
                src, dst = str(ipaddress.ip_address(flow['src_ip'])), str(ipaddress.ip_address(flow['dst_ip']))
                protocol = _integer(flow['protocol'], 'protocol', 255)
                event = dict(id=f'f{len(events) + 1:06d}', timestamp=observed, kind='flow', src_ip=src,
                             dst_ip=dst, src_port=_integer(flow['src_port'], 'port', 65535),
                             dst_port=_integer(flow['dst_port'], 'port', 65535),
                             protocol={6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(protocol, str(protocol)),
                             domain='', bytes=_integer(flow['bytes'], 'bytes'),
                             packets=_integer(flow['packets'], 'packets'), flow=flow,
                             window_seconds=seconds, window_index=window_index,
                             summary='NetGuard aggregated flow; packet-level evidence unavailable',
                             timestamp_known='timestamp' in window)
                for field in ('syn', 'ack', 'rst', 'fin', 'psh'):
                    _integer(flow.get(field, 0), field, event['packets'])
                if event['packets'] == 0:
                    raise ValueError('Flow packet count must be positive')
                events.append(event)
                if len(events) > MAX_EVENTS:
                    raise ValueError('Import exceeds 50000 events')
        warnings['Flow summaries cannot establish DNS names or completed TCP handshakes'] += 1
    else:
        raise ValueError('Unsupported log format')
    if len(events) > MAX_EVENTS:
        raise ValueError('Import exceeds 50000 events')
    return events, dict(packet_count=None, skipped=0, warnings=dict(warnings))


def ingest(content, kind):
    if not content or len(content) > MAX_BYTES:
        raise ValueError('Import must contain between 1 byte and 20 MiB')
    events, metadata = parse_pcap(content) if kind == 'pcap' else parse_logs(content, kind)
    if not events:
        raise ValueError('The file contains no supported events')
    events.sort(key=lambda e: (e['timestamp'], e['id']))
    return events, metadata
