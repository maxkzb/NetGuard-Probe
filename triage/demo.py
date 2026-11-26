"""Deterministic, non-transmitting simulation of a small municipal-office network."""
import io
import json
import socket
import struct
from pathlib import Path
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


def dns_wire_name(name):
    if name == '.':
        return b'\0'
    return b''.join(bytes([len(label)]) + label.encode('ascii') for label in name.split('.')) + b'\0'


def dns_packet(host, domain, response=False, answer=None, rcode=0, transaction=1, ttl=120,
               records=None, qtype=1):
    resolver = '10.24.1.10'
    qname = dns_wire_name(domain)
    if records is None:
        records = [dict(name=domain, type=1, value=answer, ttl=ttl)] if answer else []
    message = struct.pack('!6H', transaction, (0x8180 if response else 0x0100) | rcode,
                          1, len(records), 0, 0) + qname + struct.pack('!HH', qtype, 1)
    for record in records:
        owner = b'\xc0\x0c' if record['name'] == domain else dns_wire_name(record['name'])
        payload = dns_wire_name(record['value']) if record['type'] == 5 else socket.inet_aton(record['value'])
        message += owner + struct.pack('!HHIH', record['type'], 1, record['ttl'], len(payload)) + payload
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


EDGE_DEVICE_NAMES = {
    '10.24.2.12':'Backup workstation', '10.24.2.16':'Software-update workstation',
    '10.24.2.21':'Expired DNS cache example', '10.24.2.22':'Incomplete handshake example',
    '10.24.2.23':'TCP reset example', '10.24.2.24':'Valid CNAME example',
    '10.24.2.25':'Expired CNAME example', '10.24.2.26':'Retrospective intelligence example',
    '10.24.2.27':'Mixed DNS answer example', '10.24.2.28':'Shared hosting example',
    '10.24.2.52':'Authorized scanner example', '10.24.2.80':'Internal HTTPS service',
    '10.24.1.10':'Internal resolver'}

LAB_CATALOG = [
    dict(id='office', title='Municipal office', level='Foundations', format='pcap', packets=291,
         description='Follow four findings from DNS and TCP observations to an analyst report.',
         expected_findings=4, topics=['Established TCP','Sinkhole response','DNS-only evidence','Port probing']),
    dict(id='edge-cases', title='Evidence under uncertainty', level='Advanced', format='pcap', packets=1150,
         description='Investigate expired TTLs, CNAME chains, TCP resets, shared hosting, mixed answers, and later intelligence.',
         expected_findings=9, topics=['TTL expiry','Reset handshakes','Retrospective matches','Partial visibility']),
    dict(id='traffic-attacks', title='Flood and reconnaissance', level='Traffic analysis', format='pcap', packets=338,
         description='Replay the original probe capture with SYN-heavy traffic, a port scan, and a normal HTTPS client.',
         expected_findings=2, topics=['SYN activity','Port entropy','Normal HTTPS traffic'])]


def edge_capture():
    frames = []
    def add(seconds, packet):
        frames.append((BASE + 86400 + seconds, packet))
    def lookup(seconds, host, domain, address, transaction, ttl=120, records=None):
        add(seconds, dns_packet(host, domain, transaction=transaction))
        add(seconds+.02, dns_packet(host, domain, True, address, transaction=transaction,
                                   ttl=ttl, records=records))
    def connect(seconds, host, target, sport, reset=False):
        add(seconds, tcp(host,target,sport,443,2,100))
        add(seconds+.02,tcp(target,host,443,sport,0x12,900,101))
        add(seconds+.04,tcp(host,target,sport,443,0x14 if reset else 0x10,101,901))
        add(seconds+.08,tcp(host,target,sport,443,0x10 if reset else 0x18,101,901))
    for i in range(180):
        host = '10.24.2.12' if i % 2 else '10.24.2.16'
        lookup(i*5, host, 'updates.office.test', '10.24.2.80', 200+i)
        connect(i*5+.2,host,'10.24.2.80',40000+i)
    lookup(100,'10.24.2.21','ttl-expiry.test','203.0.113.21',1,ttl=2)
    connect(110,'10.24.2.21','203.0.113.21',51021)
    lookup(200,'10.24.2.22','incomplete-connection.test','203.0.113.22',2)
    add(201,tcp('10.24.2.22','203.0.113.22',51022,443,2,100))
    lookup(300,'10.24.2.23','reset-path.test','203.0.113.23',3)
    connect(301,'10.24.2.23','203.0.113.23',51023,reset=True)
    lookup(400,'10.24.2.24','alias-valid.test',None,4,records=[
        dict(name='alias-valid.test',type=5,value='edge.cdn.test',ttl=20),
        dict(name='edge.cdn.test',type=1,value='203.0.113.24',ttl=300)])
    connect(402,'10.24.2.24','203.0.113.24',51024)
    lookup(500,'10.24.2.25','alias-expired.test',None,5,records=[
        dict(name='alias-expired.test',type=5,value='short.cdn.test',ttl=1),
        dict(name='short.cdn.test',type=1,value='203.0.113.25',ttl=300)])
    connect(505,'10.24.2.25','203.0.113.25',51025)
    lookup(600,'10.24.2.26','retrospective-check.test','203.0.113.26',6)
    connect(601,'10.24.2.26','203.0.113.26',51026)
    lookup(700,'10.24.2.27','mixed-response.test',None,7,records=[
        dict(name='mixed-response.test',type=1,value='192.0.2.254',ttl=120),
        dict(name='mixed-response.test',type=1,value='203.0.113.27',ttl=120)])
    lookup(800,'10.24.2.28','shared-host.test','203.0.113.28',8)
    lookup(800.1,'10.24.2.28','ordinary.shared.test','203.0.113.28',9)
    connect(801,'10.24.2.28','203.0.113.28',51028)
    add(350,dns_packet('10.24.2.16','_ldap._tcp.office.test',transaction=400,qtype=33))
    add(355,dns_packet('10.24.2.12','.',transaction=401,qtype=2))
    for i in range(24):
        add(1000+i*.2,tcp('10.24.2.52','10.24.2.80',55000,1000+i,2,i+1))
    # ARP is valid traffic outside this decoder's scope; expose the skipped frame.
    arp = struct.pack('!HHBBH6s4s6s4s',1,0x800,6,4,1,bytes.fromhex('020000000001'),
                      socket.inet_aton('10.24.2.12'),b'\0'*6,socket.inet_aton('10.24.2.1'))
    add(1100,bytes.fromhex('ffffffffffff0200000000010806')+arp+b'\0'*18)
    frames.sort(key=lambda item:item[0])
    output = io.BytesIO()
    output.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
    for when, packet in frames:
        whole,micros = divmod(round(when*1e6),1000000)
        output.write(struct.pack('<4I',whole,micros,len(packet),len(packet)))
        output.write(packet)
    return output.getvalue()


def seed_demo(store, scenario='office'):
    if scenario not in {lab['id'] for lab in LAB_CATALOG}:
        raise ValueError('Unknown demonstration scenario')
    if scenario == 'edge-cases':
        domains = ['ttl-expiry.test','incomplete-connection.test','reset-path.test','alias-valid.test',
                   'alias-expired.test','retrospective-check.test','mixed-response.test','shared-host.test']
        document = dict(source='Expanded laboratory indicators · simulated .test domains',
                        fetched_at='2026-10-22T08:00:00Z', sinkhole_ips=['192.0.2.254'],
                        domains=[dict(domain=d,added_at='2026-10-22T07:00:00Z' if d=='retrospective-check.test'
                                      else '2026-10-20T08:00:00Z') for d in domains])
        content, name, names = edge_capture(), 'Evidence under uncertainty · advanced lab', EDGE_DEVICE_NAMES
    else:
        document = dict(source='Local demonstration indicators · simulated .test domains',
                        fetched_at='2026-10-20T08:00:00Z',
                        domains=['account-review.test', 'parcel-tracking.test', 'verify-access.test'],
                        sinkhole_ips=['192.0.2.254'])
        content = demo_capture() if scenario=='office' else (Path(__file__).resolve().parents[1]/'netlab/sample_attack.pcap').read_bytes()
        name = 'Municipal office · investigation lab' if scenario=='office' else 'Flood and reconnaissance · traffic lab'
        names = DEVICE_NAMES if scenario=='office' else {'192.168.10.25':'Normal HTTPS client',
                    '203.0.113.66':'SYN activity simulation','198.51.100.99':'Port-probing simulation'}
    snapshot = build_snapshot(json.dumps(document))
    store.save_snapshot(snapshot)
    return store.import_run(content, 'pcap', name, snapshot['id'], demo=True,
                            lab_context=dict(id=scenario,device_names=names))


def export_labs(destination):
    """Export portable PCAPs and exact intelligence snapshots for offline practice."""
    import tempfile
    from .store import InvestigationStore
    destination = Path(destination)
    destination.mkdir(parents=True,exist_ok=True)
    manifest = []
    with tempfile.TemporaryDirectory() as temporary:
        store = InvestigationStore(temporary)
        try:
            for lab in LAB_CATALOG:
                run_id = seed_demo(store,lab['id'])['id']
                content, run = store.artifact(run_id)
                indicators = store.snapshot(run['snapshot_id'])
                (destination/(lab['id']+'.pcap')).write_bytes(content)
                (destination/(lab['id']+'-indicators.json')).write_text(
                    json.dumps(indicators,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
                manifest.append(dict(lab,sha256=run['sha256']))
        finally:
            store.close()
    (destination/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n',encoding='utf-8')
    return manifest


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description='Export the three synthetic NetGuard Triage training labs')
    parser.add_argument('--export',type=Path,required=True,help='Destination directory for PCAPs and snapshots')
    arguments = parser.parse_args()
    for lab in export_labs(arguments.export):
        print(f'{lab["id"]}: {lab["packets"]} packets, {lab["expected_findings"]} expected findings')
