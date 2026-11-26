"""Adversarial protocol and import regressions discovered during the 1.1 audit."""
import copy
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from triage.correlate import analyze, connection_evidence, resolved_addresses
from triage.demo import BASE, demo_capture, dns_packet, ip_frame, tcp
from triage.ingest import decode_dns, ingest
from triage.intelligence import build_snapshot, match_domain, normalize_domain
from triage.store import InvestigationStore
from test_triage import snapshot


def pcap(frames):
    result = bytearray(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for seconds, packet in sorted(frames, key=lambda item: item[0]):
        whole, micros = divmod(round((BASE + seconds) * 1e6), 1000000)
        result.extend(struct.pack('<4I', whole, micros, len(packet), len(packet)))
        result.extend(packet)
    return bytes(result)


def connection_frames(reset=False, late_ack=False):
    client, server = '10.24.1.23', '203.0.113.40'
    frames = [(0, dns_packet(client, 'login.account-review.test')),
              (.01, dns_packet(client, 'login.account-review.test', True, server)),
              (.1, tcp(client, server, 50000, 443, 2, 100)),
              (.2, tcp(server, client, 443, 50000, 0x12, 900, 101))]
    frames.append((.3, tcp(client, server, 50000, 443, 0x14 if reset else 0x10, 101, 901)))
    if late_ack:
        frames.append((.4, tcp(client, server, 50000, 443, 0x10, 101, 901)))
    return frames


class ProtocolAuditTests(unittest.TestCase):
    def test_reset_ack_is_not_a_completed_handshake(self):
        events, _ = ingest(pcap(connection_frames(reset=True)), 'pcap')
        cases = analyze(events, snapshot(), 'rst')
        self.assertEqual(cases[0]['outcome'], 'attempted')

    def test_reset_invalidates_pending_handshake(self):
        events, _ = ingest(pcap(connection_frames(reset=True, late_ack=True)), 'pcap')
        self.assertFalse(any(c['established'] for c in connection_evidence(events)))

    def test_valid_service_discovery_dns_is_retained(self):
        content = pcap([(0, dns_packet('10.24.1.12', '_ldap._tcp.office.test'))])
        events, metadata = ingest(content, 'pcap')
        self.assertEqual(metadata['skipped'], 0)
        self.assertEqual(events[0]['domain'], '_ldap._tcp.office.test')

    def test_literal_dot_in_dns_label_cannot_impersonate_a_domain(self):
        label = b'account-review.test'
        message = struct.pack('!6H', 1, 0x100, 1, 0, 0, 0)
        message += bytes([len(label)]) + label + b'\0' + struct.pack('!HH', 1, 1)
        domain = decode_dns(message)['domain']
        self.assertIsNone(match_domain(domain, {'account-review.test': {'domain':'account-review.test'}}))

    def test_cname_cycle_cannot_resolve_an_address(self):
        dns = dict(domain='listed.test', answers=[
            dict(name='listed.test', type=5, value='alias.test', ttl=60),
            dict(name='alias.test', type=5, value='listed.test', ttl=60),
            dict(name='listed.test', type=1, value='203.0.113.40', ttl=60)])
        self.assertEqual(resolved_addresses(dns), [])

    def test_mixed_sinkhole_and_other_answers_do_not_prove_blocking(self):
        events, _ = ingest(demo_capture(), 'pcap')
        events = copy.deepcopy(events)
        for event in events:
            if event.get('domain') == 'parcel-tracking.test' and event['dns']['response']:
                event['dns']['answers'].append(dict(name=event['domain'], type=1, value='203.0.113.90', ttl=120))
        case = next(c for c in analyze(events, snapshot(), 'mixed') if c['src_ip'] == '10.24.1.41')
        self.assertEqual(case['outcome'], 'dns_only')
        self.assertTrue(case['mixed_sinkhole_answers'])

    def test_service_discovery_zeek_log_is_retained(self):
        record = {'ts':BASE,'id.orig_h':'10.1.1.1','id.resp_h':'10.1.1.53',
                  'proto':'udp','query':'_kerberos._tcp.office.test','answers':[]}
        events, _ = ingest(json.dumps(record).encode(),'zeek')
        self.assertEqual(events[0]['domain'], '_kerberos._tcp.office.test')

    def test_flattened_zeek_answers_use_shortest_chain_ttl(self):
        record = {'ts':BASE,'id.orig_h':'10.24.1.23','id.resp_h':'10.24.1.10',
                  'proto':'udp','query':'login.account-review.test',
                  'answers':['edge.cdn.test','203.0.113.40'],'TTLs':[1,120]}
        events, _ = ingest(json.dumps(record).encode(),'zeek')
        self.assertEqual(events[0]['dns']['answers'][0]['ttl'], 1)

    def test_dns_txt_answer_that_looks_like_ip_is_not_an_address_record(self):
        record = {'ts':BASE,'id.orig_h':'10.24.1.23','id.resp_h':'10.24.1.10',
                  'proto':'udp','query':'login.account-review.test', 'qtype':16,
                  'answers':['203.0.113.40'],'TTLs':[120]}
        events, _ = ingest(json.dumps(record).encode(),'zeek')
        self.assertEqual(events[0]['dns']['answers'], [])


class ImportAuditTests(unittest.TestCase):
    def test_multiple_trailing_domain_dots_are_invalid(self):
        with self.assertRaises(ValueError):
            normalize_domain('listed.test..')

    def test_indicator_date_cannot_postdate_its_snapshot(self):
        document = dict(fetched_at='2026-10-20T00:00:00Z',
                        domains=[dict(domain='listed.test',added_at='2026-10-21T00:00:00Z')])
        with self.assertRaises(ValueError):
            build_snapshot(json.dumps(document))

    def test_unknown_fields_cannot_smuggle_non_finite_json(self):
        record = {'ts':BASE,'id.orig_h':'10.1.1.1','id.resp_h':'10.1.1.2',
                  'proto':'tcp','extra':float('nan')}
        with self.assertRaises(ValueError):
            ingest(json.dumps(record).encode(),'zeek')

    def test_fractional_zeek_counters_are_rejected(self):
        record = {'ts':BASE,'id.orig_h':'10.1.1.1','id.resp_h':'10.1.1.2',
                  'proto':'tcp','orig_pkts':1.5}
        with self.assertRaises(ValueError):
            ingest(json.dumps(record).encode(),'zeek')

    def test_root_dns_name_is_valid_evidence(self):
        message = struct.pack('!6H',1,0x100,1,0,0,0) + b'\0' + struct.pack('!HH',2,1)
        self.assertEqual(decode_dns(message)['domain'], '.')

    def test_forward_dns_compression_pointer_is_invalid(self):
        message = struct.pack('!6H',1,0x100,1,0,0,0)
        message += b'\xc0\x12' + struct.pack('!HH',1,1) + b'\x01a\x04test\0'
        with self.assertRaises(ValueError):
            decode_dns(message)

    def test_conflicting_duplicate_indicator_dates_are_rejected(self):
        entries = [dict(domain='listed.test',added_at='2026-10-20T00:00:00Z'),
                   dict(domain='listed.test',added_at='2026-10-21T00:00:00Z')]
        with self.assertRaises(ValueError):
            build_snapshot(json.dumps(dict(domains=entries,fetched_at='2026-10-22T00:00:00Z')))


if __name__ == '__main__':
    unittest.main(verbosity=2)
