"""Regression tests for evidence interpretation, provenance, persistence, and HTTP."""
import copy
import hashlib
import http.client
import json
import socket
import struct
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from triage.correlate import analyze, connection_evidence, resolved_addresses
from triage.demo import BASE, demo_capture, dns_packet
from triage.ingest import decode_dns, dns_name, ingest, parse_pcap
from triage.intelligence import build_snapshot, match_domain, normalize_domain
from triage.reports import report
from triage.server import create_server
from triage.store import ConflictError, InvestigationStore


def snapshot(later=False):
    return build_snapshot('account-review.test\nparcel-tracking.test\nverify-access.test',
        fetched_at='2026-10-21T08:00:00Z' if later else '2026-10-20T08:00:00Z',
        sinkholes=['192.0.2.254'])


class EvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.capture = demo_capture()
        cls.events, cls.metadata = ingest(cls.capture, 'pcap')
        cls.findings = analyze(cls.events, snapshot(), 'test')

    def test_demo_ground_truth_and_benign_hosts(self):
        self.assertEqual(len(self.events), 291)
        self.assertEqual(self.metadata['skipped'], 0)
        self.assertEqual({(c['src_ip'], c['outcome']) for c in self.findings}, {
            ('10.24.1.23', 'established'), ('10.24.1.41', 'blocked'),
            ('10.24.1.18', 'dns_only'), ('10.24.1.52', 'scan')})
        self.assertEqual(len(self.findings), 4)
        self.assertFalse(any(c['src_ip'] in ('10.24.1.12', '10.24.1.16') for c in self.findings))

    def test_domain_normalization(self):
        self.assertEqual(normalize_domain('LOGIN.Example.TEST.'), 'login.example.test')
        self.assertEqual(normalize_domain('żółw.example'), 'xn--w-uga1v8h.example')

    def test_domain_suffix_boundary(self):
        indicators = {'example.test': {'domain': 'example.test'}}
        self.assertIsNotNone(match_domain('a.example.test', indicators))
        self.assertIsNone(match_domain('notexample.test', indicators))
        self.assertIsNone(match_domain('example.test.attacker.test', indicators))

    def test_invalid_indicators_are_rejected(self):
        for value in ['https://example.test', '*.example.test', 'a..test', 'a.test;rm', '-bad.test']:
            with self.subTest(value=value), self.assertRaises(ValueError):
                build_snapshot(value)

    def test_intelligence_timestamp_requires_timezone(self):
        with self.assertRaises(ValueError):
            build_snapshot('example.test', fetched_at='2026-10-20T09:00:00')

    def test_empty_intelligence_does_not_silently_replace_source(self):
        with self.assertRaises(ValueError):
            build_snapshot('')

    def test_retrospective_matches_are_explicit(self):
        findings = analyze(self.events, snapshot(later=True), 'later')
        self.assertTrue(all(c['retrospective'] for c in findings if c['category'] == 'LISTED_DOMAIN'))
        self.assertFalse(any(c['retrospective'] for c in self.findings if c['category'] == 'LISTED_DOMAIN'))

    def test_syn_alone_cannot_prove_connection(self):
        limited = [e for e in self.events if e['src_ip'] == '10.24.1.23' or e['dst_ip'] == '10.24.1.23']
        limited = [e for e in limited if not (e['kind'] == 'packet' and e.get('tcp_flags') != 2)]
        cases = analyze(limited, snapshot(), 'limited')
        self.assertEqual(cases[0]['outcome'], 'attempted')

    def test_wrong_tcp_ack_cannot_prove_connection(self):
        modified = copy.deepcopy(self.events)
        for event in modified:
            if event['src_ip'] == '10.24.1.23' and event.get('tcp_flags', 0) & 16:
                event['ack_number'] += 17
        result = analyze(modified, snapshot(), 'wrongack')
        self.assertEqual(next(c for c in result if c['src_ip'] == '10.24.1.23')['outcome'], 'attempted')

    def test_dns_ttl_expiration_limits_correlation(self):
        modified = copy.deepcopy(self.events)
        for event in modified:
            if event.get('domain') == 'login.account-review.test' and event['dns']['response']:
                for answer in event['dns']['answers']:
                    answer['ttl'] = 0
        result = analyze(modified, snapshot(), 'ttl')
        self.assertEqual(next(c for c in result if c['src_ip'] == '10.24.1.23')['outcome'], 'dns_only')

    def test_cname_scope_excludes_unrelated_answers(self):
        dns = dict(domain='listed.test', answers=[
            dict(name='listed.test', type=5, value='cdn.test', ttl=30),
            dict(name='cdn.test', type=1, value='203.0.113.10', ttl=600),
            dict(name='unrelated.test', type=1, value='203.0.113.99', ttl=600)])
        self.assertEqual(resolved_addresses(dns), [('203.0.113.10', 30)])

    def test_cyclic_dns_compression_is_rejected(self):
        with self.assertRaises(ValueError):
            dns_name(b'\xc0\x00', 0)

    def test_truncated_pcap_rejected(self):
        for length in [0, 12, 25, len(self.capture)-1]:
            with self.subTest(length=length), self.assertRaises(ValueError):
                ingest(self.capture[:length], 'pcap')

    def test_pcapng_is_explicitly_rejected(self):
        with self.assertRaisesRegex(ValueError, 'PCAPNG'):
            ingest(b'\x0a\x0d\x0d\x0a' + b'\0' * 24, 'pcap')

    def test_invalid_packet_length_is_counted(self):
        content = bytearray(self.capture)
        content[40+14] = 0x4f
        _, metadata = parse_pcap(bytes(content))
        self.assertEqual(metadata['skipped'], 1)

    def test_big_endian_and_nanosecond_pcap(self):
        record_length = struct.unpack_from('<I', self.capture, 32)[0]
        packet = self.capture[40:40+record_length]
        for order, magic, fraction in [('>', 0xa1b2c3d4, 123456), ('<', 0xa1b23c4d, 123456000)]:
            content = struct.pack(order+'IHHIIII', magic, 2, 4, 0, 0, 65535, 1)
            content += struct.pack(order+'4I', int(BASE), fraction, len(packet), len(packet)) + packet
            events, metadata = ingest(content, 'pcap')
            self.assertEqual(len(events), 1)
            self.assertIn('.123456Z', events[0]['timestamp'])

    def test_zeek_connections_and_dns(self):
        records = [dict(ts=BASE, uid='dns1', **{'id.orig_h':'10.24.1.23','id.resp_h':'10.24.1.10',
            'id.orig_p':53000,'id.resp_p':53}, proto='udp', query='login.account-review.test',
            answers=['203.0.113.40'], TTLs=[120], rcode=0),
            dict(ts=BASE+1, uid='conn1', **{'id.orig_h':'10.24.1.23','id.resp_h':'203.0.113.40',
            'id.orig_p':40000,'id.resp_p':443}, proto='tcp', conn_state='SF', duration=1.2,
            orig_bytes=400, resp_bytes=800)]
        events, _ = ingest('\n'.join(map(json.dumps,records)).encode(), 'zeek')
        findings = analyze(events, snapshot(), 'zeek')
        self.assertEqual(findings[0]['outcome'], 'established')
        self.assertIn('Zeek', findings[0]['connection_basis'])

    def test_zeek_missing_ttl_does_not_invent_address_lifetime(self):
        record = dict(ts=BASE, **{'id.orig_h':'10.24.1.23','id.resp_h':'10.24.1.10'},
                      query='login.account-review.test', answers=['203.0.113.40'], proto='udp')
        events, _ = ingest(json.dumps(record).encode(), 'zeek')
        self.assertEqual(events[0]['dns']['answers'][0]['ttl'], 0)

    def test_probe_flow_adapter_preserves_patterns(self):
        flows = [dict(src_ip='198.51.100.99', dst_ip='192.0.2.1', src_port=40000, dst_port=p,
                      protocol=6, packets=1, bytes=54, syn=1, ack=0) for p in range(20,85)]
        flows.append(dict(src_ip='203.0.113.66', dst_ip='192.0.2.1', src_port=40000,dst_port=443,
                          protocol=6,packets=250,bytes=13500,syn=250,ack=0))
        events, _ = ingest(json.dumps(dict(window_seconds=10, flows=flows)).encode(), 'netguard')
        findings = analyze(events, snapshot(), 'flows')
        self.assertEqual({c['category'] for c in findings}, {'RECON_PORT_SCAN','TCP_SYN_FLOOD'})
        self.assertTrue(all(e['timestamp_known'] is False for e in events))

    def test_server_syn_ack_responses_are_not_a_port_scan(self):
        events = [dict(id=str(i), timestamp='2026-10-20T09:00:00Z', kind='packet',
                       src_ip='10.24.1.80', dst_ip='10.24.1.12', src_port=443,
                       dst_port=40000+i, protocol='TCP', tcp_flags=0x12, packets=1,
                       bytes=54, domain='', seq=100, ack_number=2) for i in range(65)]
        self.assertEqual(analyze(events, snapshot(), 'server-responses'), [])

    def test_fractional_ports_and_zero_packet_flows_rejected(self):
        flow = dict(src_ip='10.1.1.1', dst_ip='10.1.1.2', src_port=1000, dst_port=443,
                    protocol=6, packets=1, bytes=54, syn=1, ack=0)
        for change in [dict(dst_port=443.2), dict(packets=0), dict(syn=True)]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                ingest(json.dumps(dict(window_seconds=10,flows=[dict(flow, **change)])).encode(),'netguard')


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = InvestigationStore(self.temp.name)
        self.snapshot = snapshot()
        self.store.save_snapshot(self.snapshot)
        self.run = self.store.import_run(demo_capture(), 'pcap', 'Test investigation', self.snapshot['id'])['id']
        self.workspace = self.store.workspace(self.run)
        self.case_id = self.workspace['cases'][0]['id']

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def test_idempotent_import_preserves_notes(self):
        self.store.add_note(self.case_id, 'Evidence independently reviewed.')
        again = self.store.import_run(demo_capture(), 'pcap', 'Renamed import', self.snapshot['id'])
        self.assertTrue(again['duplicate'])
        self.assertEqual(len(self.store.runs()), 1)
        self.assertEqual(len(self.store.case(self.case_id)['notes']), 1)

    def test_new_snapshot_creates_separate_analysis(self):
        new = snapshot(later=True)
        self.store.save_snapshot(new)
        run = self.store.import_run(demo_capture(), 'pcap', 'Retrospective', new['id'])
        self.assertNotEqual(run['id'], self.run)
        self.assertEqual(len(self.store.runs()), 2)

    def test_persistence_after_reopen(self):
        self.store.add_note(self.case_id, 'Persisted note')
        self.store.close()
        self.store = InvestigationStore(self.temp.name)
        self.assertEqual(self.store.case(self.case_id)['notes'][0]['text'], 'Persisted note')

    def test_status_versions_and_audit(self):
        case = self.store.update_status(self.case_id, 'investigating', 1)
        self.assertEqual(case['version'], 2)
        self.assertEqual(len(case['audit']), 1)
        with self.assertRaises(ConflictError):
            self.store.update_status(self.case_id, 'resolved', 1)

    def test_malformed_capture_does_not_create_a_run(self):
        with self.assertRaises(ValueError):
            self.store.import_run(demo_capture()[:-1], 'pcap', 'Bad capture', self.snapshot['id'])
        self.assertEqual(len(self.store.runs()), 1)

    def test_original_capture_hash_and_bytes(self):
        content, run = self.store.artifact(self.run)
        self.assertEqual(content, demo_capture())
        self.assertEqual(hashlib.sha256(content).hexdigest(), run['sha256'])

    def test_modified_artifact_is_not_silently_downloaded(self):
        path = self.store.artifacts / self.workspace['sha256']
        path.write_bytes(b'altered source')
        with self.assertRaisesRegex(ValueError, 'integrity'):
            self.store.artifact(self.run)

    def test_individual_packet_download_is_valid_pcap(self):
        case = self.store.case(self.case_id)
        data = self.store.packet(case['evidence_ids'][0])
        events, metadata = ingest(data, 'pcap')
        self.assertEqual(metadata['packet_count'], 1)
        self.assertEqual(events[0]['domain'], 'login.account-review.test')

    def test_evidence_pagination_and_literal_search(self):
        page = self.store.events(self.run, query='10.24.1.23', limit=2)
        self.assertEqual(len(page['events']), 2)
        self.assertGreater(page['total'], 2)
        self.assertEqual(self.store.events(self.run, query='%')['total'], 0)

    def test_bilingual_reports_escape_untrusted_notes(self):
        self.store.add_note(self.case_id, '<script>alert("xss")</script> Zażółć gęślą jaźń')
        case = self.store.case(self.case_id)
        for language in ('en','pl'):
            html = report(case, self.workspace, language, 'html')
            self.assertNotIn('<script>', html)
            self.assertIn('&lt;script&gt;', html)
            self.assertIn(self.workspace['sha256'], html)
            self.assertIn('Zażółć gęślą jaźń', html)
            markdown = report(case, self.workspace, language, 'md')
            self.assertNotIn('<script>', markdown)
            self.assertEqual(json.loads(report(case,self.workspace,language,'json'))['language'], language)


class HTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.store = InvestigationStore(cls.temp.name)
        s = snapshot()
        cls.store.save_snapshot(s)
        cls.dataset_id = cls.store.import_run(demo_capture(),'pcap','HTTP test',s['id'])['id']
        cls.server = create_server(cls.store, 0)
        cls.thread = threading.Thread(target=cls.server.serve_forever)
        cls.thread.start()
        status, payload, _ = cls.request('GET','/api/session')
        if status != 200:
            raise RuntimeError(payload)
        cls.token = json.loads(payload)['token']

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown(); cls.server.server_close(); cls.thread.join(); cls.store.close(); cls.temp.cleanup()

    @classmethod
    def request(cls, method, path, body=None, headers=None):
        connection = http.client.HTTPConnection('127.0.0.1', cls.server.server_port, timeout=5)
        connection.request(method,path,body=body,headers=headers or {})
        response = connection.getresponse()
        status, content, fields = response.status, response.read(), dict(response.getheaders())
        connection.close()
        return status, content, fields

    def test_dashboard_assets_and_health(self):
        for path in ['/','/style.css','/app.js','/api/health','/api/runs',f'/api/runs/{self.dataset_id}']:
            with self.subTest(path=path):
                status, content, headers = self.request('GET',path)
                self.assertEqual(status,200)
                self.assertGreater(len(content),0)
                self.assertEqual(headers['X-Content-Type-Options'],'nosniff')

    def test_mutation_requires_local_token(self):
        status, _, _ = self.request('POST','/api/demo')
        self.assertEqual(status,403)

    def test_cross_origin_mutation_rejected(self):
        status, _, _ = self.request('POST','/api/demo',headers={'X-NetGuard-Token':self.token,'Origin':'https://untrusted.test'})
        self.assertEqual(status,403)

    def test_dns_rebinding_host_rejected(self):
        status, _, _ = self.request('GET','/api/session',headers={'Host':'untrusted.test'})
        self.assertEqual(status,403)

    def test_missing_resource_and_path_traversal(self):
        for path in ['/api/cases/missing','/../triage.db','/%2e%2e/triage.db']:
            self.assertEqual(self.request('GET',path)[0],404)

    def test_import_analyze_annotate_export_roundtrip(self):
        headers={'X-NetGuard-Token':self.token,'Content-Type':'application/octet-stream'}
        s = snapshot(later=True)
        payload = json.dumps(s).encode()
        status, body, _ = self.request('POST','/api/intelligence/import',payload,headers)
        self.assertEqual(status,201,body)
        identifier=json.loads(body)['id']
        status, body, _ = self.request('POST',f'/api/import?format=pcap&name=Roundtrip&snapshot_id={identifier}',demo_capture(),headers)
        self.assertEqual(status,201,body)
        run=json.loads(body)['id']
        workspace=json.loads(self.request('GET','/api/runs/'+run)[1])
        self.assertEqual(len(workspace['cases']),4)
        case=workspace['cases'][0]
        status, body, _ = self.request('PATCH','/api/cases/'+case['id'],json.dumps(dict(status='resolved',version=1)),headers)
        self.assertEqual(status,200,body)
        self.assertEqual(json.loads(body)['status'],'resolved')
        status, body, _ = self.request('POST',f'/api/cases/{case["id"]}/notes',json.dumps(dict(text='Reviewed in integration test')),headers)
        self.assertEqual(status,201,body)
        status, body, fields = self.request('GET',f'/api/cases/{case["id"]}/report?lang=pl&format=html')
        self.assertEqual(status,200)
        self.assertIn('Analiza incydentu'.encode(),body)
        self.assertIn(b'Reviewed in integration test',body)

    def test_invalid_report_parameters(self):
        case=self.store.workspace(self.dataset_id)['cases'][0]
        self.assertEqual(self.request('GET',f'/api/cases/{case["id"]}/report?lang=xx')[0],400)

    def test_malformed_imports_return_bad_request(self):
        headers = {'X-NetGuard-Token':self.token}
        sid = self.store.workspace(self.dataset_id)['snapshot_id']
        requests = [('/api/intelligence/import', b'{"source":"missing domains"}'),
                    (f'/api/import?format=zeek&snapshot_id={sid}', b'{"ts": 1}'),
                    (f'/api/import?format=netguard&snapshot_id={sid}', b'{}')]
        for route, payload in requests:
            with self.subTest(route=route):
                self.assertEqual(self.request('POST',route,payload,headers)[0],400)

    def test_notes_require_an_object_and_finite_json(self):
        case = self.store.workspace(self.dataset_id)['cases'][0]
        route = f'/api/cases/{case["id"]}/notes'
        for payload in [b'[]', b'{}', b'{"text":"test", "unexpected": NaN}']:
            with self.subTest(payload=payload):
                self.assertEqual(self.request('POST',route,payload,{'X-NetGuard-Token':self.token})[0],400)

    def test_remote_feed_timeout_returns_a_useful_error(self):
        with patch('triage.intelligence.urlopen', side_effect=TimeoutError('test timeout')):
            status, body, _ = self.request('POST','/api/intelligence/refresh-cert',
                                         headers={'X-NetGuard-Token':self.token})
        self.assertEqual(status,502)
        self.assertIn(b'import a saved domain list',body)

    def test_training_lab_catalog_and_selection(self):
        status, body, _ = self.request('GET','/api/labs')
        self.assertEqual(status,200)
        catalog = json.loads(body)
        self.assertEqual(len(catalog),3)
        headers = {'X-NetGuard-Token':self.token}
        status, body, _ = self.request('POST','/api/demo?scenario=edge-cases',headers=headers)
        self.assertEqual(status,200,body)
        run = self.store.workspace(json.loads(body)['id'])
        self.assertEqual(len(run['cases']),9)
        self.assertEqual(self.request('POST','/api/demo?scenario=unknown',headers=headers)[0],400)


if __name__ == '__main__':
    unittest.main(verbosity=2)
