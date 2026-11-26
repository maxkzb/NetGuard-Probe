"""Training fixtures, upgrade preservation, and bounded malformed-input checks."""
import hashlib
import json
import random
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from triage.demo import LAB_CATALOG, demo_capture, dns_packet, seed_demo
from triage.ingest import decode_dns
from triage.reports import report
from triage.store import InvestigationStore
from evaluate_triage import EXPECTED


class TrainingLabTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = InvestigationStore(self.temp.name)

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def workspace(self, scenario):
        return self.store.workspace(seed_demo(self.store,scenario)['id'])

    def test_all_labs_match_their_documented_findings(self):
        for lab in LAB_CATALOG:
            with self.subTest(scenario=lab['id']):
                run = self.workspace(lab['id'])
                self.assertEqual(run['metadata']['packet_count'],lab['packets'])
                self.assertEqual(len(run['cases']),lab['expected_findings'])
                self.assertEqual({(c['src_ip'],c['outcome']) for c in run['cases']},EXPECTED[lab['id']])
                content, _ = self.store.artifact(run['id'])
                self.assertEqual(hashlib.sha256(content).hexdigest(),run['sha256'])

    def test_advanced_lab_records_visibility_and_retrospective_context(self):
        run = self.workspace('edge-cases')
        self.assertEqual(run['metadata']['skipped'],1)
        self.assertEqual(run['summary']['event_count'],1149)
        cases = {c['src_ip']:c for c in run['cases']}
        self.assertEqual([c['src_ip'] for c in run['cases'] if c.get('retrospective')],['10.24.2.26'])
        self.assertTrue(cases['10.24.2.27']['mixed_sinkhole_answers'])
        self.assertNotIn('10.24.2.12',cases)
        self.assertNotIn('10.24.2.16',cases)
        self.assertEqual(len(self.store.events(run['id'],query='_ldap._tcp.office.test')['events']),1)
        case = self.store.case(cases['10.24.2.27']['id'])
        self.assertIn('source_coverage',json.loads(report(case,run,'en','json')))
        self.assertIn('1',report(case,run,'pl','html'))

    def test_public_actors_are_available_in_device_inventory(self):
        hosts = {d['ip'] for d in self.workspace('traffic-attacks')['summary']['devices']}
        self.assertTrue({'203.0.113.66','198.51.100.99'} <= hosts)

    def test_mixed_answers_do_not_erase_observed_connections_in_polish_report(self):
        run = self.workspace('office')
        identifier = next(c['id'] for c in run['cases'] if c['outcome']=='established')
        case = self.store.case(identifier)
        case['mixed_sinkhole_answers'] = True
        document = json.loads(report(case,run,'pl','json'))
        self.assertIn('zestawienie',document['explanation'])
        self.assertNotIn('nie powiązano',document['explanation'])

    def test_new_rules_preserve_old_analysis_and_notes(self):
        with patch('triage.store.RULE_VERSION','triage-rules/1.0'), patch('triage.correlate.RULE_VERSION','triage-rules/1.0'):
            old = self.workspace('office')
        case = old['cases'][0]
        self.store.add_note(case['id'],'Preserve this pre-upgrade investigation')
        new = self.workspace('office')
        self.assertNotEqual(new['id'],old['id'])
        self.assertEqual(self.store.case(case['id'])['notes'][0]['text'],'Preserve this pre-upgrade investigation')
        self.assertEqual(self.store.workspace(old['id'])['metadata']['rules'],'triage-rules/1.0')
        self.assertEqual(new['metadata']['rules'],'triage-rules/1.1')

    def test_original_demo_bytes_remain_identical(self):
        self.assertEqual(hashlib.sha256(demo_capture()).hexdigest(),
                         'd77284084e021c6b5b61e5a8eb1193eb35474ca2ff468a5cd33e3cb3b87bbe3f')

    def test_untimed_flow_devices_do_not_invent_capture_dates(self):
        source = dict(window_seconds=10,flows=[dict(src_ip='10.1.1.1',dst_ip='10.1.1.2',
            src_port=1234,dst_port=443,protocol=6,packets=1,bytes=54,syn=1,ack=0)])
        office = self.workspace('office')
        run = self.store.import_run(json.dumps(source).encode(),'netguard','Untimed',office['snapshot_id'])
        self.assertTrue(all(not d['timestamp_known'] for d in self.store.workspace(run['id'])['summary']['devices']))

    def test_malformed_dns_mutations_have_controlled_failures(self):
        generator = random.Random(20261126)
        source = dns_packet('10.1.1.1','bounded.test',True,'203.0.113.1')[42:]
        rejected = 0
        for _ in range(1000):
            data = bytearray(source[:generator.randrange(len(source)+1)])
            for _ in range(generator.randrange(1,5)):
                if data:
                    data[generator.randrange(len(data))] = generator.randrange(256)
            try:
                decode_dns(bytes(data))
            except ValueError:
                rejected += 1
        self.assertGreater(rejected,500)


if __name__ == '__main__':
    unittest.main(verbosity=2)
