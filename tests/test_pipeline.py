"""Exercise real fixture traffic, deterministic/ML detection, persistence, and HTTP."""
import json
import os
import random
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'engine-python'))
sys.path.insert(0, str(ROOT / 'netlab'))
from app import create_server, validate_window
from db import IncidentDB
from detector import HybridAnomalyDetector, IsolationForest
from firewall import LinuxFirewallIPS
from traffic_generator import write_pcap


def fixture_flows(path):
    """Independent Scapy decoding checks that generated PCAPs are interoperable."""
    from scapy.all import IP, TCP, UDP, PcapReader
    flows = {}
    first, last = None, None
    with PcapReader(str(path)) as packets:
        for packet in packets:
            ip = packet[IP]
            transport = packet[TCP] if TCP in packet else packet[UDP]
            key = (ip.src, ip.dst, transport.sport, transport.dport, ip.proto)
            f = flows.setdefault(key, dict(src_ip=ip.src, dst_ip=ip.dst,
                src_port=transport.sport, dst_port=transport.dport, protocol=ip.proto,
                packets=0, bytes=0, payload_bytes=0, syn=0, ack=0, rst=0, fin=0,
                psh=0, min_ttl=255, max_ttl=0, duration_us=0))
            f['packets'] += 1
            f['bytes'] += len(packet)
            f['payload_bytes'] += len(bytes(transport.payload))
            f['min_ttl'] = min(f['min_ttl'], ip.ttl)
            f['max_ttl'] = max(f['max_ttl'], ip.ttl)
            flags = int(transport.flags) if TCP in packet else 0
            for field, mask in [('syn', 2), ('ack', 16), ('rst', 4), ('fin', 1), ('psh', 8)]:
                f[field] += bool(flags & mask)
            first = float(packet.time) if first is None else min(first, float(packet.time))
            last = float(packet.time) if last is None else max(last, float(packet.time))
    return dict(window_seconds=max(0.001, last - first), flows=list(flows.values()))


class PipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.pcap = Path(cls.temp.name) / 'attack.pcap'
        cls.packet_count = write_pcap(cls.pcap)
        cls.window = fixture_flows(cls.pcap)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        self.detector = HybridAnomalyDetector()

    def test_attack_detection_and_normal_host(self):
        findings = self.detector.detect(self.window['flows'], self.window['window_seconds'])
        self.assertEqual({(i['src_ip'], i['attack_type']) for i in findings}, {
            ('203.0.113.66', 'TCP_SYN_FLOOD'), ('198.51.100.99', 'RECON_PORT_SCAN')})
        self.assertEqual(len(findings), 2)
        self.assertEqual(self.packet_count, 338)

    def test_entropy(self):
        self.assertAlmostEqual(self.detector.entropy([1] * 65), 6.022367813, places=7)
        self.assertEqual(self.detector.entropy([]), 0)

    def test_udp_threshold(self):
        f = dict(self.window['flows'][0], protocol=17, bytes=625000, payload_bytes=0,
                 syn=0, ack=0)
        self.assertEqual(self.detector.detect([f], 1)[0]['attack_type'], 'UDP_VOLUMETRIC_FLOOD')
        self.assertEqual(self.detector.detect([dict(f, bytes=624999)], 1), [])

    def test_syn_threshold_and_ack_ratio(self):
        f = dict(self.window['flows'][0], packets=80, syn=80, ack=20)
        self.assertEqual(self.detector.detect([f], 1)[0]['attack_type'], 'TCP_SYN_FLOOD')
        self.assertEqual(self.detector.detect([dict(f, ack=21)], 1), [])
        self.assertEqual(self.detector.detect([dict(f, syn=79)], 1), [])

    def test_schema_rejects_malformed_windows(self):
        for duration in [0, -1, float('inf'), float('nan'), True]:
            with self.assertRaises(ValueError):
                validate_window(dict(self.window, window_seconds=duration))
        f = dict(self.window['flows'][0], src_port=70000)
        with self.assertRaises(ValueError):
            validate_window(dict(window_seconds=1, flows=[f]))

    def test_firewall_validation_and_whitelist(self):
        firewall = LinuxFirewallIPS()
        for ip in ['127.0.0.1', '::1', '0.0.0.0', '127.4.5.6']:
            self.assertFalse(firewall.block(ip))
        with self.assertRaises(ValueError):
            firewall.block('1.2.3.4; touch /tmp/injected')
        with patch('firewall.subprocess.run') as run:
            self.assertTrue(firewall.block('203.0.113.66'))
            run.assert_not_called()

    def test_ml_missing_dependency_fallback(self):
        with patch('detector.IsolationForest', None):
            self.assertFalse(self.detector.train_baseline([]))
            self.assertEqual(len(self.detector.detect(self.window['flows'], 5)), 2)

    @unittest.skipIf(IsolationForest is None, 'scikit-learn is unavailable')
    def test_ml_known_good_training(self):
        f = dict(self.window['flows'][0], syn=0, ack=20, packets=20, bytes=2000)
        rng = random.Random(42)
        windows = [([dict(f, packets=rng.randint(20, 200), bytes=rng.randint(2000, 200000))], 5)
                   for _ in range(128)]
        self.assertTrue(self.detector.train_baseline(windows))
        outlier = dict(f, packets=100000, bytes=100000000)
        self.assertEqual(self.detector.detect([outlier], 1)[0]['attack_type'], 'ML_FLOW_ANOMALY')

    def test_database_persistence(self):
        path = str(Path(self.temp.name) / 'persistence.db')
        db = IncidentDB(path)
        incident = self.detector.detect(self.window['flows'], 5)[0]
        db.log_telemetry_window(self.window['flows'], 5)
        db.log_incident(incident)
        db.close()
        db = IncidentDB(path)
        self.assertEqual(db.get_recent_incidents()[0]['attack_type'], incident['attack_type'])
        db.close()

    def test_http_api_roundtrip(self):
        db = IncidentDB(':memory:')
        server = create_server('127.0.0.1', 0, db, LinuxFirewallIPS())
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        base = f'http://127.0.0.1:{server.server_port}'
        try:
            request = urllib.request.Request(base + '/api/v1/flows',
                data=json.dumps(self.window).encode(), headers={'Content-Type': 'application/json'})
            with urllib.request.urlopen(request, timeout=5) as response:
                self.assertEqual(json.load(response)['incidents'], 2)
            with urllib.request.urlopen(base + '/api/v1/incidents', timeout=5) as response:
                self.assertEqual(len(json.load(response)['incidents']), 2)
            with urllib.request.urlopen(base + '/api/v1/health', timeout=5) as response:
                self.assertTrue(json.load(response)['dry_run'])
            bad = urllib.request.Request(base + '/api/v1/flows', data=b'{}')
            with self.assertRaises(urllib.error.HTTPError) as error:
                urllib.request.urlopen(bad, timeout=5)
            self.assertEqual(error.exception.code, 400)
        finally:
            server.shutdown(); server.server_close(); thread.join(); db.close()

    @unittest.skipUnless(os.environ.get('NETGUARD_PROBE') or
                         (os.name == 'posix' and (ROOT / 'probe-cpp/netguard-probe').exists()),
                         'Linux C++ probe executable is required for full end-to-end execution')
    def test_cpp_probe_end_to_end(self):
        executable = os.environ.get('NETGUARD_PROBE', str(ROOT / 'probe-cpp/netguard-probe'))
        db = IncidentDB(':memory:')
        server = create_server('127.0.0.1', 0, db, LinuxFirewallIPS())
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            result = subprocess.run([executable, '--pcap', str(self.pcap), '--port', str(server.server_port)],
                                    capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            findings = db.get_recent_incidents()
            self.assertEqual(len(findings), 2)
            self.assertEqual({f['attack_type'] for f in findings}, {'TCP_SYN_FLOOD', 'RECON_PORT_SCAN'})
        finally:
            server.shutdown(); server.server_close(); thread.join(); db.close()


if __name__ == '__main__':
    unittest.main(verbosity=2)
