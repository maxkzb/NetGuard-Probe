"""Per-source deterministic detection with an optional, explicitly trained ML model."""
import math
from collections import Counter

try:
    from sklearn.ensemble import IsolationForest
except ImportError:
    IsolationForest = None


class HybridAnomalyDetector:
    def __init__(self):
        self.model = None

    @staticmethod
    def entropy(counts):
        total = sum(counts)
        return -sum((n / total) * math.log2(n / total) for n in counts if n) if total else 0.0

    @staticmethod
    def _aggregate(flows, window_seconds):
        sources = {}
        for f in flows:
            s = sources.setdefault(f['src_ip'], dict(packets=0, bytes=0, syn=0, ack=0,
                                                    udp_bytes=0, ports=Counter()))
            for field in ('packets', 'bytes', 'syn', 'ack'):
                s[field] += f.get(field, 0)
            s['ports'][f['dst_port']] += f['packets']
            if f['protocol'] == 17:
                s['udp_bytes'] += f['bytes']
        for s in sources.values():
            s['udp_mbps'] = s['udp_bytes'] * 8 / window_seconds / 1_000_000
        return sources

    @staticmethod
    def _features(s, seconds):
        return [s['packets'] / seconds, s['bytes'] / seconds,
                s['syn'] / max(s['ack'], 1), len(s['ports']),
                HybridAnomalyDetector.entropy(s['ports'].values()), s['udp_mbps']]

    def train_baseline(self, windows):
        """Train only on operator-supplied known-good (flows, seconds) windows."""
        features = [self._features(s, seconds) for flows, seconds in windows
                    for s in self._aggregate(flows, seconds).values()]
        if IsolationForest is None:
            return False
        if len(features) < 32:
            raise ValueError('At least 32 known-good source windows are required')
        model = IsolationForest(n_estimators=150, contamination=0.01, random_state=42, n_jobs=1)
        model.fit(features)
        self.model = model
        return True

    def detect(self, flows, window_seconds):
        if not math.isfinite(window_seconds) or window_seconds <= 0:
            raise ValueError('Window duration must be finite and positive')
        incidents = []
        for ip, s in self._aggregate(flows, window_seconds).items():
            findings = []
            entropy = self.entropy(s['ports'].values())
            if s['syn'] >= 80 and s['syn'] / max(s['ack'], 1) >= 4:
                findings.append('TCP_SYN_FLOOD')
            if len(s['ports']) >= 20 and entropy >= 3.8:
                findings.append('RECON_PORT_SCAN')
            if s['udp_mbps'] >= 5:
                findings.append('UDP_VOLUMETRIC_FLOOD')
            if not findings and self.model is not None:
                if self.model.predict([self._features(s, window_seconds)])[0] == -1:
                    findings.append('ML_FLOW_ANOMALY')
            details = {k: v for k, v in s.items() if k != 'ports'}
            details.update(unique_ports=len(s['ports']), port_entropy=entropy)
            incidents.extend(dict(src_ip=ip, attack_type=kind, details=details) for kind in findings)
        return incidents
