"""Report reproducible fixture coverage and measured import latency, without inflated accuracy claims."""
import argparse
import json
import statistics
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from triage.demo import LAB_CATALOG, seed_demo
from triage.intelligence import utc_now
from triage.store import InvestigationStore


EXPECTED = {
    'office': {('10.24.1.23','established'),('10.24.1.41','blocked'),
               ('10.24.1.18','dns_only'),('10.24.1.52','scan')},
    'edge-cases': {('10.24.2.21','dns_only'),('10.24.2.22','attempted'),
                   ('10.24.2.23','attempted'),('10.24.2.24','established'),
                   ('10.24.2.25','dns_only'),('10.24.2.26','established'),
                   ('10.24.2.27','dns_only'),('10.24.2.28','established'),
                   ('10.24.2.52','scan')},
    'traffic-attacks': {('203.0.113.66','syn_flood'),('198.51.100.99','scan')},
}


def evaluate(scenario='office'):
    measurements, workspace = [], None
    for _ in range(5):
        with tempfile.TemporaryDirectory() as directory:
            store = InvestigationStore(directory)
            try:
                started = time.perf_counter()
                identifier = seed_demo(store,scenario)['id']
                measurements.append((time.perf_counter() - started) * 1000)
                workspace = store.workspace(identifier)
                source_bytes = len(store.artifact(identifier)[0])
            finally:
                store.close()
    expected = EXPECTED[scenario]
    actual = {(c['src_ip'],c['outcome']) for c in workspace['cases']}
    unexpected = actual - expected
    missing = expected - actual
    if missing or unexpected or len(workspace['cases']) != len(expected):
        raise AssertionError(dict(missing=list(missing),unexpected=list(unexpected)))
    return dict(generated_at=utc_now(), scenario=scenario,
                capture_sha256=workspace['sha256'], capture_bytes=source_bytes,
                source_packets=workspace['metadata']['packet_count'],
                skipped_packets=workspace['metadata']['skipped'],
                events=workspace['summary']['event_count'], devices=len(workspace['summary']['devices']),
                expected_findings=len(expected), matched_findings=len(actual), unexpected_findings=len(unexpected),
                missing_findings=len(missing),
                median_import_ms=round(statistics.median(measurements),2),
                slowest_import_ms=round(max(measurements),2), trials=len(measurements),
                limitation='Fixture coverage is not a real-world precision/recall or production throughput measurement.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path)
    parser.add_argument('--scenario',choices=['all']+[lab['id'] for lab in LAB_CATALOG],default='office')
    args = parser.parse_args()
    value = [evaluate(lab['id']) for lab in LAB_CATALOG] if args.scenario=='all' else evaluate(args.scenario)
    result = json.dumps(value,ensure_ascii=False,indent=2)
    if args.out:
        args.out.parent.mkdir(parents=True,exist_ok=True)
        args.out.write_text(result+'\n',encoding='utf-8')
    print(result)
