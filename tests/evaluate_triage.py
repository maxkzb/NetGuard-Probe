"""Report reproducible fixture coverage and measured import latency, without inflated accuracy claims."""
import argparse
import json
import statistics
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from triage.demo import demo_capture, seed_demo
from triage.intelligence import utc_now
from triage.store import InvestigationStore


def evaluate():
    measurements, workspace = [], None
    for _ in range(5):
        with tempfile.TemporaryDirectory() as directory:
            store = InvestigationStore(directory)
            try:
                started = time.perf_counter()
                identifier = seed_demo(store)['id']
                measurements.append((time.perf_counter() - started) * 1000)
                workspace = store.workspace(identifier)
            finally:
                store.close()
    expected = {('10.24.1.23','established'),('10.24.1.41','blocked'),
                ('10.24.1.18','dns_only'),('10.24.1.52','scan')}
    actual = {(c['src_ip'],c['outcome']) for c in workspace['cases']}
    unexpected = actual - expected
    missing = expected - actual
    if missing or unexpected:
        raise AssertionError(dict(missing=list(missing),unexpected=list(unexpected)))
    return dict(generated_at=utc_now(), evaluation='Deterministic municipal-office simulation',
                capture_sha256=workspace['sha256'], capture_bytes=len(demo_capture()),
                events=workspace['summary']['event_count'], devices=len(workspace['summary']['devices']),
                expected_findings=4, matched_findings=len(actual), unexpected_findings=len(unexpected),
                benign_workstations=['10.24.1.12','10.24.1.16'],
                median_import_ms=round(statistics.median(measurements),2),
                slowest_import_ms=round(max(measurements),2), trials=len(measurements),
                limitation='Fixture coverage is not a real-world precision/recall or production throughput measurement.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path)
    args = parser.parse_args()
    result = json.dumps(evaluate(),ensure_ascii=False,indent=2)
    if args.out:
        args.out.parent.mkdir(parents=True,exist_ok=True)
        args.out.write_text(result+'\n',encoding='utf-8')
    print(result)
