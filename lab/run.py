"""Start a real SSH interaction lab and the collecting GUI in one process."""

import argparse
import json
import logging
import statistics
import threading
import time
import webbrowser
from pathlib import Path

from triage.honeypot import Collector, HoneypotStore
from triage.intelligence import utc_now
from triage.server import available_server
from triage.store import InvestigationStore


def evaluate(hp, source, sensor, repeats=3):
    from .scenarios import exercise, ordinary_http

    negative_http = ordinary_http()
    started = time.perf_counter()
    expected = exercise(sensor.port, repeats)
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        current = hp.overview(limit=100)["sessions"]
        sessions = {}
        for session in current:
            if session["source_id"] != source:
                continue
            for event in hp.session(session["id"], limit=200)["events"]:
                if event["eventid"] == "cowrie.session.connect":
                    sessions.setdefault(event["src_port"], session)
        if all(
            e["src_port"] in sessions and sessions[e["src_port"]]["closed"]
            for e in expected
        ):
            break
        time.sleep(0.1)
    outcomes = []
    tp = fp = tn = fn = 0
    latencies = []
    for item in expected:
        session = sessions.get(item["src_port"])
        actual = session["outcome"] if session else "missing"
        alert = bool(session and session["severity"] in ("high", "medium"))
        if item["alert"] and alert:
            tp += 1
        elif item["alert"]:
            fn += 1
        elif alert:
            fp += 1
        else:
            tn += 1
        outcomes.append(
            dict(
                item,
                actual=actual,
                matched=actual == item["outcome"],
                session_id=session["id"] if session else None,
            )
        )
        if session:
            for event in hp.session(session["id"], limit=200)["events"]:
                from triage.intelligence import epoch

                latencies.append(
                    max(0, epoch(event["ingested_at"]) - epoch(event["timestamp"]))
                    * 1000
                )
    result = dict(
        generated_at=utc_now(),
        sensor_implementation="NetGuard reference SSH sensor using Paramiko; NOT Cowrie",
        transport="Actual SSH/TCP and HTTP on loopback",
        scenario_results=outcomes,
        expected_sessions=len(expected),
        matched_outcomes=sum(s["matched"] for s in outcomes),
        confusion_matrix=dict(
            true_positive=tp, false_positive=fp, true_negative=tn, false_negative=fn
        ),
        precision=tp / (tp + fp) if tp + fp else None,
        recall=tp / (tp + fn) if tp + fn else None,
        ordinary_http_requests=negative_http,
        median_collection_delay_ms=(
            round(statistics.median(latencies), 2) if latencies else None
        ),
        elapsed_seconds=round(time.perf_counter() - started, 3),
        limitations=[
            "Controlled lab labels define alerts as medium/high-priority honeypot observations, not malicious intent.",
            "HTTP is a background control outside the SSH sensor; it is not counted as a classifier true negative.",
            "The repeated-login rule is per session. Cross-session guessing is not detected.",
            "Collection delay uses sensor and collector wall-clock timestamps on one machine; clock changes can affect it. It is not detection latency.",
            "Loopback results do not establish real-world accuracy, whole-LAN visibility, Cowrie runtime compatibility or production throughput.",
        ],
    )
    return result


def main():
    from triage.server import default_data_directory

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--data-dir", type=Path, default=default_data_directory() / "ssh-lab"
    )
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument(
        "--check", action="store_true", help="Run scenarios, write metrics, and exit"
    )
    parser.add_argument("--open-browser", action="store_true")
    args = parser.parse_args()
    if not 1 <= args.repeats <= 10 or not 0 <= args.port <= 65535:
        parser.error("repeats must be 1..10; port 0..65535")
    try:
        from .ssh_sensor import SSHSensor
    except ImportError:
        parser.exit(
            1,
            "The SSH lab requires Paramiko. Run: python -m pip install -r requirements-honeypot.txt\n",
        )
    logging.basicConfig(level=logging.WARNING)
    logging.getLogger("paramiko").setLevel(logging.CRITICAL)
    store = InvestigationStore(args.data_dir)
    hp = HoneypotStore(store)
    sensor = SSHSensor(store.directory / "sensor")
    sensor.start()
    source = hp.add_source(str(sensor.log_path), "Local SSH interaction lab", lab=True)
    collector = Collector(hp)
    collector.start()
    server = available_server(store, args.port, hp)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    url = f"http://127.0.0.1:{server.server_port}/#/honeypot"
    (store.directory / "server.json").write_text(
        json.dumps(dict(url=url)), encoding="utf-8"
    )
    print(
        f"NetGuard SSH Lab: {url}\nSSH sensor: 127.0.0.1:{sensor.port}\nSource: {sensor.log_path}",
        flush=True,
    )
    if args.open_browser:
        webbrowser.open(url)
    try:
        result = evaluate(hp, source, sensor, args.repeats)
        (store.directory / "lab-results.json").write_text(
            json.dumps(result, indent=2) + "\n", encoding="utf-8"
        )
        print(
            f'Lab complete: {result["matched_outcomes"]}/{result["expected_sessions"]} session outcomes matched. Metrics: {store.directory / "lab-results.json"}',
            flush=True,
        )
        if result["matched_outcomes"] != result["expected_sessions"]:
            raise RuntimeError("Lab outcome mismatch; inspect lab-results.json")
        if not args.check:
            print(
                "The sensor and GUI remain available. Press Ctrl+C to stop.", flush=True
            )
            while True:
                time.sleep(0.3)
    except KeyboardInterrupt:
        pass
    finally:
        sensor.stop()
        collector.stop()
        server.shutdown()
        server.server_close()
        thread.join()
        store.close()


if __name__ == "__main__":
    main()
