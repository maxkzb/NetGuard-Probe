"""Collector transaction boundaries, session semantics, evidence and HTTP integration."""

import hashlib
import http.client
import json
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from triage.honeypot import Collector, HoneypotStore, MAX_LINE
from triage.server import available_server, create_server
from triage.store import ConflictError, InvestigationStore


def event(kind="cowrie.session.connect", **changes):
    return dict(
        timestamp="2026-11-27T10:00:00.123456Z",
        eventid=kind,
        session="abc123",
        sensor="office-ssh",
        src_ip="192.0.2.10",
        src_port=44000,
        dst_ip="192.0.2.20",
        dst_port=2222,
        **changes,
    )


def line(item):
    return (json.dumps(item, ensure_ascii=False) + "\n").encode()


class HoneypotTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = InvestigationStore(self.temp.name)
        self.hp = HoneypotStore(self.store)
        self.path = Path(self.temp.name) / "cowrie.json"
        self.source = self.hp.add_source(str(self.path), "Test sensor")

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def write(self, items):
        self.path.write_bytes(b"".join(line(item) for item in items))
        self.hp.poll(self.source)
        return self.hp.overview()

    def test_empty_workspace_never_invents_events(self):
        self.hp.poll(self.source)
        result = self.hp.overview()
        self.assertEqual(result["metrics"]["events"], 0)
        self.assertEqual(result["sources"][0]["state"], "waiting")
        self.assertEqual(self.store.runs(), [])

    def test_partial_records_wait_for_completion(self):
        raw = line(event())
        self.path.write_bytes(raw[:-4])
        self.hp.poll(self.source)
        self.assertEqual(self.hp.sources()[0]["cursor"], 0)
        with self.path.open("ab") as f:
            f.write(raw[-4:])
        self.assertEqual(self.hp.poll(self.source), 1)
        self.assertEqual(self.hp.poll(self.source), 0)
        self.assertEqual(self.hp.sources()[0]["cursor"], len(raw))

    def test_original_bytes_and_hash_survive_restart(self):
        raw = b"  " + line(event())
        self.path.write_bytes(raw)
        self.hp.poll(self.source)
        sid = self.hp.overview()["sessions"][0]["id"]
        record = self.hp.session(sid)["events"][0]
        self.assertEqual(self.hp.raw(record["id"]), raw)
        self.assertEqual(record["sha256"], hashlib.sha256(raw).hexdigest())
        self.store.close()
        self.store = InvestigationStore(self.temp.name)
        self.hp = HoneypotStore(self.store)
        self.assertEqual(self.hp.poll(self.source), 0)
        self.assertEqual(self.hp.report(sid, format="jsonl"), raw)

    def test_unknown_session_events_are_retained_without_inventing_behavior(self):
        result = self.write([event("cowrie.client.version", version="OpenSSH")])
        self.assertEqual(result["sessions"][0]["outcome"], "connection_only")

    def test_session_outcome_progression_and_threshold(self):
        self.write([event()])
        sid = self.hp.overview()["sessions"][0]["id"]
        with self.path.open("ab") as f:
            f.write(line(event("cowrie.login.failed", username="admin")) * 4)
        self.hp.poll(self.source)
        self.assertEqual(self.hp.session(sid)["outcome"], "failed_login")
        with self.path.open("ab") as f:
            f.write(line(event("cowrie.login.failed", username="admin")))
        self.hp.poll(self.source)
        self.assertEqual(self.hp.session(sid)["outcome"], "credential_guessing")
        with self.path.open("ab") as f:
            f.write(line(event("cowrie.login.success", username="admin")))
        self.hp.poll(self.source)
        self.assertEqual(self.hp.session(sid)["outcome"], "authenticated")
        with self.path.open("ab") as f:
            f.write(line(event("cowrie.command.input", input="id")))
        self.hp.poll(self.source)
        self.assertEqual(self.hp.session(sid)["outcome"], "shell_activity")

    def test_sessions_on_different_sensors_are_not_merged(self):
        one = event()
        two = dict(one, sensor="other")
        self.assertEqual(self.write([one, two])["metrics"]["sessions"], 2)

    def test_conflicting_network_identity_is_quarantined(self):
        one = event()
        two = dict(one, src_ip="198.51.100.9")
        result = self.write([one, two])
        self.assertEqual(result["metrics"]["events"], 1)
        self.assertEqual(result["sources"][0]["rejected"], 1)
        self.assertIn("Conflicting", self.hp.rejections(self.source)[0]["reason"])

    def test_rejected_records_do_not_block_following_valid_records(self):
        self.path.write_bytes(b"{bad json}\n" + line(event()) + b'{"timestamp":NaN}\n')
        self.hp.poll(self.source)
        self.assertEqual(self.hp.overview()["metrics"]["events"], 1)
        self.assertEqual(self.hp.sources()[0]["rejected"], 2)
        self.assertEqual(self.hp.poll(self.source), 0)

    def test_operational_events_are_counted_as_ignored(self):
        op = event()
        op.pop("session")
        result = self.write([op, event()])
        self.assertEqual(result["sources"][0]["ignored"], 1)
        self.assertEqual(result["metrics"]["events"], 1)

    def test_truncate_and_regrow_detected_by_checkpoint_anchor(self):
        original = event()
        self.write([original])
        changed = dict(
            original, session="new123", message="replacement longer than original" * 5
        )
        result = self.write([changed])
        self.assertEqual(result["metrics"]["sessions"], 2)
        self.assertEqual(result["sources"][0]["rotations"], 1)

    def test_rotation_to_new_inode_restarts_at_beginning(self):
        self.write([event()])
        self.path.rename(self.path.with_suffix(".old"))
        result = self.write([dict(event(), session="second")])
        self.assertEqual(result["metrics"]["events"], 2)
        self.assertEqual(result["sources"][0]["generation"], 1)

    def test_pause_and_resume_preserve_offset(self):
        self.hp.source_state(self.source, False)
        self.path.write_bytes(line(event()))
        self.assertEqual(self.hp.poll(self.source), 0)
        self.hp.source_state(self.source, True)
        self.assertEqual(self.hp.poll(self.source), 1)

    def test_oversized_record_rolls_back_batch_and_checkpoint(self):
        self.path.write_bytes(line(event()) + b"x" * (MAX_LINE + 1) + b"\n")
        self.hp.poll(self.source)
        self.assertEqual(self.hp.overview()["metrics"]["events"], 0)
        self.assertEqual(self.hp.sources()[0]["cursor"], 0)
        self.assertEqual(self.hp.sources()[0]["state"], "error")

    def test_notes_and_status_survive_new_events(self):
        self.write([event()])
        sid = self.hp.overview()["sessions"][0]["id"]
        self.hp.annotate(sid, text="Reviewed independently")
        self.hp.annotate(sid, status="investigating", version=1)
        with self.assertRaises(ConflictError):
            self.hp.annotate(sid, status="resolved", version=1)
        with self.path.open("ab") as f:
            f.write(line(event("cowrie.session.closed")))
        self.hp.poll(self.source)
        s = self.hp.session(sid)
        self.assertEqual(s["status"], "investigating")
        self.assertEqual(s["version"], 2)
        self.assertEqual(s["notes"][0]["text"], "Reviewed independently")

    def test_resolved_priority_session_leaves_review_count(self):
        self.write([event("cowrie.command.input", input="id")])
        sid = self.hp.overview()["sessions"][0]["id"]
        self.assertEqual(self.hp.overview()["metrics"]["findings"], 1)
        self.hp.annotate(sid, status="resolved", version=1)
        self.assertEqual(self.hp.overview()["metrics"]["findings"], 0)
        self.assertEqual(self.hp.overview()["metrics"]["sessions"], 1)

    def test_reports_escape_input_and_include_original_event_hashes(self):
        self.write([event("cowrie.command.input", input="<script>alert(1)</script>")])
        sid = self.hp.overview()["sessions"][0]["id"]
        self.hp.annotate(sid, text="<img src=x> Żółć")
        for language in ["en", "pl"]:
            rendered = self.hp.report(sid, language, "html")
            self.assertNotIn("<script>", rendered)
            self.assertNotIn("<img src=x>", rendered)
            self.assertIn("Żółć", rendered)
            self.assertIn(self.hp.session(sid)["events"][0]["sha256"], rendered)

    def test_altered_raw_event_fails_integrity_check(self):
        self.write([event()])
        sid = self.hp.overview()["sessions"][0]["id"]
        eid = self.hp.session(sid)["events"][0]["id"]
        with self.store.connection:
            self.store.connection.execute(
                "UPDATE hp_events SET raw=? WHERE id=?", (b"changed", eid)
            )
        with self.assertRaisesRegex(ValueError, "integrity"):
            self.hp.raw(eid)

    def test_event_limit_does_not_overrun_batch(self):
        self.path.write_bytes(line(event()) * 10)
        with patch("triage.honeypot.MAX_RECORDS", 3):
            self.hp.poll(self.source)
            self.hp.poll(self.source)
        self.assertEqual(self.hp.overview()["metrics"]["events"], 3)
        self.assertEqual(self.hp.sources()[0]["state"], "error")

    def test_background_collection_without_manual_poll(self):
        collector = Collector(self.hp)
        collector.start()
        try:
            self.path.write_bytes(line(event()))
            import time

            deadline = time.monotonic() + 4
            while (
                self.hp.overview()["metrics"]["events"] == 0
                and time.monotonic() < deadline
            ):
                time.sleep(0.05)
            self.assertEqual(self.hp.overview()["metrics"]["events"], 1)
        finally:
            collector.stop()

    def test_source_and_pagination_validation(self):
        for path, name in [
            ("relative.json", "test"),
            (str(self.path), None),
            (str(self.path), "  "),
        ]:
            with self.assertRaises(ValueError):
                self.hp.add_source(path, name)
        with self.assertRaises(ValueError):
            self.hp.overview(limit=500)

    def test_session_queue_and_evidence_pagination(self):
        self.write([dict(event(), session=f"host-{i}") for i in range(120)])
        first = self.hp.overview(limit=50)
        last = self.hp.overview(offset=100, limit=50)
        self.assertEqual(first["total"], 120)
        self.assertEqual(len(first["sessions"]), 50)
        self.assertEqual(len(last["sessions"]), 20)
        self.assertFalse(
            {s["id"] for s in first["sessions"]} & {s["id"] for s in last["sessions"]}
        )
        self.assertEqual(self.hp.overview(query="%")["total"], 0)

    def test_polish_report_translates_findings_and_discloses_source_gaps(self):
        self.path.write_bytes(
            b"not-json\n" + line(event("cowrie.command.input", input="id"))
        )
        self.hp.poll(self.source)
        sid = self.hp.overview()["sessions"][0]["id"]
        document = json.loads(self.hp.report(sid, "pl", "json"))
        self.assertEqual(document["source_coverage"]["rejected"], 1)
        self.assertIn("przesłane polecenia", document["explanation"])
        rendered = self.hp.report(sid, "pl", "html")
        self.assertIn("Odrzucone rekordy źródła", rendered)
        self.assertNotIn("command-input events were recorded", rendered)

    def test_export_size_limit_prevents_unbounded_report_allocation(self):
        self.write([event()])
        sid = self.hp.overview()["sessions"][0]["id"]
        with self.store.connection:
            self.store.connection.execute(
                "UPDATE hp_events SET raw=zeroblob(?) WHERE session_id=?",
                (20 * 1024 * 1024 + 1, sid),
            )
        with self.assertRaisesRegex(ValueError, "20 MiB"):
            self.hp.report(sid)

    def test_cowrie_bridge_appends_suffix_and_preserves_exact_record_bytes(self):
        from lab.cowrie import bridge_snapshot

        first = line(event())
        second = line(event("cowrie.session.closed"))
        bridge_snapshot(self.path, first)
        self.hp.poll(self.source)
        bridge_snapshot(self.path, first + second)
        self.hp.poll(self.source)
        self.assertEqual(self.path.read_bytes(), first + second)
        self.assertEqual(self.hp.sources()[0]["rotations"], 0)
        self.assertEqual(self.hp.overview()["metrics"]["events"], 2)


class HoneypotHTTPTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = InvestigationStore(self.temp.name)
        self.hp = HoneypotStore(self.store)
        self.server = create_server(self.store, 0, self.hp)
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.start()
        self.token = json.loads(self.request("GET", "/api/session")[1])["token"]

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.store.close()
        self.temp.cleanup()

    def request(self, method, path, body=None, token=None):
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.server.server_port, timeout=4
        )
        headers = {"X-NetGuard-Token": token} if token else {}
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        result = response.status, response.read()
        connection.close()
        return result

    def test_import_session_annotate_export_lifecycle(self):
        raw = line(event("cowrie.command.input", input="id"))
        status, body = self.request(
            "POST", "/api/honeypot/import?name=HTTP", raw, self.token
        )
        self.assertEqual(status, 201, body)
        sessions = json.loads(self.request("GET", "/api/honeypot")[1])["sessions"]
        sid = sessions[0]["id"]
        self.assertEqual(sessions[0]["outcome"], "shell_activity")
        status, _ = self.request(
            "POST",
            f"/api/honeypot/sessions/{sid}/notes",
            json.dumps(dict(text="Verified")),
            self.token,
        )
        self.assertEqual(status, 201)
        status, _ = self.request(
            "PATCH",
            f"/api/honeypot/sessions/{sid}",
            json.dumps(dict(status="resolved", version=1)),
            self.token,
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            self.request("GET", f"/api/honeypot/sessions/{sid}/report?format=jsonl")[1],
            raw,
        )
        report = self.request(
            "GET", f"/api/honeypot/sessions/{sid}/report?lang=pl&format=html"
        )[1]
        self.assertIn("Analiza sesji".encode(), report)
        self.assertIn(b"Verified", report)

    def test_token_and_malformed_body_are_rejected(self):
        self.assertEqual(self.request("POST", "/api/honeypot/sources", b"{}")[0], 403)
        for body in [
            b"{}",
            b"[]",
            b'{"path":"relative","name":"x"}',
            b'{"path":1,"name":"x"}',
        ]:
            self.assertEqual(
                self.request("POST", "/api/honeypot/sources", body, self.token)[0], 400
            )
        self.assertEqual(
            self.request(
                "POST", "/api/honeypot/import", line(event()).rstrip(), self.token
            )[0],
            400,
        )

    def test_new_assets_and_missing_session(self):
        for path in ["/honeypot.js", "/honeypot.css"]:
            self.assertEqual(self.request("GET", path)[0], 200)
        self.assertEqual(self.request("GET", "/api/honeypot/sessions/missing")[0], 404)

    def test_occupied_port_uses_an_os_allocated_loopback_port(self):
        alternate = available_server(self.store, self.server.server_port, self.hp)
        try:
            self.assertNotEqual(alternate.server_port, self.server.server_port)
        finally:
            alternate.server_close()
        with self.assertRaises(OSError):
            available_server(self.store, self.server.server_port, self.hp, strict=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
