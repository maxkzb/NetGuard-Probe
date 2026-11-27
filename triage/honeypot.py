"""Incremental Cowrie JSONL collection and explainable session triage.

Only complete newline-terminated records are committed. Raw bytes and cursor
updates share a SQLite transaction, so restarts cannot silently lose a record.
"""

import hashlib
import ipaddress
import json
import os
import threading
import time
from collections import Counter
from pathlib import Path

from .intelligence import epoch, timestamp, utc_now
from .store import ConflictError
from .validation import json_document, object_fields

HP_RULE = "honeypot-rules/1.0"
MAX_LINE = 256 * 1024
MAX_RECORDS = 100000
FAILURE_THRESHOLD = 5


def digest(value):
    return hashlib.sha256(value).hexdigest()


def bounded(value, field, maximum=500):
    if not isinstance(value, str) or not value or len(value) > maximum:
        raise ValueError("Invalid " + field)
    return value


def normalize(raw):
    item = object_fields(
        json_document(raw.decode("utf-8-sig")), ("timestamp", "eventid")
    )
    kind = bounded(item["eventid"], "eventid", 100)
    if not kind.startswith("cowrie."):
        raise ValueError("Expected a Cowrie eventid")
    if not item.get("session"):
        return None  # Cowrie operational events have no network session.
    session = bounded(item["session"], "session", 128)
    sensor = bounded(item.get("sensor", "unspecified"), "sensor", 160)
    when = timestamp(item["timestamp"])
    addresses = {}
    for key in ("src_ip", "dst_ip"):
        addresses[key] = str(ipaddress.ip_address(item[key])) if item.get(key) else ""
    ports = {}
    for key in ("src_port", "dst_port"):
        value = item.get(key, 0)
        if type(value) is not int or not 0 <= value <= 65535:
            raise ValueError("Invalid " + key)
        ports[key] = value
    username = item.get("username", "")
    command = item.get("input", "") if kind == "cowrie.command.input" else ""
    if not isinstance(username, str) or len(username) > 1000:
        raise ValueError("Invalid username")
    if not isinstance(command, str) or len(command) > 32768:
        raise ValueError("Invalid command input")
    summaries = {
        "cowrie.session.connect": "SSH/Telnet connection opened",
        "cowrie.session.closed": "Connection closed",
        "cowrie.login.failed": "Authentication rejected · " + username,
        "cowrie.login.success": "Authentication accepted by honeypot · " + username,
        "cowrie.command.input": "Command submitted · " + command[:180],
    }
    return dict(
        eventid=kind,
        timestamp=when,
        sensor=sensor,
        session=session,
        username=username,
        command=command,
        **addresses,
        **ports,
        summary=summaries.get(kind, kind.removeprefix("cowrie.").replace(".", " ")),
    )


def describe(events):
    counts = Counter(e["eventid"] for e in events)
    failures = counts["cowrie.login.failed"]
    accepted = counts["cowrie.login.success"]
    commands = counts["cowrie.command.input"]
    if commands:
        outcome, severity = "shell_activity", "high"
        explanation = f"{commands} command-input events were recorded by the honeypot. Submitted commands do not prove successful execution on a real host."
    elif accepted:
        outcome, severity = "authenticated", "medium"
        explanation = "The honeypot accepted authentication. Its deliberately permissive account policy does not prove compromise of another system."
    elif failures >= FAILURE_THRESHOLD:
        outcome, severity = "credential_guessing", "medium"
        explanation = f"{failures} rejected authentication attempts occurred in this session (threshold: {FAILURE_THRESHOLD}). This rule is per session, not a cross-session brute-force detector."
    elif failures:
        outcome, severity = "failed_login", "low"
        explanation = f"{failures} rejected authentication attempt(s). The repeated-attempt threshold was not reached."
    else:
        outcome, severity = "connection_only", "info"
        explanation = "A connection was observed without recorded authentication or command input. Missing events or an incomplete capture can limit this conclusion."
    first, last = events[0], events[-1]
    return dict(
        sensor=first["sensor"],
        session=first["session"],
        first_seen=first["timestamp"],
        last_seen=last["timestamp"],
        src_ip=next((e["src_ip"] for e in events if e["src_ip"]), ""),
        dst_ip=next((e["dst_ip"] for e in events if e["dst_ip"]), ""),
        dst_port=next((e["dst_port"] for e in events if e["dst_port"]), 0),
        event_count=len(events),
        failures=failures,
        accepted=accepted,
        commands=commands,
        closed=bool(counts["cowrie.session.closed"]),
        users=sorted({e["username"] for e in events if e["username"]})[:100],
        outcome=outcome,
        severity=severity,
        explanation=explanation,
        rule_version=HP_RULE,
        recommendation="Verify sensor exposure and session context, review the original events, and correlate with other sensors before responding. Honeypot interaction is not proof of compromise of production assets.",
    )


class HoneypotStore:
    def __init__(self, store):
        self.store, self.db, self.lock = store, store.connection, store.lock
        with self.lock:
            self.db.executescript(
                """
              CREATE TABLE IF NOT EXISTS hp_sources(id TEXT PRIMARY KEY, name TEXT NOT NULL,
                path TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL, cursor INTEGER NOT NULL DEFAULT 0,
                file_id TEXT NOT NULL DEFAULT '', generation INTEGER NOT NULL DEFAULT 0,
                anchor TEXT NOT NULL DEFAULT '', state TEXT NOT NULL DEFAULT 'waiting',
                error TEXT NOT NULL DEFAULT '', last_poll TEXT, last_event TEXT,
                rejected INTEGER NOT NULL DEFAULT 0, ignored INTEGER NOT NULL DEFAULT 0,
                rotations INTEGER NOT NULL DEFAULT 0, lab INTEGER NOT NULL DEFAULT 0);
              CREATE TABLE IF NOT EXISTS hp_sessions(id TEXT PRIMARY KEY,
                source_id TEXT NOT NULL REFERENCES hp_sources(id), document TEXT NOT NULL,
                severity TEXT NOT NULL, outcome TEXT NOT NULL, search TEXT NOT NULL,
                first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open', version INTEGER NOT NULL DEFAULT 1);
              CREATE TABLE IF NOT EXISTS hp_events(id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL REFERENCES hp_sessions(id), source_id TEXT NOT NULL REFERENCES hp_sources(id),
                timestamp TEXT NOT NULL, document TEXT NOT NULL, raw BLOB NOT NULL, sha256 TEXT NOT NULL,
                byte_offset INTEGER NOT NULL, generation INTEGER NOT NULL, ingested_at TEXT NOT NULL);
              CREATE INDEX IF NOT EXISTS hp_events_session ON hp_events(session_id,timestamp);
              CREATE INDEX IF NOT EXISTS hp_sessions_source ON hp_sessions(source_id,last_seen);
              CREATE TABLE IF NOT EXISTS hp_rejections(id INTEGER PRIMARY KEY,
                source_id TEXT NOT NULL, byte_offset INTEGER NOT NULL, generation INTEGER NOT NULL,
                reason TEXT NOT NULL, sha256 TEXT NOT NULL, created_at TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS hp_notes(id INTEGER PRIMARY KEY,
                session_id TEXT NOT NULL REFERENCES hp_sessions(id), text TEXT NOT NULL, created_at TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS hp_audit(id INTEGER PRIMARY KEY,
                session_id TEXT NOT NULL REFERENCES hp_sessions(id), action TEXT NOT NULL, created_at TEXT NOT NULL);
            """
            )
            self.db.commit()

    def add_source(self, path, name="Cowrie sensor", lab=False):
        if not isinstance(path, str) or not path.strip() or len(path) > 4096:
            raise ValueError("Provide the absolute path to a local Cowrie JSON log")
        target = Path(path).expanduser()
        if not target.is_absolute():
            raise ValueError("The log path must be absolute")
        target = target.resolve()
        if target.exists() and not target.is_file():
            raise ValueError("The source must be a regular file")
        label = bounded(name, "source name", 160).strip()
        if not label:
            raise ValueError("Provide a source name")
        identifier = digest(os.path.normcase(str(target)).encode())[:24]
        with self.lock, self.db:
            self.db.execute(
                "INSERT OR IGNORE INTO hp_sources(id,name,path,enabled,lab) VALUES(?,?,?,1,?)",
                (identifier, label, str(target), int(lab)),
            )
        return identifier

    def sources(self):
        with self.lock:
            return [
                dict(r)
                for r in self.db.execute("SELECT * FROM hp_sources ORDER BY rowid")
            ]

    def source_state(self, identifier, enabled):
        if type(enabled) is not bool:
            raise ValueError("enabled must be a boolean")
        with self.lock, self.db:
            if not self.db.execute(
                "UPDATE hp_sources SET enabled=? WHERE id=?", (int(enabled), identifier)
            ).rowcount:
                raise KeyError("Log source not found")

    def poll(self, identifier):
        # Also serializes manual polling and the background collector.
        with self.lock:
            row = self.db.execute(
                "SELECT * FROM hp_sources WHERE id=?", (identifier,)
            ).fetchone()
            if not row or not row["enabled"]:
                return 0
            source = dict(row)
            try:
                return self._read(source)
            except (OSError, ValueError) as error:
                with self.db:
                    self.db.execute(
                        "UPDATE hp_sources SET state=?,error=?,last_poll=? WHERE id=?",
                        (
                            (
                                "waiting"
                                if isinstance(error, FileNotFoundError)
                                else "error"
                            ),
                            str(error)[:500],
                            utc_now(),
                            identifier,
                        ),
                    )
                return 0

    def _read(self, source):
        identifier, offset, generation = (
            source["id"],
            source["cursor"],
            source["generation"],
        )
        touched, accepted, rejected, ignored, rotations = (
            set(),
            0,
            0,
            0,
            source["rotations"],
        )
        identities = {}
        with Path(source["path"]).open("rb") as stream:
            info = os.fstat(stream.fileno())
            file_id = f"{info.st_dev}:{info.st_ino}"
            if offset:
                stream.seek(max(0, offset - 64))
                anchor = digest(stream.read(min(64, offset)))
            else:
                anchor = ""
            changed = source["file_id"] and (
                file_id != source["file_id"]
                or info.st_size < offset
                or anchor != source["anchor"]
            )
            if changed:
                generation, offset, rotations = generation + 1, 0, rotations + 1
            stream.seek(offset)
            capacity = (
                MAX_RECORDS
                - self.db.execute("SELECT COUNT(*) FROM hp_events").fetchone()[0]
            )
            if capacity <= 0:
                raise ValueError(
                    "Collection paused at 100000 events; archive the workspace before continuing"
                )
            began = offset
            with self.db:
                for _ in range(min(500, capacity)):
                    position = stream.tell()
                    raw = stream.readline(MAX_LINE + 1)
                    if not raw:
                        break
                    if len(raw) > MAX_LINE:
                        # Do not split an oversized record into fake JSON records.
                        raise ValueError(
                            "A log record exceeds 256 KiB; source paused at its beginning"
                        )
                    if not raw.endswith(b"\n"):
                        stream.seek(position)
                        break
                    offset = stream.tell()
                    if not raw.strip():
                        continue
                    sha = digest(raw)
                    event_id = digest(
                        f"{identifier}:{generation}:{position}:{sha}".encode()
                    )[:32]
                    try:
                        event = normalize(raw)
                        if event is None:
                            ignored += 1
                            continue
                        sid = digest(
                            f'{identifier}:{event["sensor"]}:{event["session"]}'.encode()
                        )[:24]
                        previous = self.db.execute(
                            "SELECT document FROM hp_sessions WHERE id=?", (sid,)
                        ).fetchone()
                        old = json.loads(previous["document"]) if previous else None
                        known_ip = identities.get(sid, old["src_ip"] if old else "")
                        if known_ip and event["src_ip"] and known_ip != event["src_ip"]:
                            raise ValueError(
                                "Conflicting source IP within one sensor/session identity"
                            )
                        identities[sid] = known_ip or event["src_ip"]
                    except (
                        ValueError,
                        TypeError,
                        UnicodeError,
                        OverflowError,
                    ) as error:
                        rejected += 1
                        self.db.execute(
                            "INSERT INTO hp_rejections(source_id,byte_offset,generation,reason,sha256,created_at) VALUES(?,?,?,?,?,?)",
                            (
                                identifier,
                                position,
                                generation,
                                str(error)[:500],
                                sha,
                                utc_now(),
                            ),
                        )
                        continue
                    if not previous:
                        document = describe([event])
                        self.db.execute(
                            "INSERT INTO hp_sessions(id,source_id,document,severity,outcome,search,first_seen,last_seen) VALUES(?,?,?,?,?,?,?,?)",
                            (
                                sid,
                                identifier,
                                json.dumps(document),
                                document["severity"],
                                document["outcome"],
                                "",
                                event["timestamp"],
                                event["timestamp"],
                            ),
                        )
                    event.update(
                        id=event_id,
                        session_id=sid,
                        source_id=identifier,
                        sha256=sha,
                        byte_offset=position,
                        generation=generation,
                        ingested_at=timestamp(time.time()),
                    )
                    result = self.db.execute(
                        "INSERT OR IGNORE INTO hp_events VALUES(?,?,?,?,?,?,?,?,?,?)",
                        (
                            event_id,
                            sid,
                            identifier,
                            event["timestamp"],
                            json.dumps(event),
                            raw,
                            sha,
                            position,
                            generation,
                            event["ingested_at"],
                        ),
                    )
                    accepted += result.rowcount
                    touched.add(sid)
                for sid in touched:
                    records = [
                        json.loads(r[0])
                        for r in self.db.execute(
                            "SELECT document FROM hp_events WHERE session_id=? ORDER BY timestamp,rowid",
                            (sid,),
                        )
                    ]
                    document = describe(records)
                    self.db.execute(
                        "UPDATE hp_sessions SET document=?,severity=?,outcome=?,search=?,first_seen=?,last_seen=? WHERE id=?",
                        (
                            json.dumps(document),
                            document["severity"],
                            document["outcome"],
                            " ".join(
                                [
                                    document["src_ip"],
                                    document["sensor"],
                                    document["session"],
                                    document["outcome"],
                                ]
                                + document["users"]
                            ).lower(),
                            document["first_seen"],
                            document["last_seen"],
                            sid,
                        ),
                    )
                stream.seek(max(0, offset - 64))
                anchor = digest(stream.read(min(64, offset))) if offset else ""
                self.db.execute(
                    "UPDATE hp_sources SET cursor=?,file_id=?,generation=?,anchor=?,state=?,error=?,last_poll=?,last_event=CASE WHEN ? THEN ? ELSE last_event END,rejected=rejected+?,ignored=ignored+?,rotations=? WHERE id=?",
                    (
                        offset,
                        file_id,
                        generation,
                        anchor,
                        "following",
                        "",
                        utc_now(),
                        accepted,
                        utc_now(),
                        rejected,
                        ignored,
                        rotations,
                        identifier,
                    ),
                )
        return accepted

    def overview(self, query="", outcome="", severity="", offset=0, limit=50):
        if not 1 <= limit <= 100 or offset < 0 or len(query) > 253:
            raise ValueError("Invalid pagination or search")
        with self.lock:
            conditions, args = ["1=1"], []
            if query:
                conditions.append("s.search LIKE ? ESCAPE '\\'")
                args.append(
                    "%"
                    + query.lower()
                    .replace("\\", "\\\\")
                    .replace("%", "\\%")
                    .replace("_", "\\_")
                    + "%"
                )
            for key, value in [("outcome", outcome), ("severity", severity)]:
                if value:
                    conditions.append(f"s.{key}=?")
                    args.append(value)
            where = " AND ".join(conditions)
            total = self.db.execute(
                "SELECT COUNT(*) FROM hp_sessions s WHERE " + where, args
            ).fetchone()[0]
            rows = self.db.execute(
                "SELECT s.*,p.name AS source_name,p.lab FROM hp_sessions s JOIN hp_sources p ON s.source_id=p.id WHERE "
                + where
                + " ORDER BY s.last_seen DESC,s.id LIMIT ? OFFSET ?",
                args + [limit, offset],
            ).fetchall()
            sessions = [
                dict(
                    json.loads(r["document"]),
                    id=r["id"],
                    source_id=r["source_id"],
                    source_name=r["source_name"],
                    lab=bool(r["lab"]),
                    status=r["status"],
                    version=r["version"],
                )
                for r in rows
            ]
            totals = self.db.execute(
                "SELECT COUNT(*) AS sessions,COALESCE(SUM(severity IN ('high','medium') AND status IN ('open','investigating')),0) AS findings,COALESCE(SUM(outcome='connection_only'),0) AS connection_only FROM hp_sessions"
            ).fetchone()
            event_count = self.db.execute("SELECT COUNT(*) FROM hp_events").fetchone()[
                0
            ]
        return dict(
            sessions=sessions,
            total=total,
            offset=offset,
            sources=self.sources(),
            metrics=dict(totals, events=event_count),
            rule_version=HP_RULE,
            collector_interval_seconds=1,
        )

    def session(self, identifier, offset=0, limit=100):
        if offset < 0 or not 1 <= limit <= 200:
            raise ValueError("Invalid pagination")
        with self.lock:
            row = self.db.execute(
                "SELECT s.*,p.name AS source_name,p.lab,p.path FROM hp_sessions s JOIN hp_sources p ON p.id=s.source_id WHERE s.id=?",
                (identifier,),
            ).fetchone()
            if not row:
                raise KeyError("Honeypot session not found")
            events = [
                json.loads(r[0])
                for r in self.db.execute(
                    "SELECT document FROM hp_events WHERE session_id=? ORDER BY timestamp,rowid LIMIT ? OFFSET ?",
                    (identifier, limit, offset),
                )
            ]
            notes = [
                dict(r)
                for r in self.db.execute(
                    "SELECT * FROM hp_notes WHERE session_id=? ORDER BY id",
                    (identifier,),
                )
            ]
            audit = [
                dict(r)
                for r in self.db.execute(
                    "SELECT action,created_at FROM hp_audit WHERE session_id=? ORDER BY id",
                    (identifier,),
                )
            ]
        return dict(
            json.loads(row["document"]),
            id=identifier,
            source_id=row["source_id"],
            source_name=row["source_name"],
            source_file=Path(row["path"]).name,
            lab=bool(row["lab"]),
            status=row["status"],
            version=row["version"],
            events=events,
            offset=offset,
            notes=notes,
            audit=audit,
        )

    def raw(self, identifier):
        with self.lock:
            row = self.db.execute(
                "SELECT raw,sha256 FROM hp_events WHERE id=?", (identifier,)
            ).fetchone()
        if not row:
            raise KeyError("Honeypot event not found")
        raw = bytes(row["raw"])
        if digest(raw) != row["sha256"]:
            raise ValueError("Stored event integrity check failed")
        return raw

    def annotate(self, identifier, text=None, status=None, version=None):
        with self.lock, self.db:
            row = self.db.execute(
                "SELECT status,version FROM hp_sessions WHERE id=?", (identifier,)
            ).fetchone()
            if not row:
                raise KeyError("Honeypot session not found")
            if text is not None:
                if not isinstance(text, str) or not 1 <= len(text.strip()) <= 5000:
                    raise ValueError("A note must contain 1 to 5000 characters")
                self.db.execute(
                    "INSERT INTO hp_notes(session_id,text,created_at) VALUES(?,?,?)",
                    (identifier, text.strip(), utc_now()),
                )
                action = "Analyst note added"
            else:
                if (
                    status not in ("open", "investigating", "resolved", "dismissed")
                    or type(version) is not int
                ):
                    raise ValueError("Invalid status or version")
                if row["version"] != version:
                    raise ConflictError("This session changed. Reload before saving.")
                if row["status"] == status:
                    return self.session(identifier)
                self.db.execute(
                    "UPDATE hp_sessions SET status=?,version=version+1 WHERE id=?",
                    (status, identifier),
                )
                action = f'Status changed from {row["status"]} to {status}'
            self.db.execute(
                "INSERT INTO hp_audit(session_id,action,created_at) VALUES(?,?,?)",
                (identifier, action, utc_now()),
            )
        return self.session(identifier)

    def rejections(self, source_id):
        with self.lock:
            return [
                dict(r)
                for r in self.db.execute(
                    "SELECT * FROM hp_rejections WHERE source_id=? ORDER BY id DESC LIMIT 100",
                    (source_id,),
                )
            ]

    def report(self, identifier, language="en", format="html"):
        from .honeypot_reports import render

        # One consistent session/evidence/source snapshot while collection waits.
        with self.lock:
            return render(self, identifier, language, format)


class Collector:
    def __init__(self, honeypot):
        self.honeypot, self.stop_event = honeypot, threading.Event()
        self.thread = threading.Thread(
            target=self.run, name="cowrie-log-collector", daemon=True
        )

    def start(self):
        self.thread.start()

    def run(self):
        while not self.stop_event.is_set():
            for source in self.honeypot.sources():
                if self.stop_event.is_set():
                    return
                try:
                    self.honeypot.poll(source["id"])
                except Exception:
                    import logging

                    logging.exception("Cowrie collector failed")
            self.stop_event.wait(1)

    def stop(self):
        self.stop_event.set()
        if self.thread.is_alive():
            self.thread.join()
