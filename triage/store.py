"""Transactional, persistent investigations with immutable source provenance."""
import hashlib
import json
import sqlite3
import threading
import time
from pathlib import Path

from .correlate import RULE_VERSION, analyze, summarize
from .ingest import ingest
from .intelligence import utc_now


class ConflictError(ValueError):
    """A case was updated since the client last read it."""


class InvestigationStore:
    def __init__(self, directory):
        self.directory = Path(directory).resolve()
        self.directory.mkdir(parents=True, exist_ok=True)
        self.artifacts = self.directory / 'artifacts'
        self.artifacts.mkdir(exist_ok=True)
        self.lock = threading.RLock()
        self.connection = sqlite3.connect(self.directory / 'triage.db', check_same_thread=False)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute('PRAGMA foreign_keys=ON')
        self.connection.execute('PRAGMA journal_mode=WAL')
        self.connection.executescript('''
          CREATE TABLE IF NOT EXISTS snapshots(id TEXT PRIMARY KEY, document TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY, name TEXT NOT NULL, format TEXT NOT NULL,
            sha256 TEXT NOT NULL, snapshot_id TEXT NOT NULL REFERENCES snapshots(id), created_at TEXT NOT NULL,
            metadata TEXT NOT NULL, summary TEXT NOT NULL, demo INTEGER NOT NULL DEFAULT 0);
          CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id),
            ordinal INTEGER NOT NULL, kind TEXT NOT NULL, search TEXT NOT NULL, document TEXT NOT NULL);
          CREATE INDEX IF NOT EXISTS events_run ON events(run_id,ordinal);
          CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id),
            status TEXT NOT NULL, version INTEGER NOT NULL, document TEXT NOT NULL);
          CREATE INDEX IF NOT EXISTS cases_run ON cases(run_id);
          CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id),
            created_at TEXT NOT NULL, text TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id),
            created_at TEXT NOT NULL, action TEXT NOT NULL);
        ''')
        self.connection.commit()

    def save_snapshot(self, snapshot):
        with self.lock, self.connection:
            self.connection.execute('INSERT OR IGNORE INTO snapshots VALUES(?,?)',
                                    (snapshot['id'], json.dumps(snapshot)))
        return snapshot['id']

    def snapshots(self):
        with self.lock:
            rows = self.connection.execute('SELECT document FROM snapshots ORDER BY rowid DESC').fetchall()
        return [dict(id=s['id'], source=s['source'], fetched_at=s['fetched_at'],
                     sha256=s['sha256'], domain_count=len(s['domains']), sinkhole_ips=s['sinkhole_ips'])
                for s in (json.loads(row['document']) for row in rows)]

    def snapshot(self, identifier):
        with self.lock:
            row = self.connection.execute('SELECT document FROM snapshots WHERE id=?', (identifier,)).fetchone()
        if row is None:
            raise KeyError('Intelligence snapshot not found')
        return json.loads(row['document'])

    def import_run(self, content, kind, name, snapshot_id, demo=False, lab_context=None):
        digest = hashlib.sha256(content).hexdigest()
        identifier = hashlib.sha256(f'{digest}:{kind}:{snapshot_id}:{RULE_VERSION}'.encode()).hexdigest()[:24]
        with self.lock:
            existing = self.connection.execute('SELECT id FROM runs WHERE id=?', (identifier,)).fetchone()
            if existing:
                return dict(id=identifier, duplicate=True)
            started = time.perf_counter()
            snapshot = self.snapshot(snapshot_id)
            events, metadata = ingest(content, kind)
            for event in events:
                event['id'] = identifier + ':' + event['id']
            findings = analyze(events, snapshot, identifier)
            summary = summarize(events, findings)
            metadata['analysis_ms'] = round((time.perf_counter() - started) * 1000, 2)
            metadata['source_size'] = len(content)
            metadata['rules'] = RULE_VERSION
            if lab_context is not None:
                metadata['lab'] = lab_context
            target = self.artifacts / digest
            if not target.exists():
                # The input is already validated; content-addressed artifacts are never overwritten.
                with target.open('xb') as output:
                    output.write(content)
            with self.connection:
                self.connection.execute('INSERT INTO runs VALUES(?,?,?,?,?,?,?,?,?)',
                    (identifier, str(name).strip()[:160] or 'Untitled import', kind, digest,
                     snapshot_id, utc_now(), json.dumps(metadata), json.dumps(summary), int(demo)))
                self.connection.executemany('INSERT INTO events VALUES(?,?,?,?,?,?)', [
                    (event['id'], identifier, ordinal, event['kind'],
                     ' '.join(str(event.get(k, '')) for k in ('src_ip', 'dst_ip', 'actor_ip', 'domain', 'summary')).lower(),
                     json.dumps(event)) for ordinal, event in enumerate(events)])
                self.connection.executemany('INSERT INTO cases VALUES(?,?,?,?,?)', [
                    (finding['id'], identifier, 'open', 1, json.dumps(finding)) for finding in findings])
            return dict(id=identifier, duplicate=False)

    def runs(self):
        with self.lock:
            rows = self.connection.execute('SELECT * FROM runs ORDER BY rowid DESC').fetchall()
        return [dict(id=r['id'], name=r['name'], format=r['format'], created_at=r['created_at'],
                     demo=bool(r['demo']), event_count=json.loads(r['summary'])['event_count']) for r in rows]

    def workspace(self, identifier):
        with self.lock:
            row = self.connection.execute('SELECT * FROM runs WHERE id=?', (identifier,)).fetchone()
            if row is None:
                raise KeyError('Investigation dataset not found')
            rows = self.connection.execute('SELECT * FROM cases WHERE run_id=? ORDER BY rowid', (identifier,)).fetchall()
            cases = [dict(json.loads(c['document']), status=c['status'], version=c['version']) for c in rows]
        return dict(id=row['id'], name=row['name'], format=row['format'], sha256=row['sha256'],
                    snapshot_id=row['snapshot_id'], created_at=row['created_at'], demo=bool(row['demo']),
                    metadata=json.loads(row['metadata']), summary=json.loads(row['summary']), cases=cases)

    def events(self, run_id, query='', kind='', offset=0, limit=100):
        with self.lock:
            clauses, arguments = ['run_id=?'], [run_id]
            if query:
                clauses.append("search LIKE ? ESCAPE '\\'")
                arguments.append('%' + query.lower().replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%')
            if kind:
                clauses.append('kind=?')
                arguments.append(kind)
            where = ' AND '.join(clauses)
            count = self.connection.execute('SELECT COUNT(*) FROM events WHERE ' + where, arguments).fetchone()[0]
            rows = self.connection.execute('SELECT document FROM events WHERE ' + where +
                ' ORDER BY ordinal LIMIT ? OFFSET ?', arguments + [limit, offset]).fetchall()
        return dict(total=count, offset=offset, events=[json.loads(r['document']) for r in rows])

    def event(self, identifier):
        with self.lock:
            row = self.connection.execute('SELECT document,run_id FROM events WHERE id=?', (identifier,)).fetchone()
        if row is None:
            raise KeyError('Evidence event not found')
        return json.loads(row['document']), row['run_id']

    def case(self, identifier):
        with self.lock:
            row = self.connection.execute('SELECT * FROM cases WHERE id=?', (identifier,)).fetchone()
            if row is None:
                raise KeyError('Investigation case not found')
            case = dict(json.loads(row['document']), status=row['status'], version=row['version'], run_id=row['run_id'])
            case['evidence'] = [self.event(i)[0] for i in case['evidence_ids']]
            case['notes'] = [dict(r) for r in self.connection.execute(
                'SELECT * FROM notes WHERE case_id=? ORDER BY id', (identifier,))]
            case['audit'] = [dict(r) for r in self.connection.execute(
                'SELECT created_at,action FROM audit WHERE case_id=? ORDER BY id', (identifier,))]
        return case

    def update_status(self, identifier, status, version):
        if status not in ('open', 'investigating', 'resolved', 'dismissed') or type(version) is not int:
            raise ValueError('Invalid case status or version')
        with self.lock, self.connection:
            row = self.connection.execute('SELECT status,version FROM cases WHERE id=?', (identifier,)).fetchone()
            if row is None:
                raise KeyError('Investigation case not found')
            if row['version'] != version:
                raise ConflictError('This case changed. Reload it before saving.')
            if row['status'] != status:
                self.connection.execute('UPDATE cases SET status=?,version=version+1 WHERE id=?', (status, identifier))
                self.connection.execute('INSERT INTO audit(case_id,created_at,action) VALUES(?,?,?)',
                                        (identifier, utc_now(), f'Status changed from {row["status"]} to {status}'))
        return self.case(identifier)

    def add_note(self, identifier, text):
        if not isinstance(text, str) or not 1 <= len(text.strip()) <= 5000:
            raise ValueError('A note must contain between 1 and 5000 characters')
        with self.lock, self.connection:
            if self.connection.execute('SELECT id FROM cases WHERE id=?', (identifier,)).fetchone() is None:
                raise KeyError('Investigation case not found')
            self.connection.execute('INSERT INTO notes(case_id,created_at,text) VALUES(?,?,?)',
                                    (identifier, utc_now(), text.strip()))
            self.connection.execute('INSERT INTO audit(case_id,created_at,action) VALUES(?,?,?)',
                                    (identifier, utc_now(), 'Analyst note added'))
        return self.case(identifier)

    def artifact(self, run_id):
        run = self.workspace(run_id)
        content = (self.artifacts / run['sha256']).read_bytes()
        if hashlib.sha256(content).hexdigest() != run['sha256']:
            raise ValueError('Stored source integrity check failed; restore the original artifact from a trusted backup')
        return content, run

    def packet(self, event_id):
        event, run_id = self.event(event_id)
        content, run = self.artifact(run_id)
        if run['format'] != 'pcap' or 'record_offset' not in event:
            raise ValueError('Packet bytes are not available for imported log events')
        offset = event['record_offset']
        # Retain the original global header and the exact record, including timestamp and original length.
        end = offset + 16 + event['caplen']
        if offset < 24 or end > len(content):
            raise ValueError('Stored packet reference is invalid')
        return content[:24] + content[offset:end]

    def close(self):
        with self.lock:
            self.connection.close()
