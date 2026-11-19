"""Thread-safe SQLite persistence for telemetry and security decisions."""
import json
import sqlite3
import threading
from datetime import datetime, timezone


class IncidentDB:
    def __init__(self, path):
        self._lock = threading.Lock()
        self.connection = sqlite3.connect(path, check_same_thread=False)
        self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.executescript("""
            CREATE TABLE IF NOT EXISTS telemetry_windows (
                id INTEGER PRIMARY KEY, created_at TEXT NOT NULL,
                window_seconds REAL NOT NULL, flows_json TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS security_incidents (
                id INTEGER PRIMARY KEY, created_at TEXT NOT NULL,
                src_ip TEXT NOT NULL, attack_type TEXT NOT NULL,
                details_json TEXT NOT NULL);
        """)
        self.connection.commit()

    def log_telemetry_window(self, flows, window_seconds):
        with self._lock, self.connection:
            self.connection.execute(
                "INSERT INTO telemetry_windows(created_at,window_seconds,flows_json) VALUES(?,?,?)",
                (datetime.now(timezone.utc).isoformat(), window_seconds, json.dumps(flows)))

    def log_incident(self, incident):
        with self._lock, self.connection:
            self.connection.execute(
                "INSERT INTO security_incidents(created_at,src_ip,attack_type,details_json) VALUES(?,?,?,?)",
                (datetime.now(timezone.utc).isoformat(), incident['src_ip'],
                 incident['attack_type'], json.dumps(incident['details'])))

    def get_recent_incidents(self, limit=100):
        with self._lock:
            rows = self.connection.execute(
                "SELECT id,created_at,src_ip,attack_type,details_json FROM security_incidents ORDER BY id DESC LIMIT ?",
                (min(max(int(limit), 1), 1000),)).fetchall()
        return [dict(id=r[0], created_at=r[1], src_ip=r[2], attack_type=r[3],
                     details=json.loads(r[4])) for r in rows]

    def close(self):
        with self._lock:
            self.connection.close()
