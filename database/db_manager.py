"""
Database Manager – SQLite backend for all case and evidence data
FIX 1: delete_case now deletes child rows first (FOREIGN KEY fix)
FIX 2: add_audit uses WAL mode + retry logic (database locked fix)
"""

import sqlite3
import os
import time
import json
from datetime import datetime


DB_PATH = os.path.join(os.path.dirname(__file__), "forensic_analyzer.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    investigator TEXT,
    description TEXT,
    status TEXT DEFAULT 'Open',
    priority TEXT DEFAULT 'Medium',
    created_at TEXT,
    modified_at TEXT,
    notes TEXT,
    tags TEXT,
    is_encrypted INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    evidence_id TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    type TEXT,
    path TEXT,
    md5 TEXT,
    sha1 TEXT,
    sha256 TEXT,
    ssdeep TEXT,
    size INTEGER,
    acquired_by TEXT,
    acquired_at TEXT,
    notes TEXT,
    status TEXT DEFAULT 'Active',
    FOREIGN KEY(case_id) REFERENCES cases(case_id)
);

CREATE TABLE IF NOT EXISTS chain_of_custody (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL,
    action TEXT NOT NULL,
    performed_by TEXT,
    timestamp TEXT,
    notes TEXT,
    hash_before TEXT,
    hash_after TEXT,
    FOREIGN KEY(evidence_id) REFERENCES evidence(evidence_id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    module TEXT NOT NULL,
    action TEXT NOT NULL,
    details TEXT,
    user TEXT DEFAULT 'Investigator'
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    module TEXT,
    type TEXT,
    severity TEXT DEFAULT 'Info',
    title TEXT,
    description TEXT,
    evidence_path TEXT,
    timestamp TEXT,
    metadata TEXT,
    FOREIGN KEY(case_id) REFERENCES cases(case_id)
);

CREATE TABLE IF NOT EXISTS timeline_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT,
    evidence_id TEXT,
    event_type TEXT,
    timestamp TEXT,
    description TEXT,
    source TEXT,
    metadata TEXT
);

CREATE TABLE IF NOT EXISTS hash_database (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    md5 TEXT,
    sha256 TEXT,
    filename TEXT,
    category TEXT,
    notes TEXT,
    added_at TEXT
);
"""


class DatabaseManager:
    def __init__(self, db_path=None):
        self.db_path = db_path or DB_PATH

    def initialize(self):
        """Create database and all tables."""
        conn = self._connect()
        conn.executescript(SCHEMA)
        conn.commit()
        conn.close()

    def _connect(self):
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        # FIX 2a: WAL mode allows multiple readers + one writer simultaneously
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        return conn

    # ── Cases ──────────────────────────────────────────────────────────────
    def create_case(self, data: dict) -> bool:
        try:
            conn = self._connect()
            now = datetime.now().isoformat()
            conn.execute("""
                INSERT INTO cases (case_id, name, investigator, description,
                    status, priority, created_at, modified_at, notes, tags)
                VALUES (:case_id, :name, :investigator, :description,
                    :status, :priority, :created_at, :modified_at, :notes, :tags)
            """, {**data, "created_at": now, "modified_at": now})
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            print(f"DB create_case error: {e}")
            return False

    def get_all_cases(self) -> list:
        conn = self._connect()
        rows = conn.execute("SELECT * FROM cases ORDER BY created_at DESC").fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def get_case(self, case_id: str) -> dict:
        conn = self._connect()
        row = conn.execute("SELECT * FROM cases WHERE case_id=?", (case_id,)).fetchone()
        conn.close()
        return dict(row) if row else {}

    def update_case(self, case_id: str, data: dict) -> bool:
        try:
            data["modified_at"] = datetime.now().isoformat()
            data["case_id"] = case_id
            conn = self._connect()
            conn.execute("""
                UPDATE cases SET name=:name, investigator=:investigator,
                description=:description, status=:status, priority=:priority,
                modified_at=:modified_at, notes=:notes, tags=:tags
                WHERE case_id=:case_id
            """, data)
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            print(f"DB update_case error: {e}")
            return False

    def delete_case(self, case_id: str) -> bool:
        """
        FIX 1: Delete child rows before parent to satisfy FOREIGN KEY constraints.
        Order: chain_of_custody -> evidence -> findings -> timeline_events -> cases
        """
        try:
            conn = self._connect()
            # Step 1: Get all evidence IDs for this case
            ev_rows = conn.execute(
                "SELECT evidence_id FROM evidence WHERE case_id=?", (case_id,)
            ).fetchall()
            ev_ids = [r[0] for r in ev_rows]

            # Step 2: Delete chain_of_custody entries for each evidence
            for ev_id in ev_ids:
                conn.execute(
                    "DELETE FROM chain_of_custody WHERE evidence_id=?", (ev_id,)
                )

            # Step 3: Delete evidence
            conn.execute("DELETE FROM evidence WHERE case_id=?", (case_id,))

            # Step 4: Delete findings
            conn.execute("DELETE FROM findings WHERE case_id=?", (case_id,))

            # Step 5: Delete timeline events
            conn.execute("DELETE FROM timeline_events WHERE case_id=?", (case_id,))

            # Step 6: Now safe to delete the case
            conn.execute("DELETE FROM cases WHERE case_id=?", (case_id,))

            conn.commit()
            conn.close()
            return True
        except Exception as e:
            print(f"DB delete_case error: {e}")
            return False

    # ── Evidence ───────────────────────────────────────────────────────────
    def add_evidence(self, data: dict) -> bool:
        try:
            conn = self._connect()
            now = datetime.now().isoformat()
            conn.execute("""
                INSERT INTO evidence (case_id, evidence_id, name, type, path,
                    md5, sha1, sha256, ssdeep, size, acquired_by, acquired_at, notes)
                VALUES (:case_id, :evidence_id, :name, :type, :path,
                    :md5, :sha1, :sha256, :ssdeep, :size, :acquired_by, :acquired_at, :notes)
            """, {**data, "acquired_at": data.get("acquired_at", now)})
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            print(f"DB add_evidence error: {e}")
            return False

    def get_case_evidence(self, case_id: str) -> list:
        conn = self._connect()
        rows = conn.execute(
            "SELECT * FROM evidence WHERE case_id=? ORDER BY acquired_at DESC",
            (case_id,)
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    # ── Chain of Custody ───────────────────────────────────────────────────
    def add_coc_entry(self, evidence_id: str, action: str, by: str, notes="", hash_b="", hash_a=""):
        try:
            conn = self._connect()
            conn.execute("""
                INSERT INTO chain_of_custody (evidence_id, action, performed_by, timestamp, notes, hash_before, hash_after)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (evidence_id, action, by, datetime.now().isoformat(), notes, hash_b, hash_a))
            conn.commit()
            conn.close()
        except Exception as e:
            print(f"DB coc error: {e}")

    def get_coc(self, evidence_id: str) -> list:
        conn = self._connect()
        rows = conn.execute(
            "SELECT * FROM chain_of_custody WHERE evidence_id=? ORDER BY timestamp",
            (evidence_id,)
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    # ── Audit Log ──────────────────────────────────────────────────────────
    def add_audit(self, module: str, action: str, details="", user="Investigator"):
        """
        FIX 2b: Retry up to 3 times on 'database is locked' error.
        WAL mode in _connect() reduces lock frequency significantly.
        """
        for attempt in range(3):
            try:
                conn = self._connect()
                conn.execute(
                    "INSERT INTO audit_log (timestamp, module, action, details, user) VALUES (?,?,?,?,?)",
                    (datetime.now().isoformat(), module, action, details, user)
                )
                conn.commit()
                conn.close()
                return  # success
            except sqlite3.OperationalError as e:
                if "locked" in str(e).lower() and attempt < 2:
                    time.sleep(0.1 * (attempt + 1))  # wait 100ms, 200ms then give up
                    continue
                print(f"DB audit error: {e}")
                return
            except Exception as e:
                print(f"DB audit error: {e}")
                return

    def get_audit_log(self, limit=200) -> list:
        conn = self._connect()
        rows = conn.execute(
            "SELECT * FROM audit_log ORDER BY timestamp DESC LIMIT ?", (limit,)
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    # ── Findings ───────────────────────────────────────────────────────────
    def add_finding(self, data: dict) -> bool:
        try:
            conn = self._connect()
            conn.execute("""
                INSERT INTO findings (case_id, module, type, severity, title, description,
                    evidence_path, timestamp, metadata)
                VALUES (:case_id, :module, :type, :severity, :title, :description,
                    :evidence_path, :timestamp, :metadata)
            """, {**data, "timestamp": data.get("timestamp", datetime.now().isoformat())})
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            print(f"DB add_finding error: {e}")
            return False

    def get_case_findings(self, case_id: str) -> list:
        conn = self._connect()
        rows = conn.execute(
            "SELECT * FROM findings WHERE case_id=? ORDER BY timestamp DESC",
            (case_id,)
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    # ── Timeline ───────────────────────────────────────────────────────────
    def add_timeline_event(self, data: dict):
        try:
            conn = self._connect()
            conn.execute("""
                INSERT INTO timeline_events (case_id, evidence_id, event_type, timestamp, description, source, metadata)
                VALUES (:case_id, :evidence_id, :event_type, :timestamp, :description, :source, :metadata)
            """, data)
            conn.commit()
            conn.close()
        except Exception as e:
            print(f"DB timeline error: {e}")

    def get_case_timeline(self, case_id: str) -> list:
        conn = self._connect()
        rows = conn.execute(
            "SELECT * FROM timeline_events WHERE case_id=? ORDER BY timestamp",
            (case_id,)
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    # ── Statistics ────────────────────────────────────────────────────────
    def get_stats(self) -> dict:
        conn = self._connect()
        cases = conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0]
        evidence = conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0]
        findings = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        flagged = conn.execute(
            "SELECT COUNT(*) FROM findings WHERE severity IN ('High','Critical')"
        ).fetchone()[0]
        conn.close()
        return {"cases": cases, "evidence": evidence, "findings": findings, "flagged": flagged}
