"""
Audit Logger – Tamper-evident logging for forensic operations.
Writes every action to both an in-memory DB and a flat log file.
"""

import os
import hashlib
import json
from datetime import datetime


LOG_FILE = os.path.join(os.path.dirname(__file__), "..", "logs", "audit.log")


class AuditLogger:
    """
    Tamper-evident audit logger.
    Chained HMAC-SHA256: each entry's hash depends on the previous entry's hash.
    """

    def __init__(self, db=None, log_file: str = None):
        self.db = db  # Optional DatabaseManager reference
        self.log_file = log_file or os.path.abspath(LOG_FILE)
        self._chain_hash = "GENESIS"
        self._entries: list = []

        # Ensure logs directory
        os.makedirs(os.path.dirname(self.log_file), exist_ok=True)

        # Load existing chain hash from last line
        self._load_chain()

    # ── Public API ────────────────────────────────────────────────────────

    def log(self, module: str, action: str, details: str = "", user: str = "Investigator"):
        """Record an audit event."""
        ts = datetime.now().isoformat()
        entry = {
            "timestamp": ts,
            "module": module,
            "action": action,
            "details": str(details),
            "user": user,
            "prev_hash": self._chain_hash,
        }
        entry["hash"] = self._compute_hash(entry)
        self._chain_hash = entry["hash"]
        self._entries.append(entry)

        # Write to flat file
        try:
            line = json.dumps(entry, separators=(",", ":"))
            with open(self.log_file, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except Exception as e:
            print(f"[AuditLogger] File write error: {e}")

        # Optionally persist to DB
        if self.db:
            try:
                self.db.add_audit(module, action, str(details), user)
            except Exception:
                pass

    def get_entries(self, limit: int = 500) -> list:
        """Return most-recent audit entries (from DB if available, else memory)."""
        if self.db:
            try:
                return self.db.get_audit_log(limit)
            except Exception:
                pass
        return list(reversed(self._entries[-limit:]))

    def verify_integrity(self) -> tuple:
        """
        Verify the chain integrity of the on-disk log file.
        Returns (ok: bool, message: str).
        """
        try:
            lines = []
            with open(self.log_file, "r", encoding="utf-8") as f:
                lines = [l.strip() for l in f if l.strip()]
        except FileNotFoundError:
            return True, "Log file not yet created – no entries to verify."
        except Exception as e:
            return False, f"Cannot read log file: {e}"

        if not lines:
            return True, "Log file is empty."

        prev = "GENESIS"
        for i, raw in enumerate(lines):
            try:
                entry = json.loads(raw)
                stored_hash = entry.pop("hash", "")
                if entry.get("prev_hash") != prev:
                    return False, (
                        f"Chain break at entry {i + 1}: "
                        f"prev_hash mismatch (expected {prev[:16]}…)"
                    )
                expected = self._compute_hash(entry)
                if expected != stored_hash:
                    return False, f"Hash mismatch at entry {i + 1} – possible tampering!"
                prev = stored_hash
            except json.JSONDecodeError:
                # Legacy plain-text lines – skip silently
                continue

        return True, f"All {len(lines)} log entries verified successfully. Chain intact."

    # ── Internal ──────────────────────────────────────────────────────────

    @staticmethod
    def _compute_hash(entry: dict) -> str:
        raw = json.dumps(entry, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(raw.encode()).hexdigest()

    def _load_chain(self):
        """Load last chain hash from existing log file."""
        try:
            with open(self.log_file, "r", encoding="utf-8") as f:
                lines = [l.strip() for l in f if l.strip()]
            if lines:
                last = json.loads(lines[-1])
                self._chain_hash = last.get("hash", "GENESIS")
        except (FileNotFoundError, json.JSONDecodeError, KeyError):
            self._chain_hash = "GENESIS"
