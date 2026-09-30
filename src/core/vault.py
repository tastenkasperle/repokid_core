"""SQLite-backed revision vault for storing IAM policy snapshots and rollbacks."""

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


class RollbackVault:
    """Manages policy snapshots, revision history, and zero-loss rollbacks."""

    def __init__(self, db_path: str = "repokid_vault.db") -> None:
        self.db_path = str(Path(db_path).resolve())
        self._init_db()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS policy_revisions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    role_arn TEXT NOT NULL,
                    revision_num INTEGER NOT NULL,
                    policy_data TEXT NOT NULL,
                    policy_hash TEXT NOT NULL,
                    removed_actions TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    notes TEXT
                )
                """
            )
            conn.commit()
        finally:
            conn.close()

    @staticmethod
    def compute_hash(data: Dict[str, Any]) -> str:
        """Computes deterministic SHA256 of policy JSON."""
        serialized = json.dumps(data, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()

    def store_revision(
        self,
        role_arn: str,
        policy_data: Dict[str, Any],
        removed_actions: List[str],
        notes: str = ""
    ) -> int:
        """Stores a new revision of a policy before or after modification."""
        policy_hash = self.compute_hash(policy_data)
        serialized_policy = json.dumps(policy_data, indent=2)
        serialized_removed = json.dumps(removed_actions)
        now_utc = datetime.now(timezone.utc).isoformat()

        conn = self._get_connection()
        try:
            cursor = conn.execute(
                "SELECT COALESCE(MAX(revision_num), 0) + 1 FROM policy_revisions WHERE role_arn = ?",
                (role_arn,)
            )
            next_rev = cursor.fetchone()[0]

            conn.execute(
                """
                INSERT INTO policy_revisions
                (role_arn, revision_num, policy_data, policy_hash, removed_actions, created_at, notes)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (role_arn, next_rev, serialized_policy, policy_hash, serialized_removed, now_utc, notes)
            )
            conn.commit()
            return next_rev
        finally:
            conn.close()

    def get_history(self, role_arn: str) -> List[Dict[str, Any]]:
        """Returns the revision history for a role."""
        conn = self._get_connection()
        try:
            cursor = conn.execute(
                """
                SELECT id, role_arn, revision_num, policy_hash, removed_actions, created_at, notes
                FROM policy_revisions
                WHERE role_arn = ?
                ORDER BY revision_num DESC
                """,
                (role_arn,)
            )
            rows = cursor.fetchall()
            return [
                {
                    "id": row["id"],
                    "role_arn": row["role_arn"],
                    "revision_num": row["revision_num"],
                    "policy_hash": row["policy_hash"],
                    "removed_actions": json.loads(row["removed_actions"]),
                    "created_at": row["created_at"],
                    "notes": row["notes"]
                }
                for row in rows
            ]
        finally:
            conn.close()

    def get_revision(self, role_arn: str, revision_num: int) -> Optional[Dict[str, Any]]:
        """Retrieves a specific policy revision."""
        conn = self._get_connection()
        try:
            cursor = conn.execute(
                """
                SELECT policy_data, policy_hash, revision_num, created_at
                FROM policy_revisions
                WHERE role_arn = ? AND revision_num = ?
                """,
                (role_arn, revision_num)
            )
            row = cursor.fetchone()
            if not row:
                return None
            return {
                "revision_num": row["revision_num"],
                "policy_data": json.loads(row["policy_data"]),
                "policy_hash": row["policy_hash"],
                "created_at": row["created_at"]
            }
        finally:
            conn.close()

    def get_latest_revision(self, role_arn: str) -> Optional[Dict[str, Any]]:
        """Retrieves the latest policy revision."""
        conn = self._get_connection()
        try:
            cursor = conn.execute(
                """
                SELECT policy_data, policy_hash, revision_num, created_at
                FROM policy_revisions
                WHERE role_arn = ?
                ORDER BY revision_num DESC
                LIMIT 1
                """,
                (role_arn,)
            )
            row = cursor.fetchone()
            if not row:
                return None
            return {
                "revision_num": row["revision_num"],
                "policy_data": json.loads(row["policy_data"]),
                "policy_hash": row["policy_hash"],
                "created_at": row["created_at"]
            }
        finally:
            conn.close()
