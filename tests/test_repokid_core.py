"""End-to-End Test Suite for Repokid Core."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from src.core.analyzer import PolicyAnalyzer
from src.core.engine import RepokidEngine
from src.core.vault import RollbackVault


class TestRepokidCore(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp_dir.name) / "test_vault.db")
        self.vault = RollbackVault(db_path=self.db_path)
        self.engine = RepokidEngine(vault=self.vault)

        self.sample_policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AllowS3AndDynamo",
                    "Effect": "Allow",
                    "Action": [
                        "s3:GetObject",
                        "s3:PutObject",
                        "s3:DeleteObject",
                        "dynamodb:Scan",
                        "dynamodb:Query",
                        "dynamodb:DeleteTable"
                    ],
                    "Resource": "*"
                },
                {
                    "Sid": "DenySensitive",
                    "Effect": "Deny",
                    "Action": "iam:*",
                    "Resource": "*"
                }
            ]
        }

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_01_audit_least_privilege(self):
        used_actions = ["s3:GetObject", "dynamodb:Query"]
        audit = PolicyAnalyzer.audit_least_privilege(self.sample_policy, used_actions)

        self.assertTrue(audit["overprivileged"])
        self.assertEqual(len(audit["unused_actions"]), 4)
        self.assertIn("s3:deleteobject", audit["unused_actions"])
        self.assertIn("dynamodb:deletetable", audit["unused_actions"])
        self.assertEqual(len(audit["used_actions"]), 2)

    def test_02_repo_prune_and_vault(self):
        role_arn = "arn:aws:iam::123456789012:role/AppRole"
        used_actions = ["s3:GetObject", "dynamodb:Query"]
        protected = ["dynamodb:Scan"]  # keep scan even if unused

        result = self.engine.repo_policy(
            role_arn=role_arn,
            policy=self.sample_policy,
            used_actions=used_actions,
            protected_actions=protected
        )

        self.assertEqual(result["status"], "success")
        self.assertIn("dynamodb:deletetable", result["removed_actions"])
        self.assertIn("s3:deleteobject", result["removed_actions"])
        self.assertNotIn("dynamodb:scan", result["removed_actions"])

        # Check statement preservation
        hardened = result["hardened_policy"]
        statements = hardened["Statement"]
        self.assertEqual(len(statements), 2)
        # Deny statement must be intact
        deny_stmt = [s for s in statements if s["Effect"] == "Deny"][0]
        self.assertEqual(deny_stmt["Action"], "iam:*")

        # Check vault records
        history = self.vault.get_history(role_arn)
        self.assertEqual(len(history), 2)

    def test_03_instant_rollback(self):
        role_arn = "arn:aws:iam::123456789012:role/AppRole"
        used_actions = ["s3:GetObject"]

        self.engine.repo_policy(
            role_arn=role_arn,
            policy=self.sample_policy,
            used_actions=used_actions
        )

        rollback_res = self.engine.rollback(role_arn)
        self.assertEqual(rollback_res["status"], "success")
        self.assertEqual(rollback_res["restored_revision"], 1)

        # The restored policy must match the original actions
        restored = rollback_res["policy_data"]
        allowed = PolicyAnalyzer.extract_allowed_actions(restored)
        self.assertIn("dynamodb:deletetable", allowed)
        self.assertIn("s3:deleteobject", allowed)

    def test_04_vault_integrity_hashes(self):
        role_arn = "arn:aws:iam::999999999999:role/HashRole"
        rev_id = self.vault.store_revision(role_arn, self.sample_policy, [])
        rev = self.vault.get_revision(role_arn, rev_id)

        computed = RollbackVault.compute_hash(self.sample_policy)
        self.assertEqual(rev["policy_hash"], computed)

    def test_05_mcp_handshake_and_notifications(self):
        from src.mcp.server import handle_request
        init_res = handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(init_res["result"]["serverInfo"]["name"], "repokid-mcp")
        self.assertIsNone(handle_request({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        ping_res = handle_request({"jsonrpc": "2.0", "id": 2, "method": "ping"})
        self.assertEqual(ping_res["result"], {})


if __name__ == "__main__":
    unittest.main()
