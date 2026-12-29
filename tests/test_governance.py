import tempfile
import unittest
from pathlib import Path

from bitdi.db import BitdiDB
from bitdi.governance import GovernanceController
from bitdi.models import AutonomyLevel


class TestGovernanceController(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db = BitdiDB(Path(self._tmp.name) / "bitdi.db")
        self.db.init_schema()
        self.policy = {
            "L1_allowed": ["read_logs", "query_graph"],
            "L2_allowed": ["tag_alert", "rate_limit_lab"],
            "L3_allowed": ["isolate_host", "restore_backup"],
        }
        self.gov = GovernanceController(self.db, self.policy)

    def tearDown(self) -> None:
        self.db.close()
        self._tmp.cleanup()

    def test_missing_or_corrupt_policy_fails_closed(self) -> None:
        gov_bad = GovernanceController(self.db, None)
        d = gov_bad.evaluate_action("coord", "rate_limit_lab", AutonomyLevel.L2)
        self.assertFalse(d.allowed)
        self.assertIn("invalid_policy", d.reason)

    def test_l1_allowed_and_l3_requires_matching_approval(self) -> None:
        d1 = self.gov.evaluate_action("coord", "read_logs", AutonomyLevel.L1)
        self.assertTrue(d1.allowed)

        d3_no_approval = self.gov.evaluate_action(
            "coord", "isolate_host", AutonomyLevel.L3, action_digest="abc123"
        )
        self.assertFalse(d3_no_approval.allowed)
        self.assertTrue(d3_no_approval.requires_approval)

        aid = self.gov.create_approval("abc123", "human-secops", ttl_seconds=60)
        d3_wrong_digest = self.gov.evaluate_action(
            "coord", "isolate_host", AutonomyLevel.L3, approval_id=aid, action_digest="wrong"
        )
        self.assertFalse(d3_wrong_digest.allowed)

        d3_ok = self.gov.evaluate_action(
            "coord", "isolate_host", AutonomyLevel.L3, approval_id=aid, action_digest="abc123"
        )
        self.assertTrue(d3_ok.allowed)

        # Replay of consumed approval must be denied
        d3_replay = self.gov.evaluate_action(
            "coord", "isolate_host", AutonomyLevel.L3, approval_id=aid, action_digest="abc123"
        )
        self.assertFalse(d3_replay.allowed)

    def test_kill_switch_blocks_l2_and_l3(self) -> None:
        self.gov.set_kill_switch(True, "suspected anomaly", "human-admin")
        d2 = self.gov.evaluate_action("coord", "rate_limit_lab", AutonomyLevel.L2)
        self.assertFalse(d2.allowed)
        self.assertIn("kill_switch", d2.reason)

        aid = self.gov.create_approval("xyz", "human-admin", ttl_seconds=60)
        d3 = self.gov.evaluate_action("coord", "isolate_host", AutonomyLevel.L3, aid, "xyz")
        self.assertFalse(d3.allowed)

    def test_audit_log_hash_chain_detects_tamper(self) -> None:
        self.gov.evaluate_action("coord", "read_logs", AutonomyLevel.L1)
        self.gov.evaluate_action("coord", "rate_limit_lab", AutonomyLevel.L2)
        self.assertTrue(self.gov.verify_audit_chain())

        self.db.conn.execute("UPDATE audit_log SET decision = 'tampered' WHERE seq = 1")
        self.db.conn.commit()
        self.assertFalse(self.gov.verify_audit_chain())


if __name__ == "__main__":
    unittest.main()
