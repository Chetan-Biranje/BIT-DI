import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from bitdi.db import BitdiDB
from bitdi.evidence import EvidenceStore
from bitdi.models import TrustTier, utc_now_iso
from bitdi.verifier import IndependentVerifier


class TestVerifierAndCLI(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.db = BitdiDB(self.root / "bitdi.db")
        self.db.init_schema()
        self.evidence = EvidenceStore(self.db, self.root / "evidence")
        self.verifier = IndependentVerifier(self.db, self.evidence)

    def tearDown(self) -> None:
        self.db.close()
        self._tmp.cleanup()

    def _add_node(self, node_id: str, node_type: str = "finding", tier: str = "ai_generated") -> None:
        now = utc_now_iso()
        self.db.conn.execute(
            """
            INSERT INTO graph_nodes
            (id, node_type, trust_tier, verification_state, payload_json, observed_at, ingested_at)
            VALUES (?, ?, ?, 'draft', '{}', ?, ?)
            """,
            (node_id, node_type, tier, now, now),
        )
        self.db.conn.commit()

    def test_cycle_rejected(self) -> None:
        self._add_node("node-a")
        self._add_node("node-b")
        self.verifier.add_edge_checked("node-a", "node-b", "derived_from")
        with self.assertRaises(ValueError):
            self.verifier.add_edge_checked("node-b", "node-a", "derived_from")

    def test_unverified_missing_ai_only_and_tampered_evidence_rejected(self) -> None:
        self._add_node("finding-1")
        # Empty citations
        self.assertEqual(self.verifier.verify_finding("finding-1", []).status, "fail")
        # Missing ID
        self.assertEqual(self.verifier.verify_finding("finding-1", ["nonexistent"]).status, "fail")
        # AI-only primary evidence must fail
        ai_ev = self.evidence.store(
            b"llm guess", "M11", "llm", utc_now_iso(), TrustTier.AI_GENERATED
        )
        self.assertEqual(self.verifier.verify_finding("finding-1", [ai_ev["id"]]).status, "fail")

        # Valid deterministic evidence passes
        good_ev = self.evidence.store(
            b"real log line", "M4", "sensor-1", utc_now_iso(), TrustTier.DETERMINISTIC_SENSOR
        )
        res = self.verifier.verify_finding("finding-1", [good_ev["id"]])
        self.assertEqual(res.status, "pass")

        # Tampered blob fails
        h = good_ev["sha256"]
        blob_path = self.root / "evidence" / "blobs" / h[:2] / f"{h}.bin"
        raw = bytearray(blob_path.read_bytes())
        raw[0] ^= 0xFF
        blob_path.write_bytes(bytes(raw))
        res_tampered = self.verifier.verify_finding("finding-1", [good_ev["id"]])
        self.assertEqual(res_tampered.status, "fail")

    def test_e2e_demo_cli(self) -> None:
        workdir = self.root / "demo_run"
        proc = subprocess.run(
            [sys.executable, "-m", "bitdi.cli", "demo", "--workdir", str(workdir)],
            env={"PYTHONPATH": "src"},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
        summary = json.loads(proc.stdout)
        self.assertTrue(summary["evidence_chain_ok"])
        self.assertTrue(summary["audit_chain_ok"])
        self.assertEqual(summary["alerts_created"], 1)
        self.assertGreaterEqual(summary["injections_flagged"], 1)
        self.assertEqual(summary["finding_verification"], "pass")


if __name__ == "__main__":
    unittest.main()
