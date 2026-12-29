import tempfile
import unittest
from pathlib import Path

from bitdi.db import BitdiDB
from bitdi.evidence import EvidenceStore
from bitdi.models import TrustTier, utc_now_iso
from bitdi.verifier import IndependentVerifier


class TestVerifierSemantic(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.db = BitdiDB(root / "bitdi.db")
        self.db.init_schema()
        self.evidence = EvidenceStore(self.db, root / "evidence")
        self.verifier = IndependentVerifier(self.db, self.evidence)
        now = utc_now_iso()
        self.db.conn.execute(
            "INSERT INTO graph_nodes (id, node_type, trust_tier, verification_state, payload_json, observed_at, ingested_at) "
            "VALUES ('f-sem', 'finding', 'ai_generated', 'draft', '{}', ?, ?)",
            (now, now),
        )
        self.db.conn.commit()

    def tearDown(self) -> None:
        self.db.close()
        self._tmp.cleanup()

    def test_catches_hallucinated_ip_even_with_valid_blob(self) -> None:
        rec = self.evidence.store(
            b"2026-12-27T10:00:01Z host-a sshd[1]: Failed password for root from 203.0.113.10 port 22 ssh2",
            "M4",
            "sensor",
            utc_now_iso(),
            TrustTier.DETERMINISTIC_SENSOR,
        )
        # Structurally valid, semantically WRONG IP (hallucination)
        res = self.verifier.verify_claim("f-sem", {"src_ip": "198.51.100.99"}, [rec["id"]])
        self.assertEqual(res.status, "fail")
        self.assertTrue(any("semantic_mismatch_src_ip" in r for r in res.reasons))

    def test_catches_exaggerated_failure_count_and_accepts_entailed_claim(self) -> None:
        ids = []
        for i in range(3):
            rec = self.evidence.store(
                f"2026-12-27T10:00:0{i}Z lab-ssh-01 sshd[1]: Failed password for admin from 203.0.113.10 port 22 ssh2".encode(),
                "M4",
                "sensor",
                utc_now_iso(),
                TrustTier.DETERMINISTIC_SENSOR,
            )
            ids.append(rec["id"])

        bad = self.verifier.verify_claim(
            "f-sem",
            {"src_ip": "203.0.113.10", "asset_name": "lab-ssh-01", "min_failed_count": 5},
            ids,
        )
        self.assertEqual(bad.status, "fail")
        self.assertTrue(any("semantic_mismatch_failed_count" in r for r in bad.reasons))

        good = self.verifier.verify_claim(
            "f-sem",
            {"src_ip": "203.0.113.10", "asset_name": "lab-ssh-01", "min_failed_count": 3},
            ids,
        )
        self.assertEqual(good.status, "pass")


if __name__ == "__main__":
    unittest.main()
