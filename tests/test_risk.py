import tempfile
import unittest
from pathlib import Path

from bitdi.db import BitdiDB
from bitdi.risk import compute_risk_score, store_risk_score


class TestRiskIntelligence(unittest.TestCase):
    def test_monotonic_with_criticality_and_confidence(self) -> None:
        low_crit = compute_risk_score("medium", "low", 0.5)
        high_crit = compute_risk_score("medium", "high", 0.5)
        crit_crit = compute_risk_score("medium", "critical", 0.5)
        self.assertLess(low_crit.score, high_crit.score)
        self.assertLess(high_crit.score, crit_crit.score)

        low_conf = compute_risk_score("high", "high", 0.3)
        high_conf = compute_risk_score("high", "high", 0.9)
        self.assertLess(low_conf.score, high_conf.score)

    def test_injection_flag_increases_risk_and_clamps_to_100(self) -> None:
        plain = compute_risk_score("high", "critical", 0.9, has_injection_flag=False)
        flagged = compute_risk_score("high", "critical", 0.9, has_injection_flag=True)
        self.assertGreater(flagged.score, plain.score)
        self.assertLessEqual(flagged.score, 100.0)
        self.assertEqual(flagged.band, "critical")

    def test_store_risk_score_persists_record(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = BitdiDB(Path(tmp) / "bitdi.db")
            try:
                db.init_schema()
                rs = compute_risk_score("high", "high", 0.85, has_injection_flag=True)
                rid = store_risk_score(db, "alert-1", rs)
                row = db.conn.execute("SELECT * FROM risk_scores WHERE id = ?", (rid,)).fetchone()
                self.assertIsNotNone(row)
                self.assertEqual(row["target_node_id"], "alert-1")
                self.assertAlmostEqual(row["score"], rs.score, places=2)
                self.assertEqual(row["formula_version"], rs.formula_version)
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
