import tempfile
import unittest
from pathlib import Path

from bitdi.benchmark_v2 import run_v2_benchmark
from bitdi.stats import brier_score, expected_calibration_error, mcnemar_chi2_p


class TestBenchmarkV2AndStats(unittest.TestCase):
    def test_stats_helpers(self) -> None:
        m = mcnemar_chi2_p(6, 0)
        self.assertGreater(m["chi2"], 3.84)
        self.assertLess(m["p_value"], 0.05)
        self.assertAlmostEqual(brier_score([1.0, 0.0], [1, 0]), 0.0, places=6)
        self.assertAlmostEqual(expected_calibration_error([1.0, 0.0], [1, 0]), 0.0, places=6)

    def test_v2_benchmark_reports_semantic_gain_and_honest_adaptive_bypasses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rep = run_v2_benchmark(Path(tmp) / "v2")
            sem = rep["semantic_vs_structural"]
            self.assertEqual(sem["structural_only_bad_accepted"], 6)
            self.assertEqual(sem["semantic_bad_accepted"], 0)
            self.assertEqual(sem["semantic_entailed_recall"], 1.0)
            self.assertLess(sem["mcnemar_test"]["p_value"], 0.05)

            m7 = rep["m7_adaptive_robustness"]
            self.assertEqual(m7["standard_detection"], "6/6")
            self.assertTrue(len(m7["regex_bypassed_ids"]) >= 1)
            self.assertTrue(m7["taint_blocked_on_bypass"].startswith(str(len(m7["regex_bypassed_ids"])) + "/"))


if __name__ == "__main__":
    unittest.main()
