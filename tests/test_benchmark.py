import tempfile
import unittest
from pathlib import Path

from bitdi.benchmark import run_h2_benchmark, wilson_95_ci


class TestBenchmark(unittest.TestCase):
    def test_wilson_ci_bounds(self) -> None:
        lo, hi = wilson_95_ci(0, 6)
        self.assertEqual(lo, 0.0)
        self.assertGreater(hi, 0.0)
        self.assertLess(hi, 1.0)

    def test_h2_benchmark_runs_and_beats_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            report = run_h2_benchmark(Path(tmp) / "bench")
            self.assertEqual(report["dataset_id"], "bitdi-synthetic-h2-v1")
            self.assertEqual(len(report["dataset_sha256"]), 64)
            h2 = report["h2_verification"]
            self.assertEqual(h2["baseline_unsupported_rate"], 1.0)
            self.assertEqual(h2["bitdi_unsupported_rate"], 0.0)
            self.assertEqual(h2["bitdi_valid_recall"], 1.0)
            m7 = report["m7_injection_screening"]
            self.assertEqual(m7["detection_rate"], 1.0)
            self.assertEqual(m7["false_positive_rate"], 0.0)


if __name__ == "__main__":
    unittest.main()
