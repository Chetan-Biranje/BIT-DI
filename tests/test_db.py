import tempfile
import unittest
from pathlib import Path

from bitdi.db import BitdiDB


class TestBitdiDB(unittest.TestCase):
    def test_init_schema_creates_tables_and_pragmas(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = BitdiDB(Path(tmp) / "bitdi.db")
            try:
                db.init_schema()
                tables = {
                    row[0]
                    for row in db.conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    ).fetchall()
                }
                expected = {
                    "assets",
                    "asset_edges",
                    "graph_nodes",
                    "graph_edges",
                    "graph_anchors",
                    "evidence_blobs",
                    "evidence_records",
                    "auth_events",
                    "alerts",
                    "guard_decisions",
                    "audit_log",
                    "approvals",
                    "kill_switch",
                }
                self.assertTrue(expected.issubset(tables), f"Missing: {expected - tables}")
                journal_mode = db.conn.execute("PRAGMA journal_mode").fetchone()[0]
                fk = db.conn.execute("PRAGMA foreign_keys").fetchone()[0]
                self.assertEqual(journal_mode.lower(), "wal")
                self.assertEqual(fk, 1)
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
