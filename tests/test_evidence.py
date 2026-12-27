import tempfile
import unittest
from pathlib import Path

from bitdi.db import BitdiDB
from bitdi.evidence import EvidenceStore, EvidenceTamperError
from bitdi.models import TrustTier


class TestEvidenceStore(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.db = BitdiDB(self.root / "bitdi.db")
        self.db.init_schema()
        self.store = EvidenceStore(self.db, self.root / "evidence")

    def tearDown(self) -> None:
        self.db.close()
        self._tmp.cleanup()

    def test_store_and_verify_roundtrip(self) -> None:
        payload = b"Failed password for invalid user admin from 203.0.113.10 port 22 ssh2"
        rec = self.store.store(
            payload=payload,
            source_module="M4",
            collector_id="sensor-1",
            observed_at="2026-12-27T10:00:00+00:00",
            trust_tier=TrustTier.DETERMINISTIC_SENSOR,
            metadata={"line": 1},
        )
        self.assertEqual(self.store.get_verified_blob(rec["id"]), payload)
        status = self.store.verify_chain()
        self.assertTrue(status["ok"])
        self.assertEqual(status["checked"], 1)
        self.assertEqual(status["errors"], [])

    def test_bitflip_in_blob_detected(self) -> None:
        payload = b"critical auth log line"
        rec = self.store.store(
            payload=payload,
            source_module="M4",
            collector_id="sensor-1",
            observed_at="2026-12-27T10:00:00+00:00",
            trust_tier=TrustTier.DETERMINISTIC_SENSOR,
        )
        h = rec["sha256"]
        blob_path = self.root / "evidence" / "blobs" / h[:2] / f"{h}.bin"
        raw = bytearray(blob_path.read_bytes())
        raw[0] ^= 0x01
        blob_path.write_bytes(bytes(raw))

        with self.assertRaises(EvidenceTamperError):
            self.store.get_verified_blob(rec["id"])
        status = self.store.verify_chain()
        self.assertFalse(status["ok"])
        self.assertTrue(len(status["errors"]) >= 1)

    def test_chain_hash_tamper_detected(self) -> None:
        rec = self.store.store(
            payload=b"event-1",
            source_module="M4",
            collector_id="sensor-1",
            observed_at="2026-12-27T10:00:00+00:00",
            trust_tier=TrustTier.DETERMINISTIC_SENSOR,
        )
        self.store.store(
            payload=b"event-2",
            source_module="M4",
            collector_id="sensor-1",
            observed_at="2026-12-27T10:00:01+00:00",
            trust_tier=TrustTier.DETERMINISTIC_SENSOR,
        )
        self.db.conn.execute(
            "UPDATE evidence_records SET chain_hash = ? WHERE id = ?",
            ("f" * 64, rec["id"]),
        )
        self.db.conn.commit()

        status = self.store.verify_chain()
        self.assertFalse(status["ok"])
        self.assertTrue(any("chain_hash" in e or "prev_chain_hash" in e for e in status["errors"]))


if __name__ == "__main__":
    unittest.main()
