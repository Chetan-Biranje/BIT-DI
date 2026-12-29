import tempfile
import unittest
from pathlib import Path

from bitdi.assets import AssetAuthError, AssetRegistry
from bitdi.db import BitdiDB


class TestAssetRegistry(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db = BitdiDB(Path(self._tmp.name) / "bitdi.db")
        self.db.init_schema()
        self.registry = AssetRegistry(self.db, signing_key=b"test-operator-key-0123456789")

    def tearDown(self) -> None:
        self.db.close()
        self._tmp.cleanup()

    def test_signed_manifest_authorized_and_deduplicated(self) -> None:
        manifest = {
            "env_id": "lab",
            "assets": [
                {"asset_type": "server", "name": "Web-01", "criticality": "high", "owner": "secops"},
                {"asset_type": "server", "name": " web-01 ", "criticality": "high", "owner": "secops"},
            ],
        }
        sig = self.registry.sign_manifest(manifest)
        count = self.registry.ingest_manifest(manifest, sig)
        self.assertEqual(count, 2)
        rows = self.db.conn.execute("SELECT * FROM assets").fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["authorized_bool"], 1)
        self.assertTrue(self.registry.is_authorized(rows[0]["id"]))

    def test_unsigned_or_bad_sig_rejected(self) -> None:
        manifest = {"env_id": "lab", "assets": [{"asset_type": "server", "name": "db-01"}]}
        with self.assertRaises(AssetAuthError):
            self.registry.ingest_manifest(manifest, "0" * 64)
        rows = self.db.conn.execute("SELECT * FROM assets").fetchall()
        self.assertEqual(len(rows), 0)

    def test_observed_asset_never_authorized(self) -> None:
        asset_id = self.registry.register_observed("lab", "server", "rogue-host")
        self.assertFalse(self.registry.is_authorized(asset_id))


if __name__ == "__main__":
    unittest.main()
